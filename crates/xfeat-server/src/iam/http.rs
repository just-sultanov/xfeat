//! Axum router and handlers for the XF-20 IAM surface, plus the
//! `X-Min-Tx-Id` / `X-Allow-Stale-Read` middleware.

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{TenantPrincipal, TenantTx};

use super::IamService;
use crate::auth::crypto::{random_bytes, random_hex_token, sha256_hex};
use crate::auth::{AuthError, AuthService, auth_router};
use crate::auth_context::{
    AuthContext, OrganizationRole, ProjectRole, list_user_organizations,
    resolve_project_organization, resolve_run_organization,
};
use crate::idempotency::{
    HttpReply, IdempotentOutcome, TenantIdempotencyStart, begin_tenant_pg_idempotency,
    finish_tenant_pg_idempotency,
};
use crate::stale_read::{STALE_READ_TIMEOUT_HTTP_STATUS, StaleReadOutcome};

const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;
const IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";
const X_TX_ID_HEADER: &str = "X-Tx-Id";
const X_MIN_TX_ID_HEADER: &str = "X-Min-Tx-Id";
const X_ALLOW_STALE_READ_HEADER: &str = "X-Allow-Stale-Read";

pub fn iam_router(service: IamService) -> Router {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/memberships",
            post(create_organization_membership).get(list_organization_memberships),
        )
        .route(
            "/v1/organizations/{organization_id}/memberships/{user_id}",
            patch(update_organization_membership).delete(delete_organization_membership),
        )
        .route(
            "/v1/projects/{project_id}/memberships",
            post(create_project_membership).get(list_project_memberships),
        )
        .route(
            "/v1/projects/{project_id}/memberships/{user_id}",
            patch(update_project_membership).delete(delete_project_membership),
        )
        .route(
            "/v1/me/profile",
            get(get_my_profile).patch(update_my_profile),
        )
        .route(
            "/v1/agent-grants",
            post(create_agent_grant).get(list_agent_grants),
        )
        .route("/v1/agent-grants/{grant_id}", delete(delete_agent_grant))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(service.clone())
        .layer(middleware::from_fn_with_state(
            service,
            min_tx_id_middleware,
        ))
}

/// Combined `/v1/auth/*` + IAM router for the Control Plane.
pub fn api_router(auth: AuthService, iam: IamService) -> Router {
    auth_router(auth)
        .merge(iam_router(iam.clone()))
        .merge(crate::domain::http::domain_router(iam))
}

pub struct ApiServerHandle {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ApiServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

pub async fn spawn_api_server(
    bind: &str,
    auth: AuthService,
    iam: IamService,
) -> Result<ApiServerHandle, AuthError> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|error| AuthError::unavailable(error.to_string()))?;
    let addr = listener
        .local_addr()
        .map_err(|error| AuthError::unavailable(error.to_string()))?;
    let router = api_router(auth, iam);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(listener, make_service)
            .with_graceful_shutdown(async move {
                loop {
                    if shutdown_rx.changed().await.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            })
            .await;
    });
    Ok(ApiServerHandle {
        addr,
        shutdown_tx,
        task,
    })
}

pub(crate) fn reply_response(outcome: IdempotentOutcome) -> Response {
    let replayed = outcome.replayed();
    let reply = outcome.into_reply();
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = if status == StatusCode::NO_CONTENT {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (status, Json(reply.body)).into_response()
    };
    if replayed {
        response.headers_mut().insert(
            HeaderName::from_static("idempotency-replayed"),
            HeaderValue::from_static("true"),
        );
    }
    response
}

pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, AuthError> {
    serde_json::from_slice(bytes.as_ref())
        .map_err(|error| AuthError::validation(format!("invalid JSON request body: {error}")))
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, AuthError> {
    let Some(value) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::validation("Idempotency-Key header is not valid ASCII"))?;
    Ok(Some(value.to_string()))
}

pub(crate) fn parse_organization_id(uuid: Uuid) -> Result<OrganizationId, AuthError> {
    OrganizationId::from_uuid(uuid)
        .map_err(|error| AuthError::validation(format!("invalid organization_id: {error}")))
}

pub(crate) fn map_db_error(error: sqlx::Error) -> AuthError {
    if let Some(code) = error
        .as_database_error()
        .and_then(|database_error| database_error.code())
    {
        if code == "23505" {
            return AuthError::conflict("RESOURCE_ALREADY_EXISTS", "resource already exists");
        }
        if code == "23503" {
            return AuthError::validation("referenced entity does not exist");
        }
        if code == "23514" {
            return AuthError::validation("request violates a database constraint");
        }
    }
    AuthError::from(error)
}

pub(crate) enum MutationStart {
    Execute {
        tx: TenantTx,
        pending: Option<crate::idempotency::PendingTenantIdempotency>,
    },
    Replayed(Response),
}

pub(crate) async fn begin_tenant_mutation(
    service: &IamService,
    identity_user_id: UserId,
    organization_id: OrganizationId,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<MutationStart, AuthError> {
    let key = idempotency_key(headers)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity_user_id),
            &service.signer,
        )
        .await?;
    let pending = match begin_tenant_pg_idempotency(
        &mut tx,
        organization_id,
        identity_user_id,
        method,
        path,
        key.as_deref(),
        body,
        service.idempotency_ttl,
    )
    .await?
    {
        TenantIdempotencyStart::Execute(pending) => pending,
        TenantIdempotencyStart::Replayed(reply) => {
            tx.rollback().await?;
            return Ok(MutationStart::Replayed(reply_response(
                IdempotentOutcome::Replayed(reply),
            )));
        }
    };
    Ok(MutationStart::Execute { tx, pending })
}

pub(crate) async fn load_context(
    tx: &mut TenantTx,
    user_id: UserId,
    organization_id: OrganizationId,
) -> Result<AuthContext, AuthError> {
    AuthContext::load(tx.connection(), user_id, organization_id).await
}

fn require_membership_reader(ctx: &AuthContext) -> Result<(), AuthError> {
    if ctx.organization_role.is_admin_or_owner()
        || ctx.organization_role == OrganizationRole::Auditor
    {
        Ok(())
    } else {
        Err(AuthError::forbidden(
            "ORGANIZATION_ADMIN_REQUIRED",
            "organization_admin, organization_owner or auditor role is required to list memberships",
        ))
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct OrganizationView {
    pub(crate) id: Uuid,
    pub(crate) parent_organization_id: Option<Uuid>,
    pub(crate) slug: String,
    pub(crate) display_name: String,
    pub(crate) xtdb_isolation_mode: String,
    pub(crate) xtdb_cluster_id: String,
    pub(crate) xtdb_database_name: String,
    pub(crate) provisioning_status: String,
    pub(crate) retention_days: i32,
    pub(crate) active_embedding_model: String,
    pub(crate) parent_policy_floor_json: Value,
    pub(crate) policy_json: Value,
}

type OrganizationRow = (
    Uuid,
    Option<Uuid>,
    String,
    String,
    String,
    String,
    String,
    String,
    i32,
    String,
    Value,
    Value,
);

pub(crate) async fn fetch_organization_summary(
    connection: &mut PgConnection,
) -> Result<OrganizationView, AuthError> {
    let row: OrganizationRow = sqlx::query_as(
        "SELECT id, parent_organization_id, slug, display_name, xtdb_isolation_mode, \
         xtdb_cluster_id, xtdb_database_name, provisioning_status, retention_days, \
         active_embedding_model, parent_policy_floor_json, policy_json \
         FROM get_organization_summary()",
    )
    .fetch_one(connection)
    .await?;
    Ok(OrganizationView {
        id: row.0,
        parent_organization_id: row.1,
        slug: row.2,
        display_name: row.3,
        xtdb_isolation_mode: row.4,
        xtdb_cluster_id: row.5,
        xtdb_database_name: row.6,
        provisioning_status: row.7,
        retention_days: row.8,
        active_embedding_model: row.9,
        parent_policy_floor_json: row.10,
        policy_json: row.11,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateOrganizationRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    policy_json: Option<Value>,
    #[serde(default)]
    internal_egress_allowlist: Option<Value>,
    #[serde(default)]
    retention_days: Option<i32>,
}

pub(crate) async fn update_organization(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let request: UpdateOrganizationRequest = parse_json(&body)?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "PATCH",
        &format!("/v1/organizations/{organization_uuid}"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_organization_admin()?;
    let current_summary = fetch_organization_summary(tx.connection()).await?;
    if let Some(display_name) = request.display_name.as_deref()
        && (display_name.trim().is_empty() || display_name.chars().count() > 200)
    {
        return Err(AuthError::validation(
            "display_name must be 1..200 characters",
        ));
    }
    if request.retention_days.is_some_and(|days| days <= 0) {
        return Err(AuthError::validation(
            "retention_days must be greater than 0",
        ));
    }
    let mut policy_json = match request.policy_json {
        Some(value) => {
            if !value.is_object() {
                return Err(AuthError::validation("policy_json must be a JSON object"));
            }
            Some(value)
        }
        None => None,
    };
    if let Some(allowlist) = request.internal_egress_allowlist {
        if !allowlist.is_array() {
            return Err(AuthError::validation(
                "internal_egress_allowlist must be a JSON array",
            ));
        }
        let entry = policy_json.get_or_insert_with(|| json!({}));
        let object = entry
            .as_object_mut()
            .ok_or_else(|| AuthError::validation("policy_json must be a JSON object"))?;
        object.insert("internal_egress_allowlist".to_string(), allowlist);
    }
    if let Some(sandbox_policy) = policy_json
        .as_ref()
        .and_then(|policy| policy.get("sandbox_policy"))
    {
        let proposed: xfeat_core::SandboxPolicy = serde_json::from_value(sandbox_policy.clone())
            .map_err(|error| AuthError::validation(format!("invalid sandbox_policy: {error}")))?;
        let floor: xfeat_core::SandboxPolicy = serde_json::from_value(
            current_summary.parent_policy_floor_json.clone(),
        )
        .map_err(|error| AuthError::validation(format!("invalid parent policy floor: {error}")))?;
        floor.merge_floor(&proposed).map_err(|error| {
            AuthError::new(
                error.http_status(),
                error.code().to_string(),
                error.message().to_string(),
            )
        })?;
    }
    if let Some(policy) = policy_json.as_ref()
        && let Some(new_value) = policy.get("allow_self_approval")
    {
        let existing_value = ctx.allow_self_approval;
        let new_value = new_value.as_bool().ok_or_else(|| {
            AuthError::validation("policy_json.allow_self_approval must be a boolean")
        })?;
        if new_value != existing_value && !ctx.organization_role.is_owner() {
            return Err(AuthError::forbidden(
                "ALLOW_SELF_APPROVAL_OWNER_ONLY",
                "only organization_owner may change allow_self_approval",
            ));
        }
    }
    sqlx::query("SELECT update_organization_settings($1::TEXT, $2::JSONB, $3::INT)")
        .bind(request.display_name.as_deref())
        .bind(policy_json.as_ref())
        .bind(request.retention_days)
        .execute(tx.connection())
        .await
        .map_err(map_db_error)?;
    let view = fetch_organization_summary(tx.connection()).await?;
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(view)?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

#[derive(Debug, Serialize)]
struct MembershipView {
    user_id: Uuid,
    organization_member_id: Option<Uuid>,
    email: Option<String>,
    display_name: Option<String>,
    role: OrganizationRole,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct MembershipListResponse {
    items: Vec<MembershipView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRoleAssignment {
    project_id: Uuid,
    project_role: ProjectRole,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateMembershipRequest {
    user_id: Uuid,
    role: OrganizationRole,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    project_roles: Vec<ProjectRoleAssignment>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateMembershipRequest {
    role: OrganizationRole,
}

type MembershipRow = (
    Uuid,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    String,
    DateTime<Utc>,
);

fn membership_view(row: MembershipRow) -> Result<MembershipView, AuthError> {
    let role = OrganizationRole::parse(&row.4)
        .ok_or_else(|| AuthError::internal(format!("unexpected role '{}'", row.4)))?;
    Ok(MembershipView {
        user_id: row.0,
        organization_member_id: row.1,
        email: row.2,
        display_name: row.3,
        role,
        created_at: row.5,
    })
}

async fn fetch_membership_view(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
    user_id: Uuid,
) -> Result<Option<MembershipView>, AuthError> {
    let row: Option<MembershipRow> = sqlx::query_as(
        "SELECT m.user_id, p.organization_member_id, p.email, p.display_name, m.role, m.created_at \
         FROM organization_memberships m \
         LEFT JOIN organization_user_profiles p \
           ON p.organization_id = m.organization_id AND p.user_id = m.user_id \
         WHERE m.organization_id = $1::UUID AND m.user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_id)
    .fetch_optional(connection)
    .await?;
    row.map(membership_view).transpose()
}

async fn lock_organization_owners(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
) -> Result<(), AuthError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('organization_owner:' || $1::TEXT))")
        .bind(organization_id.as_uuid())
        .execute(connection)
        .await?;
    Ok(())
}

async fn organization_owner_count(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
) -> Result<i64, AuthError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_memberships \
         WHERE organization_id = $1::UUID AND role = 'organization_owner'",
    )
    .bind(organization_id.as_uuid())
    .fetch_one(connection)
    .await?;
    Ok(count)
}

async fn list_organization_memberships(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    require_membership_reader(&ctx)?;
    let rows: Vec<MembershipRow> = sqlx::query_as(
        "SELECT m.user_id, p.organization_member_id, p.email, p.display_name, m.role, m.created_at \
         FROM organization_memberships m \
         LEFT JOIN organization_user_profiles p \
           ON p.organization_id = m.organization_id AND p.user_id = m.user_id \
         WHERE m.organization_id = $1::UUID \
         ORDER BY m.user_id",
    )
    .bind(organization_id.as_uuid())
    .fetch_all(tx.connection())
    .await?;
    tx.rollback().await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(membership_view(row)?);
    }
    Ok((StatusCode::OK, Json(MembershipListResponse { items })).into_response())
}

async fn create_organization_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let request: CreateMembershipRequest = parse_json(&body)?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "POST",
        &format!("/v1/organizations/{organization_uuid}/memberships"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    let existing_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .fetch_optional(tx.connection())
    .await?;
    if let Some(existing_role) = existing_role {
        let _ = existing_role;
        return Err(AuthError::conflict(
            "MEMBERSHIP_ALREADY_EXISTS",
            "the user is already a member of this organization",
        ));
    }
    ctx.require_can_manage_membership_role(None, request.role)?;
    if request.role == OrganizationRole::Auditor && !request.project_roles.is_empty() {
        return Err(AuthError::validation(
            "auditor role cannot hold project roles",
        ));
    }
    let profile_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_user_profiles \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND NOT is_erased)",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .fetch_one(tx.connection())
    .await?;
    if !profile_exists {
        let email = request
            .email
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AuthError::validation("email is required for a new profile"))?;
        let display_name = request
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AuthError::validation("display_name is required for a new profile"))?;
        let member_id = Uuid::now_v7();
        let salt = random_bytes(32)?;
        sqlx::query(
            "INSERT INTO organization_user_profiles \
             (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
             VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6)",
        )
        .bind(organization_id.as_uuid())
        .bind(request.user_id)
        .bind(member_id)
        .bind(email)
        .bind(display_name)
        .bind(&salt)
        .execute(tx.connection())
        .await
        .map_err(map_db_error)?;
    }
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1::UUID, $2::UUID, $3)",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .bind(request.role.as_str())
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    for assignment in &request.project_roles {
        sqlx::query(
            "INSERT INTO organization_membership_projects \
             (organization_id, user_id, project_id, project_role) \
             VALUES ($1::UUID, $2::UUID, $3::UUID, $4)",
        )
        .bind(organization_id.as_uuid())
        .bind(request.user_id)
        .bind(assignment.project_id)
        .bind(assignment.project_role.as_str())
        .execute(tx.connection())
        .await
        .map_err(map_db_error)?;
    }
    let view = fetch_membership_view(tx.connection(), organization_id, request.user_id)
        .await?
        .ok_or_else(|| AuthError::internal("created membership disappeared"))?;
    let reply = HttpReply {
        status: 201,
        body: serde_json::to_value(view)?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

async fn update_organization_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path((organization_uuid, user_uuid)): Path<(Uuid, Uuid)>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let request: UpdateMembershipRequest = parse_json(&body)?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "PATCH",
        &format!("/v1/organizations/{organization_uuid}/memberships/{user_uuid}"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    lock_organization_owners(tx.connection(), organization_id).await?;
    let existing_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .fetch_optional(tx.connection())
    .await?;
    let Some(existing_role) = existing_role.as_deref().and_then(OrganizationRole::parse) else {
        return Err(AuthError::not_found("membership not found"));
    };
    ctx.require_can_manage_membership_role(Some(existing_role), request.role)?;
    if existing_role.is_owner() && !request.role.is_owner() {
        let owners = organization_owner_count(tx.connection(), organization_id).await?;
        if owners <= 1 {
            return Err(AuthError::conflict(
                "LAST_ORGANIZATION_OWNER",
                "the last organization_owner cannot be demoted",
            ));
        }
    }
    sqlx::query(
        "UPDATE organization_memberships SET role = $3 \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .bind(request.role.as_str())
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    let view = fetch_membership_view(tx.connection(), organization_id, user_uuid)
        .await?
        .ok_or_else(|| AuthError::internal("updated membership disappeared"))?;
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(view)?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

async fn delete_organization_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path((organization_uuid, user_uuid)): Path<(Uuid, Uuid)>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &format!("/v1/organizations/{organization_uuid}/memberships/{user_uuid}"),
        &headers,
        b"",
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    lock_organization_owners(tx.connection(), organization_id).await?;
    let existing_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .fetch_optional(tx.connection())
    .await?;
    let Some(existing_role) = existing_role.as_deref().and_then(OrganizationRole::parse) else {
        return Err(AuthError::not_found("membership not found"));
    };
    ctx.require_can_manage_membership_role(Some(existing_role), existing_role)?;
    if existing_role.is_owner() {
        let owners = organization_owner_count(tx.connection(), organization_id).await?;
        if owners <= 1 {
            return Err(AuthError::conflict(
                "LAST_ORGANIZATION_OWNER",
                "the last organization_owner cannot be removed",
            ));
        }
    }
    sqlx::query(
        "DELETE FROM organization_memberships WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    let reply = HttpReply {
        status: 204,
        body: Value::Null,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

#[derive(Debug, Serialize)]
struct ProjectMembershipView {
    project_id: Uuid,
    user_id: Uuid,
    project_role: ProjectRole,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct ProjectMembershipListResponse {
    items: Vec<ProjectMembershipView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertProjectMembershipRequest {
    user_id: Uuid,
    project_role: ProjectRole,
}

async fn list_project_memberships(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let Some((organization_id, _)) = resolve_project_organization(
        &service.pools,
        &service.signer,
        identity.user_id,
        project_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_can_read_project(project_id)?;
    let rows: Vec<(Uuid, Uuid, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT project_id, user_id, project_role, created_at \
         FROM organization_membership_projects \
         WHERE organization_id = $1::UUID AND project_id = $2::UUID \
         ORDER BY user_id",
    )
    .bind(organization_id.as_uuid())
    .bind(project_id)
    .fetch_all(tx.connection())
    .await?;
    tx.rollback().await?;
    let mut items = Vec::with_capacity(rows.len());
    for (project, user, role, created_at) in rows {
        let project_role = ProjectRole::parse(&role)
            .ok_or_else(|| AuthError::internal(format!("unexpected project role '{role}'")))?;
        items.push(ProjectMembershipView {
            project_id: project,
            user_id: user,
            project_role,
            created_at,
        });
    }
    Ok((
        StatusCode::OK,
        Json(ProjectMembershipListResponse { items }),
    )
        .into_response())
}

async fn create_project_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, _)) = resolve_project_organization(
        &service.pools,
        &service.signer,
        identity.user_id,
        project_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    let request: UpsertProjectMembershipRequest = parse_json(&body)?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "POST",
        &format!("/v1/projects/{project_id}/memberships"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_can_manage_project(project_id)?;
    let membership_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .fetch_optional(tx.connection())
    .await?;
    if membership_role.is_none() {
        return Err(AuthError::validation(
            "target user is not a member of this organization",
        ));
    }
    let existing: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT created_at FROM organization_membership_projects \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .bind(project_id)
    .fetch_optional(tx.connection())
    .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1::UUID, $2::UUID, $3::UUID, $4) \
         ON CONFLICT (organization_id, user_id, project_id) \
         DO UPDATE SET project_role = EXCLUDED.project_role",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .bind(project_id)
    .bind(request.project_role.as_str())
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM organization_membership_projects \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .bind(project_id)
    .fetch_one(tx.connection())
    .await?;
    let reply = HttpReply {
        status: if existing.is_some() { 200 } else { 201 },
        body: serde_json::to_value(ProjectMembershipView {
            project_id,
            user_id: request.user_id,
            project_role: request.project_role,
            created_at,
        })?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

async fn update_project_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path((project_id, user_uuid)): Path<(Uuid, Uuid)>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, _)) = resolve_project_organization(
        &service.pools,
        &service.signer,
        identity.user_id,
        project_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    let request: UpsertProjectMembershipRequest = parse_json(&body)?;
    if request.user_id != user_uuid {
        return Err(AuthError::validation(
            "request user_id must match the path user_id",
        ));
    }
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "PATCH",
        &format!("/v1/projects/{project_id}/memberships/{user_uuid}"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_can_manage_project(project_id)?;
    let updated = sqlx::query(
        "UPDATE organization_membership_projects SET project_role = $4 \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .bind(project_id)
    .bind(request.project_role.as_str())
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    if updated.rows_affected() == 0 {
        return Err(AuthError::not_found("project membership not found"));
    }
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM organization_membership_projects \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .bind(project_id)
    .fetch_one(tx.connection())
    .await?;
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(ProjectMembershipView {
            project_id,
            user_id: user_uuid,
            project_role: request.project_role,
            created_at,
        })?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

async fn delete_project_membership(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path((project_id, user_uuid)): Path<(Uuid, Uuid)>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, _)) = resolve_project_organization(
        &service.pools,
        &service.signer,
        identity.user_id,
        project_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &format!("/v1/projects/{project_id}/memberships/{user_uuid}"),
        &headers,
        b"",
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_can_manage_project(project_id)?;
    let deleted = sqlx::query(
        "DELETE FROM organization_membership_projects \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(user_uuid)
    .bind(project_id)
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    if deleted.rows_affected() == 0 {
        return Err(AuthError::not_found("project membership not found"));
    }
    let reply = HttpReply {
        status: 204,
        body: Value::Null,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

#[derive(Debug, Default, Deserialize)]
struct ProfileQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
struct ProfileView {
    organization_id: Uuid,
    user_id: Uuid,
    organization_member_id: Uuid,
    email: String,
    display_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

async fn resolve_profile_organization(
    service: &IamService,
    user_id: UserId,
    requested: Option<Uuid>,
) -> Result<OrganizationId, AuthError> {
    if let Some(uuid) = requested {
        return parse_organization_id(uuid);
    }
    let organizations = list_user_organizations(&service.pools, &service.signer, user_id).await?;
    match organizations.as_slice() {
        [only] => Ok(only.organization_id),
        [] => Err(AuthError::forbidden(
            "NOT_ORGANIZATION_MEMBER",
            "the authenticated user has no organization memberships",
        )),
        _ => Err(AuthError::validation(
            "organization_id is required when the user belongs to multiple organizations",
        )),
    }
}

async fn get_my_profile(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organization_id =
        resolve_profile_organization(&service, identity.user_id, query.organization_id).await?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let _ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT organization_member_id, email, display_name FROM organization_user_profiles \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND NOT is_erased",
    )
    .bind(organization_id.as_uuid())
    .bind(identity.user_id.as_uuid())
    .fetch_optional(tx.connection())
    .await?;
    tx.rollback().await?;
    let Some((organization_member_id, email, display_name)) = row else {
        return Err(AuthError::not_found("profile not found"));
    };
    Ok((
        StatusCode::OK,
        Json(ProfileView {
            organization_id: organization_id.as_uuid(),
            user_id: identity.user_id.as_uuid(),
            organization_member_id,
            email,
            display_name,
        }),
    )
        .into_response())
}

async fn update_my_profile(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateProfileRequest = parse_json(&body)?;
    let organization_id = resolve_profile_organization(
        &service,
        identity.user_id,
        query.organization_id.or(request.organization_id),
    )
    .await?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "PATCH",
        "/v1/me/profile",
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_not_auditor()?;
    if request.display_name.is_none() && request.email.is_none() {
        return Err(AuthError::validation(
            "at least one of display_name or email is required",
        ));
    }
    if let Some(display_name) = request.display_name.as_deref()
        && (display_name.trim().is_empty() || display_name.chars().count() > 200)
    {
        return Err(AuthError::validation(
            "display_name must be 1..200 characters",
        ));
    }
    if let Some(email) = request.email.as_deref() {
        let email = email.trim();
        if email.is_empty() || email.chars().count() > 320 || !email.contains('@') {
            return Err(AuthError::validation("email is not a valid address"));
        }
    }
    let row: (Uuid, String, String) = sqlx::query_as(
        "UPDATE organization_user_profiles \
         SET display_name = COALESCE($3, display_name), email = COALESCE($4, email) \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND NOT is_erased \
         RETURNING organization_member_id, email, display_name",
    )
    .bind(organization_id.as_uuid())
    .bind(identity.user_id.as_uuid())
    .bind(request.display_name.as_deref().map(str::trim))
    .bind(request.email.as_deref().map(str::trim))
    .fetch_one(tx.connection())
    .await
    .map_err(map_db_error)?;
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(ProfileView {
            organization_id: organization_id.as_uuid(),
            user_id: identity.user_id.as_uuid(),
            organization_member_id: row.0,
            email: row.1,
            display_name: row.2,
        })?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAgentGrantRequest {
    agent_id: Uuid,
    project_ids: Vec<Uuid>,
    allowed_scopes: Vec<String>,
    #[serde(default)]
    allowed_secret_ids: Vec<Uuid>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
struct AgentGrantView {
    id: Uuid,
    organization_id: Uuid,
    agent_id: Uuid,
    project_ids: Vec<Uuid>,
    allowed_scopes: Vec<String>,
    allowed_secret_ids: Vec<Uuid>,
    granted_by_user_id: Uuid,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct AgentGrantListResponse {
    items: Vec<AgentGrantView>,
}

#[derive(Debug, Default, Deserialize)]
struct AgentGrantQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

type AgentGrantRow = (
    Uuid,
    Uuid,
    Vec<Uuid>,
    Vec<String>,
    Vec<Uuid>,
    Uuid,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
    Uuid,
);

fn agent_grant_view(row: AgentGrantRow) -> AgentGrantView {
    AgentGrantView {
        id: row.0,
        organization_id: row.9,
        agent_id: row.1,
        project_ids: row.2,
        allowed_scopes: row.3,
        allowed_secret_ids: row.4,
        granted_by_user_id: row.5,
        expires_at: row.6,
        revoked_at: row.7,
        created_at: row.8,
    }
}

async fn resolve_projects_organization(
    service: &IamService,
    user_id: UserId,
    project_ids: &[Uuid],
) -> Result<OrganizationId, AuthError> {
    let mut resolved: Option<OrganizationId> = None;
    for project_id in project_ids {
        let Some((organization_id, _)) =
            resolve_project_organization(&service.pools, &service.signer, user_id, *project_id)
                .await?
        else {
            return Err(AuthError::not_found("project not found"));
        };
        if let Some(previous) = resolved
            && previous != organization_id
        {
            return Err(AuthError::validation(
                "all project_ids of an agent grant must belong to one organization",
            ));
        }
        resolved = Some(organization_id);
    }
    resolved.ok_or_else(|| AuthError::validation("project_ids must not be empty"))
}

async fn create_agent_grant(
    State(service): State<IamService>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateAgentGrantRequest = parse_json(&body)?;
    if request.project_ids.is_empty() {
        return Err(AuthError::validation("project_ids must not be empty"));
    }
    if request.allowed_scopes.is_empty()
        || request
            .allowed_scopes
            .iter()
            .any(|scope| scope.trim().is_empty() || scope.len() > 128)
    {
        return Err(AuthError::validation(
            "allowed_scopes must contain 1..128 byte non-empty scopes",
        ));
    }
    if request.expires_at.is_some_and(|value| value <= Utc::now()) {
        return Err(AuthError::validation("expires_at must be in the future"));
    }
    let organization_id =
        resolve_projects_organization(&service, identity.user_id, &request.project_ids).await?;
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "POST",
        "/v1/agent-grants",
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    for project_id in &request.project_ids {
        ctx.require_can_manage_project(*project_id)?;
    }
    for secret_id in &request.allowed_secret_ids {
        let secret_project: Option<Option<Uuid>> = sqlx::query_scalar(
            "SELECT project_id FROM secrets \
             WHERE organization_id = $1::UUID AND id = $2::UUID",
        )
        .bind(organization_id.as_uuid())
        .bind(secret_id)
        .fetch_optional(tx.connection())
        .await?;
        let Some(secret_project) = secret_project else {
            return Err(AuthError::validation(
                "allowed_secret_ids contains an unknown secret",
            ));
        };
        let Some(secret_project) = secret_project else {
            return Err(AuthError::forbidden(
                "SECRET_OUT_OF_GRANT_SCOPE",
                "organization-level secrets cannot be granted by this endpoint",
            ));
        };
        if !request.project_ids.contains(&secret_project) {
            return Err(AuthError::forbidden(
                "SECRET_OUT_OF_GRANT_SCOPE",
                "an allowed secret must belong to one of the grant's projects",
            ));
        }
    }
    let grant_id = Uuid::now_v7();
    let row: AgentGrantRow = sqlx::query_as(
        "INSERT INTO agent_grants \
         (id, organization_id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, \
          granted_by_user_id, expires_at) \
         VALUES ($1::UUID, $2::UUID, $3::UUID, $4::UUID[], $5::TEXT[], $6::UUID[], $7::UUID, $8) \
         RETURNING id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, \
                   granted_by_user_id, expires_at, revoked_at, created_at, \
                   organization_id",
    )
    .bind(grant_id)
    .bind(organization_id.as_uuid())
    .bind(request.agent_id)
    .bind(&request.project_ids)
    .bind(&request.allowed_scopes)
    .bind(&request.allowed_secret_ids)
    .bind(identity.user_id.as_uuid())
    .bind(request.expires_at)
    .fetch_one(tx.connection())
    .await
    .map_err(map_db_error)?;
    let view = agent_grant_view(row);
    let reply = HttpReply {
        status: 201,
        body: serde_json::to_value(view)?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

async fn query_agent_grants_for_context(
    connection: &mut PgConnection,
    ctx: &AuthContext,
) -> Result<Vec<AgentGrantView>, AuthError> {
    if ctx.organization_role == OrganizationRole::Auditor
        || ctx.organization_role.is_admin_or_owner()
    {
        let rows: Vec<AgentGrantRow> = sqlx::query_as(
            "SELECT id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, \
                    granted_by_user_id, expires_at, revoked_at, created_at, organization_id \
             FROM agent_grants WHERE organization_id = $1::UUID AND revoked_at IS NULL \
             ORDER BY created_at, id",
        )
        .bind(ctx.organization_id.as_uuid())
        .fetch_all(connection)
        .await?;
        return Ok(rows.into_iter().map(agent_grant_view).collect());
    }
    let admin_projects: Vec<Uuid> = ctx
        .project_roles
        .iter()
        .filter_map(|(project_id, role)| {
            (*role == ProjectRole::ProjectAdmin).then_some(*project_id)
        })
        .collect();
    if admin_projects.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<AgentGrantRow> = sqlx::query_as(
        "SELECT id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, \
                granted_by_user_id, expires_at, revoked_at, created_at, organization_id \
         FROM agent_grants \
         WHERE organization_id = $1::UUID AND revoked_at IS NULL AND project_ids && $2::UUID[] \
         ORDER BY created_at, id",
    )
    .bind(ctx.organization_id.as_uuid())
    .bind(&admin_projects)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().map(agent_grant_view).collect())
}

async fn list_agent_grants(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<AgentGrantQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organizations: Vec<OrganizationId> = if let Some(organization_uuid) = query.organization_id
    {
        vec![parse_organization_id(organization_uuid)?]
    } else {
        list_user_organizations(&service.pools, &service.signer, identity.user_id)
            .await?
            .into_iter()
            .map(|entry| entry.organization_id)
            .collect()
    };
    let mut items = Vec::new();
    for organization_id in organizations {
        let mut tx = service
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await?;
        let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
        let grants = query_agent_grants_for_context(tx.connection(), &ctx).await?;
        tx.rollback().await?;
        items.extend(grants);
    }
    Ok((StatusCode::OK, Json(AgentGrantListResponse { items })).into_response())
}

async fn find_agent_grant_organization(
    service: &IamService,
    user_id: UserId,
    grant_id: Uuid,
) -> Result<Option<OrganizationId>, AuthError> {
    for entry in list_user_organizations(&service.pools, &service.signer, user_id).await? {
        let mut tx = service
            .pools
            .begin_tenant_tx(
                entry.organization_id,
                TenantPrincipal::InteractiveUser(user_id),
                &service.signer,
            )
            .await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agent_grants WHERE id = $1::UUID)")
                .bind(grant_id)
                .fetch_one(tx.connection())
                .await?;
        tx.rollback().await?;
        if exists {
            return Ok(Some(entry.organization_id));
        }
    }
    Ok(None)
}

async fn delete_agent_grant(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(grant_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some(organization_id) =
        find_agent_grant_organization(&service, identity.user_id, grant_id).await?
    else {
        return Err(AuthError::not_found("agent grant not found"));
    };
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &format!("/v1/agent-grants/{grant_id}"),
        &headers,
        b"",
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_not_auditor()?;
    let project_ids: Option<Vec<Uuid>> = sqlx::query_scalar(
        "SELECT project_ids FROM agent_grants \
         WHERE organization_id = $1::UUID AND id = $2::UUID FOR UPDATE",
    )
    .bind(organization_id.as_uuid())
    .bind(grant_id)
    .fetch_optional(tx.connection())
    .await?;
    let Some(project_ids) = project_ids else {
        return Err(AuthError::not_found("agent grant not found"));
    };
    for project_id in project_ids {
        ctx.require_can_manage_project(project_id)?;
    }
    sqlx::query(
        "UPDATE agent_grants SET revoked_at = COALESCE(revoked_at, now()) \
         WHERE organization_id = $1::UUID AND id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(grant_id)
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    let reply = HttpReply {
        status: 204,
        body: Value::Null,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInvitationRequest {
    invited_email: String,
    role: OrganizationRole,
    #[serde(default)]
    initial_project_roles_json: Option<Value>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
struct InvitationCreatedView {
    id: Uuid,
    organization_id: Uuid,
    invited_email: String,
    role: OrganizationRole,
    initial_project_roles_json: Value,
    token: String,
    expires_at: DateTime<Utc>,
}

fn validate_initial_project_roles(
    role: OrganizationRole,
    value: Option<Value>,
) -> Result<Value, AuthError> {
    let value = value.unwrap_or_else(|| json!([]));
    let entries = value
        .as_array()
        .ok_or_else(|| AuthError::validation("initial_project_roles_json must be an array"))?;
    if role == OrganizationRole::Auditor && !entries.is_empty() {
        return Err(AuthError::validation(
            "auditor role cannot be invited with project roles",
        ));
    }
    for entry in entries {
        let project_id = entry
            .get("project_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| {
                AuthError::validation("initial_project_roles_json contains an invalid project_id")
            })?;
        let _ = project_id;
        let project_role = entry
            .get("project_role")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AuthError::validation("initial_project_roles_json contains an invalid project_role")
            })?;
        if ProjectRole::parse(project_role).is_none() {
            return Err(AuthError::validation(
                "initial_project_roles_json contains an invalid project_role",
            ));
        }
    }
    Ok(value)
}

pub(crate) async fn create_invitation(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_id(organization_uuid)?;
    let request: CreateInvitationRequest = parse_json(&body)?;
    let email = request.invited_email.trim().to_ascii_lowercase();
    if email.is_empty() || email.chars().count() > 320 || !email.contains('@') {
        return Err(AuthError::validation(
            "invited_email is not a valid address",
        ));
    }
    let initial_project_roles =
        validate_initial_project_roles(request.role, request.initial_project_roles_json)?;
    let expires_at = request
        .expires_at
        .unwrap_or_else(|| Utc::now() + chrono::Duration::days(7));
    if expires_at <= Utc::now() {
        return Err(AuthError::validation("expires_at must be in the future"));
    }
    let (mut tx, pending) = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "POST",
        &format!("/v1/organizations/{organization_uuid}/invitations"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => (tx, pending),
    };
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_can_invite(request.role)?;
    let token = random_hex_token()?;
    let token_sha256 = sha256_hex(token.as_bytes());
    let invitation_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organization_invitations \
         (id, organization_id, invited_email, role, initial_project_roles_json, \
          token_sha256, invited_by_user_id, expires_at) \
         VALUES ($1::UUID, $2::UUID, $3, $4, $5::JSONB, $6, $7::UUID, $8)",
    )
    .bind(invitation_id)
    .bind(organization_id.as_uuid())
    .bind(&email)
    .bind(request.role.as_str())
    .bind(&initial_project_roles)
    .bind(&token_sha256)
    .bind(identity.user_id.as_uuid())
    .bind(expires_at)
    .execute(tx.connection())
    .await
    .map_err(map_db_error)?;
    let reply = HttpReply {
        status: 201,
        body: serde_json::to_value(InvitationCreatedView {
            id: invitation_id,
            organization_id: organization_id.as_uuid(),
            invited_email: email,
            role: request.role,
            initial_project_roles_json: initial_project_roles,
            token,
            expires_at,
        })?,
    };
    finish_tenant_pg_idempotency(&mut tx, &pending, &reply).await?;
    tx.commit().await?;
    Ok(reply_response(IdempotentOutcome::Executed(reply)))
}

fn header_u64_to_i64(headers: &HeaderMap, name: &str) -> Result<Option<i64>, AuthError> {
    let Some(value) = headers.get(name) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::validation(format!("{name} must be valid ASCII")))?;
    let parsed = value
        .trim()
        .parse::<i64>()
        .map_err(|_| AuthError::validation(format!("{name} must be an integer")))?;
    Ok(Some(parsed))
}

fn allow_stale_read(headers: &HeaderMap) -> bool {
    headers
        .get(X_ALLOW_STALE_READ_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

fn parse_path_uuid(path: &str, prefix: &str) -> Option<Uuid> {
    let remainder = path.strip_prefix(prefix)?;
    let segment = remainder.split('/').next()?;
    Uuid::parse_str(segment).ok()
}

async fn resolve_middleware_organization(
    service: &IamService,
    user_id: UserId,
    path: &str,
    query: Option<&str>,
) -> Result<Option<OrganizationId>, AuthError> {
    if let Some(uuid) = parse_path_uuid(path, "/v1/organizations/") {
        return Ok(Some(parse_organization_id(uuid)?));
    }
    if let Some(uuid) = parse_path_uuid(path, "/v1/projects/") {
        if let Some((organization_id, _)) =
            resolve_project_organization(&service.pools, &service.signer, user_id, uuid).await?
        {
            return Ok(Some(organization_id));
        }
        return Ok(crate::domain::http::find_record_organization(
            service, user_id, "projects", uuid,
        )
        .await?
        .map(|(organization_id, _)| organization_id));
    }
    if let Some(uuid) = parse_path_uuid(path, "/v1/runs/") {
        if let Some((organization_id, _)) =
            resolve_run_organization(&service.pools, &service.signer, user_id, uuid).await?
        {
            return Ok(Some(organization_id));
        }
        return Ok(
            crate::domain::http::find_record_organization(service, user_id, "runs", uuid)
                .await?
                .map(|(organization_id, _)| organization_id),
        );
    }
    for (prefix, table) in [
        ("/v1/tasks/", "tasks"),
        ("/v1/teams/", "teams"),
        ("/v1/agents/", "agents"),
    ] {
        if let Some(uuid) = parse_path_uuid(path, prefix) {
            return Ok(crate::domain::http::find_record_organization(
                service, user_id, table, uuid,
            )
            .await?
            .map(|(organization_id, _)| organization_id));
        }
    }
    if let Some(query) = query {
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("organization_id=")
                && let Ok(uuid) = Uuid::parse_str(value)
            {
                return Ok(Some(parse_organization_id(uuid)?));
            }
        }
    }
    Ok(None)
}

pub(crate) async fn min_tx_id_middleware(
    State(service): State<IamService>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers().clone();
    let path = request.uri().path().to_string();
    let query = request.uri().query().map(str::to_string);
    let Some(min_tx_id) = (match header_u64_to_i64(&headers, X_MIN_TX_ID_HEADER) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    }) else {
        return next.run(request).await;
    };
    if min_tx_id < 0 {
        return AuthError::validation("X-Min-Tx-Id must be non-negative").into_response();
    }
    let identity = match service.auth.authenticate_any(&headers).await {
        Ok(identity) => identity,
        Err(error) => return error.into_response(),
    };
    let organization_id =
        match resolve_middleware_organization(&service, identity.user_id, &path, query.as_deref())
            .await
        {
            Ok(Some(organization_id)) => organization_id,
            Ok(None) => return next.run(request).await,
            Err(error) => return error.into_response(),
        };
    let allow_stale = allow_stale_read(&headers);
    let outcome = match service
        .watermark_gate
        .check_read(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            min_tx_id,
            allow_stale,
            service.stale_read_timeout,
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return AuthError::unavailable(error.to_string()).into_response();
        }
    };
    match outcome {
        StaleReadOutcome::Fresh { watermark_tx_id } => {
            let mut response = next.run(request).await;
            response.headers_mut().insert(
                HeaderName::from_static("x-watermark-tx-id"),
                HeaderValue::from_str(&watermark_tx_id.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
            response
        }
        StaleReadOutcome::StaleAllowed { watermark_tx_id } => {
            let mut response = next.run(request).await;
            response.headers_mut().insert(
                HeaderName::from_static("x-stale-read"),
                HeaderValue::from_static("true"),
            );
            response.headers_mut().insert(
                HeaderName::from_static("x-watermark-tx-id"),
                HeaderValue::from_str(&watermark_tx_id.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
            response
        }
        StaleReadOutcome::StaleTimeout { watermark_tx_id } => {
            let error = AuthError::new(
                STALE_READ_TIMEOUT_HTTP_STATUS,
                "STALE_READ_TIMEOUT",
                "projection watermark did not reach X-Min-Tx-Id within the configured timeout",
            );
            let mut response = error.into_response();
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(crate::stale_read::STALE_READ_RETRY_AFTER_SECONDS),
            );
            response.headers_mut().insert(
                HeaderName::from_static("x-watermark-tx-id"),
                HeaderValue::from_str(&watermark_tx_id.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
            response
        }
    }
}

// Keep the header constants exported for contract tests.
pub const fn header_names() -> [&'static str; 4] {
    [
        IDEMPOTENCY_KEY_HEADER,
        X_TX_ID_HEADER,
        X_MIN_TX_ID_HEADER,
        X_ALLOW_STALE_READ_HEADER,
    ]
}
