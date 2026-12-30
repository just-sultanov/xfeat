//! Worker node registry REST surface: one-time join tokens and the
//! `worker_nodes` registry (`XF-22`).

use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use getrandom::fill as fill_random;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use xfeat_core::WorkerNodeScope;

use super::{map_policy_error, parse_json_body, parse_organization_uuid};
use crate::auth::AuthError;
use crate::auth_context::{AuthContext, list_user_organizations};
use crate::iam::IamService;
use crate::worker::ca::sha256_hex;

const DEFAULT_JOIN_TOKEN_TTL_SECONDS: i64 = 15 * 60;
const MAX_JOIN_TOKEN_TTL_SECONDS: i64 = 15 * 60;
const NODE_COLUMNS: &str = "id, organization_id, name, scope, project_id, owner_user_id, \
    attestation_status, status, os, arch, supported_isolation_tiers, sandbox_runtimes, \
    installed_agent_runtimes, labels, max_concurrency, cert_fingerprint, last_heartbeat_at";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateNodeJoinTokenRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    scope: String,
    #[serde(default)]
    project_id: Option<Uuid>,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct NodeJoinTokenResponse {
    id: Uuid,
    token: String,
    organization_id: Uuid,
    scope: String,
    project_id: Option<Uuid>,
    owner_user_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct WorkerNodeView {
    id: Uuid,
    organization_id: Uuid,
    name: String,
    scope: String,
    project_id: Option<Uuid>,
    owner_user_id: Option<Uuid>,
    attestation_status: String,
    status: String,
    os: String,
    arch: String,
    supported_isolation_tiers: Vec<String>,
    sandbox_runtimes: Vec<String>,
    installed_agent_runtimes: Vec<String>,
    labels: Value,
    max_concurrency: i32,
    cert_fingerprint: String,
    last_heartbeat_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct WorkerNodeListResponse {
    items: Vec<WorkerNodeView>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct WorkerNodesQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateNodeRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    scope: Option<Value>,
    #[serde(default)]
    project_id: Option<Value>,
    #[serde(default)]
    owner_user_id: Option<Value>,
    #[serde(default)]
    attestation_status: Option<Value>,
    #[serde(default)]
    supported_isolation_tiers: Option<Value>,
    #[serde(default)]
    sandbox_runtimes: Option<Value>,
    #[serde(default)]
    installed_agent_runtimes: Option<Value>,
    #[serde(default)]
    max_concurrency: Option<Value>,
    #[serde(default)]
    labels: Option<Value>,
}

impl UpdateNodeRequest {
    fn has_immutable_field(&self) -> Option<&'static str> {
        [
            ("scope", self.scope.is_some()),
            ("project_id", self.project_id.is_some()),
            ("owner_user_id", self.owner_user_id.is_some()),
            ("attestation_status", self.attestation_status.is_some()),
            (
                "supported_isolation_tiers",
                self.supported_isolation_tiers.is_some(),
            ),
            ("sandbox_runtimes", self.sandbox_runtimes.is_some()),
            (
                "installed_agent_runtimes",
                self.installed_agent_runtimes.is_some(),
            ),
            ("max_concurrency", self.max_concurrency.is_some()),
            ("labels", self.labels.is_some()),
        ]
        .into_iter()
        .find_map(|(field, present)| present.then_some(field))
    }
}

fn validate_node_update(request: &UpdateNodeRequest) -> Result<(), AuthError> {
    if let Some(field) = request.has_immutable_field() {
        return Err(AuthError::new(
            422,
            "IMMUTABLE_NODE_FIELD",
            format!("HeartbeatNode/PATCH cannot modify immutable node field {field}"),
        ));
    }
    if let Some(status) = request.status.as_deref()
        && !matches!(status, "online" | "draining" | "offline")
    {
        return Err(AuthError::new(
            422,
            "IMMUTABLE_NODE_FIELD",
            "status may only be changed to online, draining or offline; use DELETE to revoke",
        ));
    }
    if let Some(name) = request.name.as_deref()
        && (name.trim().is_empty() || name.chars().count() > 200)
    {
        return Err(AuthError::validation("name must be 1..=200 characters"));
    }
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
struct NodeDbRow {
    id: Uuid,
    organization_id: Uuid,
    name: String,
    scope: String,
    project_id: Option<Uuid>,
    owner_user_id: Option<Uuid>,
    attestation_status: String,
    status: String,
    os: String,
    arch: String,
    supported_isolation_tiers: Vec<String>,
    sandbox_runtimes: Vec<String>,
    installed_agent_runtimes: Vec<String>,
    labels: Value,
    max_concurrency: i32,
    cert_fingerprint: String,
    last_heartbeat_at: DateTime<Utc>,
}

impl From<NodeDbRow> for WorkerNodeView {
    fn from(row: NodeDbRow) -> Self {
        Self {
            id: row.id,
            organization_id: row.organization_id,
            name: row.name,
            scope: row.scope,
            project_id: row.project_id,
            owner_user_id: row.owner_user_id,
            attestation_status: row.attestation_status,
            status: row.status,
            os: row.os,
            arch: row.arch,
            supported_isolation_tiers: row.supported_isolation_tiers,
            sandbox_runtimes: row.sandbox_runtimes,
            installed_agent_runtimes: row.installed_agent_runtimes,
            labels: row.labels,
            max_concurrency: row.max_concurrency,
            cert_fingerprint: row.cert_fingerprint,
            last_heartbeat_at: row.last_heartbeat_at,
        }
    }
}

fn require_non_auditor(ctx: &AuthContext) -> Result<(), AuthError> {
    if ctx.organization_role.is_read_only() {
        return Err(AuthError::forbidden(
            "NODE_BOARD_FORBIDDEN",
            "auditors cannot manage worker nodes",
        ));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct JoinTokenGrant {
    project_id: Option<Uuid>,
    owner_user_id: Option<Uuid>,
}

fn authorize_join_token_request(
    ctx: &AuthContext,
    scope: WorkerNodeScope,
    project_id: Option<Uuid>,
) -> Result<JoinTokenGrant, AuthError> {
    require_non_auditor(ctx)?;
    match scope {
        WorkerNodeScope::SharedOrganization => {
            if project_id.is_some() {
                return Err(AuthError::validation(
                    "project_id must be omitted for shared_organization join tokens",
                ));
            }
            if !ctx.organization_role.is_admin_or_owner() {
                return Err(AuthError::forbidden(
                    "NODE_JOIN_TOKEN_FORBIDDEN",
                    "organization_admin+ is required for shared_organization join tokens",
                ));
            }
            Ok(JoinTokenGrant {
                project_id: None,
                owner_user_id: None,
            })
        }
        WorkerNodeScope::ProjectDedicated => {
            let project_id = project_id.ok_or_else(|| {
                AuthError::validation("project_id is required for project_dedicated join tokens")
            })?;
            if !ctx.can_manage_project(project_id) {
                return Err(AuthError::forbidden(
                    "NODE_JOIN_TOKEN_FORBIDDEN",
                    "project_admin on the target project is required",
                ));
            }
            Ok(JoinTokenGrant {
                project_id: Some(project_id),
                owner_user_id: None,
            })
        }
        WorkerNodeScope::PersonalLocal => {
            if project_id.is_some() {
                return Err(AuthError::validation(
                    "project_id must be omitted for personal_local join tokens",
                ));
            }
            Ok(JoinTokenGrant {
                project_id: None,
                owner_user_id: Some(ctx.user_id.as_uuid()),
            })
        }
    }
}

async fn insert_join_token(
    service: &IamService,
    ctx: &AuthContext,
    scope: WorkerNodeScope,
    project_id: Option<Uuid>,
    owner_user_id: Option<Uuid>,
    expires_in_seconds: i64,
) -> Result<NodeJoinTokenResponse, AuthError> {
    let mut token_bytes = [0_u8; 32];
    fill_random(&mut token_bytes).map_err(|error| AuthError::internal(error.to_string()))?;
    let token = super::hex_encode(&token_bytes);
    let token_sha256 = sha256_hex(token.as_bytes());
    let token_id = Uuid::now_v7();
    let expires_at = Utc::now() + Duration::seconds(expires_in_seconds);
    let mut tx = service
        .pools
        .begin_tenant_tx(
            ctx.organization_id,
            xfeat_pg::TenantPrincipal::InteractiveUser(ctx.user_id),
            &service.signer,
        )
        .await?;
    sqlx::query(
        "INSERT INTO node_join_tokens \
         (id, organization_id, scope, project_id, owner_user_id, token_sha256, \
          created_by_user_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(token_id)
    .bind(ctx.organization_id.as_uuid())
    .bind(scope.as_str())
    .bind(project_id)
    .bind(owner_user_id)
    .bind(&token_sha256)
    .bind(ctx.user_id.as_uuid())
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(super::map_sql_error)?;
    tx.commit().await?;
    Ok(NodeJoinTokenResponse {
        id: token_id,
        token,
        organization_id: ctx.organization_id.as_uuid(),
        scope: scope.as_str().to_string(),
        project_id,
        owner_user_id,
        expires_at,
    })
}

pub(super) async fn create_node_join_token(
    State(service): State<IamService>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateNodeJoinTokenRequest = parse_json_body(&body)?;
    let organization_id =
        super::resolve_single_organization(&service, identity.user_id, request.organization_id)
            .await?;
    let ctx = super::load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let scope = WorkerNodeScope::parse(&request.scope).map_err(map_policy_error)?;
    let grant = authorize_join_token_request(&ctx, scope, request.project_id)?;
    let ttl = request
        .expires_in_seconds
        .unwrap_or(DEFAULT_JOIN_TOKEN_TTL_SECONDS);
    if !(1..=MAX_JOIN_TOKEN_TTL_SECONDS).contains(&ttl) {
        return Err(AuthError::validation(
            "expires_in_seconds must be between 1 and 900",
        ));
    }
    let response = insert_join_token(
        &service,
        &ctx,
        scope,
        grant.project_id,
        grant.owner_user_id,
        ttl,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(response)).into_response())
}

async fn fetch_nodes_for_organization(
    service: &IamService,
    ctx: &AuthContext,
) -> Result<Vec<WorkerNodeView>, AuthError> {
    let mut tx = service
        .pools
        .begin_tenant_tx(
            ctx.organization_id,
            xfeat_pg::TenantPrincipal::InteractiveUser(ctx.user_id),
            &service.signer,
        )
        .await?;
    let query = format!("SELECT {NODE_COLUMNS} FROM worker_nodes ORDER BY created_at DESC, id ASC");
    let rows: Vec<NodeDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .fetch_all(&mut *tx)
        .await
        .map_err(super::map_sql_error)?;
    tx.rollback().await?;
    let all = ctx.organization_role.is_admin_or_owner();
    let mut items = Vec::new();
    for row in rows {
        let visible =
            all || node_owned_or_managed_by(ctx, &row.scope, row.owner_user_id, row.project_id);
        if visible {
            items.push(row.into());
        }
    }
    Ok(items)
}

fn node_owned_or_managed_by(
    ctx: &AuthContext,
    scope: &str,
    owner_user_id: Option<Uuid>,
    project_id: Option<Uuid>,
) -> bool {
    match scope {
        "personal_local" => owner_user_id == Some(ctx.user_id.as_uuid()),
        "project_dedicated" => {
            project_id.is_some_and(|project_id| ctx.can_manage_project(project_id))
        }
        _ => false,
    }
}

pub(super) async fn list_nodes(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<WorkerNodesQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let mut items = Vec::new();
    if let Some(organization_uuid) = query.organization_id {
        let organization_id = parse_organization_uuid(organization_uuid)?;
        let ctx = super::load_context_snapshot(&service, identity.user_id, organization_id).await?;
        items.extend(fetch_nodes_for_organization(&service, &ctx).await?);
    } else {
        for entry in
            list_user_organizations(&service.pools, &service.signer, identity.user_id).await?
        {
            if let Ok(ctx) =
                super::load_context_snapshot(&service, identity.user_id, entry.organization_id)
                    .await
            {
                items.extend(fetch_nodes_for_organization(&service, &ctx).await?);
            }
        }
    }
    Ok((StatusCode::OK, Json(WorkerNodeListResponse { items })).into_response())
}

async fn find_node(
    service: &IamService,
    user_id: xfeat_core::UserId,
    node_id: Uuid,
) -> Result<Option<(AuthContext, NodeDbRow)>, AuthError> {
    for entry in list_user_organizations(&service.pools, &service.signer, user_id).await? {
        let Ok(ctx) = super::load_context_snapshot(service, user_id, entry.organization_id).await
        else {
            continue;
        };
        let mut tx = service
            .pools
            .begin_tenant_tx(
                ctx.organization_id,
                xfeat_pg::TenantPrincipal::InteractiveUser(user_id),
                &service.signer,
            )
            .await?;
        let query = format!("SELECT {NODE_COLUMNS} FROM worker_nodes WHERE id = $1");
        let row: Option<NodeDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(super::map_sql_error)?;
        tx.rollback().await?;
        if let Some(row) = row {
            return Ok(Some((ctx, row)));
        }
    }
    Ok(None)
}

fn authorize_node_management(ctx: &AuthContext, node: &NodeDbRow) -> Result<(), AuthError> {
    require_non_auditor(ctx)?;
    if ctx.organization_role.is_admin_or_owner() {
        return Ok(());
    }
    if node_owned_or_managed_by(ctx, &node.scope, node.owner_user_id, node.project_id) {
        Ok(())
    } else {
        Err(AuthError::forbidden(
            "NODE_MANAGEMENT_FORBIDDEN",
            "the authenticated role cannot manage this worker node",
        ))
    }
}

pub(super) async fn update_node(
    State(service): State<IamService>,
    Path(node_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateNodeRequest = parse_json_body(&body)?;
    validate_node_update(&request)?;
    let Some((ctx, node)) = find_node(&service, identity.user_id, node_id).await? else {
        return Err(AuthError::not_found("worker node not found"));
    };
    authorize_node_management(&ctx, &node)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            ctx.organization_id,
            xfeat_pg::TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let query = format!(
        "UPDATE worker_nodes SET name = COALESCE($2, name), status = COALESCE($3, status) \
         WHERE id = $1 RETURNING {NODE_COLUMNS}"
    );
    let updated: Option<NodeDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(node_id)
        .bind(request.name.as_deref().map(str::trim))
        .bind(request.status.as_deref())
        .fetch_optional(&mut *tx)
        .await
        .map_err(super::map_sql_error)?;
    tx.commit().await?;
    let Some(row) = updated else {
        return Err(AuthError::not_found("worker node not found"));
    };
    Ok((StatusCode::OK, Json(WorkerNodeView::from(row))).into_response())
}

pub(super) async fn delete_node(
    State(service): State<IamService>,
    Path(node_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((ctx, node)) = find_node(&service, identity.user_id, node_id).await? else {
        return Err(AuthError::not_found("worker node not found"));
    };
    authorize_node_management(&ctx, &node)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            ctx.organization_id,
            xfeat_pg::TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    sqlx::query("UPDATE worker_nodes SET status = 'revoked' WHERE id = $1")
        .bind(node_id)
        .execute(&mut *tx)
        .await
        .map_err(super::map_sql_error)?;
    // Revoke the node's unconsumed personal join tokens in the same transaction.
    sqlx::query(
        "UPDATE node_join_tokens SET consumed_at = now() \
         WHERE scope = 'personal_local' AND consumed_at IS NULL \
           AND owner_user_id = $1",
    )
    .bind(node.owner_user_id)
    .execute(&mut *tx)
    .await
    .map_err(super::map_sql_error)?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::auth_context::{OrganizationRole, ProjectRole};
    use xfeat_core::{OrganizationId, OrganizationMemberId, UserId};

    fn test_context(role: OrganizationRole) -> AuthContext {
        AuthContext {
            user_id: UserId::generate(),
            organization_id: OrganizationId::generate(),
            organization_member_id: OrganizationMemberId::generate(),
            organization_role: role,
            project_roles: BTreeMap::new(),
            allow_self_approval: false,
        }
    }

    fn assert_error(
        result: Result<impl std::fmt::Debug, AuthError>,
        status: u16,
        code: &str,
        message: &str,
    ) {
        let Err(error) = result else {
            panic!("expected error {code}");
        };
        assert_eq!(error.status(), status);
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
    }

    fn set_immutable_field(request: &mut UpdateNodeRequest, field: &str) {
        match field {
            "scope" => request.scope = Some(Value::Null),
            "project_id" => request.project_id = Some(Value::Null),
            "owner_user_id" => request.owner_user_id = Some(Value::Null),
            "attestation_status" => request.attestation_status = Some(Value::Null),
            "supported_isolation_tiers" => {
                request.supported_isolation_tiers = Some(Value::Null);
            }
            "sandbox_runtimes" => request.sandbox_runtimes = Some(Value::Null),
            "installed_agent_runtimes" => {
                request.installed_agent_runtimes = Some(Value::Null);
            }
            "max_concurrency" => request.max_concurrency = Some(Value::Null),
            "labels" => request.labels = Some(Value::Null),
            _ => panic!("unknown immutable field {field}"),
        }
    }

    fn test_node_row(
        scope: &str,
        project_id: Option<Uuid>,
        owner_user_id: Option<Uuid>,
    ) -> NodeDbRow {
        NodeDbRow {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            name: "node".to_string(),
            scope: scope.to_string(),
            project_id,
            owner_user_id,
            attestation_status: "attested".to_string(),
            status: "online".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            supported_isolation_tiers: vec!["microvm".to_string()],
            sandbox_runtimes: vec!["kata".to_string()],
            installed_agent_runtimes: vec!["claude_code_cli".to_string()],
            labels: Value::Null,
            max_concurrency: 1,
            cert_fingerprint: "fingerprint".to_string(),
            last_heartbeat_at: Utc::now(),
        }
    }

    #[test]
    fn immutable_field_reports_first_present_in_canonical_order() {
        const IMMUTABLE_FIELDS: [&str; 9] = [
            "scope",
            "project_id",
            "owner_user_id",
            "attestation_status",
            "supported_isolation_tiers",
            "sandbox_runtimes",
            "installed_agent_runtimes",
            "max_concurrency",
            "labels",
        ];

        for field in IMMUTABLE_FIELDS {
            let mut request = UpdateNodeRequest::default();
            set_immutable_field(&mut request, field);
            assert_eq!(request.has_immutable_field(), Some(field));
        }

        for (index, expected) in IMMUTABLE_FIELDS.iter().enumerate() {
            let mut request = UpdateNodeRequest::default();
            for field in &IMMUTABLE_FIELDS[index..] {
                set_immutable_field(&mut request, field);
            }
            assert_eq!(request.has_immutable_field(), Some(*expected));
        }

        assert_eq!(UpdateNodeRequest::default().has_immutable_field(), None);
    }

    #[test]
    fn validate_node_update_checks_immutable_then_status_then_name() {
        let request = UpdateNodeRequest {
            labels: Some(Value::Null),
            status: Some("revoked".to_string()),
            name: Some(String::new()),
            ..UpdateNodeRequest::default()
        };
        assert_error(
            validate_node_update(&request),
            422,
            "IMMUTABLE_NODE_FIELD",
            "HeartbeatNode/PATCH cannot modify immutable node field labels",
        );

        let request = UpdateNodeRequest {
            status: Some("revoked".to_string()),
            name: Some(String::new()),
            ..UpdateNodeRequest::default()
        };
        assert_error(
            validate_node_update(&request),
            422,
            "IMMUTABLE_NODE_FIELD",
            "status may only be changed to online, draining or offline; use DELETE to revoke",
        );

        for name in [String::new(), " ".to_string(), "x".repeat(201)] {
            let request = UpdateNodeRequest {
                name: Some(name),
                ..UpdateNodeRequest::default()
            };
            assert_error(
                validate_node_update(&request),
                422,
                "VALIDATION_FAILED",
                "name must be 1..=200 characters",
            );
        }

        for status in ["online", "draining", "offline"] {
            let request = UpdateNodeRequest {
                name: Some("x".repeat(200)),
                status: Some(status.to_string()),
                ..UpdateNodeRequest::default()
            };
            assert!(
                validate_node_update(&request).is_ok(),
                "expected status {status} with a 200-character name to be accepted"
            );
        }
    }

    #[test]
    fn authorize_join_token_request_enforces_role_and_scope_rules() {
        let project_id = Uuid::now_v7();
        let auditor = test_context(OrganizationRole::OrganizationAuditor);
        assert_error(
            authorize_join_token_request(
                &auditor,
                WorkerNodeScope::SharedOrganization,
                Some(project_id),
            ),
            403,
            "NODE_BOARD_FORBIDDEN",
            "auditors cannot manage worker nodes",
        );

        let member = test_context(OrganizationRole::OrganizationMember);
        assert_error(
            authorize_join_token_request(
                &member,
                WorkerNodeScope::SharedOrganization,
                Some(project_id),
            ),
            422,
            "VALIDATION_FAILED",
            "project_id must be omitted for shared_organization join tokens",
        );
        assert_error(
            authorize_join_token_request(&member, WorkerNodeScope::SharedOrganization, None),
            403,
            "NODE_JOIN_TOKEN_FORBIDDEN",
            "organization_admin+ is required for shared_organization join tokens",
        );

        let admin = test_context(OrganizationRole::OrganizationAdmin);
        let Ok(grant) =
            authorize_join_token_request(&admin, WorkerNodeScope::SharedOrganization, None)
        else {
            panic!("expected shared_organization grant");
        };
        assert_eq!(
            grant,
            JoinTokenGrant {
                project_id: None,
                owner_user_id: None,
            }
        );

        assert_error(
            authorize_join_token_request(&member, WorkerNodeScope::ProjectDedicated, None),
            422,
            "VALIDATION_FAILED",
            "project_id is required for project_dedicated join tokens",
        );
        assert_error(
            authorize_join_token_request(
                &member,
                WorkerNodeScope::ProjectDedicated,
                Some(project_id),
            ),
            403,
            "NODE_JOIN_TOKEN_FORBIDDEN",
            "project_admin on the target project is required",
        );

        let mut project_admin = test_context(OrganizationRole::OrganizationMember);
        project_admin
            .project_roles
            .insert(project_id, ProjectRole::ProjectAdmin);
        let Ok(grant) = authorize_join_token_request(
            &project_admin,
            WorkerNodeScope::ProjectDedicated,
            Some(project_id),
        ) else {
            panic!("expected project_dedicated grant");
        };
        assert_eq!(
            grant,
            JoinTokenGrant {
                project_id: Some(project_id),
                owner_user_id: None,
            }
        );

        assert_error(
            authorize_join_token_request(&member, WorkerNodeScope::PersonalLocal, Some(project_id)),
            422,
            "VALIDATION_FAILED",
            "project_id must be omitted for personal_local join tokens",
        );
        let Ok(grant) = authorize_join_token_request(&member, WorkerNodeScope::PersonalLocal, None)
        else {
            panic!("expected personal_local grant");
        };
        assert_eq!(
            grant,
            JoinTokenGrant {
                project_id: None,
                owner_user_id: Some(member.user_id.as_uuid()),
            }
        );
    }

    #[test]
    fn node_owned_or_managed_by_matches_scope_and_roles() {
        let project_id = Uuid::now_v7();
        let other_project_id = Uuid::now_v7();
        let member = test_context(OrganizationRole::OrganizationMember);
        let mut project_admin = test_context(OrganizationRole::OrganizationMember);
        project_admin
            .project_roles
            .insert(project_id, ProjectRole::ProjectAdmin);
        let admin = test_context(OrganizationRole::OrganizationAdmin);

        assert!(node_owned_or_managed_by(
            &member,
            "personal_local",
            Some(member.user_id.as_uuid()),
            None,
        ));
        assert!(!node_owned_or_managed_by(
            &member,
            "personal_local",
            Some(UserId::generate().as_uuid()),
            None,
        ));
        assert!(!node_owned_or_managed_by(
            &member,
            "personal_local",
            None,
            None,
        ));

        assert!(node_owned_or_managed_by(
            &project_admin,
            "project_dedicated",
            None,
            Some(project_id),
        ));
        assert!(node_owned_or_managed_by(
            &admin,
            "project_dedicated",
            None,
            Some(other_project_id),
        ));
        assert!(!node_owned_or_managed_by(
            &member,
            "project_dedicated",
            None,
            Some(project_id),
        ));
        assert!(!node_owned_or_managed_by(
            &project_admin,
            "project_dedicated",
            None,
            None,
        ));

        for role in [ProjectRole::ProjectViewer, ProjectRole::ProjectMember] {
            let mut project_role = test_context(OrganizationRole::OrganizationMember);
            project_role.project_roles.insert(project_id, role);
            assert!(
                !node_owned_or_managed_by(
                    &project_role,
                    "project_dedicated",
                    None,
                    Some(project_id),
                ),
                "expected {role:?} not to manage a project_dedicated node"
            );
        }

        assert!(!node_owned_or_managed_by(
            &admin,
            "shared_organization",
            Some(admin.user_id.as_uuid()),
            None,
        ));
        assert!(!node_owned_or_managed_by(
            &admin,
            "unknown_scope",
            Some(admin.user_id.as_uuid()),
            Some(project_id),
        ));
    }

    #[test]
    fn authorize_node_management_enforces_auditor_and_role_rules() {
        let auditor = test_context(OrganizationRole::OrganizationAuditor);
        let own_personal = test_node_row("personal_local", None, Some(auditor.user_id.as_uuid()));
        assert_error(
            authorize_node_management(&auditor, &own_personal),
            403,
            "NODE_BOARD_FORBIDDEN",
            "auditors cannot manage worker nodes",
        );

        for role in [
            OrganizationRole::OrganizationOwner,
            OrganizationRole::OrganizationAdmin,
        ] {
            let admin = test_context(role);
            let shared = test_node_row("shared_organization", None, None);
            assert!(
                authorize_node_management(&admin, &shared).is_ok(),
                "expected {role:?} to manage a shared_organization node"
            );
        }

        let member = test_context(OrganizationRole::OrganizationMember);
        let other_personal =
            test_node_row("personal_local", None, Some(UserId::generate().as_uuid()));
        assert_error(
            authorize_node_management(&member, &other_personal),
            403,
            "NODE_MANAGEMENT_FORBIDDEN",
            "the authenticated role cannot manage this worker node",
        );

        let project_id = Uuid::now_v7();
        let mut project_admin = test_context(OrganizationRole::OrganizationMember);
        project_admin
            .project_roles
            .insert(project_id, ProjectRole::ProjectAdmin);
        let dedicated = test_node_row("project_dedicated", Some(project_id), None);
        assert!(authorize_node_management(&project_admin, &dedicated).is_ok());
    }

    #[test]
    fn worker_node_view_maps_every_node_row_field() {
        let id = Uuid::now_v7();
        let organization_id = Uuid::now_v7();
        let project_id = Uuid::now_v7();
        let owner_user_id = Uuid::now_v7();
        let Some(last_heartbeat_at) = DateTime::<Utc>::from_timestamp(1_700_000_000, 0) else {
            panic!("expected valid heartbeat timestamp");
        };
        let row = NodeDbRow {
            id,
            organization_id,
            name: "node-alpha".to_string(),
            scope: "project_dedicated".to_string(),
            project_id: Some(project_id),
            owner_user_id: Some(owner_user_id),
            attestation_status: "attested".to_string(),
            status: "online".to_string(),
            os: "linux".to_string(),
            arch: "aarch64".to_string(),
            supported_isolation_tiers: vec!["microvm".to_string()],
            sandbox_runtimes: vec!["kata".to_string()],
            installed_agent_runtimes: vec!["claude_code_cli".to_string()],
            labels: serde_json::json!({"zone": "west"}),
            max_concurrency: 7,
            cert_fingerprint: "fingerprint-abc".to_string(),
            last_heartbeat_at,
        };
        let view = WorkerNodeView::from(row);
        let Ok(serialized) = serde_json::to_value(&view) else {
            panic!("expected worker node view to serialize");
        };
        assert_eq!(
            serialized,
            serde_json::json!({
                "id": id,
                "organization_id": organization_id,
                "name": "node-alpha",
                "scope": "project_dedicated",
                "project_id": project_id,
                "owner_user_id": owner_user_id,
                "attestation_status": "attested",
                "status": "online",
                "os": "linux",
                "arch": "aarch64",
                "supported_isolation_tiers": ["microvm"],
                "sandbox_runtimes": ["kata"],
                "installed_agent_runtimes": ["claude_code_cli"],
                "labels": {"zone": "west"},
                "max_concurrency": 7,
                "cert_fingerprint": "fingerprint-abc",
                "last_heartbeat_at": last_heartbeat_at,
            })
        );
    }
}
