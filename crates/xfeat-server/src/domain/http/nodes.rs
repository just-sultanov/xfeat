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
        if self.scope.is_some() {
            return Some("scope");
        }
        if self.project_id.is_some() {
            return Some("project_id");
        }
        if self.owner_user_id.is_some() {
            return Some("owner_user_id");
        }
        if self.attestation_status.is_some() {
            return Some("attestation_status");
        }
        if self.supported_isolation_tiers.is_some() {
            return Some("supported_isolation_tiers");
        }
        if self.sandbox_runtimes.is_some() {
            return Some("sandbox_runtimes");
        }
        if self.installed_agent_runtimes.is_some() {
            return Some("installed_agent_runtimes");
        }
        if self.max_concurrency.is_some() {
            return Some("max_concurrency");
        }
        if self.labels.is_some() {
            return Some("labels");
        }
        None
    }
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

fn node_view(row: NodeDbRow) -> WorkerNodeView {
    WorkerNodeView {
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

fn require_non_auditor(ctx: &AuthContext) -> Result<(), AuthError> {
    if ctx.organization_role.is_read_only() {
        return Err(AuthError::forbidden(
            "NODE_BOARD_FORBIDDEN",
            "auditors cannot manage worker nodes",
        ));
    }
    Ok(())
}

async fn authorize_join_token_request(
    service: &IamService,
    ctx: &AuthContext,
    scope: WorkerNodeScope,
    project_id: Option<Uuid>,
) -> Result<(Option<Uuid>, Option<Uuid>), AuthError> {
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
            Ok((None, None))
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
            let _ = service;
            Ok((Some(project_id), None))
        }
        WorkerNodeScope::PersonalLocal => {
            if project_id.is_some() {
                return Err(AuthError::validation(
                    "project_id must be omitted for personal_local join tokens",
                ));
            }
            Ok((None, Some(ctx.user_id.as_uuid())))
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
    let token = token_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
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
    let (project_id, owner_user_id) =
        authorize_join_token_request(&service, &ctx, scope, request.project_id).await?;
    let ttl = request
        .expires_in_seconds
        .unwrap_or(DEFAULT_JOIN_TOKEN_TTL_SECONDS);
    if !(1..=MAX_JOIN_TOKEN_TTL_SECONDS).contains(&ttl) {
        return Err(AuthError::validation(
            "expires_in_seconds must be between 1 and 900",
        ));
    }
    let response = insert_join_token(&service, &ctx, scope, project_id, owner_user_id, ttl).await?;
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
    let rows: Vec<NodeDbRow> = sqlx::query_as(
        "SELECT id, organization_id, name, scope, project_id, owner_user_id, \
                attestation_status, status, os, arch, supported_isolation_tiers, \
                sandbox_runtimes, installed_agent_runtimes, labels, max_concurrency, \
                cert_fingerprint, last_heartbeat_at \
         FROM worker_nodes ORDER BY created_at DESC, id ASC",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(super::map_sql_error)?;
    tx.rollback().await?;
    let all = ctx.organization_role.is_admin_or_owner();
    let mut items = Vec::new();
    for row in rows {
        let view = node_view(row);
        let visible = all
            || (view.scope == "personal_local"
                && view.owner_user_id == Some(ctx.user_id.as_uuid()))
            || (view.scope == "project_dedicated"
                && view
                    .project_id
                    .is_some_and(|project_id| ctx.can_manage_project(project_id)));
        if visible {
            items.push(view);
        }
    }
    Ok(items)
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
        let row: Option<NodeDbRow> = sqlx::query_as(
            "SELECT id, organization_id, name, scope, project_id, owner_user_id, \
                    attestation_status, status, os, arch, supported_isolation_tiers, \
                    sandbox_runtimes, installed_agent_runtimes, labels, max_concurrency, \
                    cert_fingerprint, last_heartbeat_at \
             FROM worker_nodes WHERE id = $1",
        )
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
    let allowed = match node.scope.as_str() {
        "personal_local" => node.owner_user_id == Some(ctx.user_id.as_uuid()),
        "project_dedicated" => node
            .project_id
            .is_some_and(|project_id| ctx.can_manage_project(project_id)),
        _ => false,
    };
    if allowed {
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
    let updated: Option<NodeDbRow> = sqlx::query_as(
        "UPDATE worker_nodes SET name = COALESCE($2, name), status = COALESCE($3, status) \
         WHERE id = $1 \
         RETURNING id, organization_id, name, scope, project_id, owner_user_id, \
                   attestation_status, status, os, arch, supported_isolation_tiers, \
                   sandbox_runtimes, installed_agent_runtimes, labels, max_concurrency, \
                   cert_fingerprint, last_heartbeat_at",
    )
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
    Ok((StatusCode::OK, Json(node_view(row))).into_response())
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
