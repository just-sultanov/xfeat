//! Router and shared helpers for the `XF-21` domain REST surface.

pub mod agents_tasks;
pub mod approvals;
pub mod nodes;
pub mod organizations;
pub mod projects;
pub mod runs;

use std::net::SocketAddr;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{TenantPrincipal, TenantTx};
use xfeat_xtdb::{AuditEventInput, DomainEventInput, XtdbClient, XtdbError, XtdbTenantRouter};

use crate::auth::AuthError;
use crate::auth_context::{AuthContext, list_user_organizations};
use crate::iam::IamService;
use crate::iam::http::{
    OrganizationView, fetch_organization_summary, load_context, reply_response,
};
use crate::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL, HttpReply, IdempotentDomainOutcome, IdempotentOutcome,
    begin_bootstrap_pg_idempotency, build_domain_idempotency_request, execute_domain_idempotent,
    validate_idempotency_key,
};

pub(super) use crate::iam::http::{
    begin_tenant_mutation as begin_tenant_pg_mutation, idempotency_key as idempotency_key_header,
    map_db_error as map_sql_error, parse_json as parse_json_body,
    parse_organization_id as parse_organization_uuid,
};
pub(super) use crate::idempotency::finish_tenant_pg_idempotency as finish_tenant_pg_mutation;

const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;

pub fn domain_router(service: IamService) -> Router {
    Router::new()
        .route(
            "/v1/organizations",
            post(organizations::bootstrap_organization).get(organizations::list_organizations),
        )
        .route(
            "/v1/organizations/{organization_id}",
            get(organizations::get_organization).patch(crate::iam::http::update_organization),
        )
        .route(
            "/v1/organizations/{organization_id}/children",
            post(organizations::create_child_organization)
                .get(organizations::list_child_organizations),
        )
        .route(
            "/v1/organizations/{organization_id}/policy-floor",
            patch(organizations::update_child_policy_floor),
        )
        .route(
            "/v1/organizations/{organization_id}/invitations",
            post(crate::iam::http::create_invitation)
                .get(organizations::list_invitations)
                .delete(organizations::delete_invitation),
        )
        .route(
            "/v1/invitations/{token}/accept",
            post(organizations::accept_invitation),
        )
        .route(
            "/v1/projects",
            post(projects::create_project).get(projects::list_projects),
        )
        .route(
            "/v1/projects/{project_id}",
            get(projects::get_project)
                .patch(projects::update_project)
                .delete(projects::delete_project),
        )
        .route(
            "/v1/projects/{project_id}/effective-policy",
            get(projects::get_project_effective_policy),
        )
        .route(
            "/v1/teams",
            post(projects::create_team).get(projects::list_teams),
        )
        .route(
            "/v1/teams/{team_id}",
            get(projects::get_team).patch(projects::update_team),
        )
        .route(
            "/v1/teams/{team_id}/members",
            get(projects::list_team_members)
                .post(projects::add_team_member)
                .delete(projects::remove_team_member),
        )
        .route(
            "/v1/agents",
            post(agents_tasks::create_agent).get(agents_tasks::list_agents),
        )
        .route(
            "/v1/agents/{agent_id}",
            get(agents_tasks::get_agent)
                .patch(agents_tasks::update_agent)
                .delete(agents_tasks::delete_agent),
        )
        .route(
            "/v1/tasks",
            post(agents_tasks::create_task).get(agents_tasks::list_tasks),
        )
        .route(
            "/v1/tasks/{task_id}",
            get(agents_tasks::get_task)
                .patch(agents_tasks::update_task)
                .delete(agents_tasks::delete_task),
        )
        .route(
            "/v1/tasks/{task_id}/dependencies",
            post(agents_tasks::add_task_dependency),
        )
        .route(
            "/v1/tasks/{task_id}/dependencies/{blocked_by_task_id}",
            delete(agents_tasks::remove_task_dependency),
        )
        .route(
            "/v1/tasks/{task_id}/runs",
            post(runs::create_task_run).get(runs::list_task_runs),
        )
        .route("/v1/runs", get(runs::list_runs))
        .route("/v1/runs/{run_id}", get(runs::get_run))
        .route("/v1/runs/{run_id}/cancel", post(runs::cancel_run))
        .route("/v1/runs/{run_id}/replay", post(runs::replay_run))
        .route("/v1/runs/{run_id}/manifest", get(runs::get_run_manifest))
        .route("/v1/audit-events", get(runs::list_audit_events))
        .route("/v1/approvals", get(approvals::list_approvals))
        .route(
            "/v1/approvals/{approval_id}/decide",
            post(approvals::decide_approval),
        )
        .route("/v1/nodes/join-tokens", post(nodes::create_node_join_token))
        .route("/v1/nodes", get(nodes::list_nodes))
        .route(
            "/v1/nodes/{node_id}",
            patch(nodes::update_node).delete(nodes::delete_node),
        )
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(service.clone())
        .layer(middleware::from_fn_with_state(
            service,
            domain_min_tx_id_middleware,
        ))
}

async fn domain_min_tx_id_middleware(
    State(service): State<IamService>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    crate::iam::http::min_tx_id_middleware(State(service), request, next).await
}

pub(super) fn validate_slug(value: &str) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 100 {
        return Err(AuthError::validation("slug must be 1..=100 characters"));
    }
    if value.chars().any(|character| {
        !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
    }) {
        return Err(AuthError::validation(
            "slug may contain only ASCII letters, digits, '.', '_' and '-'",
        ));
    }
    Ok(value.to_string())
}

pub(super) fn validate_display_name(value: &str) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 200 {
        return Err(AuthError::validation(
            "display_name must be 1..=200 characters",
        ));
    }
    Ok(value.to_string())
}

pub(super) fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(super) fn uuid_literal(value: Uuid) -> String {
    format!("UUID '{value}'")
}

pub(super) fn optional_uuid_literal(value: Option<Uuid>) -> String {
    value
        .map(uuid_literal)
        .unwrap_or_else(|| "NULL".to_string())
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

pub(super) fn audit_ip_hmac(service: &IamService, peer: &SocketAddr) -> String {
    let ip = peer.ip().to_string();
    let key = service.audit_ip_hmac_key;
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return "hmac-sha256:invalid-key".to_string();
    };
    mac.update(ip.as_bytes());
    format!("hmac-sha256:{}", hex_encode(&mac.finalize().into_bytes()))
}

pub(super) fn map_xtdb_error(error: XtdbError) -> AuthError {
    match error {
        XtdbError::DagCycle => AuthError::new(
            422,
            "DAG_CYCLE",
            "the task dependency would create a DAG cycle",
        ),
        XtdbError::NotFound(reason) => AuthError::new(404, "NOT_FOUND", reason),
        XtdbError::Validation(reason) => AuthError::validation(reason),
        XtdbError::AssertConflict(_) => AuthError::conflict(
            "RESOURCE_CONFLICT",
            "the XTDB mutation conflicted with concurrent state",
        ),
        XtdbError::SqlValidation { reason, .. } => {
            AuthError::internal(format!("XTDB SQL validation failed: {reason}"))
        }
        other => AuthError::unavailable(other.to_string()),
    }
}

pub(super) async fn xtdb_client_for(
    service: &IamService,
    organization_id: Uuid,
) -> Result<XtdbClient, AuthError> {
    let router: &XtdbTenantRouter = service.xtdb.as_ref().ok_or_else(|| {
        AuthError::unavailable("XTDB tenant router is not configured on this server")
    })?;
    match router.client_for(organization_id).await {
        Ok(client) => Ok(client),
        Err(XtdbError::Config(_)) => {
            let row: Option<(String, String)> = sqlx::query_as(
                "SELECT xtdb_cluster_id, xtdb_database_name FROM organizations WHERE id = $1::UUID",
            )
            .bind(organization_id)
            .fetch_optional(service.pools.admin())
            .await
            .map_err(map_sql_error)?;
            let Some((cluster_id, database_name)) = row else {
                return Err(AuthError::not_found("organization not found"));
            };
            router
                .register_organization(organization_id, &cluster_id, &database_name)
                .map_err(map_xtdb_error)?;
            router
                .client_for(organization_id)
                .await
                .map_err(map_xtdb_error)
        }
        Err(error) => Err(map_xtdb_error(error)),
    }
}

async fn begin_context_snapshot_tx(
    service: &IamService,
    user_id: UserId,
    organization_id: OrganizationId,
) -> Result<(TenantTx, AuthContext), AuthError> {
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, user_id, organization_id).await?;
    Ok((tx, ctx))
}

pub(super) async fn load_context_snapshot(
    service: &IamService,
    user_id: UserId,
    organization_id: OrganizationId,
) -> Result<AuthContext, AuthError> {
    let (tx, ctx) = begin_context_snapshot_tx(service, user_id, organization_id).await?;
    tx.rollback().await?;
    Ok(ctx)
}

pub(super) async fn load_organization_snapshot(
    service: &IamService,
    user_id: UserId,
    organization_id: OrganizationId,
) -> Result<(AuthContext, OrganizationView), AuthError> {
    let (mut tx, ctx) = begin_context_snapshot_tx(service, user_id, organization_id).await?;
    let summary = fetch_organization_summary(tx.connection()).await?;
    tx.rollback().await?;
    Ok((ctx, summary))
}

pub(super) async fn resolve_single_organization(
    service: &IamService,
    user_id: UserId,
    requested: Option<Uuid>,
) -> Result<OrganizationId, AuthError> {
    if let Some(uuid) = requested {
        return parse_organization_uuid(uuid);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordTable {
    Agents,
    Approvals,
    Projects,
    Runs,
    Tasks,
    Teams,
}

impl RecordTable {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "agents" => Some(Self::Agents),
            "approvals" => Some(Self::Approvals),
            "projects" => Some(Self::Projects),
            "runs" => Some(Self::Runs),
            "tasks" => Some(Self::Tasks),
            "teams" => Some(Self::Teams),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Approvals => "approvals",
            Self::Projects => "projects",
            Self::Runs => "runs",
            Self::Tasks => "tasks",
            Self::Teams => "teams",
        }
    }

    fn lookup_by_id_sql(self) -> String {
        format!(
            "SELECT CAST(_id AS VARCHAR) AS id FROM {} WHERE _id = $1::UUID",
            self.as_str()
        )
    }
}

pub(crate) async fn find_record_organization(
    service: &IamService,
    user_id: UserId,
    table: &str,
    record_id: Uuid,
) -> Result<Option<(OrganizationId, XtdbClient)>, AuthError> {
    let Some(table) = RecordTable::from_name(table) else {
        return Err(AuthError::internal(format!(
            "unknown record table '{table}'"
        )));
    };
    find_record_organization_in_table(service, user_id, table, record_id).await
}

pub(super) async fn find_record_organization_in_table(
    service: &IamService,
    user_id: UserId,
    table: RecordTable,
    record_id: Uuid,
) -> Result<Option<(OrganizationId, XtdbClient)>, AuthError> {
    let sql = table.lookup_by_id_sql();
    for entry in list_user_organizations(&service.pools, &service.signer, user_id).await? {
        let Ok(client) = xtdb_client_for(service, entry.organization_id.as_uuid()).await else {
            continue;
        };
        let rows = match client.query(&sql, &[&record_id.to_string()]).await {
            Ok(rows) => rows,
            Err(XtdbError::Postgres(_)) => continue,
            Err(error) => return Err(map_xtdb_error(error)),
        };
        if !rows.is_empty() {
            return Ok(Some((entry.organization_id, client)));
        }
    }
    Ok(None)
}

fn mark_idempotency_replayed(response: &mut Response) {
    response.headers_mut().insert(
        HeaderName::from_static("idempotency-replayed"),
        HeaderValue::from_static("true"),
    );
}

fn stored_idempotency_body(response_body: &str) -> Value {
    serde_json::from_str(response_body).unwrap_or(Value::Null)
}

pub(super) fn json_response(
    status: u16,
    body: Value,
    replayed: bool,
    tx_id: Option<i64>,
) -> Response {
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = if status_code == StatusCode::NO_CONTENT {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (status_code, Json(body)).into_response()
    };
    if replayed {
        mark_idempotency_replayed(&mut response);
    }
    if let Some(tx_id) = tx_id
        && let Ok(value) = HeaderValue::from_str(&tx_id.to_string())
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-tx-id"), value);
    }
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

pub(super) fn bootstrap_replay_response(reply: HttpReply, replayed: bool) -> Response {
    json_response(reply.status, reply.body, replayed, None)
}

pub(super) fn response_for_tenant_mutation(reply: HttpReply, replayed: bool) -> Response {
    let mut response = reply_response(IdempotentOutcome::Executed(reply));
    if replayed {
        mark_idempotency_replayed(&mut response);
    }
    response
}

fn read_column<'r, T>(row: &'r tokio_postgres::Row, column: &str) -> Result<T, AuthError>
where
    T: tokio_postgres::types::FromSql<'r>,
{
    row.try_get::<_, T>(column)
        .map_err(|error| AuthError::internal(format!("reading XTDB column {column}: {error}")))
}

pub(super) fn row_text(row: &tokio_postgres::Row, column: &str) -> Result<String, AuthError> {
    read_column(row, column)
}

pub(super) fn row_opt_text(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Option<String>, AuthError> {
    read_column(row, column)
}

pub(super) fn row_opt_string_array(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Option<Vec<String>>, AuthError> {
    read_column(row, column)
}

pub(super) fn row_i64(row: &tokio_postgres::Row, column: &str) -> Result<i64, AuthError> {
    read_column(row, column)
}

pub(super) fn parse_uuid_text(text: &str, field: &str) -> Result<Uuid, AuthError> {
    Uuid::parse_str(text)
        .map_err(|error| AuthError::internal(format!("invalid {field} UUID '{text}': {error}")))
}

pub(super) fn parse_optional_uuid_text(
    text: Option<String>,
    field: &str,
) -> Result<Option<Uuid>, AuthError> {
    text.map(|text| parse_uuid_text(&text, field)).transpose()
}

pub(super) fn parse_optional_i64_text(
    text: Option<String>,
    field: &str,
) -> Result<Option<i64>, AuthError> {
    text.map(|text| {
        text.parse::<i64>().map_err(|error| {
            AuthError::internal(format!("invalid {field} integer '{text}': {error}"))
        })
    })
    .transpose()
}

pub(super) fn parse_bool_text(text: &str, field: &str) -> Result<bool, AuthError> {
    match text {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(AuthError::internal(format!(
            "invalid {field} boolean '{text}'"
        ))),
    }
}

pub(super) fn parse_json_text(text: &str, field: &str) -> Result<Value, AuthError> {
    serde_json::from_str(text)
        .map_err(|error| AuthError::internal(format!("invalid {field} JSON: {error}")))
}

pub(super) fn parse_json_or_null(text: Option<String>, field: &str) -> Result<Value, AuthError> {
    match text {
        Some(text) if !text.is_empty() && text != "null" => parse_json_text(&text, field),
        _ => Ok(Value::Null),
    }
}

pub(super) fn parse_sandbox_policy(
    value: &Value,
    field: &str,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    serde_json::from_value(value.clone()).map_err(|error| {
        AuthError::validation(format!("{field} is not a valid SandboxPolicy: {error}"))
    })
}

pub(super) fn organization_sandbox_policy(
    policy: &Value,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    match policy.get("sandbox_policy") {
        Some(value) => parse_sandbox_policy(value, "organizations.policy.sandbox_policy"),
        None => Ok(xfeat_core::SandboxPolicy::default()),
    }
}

pub(super) fn policy_floor(
    parent_policy_floor: &Value,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    parse_sandbox_policy(parent_policy_floor, "parent_policy_floor")
}

pub(super) fn map_policy_error(error: xfeat_core::AppError) -> AuthError {
    AuthError::new(
        error.http_status(),
        error.code().to_string(),
        error.message().to_string(),
    )
}

pub(super) fn idempotency_ttl_chrono(service: &IamService) -> Result<chrono::Duration, AuthError> {
    chrono::Duration::from_std(if service.idempotency_ttl.is_zero() {
        DEFAULT_IDEMPOTENCY_TTL
    } else {
        service.idempotency_ttl
    })
    .map_err(|error| AuthError::validation(format!("invalid idempotency TTL: {error}")))
}

#[derive(Debug)]
pub(super) enum DomainMutationHttpOutcome {
    Response(Response),
    AssertConflict,
}

pub(super) struct DomainMutation<'a> {
    pub(super) service: &'a IamService,
    pub(super) client: &'a XtdbClient,
    pub(super) organization_id: Uuid,
    pub(super) actor_organization_member_id: Uuid,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) headers: &'a HeaderMap,
    pub(super) request_body: &'a [u8],
    pub(super) entity_type: &'a str,
    pub(super) entity_id: Uuid,
    pub(super) response_status: u16,
    pub(super) response_body: &'a Value,
    pub(super) conflict_code: &'a str,
    pub(super) conflict_message: &'a str,
    pub(super) domain_sql: String,
    pub(super) domain_events: Vec<DomainEventInput>,
    pub(super) audit_events: Vec<AuditEventInput>,
}

fn idempotent_domain_outcome_response(
    outcome: IdempotentDomainOutcome,
) -> Result<DomainMutationHttpOutcome, AuthError> {
    match outcome {
        IdempotentDomainOutcome::Committed {
            tx_id,
            status,
            response_body,
        } => {
            let body = stored_idempotency_body(&response_body);
            Ok(DomainMutationHttpOutcome::Response(json_response(
                status,
                body,
                false,
                Some(tx_id),
            )))
        }
        IdempotentDomainOutcome::Replayed {
            status,
            response_body,
        } => {
            let body = stored_idempotency_body(&response_body);
            Ok(DomainMutationHttpOutcome::Response(json_response(
                status, body, true, None,
            )))
        }
        IdempotentDomainOutcome::Conflict409 => Err(AuthError::conflict(
            "IDEMPOTENCY_KEY_MISMATCH",
            "Idempotency-Key was reused with a different request body",
        )),
    }
}

pub(super) async fn execute_domain_mutation_http(
    mutation: DomainMutation<'_>,
) -> Result<Response, AuthError> {
    let conflict_code = mutation.conflict_code;
    let conflict_message = mutation.conflict_message;
    match execute_domain_mutation_http_attempt(&mutation).await? {
        DomainMutationHttpOutcome::Response(response) => Ok(response),
        DomainMutationHttpOutcome::AssertConflict => {
            Err(AuthError::conflict(conflict_code, conflict_message))
        }
    }
}

pub(super) async fn execute_domain_mutation_http_attempt(
    mutation: &DomainMutation<'_>,
) -> Result<DomainMutationHttpOutcome, AuthError> {
    let response = serde_json::to_string(mutation.response_body)?;
    let key = idempotency_key_header(mutation.headers)?;
    if let Some(key) = key.as_deref() {
        validate_idempotency_key(key)?;
        let expires_at = Utc::now() + idempotency_ttl_chrono(mutation.service)?;
        let request = build_domain_idempotency_request(
            format!("member:{}", mutation.actor_organization_member_id),
            mutation.method,
            mutation.path,
            key,
            mutation.request_body,
            mutation.entity_type,
            mutation.entity_id,
            mutation.response_status,
            response,
            expires_at,
        );
        let outcome = match execute_domain_idempotent(
            mutation.client,
            mutation.organization_id,
            &request,
            &mutation.domain_sql,
            &mutation.domain_events,
            &mutation.audit_events,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(XtdbError::AssertConflict(_)) => {
                return Ok(DomainMutationHttpOutcome::AssertConflict);
            }
            Err(error) => return Err(map_xtdb_error(error)),
        };
        return idempotent_domain_outcome_response(outcome);
    }
    let tx_id = match xfeat_xtdb::execute_domain_operation(
        mutation.client,
        mutation.organization_id,
        &mutation.domain_sql,
        &mutation.domain_events,
        &mutation.audit_events,
    )
    .await
    {
        Ok(tx_id) => tx_id,
        Err(XtdbError::AssertConflict(_)) => {
            return Ok(DomainMutationHttpOutcome::AssertConflict);
        }
        Err(error) => return Err(map_xtdb_error(error)),
    };
    Ok(DomainMutationHttpOutcome::Response(json_response(
        mutation.response_status,
        mutation.response_body.clone(),
        false,
        Some(tx_id),
    )))
}

// Re-exported for handlers that build a `TenantTx` directly.
pub(super) async fn begin_bootstrap_idempotency_for_tx(
    connection: &mut PgConnection,
    principal_id: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    request_body: &[u8],
) -> Result<crate::idempotency::BootstrapIdempotencyStart, AuthError> {
    begin_bootstrap_pg_idempotency(
        connection,
        principal_id,
        method,
        path,
        key,
        request_body,
        DEFAULT_IDEMPOTENCY_TTL,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_formats_lowercase_two_digit_bytes() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00]), "00");
        assert_eq!(hex_encode(&[0x0f, 0xa5, 0xff]), "0fa5ff");
        assert_eq!(hex_encode(b"abc"), "616263");
    }
}
