//! Router and shared helpers for the `XF-21` domain REST surface.

pub mod agents_tasks;
pub mod approvals;
pub mod nodes;
pub mod organizations;
pub mod projects;
pub mod runs;
pub(crate) mod secret_proxy_validation;
pub mod secrets;

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::HeaderMap;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, patch, post, put};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{TenantPrincipal, TenantTx};
use xfeat_proto::MAX_REQUEST_BODY_BYTES;
use xfeat_xtdb::{AuditEventInput, DomainEventInput, XtdbClient, XtdbError};

use crate::auth::AuthError;
use crate::auth::crypto::hex_lower;
use crate::auth_context::AuthContext;
use crate::http_response::{JsonResponseEnvelope, NoContentBehavior, build_json_response};
use crate::http_support::load_context;
use crate::iam::IamService;
use crate::iam::http::{OrganizationView, fetch_organization_summary};
use crate::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL, HttpReply, IdempotentDomainOutcome, begin_bootstrap_pg_idempotency,
    build_domain_idempotency_request, execute_domain_idempotent, validate_idempotency_key,
};

pub(super) use crate::auth_context::parse_organization_id as parse_organization_uuid;
pub(super) use crate::http_support::{
    RecordTable, find_record_organization_in_table, map_db_error as map_sql_error, map_xtdb_error,
    parse_json as parse_json_body, xtdb_client_for,
};
pub(super) use crate::idempotency::idempotency_key as idempotency_key_header;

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
        .route("/v1/secrets", get(secrets::list_secrets))
        .route(
            "/v1/secrets/{secret_id}",
            put(secrets::put_secret).delete(secrets::delete_secret),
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
    crate::http_support::min_tx_id_middleware(State(service), request, next).await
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

pub(super) use xfeat_xtdb::{optional_uuid_literal, sql_literal, uuid_literal};

pub(super) fn audit_ip_hmac(service: &IamService, peer: &SocketAddr) -> String {
    let ip = peer.ip().to_string();
    let key = service.audit_ip_hmac_key;
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return "hmac-sha256:invalid-key".to_string();
    };
    mac.update(ip.as_bytes());
    format!("hmac-sha256:{}", hex_lower(&mac.finalize().into_bytes()))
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
    crate::auth_context::resolve_single_organization(
        &service.pools,
        &service.signer,
        user_id,
        requested,
    )
    .await
}

pub(super) fn stored_idempotency_body(response_body: &str) -> Value {
    serde_json::from_str(response_body).unwrap_or(Value::Null)
}

pub(super) fn replayed_idempotency_response(status: u16, response_body: &str) -> Response {
    json_response(status, stored_idempotency_body(response_body), true, None)
}

pub(super) fn idempotency_key_mismatch_error() -> AuthError {
    AuthError::conflict(
        "IDEMPOTENCY_KEY_MISMATCH",
        "Idempotency-Key was reused with a different request body",
    )
}

pub(super) fn json_response(
    status: u16,
    body: Value,
    replayed: bool,
    tx_id: Option<i64>,
) -> Response {
    build_json_response(JsonResponseEnvelope {
        status,
        body,
        replayed,
        cache_control_no_store: true,
        tx_id,
        no_content: NoContentBehavior::EmptyBody,
    })
}

pub(super) fn bootstrap_replay_response(reply: HttpReply, replayed: bool) -> Response {
    json_response(reply.status, reply.body, replayed, None)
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

pub(super) fn row_optional_text(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Option<String>, AuthError> {
    read_column(row, column)
}

pub(super) fn row_optional_string_array(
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
    xfeat_core::parse_strict_json_value(text)
        .map_err(|error| AuthError::internal(format!("invalid {field} JSON: {}", error.message())))
}

pub(super) fn parse_json_or_null(text: Option<String>, field: &str) -> Result<Value, AuthError> {
    match text {
        Some(text) if !text.is_empty() && text != "null" => parse_json_text(&text, field),
        _ => Ok(Value::Null),
    }
}

/// Parses and structurally validates a policy layer; effective cross-field
/// checks run after floor merging the final effective policy.
pub(super) fn parse_sandbox_policy(
    value: &Value,
    field: &str,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    xfeat_core::SandboxPolicy::from_json_value_structure(value.clone()).map_err(|error| {
        AuthError::validation(format!(
            "{field} is not a valid SandboxPolicy: {}",
            error.message()
        ))
    })
}

pub(super) fn organization_sandbox_policy(
    policy: &Value,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    if !policy.is_object() {
        return Err(AuthError::internal(
            "stored organizations.policy must be a JSON object",
        ));
    }
    match policy.get("sandbox_policy") {
        None | Some(Value::Null) => Ok(xfeat_core::SandboxPolicy::default()),
        Some(value) => parse_sandbox_policy(value, "organizations.policy.sandbox_policy"),
    }
}

pub(super) fn policy_floor(
    parent_policy_floor: &Value,
) -> Result<xfeat_core::SandboxPolicy, AuthError> {
    parse_sandbox_policy(parent_policy_floor, "parent_policy_floor")
}

pub(super) fn map_app_error(error: xfeat_core::AppError) -> AuthError {
    AuthError::new(
        error.http_status(),
        error.code().to_string(),
        error.message().to_string(),
    )
    .with_details(error.details().clone())
}

pub(super) fn idempotency_ttl_duration(
    service: &IamService,
) -> Result<chrono::Duration, AuthError> {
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
        } => Ok(DomainMutationHttpOutcome::Response(
            replayed_idempotency_response(status, &response_body),
        )),
        IdempotentDomainOutcome::IdempotencyKeyMismatch => Err(idempotency_key_mismatch_error()),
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
        let expires_at = Utc::now() + idempotency_ttl_duration(mutation.service)?;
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
    use axum::http::{StatusCode, header};
    use axum::response::Response;
    use serde_json::{Value, json};
    use xfeat_proto::{IDEMPOTENCY_REPLAYED_HEADER, X_TX_ID_HEADER};

    use super::{
        idempotency_key_mismatch_error, organization_sandbox_policy, parse_sandbox_policy,
        replayed_idempotency_response, stored_idempotency_body,
    };

    async fn body_bytes(response: Response) -> Vec<u8> {
        match axum::body::to_bytes(response.into_body(), usize::MAX).await {
            Ok(body) => body.to_vec(),
            Err(error) => panic!("response body should be readable: {error}"),
        }
    }

    #[test]
    fn stored_idempotency_body_parses_json_and_falls_back_to_null() {
        assert_eq!(
            stored_idempotency_body(r#"{"status":"approved"}"#),
            serde_json::json!({"status": "approved"})
        );
        assert_eq!(stored_idempotency_body("not json"), Value::Null);
        assert_eq!(stored_idempotency_body(""), Value::Null);
    }

    #[tokio::test]
    async fn replayed_idempotency_response_preserves_status_body_and_replay_headers() {
        let response = replayed_idempotency_response(200, r#"{"ok":true}"#);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(IDEMPOTENCY_REPLAYED_HEADER)
                .map(axum::http::HeaderValue::as_bytes),
            Some(b"true".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .map(axum::http::HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        assert!(response.headers().get(X_TX_ID_HEADER).is_none());
        assert_eq!(body_bytes(response).await, br#"{"ok":true}"#.to_vec());
    }

    #[test]
    fn idempotency_key_mismatch_error_has_exact_conflict_details() {
        let error = idempotency_key_mismatch_error();
        assert_eq!(error.status(), 409);
        assert_eq!(error.code(), "IDEMPOTENCY_KEY_MISMATCH");
        assert_eq!(
            error.message(),
            "Idempotency-Key was reused with a different request body"
        );
        assert_eq!(error.reason(), None);
    }
    #[test]
    fn parse_sandbox_policy_applies_strict_and_cross_field_validation() {
        for invalid in [
            json!({"resources": {"cpu_cores": 0}}),
            json!({"network": {"secret_proxy_bindings": [{
                "mode": "base_url_rewrite",
                "local_upstream_env": "API_URL",
                "secret_id": "0193f1a0-7000-7000-8000-000000000002",
                "upstream_url": "https://api.example.com/v1",
                "inject_header": "x-api-key"
            }]}}),
            json!({"filesystem": {"read_only_mounts": ["/data,ro"]}}),
            json!({"network": {"egress_allowlist": ["api.example.com"]}}),
        ] {
            let parsed = parse_sandbox_policy(&invalid, "sandbox_policy");
            assert!(
                parsed.is_err(),
                "invalid policy must be rejected: {invalid}"
            );
            if let Err(error) = parsed {
                assert_eq!(error.status(), 422);
                assert_eq!(error.code(), "VALIDATION_FAILED");
            }
        }
        let Ok(valid) = parse_sandbox_policy(&json!({}), "sandbox_policy") else {
            panic!("empty object must be a valid default policy");
        };
        assert_eq!(valid, xfeat_core::SandboxPolicy::default());
    }
    #[test]
    fn policy_layers_parse_structurally_and_validate_after_effective_merge() {
        let binding = json!({"network": {"secret_proxy_bindings": [{
            "mode": "ephemeral_ca_mitm",
            "local_upstream_env": "HTTPS_PROXY",
            "secret_id": "0193f1a0-7000-7000-8000-000000000002",
            "upstream_url": "https://api.anthropic.com:443",
            "inject_header": "x-api-key"
        }]}});
        let ca = json!({"filesystem": {
            "rootfs_read_only": true,
            "read_only_mounts": ["/run/xfeat/ca-bundle.pem"]
        }});
        let binding_policy = match parse_sandbox_policy(&binding, "binding") {
            Ok(policy) => policy,
            Err(error) => panic!("binding layer must parse structurally: {}", error.message()),
        };
        let ca_policy = match parse_sandbox_policy(&ca, "ca") {
            Ok(policy) => policy,
            Err(error) => panic!("CA layer must parse structurally: {}", error.message()),
        };
        assert!(
            xfeat_core::SandboxPolicy::merge_floor_layers(&[
                binding_policy.clone(),
                ca_policy.clone()
            ])
            .is_ok()
        );
        assert!(
            xfeat_core::SandboxPolicy::merge_floor_layers(&[ca_policy, binding_policy.clone()])
                .is_ok()
        );
        let invalid_effective = xfeat_core::SandboxPolicy::merge_floor_layers(&[
            binding_policy,
            xfeat_core::SandboxPolicy::default(),
        ]);
        assert!(invalid_effective.is_err());
    }

    #[test]
    fn organization_policy_wrapper_must_be_an_object_and_accepts_null_policy() {
        for invalid in [json!([]), json!("string"), json!(42), json!(null)] {
            let error = match organization_sandbox_policy(&invalid) {
                Ok(_) => panic!("non-object organizations.policy must be rejected: {invalid}"),
                Err(error) => error,
            };
            assert_eq!(error.status(), 500);
            assert_eq!(error.code(), "INTERNAL_ERROR");
            assert!(error.reason().is_some());
        }
        for policy in [json!({}), json!({"sandbox_policy": null})] {
            let parsed = match organization_sandbox_policy(&policy) {
                Ok(policy) => policy,
                Err(error) => panic!("policy wrapper {policy} must parse: {}", error.message()),
            };
            assert_eq!(parsed, xfeat_core::SandboxPolicy::default());
        }
    }
}
