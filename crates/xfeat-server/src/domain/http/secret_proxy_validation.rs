//! Save-path validation for Secretless Proxy bindings and internal egress
//! allowlist entries.
//!
//! Save-time validation is shape, target-scope and caller-visibility checks:
//! every binding's single `upstream_url` `(https, host, port)` must be allowed
//! by the referenced secret's `allowed_hosts`, and the caller must hold
//! secret-management rights or explicit project/share visibility for the
//! referenced secret on every save path (including organization policies,
//! policy floors and team-scoped agents where `project_scope` is `None`).
//! Missing, unauthorized and host-mismatched references return one generic
//! `422 SECRET_PROXY_TARGET_NOT_ALLOWED` error so the response is not a
//! per-secret existence or allowed-host oracle. Platform denylist and operator
//! allowlist filtering remains a resolution-time decision in `xfeat-secrets`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::egress::{
    InternalEgressAllowlistEntry, allowed_hosts_allows, validate_internal_egress_allowlist,
};
use xfeat_core::{OrganizationId, SandboxPolicy, SecretProxyMode, UserId};
use xfeat_pg::TenantPrincipal;

use crate::auth::AuthError;
use crate::auth_context::AuthContext;
use crate::iam::IamService;

const TARGET_NOT_ALLOWED_CODE: &str = "SECRET_PROXY_TARGET_NOT_ALLOWED";

/// Stable, generic 422 error for a binding whose referenced secret is missing,
/// not visible/manageable by the caller, or does not allow the target. The
/// message intentionally carries no binding index, existence or host detail.
pub(crate) fn secret_proxy_target_not_allowed() -> AuthError {
    AuthError::new(
        422,
        TARGET_NOT_ALLOWED_CODE,
        "network.secret_proxy_bindings target is not allowed by a referenced secret",
    )
}

fn policy_bindings(policy: &SandboxPolicy) -> &[xfeat_core::SecretProxyBinding] {
    policy
        .network
        .as_ref()
        .and_then(|network| network.secret_proxy_bindings.as_deref())
        .unwrap_or(&[])
}

/// Parses and validates `organizations.policy.internal_egress_allowlist` from
/// a policy JSON value. Absent or null returns an empty list; any malformed
/// entry fails closed.
pub(crate) fn parse_internal_egress_allowlist_policy_value(
    policy: &Value,
) -> Result<Vec<InternalEgressAllowlistEntry>, String> {
    let Some(object) = policy.as_object() else {
        return Err("policy must be a JSON object".to_string());
    };
    let Some(value) = object.get("internal_egress_allowlist") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    parse_internal_egress_allowlist_value(value).map_err(|error| error.message().to_string())
}

/// Parses and validates a submitted `internal_egress_allowlist` JSON value.
pub(crate) fn parse_internal_egress_allowlist_value(
    value: &Value,
) -> Result<Vec<InternalEgressAllowlistEntry>, AuthError> {
    if !value.is_array() {
        return Err(AuthError::validation(
            "internal_egress_allowlist must be a JSON array",
        ));
    }
    let entries: Vec<InternalEgressAllowlistEntry> = serde_json::from_value(value.clone())
        .map_err(|_| {
            AuthError::validation(
                "internal_egress_allowlist entries must have exactly hostname, pinned_ip_cidr and port",
            )
        })?;
    validate_internal_egress_allowlist(&entries).map_err(|error| {
        AuthError::new(
            error.http_status(),
            error.code().to_string(),
            error.message().to_string(),
        )
    })?;
    Ok(entries)
}

#[derive(sqlx::FromRow)]
struct SecretScopeRow {
    id: Uuid,
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    allowed_hosts: Vec<String>,
}

fn can_manage_secret_secret_metadata(ctx: &AuthContext, row: &SecretScopeRow) -> bool {
    if ctx.require_not_auditor().is_err() {
        return false;
    }
    if ctx.organization_role.is_admin_or_owner() {
        return true;
    }
    row.project_id
        .is_some_and(|project_id| ctx.can_manage_project(project_id))
}

/// Which visibility rule applies when validating `secret_proxy_bindings` on a
/// save path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretBindingScope {
    /// Organization policy, policy floor and team-scoped agents: requires
    /// secret-management rights.
    Organization,
    /// Existing project/agent save: project-visible secret plus caller rights.
    Project(Uuid),
    /// Newly created project: only organization-scoped secrets (`project_id`
    /// null) are visible to a project that does not exist yet; requires
    /// secret-management rights (`project_scope = None` rule). They still have
    /// to be shared via `shareable_with_project_ids` before `FetchRunSecrets`
    /// delivers them.
    NewProject,
}

fn caller_may_bind_secret(
    ctx: &AuthContext,
    row: &SecretScopeRow,
    scope: SecretBindingScope,
) -> bool {
    let manage = can_manage_secret_secret_metadata(ctx, row);
    match scope {
        SecretBindingScope::Organization => manage,
        SecretBindingScope::NewProject => row.project_id.is_none() && manage,
        SecretBindingScope::Project(scope) => {
            let project_visible = row.project_id == Some(scope)
                || (row.project_id.is_none() && row.shareable_with_project_ids.contains(&scope));
            if !project_visible {
                return false;
            }
            manage
                || (row.project_id.is_none()
                    && row.shareable_with_project_ids.contains(&scope)
                    && ctx.can_manage_project(scope))
        }
    }
}

/// Validates every `network.secret_proxy_bindings` entry of `policy` inside an
/// already-open signed tenant connection and authenticated caller context.
pub(crate) async fn validate_secret_proxy_bindings_for_policy_with_context(
    connection: &mut PgConnection,
    ctx: &AuthContext,
    organization_id: OrganizationId,
    scope: SecretBindingScope,
    policy: &SandboxPolicy,
) -> Result<(), AuthError> {
    let bindings = policy_bindings(policy);
    if bindings.is_empty() {
        return Ok(());
    }
    let mut parsed_targets = Vec::with_capacity(bindings.len());
    let mut requested_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    for binding in bindings {
        let upstream = binding
            .parsed_upstream()
            .map_err(|_| secret_proxy_target_not_allowed())?;
        let secret_id = binding.secret_id.as_uuid();
        if seen_ids.insert(secret_id) {
            requested_ids.push(secret_id);
        }
        parsed_targets.push((secret_id, upstream));
    }

    let rows: Vec<SecretScopeRow> = sqlx::query_as(
        "SELECT id, project_id, shareable_with_project_ids, allowed_hosts \
         FROM secrets WHERE organization_id = $1::UUID AND id = ANY($2::UUID[])",
    )
    .bind(organization_id.as_uuid())
    .bind(&requested_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(crate::http_support::map_db_error)?;
    if rows.len() != requested_ids.len() {
        return Err(secret_proxy_target_not_allowed());
    }
    let mut by_id: HashMap<Uuid, SecretScopeRow> = HashMap::with_capacity(rows.len());
    for row in rows {
        by_id.insert(row.id, row);
    }
    for (secret_id, upstream) in parsed_targets {
        let Some(row) = by_id.get(&secret_id) else {
            return Err(secret_proxy_target_not_allowed());
        };
        if !caller_may_bind_secret(ctx, row, scope) {
            return Err(secret_proxy_target_not_allowed());
        }
        if !allowed_hosts_allows(
            &row.allowed_hosts,
            &upstream.scheme,
            &upstream.host,
            upstream.port,
        ) {
            return Err(secret_proxy_target_not_allowed());
        }
    }
    Ok(())
}

/// Validates every binding of `policy` using one signed tenant-scoped read and
/// a freshly loaded caller `AuthContext`. Callers must not hold another pooled
/// transaction open across this call; callers with an open tenant connection
/// use [`validate_secret_proxy_bindings_for_policy_with_context`] directly.
pub(crate) async fn validate_secret_proxy_bindings_for_policy(
    service: &IamService,
    requester_user_id: UserId,
    organization_id: Uuid,
    scope: SecretBindingScope,
    policy: &SandboxPolicy,
) -> Result<(), AuthError> {
    if policy_bindings(policy).is_empty() {
        return Ok(());
    }
    let organization_id =
        OrganizationId::from_uuid(organization_id).map_err(crate::domain::http::map_app_error)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(requester_user_id),
            &service.signer,
        )
        .await?;
    let result = async {
        let ctx = AuthContext::load(tx.connection(), requester_user_id, organization_id).await?;
        validate_secret_proxy_bindings_for_policy_with_context(
            tx.connection(),
            &ctx,
            organization_id,
            scope,
            policy,
        )
        .await
    }
    .await;
    tx.rollback().await?;
    result
}

/// Maps a core `SecretProxyMode` to the proto enum for `FetchRunSecrets`.
pub(crate) fn binding_mode_proto(
    mode: SecretProxyMode,
) -> xfeat_proto::worker_v1::SecretProxyBindingMode {
    match mode {
        SecretProxyMode::BaseUrlRewrite => {
            xfeat_proto::worker_v1::SecretProxyBindingMode::BaseUrlRewrite
        }
        SecretProxyMode::EphemeralCaMitm => {
            xfeat_proto::worker_v1::SecretProxyBindingMode::EphemeralCaMitm
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        parse_internal_egress_allowlist_policy_value, parse_internal_egress_allowlist_value,
    };

    #[test]
    fn allowlist_policy_value_parses_absent_and_rejects_malformed_entries() {
        assert!(parse_internal_egress_allowlist_policy_value(&json!({})).is_ok());
        assert!(
            parse_internal_egress_allowlist_policy_value(
                &json!({"internal_egress_allowlist": null})
            )
            .is_ok()
        );
        let valid = json!([{
            "hostname": "api.internal.test",
            "pinned_ip_cidr": "10.0.0.0/8",
            "port": 443
        }]);
        assert_eq!(
            parse_internal_egress_allowlist_policy_value(
                &json!({"internal_egress_allowlist": valid.clone()})
            )
            .map(|entries| entries.len()),
            Ok(1)
        );
        for bad in [
            json!("not-an-array"),
            json!([{"hostname": "API.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 443}]),
            json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.1/8", "port": 443}]),
            json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 0}]),
            json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 443, "extra": true}]),
        ] {
            let error = parse_internal_egress_allowlist_value(&bad);
            assert!(error.is_err(), "must reject {bad}");
            if let Err(error) = error {
                assert_eq!(error.status(), 422);
                assert_eq!(error.code(), "VALIDATION_FAILED");
            }
        }
    }
}
