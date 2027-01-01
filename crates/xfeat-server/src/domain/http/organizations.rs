//! Organization bootstrap saga, child organizations, policy floor and the
//! invitation lifecycle.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, SandboxPolicy, UserId};
use xfeat_pg::TenantPrincipal;
use xfeat_xtdb::{XtdbError, organization_database_name};

use super::{
    begin_bootstrap_idempotency_for_tx, bootstrap_replay_response, map_sql_error, parse_json_body,
    parse_organization_uuid, parse_sandbox_policy, validate_display_name, validate_slug,
};
use crate::auth::AuthError;
use crate::auth::crypto::random_bytes;
use crate::auth::invitation::{
    insert_initial_project_role, lock_pending_invitation, parse_initial_project_role_entries,
    resolve_invitation_token,
};
use crate::auth_context::list_user_organizations;
use crate::domain::http::secret_proxy_validation::{
    SecretBindingScope, parse_internal_egress_allowlist_value,
    validate_secret_proxy_bindings_for_policy,
};
use crate::domain::xtdb_schema::organization_database_initialization_sql;
use crate::http_support::load_context;
use crate::iam::IamService;
use crate::iam::http::{OrganizationView, fetch_organization_summary};
use crate::idempotency::{BootstrapIdempotencyStart, HttpReply, finish_bootstrap_pg_idempotency};
use crate::tenant_mutation::{MutationStart, TenantMutation, begin_tenant_mutation};

#[derive(sqlx::FromRow)]
struct ChildOrganizationRow {
    id: Uuid,
    slug: String,
    display_name: String,
    provisioning_status: String,
    parent_policy_floor: Value,
}

fn email_local_part(email: &str) -> Option<&str> {
    email.split_once('@').map(|(local, _)| local)
}

fn owner_profile_display_name(email: &str) -> String {
    email_local_part(email).unwrap_or(email).to_string()
}

pub(super) async fn fetch_organization_view_admin(
    connection: &mut PgConnection,
    organization_id: Uuid,
) -> Result<OrganizationView, AuthError> {
    let view = sqlx::query_as::<_, OrganizationView>(
        "SELECT id, parent_organization_id, slug, display_name, xtdb_isolation_mode, \
                xtdb_cluster_id, xtdb_database_name, provisioning_status, retention_days, \
                active_embedding_model, parent_policy_floor, policy \
         FROM organizations WHERE id = $1::UUID",
    )
    .bind(organization_id)
    .fetch_one(connection)
    .await?;
    Ok(view)
}

#[derive(Debug, Serialize)]
pub(super) struct OrganizationListItem {
    pub(super) id: Uuid,
    pub(super) parent_organization_id: Option<Uuid>,
    pub(super) slug: String,
    pub(super) display_name: String,
    pub(super) xtdb_isolation_mode: String,
    pub(super) xtdb_cluster_id: String,
    pub(super) xtdb_database_name: String,
    pub(super) provisioning_status: String,
    pub(super) retention_days: i32,
    pub(super) active_embedding_model: String,
    pub(super) parent_policy_floor: Value,
    pub(super) policy: Value,
    pub(super) role: crate::auth_context::OrganizationRole,
}

#[derive(Debug, Serialize)]
pub(super) struct OrganizationListResponse {
    items: Vec<OrganizationListItem>,
}

pub(super) async fn list_organizations(
    State(service): State<IamService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let entries =
        list_user_organizations(&service.pools, &service.signer, identity.user_id).await?;
    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut tx = service
            .pools
            .begin_tenant_tx(
                entry.organization_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await?;
        let summary = fetch_organization_summary(tx.connection()).await?;
        tx.rollback().await?;
        items.push(OrganizationListItem {
            id: summary.id,
            parent_organization_id: summary.parent_organization_id,
            slug: summary.slug,
            display_name: summary.display_name,
            xtdb_isolation_mode: summary.xtdb_isolation_mode,
            xtdb_cluster_id: summary.xtdb_cluster_id,
            xtdb_database_name: summary.xtdb_database_name,
            provisioning_status: summary.provisioning_status,
            retention_days: summary.retention_days,
            active_embedding_model: summary.active_embedding_model,
            parent_policy_floor: summary.parent_policy_floor,
            policy: summary.policy,
            role: entry.role,
        });
    }
    Ok((StatusCode::OK, Json(OrganizationListResponse { items })).into_response())
}

pub(super) async fn get_organization(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organization_id = parse_organization_uuid(organization_uuid)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let _ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    let summary = fetch_organization_summary(tx.connection()).await?;
    tx.rollback().await?;
    Ok((StatusCode::OK, Json(summary)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootstrapOrganizationRequest {
    slug: String,
    display_name: String,
    #[serde(default)]
    xtdb_cluster_id: Option<String>,
    #[serde(default)]
    xtdb_isolation_mode: Option<String>,
    #[serde(default)]
    retention_days: Option<i32>,
    #[serde(default)]
    policy: Option<Value>,
}

pub(super) async fn bootstrap_organization(
    State(service): State<IamService>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    if !service.bootstrap.allows(identity.email.as_deref()) {
        return Err(AuthError::forbidden(
            "ORGANIZATION_BOOTSTRAP_FORBIDDEN",
            "organization bootstrap requires self-serve policy or a bootstrap-admin email",
        ));
    }
    let request: BootstrapOrganizationRequest = parse_json_body(&body)?;
    let slug = validate_slug(&request.slug)?;
    let display_name = validate_display_name(&request.display_name)?;
    let owner_email = identity.email.clone();
    let owner_display_name = owner_email
        .as_deref()
        .and_then(email_local_part)
        .map(str::to_string)
        .filter(|value| !value.is_empty())
        .or_else(|| Some(display_name.clone()));
    let input = ProvisionOrganizationInput {
        parent_organization_id: None,
        slug,
        display_name,
        owner_user_id: identity.user_id.as_uuid(),
        owner_email: owner_email.or_else(|| Some(format!("user-{}@xfeat.local", identity.user_id))),
        owner_display_name,
        xtdb_cluster_id: request.xtdb_cluster_id,
        xtdb_isolation_mode: request.xtdb_isolation_mode,
        retention_days: request.retention_days.unwrap_or(90),
        policy: request.policy.unwrap_or_else(|| json!({})),
        parent_policy_floor: json!({}),
    };
    provision_organization(
        &service,
        identity.user_id,
        input,
        ProvisioningRequest {
            method: "POST",
            path: "/v1/organizations",
            headers: &headers,
            raw_body: &body,
        },
    )
    .await
}

struct ProvisioningRequest<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a HeaderMap,
    raw_body: &'a [u8],
}

pub(super) struct ProvisionOrganizationInput {
    slug: String,
    display_name: String,
    parent_organization_id: Option<Uuid>,
    owner_user_id: Uuid,
    owner_email: Option<String>,
    owner_display_name: Option<String>,
    xtdb_cluster_id: Option<String>,
    xtdb_isolation_mode: Option<String>,
    retention_days: i32,
    policy: Value,
    parent_policy_floor: Value,
}

pub(super) struct ClusterChoice {
    id: String,
    isolation_mode: String,
}

pub(super) async fn select_active_cluster(
    service: &IamService,
    requested_cluster_id: Option<&str>,
    requested_isolation_mode: Option<&str>,
) -> Result<ClusterChoice, AuthError> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, isolation_mode, log_backend FROM xtdb_clusters \
         WHERE is_active = true ORDER BY id",
    )
    .fetch_all(service.pools.admin())
    .await
    .map_err(map_sql_error)?;
    let row = rows
        .into_iter()
        .find(|(id, isolation_mode, _)| {
            requested_cluster_id.is_none_or(|requested| requested == id)
                && requested_isolation_mode.is_none_or(|requested| requested == isolation_mode)
        })
        .ok_or_else(|| {
            AuthError::new(
                422,
                "NO_ACTIVE_XTDB_CLUSTER",
                "no active xtdb_clusters row matches the requested isolation mode",
            )
        })?;
    Ok(ClusterChoice {
        id: row.0,
        isolation_mode: row.1,
    })
}

fn is_terminal_provisioning_error(error: &XtdbError) -> bool {
    match error {
        XtdbError::Config(_)
        | XtdbError::Validation(_)
        | XtdbError::SqlValidation { .. }
        | XtdbError::NotFound(_)
        | XtdbError::DagCycle => true,
        XtdbError::Provisioning(message) => {
            if message.contains("preflight reachability check failed") {
                return false;
            }
            message.contains("at its database limit")
                || message.contains("does not support")
                || message.contains("invalid")
                || message.contains("unknown")
        }
        XtdbError::Pool(_) | XtdbError::Postgres(_) | XtdbError::AssertConflict(_) => false,
    }
}

fn preflight_requires_terminal_marking(error: &XtdbError, resuming_existing: bool) -> bool {
    is_terminal_provisioning_error(error) && resuming_existing
}

fn provisioning_failure_auth_error(error: &XtdbError) -> AuthError {
    if is_terminal_provisioning_error(error) {
        AuthError::new(
            422,
            "ORGANIZATION_PROVISIONING_FAILED",
            "organization provisioning failed with a terminal error",
        )
        .with_reason(error.to_string())
    } else {
        AuthError::unavailable(format!(
            "organization provisioning failed with a retryable error: {error}"
        ))
    }
}

async fn mark_terminal_provisioning_failure(
    service: &IamService,
    organization_id: Uuid,
    organization_uuid_id: OrganizationId,
    owner_user_id: UserId,
) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE organizations SET provisioning_status = 'provisioning_failed' \
         WHERE id = $1::UUID",
    )
    .bind(organization_id)
    .execute(service.pools.admin())
    .await
    .map_err(map_sql_error)?;
    if let Ok(mut tenant_tx) = service
        .pools
        .begin_tenant_tx(
            organization_uuid_id,
            TenantPrincipal::InteractiveUser(owner_user_id),
            &service.signer,
        )
        .await
    {
        let _ =
            sqlx::query("DELETE FROM organization_memberships WHERE organization_id = $1::UUID")
                .bind(organization_id)
                .execute(tenant_tx.connection())
                .await;
        let _ =
            sqlx::query("DELETE FROM organization_user_profiles WHERE organization_id = $1::UUID")
                .bind(organization_id)
                .execute(tenant_tx.connection())
                .await;
        let _ = tenant_tx.commit().await;
    }
    Ok(())
}

struct ProvisioningFailureTarget {
    organization_id: Uuid,
    organization_uuid_id: OrganizationId,
    owner_user_id: UserId,
}

async fn fail_provisioning(
    service: &IamService,
    app_tx: sqlx::Transaction<'_, sqlx::Postgres>,
    provisioning_target: &ProvisioningFailureTarget,
    error: &XtdbError,
    mark_terminal: bool,
) -> Result<AuthError, AuthError> {
    if mark_terminal {
        mark_terminal_provisioning_failure(
            service,
            provisioning_target.organization_id,
            provisioning_target.organization_uuid_id,
            provisioning_target.owner_user_id,
        )
        .await?;
    }
    app_tx.rollback().await.map_err(map_sql_error)?;
    Ok(provisioning_failure_auth_error(error))
}

async fn provision_organization(
    service: &IamService,
    requester_user_id: UserId,
    input: ProvisionOrganizationInput,
    request: ProvisioningRequest<'_>,
) -> Result<Response, AuthError> {
    let router = service.xtdb.as_ref().ok_or_else(|| {
        AuthError::unavailable("XTDB tenant router is not configured on this server")
    })?;
    if input.retention_days <= 0 {
        return Err(AuthError::validation(
            "retention_days must be greater than 0",
        ));
    }
    if !input.policy.is_object() {
        return Err(AuthError::validation("policy must be a JSON object"));
    }
    if let Some(allowlist) = input.policy.get("internal_egress_allowlist")
        && !allowlist.is_null()
    {
        let _ = parse_internal_egress_allowlist_value(allowlist)?;
    }
    let parent_floor_layer = if input.parent_policy_floor.is_object() {
        SandboxPolicy::from_json_value_structure(input.parent_policy_floor.clone()).map_err(
            |_| AuthError::validation("parent_policy_floor must be a valid SandboxPolicy object"),
        )?
    } else {
        return Err(AuthError::validation(
            "parent_policy_floor must be a valid SandboxPolicy object",
        ));
    };
    let organization_layer = match input.policy.get("sandbox_policy") {
        None | Some(Value::Null) => SandboxPolicy::default(),
        Some(sandbox_policy) => SandboxPolicy::from_json_value_structure(sandbox_policy.clone())
            .map_err(|_| {
                AuthError::validation("policy.sandbox_policy must be a valid SandboxPolicy object")
            })?,
    };
    let effective_policy =
        SandboxPolicy::merge_floor_layers(&[parent_floor_layer, organization_layer])
            .map_err(super::map_app_error)?;
    // A newly provisioned organization (bootstrap or child) has no secrets yet,
    // so any saved binding is rejected fail-closed before opening the pooled
    // provisioning transaction (no nested tenant connection acquisition).
    if effective_policy
        .network
        .as_ref()
        .and_then(|network| network.secret_proxy_bindings.as_ref())
        .is_some_and(|bindings| !bindings.is_empty())
    {
        return Err(
            crate::domain::http::secret_proxy_validation::secret_proxy_target_not_allowed(),
        );
    }
    let key = super::idempotency_key_header(request.headers)?;
    if let Some(key) = key.as_deref() {
        crate::idempotency::validate_idempotency_key(key)?;
    }
    let principal_id = format!("user:{}", requester_user_id.as_uuid());

    let mut app_tx = service.pools.app().begin().await.map_err(map_sql_error)?;
    let pending = match begin_bootstrap_idempotency_for_tx(
        &mut app_tx,
        &principal_id,
        request.method,
        request.path,
        key.as_deref(),
        request.raw_body,
    )
    .await?
    {
        BootstrapIdempotencyStart::Execute(pending) => pending,
        BootstrapIdempotencyStart::Replayed(reply) => {
            app_tx.rollback().await.map_err(map_sql_error)?;
            return Ok(bootstrap_replay_response(reply, true));
        }
    };

    let cluster = match select_active_cluster(
        service,
        input.xtdb_cluster_id.as_deref(),
        input.xtdb_isolation_mode.as_deref(),
    )
    .await
    {
        Ok(cluster) => cluster,
        Err(error) => {
            app_tx.rollback().await.map_err(map_sql_error)?;
            return Err(error);
        }
    };
    if let Err(error) = router.cluster(&cluster.id) {
        app_tx.rollback().await.map_err(map_sql_error)?;
        return Err(AuthError::new(
            422,
            "ORGANIZATION_PROVISIONING_FAILED",
            "the selected xtdb_clusters row has no server-side XTDB configuration",
        )
        .with_reason(error.to_string()));
    }

    let existing: Option<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT id, provisioning_status, xtdb_cluster_id, xtdb_isolation_mode \
         FROM organizations WHERE slug = $1",
    )
    .bind(&input.slug)
    .fetch_optional(service.pools.admin())
    .await
    .map_err(map_sql_error)?;
    let mut resuming_existing = false;
    let (organization_id, cluster_id, cluster_isolation_mode) = match existing {
        Some((id, status, existing_cluster_id, existing_isolation_mode))
            if status == "provisioning" =>
        {
            resuming_existing = true;
            (id, existing_cluster_id, existing_isolation_mode)
        }
        Some((_, status, _, _)) if status == "active" => {
            app_tx.rollback().await.map_err(map_sql_error)?;
            return Err(AuthError::conflict(
                "ORGANIZATION_SLUG_EXISTS",
                "an organization with this slug already exists",
            ));
        }
        Some((_, _, _, _)) => {
            app_tx.rollback().await.map_err(map_sql_error)?;
            return Err(AuthError::conflict(
                "ORGANIZATION_PROVISIONING_FAILED",
                "a previous provisioning attempt failed and requires cleanup",
            ));
        }
        None => (
            Uuid::now_v7(),
            cluster.id.clone(),
            cluster.isolation_mode.clone(),
        ),
    };
    let database_name = organization_database_name(organization_id);
    let owner_user_id = UserId::from_uuid(input.owner_user_id)
        .map_err(|error| AuthError::validation(error.to_string()))?;

    let organization_uuid_id = OrganizationId::from_uuid(organization_id)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let provisioning_target = ProvisioningFailureTarget {
        organization_id,
        organization_uuid_id,
        owner_user_id,
    };

    if let Err(error) = router
        .preflight_provisioning(organization_id, &cluster_id)
        .await
    {
        return Err(fail_provisioning(
            service,
            app_tx,
            &provisioning_target,
            &error,
            preflight_requires_terminal_marking(&error, resuming_existing),
        )
        .await?);
    }

    let mut admin_tx = service.pools.admin().begin().await.map_err(map_sql_error)?;
    let existing_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM organizations WHERE id = $1::UUID")
            .bind(organization_id)
            .fetch_one(&mut *admin_tx)
            .await
            .map_err(map_sql_error)?;
    if existing_count == 0 {
        if let Some(parent_organization_id) = input.parent_organization_id {
            let parent_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1::UUID)",
            )
            .bind(parent_organization_id)
            .fetch_one(&mut *admin_tx)
            .await
            .map_err(map_sql_error)?;
            if !parent_exists {
                let _ = admin_tx.rollback().await;
                app_tx.rollback().await.map_err(map_sql_error)?;
                return Err(AuthError::not_found("parent organization not found"));
            }
        }
        sqlx::query(
            "INSERT INTO organizations \
             (id, parent_organization_id, slug, display_name, xtdb_isolation_mode, \
              xtdb_cluster_id, xtdb_database_name, provisioning_status, retention_days, \
              parent_policy_floor, policy) \
             VALUES ($1::UUID, $2, $3, $4, $5, $6, $7, 'provisioning', $8, $9, $10)",
        )
        .bind(organization_id)
        .bind(input.parent_organization_id)
        .bind(&input.slug)
        .bind(&input.display_name)
        .bind(&cluster_isolation_mode)
        .bind(&cluster_id)
        .bind(&database_name)
        .bind(input.retention_days)
        .bind(sqlx::types::Json(&input.parent_policy_floor))
        .bind(sqlx::types::Json(&input.policy))
        .execute(&mut *admin_tx)
        .await
        .map_err(map_sql_error)?;
    }
    admin_tx.commit().await.map_err(map_sql_error)?;

    // sync_watermarks is a tenant table under FORCE RLS; the provisioning
    // saga writes it under the signed organization_purge admin principal.
    let mut watermark_tx = service
        .pools
        .begin_tenant_tx(
            organization_uuid_id,
            TenantPrincipal::OrganizationPurge,
            &service.signer,
        )
        .await?;
    sqlx::query(
        "INSERT INTO sync_watermarks (organization_id) VALUES ($1::UUID) ON CONFLICT DO NOTHING",
    )
    .bind(organization_id)
    .execute(watermark_tx.connection())
    .await
    .map_err(map_sql_error)?;
    watermark_tx.commit().await?;
    sqlx::query("SELECT provision_organization_memory_partition($1::UUID)")
        .bind(organization_id)
        .execute(service.pools.admin())
        .await
        .map_err(map_sql_error)?;

    // Step 1b: creator/owner profile and organization_owner membership inside
    // the signed tenant transaction for the new organization.
    {
        let mut tenant_tx = service
            .pools
            .begin_tenant_tx(
                organization_uuid_id,
                TenantPrincipal::InteractiveUser(owner_user_id),
                &service.signer,
            )
            .await?;
        let profile: Option<Option<Uuid>> = sqlx::query_scalar(
            "SELECT organization_member_id FROM organization_user_profiles \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(organization_id)
        .bind(input.owner_user_id)
        .fetch_optional(tenant_tx.connection())
        .await?;
        if profile.is_none() {
            let email = input
                .owner_email
                .clone()
                .unwrap_or_else(|| format!("user-{}@xfeat.local", input.owner_user_id));
            let display_name = input
                .owner_display_name
                .clone()
                .unwrap_or_else(|| owner_profile_display_name(&email));
            let member_id = Uuid::now_v7();
            let salt = random_bytes(32)?;
            sqlx::query(
                "INSERT INTO organization_user_profiles \
                 (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
                 VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6)",
            )
            .bind(organization_id)
            .bind(input.owner_user_id)
            .bind(member_id)
            .bind(&email)
            .bind(&display_name)
            .bind(&salt)
            .execute(tenant_tx.connection())
            .await
            .map_err(map_sql_error)?;
        }
        sqlx::query(
            "INSERT INTO organization_memberships (organization_id, user_id, role) \
             VALUES ($1::UUID, $2::UUID, 'organization_owner') \
             ON CONFLICT (organization_id, user_id) DO UPDATE SET role = 'organization_owner'",
        )
        .bind(organization_id)
        .bind(input.owner_user_id)
        .execute(tenant_tx.connection())
        .await
        .map_err(map_sql_error)?;
        tenant_tx.commit().await?;
    }

    // Step 2: idempotent ATTACH + base organization documents in XTDB.
    let mut initialization_sql = organization_database_initialization_sql();
    initialization_sql.push(format!(
        "INSERT INTO organization_controls RECORDS {{ _id: {}, organization_id: {}, \
         xtdb_storage_kms_key_reference: {}, worker_cache_kms_key_reference: NULL, cache_epoch: 0::BIGINT }};",
        super::sql_literal(&format!("organization:{organization_id}")),
        super::uuid_literal(organization_id),
        super::sql_literal(&format!("kms://xtdb/storage/{organization_id}")),
    ));
    initialization_sql.push(format!(
        "INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: {}, version: 0 }};",
        super::sql_literal(&format!("teams:{organization_id}")),
        super::uuid_literal(organization_id),
    ));
    initialization_sql.push(format!(
        "INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: {}, version: 0 }};",
        super::sql_literal(&format!("repositories:{organization_id}")),
        super::uuid_literal(organization_id),
    ));
    let provision_result = router
        .provision_organization_database(organization_id, &cluster_id, &initialization_sql)
        .await;
    if let Err(error) = provision_result {
        return Err(fail_provisioning(
            service,
            app_tx,
            &provisioning_target,
            &error,
            is_terminal_provisioning_error(&error),
        )
        .await?);
    }

    // Step 4: verify the per-organization storage prefix/topics/paths before
    // marking the organization active.
    if let Err(error) = router.verify_organization_storage_prefix(organization_id, &cluster_id) {
        return Err(fail_provisioning(
            service,
            app_tx,
            &provisioning_target,
            &error,
            is_terminal_provisioning_error(&error),
        )
        .await?);
    }

    sqlx::query("UPDATE organizations SET provisioning_status = 'active' WHERE id = $1::UUID")
        .bind(organization_id)
        .execute(service.pools.admin())
        .await
        .map_err(map_sql_error)?;

    let mut admin_conn = service
        .pools
        .admin()
        .acquire()
        .await
        .map_err(map_sql_error)?;
    let view = fetch_organization_view_admin(&mut admin_conn, organization_id).await?;
    drop(admin_conn);
    let reply = HttpReply {
        status: 201,
        body: serde_json::to_value(view)?,
    };
    finish_bootstrap_pg_idempotency(&mut app_tx, &pending, &reply).await?;
    app_tx.commit().await.map_err(map_sql_error)?;
    Ok(bootstrap_replay_response(reply, false))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateChildOrganizationRequest {
    slug: String,
    display_name: String,
    #[serde(default)]
    owner_user_id: Option<Uuid>,
    #[serde(default)]
    owner_email: Option<String>,
    #[serde(default)]
    owner_display_name: Option<String>,
    #[serde(default)]
    xtdb_cluster_id: Option<String>,
    #[serde(default)]
    xtdb_isolation_mode: Option<String>,
    #[serde(default)]
    retention_days: Option<i32>,
    #[serde(default)]
    policy: Option<Value>,
    #[serde(default)]
    parent_policy_floor: Option<Value>,
}

pub(super) async fn create_child_organization(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(parent_uuid): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let parent_organization_id = parse_organization_uuid(parent_uuid)?;
    let request: CreateChildOrganizationRequest = parse_json_body(&body)?;
    let slug = validate_slug(&request.slug)?;
    let display_name = validate_display_name(&request.display_name)?;
    let owner_user_id = request.owner_user_id.unwrap_or(identity.user_id.as_uuid());

    let mut tx = service
        .pools
        .begin_tenant_tx(
            parent_organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, identity.user_id, parent_organization_id).await?;
    ctx.require_organization_owner()?;
    let profile: Option<(Option<String>, Option<String>, bool)> = sqlx::query_as(
        "SELECT email, display_name, is_erased FROM organization_user_profiles \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(parent_organization_id.as_uuid())
    .bind(owner_user_id)
    .fetch_optional(tx.connection())
    .await?;
    tx.rollback().await?;
    let Some((profile_email, profile_display_name, is_erased)) = profile else {
        return Err(AuthError::validation(
            "owner_user_id has no profile in the parent organization",
        ));
    };
    if is_erased {
        return Err(AuthError::validation(
            "owner_user_id has an erased profile in the parent organization",
        ));
    }
    let owner_email = request
        .owner_email
        .or(profile_email)
        .or_else(|| identity.email.clone())
        .or_else(|| Some(format!("user-{owner_user_id}@xfeat.local")));
    let owner_display_name = request
        .owner_display_name
        .or(profile_display_name)
        .or_else(|| {
            owner_email
                .as_deref()
                .and_then(email_local_part)
                .map(str::to_string)
        });
    let floor = request.parent_policy_floor.unwrap_or_else(|| json!({}));
    let parent_floor_layer =
        SandboxPolicy::from_json_value_structure(floor.clone()).map_err(|_| {
            AuthError::validation("parent_policy_floor must be a valid SandboxPolicy object")
        })?;
    let policy = request.policy.unwrap_or_else(|| json!({}));
    let organization_layer = match policy.get("sandbox_policy") {
        None | Some(Value::Null) => SandboxPolicy::default(),
        Some(sandbox_policy) => SandboxPolicy::from_json_value_structure(sandbox_policy.clone())
            .map_err(|_| {
                AuthError::validation("policy.sandbox_policy must be a valid SandboxPolicy object")
            })?,
    };
    SandboxPolicy::merge_floor_layers(&[parent_floor_layer, organization_layer])
        .map_err(super::map_app_error)?;
    let input = ProvisionOrganizationInput {
        parent_organization_id: Some(parent_organization_id.as_uuid()),
        slug,
        display_name,
        owner_user_id,
        owner_email,
        owner_display_name,
        xtdb_cluster_id: request.xtdb_cluster_id,
        xtdb_isolation_mode: request.xtdb_isolation_mode,
        retention_days: request.retention_days.unwrap_or(90),
        policy,
        parent_policy_floor: floor,
    };
    let children_path = format!("/v1/organizations/{parent_uuid}/children");
    provision_organization(
        &service,
        identity.user_id,
        input,
        ProvisioningRequest {
            method: "POST",
            path: &children_path,
            headers: &headers,
            raw_body: &body,
        },
    )
    .await
}

#[derive(Debug, Serialize)]
pub(super) struct ChildOrganizationView {
    id: Uuid,
    parent_organization_id: Uuid,
    slug: String,
    display_name: String,
    provisioning_status: String,
    parent_policy_floor: Value,
}

#[derive(Debug, Serialize)]
pub(super) struct ChildOrganizationListResponse {
    items: Vec<ChildOrganizationView>,
}

pub(super) async fn list_child_organizations(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(parent_uuid): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let parent_organization_id = parse_organization_uuid(parent_uuid)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            parent_organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let _ctx = load_context(&mut tx, identity.user_id, parent_organization_id).await?;
    let rows: Result<Vec<ChildOrganizationRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, slug, display_name, provisioning_status, parent_policy_floor \
         FROM list_child_organizations() ORDER BY id",
    )
    .fetch_all(tx.connection())
    .await;
    tx.rollback().await?;
    let rows = rows.map_err(|error| {
        if error
            .as_database_error()
            .and_then(|database_error| database_error.code())
            .is_some_and(|code| code == "42501")
        {
            AuthError::forbidden(
                "ORGANIZATION_OWNER_REQUIRED",
                "only the parent organization_owner may list child organizations",
            )
        } else {
            map_sql_error(error)
        }
    })?;
    let items = rows
        .into_iter()
        .map(|row| ChildOrganizationView {
            id: row.id,
            parent_organization_id: parent_uuid,
            slug: row.slug,
            display_name: row.display_name,
            provisioning_status: row.provisioning_status,
            parent_policy_floor: row.parent_policy_floor,
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(ChildOrganizationListResponse { items }),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdatePolicyFloorRequest {
    parent_policy_floor: Value,
    #[serde(default)]
    child_organization_id: Option<Uuid>,
}

fn parse_proposed_policy_floor(value: &Value) -> Result<SandboxPolicy, AuthError> {
    parse_sandbox_policy(value, "parent_policy_floor")
}

fn parse_stored_policy_floor(value: Value) -> Result<SandboxPolicy, AuthError> {
    SandboxPolicy::from_json_value_structure(value).map_err(|error| {
        AuthError::internal(format!(
            "stored parent policy floor is invalid: {}",
            error.message()
        ))
    })
}

fn validate_policy_floor_not_weakened(
    current: &SandboxPolicy,
    proposed: &SandboxPolicy,
) -> Result<(), AuthError> {
    current
        .merge_floor(proposed)
        .map_err(super::map_app_error)?;
    Ok(())
}

/// Accepts either `PATCH /v1/organizations/{child}/policy-floor` (path is the
/// child organization) or `PATCH /v1/organizations/{parent}/policy-floor` with
/// `child_organization_id` in the body.
pub(super) async fn update_child_policy_floor(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(path_uuid): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdatePolicyFloorRequest = parse_json_body(&body)?;
    let proposed = parse_proposed_policy_floor(&request.parent_policy_floor)?;
    let proposed_policy = serde_json::to_value(&proposed)?;

    let (parent_organization_id, child_uuid) = if let Some(child_uuid) =
        request.child_organization_id
    {
        let parent_id = parse_organization_uuid(path_uuid)?;
        let mut tx = service
            .pools
            .begin_tenant_tx(
                parent_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await?;
        let ctx = load_context(&mut tx, identity.user_id, parent_id).await?;
        ctx.require_organization_owner()?;
        let current_row: Option<(Uuid, Value)> = sqlx::query_as(
            "SELECT id, parent_policy_floor FROM list_child_organizations() WHERE id = $1::UUID",
        )
        .bind(child_uuid)
        .fetch_optional(tx.connection())
        .await?;
        tx.rollback().await?;
        let Some((_, current_floor)) = current_row else {
            return Err(AuthError::not_found("child organization not found"));
        };
        let current = parse_stored_policy_floor(current_floor)?;
        validate_policy_floor_not_weakened(&current, &proposed)?;
        (parent_id, child_uuid)
    } else {
        let child_uuid = path_uuid;
        let entries =
            list_user_organizations(&service.pools, &service.signer, identity.user_id).await?;
        let mut parent_organization: Option<OrganizationId> = None;
        for entry in entries {
            if !entry.role.is_owner() {
                continue;
            }
            let mut tx = service
                .pools
                .begin_tenant_tx(
                    entry.organization_id,
                    TenantPrincipal::InteractiveUser(identity.user_id),
                    &service.signer,
                )
                .await?;
            let rows: Vec<(Uuid, Value)> = sqlx::query_as(
                "SELECT id, parent_policy_floor FROM list_child_organizations() WHERE id = $1::UUID",
            )
            .bind(child_uuid)
            .fetch_all(tx.connection())
            .await
            .unwrap_or_default();
            tx.rollback().await?;
            if let Some((_, current_floor)) = rows.into_iter().next() {
                let current = parse_stored_policy_floor(current_floor)?;
                validate_policy_floor_not_weakened(&current, &proposed)?;
                parent_organization = Some(entry.organization_id);
                break;
            }
        }
        let Some(parent_id) = parent_organization else {
            return Err(AuthError::not_found(
                "child organization not found under an organization owned by the caller",
            ));
        };
        (parent_id, child_uuid)
    };

    validate_secret_proxy_bindings_for_policy(
        &service,
        identity.user_id,
        child_uuid,
        SecretBindingScope::Organization,
        &proposed,
    )
    .await?;
    let mut mutation = match begin_tenant_mutation(
        &service,
        identity.user_id,
        parent_organization_id,
        "PATCH",
        &format!("/v1/organizations/{path_uuid}/policy-floor"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let ctx = load_context(
        mutation.transaction(),
        identity.user_id,
        parent_organization_id,
    )
    .await?;
    ctx.require_organization_owner()?;
    let current_row: Option<(Uuid, Value)> = sqlx::query_as(
        "SELECT id, parent_policy_floor FROM list_child_organizations() WHERE id = $1::UUID",
    )
    .bind(child_uuid)
    .fetch_optional(mutation.connection())
    .await?;
    let Some((_, current_floor)) = current_row else {
        return Err(AuthError::not_found("child organization not found"));
    };
    let current = parse_stored_policy_floor(current_floor)?;
    validate_policy_floor_not_weakened(&current, &proposed)?;
    sqlx::query("SELECT update_child_policy_floor($1::UUID, $2::JSONB)")
        .bind(child_uuid)
        .bind(sqlx::types::Json(&proposed_policy))
        .execute(mutation.connection())
        .await
        .map_err(map_sql_error)?;
    let reply = HttpReply {
        status: 200,
        body: json!({
            "child_organization_id": child_uuid,
            "parent_policy_floor": proposed_policy,
        }),
    };
    mutation.finish(reply).await
}

#[derive(Debug, Serialize)]
pub(super) struct InvitationView {
    id: Uuid,
    organization_id: Uuid,
    invited_email: String,
    role: crate::auth_context::OrganizationRole,
    initial_project_roles: Value,
    invited_by_user_id: Uuid,
    expires_at: DateTime<Utc>,
    accepted_at: Option<DateTime<Utc>>,
    accepted_by_user_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct InvitationListResponse {
    items: Vec<InvitationView>,
}

#[derive(sqlx::FromRow)]
struct InvitationRow {
    id: Uuid,
    organization_id: Uuid,
    invited_email: String,
    role: String,
    initial_project_roles: Value,
    invited_by_user_id: Uuid,
    expires_at: DateTime<Utc>,
    accepted_at: Option<DateTime<Utc>>,
    accepted_by_user_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

fn parse_invitation_role(raw: &str) -> Result<crate::auth_context::OrganizationRole, AuthError> {
    crate::auth_context::OrganizationRole::parse(raw)
        .ok_or_else(|| AuthError::internal(format!("unexpected invitation role '{raw}'")))
}

fn invitation_view(row: InvitationRow) -> Result<InvitationView, AuthError> {
    let role = parse_invitation_role(&row.role)?;
    Ok(InvitationView {
        id: row.id,
        organization_id: row.organization_id,
        invited_email: row.invited_email,
        role,
        initial_project_roles: row.initial_project_roles,
        invited_by_user_id: row.invited_by_user_id,
        expires_at: row.expires_at,
        accepted_at: row.accepted_at,
        accepted_by_user_id: row.accepted_by_user_id,
        created_at: row.created_at,
    })
}

pub(super) async fn list_invitations(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organization_id = parse_organization_uuid(organization_uuid)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    ctx.require_organization_admin()?;
    let rows: Vec<InvitationRow> = sqlx::query_as(
        "SELECT id, organization_id, invited_email, role, initial_project_roles, \
                invited_by_user_id, expires_at, accepted_at, accepted_by_user_id, created_at \
         FROM organization_invitations WHERE organization_id = $1::UUID \
         ORDER BY created_at DESC, id DESC",
    )
    .bind(organization_id.as_uuid())
    .fetch_all(tx.connection())
    .await?;
    tx.rollback().await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(invitation_view(row)?);
    }
    Ok((StatusCode::OK, Json(InvitationListResponse { items })).into_response())
}

#[derive(Debug, Deserialize)]
pub(super) struct DeleteInvitationQuery {
    #[serde(default)]
    invitation_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteInvitationRequest {
    invitation_id: Uuid,
}

pub(super) async fn delete_invitation(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(organization_uuid): Path<Uuid>,
    Query(query): Query<DeleteInvitationQuery>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let organization_id = parse_organization_uuid(organization_uuid)?;
    let invitation_id = match query.invitation_id {
        Some(id) => id,
        None => {
            let request: DeleteInvitationRequest = parse_json_body(&body)?;
            request.invitation_id
        }
    };
    let mut mutation = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &format!("/v1/organizations/{organization_uuid}/invitations"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let ctx = load_context(mutation.transaction(), identity.user_id, organization_id).await?;
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_invitations \
         WHERE organization_id = $1::UUID AND id = $2::UUID FOR UPDATE",
    )
    .bind(organization_id.as_uuid())
    .bind(invitation_id)
    .fetch_optional(mutation.connection())
    .await?;
    let Some(role) = role
        .as_deref()
        .and_then(crate::auth_context::OrganizationRole::parse)
    else {
        return Err(AuthError::not_found("invitation not found"));
    };
    ctx.require_can_manage_membership_role(Some(role), role)?;
    sqlx::query(
        "DELETE FROM organization_invitations WHERE organization_id = $1::UUID AND id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(invitation_id)
    .execute(mutation.connection())
    .await
    .map_err(map_sql_error)?;
    let reply = HttpReply {
        status: 204,
        body: Value::Null,
    };
    mutation.finish(reply).await
}

#[derive(Debug, Serialize)]
pub(super) struct AcceptedProjectRoleView {
    project_id: Uuid,
    project_role: crate::auth_context::ProjectRole,
}

#[derive(Debug, Serialize)]
pub(super) struct InvitationAcceptedView {
    organization_id: Uuid,
    invitation_id: Uuid,
    user_id: Uuid,
    organization_member_id: Uuid,
    role: crate::auth_context::OrganizationRole,
    project_roles: Vec<AcceptedProjectRoleView>,
    accepted_at: DateTime<Utc>,
}

fn initial_project_roles_for_acceptance(
    role: crate::auth_context::OrganizationRole,
    value: &Value,
) -> Result<Vec<AcceptedProjectRoleView>, AuthError> {
    if role == crate::auth_context::OrganizationRole::OrganizationAuditor {
        return Ok(Vec::new());
    }
    let entries = value
        .as_array()
        .ok_or_else(|| AuthError::internal("stored initial_project_roles is not an array"))?;
    let parsed = parse_initial_project_role_entries(entries)?;
    let mut roles = Vec::with_capacity(parsed.len());
    for entry in parsed {
        let project_role = crate::auth_context::ProjectRole::parse(&entry.project_role)
            .ok_or_else(|| {
                AuthError::validation("initial_project_roles contains an invalid project_role")
            })?;
        roles.push(AcceptedProjectRoleView {
            project_id: entry.project_id,
            project_role,
        });
    }
    Ok(roles)
}

pub(super) async fn accept_invitation(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let token = token.trim();
    if token.is_empty() {
        return Err(AuthError::validation("invitation token must not be empty"));
    }
    let Some(resolved) = resolve_invitation_token(service.pools.app(), token)
        .await
        .map_err(map_sql_error)?
    else {
        return Err(AuthError::invalid_invitation_token());
    };
    let token_hash = resolved.token_sha256;
    let organization_uuid = resolved.organization_uuid;
    let invitation_id = resolved.invitation_uuid;
    let organization_id = parse_organization_uuid(organization_uuid)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let idempotency_path = format!("/v1/invitations/{token_hash}/accept");
    let key = super::idempotency_key_header(&headers)?;
    if let Some(key) = key.as_deref() {
        crate::idempotency::validate_idempotency_key(key)?;
    }
    let principal_id = format!("user:{}", identity.user_id.as_uuid());
    let pending = match begin_bootstrap_idempotency_for_tx(
        tx.connection(),
        &principal_id,
        "POST",
        &idempotency_path,
        key.as_deref(),
        b"",
    )
    .await?
    {
        BootstrapIdempotencyStart::Execute(pending) => pending,
        BootstrapIdempotencyStart::Replayed(reply) => {
            tx.rollback().await?;
            return Ok(bootstrap_replay_response(reply, true));
        }
    };
    let Some(invitation_row) = lock_pending_invitation(
        tx.connection(),
        invitation_id,
        &token_hash,
        organization_uuid,
    )
    .await?
    else {
        return Err(AuthError::invalid_invitation_token());
    };
    let invited_email = invitation_row.invited_email;
    let role = invitation_row.role;
    let initial_project_roles = invitation_row.initial_project_roles;
    if identity.mode == crate::AuthMode::Oidc {
        let Some(email) = identity.email.as_deref() else {
            return Err(AuthError::forbidden(
                "INVITATION_EMAIL_UNVERIFIED",
                "the OIDC identity has no verified email claim",
            ));
        };
        if !email.trim().eq_ignore_ascii_case(invited_email.trim()) {
            return Err(AuthError::forbidden(
                "INVITATION_EMAIL_MISMATCH",
                "the verified email claim does not match the invitation email",
            ));
        }
    }
    let candidate_role = parse_invitation_role(&role)?;
    let project_roles =
        initial_project_roles_for_acceptance(candidate_role, &initial_project_roles)?;
    let existing_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID)",
    )
    .bind(organization_uuid)
    .bind(identity.user_id.as_uuid())
    .fetch_one(tx.connection())
    .await?;
    if existing_membership {
        return Err(AuthError::conflict(
            "MEMBERSHIP_ALREADY_EXISTS",
            "the authenticated user is already a member of this organization",
        ));
    }
    let existing_profile: Option<Option<Uuid>> = sqlx::query_scalar(
        "SELECT organization_member_id FROM organization_user_profiles \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID AND NOT is_erased",
    )
    .bind(organization_uuid)
    .bind(identity.user_id.as_uuid())
    .fetch_optional(tx.connection())
    .await?;
    let organization_member_id = match existing_profile {
        Some(Some(member_id)) => member_id,
        Some(None) => {
            return Err(AuthError::internal(
                "existing profile has no organization_member_id",
            ));
        }
        None => {
            let normalized_email = invited_email.trim().to_lowercase();
            let display_name = email_local_part(&normalized_email)
                .map(str::to_string)
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| normalized_email.clone());
            let member_id = Uuid::now_v7();
            let salt = random_bytes(32)?;
            sqlx::query(
                "INSERT INTO organization_user_profiles \
                 (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
                 VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6)",
            )
            .bind(organization_uuid)
            .bind(identity.user_id.as_uuid())
            .bind(member_id)
            .bind(&normalized_email)
            .bind(&display_name)
            .bind(&salt)
            .execute(tx.connection())
            .await
            .map_err(map_sql_error)?;
            member_id
        }
    };
    let accepted: Option<DateTime<Utc>> = sqlx::query_scalar(
        "UPDATE organization_invitations \
         SET accepted_at = now(), accepted_by_user_id = $1::UUID \
         WHERE id = $2::UUID AND token_sha256 = $3 AND accepted_at IS NULL \
         RETURNING accepted_at",
    )
    .bind(identity.user_id.as_uuid())
    .bind(invitation_id)
    .bind(&token_hash)
    .fetch_optional(tx.connection())
    .await?;
    let Some(accepted_at) = accepted else {
        return Err(AuthError::unauthenticated(
            "INVALID_INVITATION_TOKEN",
            "invitation token was already redeemed",
        ));
    };
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1::UUID, $2::UUID, $3)",
    )
    .bind(organization_uuid)
    .bind(identity.user_id.as_uuid())
    .bind(candidate_role.as_str())
    .execute(tx.connection())
    .await
    .map_err(map_sql_error)?;
    for assignment in &project_roles {
        insert_initial_project_role(
            tx.connection(),
            organization_uuid,
            identity.user_id.as_uuid(),
            assignment.project_id,
            assignment.project_role.as_str(),
        )
        .await
        .map_err(map_sql_error)?;
    }
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(InvitationAcceptedView {
            organization_id: organization_uuid,
            invitation_id,
            user_id: identity.user_id.as_uuid(),
            organization_member_id,
            role: candidate_role,
            project_roles,
            accepted_at,
        })?,
    };
    finish_bootstrap_pg_idempotency(tx.connection(), &pending, &reply).await?;
    tx.commit().await?;
    Ok(bootstrap_replay_response(reply, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_local_part_splits_at_first_at_sign() {
        assert_eq!(email_local_part("alice@example.com"), Some("alice"));
        assert_eq!(email_local_part("a@b@c"), Some("a"));
        assert_eq!(email_local_part("@example.com"), Some(""));
        assert_eq!(email_local_part("no-at-sign"), None);
    }

    #[test]
    fn owner_profile_display_name_keeps_no_at_sign_emails() {
        assert_eq!(owner_profile_display_name("alice@example.com"), "alice");
        assert_eq!(owner_profile_display_name("no-at-sign"), "no-at-sign");
    }

    #[test]
    fn parse_proposed_policy_floor_accepts_empty_object() {
        let Ok(policy) = parse_proposed_policy_floor(&json!({})) else {
            panic!("empty object must parse as the default SandboxPolicy");
        };
        assert_eq!(policy, SandboxPolicy::default());
    }

    #[test]
    fn parse_proposed_policy_floor_reports_validation_error() {
        let Err(error) = parse_proposed_policy_floor(&json!({"version": "invalid"})) else {
            panic!("invalid policy must be rejected");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert!(
            error
                .message()
                .starts_with("parent_policy_floor is not a valid SandboxPolicy: ")
        );
    }

    #[test]
    fn parse_stored_policy_floor_accepts_value_and_reports_internal_error() {
        let Ok(policy) = parse_stored_policy_floor(json!({})) else {
            panic!("empty object must parse as the default SandboxPolicy");
        };
        assert_eq!(policy, SandboxPolicy::default());
        let Err(error) = parse_stored_policy_floor(json!({"unknown_field": true})) else {
            panic!("invalid stored policy must be rejected");
        };
        assert_eq!(error.status(), 500);
        assert_eq!(error.code(), "INTERNAL_ERROR");
        assert_eq!(error.message(), "authentication service error");
        let Some(reason) = error.reason() else {
            panic!("stored policy error must carry a reason");
        };
        assert!(reason.starts_with("stored parent policy floor is invalid: "));
    }

    #[test]
    fn validate_policy_floor_not_weakened_accepts_tightening_and_rejects_weakening() {
        let current = SandboxPolicy::default();
        let proposed = SandboxPolicy {
            require_attested_sandbox: Some(true),
            ..SandboxPolicy::default()
        };
        assert!(validate_policy_floor_not_weakened(&current, &proposed).is_ok());
        let current = SandboxPolicy {
            require_attested_sandbox: Some(true),
            ..SandboxPolicy::default()
        };
        let weaker = SandboxPolicy {
            require_attested_sandbox: Some(false),
            ..SandboxPolicy::default()
        };
        let Err(error) = validate_policy_floor_not_weakened(&current, &weaker) else {
            panic!("weaker policy must be rejected");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        assert_eq!(
            error.message(),
            "child policy weakens parent restriction: require_attested_sandbox"
        );
    }

    #[test]
    fn provisioning_failure_auth_error_maps_terminal_error_to_422() {
        let xtdb_error = XtdbError::Config("missing node configuration".to_string());
        let error = provisioning_failure_auth_error(&xtdb_error);
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "ORGANIZATION_PROVISIONING_FAILED");
        assert_eq!(
            error.message(),
            "organization provisioning failed with a terminal error"
        );
        let expected_reason = xtdb_error.to_string();
        assert_eq!(error.reason(), Some(expected_reason.as_str()));
    }

    #[test]
    fn provisioning_failure_auth_error_maps_retryable_error_to_503() {
        let xtdb_error = XtdbError::Pool("pool unavailable".to_string());
        let error = provisioning_failure_auth_error(&xtdb_error);
        assert_eq!(error.status(), 503);
        assert_eq!(error.code(), "UNAVAILABLE");
        assert_eq!(error.message(), "authentication service unavailable");
        let Some(reason) = error.reason() else {
            panic!("retryable provisioning error must carry a reason");
        };
        assert!(reason.starts_with("organization provisioning failed with a retryable error: "));
    }

    #[test]
    fn preflight_requires_terminal_marking_only_when_resuming() {
        let terminal_error = XtdbError::Config("missing node configuration".to_string());
        let retryable_error = XtdbError::Pool("pool unavailable".to_string());
        assert!(preflight_requires_terminal_marking(&terminal_error, true));
        assert!(!preflight_requires_terminal_marking(&terminal_error, false));
        assert!(!preflight_requires_terminal_marking(&retryable_error, true));
    }

    #[test]
    fn parse_invitation_role_accepts_known_roles_and_rejects_unknown_roles() {
        let Ok(role) = parse_invitation_role("organization_owner") else {
            panic!("known role must parse");
        };
        assert_eq!(
            role,
            crate::auth_context::OrganizationRole::OrganizationOwner
        );
        let Err(error) = parse_invitation_role("unknown_role") else {
            panic!("unknown role must be rejected");
        };
        assert_eq!(error.status(), 500);
        assert_eq!(error.code(), "INTERNAL_ERROR");
        assert_eq!(
            error.reason(),
            Some("unexpected invitation role 'unknown_role'")
        );
    }

    #[test]
    fn invalid_or_expired_invitation_token_has_expected_envelope() {
        let error = AuthError::invalid_invitation_token();
        assert_eq!(error.status(), 401);
        assert_eq!(error.code(), "INVALID_INVITATION_TOKEN");
        assert_eq!(error.message(), "invalid or expired invitation token");
        assert_eq!(error.reason(), None);
    }
    #[test]
    fn strict_policy_floor_parsers_reject_cross_field_invalid_policies() {
        for invalid in [
            json!({"resources": {"cpu_cores": 0}}),
            json!({"network": {"secret_proxy_bindings": [{
                "mode": "base_url_rewrite",
                "local_upstream_env": "API_URL",
                "secret_id": "0193f1a0-7000-7000-8000-000000000002",
                "upstream_url": "http://api.example.com/v1",
                "inject_header": "x-api-key"
            }]}}),
            json!({"filesystem": {"workspace_mount": {"path": "/proc", "mode": "rw", "ephemeral": true}}}),
            json!({"isolation": {"required_isolation_tier": "host_direct"}}),
        ] {
            let proposed = parse_proposed_policy_floor(&invalid);
            assert!(
                proposed.is_err(),
                "proposed policy must be rejected: {invalid}"
            );
            if let Err(error) = proposed {
                assert_eq!(error.status(), 422);
                assert_eq!(error.code(), "VALIDATION_FAILED");
            }
            let stored = parse_stored_policy_floor(invalid.clone());
            assert!(stored.is_err(), "stored policy must be rejected: {invalid}");
            if let Err(error) = stored {
                assert_eq!(error.status(), 500);
                assert_eq!(error.code(), "INTERNAL_ERROR");
            }
        }
    }
    #[test]
    fn policy_floor_layers_validate_only_after_effective_merge() {
        let binding_layer = json!({"network": {"secret_proxy_bindings": [{
            "mode": "ephemeral_ca_mitm",
            "local_upstream_env": "HTTPS_PROXY",
            "secret_id": "0193f1a0-7000-7000-8000-000000000002",
            "upstream_url": "https://api.anthropic.com:443",
            "inject_header": "x-api-key"
        }]}});
        let ca_layer = json!({"filesystem": {
            "rootfs_read_only": true,
            "read_only_mounts": ["/run/xfeat/ca-bundle.pem"]
        }});
        let parsed_binding = match parse_proposed_policy_floor(&binding_layer) {
            Ok(policy) => policy,
            Err(error) => panic!("binding layer must parse structurally: {}", error.message()),
        };
        let parsed_ca = match parse_stored_policy_floor(ca_layer) {
            Ok(policy) => policy,
            Err(error) => panic!(
                "CA layer must parse structurally: {}",
                error.reason().unwrap_or("")
            ),
        };
        assert!(validate_policy_floor_not_weakened(&parsed_ca, &parsed_binding).is_ok());
        assert!(validate_policy_floor_not_weakened(&parsed_binding, &parsed_ca).is_ok());
        let Err(error) =
            validate_policy_floor_not_weakened(&SandboxPolicy::default(), &parsed_binding)
        else {
            panic!("effective policy without CA mount must be rejected");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
    }
}
