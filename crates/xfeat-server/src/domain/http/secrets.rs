//! Secret metadata REST surface and reference-safe deletion (`XF-25`).
//!
//! `GET /v1/secrets` returns metadata and IDs only; ciphertext, nonce, wrapped
//! DEK and raw values never leave the storage boundary. `PUT` encrypts the raw
//! value with the active KEK version and the row's `secrets` AAD. `DELETE`
//! checks references in PostgreSQL and XTDB and returns `409` with structured
//! dependency details unless the explicit `?force=true` confirmation is used.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, SecretId, UserId};
use xfeat_pg::TenantPrincipal;
use xfeat_secrets::{SecretAad, SecretBackend};
use xfeat_xtdb::{
    AuditEventInput, DomainEventInput, XtdbError, execute_domain_operation, sql_literal,
    uuid_literal,
};
use zeroize::Zeroizing;

use super::{
    audit_ip_hmac, idempotency_key_header, load_context_snapshot, map_app_error, map_sql_error,
    map_xtdb_error, parse_json_body, resolve_single_organization, xtdb_client_for,
};
use crate::auth::AuthError;
use crate::auth_context::{AuthContext, ProjectRole, list_user_organizations};
use crate::http_support::load_context;
use crate::iam::IamService;
use crate::idempotency::HttpReply;
use crate::tenant_mutation::{
    MutationStart, TenantMutation, begin_tenant_mutation_with_request_hash,
};

const MAX_SECRET_NAME_CHARACTERS: usize = 200;
const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;
const MAX_ALLOWED_HOST_CHARACTERS: usize = 253;
const SECRET_PUT_IDEMPOTENCY_HASH_DOMAIN: &str = "xfeat.secrets.idempotency.put.v1";
const SECRET_DELETE_IDEMPOTENCY_HASH_DOMAIN: &str = "xfeat.secrets.idempotency.delete.v1";

const SECRET_COLUMNS: &str = "id, project_id, shareable_with_project_ids, name, \
    delivery_mode, allowed_hosts, key_version, updated_by_user_id, updated_at";

#[derive(Debug, Clone, Serialize)]
pub(super) struct SecretView {
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) delivery_mode: String,
    pub(super) project_id: Option<Uuid>,
    pub(super) shareable_with_project_ids: Vec<Uuid>,
    pub(super) allowed_hosts: Vec<String>,
    pub(super) key_version: i32,
    pub(super) updated_by_user_id: Uuid,
    pub(super) updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct SecretListResponse {
    items: Vec<SecretView>,
}

#[derive(Debug, sqlx::FromRow)]
struct SecretRow {
    id: Uuid,
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    name: String,
    delivery_mode: String,
    allowed_hosts: Vec<String>,
    key_version: i32,
    updated_by_user_id: Uuid,
    updated_at: DateTime<Utc>,
}

impl SecretRow {
    fn view(&self) -> SecretView {
        SecretView {
            id: self.id,
            name: self.name.clone(),
            delivery_mode: self.delivery_mode.clone(),
            project_id: self.project_id,
            shareable_with_project_ids: self.shareable_with_project_ids.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            key_version: self.key_version,
            updated_by_user_id: self.updated_by_user_id,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutSecretRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    project_id: Option<Uuid>,
    #[serde(default)]
    shareable_with_project_ids: Vec<Uuid>,
    name: String,
    delivery_mode: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    value: String,
}

impl fmt::Debug for PutSecretRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PutSecretRequest")
            .field("organization_id", &self.organization_id)
            .field("project_id", &self.project_id)
            .field(
                "shareable_with_project_ids",
                &self.shareable_with_project_ids,
            )
            .field("name", &self.name)
            .field("delivery_mode", &self.delivery_mode)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretDeliveryMode {
    EgressProxy,
    GitGateway,
    SshSigningProxy,
    WebhookSigning,
}

impl SecretDeliveryMode {
    fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "egress_proxy" => Ok(Self::EgressProxy),
            "git_gateway" => Ok(Self::GitGateway),
            "ssh_signing_proxy" => Ok(Self::SshSigningProxy),
            "webhook_signing" => Ok(Self::WebhookSigning),
            _ => Err(AuthError::validation(
                "delivery_mode must be egress_proxy, git_gateway, ssh_signing_proxy or webhook_signing",
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::EgressProxy => "egress_proxy",
            Self::GitGateway => "git_gateway",
            Self::SshSigningProxy => "ssh_signing_proxy",
            Self::WebhookSigning => "webhook_signing",
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct SecretsQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    project_id: Option<Uuid>,
}

fn parse_secret_id_path(text: &str) -> Result<Uuid, AuthError> {
    let uuid = Uuid::parse_str(text)
        .map_err(|_| AuthError::validation("secret_id must be a valid UUIDv7"))?;
    let secret_id = SecretId::from_uuid(uuid).map_err(map_app_error)?;
    Ok(secret_id.as_uuid())
}

fn backend_or_unavailable(
    service: &IamService,
) -> Result<&std::sync::Arc<dyn SecretBackend>, AuthError> {
    service.secret_backend.as_ref().ok_or_else(|| {
        AuthError::new(
            503,
            "SECRET_BACKEND_UNAVAILABLE",
            "secret backend is not configured",
        )
    })
}

fn validate_name(value: &str) -> Result<String, AuthError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_SECRET_NAME_CHARACTERS {
        return Err(AuthError::validation(format!(
            "name must be 1..={MAX_SECRET_NAME_CHARACTERS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_allowed_hosts(values: &[String]) -> Result<Vec<String>, AuthError> {
    let mut hosts = Vec::with_capacity(values.len());
    for value in values {
        if value.is_empty()
            || value.len() > MAX_ALLOWED_HOST_CHARACTERS
            || !value.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(character, '.' | '-' | '_' | ':' | '*' | '[' | ']')
            })
        {
            return Err(AuthError::validation(
                "allowed_hosts entries must be non-empty hostnames or host:port values",
            ));
        }
        hosts.push(value.clone());
    }
    Ok(hosts)
}

fn require_secret_manager(ctx: &AuthContext, project_id: Option<Uuid>) -> Result<(), AuthError> {
    ctx.require_not_auditor()?;
    if ctx.organization_role.is_admin_or_owner() {
        return Ok(());
    }
    match project_id {
        Some(project_id) => ctx.require_can_manage_project(project_id),
        None => Err(AuthError::forbidden(
            "ORGANIZATION_ADMIN_REQUIRED",
            "organization_admin or organization_owner role is required for organization-level secrets",
        )),
    }
}

fn managed_projects(ctx: &AuthContext) -> BTreeSet<Uuid> {
    ctx.project_roles
        .iter()
        .filter(|(_, role)| **role == ProjectRole::ProjectAdmin)
        .map(|(project_id, _)| *project_id)
        .collect()
}

fn can_manage_secret(ctx: &AuthContext, project_id: Option<Uuid>) -> bool {
    ctx.require_not_auditor().is_ok()
        && (ctx.organization_role.is_admin_or_owner()
            || project_id.is_some_and(|project_id| ctx.can_manage_project(project_id)))
}

fn require_secret_management_scope(ctx: &AuthContext) -> Result<(), AuthError> {
    ctx.require_not_auditor()?;
    if ctx.organization_role.is_admin_or_owner() {
        return Ok(());
    }
    if ctx
        .project_roles
        .values()
        .any(|role| *role == ProjectRole::ProjectAdmin)
    {
        return Ok(());
    }
    Err(AuthError::forbidden(
        "PROJECT_ADMIN_REQUIRED",
        "project_admin role on a managed project is required",
    ))
}

fn can_manage_any_secret(ctx: &AuthContext) -> bool {
    require_secret_management_scope(ctx).is_ok()
}

fn secret_organization_required_error() -> AuthError {
    AuthError::new(
        422,
        "SECRET_ORGANIZATION_REQUIRED",
        "organization_id is required when the secret exists in multiple organizations",
    )
}

#[derive(Debug, Clone, Copy)]
struct SecretLocation {
    organization_id: OrganizationId,
    project_id: Option<Uuid>,
}

async fn find_secret_in_organization(
    service: &IamService,
    user_id: UserId,
    organization_id: OrganizationId,
    secret_id: Uuid,
) -> Result<Option<SecretRow>, AuthError> {
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            &service.signer,
        )
        .await?;
    let query = format!(
        "SELECT {SECRET_COLUMNS} FROM secrets \
         WHERE organization_id = $1::UUID AND id = $2::UUID"
    );
    let row: Option<SecretRow> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization_id.as_uuid())
        .bind(secret_id)
        .fetch_optional(tx.connection())
        .await
        .map_err(map_sql_error)?;
    tx.rollback().await?;
    Ok(row)
}

async fn fetch_secret_locked(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
    secret_id: Uuid,
) -> Result<Option<SecretRow>, AuthError> {
    let query = format!(
        "SELECT {SECRET_COLUMNS} FROM secrets \
         WHERE organization_id = $1::UUID AND id = $2::UUID FOR UPDATE"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization_id.as_uuid())
        .bind(secret_id)
        .fetch_optional(connection)
        .await
        .map_err(map_sql_error)
}

pub(super) async fn list_secrets(
    State(service): State<IamService>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<SecretsQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let _ = backend_or_unavailable(&service)?;
    let explicit_organization = query.organization_id.is_some();
    let organizations = crate::auth_context::scoped_organization_ids(
        &service.pools,
        &service.signer,
        identity.user_id,
        query.organization_id,
    )
    .await?;
    let mut items = Vec::new();
    let mut saw_accessible = false;
    for organization_id in organizations {
        let ctx = match load_context_snapshot(&service, identity.user_id, organization_id).await {
            Ok(context) => context,
            Err(error) if explicit_organization => return Err(error),
            Err(_) => continue,
        };
        let can_list_all = ctx.organization_role.is_admin_or_owner();
        let managed = managed_projects(&ctx);
        if !can_list_all && managed.is_empty() {
            if explicit_organization {
                return Err(AuthError::forbidden(
                    "SECRET_ACCESS_DENIED",
                    "organization_admin, organization_owner or project_admin role is required to list secrets",
                ));
            }
            continue;
        }
        saw_accessible = true;
        let mut tx = service
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await?;
        let query_sql = format!(
            "SELECT {SECRET_COLUMNS} FROM secrets \
             WHERE organization_id = $1::UUID \
               AND ($2::UUID IS NULL OR project_id = $2::UUID) \
             ORDER BY name, id"
        );
        let rows: Vec<SecretRow> = sqlx::query_as(sqlx::AssertSqlSafe(query_sql))
            .bind(organization_id.as_uuid())
            .bind(query.project_id)
            .fetch_all(tx.connection())
            .await
            .map_err(map_sql_error)?;
        tx.rollback().await?;
        for row in rows {
            if !can_list_all
                && !row
                    .project_id
                    .is_some_and(|project_id| managed.contains(&project_id))
            {
                continue;
            }
            items.push(row.view());
        }
    }
    if !saw_accessible {
        return Err(AuthError::forbidden(
            "SECRET_ACCESS_DENIED",
            "organization_admin, organization_owner or project_admin role is required to list secrets",
        ));
    }
    items
        .sort_by(|left, right| (left.name.as_str(), left.id).cmp(&(right.name.as_str(), right.id)));
    Ok((StatusCode::OK, Json(SecretListResponse { items })).into_response())
}

async fn validate_project_exists(
    service: &IamService,
    organization_id: OrganizationId,
    project_id: Option<Uuid>,
) -> Result<(), AuthError> {
    let Some(project_id) = project_id else {
        return Ok(());
    };
    let client = xtdb_client_for(service, organization_id.as_uuid()).await?;
    let rows = client
        .query(
            "SELECT CAST(_id AS VARCHAR) AS id FROM projects WHERE _id = $1::UUID",
            &[&project_id.to_string()],
        )
        .await
        .map_err(map_xtdb_error)?;
    if rows.is_empty() {
        return Err(AuthError::validation(
            "project_id does not exist in this organization",
        ));
    }
    Ok(())
}

async fn active_webhook_references_secret(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
    secret_id: Uuid,
) -> Result<bool, AuthError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM webhooks \
         WHERE organization_id = $1::UUID AND signing_secret_id = $2::UUID AND is_active)",
    )
    .bind(organization_id.as_uuid())
    .bind(secret_id)
    .fetch_one(connection)
    .await
    .map_err(map_sql_error)?;
    Ok(exists)
}

async fn any_webhook_references_secret(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
    secret_id: Uuid,
) -> Result<bool, AuthError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM webhooks \
         WHERE organization_id = $1::UUID AND signing_secret_id = $2::UUID)",
    )
    .bind(organization_id.as_uuid())
    .bind(secret_id)
    .fetch_one(connection)
    .await
    .map_err(map_sql_error)?;
    Ok(exists)
}

pub(super) async fn put_secret(
    State(service): State<IamService>,
    Path(secret_id_text): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let backend = backend_or_unavailable(&service)?;
    let secret_id = parse_secret_id_path(&secret_id_text)?;
    let mut request: PutSecretRequest = parse_json_body(&body)?;
    let plaintext = Zeroizing::new(std::mem::take(&mut request.value));
    if plaintext.trim().is_empty() {
        return Err(AuthError::validation("value must not be empty"));
    }
    if plaintext.len() > MAX_SECRET_VALUE_BYTES {
        return Err(AuthError::validation(format!(
            "value must be at most {MAX_SECRET_VALUE_BYTES} bytes"
        )));
    }
    let name = validate_name(&request.name)?;
    let delivery_mode = SecretDeliveryMode::parse(&request.delivery_mode)?;
    let allowed_hosts = validate_allowed_hosts(&request.allowed_hosts)?;
    let shareable_with_project_ids = request.shareable_with_project_ids.clone();

    let (organization_id, existing_project_id) = match request.organization_id {
        Some(requested_organization_id) => {
            let organization_id = resolve_single_organization(
                &service,
                identity.user_id,
                Some(requested_organization_id),
            )
            .await?;
            let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
            require_secret_manager(&ctx, request.project_id)?;
            let existing_row =
                find_secret_in_organization(&service, identity.user_id, organization_id, secret_id)
                    .await?;
            if let Some(row) = &existing_row {
                require_secret_manager(&ctx, row.project_id)?;
            }
            (
                organization_id,
                existing_row.as_ref().map(|row| row.project_id),
            )
        }
        None => {
            let organizations =
                list_user_organizations(&service.pools, &service.signer, identity.user_id).await?;
            let mut manageable_locations = Vec::new();
            for entry in &organizations {
                let Ok(ctx) =
                    load_context_snapshot(&service, identity.user_id, entry.organization_id).await
                else {
                    continue;
                };
                let Some(row) = find_secret_in_organization(
                    &service,
                    identity.user_id,
                    entry.organization_id,
                    secret_id,
                )
                .await?
                else {
                    continue;
                };
                if can_manage_secret(&ctx, row.project_id) {
                    manageable_locations.push(SecretLocation {
                        organization_id: entry.organization_id,
                        project_id: row.project_id,
                    });
                }
            }
            match manageable_locations.as_slice() {
                [] => {
                    let organization_id =
                        resolve_single_organization(&service, identity.user_id, None).await?;
                    let ctx =
                        load_context_snapshot(&service, identity.user_id, organization_id).await?;
                    require_secret_manager(&ctx, request.project_id)?;
                    let existing_row = find_secret_in_organization(
                        &service,
                        identity.user_id,
                        organization_id,
                        secret_id,
                    )
                    .await?;
                    if let Some(row) = &existing_row {
                        require_secret_manager(&ctx, row.project_id)?;
                    }
                    (
                        organization_id,
                        existing_row.as_ref().map(|row| row.project_id),
                    )
                }
                [only] => (only.organization_id, Some(only.project_id)),
                _ => return Err(secret_organization_required_error()),
            }
        }
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    if let Some(existing_project_id) = existing_project_id {
        require_secret_manager(&ctx, existing_project_id)?;
    }
    require_secret_manager(&ctx, request.project_id)?;
    validate_project_exists(&service, organization_id, request.project_id).await?;

    let path = format!("/v1/secrets/{secret_id}");
    let idempotency_request_hash = backend
        .keyed_request_hash(SECRET_PUT_IDEMPOTENCY_HASH_DOMAIN, &body)
        .map_err(|_| AuthError::internal("secret idempotency request hash failed"))?;
    let mut mutation = match begin_tenant_mutation_with_request_hash(
        &service,
        identity.user_id,
        organization_id,
        "PUT",
        &path,
        &headers,
        &idempotency_request_hash,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let live_ctx = load_context(mutation.transaction(), identity.user_id, organization_id).await?;
    if let Some(existing_project_id) = existing_project_id {
        require_secret_manager(&live_ctx, existing_project_id)?;
    }
    require_secret_manager(&live_ctx, request.project_id)?;

    let existing_locked =
        fetch_secret_locked(mutation.connection(), organization_id, secret_id).await?;
    if let Some(row) = &existing_locked {
        require_secret_manager(&live_ctx, row.project_id)?;
        let delivery_mode_changed = row.delivery_mode != delivery_mode.as_str();
        let scope_changed = row.project_id != request.project_id
            || row.shareable_with_project_ids != shareable_with_project_ids
            || delivery_mode_changed;
        if scope_changed {
            let blocked = if delivery_mode_changed {
                any_webhook_references_secret(mutation.connection(), organization_id, secret_id)
                    .await?
            } else {
                active_webhook_references_secret(mutation.connection(), organization_id, secret_id)
                    .await?
            };
            if blocked {
                return Err(AuthError::conflict(
                    "SECRET_SCOPE_CONFLICT",
                    "cannot change a secret's scope or delivery_mode while webhooks depend on it",
                ));
            }
        }
    }

    let active_version = backend.active_key_version();
    let key_version = i32::try_from(active_version)
        .map_err(|_| AuthError::internal("active secret key_version is out of range"))?;
    let aad = SecretAad::Secrets {
        organization_id: organization_id.as_uuid(),
        project_id: request.project_id,
        secret_id,
        key_version: active_version,
    };
    let encrypted = backend
        .encrypt_secret(&aad, plaintext.as_bytes())
        .map_err(|_| AuthError::internal("secret encryption failed"))?;

    let row: SecretRow = if existing_locked.is_some() {
        let query = format!(
            "UPDATE secrets SET project_id = $3::UUID, shareable_with_project_ids = $4, \
             name = $5, delivery_mode = $6, allowed_hosts = $7, dek_encrypted = $8, \
             ciphertext = $9, nonce = $10, key_version = $11, \
             updated_by_user_id = $12::UUID, updated_at = now() \
             WHERE organization_id = $1::UUID AND id = $2::UUID \
             RETURNING {SECRET_COLUMNS}"
        );
        sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(organization_id.as_uuid())
            .bind(secret_id)
            .bind(request.project_id)
            .bind(&shareable_with_project_ids)
            .bind(&name)
            .bind(delivery_mode.as_str())
            .bind(&allowed_hosts)
            .bind(&encrypted.dek_encrypted)
            .bind(&encrypted.ciphertext)
            .bind(&encrypted.nonce)
            .bind(key_version)
            .bind(identity.user_id.as_uuid())
            .fetch_one(mutation.connection())
            .await
            .map_err(map_sql_error)?
    } else {
        let query = format!(
            "INSERT INTO secrets \
             (id, organization_id, project_id, shareable_with_project_ids, name, \
              delivery_mode, allowed_hosts, dek_encrypted, ciphertext, nonce, key_version, \
              updated_by_user_id) \
             VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6, $7, $8, $9, $10, $11, $12::UUID) \
             RETURNING {SECRET_COLUMNS}"
        );
        sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(secret_id)
            .bind(organization_id.as_uuid())
            .bind(request.project_id)
            .bind(&shareable_with_project_ids)
            .bind(&name)
            .bind(delivery_mode.as_str())
            .bind(&allowed_hosts)
            .bind(&encrypted.dek_encrypted)
            .bind(&encrypted.ciphertext)
            .bind(&encrypted.nonce)
            .bind(key_version)
            .bind(identity.user_id.as_uuid())
            .fetch_one(mutation.connection())
            .await
            .map_err(map_sql_error)?
    };
    let reply = HttpReply {
        status: 200,
        body: serde_json::to_value(row.view())?,
    };
    mutation.finish(reply).await
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DeleteSecretQuery {
    force: bool,
    organization_id: Option<Uuid>,
}

fn parse_delete_query(raw: Option<&str>) -> Result<DeleteSecretQuery, AuthError> {
    let Some(raw) = raw else {
        return Ok(DeleteSecretQuery::default());
    };
    let mut force_seen = false;
    let mut organization_seen = false;
    let mut force = false;
    let mut organization_id = None;
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        match key.as_ref() {
            "force" => {
                if force_seen {
                    return Err(AuthError::new(
                        422,
                        "INVALID_FORCE_PARAMETER",
                        "force must be specified at most once with the exact value true",
                    ));
                }
                force_seen = true;
                if value != "true" {
                    return Err(AuthError::new(
                        422,
                        "INVALID_FORCE_PARAMETER",
                        "force must be exactly true for emergency secret deletion",
                    ));
                }
                force = true;
            }
            "organization_id" => {
                if organization_seen {
                    return Err(AuthError::validation(
                        "organization_id must be specified at most once",
                    ));
                }
                organization_seen = true;
                let parsed = Uuid::parse_str(&value)
                    .map_err(|_| AuthError::validation("organization_id must be a valid UUID"))?;
                let organization = crate::auth_context::parse_organization_id(parsed)?;
                organization_id = Some(organization.as_uuid());
            }
            _ => {}
        }
    }
    Ok(DeleteSecretQuery {
        force,
        organization_id,
    })
}

fn delete_secret_idempotency_path(secret_id: Uuid, query: DeleteSecretQuery) -> String {
    let mut parameters = Vec::new();
    if query.force {
        parameters.push("force=true".to_string());
    }
    if let Some(organization_id) = query.organization_id {
        parameters.push(format!("organization_id={organization_id}"));
    }
    if parameters.is_empty() {
        format!("/v1/secrets/{secret_id}")
    } else {
        format!("/v1/secrets/{secret_id}?{}", parameters.join("&"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SecretDependency {
    store: String,
    entity_type: String,
    entity_id: Uuid,
    field: String,
}

impl SecretDependency {
    fn new(store: &str, entity_type: &str, entity_id: Uuid, field: &str) -> Self {
        Self {
            store: store.to_string(),
            entity_type: entity_type.to_string(),
            entity_id,
            field: field.to_string(),
        }
    }
}

fn references_conflict_error(mut dependencies: Vec<SecretDependency>) -> AuthError {
    dependencies.sort_by(|left, right| {
        (
            left.store.as_str(),
            left.entity_type.as_str(),
            left.entity_id,
            left.field.as_str(),
        )
            .cmp(&(
                right.store.as_str(),
                right.entity_type.as_str(),
                right.entity_id,
                right.field.as_str(),
            ))
    });
    AuthError::conflict(
        "SECRET_REFERENCES_EXIST",
        "secret is referenced by dependent resources; pass force=true to unlink and delete",
    )
    .with_details(json!({ "dependencies": dependencies }))
}

#[derive(Debug, Default)]
struct XtdbSecretReferences {
    project_ids: Vec<Uuid>,
    agent_ids: Vec<Uuid>,
    repository_ids: Vec<Uuid>,
    project_policy_updates: Vec<(Uuid, String)>,
    agent_policy_updates: Vec<(Uuid, String)>,
}

impl XtdbSecretReferences {
    fn is_empty(&self) -> bool {
        self.project_ids.is_empty() && self.agent_ids.is_empty() && self.repository_ids.is_empty()
    }

    fn dependencies(&self) -> Vec<SecretDependency> {
        let mut dependencies = Vec::new();
        for project_id in &self.project_ids {
            dependencies.push(SecretDependency::new(
                "xtdb",
                "project",
                *project_id,
                "sandbox_policy.secret_proxy_bindings",
            ));
        }
        for agent_id in &self.agent_ids {
            dependencies.push(SecretDependency::new(
                "xtdb",
                "agent",
                *agent_id,
                "sandbox_policy.secret_proxy_bindings",
            ));
        }
        for repository_id in &self.repository_ids {
            dependencies.push(SecretDependency::new(
                "xtdb",
                "repository",
                *repository_id,
                "auth_secret_id",
            ));
        }
        dependencies
    }
}

fn remove_secret_bindings_from_policy(
    policy: &mut Value,
    secret_id: Uuid,
) -> Result<usize, AuthError> {
    let Some(object) = policy.as_object_mut() else {
        return Err(AuthError::internal(
            "stored sandbox_policy must be a JSON object",
        ));
    };
    let Some(network) = object.get_mut("network") else {
        return Ok(0);
    };
    if network.is_null() {
        return Ok(0);
    }
    let Some(network_object) = network.as_object_mut() else {
        return Err(AuthError::internal(
            "stored sandbox_policy.network must be a JSON object",
        ));
    };
    let Some(bindings) = network_object.get_mut("secret_proxy_bindings") else {
        return Ok(0);
    };
    if bindings.is_null() {
        return Ok(0);
    }
    let Some(array) = bindings.as_array_mut() else {
        return Err(AuthError::internal(
            "stored sandbox_policy.network.secret_proxy_bindings must be a JSON array",
        ));
    };
    let mut removed = 0;
    let mut retained = Vec::with_capacity(array.len());
    for binding in array.iter() {
        let Some(binding_object) = binding.as_object() else {
            return Err(AuthError::internal(
                "stored secret_proxy_bindings entry must be a JSON object",
            ));
        };
        let Some(binding_secret) = binding_object.get("secret_id") else {
            return Err(AuthError::internal(
                "stored secret_proxy_bindings entry is missing secret_id",
            ));
        };
        let Some(binding_secret_text) = binding_secret.as_str() else {
            return Err(AuthError::internal(
                "stored secret_proxy_bindings.secret_id must be a UUID string",
            ));
        };
        let binding_secret_id = Uuid::parse_str(binding_secret_text).map_err(|_| {
            AuthError::internal("stored secret_proxy_bindings.secret_id is not a valid UUID")
        })?;
        if binding_secret_id == secret_id {
            removed += 1;
        } else {
            retained.push(binding.clone());
        }
    }
    *array = retained;
    Ok(removed)
}

fn parse_policy(policy_text: &str, table: &str) -> Result<Value, AuthError> {
    xfeat_core::parse_strict_json_value(policy_text).map_err(|error| {
        AuthError::internal(format!(
            "stored {table}.sandbox_policy is not valid JSON: {}",
            error.message()
        ))
    })
}

fn xtdb_undefined_table_signature(code: Option<&str>, message: &str, detail: Option<&str>) -> bool {
    if code == Some("42P01") {
        return true;
    }
    if let Some(detail) = detail
        && let Ok(value) = serde_json::from_str::<Value>(detail)
        && let Some(code) = value.get("code").and_then(Value::as_str)
        && matches!(
            code,
            "xtdb/table-not-found" | "xtdb/undefined-table" | "xtdb/missing-table"
        )
    {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    (lower.contains("table") || lower.contains("relation"))
        && (lower.contains("does not exist")
            || lower.contains("not found")
            || lower.contains("unknown"))
}

/// Narrow classifier for a missing XTDB table (`repositories` before XF-32).
pub(crate) fn is_xtdb_undefined_table_error(error: &XtdbError) -> bool {
    match error {
        XtdbError::Postgres(postgres) => match postgres.as_db_error() {
            Some(database_error) => xtdb_undefined_table_signature(
                Some(database_error.code().code()),
                database_error.message(),
                database_error.detail(),
            ),
            None => false,
        },
        _ => false,
    }
}

async fn collect_xtdb_references(
    service: &IamService,
    organization_id: OrganizationId,
    secret_id: Uuid,
    collect_updates: bool,
) -> Result<XtdbSecretReferences, AuthError> {
    let client = xtdb_client_for(service, organization_id.as_uuid()).await?;
    let mut references = XtdbSecretReferences::default();

    for (table, is_project) in [("projects", true), ("agents", false)] {
        let sql = format!(
            "SELECT CAST(_id AS VARCHAR) AS id, CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
             FROM {table} WHERE organization_id = {} ORDER BY _id",
            uuid_literal(organization_id.as_uuid())
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            let id_text: String = row
                .try_get("id")
                .map_err(|error| AuthError::internal(format!("reading XTDB column id: {error}")))?;
            let table_id = Uuid::parse_str(&id_text)
                .map_err(|_| AuthError::internal(format!("invalid {table} id in XTDB")))?;
            let policy_text: String = row.try_get("sandbox_policy").map_err(|error| {
                AuthError::internal(format!("reading XTDB column sandbox_policy: {error}"))
            })?;
            let mut policy = parse_policy(&policy_text, table)?;
            let removed = remove_secret_bindings_from_policy(&mut policy, secret_id)?;
            if removed > 0 {
                if is_project {
                    references.project_ids.push(table_id);
                } else {
                    references.agent_ids.push(table_id);
                }
                if collect_updates {
                    let updated = serde_json::to_string(&policy)?;
                    if is_project {
                        references.project_policy_updates.push((table_id, updated));
                    } else {
                        references.agent_policy_updates.push((table_id, updated));
                    }
                }
            }
        }
    }

    let repository_sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id, CAST(auth_secret_id AS VARCHAR) AS auth_secret_id \
         FROM repositories WHERE organization_id = {} ORDER BY _id",
        uuid_literal(organization_id.as_uuid())
    );
    match client.query(&repository_sql, &[]).await {
        Ok(rows) => {
            for row in rows {
                let id_text: String = row.try_get("id").map_err(|error| {
                    AuthError::internal(format!("reading XTDB column id: {error}"))
                })?;
                let repository_id = Uuid::parse_str(&id_text)
                    .map_err(|_| AuthError::internal("invalid repository id in XTDB"))?;
                let auth_secret_text: Option<String> =
                    row.try_get("auth_secret_id").map_err(|error| {
                        AuthError::internal(format!("reading XTDB column auth_secret_id: {error}"))
                    })?;
                let Some(auth_secret_text) = auth_secret_text else {
                    continue;
                };
                if auth_secret_text.is_empty() {
                    continue;
                }
                let auth_secret_id = Uuid::parse_str(&auth_secret_text).map_err(|_| {
                    AuthError::internal("repository auth_secret_id is not a valid UUID")
                })?;
                if auth_secret_id == secret_id {
                    references.repository_ids.push(repository_id);
                }
            }
        }
        Err(error) if is_xtdb_undefined_table_error(&error) => {}
        Err(error) => return Err(map_xtdb_error(error)),
    }
    Ok(references)
}

async fn force_unlink_xtdb_references(
    service: &IamService,
    organization_id: OrganizationId,
    secret_id: Uuid,
    actor_organization_member_id: Uuid,
    client_ip_hmac: String,
) -> Result<(), AuthError> {
    let references = collect_xtdb_references(service, organization_id, secret_id, true).await?;
    let client = xtdb_client_for(service, organization_id.as_uuid()).await?;
    let mut domain_sql = String::new();
    for (project_id, policy_text) in &references.project_policy_updates {
        domain_sql.push_str(&format!(
            "UPDATE projects SET sandbox_policy = {} WHERE _id = {}; ",
            sql_literal(policy_text),
            uuid_literal(*project_id)
        ));
    }
    for (agent_id, policy_text) in &references.agent_policy_updates {
        domain_sql.push_str(&format!(
            "UPDATE agents SET sandbox_policy = {} WHERE _id = {}; ",
            sql_literal(policy_text),
            uuid_literal(*agent_id)
        ));
    }
    for repository_id in &references.repository_ids {
        domain_sql.push_str(&format!(
            "UPDATE repositories SET auth_secret_id = NULL WHERE _id = {}; ",
            uuid_literal(*repository_id)
        ));
    }
    let unlinked = json!({
        "projects": references.project_ids,
        "agents": references.agent_ids,
        "repositories": references.repository_ids,
    });
    let payload = json!({
        "secret_id": secret_id,
        "force": true,
        "unlinked": unlinked,
    })
    .to_string();
    let domain_events = vec![DomainEventInput::for_organization_member(
        "secret",
        secret_id,
        "secret.force_deleted",
        actor_organization_member_id,
        payload.clone(),
    )];
    let audit_events = vec![AuditEventInput::allow(
        actor_organization_member_id,
        "secret.force_delete",
        "secret",
        secret_id,
        client_ip_hmac,
        payload,
    )];
    execute_domain_operation(
        &client,
        organization_id.as_uuid(),
        &domain_sql,
        &domain_events,
        &audit_events,
    )
    .await
    .map_err(map_xtdb_error)?;
    if references.is_empty() {
        return Ok(());
    }
    Ok(())
}

struct PgReferences {
    webhook_ids: Vec<Uuid>,
    agent_grant_ids: Vec<Uuid>,
}

impl PgReferences {
    fn dependencies(&self) -> Vec<SecretDependency> {
        let mut dependencies = Vec::new();
        for webhook_id in &self.webhook_ids {
            dependencies.push(SecretDependency::new(
                "postgresql",
                "webhook",
                *webhook_id,
                "signing_secret_id",
            ));
        }
        for grant_id in &self.agent_grant_ids {
            dependencies.push(SecretDependency::new(
                "postgresql",
                "agent_grant",
                *grant_id,
                "allowed_secret_ids",
            ));
        }
        dependencies
    }
}

async fn collect_pg_references(
    connection: &mut PgConnection,
    organization_id: OrganizationId,
    secret_id: Uuid,
) -> Result<PgReferences, AuthError> {
    let webhook_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM webhooks \
         WHERE organization_id = $1::UUID AND signing_secret_id = $2::UUID ORDER BY id",
    )
    .bind(organization_id.as_uuid())
    .bind(secret_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(map_sql_error)?;
    let agent_grant_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM agent_grants \
         WHERE organization_id = $1::UUID AND $2::UUID = ANY(allowed_secret_ids) ORDER BY id",
    )
    .bind(organization_id.as_uuid())
    .bind(secret_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(map_sql_error)?;
    Ok(PgReferences {
        webhook_ids,
        agent_grant_ids,
    })
}

enum DeletedSecretReplay {
    Missing,
    Replayed(Response),
    Mismatch(AuthError),
}

async fn probe_deleted_secret_replay(
    service: &IamService,
    user_id: UserId,
    organization_id: OrganizationId,
    path: &str,
    headers: &HeaderMap,
    request_hash: &str,
) -> Result<DeletedSecretReplay, AuthError> {
    if idempotency_key_header(headers)?.is_none() {
        return Ok(DeletedSecretReplay::Missing);
    }
    match begin_tenant_mutation_with_request_hash(
        service,
        user_id,
        organization_id,
        "DELETE",
        path,
        headers,
        request_hash,
    )
    .await
    {
        Ok(MutationStart::Replayed(response)) => Ok(DeletedSecretReplay::Replayed(response)),
        Ok(MutationStart::Execute { tx, .. }) => {
            tx.rollback().await?;
            Ok(DeletedSecretReplay::Missing)
        }
        Err(error) if error.code() == "IDEMPOTENCY_KEY_MISMATCH" => {
            Ok(DeletedSecretReplay::Mismatch(error))
        }
        Err(error) => Err(error),
    }
}

async fn replay_deleted_secret_if_present(
    service: &IamService,
    user_id: UserId,
    organization_ids: &[OrganizationId],
    path: &str,
    headers: &HeaderMap,
    request_hash: &str,
) -> Result<Option<Response>, AuthError> {
    if idempotency_key_header(headers)?.is_none() {
        return Ok(None);
    }
    let mut found: Option<DeletedSecretReplay> = None;
    for organization_id in organization_ids {
        match probe_deleted_secret_replay(
            service,
            user_id,
            *organization_id,
            path,
            headers,
            request_hash,
        )
        .await?
        {
            DeletedSecretReplay::Missing => {}
            hit => {
                if found.is_some() {
                    return Err(secret_organization_required_error());
                }
                found = Some(hit);
            }
        }
    }
    match found {
        None | Some(DeletedSecretReplay::Missing) => Ok(None),
        Some(DeletedSecretReplay::Replayed(response)) => Ok(Some(response)),
        Some(DeletedSecretReplay::Mismatch(error)) => Err(error),
    }
}

pub(super) async fn delete_secret(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(secret_id_text): Path<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let backend = backend_or_unavailable(&service)?;
    let secret_id = parse_secret_id_path(&secret_id_text)?;
    let query = parse_delete_query(raw_query.as_deref())?;
    let force = query.force;
    let path = delete_secret_idempotency_path(secret_id, query);
    let idempotency_request_hash = backend
        .keyed_request_hash(SECRET_DELETE_IDEMPOTENCY_HASH_DOMAIN, &[])
        .map_err(|_| AuthError::internal("secret idempotency request hash failed"))?;
    let (organization_id, target_project_id) = if let Some(selector) = query.organization_id {
        let organization_id = crate::auth_context::parse_organization_id(selector)?;
        let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
        require_secret_management_scope(&ctx)?;
        match find_secret_in_organization(&service, identity.user_id, organization_id, secret_id)
            .await?
        {
            Some(row) => {
                require_secret_manager(&ctx, row.project_id)?;
                (organization_id, row.project_id)
            }
            None => {
                if let Some(replay) = replay_deleted_secret_if_present(
                    &service,
                    identity.user_id,
                    &[organization_id],
                    &path,
                    &headers,
                    &idempotency_request_hash,
                )
                .await?
                {
                    return Ok(replay);
                }
                return Err(AuthError::not_found("secret not found"));
            }
        }
    } else {
        let organizations =
            list_user_organizations(&service.pools, &service.signer, identity.user_id).await?;
        let mut manageable_locations = Vec::new();
        let mut replay_organization_ids = Vec::new();
        for entry in &organizations {
            let Ok(ctx) =
                load_context_snapshot(&service, identity.user_id, entry.organization_id).await
            else {
                continue;
            };
            if can_manage_any_secret(&ctx) {
                replay_organization_ids.push(entry.organization_id);
            }
            let Some(row) = find_secret_in_organization(
                &service,
                identity.user_id,
                entry.organization_id,
                secret_id,
            )
            .await?
            else {
                continue;
            };
            if can_manage_secret(&ctx, row.project_id) {
                manageable_locations.push(SecretLocation {
                    organization_id: entry.organization_id,
                    project_id: row.project_id,
                });
            }
        }
        match manageable_locations.as_slice() {
            [] => {
                if organizations.len() == 1 {
                    let ctx = load_context_snapshot(
                        &service,
                        identity.user_id,
                        organizations[0].organization_id,
                    )
                    .await?;
                    require_secret_management_scope(&ctx)?;
                }
                if let Some(replay) = replay_deleted_secret_if_present(
                    &service,
                    identity.user_id,
                    &replay_organization_ids,
                    &path,
                    &headers,
                    &idempotency_request_hash,
                )
                .await?
                {
                    return Ok(replay);
                }
                return Err(AuthError::not_found("secret not found"));
            }
            [only] => (only.organization_id, only.project_id),
            _ => return Err(secret_organization_required_error()),
        }
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    require_secret_manager(&ctx, target_project_id)?;
    let mut mutation = match begin_tenant_mutation_with_request_hash(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &path,
        &headers,
        &idempotency_request_hash,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let live_ctx = load_context(mutation.transaction(), identity.user_id, organization_id).await?;
    let Some(locked) =
        fetch_secret_locked(mutation.connection(), organization_id, secret_id).await?
    else {
        return Err(AuthError::not_found("secret not found"));
    };
    require_secret_manager(&live_ctx, locked.project_id)?;

    if force {
        let client_ip_hmac = audit_ip_hmac(&service, &peer);
        force_unlink_xtdb_references(
            &service,
            organization_id,
            secret_id,
            live_ctx.organization_member_id.as_uuid(),
            client_ip_hmac,
        )
        .await?;
        sqlx::query(
            "UPDATE webhooks SET is_active = false, signing_secret_id = NULL \
             WHERE organization_id = $1::UUID AND signing_secret_id = $2::UUID",
        )
        .bind(organization_id.as_uuid())
        .bind(secret_id)
        .execute(mutation.connection())
        .await
        .map_err(map_sql_error)?;
        let grants: Vec<(Uuid, Vec<Uuid>)> = sqlx::query_as(
            "SELECT id, allowed_secret_ids FROM agent_grants \
             WHERE organization_id = $1::UUID AND $2::UUID = ANY(allowed_secret_ids) \
             ORDER BY id FOR UPDATE",
        )
        .bind(organization_id.as_uuid())
        .bind(secret_id)
        .fetch_all(mutation.connection())
        .await
        .map_err(map_sql_error)?;
        for (grant_id, allowed_secret_ids) in grants {
            let updated: Vec<Uuid> = allowed_secret_ids
                .into_iter()
                .filter(|value| *value != secret_id)
                .collect();
            sqlx::query(
                "UPDATE agent_grants SET allowed_secret_ids = $2::UUID[] \
                 WHERE organization_id = $1::UUID AND id = $3::UUID",
            )
            .bind(organization_id.as_uuid())
            .bind(&updated)
            .bind(grant_id)
            .execute(mutation.connection())
            .await
            .map_err(map_sql_error)?;
        }
    } else {
        let pg_references =
            collect_pg_references(mutation.connection(), organization_id, secret_id).await?;
        let xtdb_references =
            collect_xtdb_references(&service, organization_id, secret_id, false).await?;
        if !pg_references.webhook_ids.is_empty()
            || !pg_references.agent_grant_ids.is_empty()
            || !xtdb_references.is_empty()
        {
            let mut dependencies = pg_references.dependencies();
            dependencies.extend(xtdb_references.dependencies());
            return Err(references_conflict_error(dependencies));
        }
    }

    let deleted =
        sqlx::query("DELETE FROM secrets WHERE organization_id = $1::UUID AND id = $2::UUID")
            .bind(organization_id.as_uuid())
            .bind(secret_id)
            .execute(mutation.connection())
            .await
            .map_err(map_sql_error)?;
    if deleted.rows_affected() != 1 {
        return Err(AuthError::not_found("secret not found"));
    }
    mutation
        .finish(HttpReply {
            status: 204,
            body: Value::Null,
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xtdb_undefined_table_classifier_is_narrow() {
        assert!(xtdb_undefined_table_signature(
            Some("42P01"),
            "missing",
            None
        ));
        assert!(xtdb_undefined_table_signature(
            None,
            "relation does not exist",
            None
        ));
        assert!(xtdb_undefined_table_signature(
            Some("XX000"),
            "unknown table repositories",
            None
        ));
        assert!(xtdb_undefined_table_signature(
            Some("XX000"),
            "missing",
            Some(r#"{"code":"xtdb/table-not-found"}"#)
        ));
        for (code, message, detail) in [
            (Some("08006"), "connection refused", None),
            (Some("28000"), "password authentication failed", None),
            (Some("42601"), "syntax error at or near SELECT", None),
            (
                Some("EP0004"),
                "assertion failed",
                Some(r#"{"code":"xtdb/assert-failed"}"#),
            ),
            (Some("XX000"), "XTDB node unavailable", None),
        ] {
            assert!(
                !xtdb_undefined_table_signature(code, message, detail),
                "classifier must not swallow {code:?} {message:?} {detail:?}"
            );
        }
        assert!(!is_xtdb_undefined_table_error(&XtdbError::Config(
            "unavailable".to_string()
        )));
        assert!(!is_xtdb_undefined_table_error(&XtdbError::Validation(
            "bad".to_string()
        )));
        assert!(!is_xtdb_undefined_table_error(&XtdbError::Pool(
            "connection refused".to_string()
        )));
    }

    #[test]
    fn remove_secret_bindings_preserves_other_policy_fields() {
        let secret_id = Uuid::from_u128(7);
        let mut policy = json!({
            "version": 1,
            "isolation": {"required_isolation_tier": "microvm"},
            "network": {
                "default": "deny",
                "egress_allowlist": ["api.example.test:443"],
                "secret_proxy_bindings": [
                    {"mode": "base_url_rewrite", "local_upstream_env": "A", "secret_id": secret_id.to_string(), "upstream_url": "https://a.example.test", "inject_header": "x-api-key"},
                    {"mode": "base_url_rewrite", "local_upstream_env": "B", "secret_id": Uuid::from_u128(8).to_string(), "upstream_url": "https://b.example.test", "inject_header": "x-api-key"}
                ]
            }
        });
        let removed = match remove_secret_bindings_from_policy(&mut policy, secret_id) {
            Ok(value) => value,
            Err(error) => panic!("policy removal failed: {}", error.message()),
        };
        assert_eq!(removed, 1);
        assert_eq!(
            policy["network"]["secret_proxy_bindings"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            policy["network"]["egress_allowlist"][0],
            "api.example.test:443"
        );
        assert_eq!(policy["isolation"]["required_isolation_tier"], "microvm");
        assert_eq!(
            policy["network"]["secret_proxy_bindings"][0]["local_upstream_env"],
            "B"
        );
    }

    #[test]
    fn delete_query_uses_exact_force_true_and_optional_organization_selector() {
        let default_query = DeleteSecretQuery {
            force: false,
            organization_id: None,
        };
        assert_eq!(parse_delete_query(None), Ok(default_query));
        assert_eq!(parse_delete_query(Some("")), Ok(default_query));
        assert_eq!(
            parse_delete_query(Some("force=true")),
            Ok(DeleteSecretQuery {
                force: true,
                organization_id: None,
            })
        );
        let organization_id = Uuid::now_v7();
        let selector = format!("organization_id={organization_id}");
        assert_eq!(
            parse_delete_query(Some(&selector)),
            Ok(DeleteSecretQuery {
                force: false,
                organization_id: Some(organization_id),
            })
        );
        let combined = format!("organization_id={organization_id}&force=true");
        assert_eq!(
            parse_delete_query(Some(&combined)),
            Ok(DeleteSecretQuery {
                force: true,
                organization_id: Some(organization_id),
            })
        );
        assert!(parse_delete_query(Some("force=false")).is_err());
        assert!(parse_delete_query(Some("force=1")).is_err());
        assert!(parse_delete_query(Some("force=TRUE")).is_err());
        assert!(parse_delete_query(Some("force=")).is_err());
        assert!(parse_delete_query(Some("force")).is_err());
        assert!(parse_delete_query(Some("force=true&force=true")).is_err());
        assert!(parse_delete_query(Some("organization_id=not-a-uuid")).is_err());
        let duplicated =
            format!("organization_id={organization_id}&organization_id={organization_id}");
        assert!(parse_delete_query(Some(&duplicated)).is_err());
        let non_v7 = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
        let non_v7_query = format!("organization_id={non_v7}");
        assert!(parse_delete_query(Some(&non_v7_query)).is_err());
        if let Err(error) = parse_delete_query(Some("force=yes")) {
            assert_eq!(error.status(), 422);
            assert_eq!(error.code(), "INVALID_FORCE_PARAMETER");
        } else {
            panic!("force=yes must fail");
        }
    }

    #[test]
    fn delete_idempotency_path_includes_canonical_force_and_organization_selector() {
        let secret_id = Uuid::now_v7();
        let organization_id = Uuid::now_v7();
        assert_eq!(
            delete_secret_idempotency_path(
                secret_id,
                DeleteSecretQuery {
                    force: false,
                    organization_id: None,
                },
            ),
            format!("/v1/secrets/{secret_id}")
        );
        assert_eq!(
            delete_secret_idempotency_path(
                secret_id,
                DeleteSecretQuery {
                    force: true,
                    organization_id: None,
                },
            ),
            format!("/v1/secrets/{secret_id}?force=true")
        );
        assert_eq!(
            delete_secret_idempotency_path(
                secret_id,
                DeleteSecretQuery {
                    force: false,
                    organization_id: Some(organization_id),
                },
            ),
            format!("/v1/secrets/{secret_id}?organization_id={organization_id}")
        );
        assert_eq!(
            delete_secret_idempotency_path(
                secret_id,
                DeleteSecretQuery {
                    force: true,
                    organization_id: Some(organization_id),
                },
            ),
            format!("/v1/secrets/{secret_id}?force=true&organization_id={organization_id}")
        );
    }

    #[test]
    fn secret_view_serializes_metadata_only_and_redacts_request_debug() {
        let view = SecretView {
            id: Uuid::from_u128(1),
            name: "name".to_string(),
            delivery_mode: "egress_proxy".to_string(),
            project_id: None,
            shareable_with_project_ids: vec![Uuid::from_u128(2)],
            allowed_hosts: vec!["api.example.test".to_string()],
            key_version: 1,
            updated_by_user_id: Uuid::from_u128(3),
            updated_at: DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default(),
        };
        let value = match serde_json::to_value(&view) {
            Ok(value) => value,
            Err(error) => panic!("secret view must serialize: {error}"),
        };
        let object = value.as_object();
        assert!(object.is_some());
        let Some(object) = object else { return };
        assert!(object.contains_key("id"));
        assert!(object.contains_key("name"));
        assert!(object.contains_key("delivery_mode"));
        assert!(object.contains_key("project_id"));
        assert!(object.contains_key("shareable_with_project_ids"));
        assert!(object.contains_key("allowed_hosts"));
        assert!(object.contains_key("key_version"));
        assert!(object.contains_key("updated_by_user_id"));
        assert!(object.contains_key("updated_at"));
        for forbidden in ["value", "ciphertext", "nonce", "dek_encrypted"] {
            assert!(!object.contains_key(forbidden));
        }

        let request = PutSecretRequest {
            organization_id: None,
            project_id: None,
            shareable_with_project_ids: Vec::new(),
            name: "name".to_string(),
            delivery_mode: "egress_proxy".to_string(),
            allowed_hosts: Vec::new(),
            value: "CANARY-REQUEST-SECRET".to_string(),
        };
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("CANARY-REQUEST-SECRET"));
        assert!(rendered.contains("<redacted>"));
    }
}
