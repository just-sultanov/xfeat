//! Built-in `local` provider: Argon2id credentials, local bootstrap tokens and
//! revocable personal device tokens.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{PgPools, TenantPrincipal, TenantSigner, TenantTx};

use super::config::AuthMode;
use super::crypto::{random_token, sha256_hex};
use super::error::AuthError;
use super::password::{PasswordHasher, PasswordStatisticsSnapshot};
use super::provider::{
    AuthFuture, AuthMethod, AuthProvider, AuthenticatedIdentity, BffCallbackRequest, BffLoginStart,
    ProviderRefresh, ProviderSession,
};

/// Placeholder organization field for signed user-scoped auth transactions
/// whose SQL functions only inspect `app.tenant_user_id()` and never touch
/// tenant tables. It is a valid UUIDv7 required by `TenantEnvelope`.
const USER_SCOPED_CONTEXT_ORGANIZATION: &str = "01900000-0000-7000-8000-000000000000";

#[derive(sqlx::FromRow)]
struct DeviceTokenRow {
    id: Uuid,
    label: String,
    expires_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceTokenView {
    pub id: Uuid,
    pub label: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<DeviceTokenRow> for DeviceTokenView {
    fn from(row: DeviceTokenRow) -> Self {
        Self {
            id: row.id,
            label: row.label,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

fn user_id_from_uuid(uuid: Uuid) -> Result<UserId, AuthError> {
    UserId::from_uuid(uuid).map_err(|error| AuthError::internal(error.to_string()))
}

#[derive(Clone, Debug)]
pub struct IssuedDeviceToken {
    pub id: Uuid,
    pub token: String,
    pub label: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct IssuedBootstrapToken {
    pub token: String,
    pub token_sha256: String,
    pub expires_at: DateTime<Utc>,
}

pub struct LocalAuthProvider {
    pools: Arc<PgPools>,
    signer: Arc<TenantSigner>,
    password: Arc<PasswordHasher>,
    user_context_organization: OrganizationId,
}

impl std::fmt::Debug for LocalAuthProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalAuthProvider")
            .field("password", &self.password)
            .field("user_context_organization", &self.user_context_organization)
            .finish_non_exhaustive()
    }
}

impl LocalAuthProvider {
    pub fn new(
        pools: Arc<PgPools>,
        signer: Arc<TenantSigner>,
        argon2_pool_size: usize,
    ) -> Result<Self, AuthError> {
        let password = Arc::new(PasswordHasher::new(argon2_pool_size)?);
        let uuid = Uuid::parse_str(USER_SCOPED_CONTEXT_ORGANIZATION)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let user_context_organization = OrganizationId::from_uuid(uuid)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        Ok(Self {
            pools,
            signer,
            password,
            user_context_organization,
        })
    }

    pub fn password_statistics(&self) -> PasswordStatisticsSnapshot {
        self.password.statistics()
    }

    pub fn password_hasher(&self) -> &Arc<PasswordHasher> {
        &self.password
    }

    pub async fn verify_credentials(
        &self,
        login: &str,
        password: &str,
    ) -> Result<Option<UserId>, AuthError> {
        let normalized = normalize_login(login);
        let row: Option<(Uuid, String)> = if normalized.is_empty() {
            None
        } else {
            sqlx::query_as("SELECT user_id, password_hash FROM resolve_local_user_credentials($1)")
                .bind(&normalized)
                .fetch_optional(self.pools.app())
                .await?
        };
        let Some((user_id, password_hash)) = row else {
            self.password.verify_dummy(password.to_string()).await?;
            return Ok(None);
        };
        if !self
            .password
            .verify_password(password.to_string(), password_hash)
            .await?
        {
            return Ok(None);
        }
        user_id_from_uuid(user_id).map(Some)
    }

    pub async fn begin_user_tx(&self, user_id: UserId) -> Result<TenantTx, AuthError> {
        self.pools
            .begin_tenant_tx(
                self.user_context_organization,
                TenantPrincipal::InteractiveUser(user_id),
                self.signer.as_ref(),
            )
            .await
            .map_err(AuthError::from)
    }

    pub async fn current_credentials(
        &self,
        tx: &mut TenantTx,
    ) -> Result<(UserId, String, String), AuthError> {
        let row: Option<(Uuid, String, String)> = sqlx::query_as(
            "SELECT user_id, login, password_hash FROM get_current_local_user_credentials()",
        )
        .fetch_optional(tx.connection())
        .await?;
        let Some((user_id, login, password_hash)) = row else {
            return Err(AuthError::invalid_credentials());
        };
        let user_id = user_id_from_uuid(user_id)?;
        Ok((user_id, login, password_hash))
    }

    pub async fn issue_device_token(
        &self,
        user_id: UserId,
        label: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<IssuedDeviceToken, AuthError> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > 128 {
            return Err(AuthError::validation(
                "device token label must be 1..128 characters",
            ));
        }
        if expires_at.is_some_and(|value| value <= Utc::now()) {
            return Err(AuthError::validation(
                "device token expiry must be in the future",
            ));
        }
        let token = random_token()?;
        let token_sha256 = sha256_hex(token.as_bytes());
        let id = Uuid::now_v7();
        let mut tx = self.begin_user_tx(user_id).await?;
        let inserted: Uuid = sqlx::query_scalar(
            "SELECT create_user_device_token($1::UUID, $2::TEXT, $3::TEXT, $4::TIMESTAMPTZ)",
        )
        .bind(id)
        .bind(&token_sha256)
        .bind(label)
        .bind(expires_at)
        .fetch_one(tx.connection())
        .await?;
        tx.commit().await?;
        Ok(IssuedDeviceToken {
            id: inserted,
            token,
            label: label.to_string(),
            expires_at,
            created_at: Utc::now(),
        })
    }

    pub async fn list_device_tokens(
        &self,
        user_id: UserId,
    ) -> Result<Vec<DeviceTokenView>, AuthError> {
        let mut tx = self.begin_user_tx(user_id).await?;
        let rows: Vec<DeviceTokenRow> = sqlx::query_as(
            "SELECT id, label, expires_at, last_used_at, revoked_at, created_at \
             FROM list_user_device_tokens()",
        )
        .fetch_all(tx.connection())
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(DeviceTokenView::from).collect())
    }

    pub async fn revoke_device_token(
        &self,
        user_id: UserId,
        token_id: Uuid,
    ) -> Result<bool, AuthError> {
        let mut tx = self.begin_user_tx(user_id).await?;
        let revoked: bool = sqlx::query_scalar("SELECT revoke_user_device_token($1::UUID)")
            .bind(token_id)
            .fetch_one(tx.connection())
            .await?;
        tx.commit().await?;
        Ok(revoked)
    }

    pub async fn update_password_for_session(
        &self,
        user_id: UserId,
        new_password_hash: String,
        keep_session_sha256: &str,
    ) -> Result<(), AuthError> {
        let mut tx = self.begin_user_tx(user_id).await?;
        sqlx::query("SELECT update_local_user_password($1::TEXT, $2::TEXT)")
            .bind(new_password_hash)
            .bind(keep_session_sha256)
            .execute(tx.connection())
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

impl AuthProvider for LocalAuthProvider {
    fn mode(&self) -> AuthMode {
        AuthMode::Local
    }

    fn authenticate_bearer<'a>(&'a self, token: &'a str) -> AuthFuture<'a, AuthenticatedIdentity> {
        Box::pin(async move {
            if token.is_empty() {
                return Err(AuthError::invalid_token());
            }
            let token_sha256 = sha256_hex(token.as_bytes());
            let user_id: Option<Uuid> =
                sqlx::query_scalar("SELECT authenticate_device_token($1::TEXT)")
                    .bind(&token_sha256)
                    .fetch_one(self.pools.app())
                    .await?;
            let Some(user_id) = user_id else {
                return Err(AuthError::invalid_token());
            };
            let user_id = user_id_from_uuid(user_id)?;
            Ok(AuthenticatedIdentity {
                user_id,
                mode: AuthMode::Local,
                method: AuthMethod::DeviceToken,
                email: None,
            })
        })
    }

    fn begin_web_login<'a>(&'a self) -> AuthFuture<'a, BffLoginStart> {
        Box::pin(async {
            Err(AuthError::conflict(
                "AUTH_MODE_UNSUPPORTED",
                "local mode has no OIDC authorization redirect",
            ))
        })
    }

    fn complete_web_login<'a>(
        &'a self,
        _request: BffCallbackRequest,
    ) -> AuthFuture<'a, ProviderSession> {
        Box::pin(async {
            Err(AuthError::conflict(
                "AUTH_MODE_UNSUPPORTED",
                "local mode has no OIDC callback",
            ))
        })
    }

    fn refresh_web_login<'a>(
        &'a self,
        refresh_token: Option<&'a str>,
    ) -> AuthFuture<'a, ProviderRefresh> {
        Box::pin(async move {
            if refresh_token.is_some() {
                return Err(AuthError::internal(
                    "local BFF sessions must not carry upstream refresh tokens",
                ));
            }
            Ok(ProviderRefresh {
                refresh_token: None,
                expires_in: None,
            })
        })
    }

    fn logout_redirect(&self) -> Option<String> {
        None
    }
}

pub fn normalize_login(login: &str) -> String {
    login.trim().to_lowercase()
}

pub fn login_rate_limit_key(login: &str) -> String {
    normalize_login(login)
}

pub async fn issue_local_bootstrap_token(
    pool: &PgPool,
    ttl: Duration,
) -> Result<IssuedBootstrapToken, AuthError> {
    let token = super::crypto::random_hex_token()?;
    let token_sha256 = sha256_hex(token.as_bytes());
    let ttl_chrono = chrono::Duration::from_std(ttl)
        .map_err(|error| AuthError::validation(error.to_string()))?;
    let expires_at = Utc::now() + ttl_chrono;
    sqlx::query("SELECT create_local_bootstrap_token($1::TEXT, $2::TIMESTAMPTZ)")
        .bind(&token_sha256)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(IssuedBootstrapToken {
        token,
        token_sha256,
        expires_at,
    })
}

pub async fn reset_local_user_password_with_pool(
    pool: &PgPool,
    login: &str,
    new_password_hash: &str,
) -> Result<UserId, AuthError> {
    let user_id: Uuid = sqlx::query_scalar("SELECT reset_local_user_password($1::TEXT, $2::TEXT)")
        .bind(login)
        .bind(new_password_hash)
        .fetch_one(pool)
        .await?;
    user_id_from_uuid(user_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_token_row_maps_to_view() {
        let Some(created_at) = DateTime::from_timestamp(1_700_000_000, 0) else {
            panic!("timestamp should be valid");
        };
        let Some(expires_at) = DateTime::from_timestamp(1_700_000_060, 0) else {
            panic!("timestamp should be valid");
        };
        let Some(last_used_at) = DateTime::from_timestamp(1_700_000_030, 0) else {
            panic!("timestamp should be valid");
        };
        let Some(revoked_at) = DateTime::from_timestamp(1_700_000_040, 0) else {
            panic!("timestamp should be valid");
        };
        let device_token_row = DeviceTokenRow {
            id: Uuid::nil(),
            label: "cli".to_string(),
            expires_at: Some(expires_at),
            last_used_at: Some(last_used_at),
            revoked_at: Some(revoked_at),
            created_at,
        };
        let device_token_view = DeviceTokenView::from(device_token_row);
        assert_eq!(
            device_token_view,
            DeviceTokenView {
                id: Uuid::nil(),
                label: "cli".to_string(),
                expires_at: Some(expires_at),
                last_used_at: Some(last_used_at),
                revoked_at: Some(revoked_at),
                created_at,
            }
        );
    }

    #[test]
    fn device_token_row_preserves_missing_timestamps() {
        let Some(created_at) = DateTime::from_timestamp(1_700_000_000, 0) else {
            panic!("timestamp should be valid");
        };
        let device_token_row = DeviceTokenRow {
            id: Uuid::nil(),
            label: "cli".to_string(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            created_at,
        };
        let device_token_view = DeviceTokenView::from(device_token_row);
        assert_eq!(
            device_token_view,
            DeviceTokenView {
                id: Uuid::nil(),
                label: "cli".to_string(),
                expires_at: None,
                last_used_at: None,
                revoked_at: None,
                created_at,
            }
        );
    }
}
