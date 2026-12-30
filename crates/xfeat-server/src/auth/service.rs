//! Protocol-agnostic authentication service shared by the HTTP router and CLI.

use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{PgPools, TenantPrincipal, TenantSigner};

use super::config::{AuthMode, AuthServiceConfig};
use super::crypto::{
    REFRESH_TOKEN_KEY_VERSION, RefreshTokenCipher, random_bytes, random_token, sha256_hex,
};
use super::error::{AuthError, is_sqlstate_denied};
use super::local::{
    DeviceTokenView, IssuedDeviceToken, LocalAuthProvider, login_rate_limit_key, normalize_login,
};
use super::oidc::OidcAuthProvider;
use super::password::PasswordStatisticsSnapshot;
use super::provider::{AuthMethod, AuthProvider, AuthenticatedIdentity};
use super::rate_limit::{AuthRateLimiter, RateLimitPolicy};
use super::session::{
    BffSessionRecord, RotatedSessionUpdate, SessionMaterial, delete_bff_session,
    extract_bearer_token, fetch_active_bff_session, insert_bff_session, parse_cookie,
    parse_session_token, rotate_bff_session, validate_csrf_origin, validate_csrf_token,
};
use super::ws_ticket::{IssuedWsTicket, WsTicketStore};

pub const BFF_SESSION_TTL_FALLBACK: Duration = Duration::from_secs(8 * 3600);

type ProviderBundle = (
    Arc<dyn AuthProvider>,
    Option<Arc<LocalAuthProvider>>,
    Option<Arc<OidcAuthProvider>>,
);

struct EncryptedRefreshToken {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_version: i32,
}

#[derive(sqlx::FromRow)]
struct InvitationRow {
    invited_email: String,
    role: String,
    initial_project_roles: Value,
    accepted_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionResponse {
    pub user_id: UserId,
    pub auth_mode: &'static str,
    pub expires_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SessionIssued {
    pub material: SessionMaterial,
    pub user_id: UserId,
    pub expires_at: DateTime<Utc>,
}

impl SessionIssued {
    pub fn response(&self, auth_mode: AuthMode) -> SessionResponse {
        SessionResponse {
            user_id: self.user_id,
            auth_mode: auth_mode.as_str(),
            expires_at: self.expires_at,
            csrf_token: Some(self.material.csrf_token.clone()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum LocalAcceptInvitationResult {
    Issued(SessionIssued),
    Replayed(crate::idempotency::HttpReply),
}

#[derive(Clone, Debug, Serialize)]
pub struct RefreshResponse {
    pub user_id: UserId,
    pub auth_mode: &'static str,
    #[serde(skip_serializing)]
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LogoutResponse {
    pub logged_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logout_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasswordChangeResponse {
    pub password_changed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct IssuedDeviceTokenResponse {
    pub id: Uuid,
    pub token: String,
    pub label: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<IssuedDeviceToken> for IssuedDeviceTokenResponse {
    fn from(token: IssuedDeviceToken) -> Self {
        Self {
            id: token.id,
            token: token.token,
            label: token.label,
            expires_at: token.expires_at,
            created_at: token.created_at,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_at: DateTime<Utc>,
    pub expires_in_seconds: u64,
}

impl From<IssuedWsTicket> for WsTicketResponse {
    fn from(ticket: IssuedWsTicket) -> Self {
        Self {
            ticket: ticket.ticket,
            expires_at: ticket.expires_at,
            expires_in_seconds: ticket.expires_in_seconds,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DeviceTokenIssueRequest {
    pub label: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub login: Option<String>,
    pub password: Option<String>,
}

#[derive(Clone)]
pub struct AuthService {
    pools: Arc<PgPools>,
    signer: Arc<TenantSigner>,
    config: AuthServiceConfig,
    provider: Arc<dyn AuthProvider>,
    local: Option<Arc<LocalAuthProvider>>,
    oidc: Option<Arc<OidcAuthProvider>>,
    rate_limiter: Arc<AuthRateLimiter>,
    refresh_cipher: Arc<RefreshTokenCipher>,
    ws_tickets: Arc<WsTicketStore>,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthService")
            .field("config", &self.config)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl AuthService {
    pub fn new(
        config: AuthServiceConfig,
        pools: Arc<PgPools>,
        signer: Arc<TenantSigner>,
    ) -> Result<Self, AuthError> {
        let (provider, local, oidc): ProviderBundle = match config.mode {
            AuthMode::Local => {
                let local = Arc::new(LocalAuthProvider::new(
                    Arc::clone(&pools),
                    Arc::clone(&signer),
                    config.argon2_pool_size,
                )?);
                let provider: Arc<dyn AuthProvider> = local.clone();
                (provider, Some(local), None)
            }
            AuthMode::Oidc => {
                let oidc_config = config
                    .oidc
                    .clone()
                    .ok_or_else(|| AuthError::internal("OIDC mode requires an OidcConfig"))?;
                let oidc = Arc::new(OidcAuthProvider::new(
                    oidc_config,
                    Arc::clone(&pools),
                    config.oidc_pending_ttl,
                )?);
                let provider: Arc<dyn AuthProvider> = oidc.clone();
                (provider, None, Some(oidc))
            }
        };
        let rate_limiter = Arc::new(AuthRateLimiter::new(config.rate_limit.clone()));
        let refresh_cipher = Arc::new(RefreshTokenCipher::new(config.refresh_token_kek));
        let ws_tickets = Arc::new(WsTicketStore::new(config.ws_ticket_ttl));
        Ok(Self {
            pools,
            signer,
            config,
            provider,
            local,
            oidc,
            rate_limiter,
            refresh_cipher,
            ws_tickets,
        })
    }

    pub fn mode(&self) -> AuthMode {
        self.config.mode
    }

    pub fn pools(&self) -> &Arc<PgPools> {
        &self.pools
    }

    pub fn signer(&self) -> &Arc<TenantSigner> {
        &self.signer
    }

    pub fn session_config(&self) -> &super::config::SessionConfig {
        &self.config.session
    }

    pub fn ws_ticket_store(&self) -> &Arc<WsTicketStore> {
        &self.ws_tickets
    }

    pub fn local_provider(&self) -> Option<&Arc<LocalAuthProvider>> {
        self.local.as_ref()
    }

    pub fn oidc_provider(&self) -> Option<&Arc<OidcAuthProvider>> {
        self.oidc.as_ref()
    }

    pub fn password_statistics(&self) -> Option<PasswordStatisticsSnapshot> {
        self.local.as_ref().map(|local| local.password_statistics())
    }

    pub fn rate_limit_policy(&self) -> &RateLimitPolicy {
        self.rate_limiter.policy()
    }

    pub(crate) fn session_max_age(&self, expires_at: DateTime<Utc>) -> Duration {
        let remaining = expires_at.signed_duration_since(Utc::now());
        if remaining.num_seconds() > 0 {
            Duration::from_secs(u64::try_from(remaining.num_seconds()).unwrap_or(0))
        } else {
            Duration::ZERO
        }
    }

    pub fn require_mode(&self, expected: AuthMode) -> Result<(), AuthError> {
        if self.config.mode == expected {
            Ok(())
        } else {
            Err(AuthError::conflict(
                "AUTH_MODE_UNSUPPORTED",
                "endpoint is not available in the configured auth_mode",
            ))
        }
    }

    fn require_local(&self) -> Result<&LocalAuthProvider, AuthError> {
        self.local
            .as_ref()
            .map(Arc::as_ref)
            .ok_or_else(|| AuthError::internal("local provider missing"))
    }

    fn session_identity(&self, session: BffSessionRecord) -> AuthenticatedIdentity {
        AuthenticatedIdentity {
            user_id: session.user_id,
            mode: self.config.mode,
            method: AuthMethod::BffSession,
            email: session.user_email,
        }
    }

    async fn mutation_user_id(&self, headers: &HeaderMap) -> Result<UserId, AuthError> {
        if extract_bearer_token(headers)?.is_some() {
            Ok(self.authenticate_bearer(headers).await?.user_id)
        } else {
            let (session, _) = self.authenticate_cookie_mutation(headers).await?;
            Ok(session.user_id)
        }
    }

    fn encrypt_refresh_token(
        &self,
        token: &str,
        session_id_sha256: &str,
    ) -> Result<EncryptedRefreshToken, AuthError> {
        let (ciphertext, nonce) = self
            .refresh_cipher
            .encrypt(token.as_bytes(), session_id_sha256)?;
        Ok(EncryptedRefreshToken {
            ciphertext,
            nonce,
            key_version: REFRESH_TOKEN_KEY_VERSION,
        })
    }

    fn decrypt_refresh_token(
        &self,
        session: &BffSessionRecord,
    ) -> Result<Option<String>, AuthError> {
        match (
            &session.refresh_token_encrypted,
            &session.refresh_token_nonce,
        ) {
            (Some(ciphertext), Some(nonce)) => {
                let plaintext =
                    self.refresh_cipher
                        .decrypt(ciphertext, nonce, &session.session_id_sha256)?;
                Ok(Some(
                    String::from_utf8(plaintext)
                        .map_err(|error| AuthError::internal(error.to_string()))?,
                ))
            }
            (None, None) => Ok(None),
            _ => Err(AuthError::internal("inconsistent refresh token ciphertext")),
        }
    }

    fn session_ttl(&self) -> Duration {
        if self.config.session.ttl.is_zero() {
            BFF_SESSION_TTL_FALLBACK
        } else {
            self.config.session.ttl
        }
    }

    fn session_expiry(&self) -> Result<DateTime<Utc>, AuthError> {
        let duration = chrono::Duration::from_std(self.session_ttl())
            .map_err(|error| AuthError::internal(error.to_string()))?;
        Ok(Utc::now() + duration)
    }

    fn check_ip(&self, ip: &str) -> Result<(), AuthError> {
        self.rate_limiter
            .check_and_record_ip(ip)
            .map_err(|duration| {
                AuthError::rate_limited(AuthRateLimiter::retry_after_seconds(duration))
            })
    }

    fn check_login_backoff(&self, login: &str) -> Result<(), AuthError> {
        self.rate_limiter
            .check_login_backoff(&login_rate_limit_key(login))
            .map_err(|duration| {
                AuthError::rate_limited(AuthRateLimiter::retry_after_seconds(duration))
            })
    }

    fn record_login_failure(&self, login: &str) {
        self.rate_limiter
            .record_login_failure(&login_rate_limit_key(login));
    }

    fn reset_login(&self, login: &str) {
        self.rate_limiter.reset_login(&login_rate_limit_key(login));
    }

    async fn insert_session_on_connection(
        &self,
        connection: &mut PgConnection,
        user_id: UserId,
        refresh_token: Option<&str>,
        expires_at: DateTime<Utc>,
        user_email: Option<&str>,
    ) -> Result<SessionMaterial, AuthError> {
        let material = SessionMaterial::generate()?;
        let encrypted_refresh_token = match refresh_token.filter(|token| !token.is_empty()) {
            Some(token) => Some(self.encrypt_refresh_token(token, &material.session_id_sha256)?),
            None => None,
        };
        let encrypted_references = encrypted_refresh_token.as_ref().map(|encrypted| {
            (
                encrypted.ciphertext.as_slice(),
                encrypted.nonce.as_slice(),
                encrypted.key_version,
            )
        });
        insert_bff_session(
            connection,
            user_id,
            &material,
            encrypted_references,
            expires_at,
            user_email,
        )
        .await?;
        Ok(material)
    }

    async fn create_session(
        &self,
        user_id: UserId,
        refresh_token: Option<&str>,
        user_email: Option<&str>,
    ) -> Result<SessionIssued, AuthError> {
        let expires_at = self.session_expiry()?;
        let mut tx = self.pools.app().begin().await?;
        let material = self
            .insert_session_on_connection(&mut tx, user_id, refresh_token, expires_at, user_email)
            .await?;
        tx.commit().await?;
        Ok(SessionIssued {
            material,
            user_id,
            expires_at,
        })
    }

    pub async fn authenticate_cookie_session(
        &self,
        headers: &HeaderMap,
    ) -> Result<(BffSessionRecord, String), AuthError> {
        let session_token = parse_cookie(headers, &self.config.session.cookie_name)?
            .ok_or_else(AuthError::invalid_session)?;
        let session_id_sha256 = parse_session_token(&session_token);
        let session = fetch_active_bff_session(self.pools.app(), &session_id_sha256)
            .await?
            .ok_or_else(AuthError::invalid_session)?;
        Ok((session, session_token))
    }

    pub async fn authenticate_cookie_mutation(
        &self,
        headers: &HeaderMap,
    ) -> Result<(BffSessionRecord, String), AuthError> {
        validate_csrf_origin(headers, &self.config.session.public_origin)?;
        let (session, session_token) = self.authenticate_cookie_session(headers).await?;
        validate_csrf_token(headers, &session.csrf_token_sha256)?;
        Ok((session, session_token))
    }

    pub async fn authenticate_bearer(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedIdentity, AuthError> {
        let token = extract_bearer_token(headers)?
            .ok_or_else(|| AuthError::invalid_token().with_reason("missing Bearer token"))?;
        self.provider.authenticate_bearer(&token).await
    }

    pub async fn authenticate_any(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedIdentity, AuthError> {
        if extract_bearer_token(headers)?.is_some() {
            return self.authenticate_bearer(headers).await;
        }
        let (session, _) = self.authenticate_cookie_session(headers).await?;
        Ok(self.session_identity(session))
    }

    /// Authenticates a mutating REST request. Bearer callers (OIDC JWTs and
    /// personal device tokens) are not cookie-based and therefore exempt from
    /// CSRF; cookie-based BFF sessions must pass double CSRF protection.
    pub async fn authenticate_mutation(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedIdentity, AuthError> {
        if extract_bearer_token(headers)?.is_some() {
            return self.authenticate_bearer(headers).await;
        }
        let (session, _) = self.authenticate_cookie_mutation(headers).await?;
        Ok(self.session_identity(session))
    }

    /// POST /v1/auth/local/bootstrap (auth_mode = local only).
    pub async fn local_bootstrap(
        &self,
        ip: &str,
        token: &str,
        login: &str,
        password: &str,
    ) -> Result<SessionIssued, AuthError> {
        self.require_mode(AuthMode::Local)?;
        self.check_ip(ip)?;
        self.check_login_backoff(login)?;
        let local = self.require_local()?;
        if token.trim().is_empty() || normalize_login(login).is_empty() || password.is_empty() {
            return Err(AuthError::validation(
                "token, login and password must not be empty",
            ));
        }
        let password_hash = local
            .password_hasher()
            .hash_password(password.to_string())
            .await?;
        let token_sha256 = sha256_hex(token.trim().as_bytes());
        let user_id = UserId::generate();
        let expires_at = self.session_expiry()?;
        let mut tx = self.pools.app().begin().await?;
        let created: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
            "SELECT consume_local_bootstrap_and_create_owner($1::TEXT, $2::UUID, $3::TEXT, $4::TEXT)",
        )
        .bind(&token_sha256)
        .bind(user_id.as_uuid())
        .bind(login)
        .bind(&password_hash)
        .fetch_one(&mut *tx)
        .await;
        let created = match created {
            Ok(value) => value,
            Err(error) => {
                self.record_login_failure(login);
                let _ = tx.rollback().await;
                if is_sqlstate_denied(&error) {
                    return Err(AuthError::unauthenticated(
                        "INVALID_BOOTSTRAP_TOKEN",
                        "invalid or expired bootstrap token",
                    ));
                }
                return Err(AuthError::from(error));
            }
        };
        if created != user_id.as_uuid() {
            let _ = tx.rollback().await;
            return Err(AuthError::internal("bootstrap returned unexpected user id"));
        }
        let session_email = local_login_email(login);
        let material = self
            .insert_session_on_connection(
                &mut tx,
                user_id,
                None,
                expires_at,
                session_email.as_deref(),
            )
            .await?;
        tx.commit().await?;
        self.reset_login(login);
        Ok(SessionIssued {
            material,
            user_id,
            expires_at,
        })
    }

    /// POST /v1/auth/local/login (auth_mode = local only).
    pub async fn local_login(
        &self,
        ip: &str,
        login: &str,
        password: &str,
    ) -> Result<SessionIssued, AuthError> {
        self.require_mode(AuthMode::Local)?;
        self.check_ip(ip)?;
        self.check_login_backoff(login)?;
        let local = self.require_local()?;
        let user_id = local.verify_credentials(login, password).await?;
        let Some(user_id) = user_id else {
            self.record_login_failure(login);
            return Err(AuthError::invalid_credentials());
        };
        self.reset_login(login);
        let session_email = local_login_email(login);
        self.create_session(user_id, None, session_email.as_deref())
            .await
    }

    /// POST /v1/auth/local/accept-invitation (auth_mode = local only).
    pub async fn local_accept_invitation(
        &self,
        ip: &str,
        invitation_token: &str,
        password: &str,
        idempotency_key: Option<&str>,
    ) -> Result<LocalAcceptInvitationResult, AuthError> {
        self.require_mode(AuthMode::Local)?;
        self.check_ip(ip)?;
        let local = self.require_local()?;
        if invitation_token.trim().is_empty() || password.is_empty() {
            return Err(AuthError::validation(
                "invitation token and password must not be empty",
            ));
        }
        let token_hash = sha256_hex(invitation_token.trim().as_bytes());
        let resolved: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT organization_id, invitation_id FROM resolve_invitation_token_organization($1::TEXT)",
        )
        .bind(&token_hash)
        .fetch_optional(self.pools.app())
        .await?;
        let Some((organization_uuid, invitation_uuid)) = resolved else {
            return Err(AuthError::invalid_invitation_token());
        };
        let organization_id = OrganizationId::from_uuid(organization_uuid)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let password_hash = local
            .password_hasher()
            .hash_password(password.to_string())
            .await?;
        let user_id = UserId::generate();
        let expires_at = self.session_expiry()?;
        let mut tx = self
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::InteractiveUser(user_id),
                self.signer.as_ref(),
            )
            .await?;
        let idempotency_body = format!("{token_hash}:{password}");
        let pending = match crate::idempotency::begin_bootstrap_pg_idempotency(
            tx.connection(),
            &format!("local_invitation:{token_hash}"),
            "POST",
            "/v1/auth/local/accept-invitation",
            idempotency_key,
            idempotency_body.as_bytes(),
            crate::idempotency::DEFAULT_IDEMPOTENCY_TTL,
        )
        .await?
        {
            crate::idempotency::BootstrapIdempotencyStart::Execute(pending) => pending,
            crate::idempotency::BootstrapIdempotencyStart::Replayed(reply) => {
                tx.rollback().await?;
                return Ok(LocalAcceptInvitationResult::Replayed(reply));
            }
        };
        let invitation_row = sqlx::query_as::<_, InvitationRow>(
            "SELECT invited_email, role, initial_project_roles, accepted_at, expires_at \
             FROM organization_invitations \
             WHERE id = $1::UUID AND token_sha256 = $2 AND organization_id = $3::UUID \
             FOR UPDATE",
        )
        .bind(invitation_uuid)
        .bind(&token_hash)
        .bind(organization_uuid)
        .fetch_optional(tx.connection())
        .await?;
        let Some(InvitationRow {
            invited_email,
            role,
            initial_project_roles: initial_projects,
            accepted_at,
            expires_at: expires_at_invitation,
        }) = invitation_row
        else {
            let _ = tx.rollback().await;
            return Err(AuthError::invalid_invitation_token());
        };
        if accepted_at.is_some() || expires_at_invitation <= Utc::now() {
            let _ = tx.rollback().await;
            return Err(AuthError::invalid_invitation_token());
        }
        let created_user: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
            "SELECT create_local_user_for_invitation($1::TEXT, $2::UUID, $3::TEXT, $4::TEXT)",
        )
        .bind(&token_hash)
        .bind(user_id.as_uuid())
        .bind(&invited_email)
        .bind(&password_hash)
        .fetch_one(tx.connection())
        .await;
        if let Err(error) = created_user {
            let _ = tx.rollback().await;
            if is_sqlstate_denied(&error) {
                return Err(AuthError::invalid_invitation_token());
            }
            if error
                .as_database_error()
                .and_then(|database_error| database_error.code())
                .is_some_and(|code| code == "23505")
            {
                return Err(AuthError::conflict(
                    "LOGIN_ALREADY_EXISTS",
                    "a local user with this login already exists",
                ));
            }
            return Err(AuthError::from(error));
        }
        sqlx::query(
            "UPDATE organization_invitations \
             SET accepted_at = now(), accepted_by_user_id = $1::UUID \
             WHERE id = $2::UUID AND token_sha256 = $3 AND accepted_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .bind(invitation_uuid)
        .bind(&token_hash)
        .execute(tx.connection())
        .await?;
        let login = normalize_login(&invited_email);
        let display_name = login
            .split_once('@')
            .map(|(local, _)| local.to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| login.clone());
        let member_id = xfeat_core::OrganizationMemberId::generate();
        let pseudonym_salt = random_bytes(32)?;
        sqlx::query(
            "INSERT INTO organization_user_profiles \
             (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
             VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6)",
        )
        .bind(organization_uuid)
        .bind(user_id.as_uuid())
        .bind(member_id.as_uuid())
        .bind(&login)
        .bind(&display_name)
        .bind(&pseudonym_salt)
        .execute(tx.connection())
        .await?;
        sqlx::query(
            "INSERT INTO organization_memberships (organization_id, user_id, role) \
             VALUES ($1::UUID, $2::UUID, $3)",
        )
        .bind(organization_uuid)
        .bind(user_id.as_uuid())
        .bind(&role)
        .execute(tx.connection())
        .await?;
        if role != "organization_auditor"
            && let Err(error) = Self::insert_initial_project_roles(
                tx.connection(),
                organization_uuid,
                user_id,
                &initial_projects,
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(error);
        }
        let material = self
            .insert_session_on_connection(
                tx.connection(),
                user_id,
                None,
                expires_at,
                Some(login.as_str()),
            )
            .await?;
        let issued = SessionIssued {
            material,
            user_id,
            expires_at,
        };
        let reply = crate::idempotency::HttpReply {
            status: 200,
            body: serde_json::to_value(issued.response(AuthMode::Local))?,
        };
        crate::idempotency::finish_bootstrap_pg_idempotency(tx.connection(), &pending, &reply)
            .await?;
        tx.commit().await?;
        self.reset_login(&login);
        Ok(LocalAcceptInvitationResult::Issued(issued))
    }

    /// POST /v1/auth/local/password: verifies the current password, stores the
    /// new Argon2id hash and revokes every other BFF session of the user.
    pub async fn local_change_password(
        &self,
        ip: &str,
        headers: &HeaderMap,
        current_password: &str,
        new_password: &str,
    ) -> Result<PasswordChangeResponse, AuthError> {
        self.require_mode(AuthMode::Local)?;
        self.check_ip(ip)?;
        let (session, _) = self.authenticate_cookie_mutation(headers).await?;
        let local = self.require_local()?;
        if current_password.is_empty() || new_password.is_empty() {
            return Err(AuthError::validation(
                "current_password and new_password must not be empty",
            ));
        }
        let mut tx = local.begin_user_tx(session.user_id).await?;
        let (_user_id, login, password_hash) = local.current_credentials(&mut tx).await?;
        self.check_login_backoff(&login)?;
        let valid = local
            .password_hasher()
            .verify_password(current_password.to_string(), password_hash)
            .await?;
        if !valid {
            self.record_login_failure(&login);
            let _ = tx.rollback().await;
            return Err(AuthError::unauthorized_password());
        }
        self.reset_login(&login);
        let new_hash = local
            .password_hasher()
            .hash_password(new_password.to_string())
            .await?;
        sqlx::query("SELECT update_local_user_password($1::TEXT, $2::TEXT)")
            .bind(new_hash)
            .bind(&session.session_id_sha256)
            .execute(tx.connection())
            .await?;
        tx.commit().await?;
        Ok(PasswordChangeResponse {
            password_changed: true,
        })
    }

    /// GET /v1/auth/session.
    pub async fn current_session(&self, headers: &HeaderMap) -> Result<SessionResponse, AuthError> {
        let (session, _) = self.authenticate_cookie_session(headers).await?;
        Ok(SessionResponse {
            user_id: session.user_id,
            auth_mode: self.config.mode.as_str(),
            expires_at: session.expires_at,
            csrf_token: None,
        })
    }

    /// GET /v1/auth/login (OIDC mode only).
    pub async fn oidc_login_redirect(&self) -> Result<String, AuthError> {
        self.require_mode(AuthMode::Oidc)?;
        self.provider
            .begin_web_login()
            .await
            .map(|start| start.redirect_url)
    }

    /// GET /v1/auth/callback (OIDC mode only).
    pub async fn oidc_callback(&self, code: &str, state: &str) -> Result<SessionIssued, AuthError> {
        self.require_mode(AuthMode::Oidc)?;
        let provider_session = self
            .provider
            .complete_web_login(super::provider::BffCallbackRequest {
                code: code.to_string(),
                state: state.to_string(),
            })
            .await?;
        self.create_session(
            provider_session.user_id,
            provider_session.refresh_token.as_deref(),
            provider_session.email.as_deref(),
        )
        .await
    }

    /// POST /v1/auth/refresh: rotates `session_id_sha256` and extends expiry;
    /// local sessions have `refresh_token_encrypted IS NULL` and only rotate.
    pub async fn refresh_session(&self, headers: &HeaderMap) -> Result<RefreshResponse, AuthError> {
        let (session, _) = self.authenticate_cookie_mutation(headers).await?;
        let old_refresh_token = self.decrypt_refresh_token(&session)?;
        let refreshed = match self
            .provider
            .refresh_web_login(old_refresh_token.as_deref())
            .await
        {
            Ok(refreshed) => refreshed,
            Err(error) => {
                let _ = delete_bff_session(self.pools.app(), &session.session_id_sha256).await;
                return Err(error);
            }
        };
        let new_refresh_token = refreshed.refresh_token.or(old_refresh_token);
        let new_session_token = random_token()?;
        let new_session_id_sha256 = sha256_hex(new_session_token.as_bytes());
        let (new_refresh_token_encrypted, new_refresh_nonce, key_version) = match new_refresh_token
        {
            Some(token) if self.config.mode == AuthMode::Oidc => {
                let encrypted = self.encrypt_refresh_token(&token, &new_session_id_sha256)?;
                (
                    Some(encrypted.ciphertext),
                    Some(encrypted.nonce),
                    encrypted.key_version,
                )
            }
            Some(_) => {
                return Err(AuthError::internal(
                    "local BFF sessions must not store upstream refresh tokens",
                ));
            }
            None => (None, None, REFRESH_TOKEN_KEY_VERSION),
        };
        let expires_at = self.session_expiry()?;
        let rotated = rotate_bff_session(
            self.pools.app(),
            RotatedSessionUpdate {
                old_session_id_sha256: &session.session_id_sha256,
                new_session_id_sha256: &new_session_id_sha256,
                refresh_token_encrypted: new_refresh_token_encrypted.as_deref(),
                refresh_token_nonce: new_refresh_nonce.as_deref(),
                key_version,
                expires_at,
            },
        )
        .await?;
        if !rotated {
            return Err(AuthError::invalid_session());
        }
        Ok(RefreshResponse {
            user_id: session.user_id,
            auth_mode: self.config.mode.as_str(),
            session_token: new_session_token,
            expires_at,
        })
    }

    /// POST /v1/auth/logout: deletes the BFF session row.
    pub async fn logout(&self, headers: &HeaderMap) -> Result<LogoutResponse, AuthError> {
        let (session, _) = self.authenticate_cookie_mutation(headers).await?;
        delete_bff_session(self.pools.app(), &session.session_id_sha256).await?;
        Ok(LogoutResponse {
            logged_out: true,
            logout_url: self.provider.logout_redirect(),
        })
    }

    /// POST /v1/auth/device-tokens: issued only from an active Web BFF session
    /// (with CSRF) or with password confirmation (local mode). A bearer device
    /// token alone is refused.
    pub async fn issue_device_token(
        &self,
        ip: &str,
        headers: &HeaderMap,
        request: DeviceTokenIssueRequest,
    ) -> Result<IssuedDeviceTokenResponse, AuthError> {
        self.require_mode(AuthMode::Local)?;
        self.check_ip(ip)?;
        let local = self.require_local()?;
        let has_session_cookie = parse_cookie(headers, &self.config.session.cookie_name)?.is_some();
        let user_id = if has_session_cookie {
            let (session, _) = self.authenticate_cookie_mutation(headers).await?;
            session.user_id
        } else if let (Some(login), Some(password)) =
            (request.login.as_deref(), request.password.as_deref())
        {
            self.check_login_backoff(login)?;
            let verified = local.verify_credentials(login, password).await?;
            let Some(user_id) = verified else {
                self.record_login_failure(login);
                return Err(AuthError::invalid_credentials());
            };
            self.reset_login(login);
            // Password confirmation is the authentication factor here; a
            // presented device token is ignored and cannot authorize
            // issuance on its own (enforced by the branch above).
            user_id
        } else if extract_bearer_token(headers)?.is_some() {
            return Err(AuthError::forbidden(
                "DEVICE_TOKEN_CANNOT_ISSUE",
                "a device token alone cannot issue another device token",
            ));
        } else {
            return Err(AuthError::invalid_session());
        };
        let issued = local
            .issue_device_token(user_id, &request.label, request.expires_at)
            .await?;
        Ok(issued.into())
    }

    /// GET /v1/auth/device-tokens.
    pub async fn list_device_tokens(
        &self,
        headers: &HeaderMap,
    ) -> Result<Vec<DeviceTokenView>, AuthError> {
        self.require_mode(AuthMode::Local)?;
        let identity = self.authenticate_any(headers).await?;
        let local = self.require_local()?;
        local.list_device_tokens(identity.user_id).await
    }

    /// DELETE /v1/auth/device-tokens/{token_id}.
    pub async fn revoke_device_token(
        &self,
        headers: &HeaderMap,
        token_id: Uuid,
    ) -> Result<bool, AuthError> {
        self.require_mode(AuthMode::Local)?;
        let user_id = self.mutation_user_id(headers).await?;
        let local = self.require_local()?;
        local.revoke_device_token(user_id, token_id).await
    }

    /// POST /v1/ws-tickets: one-time 30 s ticket for `/v1/ws`.
    pub async fn issue_ws_ticket(
        &self,
        headers: &HeaderMap,
    ) -> Result<WsTicketResponse, AuthError> {
        let user_id = self.mutation_user_id(headers).await?;
        Ok(self.ws_tickets.issue(user_id)?.into())
    }

    async fn insert_initial_project_roles(
        connection: &mut PgConnection,
        organization_uuid: Uuid,
        user_id: UserId,
        initial_projects: &Value,
    ) -> Result<(), AuthError> {
        let projects = initial_projects.as_array().cloned().unwrap_or_default();
        for entry in projects {
            let Some(project_id) = entry
                .get("project_id")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
            else {
                return Err(AuthError::validation(
                    "initial_project_roles contains an invalid project_id",
                ));
            };
            let Some(project_role) =
                entry
                    .get("project_role")
                    .and_then(Value::as_str)
                    .filter(|value| {
                        matches!(
                            *value,
                            "project_admin" | "project_member" | "project_viewer"
                        )
                    })
            else {
                return Err(AuthError::validation(
                    "initial_project_roles contains an invalid project_role",
                ));
            };
            sqlx::query(
                "INSERT INTO organization_membership_projects \
                 (organization_id, user_id, project_id, project_role) \
                 VALUES ($1::UUID, $2::UUID, $3::UUID, $4)",
            )
            .bind(organization_uuid)
            .bind(user_id.as_uuid())
            .bind(project_id)
            .bind(project_role)
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    }

    /// Single-use redemption used when the WebSocket `/v1/ws` handshake is
    /// authenticated.
    pub fn redeem_ws_ticket(&self, ticket: &str) -> Option<UserId> {
        self.ws_tickets.redeem(ticket)
    }
}

impl AuthError {
    fn unauthorized_password() -> Self {
        Self::unauthenticated("INVALID_CURRENT_PASSWORD", "current password is incorrect")
    }

    fn invalid_invitation_token() -> Self {
        Self::unauthenticated(
            "INVALID_INVITATION_TOKEN",
            "invalid or expired invitation token",
        )
    }
}

/// OIDC JIT helper exposed for SQL/API boundary tests.
fn local_login_email(login: &str) -> Option<String> {
    let normalized = normalize_login(login);
    (normalized.contains('@') && !normalized.starts_with('@') && !normalized.ends_with('@'))
        .then_some(normalized)
}

pub async fn jit_resolve_oidc_for_service(
    oidc: &OidcAuthProvider,
    issuer: Option<&str>,
    subject: Option<&str>,
) -> Result<UserId, AuthError> {
    oidc.resolve_or_create_user_by_oidc(issuer, subject).await
}
