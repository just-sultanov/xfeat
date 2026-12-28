//! OIDC provider: Desktop Bearer JWT validation with JWKS auto-rotation and
//! JIT user creation, plus the Web BFF authorization-code + PKCE flow.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;
use xfeat_core::UserId;
use xfeat_pg::PgPools;

use super::config::{AuthMode, OidcConfig};
use super::crypto::{pkce_challenge, random_token};
use super::error::AuthError;
use super::provider::{
    AuthFuture, AuthMethod, AuthProvider, AuthenticatedIdentity, BffCallbackRequest, BffLoginStart,
    ProviderRefresh, ProviderSession,
};

const OIDC_LEEWAY_SECONDS: u64 = 30;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcClaims {
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub aud: serde_json::Value,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingLogin {
    nonce: String,
    code_verifier: String,
    created_at: Instant,
}

#[derive(Debug)]
pub struct OidcPendingStore {
    ttl: Duration,
    entries: Mutex<HashMap<String, PendingLogin>>,
}

impl OidcPendingStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, state: String, pending: PendingLogin) -> Result<(), AuthError> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, value| now.saturating_duration_since(value.created_at) < self.ttl);
        if entries.len() >= 4096 {
            entries.clear();
        }
        entries.insert(state, pending);
        Ok(())
    }

    fn take(&self, state: &str) -> Option<PendingLogin> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, value| now.saturating_duration_since(value.created_at) < self.ttl);
        entries.remove(state)
    }
}

struct JwksCache {
    jwks_uri: String,
    http: reqwest::Client,
    keys: RwLock<HashMap<String, DecodingKey>>,
    fetched_at: RwLock<Option<Instant>>,
    min_refresh_interval: Duration,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for JwksCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JwksCache")
            .field("jwks_uri", &self.jwks_uri)
            .finish_non_exhaustive()
    }
}

impl JwksCache {
    fn new(jwks_uri: String, http: reqwest::Client, min_refresh_interval: Duration) -> Self {
        Self {
            jwks_uri,
            http,
            keys: RwLock::new(HashMap::new()),
            fetched_at: RwLock::new(None),
            min_refresh_interval,
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn cached_key(&self, kid: &str) -> Option<DecodingKey> {
        self.keys.read().await.get(kid).cloned()
    }

    async fn refresh(&self, force: bool) -> Result<(), AuthError> {
        let _guard = self.refresh_lock.lock().await;
        if !force {
            let fetched_at = *self.fetched_at.read().await;
            if fetched_at.is_some_and(|instant| instant.elapsed() < self.min_refresh_interval) {
                return Ok(());
            }
        }
        let jwks: JwkSet = self
            .http
            .get(&self.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json::<JwkSet>()
            .await?;
        let mut keys = HashMap::new();
        for jwk in &jwks.keys {
            if jwk
                .common
                .public_key_use
                .as_ref()
                .is_some_and(|use_| !matches!(use_, jsonwebtoken::jwk::PublicKeyUse::Signature))
            {
                continue;
            }
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            if let Ok(key) = DecodingKey::from_jwk(jwk) {
                keys.insert(kid, key);
            }
        }
        *self.keys.write().await = keys;
        *self.fetched_at.write().await = Some(Instant::now());
        Ok(())
    }

    async fn get_key(&self, kid: &str, force: bool) -> Result<Option<DecodingKey>, AuthError> {
        if force {
            self.refresh(true).await?;
            return Ok(self.cached_key(kid).await);
        }
        if let Some(key) = self.cached_key(kid).await {
            let fetched_at = *self.fetched_at.read().await;
            let fresh =
                fetched_at.is_some_and(|instant| instant.elapsed() < self.min_refresh_interval);
            if fresh {
                return Ok(Some(key));
            }
            self.refresh(true).await?;
            return Ok(self.cached_key(kid).await);
        }
        self.refresh(true).await?;
        Ok(self.cached_key(kid).await)
    }

    async fn refresh_for_rotation(&self) {
        let _ = self.refresh(true).await;
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
}

fn normalize_claim_email(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(|email| email.to_lowercase())
}

pub struct OidcAuthProvider {
    config: OidcConfig,
    pools: Arc<PgPools>,
    http: reqwest::Client,
    jwks: Arc<JwksCache>,
    pending: Arc<OidcPendingStore>,
}

impl std::fmt::Debug for OidcAuthProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcAuthProvider")
            .field("config", &self.config)
            .field("jwks", &self.jwks)
            .finish_non_exhaustive()
    }
}

impl OidcAuthProvider {
    pub fn new(
        config: OidcConfig,
        pools: Arc<PgPools>,
        pending_ttl: Duration,
    ) -> Result<Self, AuthError> {
        config.validate().map_err(AuthError::validation)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let jwks = Arc::new(JwksCache::new(
            config.jwks_uri.clone(),
            http.clone(),
            config.jwks_min_refresh_interval,
        ));
        Ok(Self {
            config,
            pools,
            http,
            jwks,
            pending: Arc::new(OidcPendingStore::new(pending_ttl)),
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    pub fn pending_count(&self) -> usize {
        self.pending
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn allowed_algorithm(algorithm: Algorithm) -> bool {
        matches!(
            algorithm,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::ES256
                | Algorithm::ES384
                | Algorithm::EdDSA
        )
    }

    fn validation_for(&self, algorithm: Algorithm) -> Validation {
        let mut validation = Validation::new(algorithm);
        validation.leeway = OIDC_LEEWAY_SECONDS;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.set_issuer(std::slice::from_ref(&self.config.issuer));
        validation.set_audience(std::slice::from_ref(&self.config.client_id));
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.algorithms = vec![algorithm];
        validation
    }

    async fn validate_jwt(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<OidcClaims, AuthError> {
        let header = decode_header(token)
            .map_err(|error| AuthError::invalid_token().with_reason(error.to_string()))?;
        if !Self::allowed_algorithm(header.alg) {
            return Err(AuthError::invalid_token().with_reason("disallowed JWT alg"));
        }
        let Some(kid) = header.kid.clone().filter(|kid| !kid.is_empty()) else {
            return Err(AuthError::invalid_token().with_reason("missing JWT kid"));
        };
        let validation = self.validation_for(header.alg);
        let key = self.jwks.get_key(&kid, false).await?;
        let mut decoded = match &key {
            Some(key) => decode::<OidcClaims>(token, key, &validation),
            None => Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidKeyFormat,
            )),
        };
        if decoded.is_err() && key.is_some() {
            // A provider may rotate key material under the same `kid`; retry
            // once against a freshly fetched JWKS before failing closed.
            self.jwks.refresh_for_rotation().await;
            if let Some(key) = self.jwks.get_key(&kid, true).await? {
                decoded = decode::<OidcClaims>(token, &key, &validation);
            }
        }
        let token_data =
            decoded.map_err(|error| AuthError::invalid_token().with_reason(error.to_string()))?;
        let claims = token_data.claims;
        if claims.iss.trim_end_matches('/') != self.config.issuer.trim_end_matches('/') {
            return Err(AuthError::invalid_token().with_reason("unexpected issuer"));
        }
        if claims.sub.trim().is_empty() || claims.sub.trim().eq_ignore_ascii_case("local") {
            return Err(AuthError::invalid_token().with_reason("invalid subject"));
        }
        if let Some(expected_nonce) = expected_nonce {
            match claims.nonce.as_deref() {
                Some(actual) if actual == expected_nonce => {}
                _ => {
                    return Err(AuthError::invalid_token().with_reason("nonce mismatch"));
                }
            }
        }
        Ok(claims)
    }

    pub async fn resolve_or_create_user_by_oidc(
        &self,
        issuer: Option<&str>,
        subject: Option<&str>,
    ) -> Result<UserId, AuthError> {
        let issuer = issuer
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AuthError::validation("OIDC issuer and subject must not be NULL")
                    .with_reason("null issuer")
            })?;
        let subject = subject
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AuthError::validation("OIDC issuer and subject must not be NULL")
                    .with_reason("null subject")
            })?;
        if issuer.eq_ignore_ascii_case("local") {
            return Err(AuthError::validation(
                "OIDC resolver rejects the reserved 'local' issuer",
            ));
        }
        let new_user_id = UserId::generate();
        let result: Result<Uuid, sqlx::Error> =
            sqlx::query_scalar("SELECT resolve_or_create_user_by_oidc($1, $2, $3)")
                .bind(issuer)
                .bind(subject)
                .bind(new_user_id.as_uuid())
                .fetch_one(self.pools.app())
                .await;
        match result {
            Ok(user_id) => {
                UserId::from_uuid(user_id).map_err(|error| AuthError::internal(error.to_string()))
            }
            Err(error) if super::error::is_sqlstate_denied(&error) => Err(AuthError::forbidden(
                "USER_DISABLED",
                "OIDC user is disabled",
            )
            .with_reason(error.to_string())),
            Err(error) => Err(AuthError::from(error)),
        }
    }

    async fn exchange_code(&self, code: &str, verifier: &str) -> Result<TokenResponse, AuthError> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", self.config.redirect_uri.clone()),
            ("client_id", self.config.client_id.clone()),
            ("code_verifier", verifier.to_string()),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.clone()));
        }
        let response = self
            .http
            .post(&self.config.token_endpoint)
            .form(&form)
            .send()
            .await?
            .error_for_status()?;
        Self::parse_token_response(response.json::<TokenResponse>().await?)
    }

    fn parse_token_response(response: TokenResponse) -> Result<TokenResponse, AuthError> {
        if response.token_type.as_deref().is_some_and(|token_type| {
            !token_type.eq_ignore_ascii_case("bearer")
                && !token_type.eq_ignore_ascii_case("refresh")
        }) {
            return Err(AuthError::unauthenticated(
                "OIDC_TOKEN_ERROR",
                "OIDC token endpoint returned an unexpected token type",
            ));
        }
        if let Some(token) = &response.access_token
            && token.is_empty()
        {
            return Err(AuthError::unauthenticated(
                "OIDC_TOKEN_ERROR",
                "OIDC token endpoint returned an empty access token",
            ));
        }
        Ok(response)
    }

    async fn refresh_tokens(&self, refresh_token: &str) -> Result<TokenResponse, AuthError> {
        let mut form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
            ("client_id", self.config.client_id.clone()),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.clone()));
        }
        let response = self
            .http
            .post(&self.config.token_endpoint)
            .form(&form)
            .send()
            .await?
            .error_for_status()?;
        Self::parse_token_response(response.json::<TokenResponse>().await?)
    }
}

impl AuthProvider for OidcAuthProvider {
    fn mode(&self) -> AuthMode {
        AuthMode::Oidc
    }

    fn authenticate_bearer<'a>(&'a self, token: &'a str) -> AuthFuture<'a, AuthenticatedIdentity> {
        Box::pin(async move {
            let claims = self.validate_jwt(token, None).await?;
            let user_id = self
                .resolve_or_create_user_by_oidc(Some(&claims.iss), Some(&claims.sub))
                .await?;
            Ok(AuthenticatedIdentity {
                user_id,
                mode: AuthMode::Oidc,
                method: AuthMethod::OidcJwt,
                email: normalize_claim_email(claims.email.as_deref()),
            })
        })
    }

    fn begin_web_login<'a>(&'a self) -> AuthFuture<'a, BffLoginStart> {
        Box::pin(async move {
            let state = random_token()?;
            let nonce = random_token()?;
            let code_verifier = random_token()?;
            let challenge = pkce_challenge(&code_verifier);
            self.pending.insert(
                state.clone(),
                PendingLogin {
                    nonce: nonce.clone(),
                    code_verifier,
                    created_at: Instant::now(),
                },
            )?;
            let mut url = Url::parse(&self.config.authorization_endpoint)
                .map_err(|error| AuthError::validation(error.to_string()))?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("response_type", "code");
                query.append_pair("client_id", &self.config.client_id);
                query.append_pair("redirect_uri", &self.config.redirect_uri);
                let scopes = if self.config.scopes.is_empty() {
                    vec!["openid", "email", "profile"]
                } else {
                    self.config.scopes.iter().map(String::as_str).collect()
                };
                query.append_pair("scope", &scopes.join(" "));
                query.append_pair("state", &state);
                query.append_pair("nonce", &nonce);
                query.append_pair("code_challenge", &challenge);
                query.append_pair("code_challenge_method", "S256");
            }
            Ok(BffLoginStart {
                redirect_url: url.to_string(),
            })
        })
    }

    fn complete_web_login<'a>(
        &'a self,
        request: BffCallbackRequest,
    ) -> AuthFuture<'a, ProviderSession> {
        Box::pin(async move {
            if request.code.trim().is_empty() || request.state.trim().is_empty() {
                return Err(AuthError::validation("code and state are required"));
            }
            let pending = self.pending.take(&request.state).ok_or_else(|| {
                AuthError::unauthenticated("INVALID_OIDC_STATE", "unknown or expired OIDC state")
            })?;
            let tokens = self
                .exchange_code(&request.code, &pending.code_verifier)
                .await?;
            let id_token = tokens
                .id_token
                .as_deref()
                .filter(|token| !token.is_empty())
                .ok_or_else(|| {
                    AuthError::unauthenticated(
                        "OIDC_TOKEN_ERROR",
                        "OIDC token endpoint returned no id_token",
                    )
                })?;
            let claims = self.validate_jwt(id_token, Some(&pending.nonce)).await?;
            let user_id = self
                .resolve_or_create_user_by_oidc(Some(&claims.iss), Some(&claims.sub))
                .await?;
            Ok(ProviderSession {
                user_id,
                refresh_token: tokens.refresh_token,
                expires_in: tokens.expires_in.map(Duration::from_secs),
                email: normalize_claim_email(claims.email.as_deref()),
            })
        })
    }

    fn refresh_web_login<'a>(
        &'a self,
        refresh_token: Option<&'a str>,
    ) -> AuthFuture<'a, ProviderRefresh> {
        Box::pin(async move {
            let refresh_token =
                refresh_token
                    .filter(|token| !token.is_empty())
                    .ok_or_else(|| {
                        AuthError::unauthenticated(
                            "REFRESH_TOKEN_MISSING",
                            "OIDC session has no refresh token",
                        )
                    })?;
            let tokens = self.refresh_tokens(refresh_token).await?;
            if let Some(id_token) = tokens.id_token.as_deref().filter(|token| !token.is_empty()) {
                let _ = self.validate_jwt(id_token, None).await?;
            }
            Ok(ProviderRefresh {
                refresh_token: tokens.refresh_token,
                expires_in: tokens.expires_in.map(Duration::from_secs),
            })
        })
    }

    fn logout_redirect(&self) -> Option<String> {
        let endpoint = self.config.end_session_endpoint.as_ref()?;
        let Ok(mut url) = Url::parse(endpoint) else {
            return None;
        };
        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id);
        Some(url.to_string())
    }
}
