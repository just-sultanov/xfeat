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

    fn prune(&self, entries: &mut HashMap<String, PendingLogin>, now: Instant) {
        entries.retain(|_, value| now.saturating_duration_since(value.created_at) < self.ttl);
    }

    fn insert(&self, state: String, pending: PendingLogin) -> Result<(), AuthError> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.prune(&mut entries, now);
        if entries.len() >= 4096 {
            entries.clear();
        }
        entries.insert(state, pending);
        Ok(())
    }

    fn take(&self, state: &str) -> Option<PendingLogin> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.prune(&mut entries, now);
        entries.remove(state)
    }
}

struct JwksSnapshot {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Instant,
}

struct JwksCache {
    jwks_uri: String,
    http: reqwest::Client,
    snapshot: RwLock<Option<JwksSnapshot>>,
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
            snapshot: RwLock::new(None),
            min_refresh_interval,
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn snapshot_is_fresh(snapshot: Option<&JwksSnapshot>, min_refresh_interval: Duration) -> bool {
        snapshot.is_some_and(|snapshot| snapshot.fetched_at.elapsed() < min_refresh_interval)
    }

    async fn cached_key(&self, kid: &str) -> Option<DecodingKey> {
        let snapshot = self.snapshot.read().await;
        snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.keys.get(kid).cloned())
    }

    async fn refresh(&self, force: bool) -> Result<(), AuthError> {
        let _guard = self.refresh_lock.lock().await;
        if !force {
            let fresh = {
                let snapshot = self.snapshot.read().await;
                Self::snapshot_is_fresh(snapshot.as_ref(), self.min_refresh_interval)
            };
            if fresh {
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
        let snapshot = JwksSnapshot {
            keys,
            fetched_at: Instant::now(),
        };
        *self.snapshot.write().await = Some(snapshot);
        Ok(())
    }

    async fn get_key(&self, kid: &str, force: bool) -> Result<Option<DecodingKey>, AuthError> {
        if force {
            self.refresh(true).await?;
            return Ok(self.cached_key(kid).await);
        }
        if let Some(key) = self.cached_key(kid).await {
            let fresh = {
                let snapshot = self.snapshot.read().await;
                Self::snapshot_is_fresh(snapshot.as_ref(), self.min_refresh_interval)
            };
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

    fn validate_token_header(token: &str) -> Result<(Algorithm, String), AuthError> {
        let header = decode_header(token)
            .map_err(|error| AuthError::invalid_token().with_reason(error.to_string()))?;
        if !Self::allowed_algorithm(header.alg) {
            return Err(AuthError::invalid_token().with_reason("disallowed JWT alg"));
        }
        let Some(kid) = header.kid.clone().filter(|kid| !kid.is_empty()) else {
            return Err(AuthError::invalid_token().with_reason("missing JWT kid"));
        };
        Ok((header.alg, kid))
    }

    fn validate_claims(
        claims: &OidcClaims,
        issuer: &str,
        expected_nonce: Option<&str>,
    ) -> Result<(), AuthError> {
        if claims.iss.trim_end_matches('/') != issuer.trim_end_matches('/') {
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
        Ok(())
    }

    async fn validate_jwt(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<OidcClaims, AuthError> {
        let (algorithm, kid) = Self::validate_token_header(token)?;
        let validation = self.validation_for(algorithm);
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
        Self::validate_claims(&claims, &self.config.issuer, expected_nonce)?;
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
}

async fn post_token_endpoint(
    config: &OidcConfig,
    http: &reqwest::Client,
    form: Vec<(&'static str, String)>,
) -> Result<TokenResponse, AuthError> {
    let response = http
        .post(&config.token_endpoint)
        .form(&form)
        .send()
        .await?
        .error_for_status()?;
    OidcAuthProvider::parse_token_response(response.json::<TokenResponse>().await?)
}

async fn exchange_code(
    config: &OidcConfig,
    http: &reqwest::Client,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, AuthError> {
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", config.redirect_uri.clone()),
        ("client_id", config.client_id.clone()),
        ("code_verifier", verifier.to_string()),
    ];
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.clone()));
    }
    post_token_endpoint(config, http, form).await
}

async fn refresh_tokens(
    config: &OidcConfig,
    http: &reqwest::Client,
    refresh_token: &str,
) -> Result<TokenResponse, AuthError> {
    let mut form = vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", refresh_token.to_string()),
        ("client_id", config.client_id.clone()),
    ];
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.clone()));
    }
    post_token_endpoint(config, http, form).await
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
            let tokens = exchange_code(
                &self.config,
                &self.http,
                &request.code,
                &pending.code_verifier,
            )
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
            let tokens = refresh_tokens(&self.config, &self.http, refresh_token).await?;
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn token_with_header(header_json: &str) -> String {
        let encoded_header =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        format!("{encoded_header}.e30.signature")
    }

    struct MockResponse {
        status: u16,
        body: String,
    }

    impl MockResponse {
        fn json(status: u16, body: impl Into<String>) -> Self {
            Self {
                status,
                body: body.into(),
            }
        }
    }

    struct MockHttpState {
        responses: Mutex<VecDeque<MockResponse>>,
        request_bodies: Mutex<Vec<String>>,
        request_count: AtomicUsize,
    }

    struct MockHttpServer {
        base_url: String,
        state: Arc<MockHttpState>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockHttpServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    impl MockHttpServer {
        async fn start(responses: Vec<MockResponse>) -> Self {
            let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => listener,
                Err(error) => panic!("mock server bind failed: {error}"),
            };
            let address = match listener.local_addr() {
                Ok(address) => address,
                Err(error) => panic!("mock server address failed: {error}"),
            };
            let state = Arc::new(MockHttpState {
                responses: Mutex::new(VecDeque::from(responses)),
                request_bodies: Mutex::new(Vec::new()),
                request_count: AtomicUsize::new(0),
            });
            let server_state = Arc::clone(&state);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let connection_state = Arc::clone(&server_state);
                    tokio::spawn(async move {
                        let _ = handle_mock_connection(&mut stream, &connection_state).await;
                    });
                }
            });
            Self {
                base_url: format!("http://{address}"),
                state,
                handle,
            }
        }

        fn request_count(&self) -> usize {
            self.state.request_count.load(Ordering::SeqCst)
        }

        fn request_bodies(&self) -> Vec<String> {
            self.state
                .request_bodies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    async fn read_mock_request_body(stream: &mut tokio::net::TcpStream) -> std::io::Result<String> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let bytes_read = stream.read(&mut chunk).await?;
            if bytes_read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..bytes_read]);
            if header_end.is_none()
                && let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n")
            {
                header_end = Some(position + 4);
                let headers = String::from_utf8_lossy(&buffer[..position]);
                for line in headers.lines() {
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                        && let Ok(length) = value.trim().parse::<usize>()
                    {
                        content_length = length;
                    }
                }
            }
            if let Some(end) = header_end
                && buffer.len() >= end + content_length
            {
                break;
            }
        }
        Ok(match header_end {
            Some(end) => String::from_utf8_lossy(&buffer[end..]).to_string(),
            None => String::new(),
        })
    }

    async fn handle_mock_connection(
        stream: &mut tokio::net::TcpStream,
        state: &MockHttpState,
    ) -> std::io::Result<()> {
        let body = read_mock_request_body(stream).await?;
        state.request_count.fetch_add(1, Ordering::SeqCst);
        state
            .request_bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(body);
        let response = state
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let (status, response_body) = match response {
            Some(response) => (response.status, response.body),
            None => (500, "no mock response queued".to_string()),
        };
        let reason = if status == 200 { "OK" } else { "Error" };
        let reply = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream.write_all(reply.as_bytes()).await?;
        stream.shutdown().await?;
        Ok(())
    }

    fn parse_form_body(body: &str) -> Vec<(String, String)> {
        url::form_urlencoded::parse(body.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    fn test_config(token_endpoint: String, client_secret: Option<String>) -> OidcConfig {
        OidcConfig {
            issuer: "https://issuer.example".to_string(),
            client_id: "client-1".to_string(),
            client_secret,
            redirect_uri: "https://app.example/callback".to_string(),
            authorization_endpoint: "https://issuer.example/authorize".to_string(),
            token_endpoint,
            jwks_uri: "https://issuer.example/jwks".to_string(),
            end_session_endpoint: None,
            scopes: Vec::new(),
            jwks_min_refresh_interval: Duration::from_secs(60),
        }
    }

    fn token_response_json() -> &'static str {
        r#"{"access_token":"token-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-1","id_token":"id-1"}"#
    }

    fn jwks_body(kid: &str, seed: u8) -> String {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.verifying_key().to_bytes());
        serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
            }]
        })
        .to_string()
    }

    fn assert_invalid_token<T: std::fmt::Debug>(
        result: Result<T, AuthError>,
        expected_reason: &str,
    ) {
        let Err(error) = result else {
            panic!("expected invalid token error for reason {expected_reason}");
        };
        assert_eq!(error.status(), 401);
        assert_eq!(error.code(), "INVALID_TOKEN");
        assert_eq!(error.reason(), Some(expected_reason));
    }

    fn valid_claims() -> OidcClaims {
        OidcClaims {
            iss: "https://issuer.example/".to_string(),
            sub: "user-1".to_string(),
            aud: serde_json::json!("client-1"),
            exp: 1_900_000_000,
            nbf: None,
            iat: None,
            nonce: Some("nonce-1".to_string()),
            email: None,
            preferred_username: None,
            name: None,
        }
    }

    fn pending_login(created_at: Instant) -> PendingLogin {
        PendingLogin {
            nonce: "nonce".to_string(),
            code_verifier: "verifier".to_string(),
            created_at,
        }
    }

    #[test]
    fn validate_token_header_accepts_allowed_algorithms_with_kid() {
        let cases = [
            ("RS256", Algorithm::RS256),
            ("RS384", Algorithm::RS384),
            ("RS512", Algorithm::RS512),
            ("ES256", Algorithm::ES256),
            ("ES384", Algorithm::ES384),
            ("EdDSA", Algorithm::EdDSA),
        ];
        for (algorithm_name, expected_algorithm) in cases {
            let token =
                token_with_header(&format!(r#"{{"alg":"{algorithm_name}","kid":"key-1"}}"#));
            let Ok((algorithm, kid)) = OidcAuthProvider::validate_token_header(&token) else {
                panic!("valid {algorithm_name} header should decode");
            };
            assert_eq!(algorithm, expected_algorithm);
            assert_eq!(kid, "key-1");
        }
    }

    #[test]
    fn validate_token_header_rejects_malformed_token() {
        let Err(error) = OidcAuthProvider::validate_token_header("not-a-jwt") else {
            panic!("malformed token should be rejected");
        };
        assert_eq!(error.code(), "INVALID_TOKEN");
        assert!(error.reason().is_some());
    }

    #[test]
    fn validate_token_header_rejects_none_algorithm() {
        let token = token_with_header(r#"{"alg":"none","kid":"key-1"}"#);
        let Err(error) = OidcAuthProvider::validate_token_header(&token) else {
            panic!("alg none should be rejected");
        };
        assert_eq!(error.code(), "INVALID_TOKEN");
        assert!(error.reason().is_some());
    }

    #[test]
    fn validate_token_header_rejects_disallowed_algorithm() {
        let token = token_with_header(r#"{"alg":"HS256","kid":"key-1"}"#);
        assert_invalid_token(
            OidcAuthProvider::validate_token_header(&token),
            "disallowed JWT alg",
        );
    }

    #[test]
    fn validate_token_header_rejects_missing_and_empty_kid() {
        let missing_kid_token = token_with_header(r#"{"alg":"EdDSA"}"#);
        assert_invalid_token(
            OidcAuthProvider::validate_token_header(&missing_kid_token),
            "missing JWT kid",
        );
        let empty_kid_token = token_with_header(r#"{"alg":"EdDSA","kid":""}"#);
        assert_invalid_token(
            OidcAuthProvider::validate_token_header(&empty_kid_token),
            "missing JWT kid",
        );
    }

    #[test]
    fn validate_claims_accepts_matching_issuer_and_nonce() {
        let claims = valid_claims();
        let result =
            OidcAuthProvider::validate_claims(&claims, "https://issuer.example", Some("nonce-1"));
        assert!(result.is_ok());
        let mut untrailed_claims = valid_claims();
        untrailed_claims.iss = "https://issuer.example".to_string();
        let trimmed_result = OidcAuthProvider::validate_claims(
            &untrailed_claims,
            "https://issuer.example/",
            Some("nonce-1"),
        );
        assert!(trimmed_result.is_ok());
    }

    #[test]
    fn validate_claims_rejects_unexpected_issuer() {
        let mut claims = valid_claims();
        claims.iss = "https://other.example/".to_string();
        assert_invalid_token(
            OidcAuthProvider::validate_claims(&claims, "https://issuer.example", None),
            "unexpected issuer",
        );
    }

    #[test]
    fn validate_claims_rejects_empty_and_local_subject() {
        let mut empty_subject = valid_claims();
        empty_subject.sub = "  ".to_string();
        assert_invalid_token(
            OidcAuthProvider::validate_claims(&empty_subject, "https://issuer.example", None),
            "invalid subject",
        );
        let mut local_subject = valid_claims();
        local_subject.sub = "Local".to_string();
        assert_invalid_token(
            OidcAuthProvider::validate_claims(&local_subject, "https://issuer.example", None),
            "invalid subject",
        );
    }

    #[test]
    fn validate_claims_enforces_expected_nonce() {
        let claims = valid_claims();
        assert_invalid_token(
            OidcAuthProvider::validate_claims(&claims, "https://issuer.example", Some("other")),
            "nonce mismatch",
        );
        let mut missing_nonce = valid_claims();
        missing_nonce.nonce = None;
        assert_invalid_token(
            OidcAuthProvider::validate_claims(
                &missing_nonce,
                "https://issuer.example",
                Some("nonce-1"),
            ),
            "nonce mismatch",
        );
        assert!(OidcAuthProvider::validate_claims(&claims, "https://issuer.example", None).is_ok());
    }

    #[test]
    fn pending_store_prunes_expired_entries() {
        let store = OidcPendingStore::new(Duration::from_secs(60));
        let now = Instant::now();
        let Some(prune_at) = now.checked_add(Duration::from_secs(61)) else {
            panic!("instant should support addition");
        };
        let Some(fresh_created_at) = now.checked_add(Duration::from_secs(2)) else {
            panic!("instant should support addition");
        };
        let mut entries = HashMap::new();
        entries.insert("expired".to_string(), pending_login(now));
        entries.insert("fresh".to_string(), pending_login(fresh_created_at));
        store.prune(&mut entries, prune_at);
        assert!(!entries.contains_key("expired"));
        assert!(entries.contains_key("fresh"));
    }

    #[test]
    fn pending_store_take_is_single_use_and_honors_ttl() -> Result<(), AuthError> {
        let store = OidcPendingStore::new(Duration::from_secs(60));
        store.insert("state-1".to_string(), pending_login(Instant::now()))?;
        assert!(store.take("state-1").is_some());
        assert!(store.take("state-1").is_none());
        let zero_ttl_store = OidcPendingStore::new(Duration::ZERO);
        zero_ttl_store.insert("state-2".to_string(), pending_login(Instant::now()))?;
        assert!(zero_ttl_store.take("state-2").is_none());
        Ok(())
    }

    #[test]
    fn jwks_snapshot_freshness_tracks_interval() {
        assert!(!JwksCache::snapshot_is_fresh(None, Duration::from_secs(60)));
        let snapshot = JwksSnapshot {
            keys: HashMap::new(),
            fetched_at: Instant::now(),
        };
        assert!(JwksCache::snapshot_is_fresh(
            Some(&snapshot),
            Duration::from_secs(60)
        ));
        assert!(!JwksCache::snapshot_is_fresh(
            Some(&snapshot),
            Duration::ZERO
        ));
    }

    #[tokio::test]
    async fn jwks_cache_serves_fresh_keys_and_retains_old_snapshot_on_refresh_failure()
    -> Result<(), AuthError> {
        let server = MockHttpServer::start(vec![
            MockResponse::json(200, jwks_body("key-1", 1)),
            MockResponse::json(200, jwks_body("key-2", 2)),
            MockResponse::json(500, "{}"),
        ])
        .await;
        let cache = JwksCache::new(
            format!("{}/jwks", server.base_url),
            reqwest::Client::new(),
            Duration::from_secs(60),
        );

        assert!(cache.get_key("key-1", false).await?.is_some());
        assert_eq!(server.request_count(), 1);
        assert!(cache.get_key("key-1", false).await?.is_some());
        assert_eq!(server.request_count(), 1);

        cache.refresh(true).await?;
        assert_eq!(server.request_count(), 2);
        assert!(cache.cached_key("key-1").await.is_none());
        assert!(cache.cached_key("key-2").await.is_some());

        let fetched_before = {
            let snapshot = cache.snapshot.read().await;
            let Some(snapshot) = snapshot.as_ref() else {
                panic!("snapshot should exist before failed refresh");
            };
            snapshot.fetched_at
        };

        let Err(error) = cache.refresh(true).await else {
            panic!("failed refresh should return an error");
        };
        assert_eq!(error.status(), 503);
        assert_eq!(error.code(), "UNAVAILABLE");
        assert_eq!(server.request_count(), 3);
        assert!(cache.cached_key("key-1").await.is_none());
        assert!(cache.cached_key("key-2").await.is_some());
        let fetched_after = {
            let snapshot = cache.snapshot.read().await;
            let Some(snapshot) = snapshot.as_ref() else {
                panic!("snapshot should exist after failed refresh");
            };
            snapshot.fetched_at
        };
        assert_eq!(fetched_after, fetched_before);
        Ok(())
    }

    #[tokio::test]
    async fn token_endpoint_forms_match_grants_and_optional_client_secret() -> Result<(), AuthError>
    {
        let server = MockHttpServer::start(vec![
            MockResponse::json(200, token_response_json()),
            MockResponse::json(200, token_response_json()),
            MockResponse::json(200, token_response_json()),
            MockResponse::json(200, token_response_json()),
        ])
        .await;
        let http = reqwest::Client::new();

        let exchange_secret_config = test_config(
            format!("{}/token", server.base_url),
            Some("secret-1".to_string()),
        );
        let tokens = exchange_code(&exchange_secret_config, &http, "code-1", "verifier-1").await?;
        assert_eq!(tokens.access_token.as_deref(), Some("token-1"));
        assert_eq!(tokens.id_token.as_deref(), Some("id-1"));
        assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-1"));
        assert_eq!(tokens.expires_in, Some(3600));

        let exchange_public_config = test_config(format!("{}/token", server.base_url), None);
        let _ = exchange_code(&exchange_public_config, &http, "code-2", "verifier-2").await?;

        let refresh_secret_config = test_config(
            format!("{}/token", server.base_url),
            Some("secret-2".to_string()),
        );
        let _ = refresh_tokens(&refresh_secret_config, &http, "refresh-2").await?;

        let refresh_public_config = test_config(format!("{}/token", server.base_url), None);
        let _ = refresh_tokens(&refresh_public_config, &http, "refresh-3").await?;

        let request_bodies = server.request_bodies();
        assert_eq!(request_bodies.len(), 4);
        let expected_forms = vec![
            vec![
                ("grant_type", "authorization_code"),
                ("code", "code-1"),
                ("redirect_uri", "https://app.example/callback"),
                ("client_id", "client-1"),
                ("code_verifier", "verifier-1"),
                ("client_secret", "secret-1"),
            ],
            vec![
                ("grant_type", "authorization_code"),
                ("code", "code-2"),
                ("redirect_uri", "https://app.example/callback"),
                ("client_id", "client-1"),
                ("code_verifier", "verifier-2"),
            ],
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", "refresh-2"),
                ("client_id", "client-1"),
                ("client_secret", "secret-2"),
            ],
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", "refresh-3"),
                ("client_id", "client-1"),
            ],
        ];
        for (body, expected_form) in request_bodies.iter().zip(expected_forms) {
            let expected_pairs: Vec<(String, String)> = expected_form
                .into_iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            assert_eq!(parse_form_body(body), expected_pairs);
        }
        Ok(())
    }

    #[tokio::test]
    async fn token_endpoint_maps_http_json_and_token_response_errors() -> Result<(), AuthError> {
        let server = MockHttpServer::start(vec![
            MockResponse::json(500, r#"{"error":"server_error"}"#),
            MockResponse::json(200, "not-json"),
            MockResponse::json(200, r#"{"token_type":"mac","access_token":"token-1"}"#),
            MockResponse::json(200, r#"{"token_type":"Bearer","access_token":""}"#),
        ])
        .await;
        let http = reqwest::Client::new();
        let config = test_config(
            format!("{}/token", server.base_url),
            Some("secret-1".to_string()),
        );

        let Err(http_error) = exchange_code(&config, &http, "code-1", "verifier-1").await else {
            panic!("non-2xx response should map to unavailable");
        };
        assert_eq!(http_error.status(), 503);
        assert_eq!(http_error.code(), "UNAVAILABLE");
        assert!(http_error.retryable());

        let Err(json_error) = exchange_code(&config, &http, "code-1", "verifier-1").await else {
            panic!("invalid JSON should map to unavailable");
        };
        assert_eq!(json_error.status(), 503);
        assert_eq!(json_error.code(), "UNAVAILABLE");
        assert!(json_error.retryable());

        let Err(token_type_error) = exchange_code(&config, &http, "code-1", "verifier-1").await
        else {
            panic!("unexpected token_type should be rejected");
        };
        assert_eq!(token_type_error.status(), 401);
        assert_eq!(token_type_error.code(), "OIDC_TOKEN_ERROR");
        assert_eq!(
            token_type_error.message(),
            "OIDC token endpoint returned an unexpected token type"
        );

        let Err(empty_token_error) = exchange_code(&config, &http, "code-1", "verifier-1").await
        else {
            panic!("empty access_token should be rejected");
        };
        assert_eq!(empty_token_error.status(), 401);
        assert_eq!(empty_token_error.code(), "OIDC_TOKEN_ERROR");
        assert_eq!(
            empty_token_error.message(),
            "OIDC token endpoint returned an empty access token"
        );
        assert_eq!(server.request_count(), 4);
        Ok(())
    }
}
