//! Authentication configuration and session cookie policy.

use std::fmt;
use std::time::Duration;

use super::crypto::{CSRF_COOKIE_DEFAULT, SESSION_COOKIE_DEFAULT};
use super::rate_limit::RateLimitPolicy;

pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(8 * 3600);
pub const DEFAULT_WS_TICKET_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_OIDC_PENDING_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Oidc,
    Local,
}

impl AuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Local => "local",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SessionConfig {
    pub cookie_name: String,
    pub csrf_cookie_name: String,
    pub secure: bool,
    pub public_origin: String,
    pub ttl: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: SESSION_COOKIE_DEFAULT.to_string(),
            csrf_cookie_name: CSRF_COOKIE_DEFAULT.to_string(),
            secure: true,
            public_origin: "https://localhost".to_string(),
            ttl: DEFAULT_SESSION_TTL,
        }
    }
}

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: Option<String>,
    pub scopes: Vec<String>,
    pub jwks_min_refresh_interval: Duration,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("jwks_uri", &self.jwks_uri)
            .field("end_session_endpoint", &self.end_session_endpoint)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl OidcConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.issuer.trim().is_empty() || self.issuer.trim().eq_ignore_ascii_case("local") {
            return Err("OIDC issuer must be a non-local non-empty URL".to_string());
        }
        for (name, value) in [
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("authorization_endpoint", &self.authorization_endpoint),
            ("token_endpoint", &self.token_endpoint),
            ("jwks_uri", &self.jwks_uri),
        ] {
            if value.trim().is_empty() {
                return Err(format!("OIDC {name} must not be empty"));
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct AuthServiceConfig {
    pub mode: AuthMode,
    pub session: SessionConfig,
    pub oidc: Option<OidcConfig>,
    pub rate_limit: RateLimitPolicy,
    pub argon2_pool_size: usize,
    pub refresh_token_kek: [u8; 32],
    pub ws_ticket_ttl: Duration,
    pub oidc_pending_ttl: Duration,
}

impl fmt::Debug for AuthServiceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthServiceConfig")
            .field("mode", &self.mode)
            .field("session", &self.session)
            .field("oidc", &self.oidc)
            .field("rate_limit", &self.rate_limit)
            .field("argon2_pool_size", &self.argon2_pool_size)
            .field("refresh_token_kek", &"<redacted>")
            .field("ws_ticket_ttl", &self.ws_ticket_ttl)
            .field("oidc_pending_ttl", &self.oidc_pending_ttl)
            .finish()
    }
}
