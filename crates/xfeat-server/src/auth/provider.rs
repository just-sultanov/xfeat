//! Unified `AuthProvider` trait implemented by `oidc` and `local` providers.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use xfeat_core::UserId;

use super::config::AuthMode;
use super::error::AuthError;

pub type AuthFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    OidcJwt,
    DeviceToken,
    BffSession,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OidcJwt => "oidc_jwt",
            Self::DeviceToken => "device_token",
            Self::BffSession => "bff_session",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    pub user_id: UserId,
    pub mode: AuthMode,
    pub method: AuthMethod,
    /// Verified OIDC claim email or the normalized local login when it is an
    /// email address. Used for bootstrap-admin policy and invitation matching.
    pub email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BffLoginStart {
    pub redirect_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BffCallbackRequest {
    pub code: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderSession {
    pub user_id: UserId,
    pub refresh_token: Option<String>,
    pub expires_in: Option<Duration>,
    pub email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRefresh {
    pub refresh_token: Option<String>,
    pub expires_in: Option<Duration>,
}

pub trait AuthProvider: Send + Sync + fmt::Debug {
    fn mode(&self) -> AuthMode;

    fn authenticate_bearer<'a>(&'a self, token: &'a str) -> AuthFuture<'a, AuthenticatedIdentity>;

    fn begin_web_login<'a>(&'a self) -> AuthFuture<'a, BffLoginStart>;

    fn complete_web_login<'a>(
        &'a self,
        request: BffCallbackRequest,
    ) -> AuthFuture<'a, ProviderSession>;

    fn refresh_web_login<'a>(
        &'a self,
        refresh_token: Option<&'a str>,
    ) -> AuthFuture<'a, ProviderRefresh>;

    fn logout_redirect(&self) -> Option<String>;
}
