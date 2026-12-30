//! Authentication (`AuthProvider`: `oidc` and `local`), Web BFF sessions,
//! double CSRF protection, device tokens and one-time WebSocket tickets.

pub mod config;
pub mod crypto;
pub mod error;
pub mod http;
pub(crate) mod invitation;
pub mod local;
pub mod oidc;
pub mod password;
pub mod provider;
pub mod rate_limit;
pub mod service;
pub mod session;
pub mod ws_ticket;

pub use config::{
    AuthMode, AuthServiceConfig, DEFAULT_OIDC_PENDING_TTL, DEFAULT_SESSION_TTL,
    DEFAULT_WS_TICKET_TTL, OidcConfig, SessionConfig,
};
pub use error::AuthError;
pub use http::{AuthServerHandle, auth_router, spawn_auth_server};
pub use local::{LocalAuthProvider, normalize_login};
pub use oidc::{OidcAuthProvider, OidcClaims};
pub use provider::{
    AuthFuture, AuthMethod, AuthProvider, AuthenticatedIdentity, BffCallbackRequest, BffLoginStart,
    ProviderRefresh, ProviderSession,
};
pub use rate_limit::{AuthRateLimiter, RateLimitPolicy};
pub use service::{
    AuthService, DeviceTokenIssueRequest, IssuedDeviceTokenResponse, LocalAcceptInvitationResult,
    LogoutResponse, PasswordChangeResponse, RefreshResponse, SessionIssued, SessionResponse,
    WsTicketResponse,
};
pub use session::{BffSessionRecord, SessionMaterial};
