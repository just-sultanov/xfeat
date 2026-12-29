//! Axum router for `/v1/auth/*` and `POST /v1/ws-tickets`.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::error::AuthError;
use super::local::DeviceTokenView;
use super::service::{
    AuthService, DeviceTokenIssueRequest, IssuedDeviceTokenResponse, LogoutResponse,
    PasswordChangeResponse, RefreshResponse, SessionIssued, SessionResponse, WsTicketResponse,
};
use super::session::{clear_cookie, format_csrf_cookie, format_session_cookie};

pub const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = Json(self.to_app_error()).into_response();
        *response.status_mut() = status;
        if let Some(retry_after) = self.retry_after_seconds()
            && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBootstrapRequest {
    pub token: String,
    pub login: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalLoginRequest {
    pub login: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAcceptInvitationRequest {
    pub token: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDeviceTokenRequest {
    pub label: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub login: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Deserialize)]
pub struct DeleteDeviceTokenQuery {
    #[serde(default)]
    pub id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDeviceTokenBody {
    pub id: Uuid,
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct DeviceTokenListResponse {
    pub items: Vec<DeviceTokenView>,
}

pub fn auth_router(service: AuthService) -> Router {
    Router::new()
        .route("/v1/auth/login", get(oidc_login))
        .route("/v1/auth/callback", get(oidc_callback))
        .route("/v1/auth/refresh", post(refresh))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/session", get(current_session))
        .route("/v1/auth/local/bootstrap", post(local_bootstrap))
        .route("/v1/auth/local/login", post(local_login))
        .route(
            "/v1/auth/local/accept-invitation",
            post(local_accept_invitation),
        )
        .route("/v1/auth/local/password", post(local_password))
        .route(
            "/v1/auth/device-tokens",
            post(create_device_token)
                .get(list_device_tokens)
                .delete(delete_device_token_body),
        )
        .route(
            "/v1/auth/device-tokens/{token_id}",
            delete(delete_device_token_by_path),
        )
        .route("/v1/ws-tickets", post(issue_ws_ticket))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(service)
}

pub struct AuthServerHandle {
    address: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl AuthServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

pub async fn spawn_auth_server(
    bind: &str,
    service: AuthService,
) -> Result<AuthServerHandle, AuthError> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|error| AuthError::unavailable(error.to_string()))?;
    let address = listener
        .local_addr()
        .map_err(|error| AuthError::unavailable(error.to_string()))?;
    let router = auth_router(service);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(listener, make_service)
            .with_graceful_shutdown(async move {
                loop {
                    if shutdown_rx.changed().await.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            })
            .await;
    });
    Ok(AuthServerHandle {
        address,
        shutdown_tx,
        task,
    })
}

fn peer_ip(peer: SocketAddr) -> String {
    peer.ip().to_string()
}

fn reject_json(rejection: JsonRejection) -> AuthError {
    AuthError::validation(format!(
        "invalid JSON request body: {}",
        rejection.body_text()
    ))
}

fn reject_query(rejection: QueryRejection) -> AuthError {
    AuthError::validation(format!(
        "invalid query parameters: {}",
        rejection.body_text()
    ))
}

fn set_session_cookies(
    service: &AuthService,
    response: &mut Response,
    material: &super::session::SessionMaterial,
    expires_at: DateTime<Utc>,
) {
    let config = service.session_config();
    let max_age = service.session_max_age(expires_at);
    let session_cookie = format_session_cookie(config, &material.session_token, max_age);
    let csrf_cookie = format_csrf_cookie(config, &material.csrf_token, max_age);
    if let Ok(value) = HeaderValue::from_str(&session_cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&csrf_cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn session_response(service: &AuthService, issued: SessionIssued, status: StatusCode) -> Response {
    let mode = service.mode();
    let body = issued.response(mode);
    let mut response = (status, Json(body)).into_response();
    set_session_cookies(service, &mut response, &issued.material, issued.expires_at);
    response
}

async fn oidc_login(State(service): State<AuthService>) -> Result<Response, AuthError> {
    let redirect_url = service.oidc_login_redirect().await?;
    let mut response = Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, redirect_url)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .map_err(|error| AuthError::internal(error.to_string()))?;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn oidc_callback(
    State(service): State<AuthService>,
    query: Result<Query<OidcCallbackQuery>, QueryRejection>,
) -> Result<Response, AuthError> {
    let Query(query) = query.map_err(reject_query)?;
    if let Some(error) = query.error.filter(|value| !value.is_empty()) {
        return Err(AuthError::unauthenticated(
            "OIDC_ERROR",
            "the identity provider rejected the authorization request",
        )
        .with_reason(error));
    }
    let code = query
        .code
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AuthError::validation("code is required"))?;
    let state = query
        .state
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AuthError::validation("state is required"))?;
    let issued = service.oidc_callback(&code, &state).await?;
    Ok(session_response(&service, issued, StatusCode::OK))
}

async fn refresh(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let refreshed = service.refresh_session(&headers).await?;
    let config = service.session_config();
    let max_age = service.session_max_age(refreshed.expires_at);
    let cookie = format_session_cookie(config, &refreshed.session_token, max_age);
    let body = RefreshResponse {
        user_id: refreshed.user_id,
        auth_mode: refreshed.auth_mode,
        session_token: refreshed.session_token.clone(),
        expires_at: refreshed.expires_at,
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn logout(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let outcome: LogoutResponse = service.logout(&headers).await?;
    let config = service.session_config();
    let mut response = (StatusCode::OK, Json(outcome)).into_response();
    for cookie in [
        clear_cookie(config, &config.cookie_name, true),
        clear_cookie(config, &config.csrf_cookie_name, false),
    ] {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn current_session(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let session: SessionResponse = service.current_session(&headers).await?;
    let mut response = (StatusCode::OK, Json(session)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn local_bootstrap(
    State(service): State<AuthService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    payload: Result<Json<LocalBootstrapRequest>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Json(payload) = payload.map_err(reject_json)?;
    let issued = service
        .local_bootstrap(
            &peer_ip(peer),
            &payload.token,
            &payload.login,
            &payload.password,
        )
        .await?;
    Ok(session_response(&service, issued, StatusCode::OK))
}

async fn local_login(
    State(service): State<AuthService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    payload: Result<Json<LocalLoginRequest>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Json(payload) = payload.map_err(reject_json)?;
    let issued = service
        .local_login(&peer_ip(peer), &payload.login, &payload.password)
        .await?;
    Ok(session_response(&service, issued, StatusCode::OK))
}

async fn local_accept_invitation(
    State(service): State<AuthService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<LocalAcceptInvitationRequest>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Json(payload) = payload.map_err(reject_json)?;
    let idempotency_key = headers
        .get("Idempotency-Key")
        .map(|value| {
            value
                .to_str()
                .map(str::to_string)
                .map_err(|_| AuthError::validation("Idempotency-Key header is not valid ASCII"))
        })
        .transpose()?;
    let outcome = service
        .local_accept_invitation(
            &peer_ip(peer),
            &payload.token,
            &payload.password,
            idempotency_key.as_deref(),
        )
        .await?;
    match outcome {
        super::service::LocalAcceptInvitationResult::Issued(issued) => {
            Ok(session_response(&service, issued, StatusCode::OK))
        }
        super::service::LocalAcceptInvitationResult::Replayed(reply) => {
            let status =
                StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut response = (status, Json(reply.body)).into_response();
            response.headers_mut().insert(
                axum::http::HeaderName::from_static("idempotency-replayed"),
                HeaderValue::from_static("true"),
            );
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(response)
        }
    }
}

async fn local_password(
    State(service): State<AuthService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<LocalPasswordRequest>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Json(payload) = payload.map_err(reject_json)?;
    let result: PasswordChangeResponse = service
        .local_change_password(
            &peer_ip(peer),
            &headers,
            &payload.current_password,
            &payload.new_password,
        )
        .await?;
    Ok((StatusCode::OK, Json(result)).into_response())
}

async fn create_device_token(
    State(service): State<AuthService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<CreateDeviceTokenRequest>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Json(payload) = payload.map_err(reject_json)?;
    let issued: IssuedDeviceTokenResponse = service
        .issue_device_token(
            &peer_ip(peer),
            &headers,
            DeviceTokenIssueRequest {
                label: payload.label,
                expires_at: payload.expires_at,
                login: payload.login,
                password: payload.password,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(issued)).into_response())
}

async fn list_device_tokens(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let items = service.list_device_tokens(&headers).await?;
    Ok((StatusCode::OK, Json(DeviceTokenListResponse { items })).into_response())
}

async fn delete_device_token_by_path(
    State(service): State<AuthService>,
    headers: HeaderMap,
    Path(token_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    delete_device_token_common(&service, &headers, token_id).await
}

async fn delete_device_token_body(
    State(service): State<AuthService>,
    headers: HeaderMap,
    query: Result<Query<DeleteDeviceTokenQuery>, QueryRejection>,
    payload: Result<Json<DeleteDeviceTokenBody>, JsonRejection>,
) -> Result<Response, AuthError> {
    let Query(query) = query.map_err(reject_query)?;
    let token_id = match query.id {
        Some(token_id) => token_id,
        None => match payload {
            Ok(Json(body)) => body.id,
            Err(rejection) => return Err(reject_json(rejection)),
        },
    };
    delete_device_token_common(&service, &headers, token_id).await
}

async fn delete_device_token_common(
    service: &AuthService,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<Response, AuthError> {
    if service.revoke_device_token(headers, id).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(AuthError::not_found("device token not found"))
    }
}

async fn issue_ws_ticket(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let issued: WsTicketResponse = service.issue_ws_ticket(&headers).await?;
    Ok((StatusCode::CREATED, Json(issued)).into_response())
}

#[cfg(test)]
mod tests {
    #[test]
    fn body_limit_constant_is_one_mib() {
        assert_eq!(super::MAX_REQUEST_BODY_BYTES, 1_048_576);
    }
}
