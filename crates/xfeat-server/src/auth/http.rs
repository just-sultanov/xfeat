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
    AuthService, DeviceTokenIssueRequest, IssuedDeviceTokenResponse, LocalAcceptInvitationResult,
    LogoutResponse, PasswordChangeResponse, RefreshResponse, SessionIssued, SessionResponse,
    WsTicketResponse,
};
use super::session::{clear_cookie, format_csrf_cookie, format_session_cookie};
use crate::http_response::{JsonResponseEnvelope, NoContentBehavior, build_json_response};
use crate::idempotency::HttpReply;

pub use xfeat_proto::MAX_REQUEST_BODY_BYTES;

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = status_code(self.status());
        let mut response = Json(self.to_app_error()).into_response();
        *response.status_mut() = status;
        if let Some(retry_after) = self.retry_after_seconds()
            && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        no_store(&mut response);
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

fn status_code(status: u16) -> StatusCode {
    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn append_cookie(response: &mut Response, cookie: &str) {
    // Invalid cookie header values cannot be represented as a header and are
    // intentionally skipped rather than failing an otherwise successful response.
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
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
    append_cookie(response, &session_cookie);
    append_cookie(response, &csrf_cookie);
    no_store(response);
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
        .body(Body::empty())
        .map_err(|error| AuthError::internal(error.to_string()))?;
    no_store(&mut response);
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
    append_cookie(&mut response, &cookie);
    no_store(&mut response);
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
        append_cookie(&mut response, &cookie);
    }
    no_store(&mut response);
    Ok(response)
}

async fn current_session(
    State(service): State<AuthService>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let session: SessionResponse = service.current_session(&headers).await?;
    let mut response = (StatusCode::OK, Json(session)).into_response();
    no_store(&mut response);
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
    let idempotency_key = crate::idempotency::idempotency_key(&headers)?;
    let outcome = service
        .local_accept_invitation(
            &peer_ip(peer),
            &payload.token,
            &payload.password,
            idempotency_key.as_deref(),
        )
        .await?;
    match outcome {
        LocalAcceptInvitationResult::Issued(issued) => {
            Ok(session_response(&service, issued, StatusCode::OK))
        }
        LocalAcceptInvitationResult::Replayed(reply) => Ok(replayed_response(reply)),
    }
}

fn replayed_response(reply: HttpReply) -> Response {
    build_json_response(JsonResponseEnvelope {
        status: reply.status,
        body: reply.body,
        replayed: true,
        cache_control_no_store: true,
        tx_id: None,
        no_content: NoContentBehavior::JsonBody,
    })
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
    use super::*;

    #[test]
    fn body_limit_constant_is_one_mib() {
        assert_eq!(MAX_REQUEST_BODY_BYTES, 1_048_576);
    }

    #[test]
    fn status_code_maps_known_statuses() {
        assert_eq!(status_code(200), StatusCode::OK);
        assert_eq!(status_code(409), StatusCode::CONFLICT);
    }

    #[test]
    fn status_code_falls_back_to_internal_server_error() {
        assert_eq!(status_code(0), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(status_code(1000), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn no_store_inserts_single_cache_control_header() {
        let mut response = StatusCode::OK.into_response();
        no_store(&mut response);
        no_store(&mut response);
        let values: Vec<_> = response
            .headers()
            .get_all(header::CACHE_CONTROL)
            .iter()
            .collect();
        assert_eq!(values.len(), 1);
        assert_eq!(
            values.first().map(|value| value.as_bytes()),
            Some(b"no-store".as_slice())
        );
    }

    #[test]
    fn append_cookie_skips_invalid_header_value() {
        let mut response = StatusCode::OK.into_response();
        append_cookie(&mut response, "session=abc; HttpOnly");
        append_cookie(&mut response, "csrf=def; HttpOnly");
        append_cookie(&mut response, "session=\r\nbad");
        let cookies: Vec<&[u8]> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        assert_eq!(
            cookies,
            vec![
                b"session=abc; HttpOnly".as_slice(),
                b"csrf=def; HttpOnly".as_slice(),
            ]
        );
    }

    #[tokio::test]
    async fn replayed_response_sets_status_headers_and_body() {
        let response = replayed_response(HttpReply {
            status: 201,
            body: serde_json::json!({"ok": true}),
        });
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response
                .headers()
                .get("idempotency-replayed")
                .map(HeaderValue::as_bytes),
            Some(b"true".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        let Ok(body) = axum::body::to_bytes(response.into_body(), usize::MAX).await else {
            panic!("replayed response body should be readable");
        };
        assert_eq!(body.as_ref(), br#"{"ok":true}"#);
    }
}
