#![allow(dead_code)]

use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;
use xfeat_server::{AuthMode, AuthServiceConfig, RateLimitPolicy, SessionConfig};

use super::{CSRF_COOKIE, PUBLIC_ORIGIN, SESSION_COOKIE, TestResult};

pub(crate) fn session_config() -> SessionConfig {
    SessionConfig {
        cookie_name: SESSION_COOKIE.to_string(),
        csrf_cookie_name: CSRF_COOKIE.to_string(),
        secure: true,
        public_origin: PUBLIC_ORIGIN.to_string(),
        ttl: Duration::from_secs(3600),
    }
}

pub(crate) fn local_auth_config() -> AuthServiceConfig {
    AuthServiceConfig {
        mode: AuthMode::Local,
        session: SessionConfig {
            cookie_name: SESSION_COOKIE.to_string(),
            csrf_cookie_name: CSRF_COOKIE.to_string(),
            secure: true,
            public_origin: PUBLIC_ORIGIN.to_string(),
            ttl: Duration::from_secs(3600),
        },
        oidc: None,
        rate_limit: RateLimitPolicy {
            ip_max_attempts: 100_000,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 100_000,
            login_base_backoff: Duration::from_millis(10),
            login_max_backoff: Duration::from_millis(20),
            entry_ttl: Duration::from_secs(3600),
        },
        argon2_pool_size: 2,
        refresh_token_kek: [0x44; 32],
        ws_ticket_ttl: Duration::from_secs(30),
        oidc_pending_ttl: Duration::from_secs(300),
    }
}

pub(crate) async fn create_local_user(
    owner: &PgPool,
    login: &str,
    password_hash: &str,
) -> TestResult<Uuid> {
    let user_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled) \
         VALUES ($1, 'local', $2, false)",
    )
    .bind(user_id)
    .bind(login)
    .execute(owner)
    .await?;
    sqlx::query("INSERT INTO local_user_credentials (user_id, password_hash) VALUES ($1, $2)")
        .bind(user_id)
        .bind(password_hash)
        .execute(owner)
        .await?;
    Ok(user_id)
}
