//! XF-19 integration tests: full Web BFF login/refresh/logout in `local` and
//! `oidc` modes, CSRF, bootstrap/invitation atomicity, device tokens,
//! brute-force/enumeration protection, JWKS rotation, JIT refusal, single-use
//! WS tickets and Run-Scoped JWT keys.
//!
//! Run with `mise run spike:xf19:test` against the pinned PostgreSQL 19 image.

use std::collections::HashMap;
use std::error::Error;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode as AxumStatus;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use xfeat_core::{OrganizationId, RunId, UserId};
use xfeat_pg::{PgPools, PgPoolsConfig, TenantSigner};
use xfeat_server::auth::crypto::{
    RefreshTokenCipher, base64url_encode, random_hex_token, sha256_hex,
};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::{
    AuthMode, AuthService, AuthServiceConfig, OidcConfig, RateLimitPolicy, RunJwtError,
    RunScopedJwtClaims, RunScopedJwtKeyRing, SessionConfig, spawn_auth_server,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf19-k1";
const KEY: [u8; 32] = [0x5A; 32];
const SESSION_COOKIE: &str = "xfeat_bff_session";
const CSRF_COOKIE: &str = "xfeat_csrf";
const PUBLIC_ORIGIN: &str = "https://app.example";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn parse_uuid(value: &str) -> TestResult<Uuid> {
    Uuid::parse_str(value).map_err(|error| test_error(error.to_string()))
}

fn parse_user(value: &str) -> TestResult<UserId> {
    let uuid = parse_uuid(value)?;
    UserId::from_uuid(uuid).map_err(|error| test_error(error.to_string()))
}

async fn connect_owner() -> TestResult<PgPool> {
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF19_OWNER_URL")?)
        .await?;
    xfeat_pg::MIGRATOR
        .run(&owner)
        .await
        .map_err(|error| test_error(format!("migration failed: {error}")))?;
    Ok(owner)
}

async fn connect_superuser() -> TestResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF19_SUPERUSER_URL")?)
        .await?;
    Ok(pool)
}

async fn connect_pools() -> TestResult<Arc<PgPools>> {
    let pools = PgPools::connect(
        &PgPoolsConfig::new(
            required_env("XFEAT_XF19_APP_URL")?,
            required_env("XFEAT_XF19_PROJECTOR_URL")?,
            required_env("XFEAT_XF19_ADMIN_URL")?,
        )
        .with_max_connections(8),
    )
    .await
    .map_err(|error| test_error(error.to_string()))?;
    Ok(Arc::new(pools))
}

async fn reset_database(owner: &PgPool) -> TestResult {
    sqlx::query(
        "TRUNCATE TABLE users, organizations, bff_sessions, local_bootstrap_tokens, \
         local_user_credentials, user_device_tokens, user_organization_lookup, \
         invitation_token_lookup, node_join_token_lookup, webhook_inbound_lookup, \
         bootstrap_idempotency_keys, leader_leases, tenant_context_keyring, xtdb_clusters CASCADE",
    )
    .execute(owner)
    .await?;
    sqlx::query("UPDATE tenant_context_keyring SET is_active = false WHERE key_id <> $1")
        .bind(KEY_ID)
        .execute(owner)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE SET key_material = EXCLUDED.key_material, is_active = true",
    )
    .bind(KEY_ID)
    .bind(KEY.as_slice())
    .execute(owner)
    .await?;
    Ok(())
}

fn signer() -> Arc<TenantSigner> {
    Arc::new(TenantSigner::new(KEY_ID, KEY))
}

fn session_config() -> SessionConfig {
    SessionConfig {
        cookie_name: SESSION_COOKIE.to_string(),
        csrf_cookie_name: CSRF_COOKIE.to_string(),
        secure: true,
        public_origin: PUBLIC_ORIGIN.to_string(),
        ttl: Duration::from_secs(3600),
    }
}

fn local_config() -> AuthServiceConfig {
    AuthServiceConfig {
        mode: AuthMode::Local,
        session: session_config(),
        oidc: None,
        rate_limit: RateLimitPolicy {
            ip_max_attempts: 500,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 3,
            login_base_backoff: Duration::from_millis(100),
            login_max_backoff: Duration::from_millis(400),
            entry_ttl: Duration::from_secs(3600),
        },
        argon2_pool_size: 2,
        refresh_token_kek: [0x33; 32],
        ws_ticket_ttl: Duration::from_secs(30),
        oidc_pending_ttl: Duration::from_secs(300),
    }
}

fn http_client() -> TestResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .map_err(|error| test_error(error.to_string()))
}

struct Reply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

impl Reply {
    fn text_field(&self, path: &[&str]) -> Option<String> {
        let mut value = &self.body;
        for key in path {
            value = value.get(*key)?;
        }
        value.as_str().map(str::to_string)
    }

    fn cookie_value(&self, name: &str) -> Option<String> {
        for value in self.headers.get_all(reqwest::header::SET_COOKIE) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            if let Some(rest) = text.strip_prefix(&format!("{name}=")) {
                let value = rest.split(';').next().unwrap_or_default();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
        None
    }

    fn raw_set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
            .map(str::to_string)
    }
}

async fn into_reply(response: reqwest::Response) -> TestResult<Reply> {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await?;
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Reply {
        status,
        headers,
        body,
    })
}

async fn send_get(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
) -> TestResult<Reply> {
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    into_reply(request.send().await?).await
}

async fn send_post_json(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: &Value,
) -> TestResult<Reply> {
    let mut request = client.post(url).json(body);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    into_reply(request.send().await?).await
}

async fn send_delete(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
) -> TestResult<Reply> {
    let mut request = client.delete(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    into_reply(request.send().await?).await
}

fn cookie_header(name: &str, value: &str) -> String {
    format!("{name}={value}")
}

fn auth_headers(cookie: &str, csrf: &str) -> HashMap<&'static str, String> {
    let mut headers = HashMap::new();
    headers.insert("cookie", cookie_header(SESSION_COOKIE, cookie));
    headers.insert("x-csrf-token", csrf.to_string());
    headers.insert("origin", PUBLIC_ORIGIN.to_string());
    headers
}

async fn owner_count(owner: &PgPool, sql: &'static str) -> TestResult<i64> {
    let value: i64 = sqlx::query_scalar(sql).fetch_one(owner).await?;
    Ok(value)
}

fn dummy_verifications(service: &AuthService) -> TestResult<usize> {
    let statistics = service
        .password_statistics()
        .ok_or_else(|| test_error("missing local statistics"))?;
    Ok(statistics.dummy_verifications)
}

async fn local_login(
    client: &reqwest::Client,
    base: &str,
    login: &str,
    password: &str,
) -> TestResult<Reply> {
    send_post_json(
        client,
        &format!("{base}/v1/auth/local/login"),
        &HashMap::new(),
        &json!({ "login": login, "password": password }),
    )
    .await
}

struct Session {
    cookie_token: String,
    csrf_token: String,
    user_id: UserId,
}

fn session_from_reply(reply: &Reply) -> TestResult<Session> {
    let cookie_token = reply
        .cookie_value(SESSION_COOKIE)
        .ok_or_else(|| test_error("missing session cookie"))?;
    let csrf_token = reply
        .text_field(&["csrf_token"])
        .ok_or_else(|| test_error("missing csrf_token"))?;
    let user_id = parse_user(
        &reply
            .text_field(&["user_id"])
            .ok_or_else(|| test_error("missing user_id"))?,
    )?;
    Ok(Session {
        cookie_token,
        csrf_token,
        user_id,
    })
}

#[ignore = "requires PostgreSQL 19; run mise run spike:xf19:test"]
#[tokio::test]
async fn local_auth_bff_csrf_device_tokens_and_ws_tickets() -> TestResult {
    let owner = connect_owner().await?;
    let superuser = connect_superuser().await?;
    reset_database(&owner).await?;
    let pools = connect_pools().await?;
    let signing = signer();
    let service = AuthService::new(local_config(), Arc::clone(&pools), Arc::clone(&signing))
        .map_err(|error| test_error(error.to_string()))?;
    let service_handle = service.clone();
    let server = spawn_auth_server("127.0.0.1:0", service)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", server.address());
    let client = http_client()?;
    let app_url = required_env("XFEAT_XF19_APP_URL")?;

    // 1. CLI init-owner writes only a hash and prints the one-time token.
    let cli_output = Command::new(env!("CARGO_BIN_EXE_xfeat-server"))
        .arg("init-owner")
        .env("XFEAT_DATABASE_APP_URL", &app_url)
        .output()?;
    if !cli_output.status.success() {
        return Err(test_error(format!(
            "init-owner failed: {}",
            String::from_utf8_lossy(&cli_output.stderr)
        )));
    }
    let bootstrap_token = String::from_utf8(cli_output.stdout)?.trim().to_string();
    assert_eq!(bootstrap_token.len(), 64);
    assert!(
        bootstrap_token
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    );
    let stored: Option<(String, DateTime<Utc>, Option<DateTime<Utc>>)> =
        sqlx::query_as("SELECT token_sha256, expires_at, consumed_at FROM local_bootstrap_tokens")
            .fetch_optional(&owner)
            .await?;
    let (stored_hash, expires_at, consumed_at) =
        stored.ok_or_else(|| test_error("bootstrap token row missing"))?;
    assert_eq!(stored_hash, sha256_hex(bootstrap_token.as_bytes()));
    assert_ne!(stored_hash, bootstrap_token);
    assert!(consumed_at.is_none());
    let ttl_seconds = (expires_at - Utc::now()).num_seconds();
    assert!(
        (15 * 60 - 5..=30 * 60 + 5).contains(&ttl_seconds),
        "bootstrap TTL out of range: {ttl_seconds}"
    );

    // 2. Rollback of the bootstrap transaction leaves both token and users untouched.
    {
        let mut tx = pools.app().begin().await?;
        let rollback_user = Uuid::now_v7();
        let consumed: Uuid = sqlx::query_scalar(
            "SELECT consume_local_bootstrap_and_create_owner($1, $2, 'rollback-owner', 'rollback-hash')",
        )
        .bind(&stored_hash)
        .bind(rollback_user)
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(consumed, rollback_user);
        tx.rollback().await?;
    }
    assert_eq!(
        owner_count(
            &owner,
            "SELECT count(*) FROM local_bootstrap_tokens WHERE consumed_at IS NOT NULL"
        )
        .await?,
        0
    );
    assert_eq!(owner_count(&owner, "SELECT count(*) FROM users").await?, 0);

    // 3. Concurrent bootstrap requests: exactly one atomic winner, token single-use.
    let bootstrap_url = format!("{base}/v1/auth/local/bootstrap");
    let owner_password = "correct horse battery staple".to_string();
    let payload = json!({
        "token": bootstrap_token,
        "login": "  Owner@Example.COM ",
        "password": owner_password,
    });
    let empty_headers: HashMap<&str, String> = HashMap::new();
    let first = send_post_json(&client, &bootstrap_url, &empty_headers, &payload);
    let second = send_post_json(&client, &bootstrap_url, &empty_headers, &payload);
    let (first, second) = tokio::try_join!(first, second)?;
    let (winner, loser) = if first.status == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(winner.status, StatusCode::OK);
    assert_eq!(loser.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        loser.text_field(&["error", "code"]).as_deref(),
        Some("INVALID_BOOTSTRAP_TOKEN")
    );
    assert_eq!(winner.text_field(&["auth_mode"]).as_deref(), Some("local"));
    let session = session_from_reply(&winner)?;
    let owner_user_id: Uuid = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&owner)
        .await?;
    assert_eq!(owner_user_id, session.user_id.as_uuid());
    assert!(winner.raw_set_cookie(SESSION_COOKIE).is_some_and(
        |cookie| cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Strict")
    ));
    assert_eq!(
        owner_count(
            &owner,
            "SELECT count(*) FROM users WHERE oidc_issuer = 'local'"
        )
        .await?,
        1
    );
    let (subject, hash): (String, String) = sqlx::query_as(
        "SELECT u.oidc_subject, c.password_hash FROM users u \
         JOIN local_user_credentials c ON c.user_id = u.id",
    )
    .fetch_one(&owner)
    .await?;
    assert_eq!(subject, "owner@example.com");
    assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    assert_eq!(
        owner_count(
            &owner,
            "SELECT count(*) FROM local_bootstrap_tokens WHERE consumed_at IS NOT NULL"
        )
        .await?,
        1
    );
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        1
    );

    // Reuse fails and init-owner refuses after initialization.
    let reuse = send_post_json(&client, &bootstrap_url, &HashMap::new(), &payload).await?;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);
    assert_eq!(owner_count(&owner, "SELECT count(*) FROM users").await?, 1);
    let init_again = Command::new(env!("CARGO_BIN_EXE_xfeat-server"))
        .arg("init-owner")
        .env("XFEAT_DATABASE_APP_URL", &app_url)
        .output()?;
    assert!(!init_again.status.success());

    // 4. Local login, enumeration protection and full refresh rotation.
    let dummy_before_valid_login = dummy_verifications(&service_handle)?;
    let login_reply = local_login(&client, &base, "owner@example.com", &owner_password).await?;
    assert_eq!(login_reply.status, StatusCode::OK);
    let dummy_after_valid_login = dummy_verifications(&service_handle)?;
    assert_eq!(dummy_after_valid_login - dummy_before_valid_login, 0);
    let login_session = session_from_reply(&login_reply)?;
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        2
    );
    let session_hash = sha256_hex(login_session.cookie_token.as_bytes());
    let csrf_hash: Option<String> = sqlx::query_scalar(
        "SELECT csrf_token_sha256 FROM bff_sessions WHERE session_id_sha256 = $1",
    )
    .bind(&session_hash)
    .fetch_one(&owner)
    .await?;
    assert_eq!(
        csrf_hash.as_deref(),
        Some(sha256_hex(login_session.csrf_token.as_bytes()).as_str())
    );
    let refresh_token_encrypted_empty: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bff_sessions WHERE session_id_sha256 = $1 AND refresh_token_encrypted IS NULL",
    )
    .bind(&session_hash)
    .fetch_one(&owner)
    .await?;
    assert_eq!(refresh_token_encrypted_empty, 1);

    let dummy_before_wrong_password = dummy_verifications(&service_handle)?;
    let wrong_password = local_login(&client, &base, "owner@example.com", "wrong-password").await?;
    let dummy_after_wrong_password = dummy_verifications(&service_handle)?;
    assert_eq!(dummy_after_wrong_password - dummy_before_wrong_password, 0);
    let dummy_before_unknown_login = dummy_verifications(&service_handle)?;
    let unknown_login =
        local_login(&client, &base, "unknown-user@example.com", "wrong-password").await?;
    let dummy_after_unknown_login = dummy_verifications(&service_handle)?;
    assert_eq!(dummy_after_unknown_login - dummy_before_unknown_login, 1);
    let dummy_before_empty_login = dummy_verifications(&service_handle)?;
    let empty_login = local_login(&client, &base, "   ", "wrong-password").await?;
    let dummy_after_empty_login = dummy_verifications(&service_handle)?;
    assert_eq!(dummy_after_empty_login - dummy_before_empty_login, 1);
    assert_eq!(wrong_password.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_login.status, StatusCode::UNAUTHORIZED);
    assert_eq!(empty_login.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.body, unknown_login.body);
    assert_eq!(wrong_password.body, empty_login.body);
    assert_eq!(
        wrong_password.text_field(&["error", "code"]).as_deref(),
        Some("INVALID_CREDENTIALS")
    );
    assert_eq!(
        empty_login.text_field(&["error", "code"]).as_deref(),
        Some("INVALID_CREDENTIALS")
    );

    // Shorten expiry through the owner connection, then refresh -> new id + later expiry.
    sqlx::query(
        "UPDATE bff_sessions SET expires_at = now() + interval '1 minute' WHERE session_id_sha256 = $1",
    )
    .bind(&session_hash)
    .execute(&owner)
    .await?;
    let old_expiry: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&session_hash)
            .fetch_one(&owner)
            .await?;
    let refresh_headers = auth_headers(&login_session.cookie_token, &login_session.csrf_token);
    let refreshed = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &refresh_headers,
        &json!({}),
    )
    .await?;
    assert_eq!(refreshed.status, StatusCode::OK);
    let new_cookie_token = refreshed
        .cookie_value(SESSION_COOKIE)
        .ok_or_else(|| test_error("missing rotated cookie"))?;
    assert_ne!(new_cookie_token, login_session.cookie_token);
    let new_hash = sha256_hex(new_cookie_token.as_bytes());
    let old_present: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&session_hash)
            .fetch_one(&owner)
            .await?;
    assert_eq!(old_present, 0);
    let new_expiry: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&new_hash)
            .fetch_one(&owner)
            .await?;
    assert!(new_expiry > old_expiry + chrono::Duration::minutes(5));

    let old_cookie_headers = HashMap::from([(
        "cookie",
        cookie_header(SESSION_COOKIE, &login_session.cookie_token),
    )]);
    let old_session = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &old_cookie_headers,
    )
    .await?;
    assert_eq!(old_session.status, StatusCode::UNAUTHORIZED);
    let new_cookie_headers =
        HashMap::from([("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token))]);
    let new_session_reply = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &new_cookie_headers,
    )
    .await?;
    assert_eq!(new_session_reply.status, StatusCode::OK);
    assert_eq!(
        new_session_reply.text_field(&["user_id"]),
        Some(login_session.user_id.to_string())
    );

    // 5. Double CSRF protection on cookie mutations (both Origin and token).
    let no_csrf = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            ("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token)),
            ("origin", PUBLIC_ORIGIN.to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(
        no_csrf.text_field(&["error", "code"]).as_deref(),
        Some("CSRF_TOKEN_INVALID")
    );
    let wrong_token = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            ("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token)),
            ("x-csrf-token", "wrong".to_string()),
            ("origin", PUBLIC_ORIGIN.to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(wrong_token.status, StatusCode::FORBIDDEN);
    let wrong_origin = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            ("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token)),
            ("x-csrf-token", login_session.csrf_token.clone()),
            ("origin", "https://evil.example".to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(wrong_origin.status, StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_origin.text_field(&["error", "code"]).as_deref(),
        Some("CSRF_ORIGIN_REJECTED")
    );
    let cross_site = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            ("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token)),
            ("x-csrf-token", login_session.csrf_token.clone()),
            ("sec-fetch-site", "cross-site".to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(cross_site.status, StatusCode::FORBIDDEN);
    let fetch_site_only = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            ("cookie", cookie_header(SESSION_COOKIE, &new_cookie_token)),
            ("x-csrf-token", login_session.csrf_token.clone()),
            ("sec-fetch-site", "same-origin".to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(fetch_site_only.status, StatusCode::OK);
    let rotated_twice = fetch_site_only
        .cookie_value(SESSION_COOKIE)
        .ok_or_else(|| test_error("missing second rotated cookie"))?;

    // 6. Logout deletes the session.
    let logout = send_post_json(
        &client,
        &format!("{base}/v1/auth/logout"),
        &auth_headers(&rotated_twice, &login_session.csrf_token),
        &json!({}),
    )
    .await?;
    assert_eq!(logout.status, StatusCode::OK);
    assert_eq!(logout.body["logged_out"], json!(true));
    assert!(
        logout
            .raw_set_cookie(SESSION_COOKIE)
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );
    let logged_out_session = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &HashMap::from([("cookie", cookie_header(SESSION_COOKIE, &rotated_twice))]),
    )
    .await?;
    assert_eq!(logged_out_session.status, StatusCode::UNAUTHORIZED);

    // 7. Password change verifies current password, keeps this session and revokes others.
    let session_a = session_from_reply(
        &local_login(&client, &base, "owner@example.com", &owner_password).await?,
    )?;
    let session_b = session_from_reply(
        &local_login(&client, &base, "owner@example.com", &owner_password).await?,
    )?;
    // Bootstrap session + session_a + session_b.
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        3
    );
    let new_owner_password = "new correct horse battery staple".to_string();
    let wrong_current_password = "not-the-password".to_string();
    let wrong_current = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/password"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
        &json!({ "current_password": wrong_current_password, "new_password": new_owner_password }),
    )
    .await?;
    assert_eq!(wrong_current.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong_current.text_field(&["error", "code"]).as_deref(),
        Some("INVALID_CURRENT_PASSWORD")
    );
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        3
    );
    let changed = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/password"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
        &json!({ "current_password": owner_password, "new_password": new_owner_password }),
    )
    .await?;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body["password_changed"], json!(true));
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        1
    );
    let a_hash = sha256_hex(session_a.cookie_token.as_bytes());
    let b_hash = sha256_hex(session_b.cookie_token.as_bytes());
    let a_exists: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&a_hash)
            .fetch_one(&owner)
            .await?;
    let b_exists: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&b_hash)
            .fetch_one(&owner)
            .await?;
    assert_eq!((a_exists, b_exists), (1, 0));
    let old_login = local_login(&client, &base, "owner@example.com", &owner_password).await?;
    assert_eq!(old_login.status, StatusCode::UNAUTHORIZED);
    let new_login = local_login(&client, &base, "owner@example.com", &new_owner_password).await?;
    assert_eq!(new_login.status, StatusCode::OK);
    let session_a = session_from_reply(&new_login)?;

    // 8. Accept invitation: atomic user + profile + membership + project roles + session.
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf19-shared', 'shared_cluster', 'kafka', 'xf19-dsn', 100, true)",
    )
    .execute(&owner)
    .await?;
    let organization_uuid = Uuid::now_v7();
    let organization_database = format!(
        "organization_{}",
        organization_uuid.to_string().replace('-', "_")
    );
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, \
          provisioning_status) \
         VALUES ($1, 'xf19-organization', 'XF-19 Organization', 'shared_cluster', 'xf19-shared', $2, 'active')",
    )
    .bind(organization_uuid)
    .bind(&organization_database)
    .execute(&owner)
    .await?;

    let project_id = Uuid::now_v7();
    let invitation_id = Uuid::now_v7();
    let invitation_token = random_hex_token().map_err(|error| test_error(error.to_string()))?;
    let invitation_hash = sha256_hex(invitation_token.as_bytes());
    let inviter_id = parse_uuid(&session_a.user_id.to_string())?;
    sqlx::query(
        "INSERT INTO organization_invitations \
         (id, organization_id, invited_email, role, initial_project_roles, token_sha256, \
          invited_by_user_id, expires_at) \
         VALUES ($1, $2, 'Invitee@Example.COM', 'organization_member', $3, $4, $5, now() + interval '1 hour')",
    )
    .bind(invitation_id)
    .bind(organization_uuid)
    .bind(json!([{ "project_id": project_id.to_string(), "project_role": "project_member" }]))
    .bind(&invitation_hash)
    .bind(inviter_id)
    .execute(&superuser)
    .await?;
    let invitee_password = "invitee-password".to_string();
    let wrong_invitation = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": "wrong-token", "password": invitee_password }),
    )
    .await?;
    assert_eq!(wrong_invitation.status, StatusCode::UNAUTHORIZED);
    let accepted = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": invitation_token, "password": invitee_password }),
    )
    .await?;
    assert_eq!(accepted.status, StatusCode::OK);
    let invitee_session = session_from_reply(&accepted)?;
    let invitee_id = invitee_session.user_id;
    let invitee_login: String = sqlx::query_scalar(
        "SELECT oidc_subject FROM users WHERE id = $1 AND oidc_issuer = 'local'",
    )
    .bind(invitee_id.as_uuid())
    .fetch_one(&owner)
    .await?;
    assert_eq!(invitee_login, "invitee@example.com");
    let profile: Option<(Option<Uuid>, Option<String>)> = sqlx::query_as(
        "SELECT organization_member_id, email FROM organization_user_profiles \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_uuid)
    .bind(invitee_id.as_uuid())
    .fetch_optional(&superuser)
    .await?;
    let (member_id, email) = profile.ok_or_else(|| test_error("profile missing"))?;
    assert!(member_id.is_some());
    assert_eq!(email.as_deref(), Some("invitee@example.com"));
    let membership_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_uuid)
    .bind(invitee_id.as_uuid())
    .fetch_optional(&superuser)
    .await?;
    assert_eq!(membership_role.as_deref(), Some("organization_member"));
    let project_roles: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT project_id, project_role FROM organization_membership_projects \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_uuid)
    .bind(invitee_id.as_uuid())
    .fetch_all(&superuser)
    .await?;
    assert_eq!(
        project_roles,
        vec![(project_id, "project_member".to_string())]
    );
    let invitation_state: (Option<DateTime<Utc>>, Option<Uuid>) = sqlx::query_as(
        "SELECT accepted_at, accepted_by_user_id FROM organization_invitations WHERE id = $1",
    )
    .bind(invitation_id)
    .fetch_one(&superuser)
    .await?;
    assert!(invitation_state.0.is_some());
    assert_eq!(invitation_state.1, Some(invitee_id.as_uuid()));
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM invitation_token_lookup").await?,
        0
    );
    let accepted_twice = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": invitation_token, "password": invitee_password }),
    )
    .await?;
    assert_eq!(accepted_twice.status, StatusCode::UNAUTHORIZED);

    // Concurrent acceptance of a second invitation has exactly one winner.
    let invitation2 = Uuid::now_v7();
    let token2 = random_hex_token().map_err(|error| test_error(error.to_string()))?;
    let hash2 = sha256_hex(token2.as_bytes());
    sqlx::query(
        "INSERT INTO organization_invitations \
         (id, organization_id, invited_email, role, initial_project_roles, token_sha256, \
          invited_by_user_id, expires_at) \
         VALUES ($1, $2, 'race@example.com', 'organization_member', '[]'::jsonb, $3, $4, now() + interval '1 hour')",
    )
    .bind(invitation2)
    .bind(organization_uuid)
    .bind(&hash2)
    .bind(inviter_id)
    .execute(&superuser)
    .await?;
    let race_password = "race-password".to_string();
    let race_payload = json!({ "token": token2, "password": race_password });
    let race_url = format!("{base}/v1/auth/local/accept-invitation");
    let race_headers: HashMap<&str, String> = HashMap::new();
    let race_a = send_post_json(&client, &race_url, &race_headers, &race_payload);
    let race_b = send_post_json(&client, &race_url, &race_headers, &race_payload);
    let (race_a, race_b) = tokio::try_join!(race_a, race_b)?;
    let statuses = [race_a.status, race_b.status];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::UNAUTHORIZED)
            .count(),
        1
    );
    assert_eq!(
        owner_count(
            &owner,
            "SELECT count(*) FROM users WHERE oidc_subject = 'race@example.com'"
        )
        .await?,
        1
    );
    let race_profile_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_user_profiles p \
         JOIN users u ON u.id = p.user_id \
         WHERE p.organization_id = $1 AND u.oidc_subject = 'race@example.com'",
    )
    .bind(organization_uuid)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(race_profile_count, 1);

    // 9. Device tokens: BFF session issuance, password confirmation, list, revoke.
    let create_token = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
        &json!({ "label": "laptop" }),
    )
    .await?;
    assert_eq!(create_token.status, StatusCode::CREATED);
    let device_token = create_token
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing raw device token"))?;
    let device_id = parse_uuid(
        &create_token
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing device token id"))?,
    )?;
    assert_eq!(
        create_token.text_field(&["label"]).as_deref(),
        Some("laptop")
    );
    let stored_device_hash: String =
        sqlx::query_scalar("SELECT token_sha256 FROM user_device_tokens WHERE id = $1")
            .bind(device_id)
            .fetch_one(&owner)
            .await?;
    assert_eq!(stored_device_hash, sha256_hex(device_token.as_bytes()));
    assert_ne!(stored_device_hash, device_token);
    let device_raw_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_device_tokens WHERE token_sha256 = $1")
            .bind(&device_token)
            .fetch_one(&owner)
            .await?;
    assert_eq!(device_raw_rows, 0);

    let device_only_issue = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::from([("authorization", format!("Bearer {device_token}"))]),
        &json!({ "label": "forbidden" }),
    )
    .await?;
    assert_eq!(device_only_issue.status, StatusCode::FORBIDDEN);
    assert_eq!(
        device_only_issue.text_field(&["error", "code"]).as_deref(),
        Some("DEVICE_TOKEN_CANNOT_ISSUE")
    );

    let password_issue = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::new(),
        &json!({
            "label": "cli",
            "login": "owner@example.com",
            "password": new_owner_password,
        }),
    )
    .await?;
    assert_eq!(password_issue.status, StatusCode::CREATED);
    let cli_token = password_issue
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing password-confirmed token"))?;
    let cli_id = parse_uuid(
        &password_issue
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing cli token id"))?,
    )?;
    assert_ne!(cli_token, device_token);

    let listed = send_get(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session_a.cookie_token),
        )]),
    )
    .await?;
    assert_eq!(listed.status, StatusCode::OK);
    let items = listed
        .body
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|item| item.get("token").is_none()));
    let listed_by_bearer = send_get(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::from([("authorization", format!("Bearer {cli_token}"))]),
    )
    .await?;
    assert_eq!(listed_by_bearer.status, StatusCode::OK);

    let revoke = send_delete(
        &client,
        &format!("{base}/v1/auth/device-tokens/{device_id}"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
    )
    .await?;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT);
    let revoked_after: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM user_device_tokens WHERE id = $1")
            .bind(device_id)
            .fetch_one(&owner)
            .await?;
    assert!(revoked_after.is_some());
    let old_token_list = send_get(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::from([("authorization", format!("Bearer {device_token}"))]),
    )
    .await?;
    assert_eq!(old_token_list.status, StatusCode::UNAUTHORIZED);
    let missing_revoke = send_delete(
        &client,
        &format!("{base}/v1/auth/device-tokens/{}", Uuid::now_v7()),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
    )
    .await?;
    assert_eq!(missing_revoke.status, StatusCode::NOT_FOUND);
    let revoke_without_csrf = send_delete(
        &client,
        &format!("{base}/v1/auth/device-tokens/{cli_id}"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session_a.cookie_token),
        )]),
    )
    .await?;
    assert_eq!(revoke_without_csrf.status, StatusCode::FORBIDDEN);

    // 10. WS tickets: session + CSRF and device token bearer, single-use.
    let ticket_reply = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
        &json!({}),
    )
    .await?;
    assert_eq!(ticket_reply.status, StatusCode::CREATED);
    assert_eq!(ticket_reply.body["expires_in_seconds"], json!(30));
    let ticket = ticket_reply
        .text_field(&["ticket"])
        .ok_or_else(|| test_error("missing ws ticket"))?;
    assert_eq!(
        service_handle.redeem_ws_ticket(&ticket),
        Some(session_a.user_id)
    );
    assert_eq!(service_handle.redeem_ws_ticket(&ticket), None);
    let ticket_without_csrf = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session_a.cookie_token),
        )]),
        &json!({}),
    )
    .await?;
    assert_eq!(ticket_without_csrf.status, StatusCode::FORBIDDEN);
    let bearer_ticket = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([("authorization", format!("Bearer {cli_token}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(bearer_ticket.status, StatusCode::CREATED);
    let bearer_ticket_value = bearer_ticket
        .text_field(&["ticket"])
        .ok_or_else(|| test_error("missing bearer ws ticket"))?;
    assert_eq!(
        service_handle.redeem_ws_ticket(&bearer_ticket_value),
        Some(session_a.user_id)
    );

    // 11. CLI reset-password revokes all BFF sessions and device tokens.
    let reset_password = "administrator reset password".to_string();
    let reset_output = Command::new(env!("CARGO_BIN_EXE_xfeat-server"))
        .arg("reset-password")
        .arg("owner@example.com")
        .arg("--password")
        .arg(&reset_password)
        .env("XFEAT_DATABASE_APP_URL", &app_url)
        .output()?;
    if !reset_output.status.success() {
        return Err(test_error(format!(
            "reset-password failed: {}",
            String::from_utf8_lossy(&reset_output.stderr)
        )));
    }
    let sessions_after_reset: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bff_sessions WHERE user_id = $1")
            .bind(session_a.user_id.as_uuid())
            .fetch_one(&owner)
            .await?;
    assert_eq!(sessions_after_reset, 0);
    let cli_revoked: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM user_device_tokens WHERE id = $1")
            .bind(cli_id)
            .fetch_one(&owner)
            .await?;
    assert!(cli_revoked.is_some());
    let reset_login = local_login(&client, &base, "owner@example.com", &reset_password).await?;
    assert_eq!(reset_login.status, StatusCode::OK);
    let session_a = session_from_reply(&reset_login)?;
    let old_password_login =
        local_login(&client, &base, "owner@example.com", &new_owner_password).await?;
    assert_eq!(old_password_login.status, StatusCode::UNAUTHORIZED);

    // 12. Brute-force backoff, IP rate limit, Argon2id semaphore bound.
    let backoff_login = "backoff-target@example.com";
    for _ in 0..3 {
        let reply = local_login(&client, &base, backoff_login, "wrong").await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let throttled = local_login(&client, &base, backoff_login, "wrong").await?;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        throttled.text_field(&["error", "code"]).as_deref(),
        Some("RATE_LIMITED")
    );
    assert!(throttled.headers.contains_key("retry-after"));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let after_backoff = local_login(&client, &base, backoff_login, "wrong").await?;
    assert_eq!(after_backoff.status, StatusCode::UNAUTHORIZED);
    let throttled_again = local_login(&client, &base, backoff_login, "wrong").await?;
    assert_eq!(throttled_again.status, StatusCode::TOO_MANY_REQUESTS);

    let ip_config = AuthServiceConfig {
        rate_limit: RateLimitPolicy {
            ip_max_attempts: 3,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 100,
            ..local_config().rate_limit
        },
        ..local_config()
    };
    let ip_service = AuthService::new(ip_config, Arc::clone(&pools), Arc::clone(&signing))
        .map_err(|error| test_error(error.to_string()))?;
    let ip_server = spawn_auth_server("127.0.0.1:0", ip_service)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let ip_base = format!("http://{}", ip_server.address());
    for attempt in 0..3 {
        let reply = local_login(
            &client,
            &ip_base,
            &format!("ip-limit-{attempt}@example.com"),
            "wrong",
        )
        .await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let ip_limited = local_login(&client, &ip_base, "ip-limit-4@example.com", "wrong").await?;
    assert_eq!(ip_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(ip_limited.headers.contains_key("retry-after"));
    ip_server.shutdown().await;

    let hasher = Arc::new(PasswordHasher::new(1).map_err(|error| test_error(error.to_string()))?);
    let mut tasks = Vec::new();
    for index in 0..4 {
        let hasher = Arc::clone(&hasher);
        tasks.push(tokio::spawn(async move {
            let _ = hasher
                .hash_password(format!("parallel-password-{index}"))
                .await;
            hasher
        }));
    }
    for task in tasks {
        let hasher = task.await?;
        assert!(hasher.statistics().max_concurrent <= 1);
    }

    // 13. Disabled user is refused by every credential/session/token path.
    let issue_before_disable = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::new(),
        &json!({
            "label": "active-before-disable",
            "login": "owner@example.com",
            "password": reset_password,
        }),
    )
    .await?;
    assert_eq!(issue_before_disable.status, StatusCode::CREATED);
    let active_device_token = issue_before_disable
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing active device token"))?;
    sqlx::query("UPDATE users SET is_disabled = true WHERE id = $1")
        .bind(session_a.user_id.as_uuid())
        .execute(&owner)
        .await?;
    let disabled_session = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session_a.cookie_token),
        )]),
    )
    .await?;
    assert_eq!(disabled_session.status, StatusCode::UNAUTHORIZED);
    let disabled_login = local_login(&client, &base, "owner@example.com", &reset_password).await?;
    assert_eq!(disabled_login.status, StatusCode::UNAUTHORIZED);
    let disabled_bearer = send_get(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::from([("authorization", format!("Bearer {active_device_token}"))]),
    )
    .await?;
    assert_eq!(disabled_bearer.status, StatusCode::UNAUTHORIZED);
    let disabled_cookie_issue = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &auth_headers(&session_a.cookie_token, &session_a.csrf_token),
        &json!({ "label": "after-disable" }),
    )
    .await?;
    assert_eq!(disabled_cookie_issue.status, StatusCode::UNAUTHORIZED);
    let disabled_password_issue = send_post_json(
        &client,
        &format!("{base}/v1/auth/device-tokens"),
        &HashMap::new(),
        &json!({
            "label": "after-disable",
            "login": "owner@example.com",
            "password": reset_password,
        }),
    )
    .await?;
    assert_eq!(disabled_password_issue.status, StatusCode::UNAUTHORIZED);
    let local_provider = service_handle
        .local_provider()
        .ok_or_else(|| test_error("missing local provider"))?;
    let direct_issue = local_provider
        .issue_device_token(session_a.user_id, "direct-after-disable", None)
        .await;
    assert!(direct_issue.is_err());

    server.shutdown().await;
    Ok(())
}

// ---------- OIDC mock IdP and test ----------

#[derive(Clone)]
struct MockKey {
    kid: String,
    seed: [u8; 32],
}

impl MockKey {
    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    fn jwk(&self) -> Value {
        let x = base64url_encode(self.signing_key().verifying_key().to_bytes().as_slice());
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "kid": self.kid,
            "use": "sig",
            "alg": "EdDSA",
        })
    }
}

type EncryptedRefreshRow = (Option<Vec<u8>>, Option<Vec<u8>>);
type RotatedRefreshRow = (Option<Vec<u8>>, Option<Vec<u8>>, DateTime<Utc>);

#[derive(Clone)]
struct MockCode {
    nonce: String,
    code_challenge: String,
    subject: String,
}

#[derive(Clone)]
struct MockSubject {
    subject: String,
}

#[derive(Default)]
struct MockIdpState {
    issuer: String,
    client_id: String,
    redirect_uri: String,
    keys: Vec<MockKey>,
    counter: u64,
    codes: HashMap<String, MockCode>,
    refresh_tokens: HashMap<String, MockSubject>,
    last_code_verifier: Option<String>,
    token_exchanges: u64,
    refresh_exchanges: u64,
}

#[derive(Clone)]
struct MockIdp {
    inner: Arc<Mutex<MockIdpState>>,
}

impl MockIdp {
    fn new(issuer: String, client_id: &str, redirect_uri: &str, keys: Vec<MockKey>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockIdpState {
                issuer,
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                keys,
                ..MockIdpState::default()
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockIdpState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_keys(&self, keys: Vec<MockKey>) {
        self.lock().keys = keys;
    }

    fn insert_code(&self, code: &str, value: MockCode) {
        self.lock().codes.insert(code.to_string(), value);
    }

    fn statistics(&self) -> (u64, u64, Option<String>) {
        let guard = self.lock();
        (
            guard.token_exchanges,
            guard.refresh_exchanges,
            guard.last_code_verifier.clone(),
        )
    }
}

fn sign_id_token(
    key: &MockKey,
    issuer: &str,
    client_id: &str,
    subject: &str,
    nonce: Option<&str>,
) -> TestResult<String> {
    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": issuer,
        "sub": subject,
        "aud": client_id,
        "iat": now,
        "exp": now + 300,
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    sign_jwt(&key.seed, &key.kid, "EdDSA", &claims)
}

fn sign_jwt(seed: &[u8; 32], kid: &str, alg: &str, claims: &Value) -> TestResult<String> {
    let header = json!({ "alg": alg, "typ": "JWT", "kid": kid });
    let header_part = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload_part = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{header_part}.{payload_part}");
    let signing_key = SigningKey::from_bytes(seed);
    let signature = signing_key.sign(signing_input.as_bytes());
    let signature_part = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{signature_part}"))
}

async fn jwks_handler(State(idp): State<MockIdp>) -> Json<Value> {
    let keys: Vec<Value> = idp.lock().keys.iter().map(MockKey::jwk).collect();
    Json(json!({ "keys": keys }))
}

async fn token_handler(
    State(idp): State<MockIdp>,
    Form(form): Form<HashMap<String, String>>,
) -> AxumResponse {
    let mut state = idp.lock();
    let grant_type = form.get("grant_type").cloned().unwrap_or_default();
    match grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = form.get("code").cloned() else {
                return (
                    AxumStatus::BAD_REQUEST,
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            };
            let Some(record) = state.codes.remove(&code) else {
                return (
                    AxumStatus::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let expected_challenge =
                URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()));
            if expected_challenge != record.code_challenge
                || form.get("client_id").map(String::as_str) != Some(state.client_id.as_str())
                || form.get("redirect_uri").map(String::as_str) != Some(state.redirect_uri.as_str())
            {
                return (
                    AxumStatus::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            }
            state.last_code_verifier = Some(verifier);
            state.token_exchanges += 1;
            state.counter += 1;
            let refresh_token = format!("refresh-{}", state.counter);
            state.refresh_tokens.insert(
                refresh_token.clone(),
                MockSubject {
                    subject: record.subject.clone(),
                },
            );
            let Some(key) = state.keys.first().cloned() else {
                return (
                    AxumStatus::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "server_error" })),
                )
                    .into_response();
            };
            let issuer = state.issuer.clone();
            let client_id = state.client_id.clone();
            drop(state);
            let Ok(id_token) = sign_id_token(
                &key,
                &issuer,
                &client_id,
                &record.subject,
                Some(&record.nonce),
            ) else {
                return (
                    AxumStatus::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "server_error" })),
                )
                    .into_response();
            };
            (
                AxumStatus::OK,
                Json(json!({
                    "token_type": "Bearer",
                    "access_token": "access-token",
                    "id_token": id_token,
                    "refresh_token": refresh_token,
                    "expires_in": 3600,
                })),
            )
                .into_response()
        }
        "refresh_token" => {
            let Some(refresh_token) = form.get("refresh_token").cloned() else {
                return (
                    AxumStatus::BAD_REQUEST,
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            };
            let Some(subject) = state.refresh_tokens.remove(&refresh_token) else {
                return (
                    AxumStatus::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            };
            state.refresh_exchanges += 1;
            state.counter += 1;
            let new_refresh = format!("refresh-{}", state.counter);
            state
                .refresh_tokens
                .insert(new_refresh.clone(), subject.clone());
            let Some(key) = state.keys.first().cloned() else {
                return (
                    AxumStatus::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "server_error" })),
                )
                    .into_response();
            };
            let issuer = state.issuer.clone();
            let client_id = state.client_id.clone();
            drop(state);
            let Ok(id_token) = sign_id_token(&key, &issuer, &client_id, &subject.subject, None)
            else {
                return (
                    AxumStatus::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "server_error" })),
                )
                    .into_response();
            };
            (
                AxumStatus::OK,
                Json(json!({
                    "token_type": "Bearer",
                    "access_token": "access-token-2",
                    "id_token": id_token,
                    "refresh_token": new_refresh,
                    "expires_in": 3600,
                })),
            )
                .into_response()
        }
        _ => (
            AxumStatus::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response(),
    }
}

#[ignore = "requires PostgreSQL 19; run mise run spike:xf19:test"]
#[tokio::test]
async fn oidc_bff_jwks_rotation_jit_and_run_scoped_jwt() -> TestResult {
    let owner = connect_owner().await?;
    reset_database(&owner).await?;
    let pools = connect_pools().await?;
    let signing = signer();

    let key1 = MockKey {
        kid: "k1".to_string(),
        seed: [0x11; 32],
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let issuer = format!("http://{address}");
    let idp = MockIdp::new(
        issuer.clone(),
        "xfeat-web",
        "https://app.example/v1/auth/callback",
        vec![key1.clone()],
    );
    let router = Router::new()
        .route("/jwks", get(jwks_handler))
        .route("/token", post(token_handler))
        .route("/authorize", get(|| async { AxumStatus::OK }))
        .with_state(idp.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let oidc_config = OidcConfig {
        issuer: issuer.clone(),
        client_id: "xfeat-web".to_string(),
        client_secret: Some("client-secret".to_string()),
        redirect_uri: "https://app.example/v1/auth/callback".to_string(),
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        jwks_uri: format!("{issuer}/jwks"),
        end_session_endpoint: Some(format!("{issuer}/logout")),
        scopes: vec![
            "openid".to_string(),
            "email".to_string(),
            "profile".to_string(),
        ],
        jwks_min_refresh_interval: Duration::from_secs(3600),
    };
    let config = AuthServiceConfig {
        mode: AuthMode::Oidc,
        session: session_config(),
        oidc: Some(oidc_config),
        rate_limit: RateLimitPolicy::default(),
        argon2_pool_size: 1,
        refresh_token_kek: [0x44; 32],
        ws_ticket_ttl: Duration::from_secs(30),
        oidc_pending_ttl: Duration::from_secs(300),
    };
    let service = AuthService::new(config, Arc::clone(&pools), Arc::clone(&signing))
        .map_err(|error| test_error(error.to_string()))?;
    let service_handle = service.clone();
    let server = spawn_auth_server("127.0.0.1:0", service)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", server.address());
    let client = http_client()?;

    // Local endpoints are unavailable in oidc mode.
    let local_mode_mismatch = local_login(&client, &base, "a@example.com", "x").await?;
    assert_eq!(local_mode_mismatch.status, StatusCode::CONFLICT);
    assert_eq!(
        local_mode_mismatch
            .text_field(&["error", "code"])
            .as_deref(),
        Some("AUTH_MODE_UNSUPPORTED")
    );

    // 1. GET /v1/auth/login builds PKCE + state/nonce and redirects to the IdP.
    let login_start = send_get(&client, &format!("{base}/v1/auth/login"), &HashMap::new()).await?;
    assert_eq!(login_start.status, StatusCode::FOUND);
    let location = login_start
        .headers
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| test_error("missing Location header"))?
        .to_string();
    let authorization_url = reqwest::Url::parse(&location)?;
    let query: HashMap<String, String> = authorization_url.query_pairs().into_owned().collect();
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("xfeat-web")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("https://app.example/v1/auth/callback")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let state = query
        .get("state")
        .cloned()
        .ok_or_else(|| test_error("missing OIDC state"))?;
    let nonce = query
        .get("nonce")
        .cloned()
        .ok_or_else(|| test_error("missing OIDC nonce"))?;
    let challenge = query
        .get("code_challenge")
        .cloned()
        .ok_or_else(|| test_error("missing PKCE challenge"))?;
    assert_eq!(challenge.len(), 43);
    assert!(
        query
            .get("scope")
            .is_some_and(|scope| scope.contains("openid"))
    );

    let code = "oidc-code-1";
    idp.insert_code(
        code,
        MockCode {
            nonce: nonce.clone(),
            code_challenge: challenge.clone(),
            subject: "oidc-user-1".to_string(),
        },
    );
    let callback = send_get(
        &client,
        &format!("{base}/v1/auth/callback?code={code}&state={state}"),
        &HashMap::new(),
    )
    .await?;
    assert_eq!(callback.status, StatusCode::OK);
    assert_eq!(callback.text_field(&["auth_mode"]).as_deref(), Some("oidc"));
    let session = session_from_reply(&callback)?;
    assert!(callback.raw_set_cookie(SESSION_COOKIE).is_some_and(
        |cookie| cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Strict")
    ));
    let (exchanges, _, verifier) = idp.statistics();
    assert_eq!(exchanges, 1);
    let verifier = verifier.ok_or_else(|| test_error("missing recorded code_verifier"))?;
    assert_eq!(
        URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes())),
        challenge
    );
    let oidc_user_subject: String =
        sqlx::query_scalar("SELECT oidc_subject FROM users WHERE id = $1 AND oidc_issuer = $2")
            .bind(session.user_id.as_uuid())
            .bind(&issuer)
            .fetch_one(&owner)
            .await?;
    assert_eq!(oidc_user_subject, "oidc-user-1");

    // Refresh token is encrypted with KEK + session_id_sha256 AAD.
    let session_hash = sha256_hex(session.cookie_token.as_bytes());
    let encrypted_row: Option<EncryptedRefreshRow> = sqlx::query_as(
        "SELECT refresh_token_encrypted, refresh_token_nonce FROM bff_sessions WHERE session_id_sha256 = $1",
    )
    .bind(&session_hash)
    .fetch_optional(&owner)
    .await?;
    let (ciphertext, nonce_bytes) =
        encrypted_row.ok_or_else(|| test_error("missing session row"))?;
    let ciphertext = ciphertext.ok_or_else(|| test_error("missing encrypted refresh token"))?;
    let nonce_bytes = nonce_bytes.ok_or_else(|| test_error("missing refresh nonce"))?;
    assert_ne!(ciphertext, b"refresh-1");
    let cipher = RefreshTokenCipher::new([0x44; 32]);
    let decrypted = cipher
        .decrypt(&ciphertext, &nonce_bytes, &session_hash)
        .map_err(|error| test_error(error.to_string()))?;
    assert_eq!(decrypted, b"refresh-1");

    // Session GET and callback state single-use.
    let current = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session.cookie_token),
        )]),
    )
    .await?;
    assert_eq!(current.status, StatusCode::OK);
    let replay_callback = send_get(
        &client,
        &format!("{base}/v1/auth/callback?code={code}&state={state}"),
        &HashMap::new(),
    )
    .await?;
    assert_eq!(replay_callback.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        replay_callback.text_field(&["error", "code"]).as_deref(),
        Some("INVALID_OIDC_STATE")
    );
    let provider_error = send_get(
        &client,
        &format!("{base}/v1/auth/callback?error=access_denied"),
        &HashMap::new(),
    )
    .await?;
    assert_eq!(provider_error.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        provider_error.text_field(&["error", "code"]).as_deref(),
        Some("OIDC_ERROR")
    );

    // 2. CSRF blocks cookie mutations without token/wrong origin.
    let missing_csrf = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([(
            "cookie",
            cookie_header(SESSION_COOKIE, &session.cookie_token),
        )]),
        &json!({}),
    )
    .await?;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    let wrong_origin = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &HashMap::from([
            (
                "cookie",
                cookie_header(SESSION_COOKIE, &session.cookie_token),
            ),
            ("x-csrf-token", session.csrf_token.clone()),
            ("origin", "https://evil.example".to_string()),
        ]),
        &json!({}),
    )
    .await?;
    assert_eq!(wrong_origin.status, StatusCode::FORBIDDEN);

    // 3. OIDC refresh rotates session id and upstream refresh token.
    sqlx::query(
        "UPDATE bff_sessions SET expires_at = now() + interval '1 minute' WHERE session_id_sha256 = $1",
    )
    .bind(&session_hash)
    .execute(&owner)
    .await?;
    let old_expiry: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&session_hash)
            .fetch_one(&owner)
            .await?;
    let refreshed = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &auth_headers(&session.cookie_token, &session.csrf_token),
        &json!({}),
    )
    .await?;
    assert_eq!(refreshed.status, StatusCode::OK);
    let new_cookie = refreshed
        .cookie_value(SESSION_COOKIE)
        .ok_or_else(|| test_error("missing rotated OIDC cookie"))?;
    assert_ne!(new_cookie, session.cookie_token);
    let new_hash = sha256_hex(new_cookie.as_bytes());
    let old_present: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bff_sessions WHERE session_id_sha256 = $1")
            .bind(&session_hash)
            .fetch_one(&owner)
            .await?;
    assert_eq!(old_present, 0);
    let new_row: Option<RotatedRefreshRow> = sqlx::query_as(
        "SELECT refresh_token_encrypted, refresh_token_nonce, expires_at \
         FROM bff_sessions WHERE session_id_sha256 = $1",
    )
    .bind(&new_hash)
    .fetch_optional(&owner)
    .await?;
    let (new_encrypted, new_nonce, new_expiry) =
        new_row.ok_or_else(|| test_error("missing rotated session row"))?;
    assert!(new_expiry > old_expiry + chrono::Duration::minutes(5));
    let new_encrypted =
        new_encrypted.ok_or_else(|| test_error("missing new encrypted refresh token"))?;
    let new_nonce = new_nonce.ok_or_else(|| test_error("missing new nonce"))?;
    let decrypted2 = cipher
        .decrypt(&new_encrypted, &new_nonce, &new_hash)
        .map_err(|error| test_error(error.to_string()))?;
    assert_eq!(decrypted2, b"refresh-2");
    assert_eq!(idp.statistics().1, 1);
    let old_cookie_refresh = send_post_json(
        &client,
        &format!("{base}/v1/auth/refresh"),
        &auth_headers(&session.cookie_token, &session.csrf_token),
        &json!({}),
    )
    .await?;
    assert_eq!(old_cookie_refresh.status, StatusCode::UNAUTHORIZED);
    let session_after_refresh = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &HashMap::from([("cookie", cookie_header(SESSION_COOKIE, &new_cookie))]),
    )
    .await?;
    assert_eq!(session_after_refresh.status, StatusCode::OK);

    // 4. Logout deletes session and returns optional RP-initiated logout URL.
    let logout = send_post_json(
        &client,
        &format!("{base}/v1/auth/logout"),
        &auth_headers(&new_cookie, &session.csrf_token),
        &json!({}),
    )
    .await?;
    assert_eq!(logout.status, StatusCode::OK);
    assert_eq!(logout.body["logged_out"], json!(true));
    let logout_url = logout
        .text_field(&["logout_url"])
        .ok_or_else(|| test_error("missing OIDC logout_url"))?;
    assert!(logout_url.contains("/logout"));
    assert!(logout_url.contains("client_id=xfeat-web"));
    let logged_out_session = send_get(
        &client,
        &format!("{base}/v1/auth/session"),
        &HashMap::from([("cookie", cookie_header(SESSION_COOKIE, &new_cookie))]),
    )
    .await?;
    assert_eq!(logged_out_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM bff_sessions").await?,
        0
    );

    // 5. JIT resolution refuses NULL/empty/local subjects.
    let oidc_provider = service_handle
        .oidc_provider()
        .ok_or_else(|| test_error("missing OIDC provider"))?;
    let user_count_before = owner_count(&owner, "SELECT count(*) FROM users").await?;
    for (issuer_value, subject_value) in [
        (None, Some("x")),
        (Some("x"), None),
        (Some("local"), Some("x")),
        (Some(" LOCAL "), Some("x")),
        (Some(""), Some("x")),
        (Some("x"), Some("")),
    ] {
        let result = oidc_provider
            .resolve_or_create_user_by_oidc(issuer_value, subject_value)
            .await;
        assert!(
            result.is_err(),
            "JIT must refuse {issuer_value:?}/{subject_value:?}"
        );
    }
    assert_eq!(
        owner_count(&owner, "SELECT count(*) FROM users").await?,
        user_count_before
    );

    // 6. Bearer JWT + JWKS auto-rotation (new kid, then same kid changed key).
    let now = Utc::now().timestamp();
    let key2 = MockKey {
        kid: "k2".to_string(),
        seed: [0x22; 32],
    };
    idp.set_keys(vec![key2.clone()]);
    let claims2 = json!({
        "iss": issuer,
        "sub": "oidc-user-2",
        "aud": "xfeat-web",
        "iat": now,
        "exp": now + 300,
    });
    let token2 = sign_jwt(&key2.seed, &key2.kid, "EdDSA", &claims2)?;
    let bearer_issue2 = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([("authorization", format!("Bearer {token2}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(bearer_issue2.status, StatusCode::CREATED);
    let bearer_ticket2 = bearer_issue2
        .text_field(&["ticket"])
        .ok_or_else(|| test_error("missing bearer ticket for user 2"))?;
    assert!(service_handle.redeem_ws_ticket(&bearer_ticket2).is_some());
    let user2_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM users WHERE oidc_issuer = $1 AND oidc_subject = 'oidc-user-2'",
    )
    .bind(&issuer)
    .fetch_one(&owner)
    .await?;

    // After JWKS was refreshed to k2 only, old k1 token is rejected.
    let old_claims = json!({
        "iss": issuer,
        "sub": "oidc-user-old",
        "aud": "xfeat-web",
        "iat": now,
        "exp": now + 300,
    });
    let old_token = sign_jwt(&key1.seed, &key1.kid, "EdDSA", &old_claims)?;
    let old_bearer = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([("authorization", format!("Bearer {old_token}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(old_bearer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        owner_count(
            &owner,
            "SELECT count(*) FROM users WHERE oidc_subject = 'oidc-user-old'"
        )
        .await?,
        0
    );

    // Same-kid key material rotation forces a JWKS refresh on signature failure.
    let key3 = MockKey {
        kid: "k2".to_string(),
        seed: [0x33; 32],
    };
    idp.set_keys(vec![key3.clone()]);
    let claims3 = json!({
        "iss": issuer,
        "sub": "oidc-user-3",
        "aud": "xfeat-web",
        "iat": now,
        "exp": now + 300,
    });
    let token3 = sign_jwt(&key3.seed, &key3.kid, "EdDSA", &claims3)?;
    let bearer_issue3 = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([("authorization", format!("Bearer {token3}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(bearer_issue3.status, StatusCode::CREATED);
    let user3_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM users WHERE oidc_issuer = $1 AND oidc_subject = 'oidc-user-3'",
    )
    .bind(&issuer)
    .fetch_one(&owner)
    .await?;

    // Expired, wrong audience/issuer and alg=none tokens are rejected.
    let expired_claims = json!({
        "iss": issuer,
        "sub": "oidc-expired",
        "aud": "xfeat-web",
        "iat": now - 600,
        "exp": now - 300,
    });
    let expired_token = sign_jwt(&key3.seed, &key3.kid, "EdDSA", &expired_claims)?;
    let wrong_aud_claims = json!({
        "iss": issuer,
        "sub": "oidc-wrong-aud",
        "aud": "another-client",
        "iat": now,
        "exp": now + 300,
    });
    let wrong_aud_token = sign_jwt(&key3.seed, &key3.kid, "EdDSA", &wrong_aud_claims)?;
    let wrong_iss_claims = json!({
        "iss": "https://other-issuer.example",
        "sub": "oidc-wrong-iss",
        "aud": "xfeat-web",
        "iat": now,
        "exp": now + 300,
    });
    let wrong_iss_token = sign_jwt(&key3.seed, &key3.kid, "EdDSA", &wrong_iss_claims)?;
    let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT","kid":"k2"}"#);
    let none_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims3)?);
    let none_token = format!("{none_header}.{none_payload}.");
    for (name, token) in [
        ("expired", expired_token),
        ("wrong_aud", wrong_aud_token),
        ("wrong_iss", wrong_iss_token),
        ("alg_none", none_token),
        ("malformed", "not-a-jwt".to_string()),
    ] {
        let reply = send_post_json(
            &client,
            &format!("{base}/v1/ws-tickets"),
            &HashMap::from([("authorization", format!("Bearer {token}"))]),
            &json!({}),
        )
        .await?;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "token case {name} must be rejected"
        );
    }

    // 7. Disabled users are refused on valid JWTs (JIT/disabled check).
    sqlx::query("UPDATE users SET is_disabled = true WHERE id = $1")
        .bind(user3_id)
        .execute(&owner)
        .await?;
    let disabled_jwt = send_post_json(
        &client,
        &format!("{base}/v1/ws-tickets"),
        &HashMap::from([("authorization", format!("Bearer {token3}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(disabled_jwt.status, StatusCode::FORBIDDEN);
    assert_eq!(
        disabled_jwt.text_field(&["error", "code"]).as_deref(),
        Some("USER_DISABLED")
    );
    let _ = user2_id;

    // 8. Run-Scoped JWT key management and rotation.
    let mut ring =
        RunScopedJwtKeyRing::generate("run-k1").map_err(|error| test_error(error.to_string()))?;
    let run_id = RunId::generate();
    let organization_id = OrganizationId::generate();
    let claims = RunScopedJwtClaims::new(
        run_id,
        organization_id,
        9,
        vec!["memory.search".to_string(), "ui.render_surface".to_string()],
        Duration::from_secs(60),
        Utc::now(),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let run_token = ring
        .sign(&claims)
        .map_err(|error| test_error(error.to_string()))?;
    assert_eq!(
        ring.verify_for_run(&run_token, run_id, 9)
            .map_err(|error| test_error(error.to_string()))?
            .kid,
        "run-k1"
    );
    assert!(matches!(
        ring.verify_for_run(&run_token, run_id, 10),
        Err(RunJwtError::FencingMismatch {
            expected: 10,
            actual: 9
        })
    ));
    ring.rotate("run-k2")
        .map_err(|error| test_error(error.to_string()))?;
    let rotated_token = ring
        .sign(&claims)
        .map_err(|error| test_error(error.to_string()))?;
    assert!(ring.verify(&run_token).is_ok());
    assert_eq!(
        ring.verify(&rotated_token)
            .map_err(|error| test_error(error.to_string()))?
            .kid,
        "run-k2"
    );
    assert!(
        ring.retire_key("run-k1")
            .map_err(|error| test_error(error.to_string()))?
    );
    assert!(matches!(
        ring.verify(&run_token),
        Err(RunJwtError::UnknownKey(_))
    ));
    assert!(ring.verify(&rotated_token).is_ok());
    assert_eq!(
        ring.public_jwks()["keys"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        1
    );

    server.shutdown().await;
    Ok(())
}
