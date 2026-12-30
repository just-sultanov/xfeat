//! XF-21 integration tests: organizations bootstrap/children/policy-floor,
//! invitations, projects/effective policy, teams/team_memberships, agents,
//! tasks/DAG, runs/cancel/manifest and audit events.
//!
//! Run with `mise run spike:xf21:test` against PostgreSQL 19 + XTDB 2.2.1.

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::error::Error;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer;
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use uuid::Uuid;
use xfeat_pg::{PgPools, PgPoolsConfig, TenantSigner};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::{
    AuthMode, AuthService, AuthServiceConfig, BootstrapPolicy, IamService, OidcConfig,
    RateLimitPolicy, SessionConfig, spawn_api_server,
};
use xfeat_xtdb::{
    LocalClusterSettings, XtdbClusterConfig, XtdbClusterConnection, XtdbClusterRow,
    XtdbTenantRouter, organization_database_name,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf21-k1";
const KEY: [u8; 32] = [0x7A; 32];
const SESSION_COOKIE: &str = "xfeat_bff_session";
const CSRF_COOKIE: &str = "xfeat_csrf";
const PUBLIC_ORIGIN: &str = "https://app.example";
const PASSWORD: &str = "correct horse battery staple";
const INVITEE_PASSWORD: &str = "invitee-password";
const RACE_PASSWORD: &str = "race-password";
const INVALID_TOKEN_PASSWORD: &str = "not-a-token";
const OIDC_ISSUER: &str = "https://idp.example";
const OIDC_CLIENT_ID: &str = "xfeat-web";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

async fn connect_owner() -> TestResult<PgPool> {
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF21_OWNER_URL")?)
        .await?;
    xfeat_pg::MIGRATOR
        .run(&owner)
        .await
        .map_err(|error| test_error(format!("migration failed: {error}")))?;
    Ok(owner)
}

async fn connect_superuser() -> TestResult<PgPool> {
    Ok(PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF21_SUPERUSER_URL")?)
        .await?)
}

async fn connect_pools() -> TestResult<Arc<PgPools>> {
    let pools = PgPools::connect(
        &PgPoolsConfig::new(
            required_env("XFEAT_XF21_APP_URL")?,
            required_env("XFEAT_XF21_PROJECTOR_URL")?,
            required_env("XFEAT_XF21_ADMIN_URL")?,
        )
        .with_max_connections(12),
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
            ip_max_attempts: 10_000,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 10_000,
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

fn oidc_config(jwks_uri: String) -> AuthServiceConfig {
    AuthServiceConfig {
        mode: AuthMode::Oidc,
        session: session_config(),
        oidc: Some(OidcConfig {
            issuer: OIDC_ISSUER.to_string(),
            client_id: OIDC_CLIENT_ID.to_string(),
            client_secret: Some("secret".to_string()),
            redirect_uri: "https://app.example/v1/auth/callback".to_string(),
            authorization_endpoint: "https://idp.example/auth".to_string(),
            token_endpoint: "https://idp.example/token".to_string(),
            jwks_uri,
            end_session_endpoint: None,
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            jwks_min_refresh_interval: Duration::from_secs(3600),
        }),
        rate_limit: RateLimitPolicy {
            ip_max_attempts: 10_000,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 10_000,
            login_base_backoff: Duration::from_millis(10),
            login_max_backoff: Duration::from_millis(20),
            entry_ttl: Duration::from_secs(3600),
        },
        argon2_pool_size: 2,
        refresh_token_kek: [0x55; 32],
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

    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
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

    fn error_code(&self) -> Option<String> {
        self.text_field(&["error", "code"])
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

async fn send_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &HashMap<&str, String>,
    body: Option<&Value>,
) -> TestResult<Reply> {
    let mut request = client.request(method, url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    into_reply(request.send().await?).await
}

async fn send_get(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::GET, url, headers, None).await
}

async fn send_post_json(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: &Value,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::POST, url, headers, Some(body)).await
}

async fn send_patch_json(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: &Value,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::PATCH, url, headers, Some(body)).await
}

async fn send_delete(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: Option<&Value>,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::DELETE, url, headers, body).await
}

fn auth_headers(cookie: &str, csrf: &str) -> HashMap<&'static str, String> {
    let mut headers = HashMap::new();
    headers.insert("cookie", format!("{SESSION_COOKIE}={cookie}"));
    headers.insert("x-csrf-token", csrf.to_string());
    headers.insert("origin", PUBLIC_ORIGIN.to_string());
    headers
}

fn with_idempotency(
    mut headers: HashMap<&'static str, String>,
    key: &str,
) -> HashMap<&'static str, String> {
    headers.insert("idempotency-key", key.to_string());
    headers
}

struct Session {
    cookie_token: String,
    csrf_token: String,
    user_id: Uuid,
}

fn headers_for(session: &Session) -> HashMap<&'static str, String> {
    auth_headers(&session.cookie_token, &session.csrf_token)
}

fn session_from_reply(reply: &Reply) -> TestResult<Session> {
    let cookie_token = reply
        .cookie_value(SESSION_COOKIE)
        .ok_or_else(|| test_error("missing session cookie"))?;
    let csrf_token = reply
        .text_field(&["csrf_token"])
        .ok_or_else(|| test_error("missing csrf_token"))?;
    let user_id = Uuid::parse_str(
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

async fn local_login(client: &reqwest::Client, base: &str, login: &str) -> TestResult<Session> {
    let reply = send_post_json(
        client,
        &format!("{base}/v1/auth/local/login"),
        &HashMap::new(),
        &json!({ "login": login, "password": PASSWORD }),
    )
    .await?;
    if reply.status != StatusCode::OK {
        return Err(test_error(format!(
            "login for {login} failed with {}: {}",
            reply.status, reply.body
        )));
    }
    session_from_reply(&reply)
}

async fn create_local_user(owner: &PgPool, login: &str, password_hash: &str) -> TestResult<Uuid> {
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

fn sign_jwt(seed: &[u8; 32], kid: &str, claims: &Value) -> TestResult<String> {
    use ed25519_dalek::SigningKey;
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let header_part = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload_part = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{header_part}.{payload_part}");
    let signing_key = SigningKey::from_bytes(seed);
    let signature = signing_key.sign(signing_input.as_bytes());
    let signature_part = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{signature_part}"))
}

#[derive(Clone)]
struct MockJwks {
    kid: String,
    seed: [u8; 32],
}

async fn jwks_handler(State(jwks): State<MockJwks>) -> Json<Value> {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&jwks.seed);
    let x = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    Json(json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "kid": jwks.kid,
            "use": "sig",
            "alg": "EdDSA",
        }]
    }))
}

async fn spawn_mock_jwks(seed: [u8; 32]) -> TestResult<(String, tokio::task::JoinHandle<()>)> {
    let router = Router::new()
        .route("/jwks", get(jwks_handler))
        .with_state(MockJwks {
            kid: "k1".to_string(),
            seed,
        });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((format!("http://{address}/jwks"), handle))
}

async fn build_router(service_pools: &PgPools) -> TestResult<Arc<XtdbTenantRouter>> {
    let xtdb_port = required_env("XFEAT_XF21_XTDB_PORT")?
        .parse::<u16>()
        .map_err(|error| test_error(error.to_string()))?;
    let row: (String, String, String, Option<i32>, bool) = sqlx::query_as(
        "SELECT id, isolation_mode, log_backend, max_databases, is_active \
         FROM xtdb_clusters WHERE id = 'xf21-local-shared'",
    )
    .fetch_one(service_pools.admin())
    .await?;
    let cluster_row = XtdbClusterRow {
        id: row.0,
        isolation_mode: row.1,
        log_backend: row.2,
        pgwire_dsn_secret_name: "xf21-dsn".to_string(),
        max_databases: row.3.and_then(|value| usize::try_from(value).ok()),
        is_active: row.4,
    };
    let config = XtdbClusterConfig::from_cluster_row(
        &cluster_row,
        XtdbClusterConnection::new("127.0.0.1", xtdb_port, "xtdb"),
        None,
        Some(LocalClusterSettings {
            root_path: "/var/lib/xtdb".to_string(),
        }),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let router =
        XtdbTenantRouter::new(vec![config]).map_err(|error| test_error(error.to_string()))?;
    Ok(Arc::new(router))
}

async fn xtdb_version(
    router: &XtdbTenantRouter,
    organization_id: Uuid,
    scope_id: &str,
) -> TestResult<i64> {
    let client = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let sql = format!(
        "SELECT CAST(version AS VARCHAR) AS version FROM dag_versions WHERE _id = '{}'",
        scope_id.replace('\'', "''")
    );
    let rows = client
        .query(&sql, &[])
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let Some(row) = rows.first() else {
        return Err(test_error(format!("missing dag_versions row {scope_id}")));
    };
    let text: String = row.try_get("version")?;
    text.parse::<i64>()
        .map_err(|error| test_error(error.to_string()))
}

#[ignore = "requires PostgreSQL 19 + XTDB 2.2.1; run mise run spike:xf21:test"]
#[tokio::test]
async fn domain_api_organizations_projects_teams_tasks_dag_and_audit() -> TestResult {
    let owner_pool = connect_owner().await?;
    let superuser = connect_superuser().await?;
    reset_database(&owner_pool).await?;
    let pools = connect_pools().await?;
    let signing = signer();
    let auth = AuthService::new(local_config(), Arc::clone(&pools), Arc::clone(&signing))
        .map_err(|error| test_error(error.to_string()))?;

    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf21-local-shared', 'shared_cluster', 'local', 'xf21-dsn', 100, true)",
    )
    .execute(&owner_pool)
    .await?;
    let router = build_router(&pools).await?;
    let iam = IamService::new(auth.clone())
        .with_xtdb(Arc::clone(&router))
        .with_bootstrap_policy(BootstrapPolicy {
            allow_self_serve_organization_creation: false,
            bootstrap_admin_emails: vec!["bootstrap@example.com".to_string()],
        })
        .with_audit_ip_hmac_key([0x21; 32]);
    let server = spawn_api_server("127.0.0.1:0", auth, iam)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", server.address());
    let client = http_client()?;

    let password_hash = PasswordHasher::new(1)?
        .hash_password(PASSWORD.to_string())
        .await?;
    let _bootstrap_user =
        create_local_user(&owner_pool, "bootstrap@example.com", &password_hash).await?;
    let owner = local_login(&client, &base, "bootstrap@example.com").await?;
    let owner_headers = headers_for(&owner);

    // 1. Self-serve disabled and email not in XFEAT_BOOTSTRAP_ADMIN_EMAILS -> 403.
    let denied_user = create_local_user(&owner_pool, "denied@example.com", &password_hash).await?;
    let _ = denied_user;
    let denied = local_login(&client, &base, "denied@example.com").await?;
    let denied_reply = send_post_json(
        &client,
        &format!("{base}/v1/organizations"),
        &headers_for(&denied),
        &json!({ "slug": "denied-organization", "display_name": "Denied Organization" }),
    )
    .await?;
    assert_eq!(denied_reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        denied_reply.error_code().as_deref(),
        Some("ORGANIZATION_BOOTSTRAP_FORBIDDEN")
    );

    // 2. Bootstrap first organization with Idempotency-Key replay and 409 mismatch.
    let organization_body = json!({
        "slug": "head-organization",
        "display_name": "Head Organization",
        "xtdb_cluster_id": "xf21-local-shared",
    });
    let idem_headers = with_idempotency(owner_headers.clone(), "organization-bootstrap-1");
    let created = send_post_json(
        &client,
        &format!("{base}/v1/organizations"),
        &idem_headers,
        &organization_body,
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.text_field(&["provisioning_status"]).as_deref(),
        Some("active")
    );
    let head_organization = Uuid::parse_str(
        &created
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing organization id"))?,
    )?;
    assert_eq!(
        created.text_field(&["xtdb_database_name"]).as_deref(),
        Some(organization_database_name(head_organization).as_str())
    );
    let replay = send_post_json(
        &client,
        &format!("{base}/v1/organizations"),
        &idem_headers,
        &organization_body,
    )
    .await?;
    assert_eq!(replay.status, StatusCode::CREATED);
    assert_eq!(
        replay.header("idempotency-replayed").as_deref(),
        Some("true")
    );
    assert_eq!(replay.text_field(&["id"]), created.text_field(&["id"]));
    let mismatch = send_post_json(
        &client,
        &format!("{base}/v1/organizations"),
        &idem_headers,
        &json!({ "slug": "other-organization", "display_name": "Other Organization" }),
    )
    .await?;
    assert_eq!(mismatch.status, StatusCode::CONFLICT);
    assert_eq!(
        mismatch.error_code().as_deref(),
        Some("IDEMPOTENCY_KEY_MISMATCH")
    );
    let role: String = sqlx::query_scalar(
        "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(head_organization)
    .bind(owner.user_id)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(role, "organization_owner");
    let profile_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_user_profiles WHERE organization_id = $1 AND user_id = $2 AND NOT is_erased",
    )
    .bind(head_organization)
    .bind(owner.user_id)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(profile_count, 1);

    let organizations =
        send_get(&client, &format!("{base}/v1/organizations"), &owner_headers).await?;
    assert_eq!(organizations.status, StatusCode::OK);
    assert_eq!(
        organizations.body["items"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        organizations.body["items"][0]["role"],
        json!("organization_owner")
    );

    // 3. PATCH organization settings via SECURITY DEFINER function.
    let patched = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}"),
        &owner_headers,
        &json!({
            "display_name": "Head Organization Updated",
            "policy": { "allow_self_approval": true },
        }),
    )
    .await?;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(
        patched.text_field(&["display_name"]).as_deref(),
        Some("Head Organization Updated")
    );
    assert_eq!(patched.body["policy"]["allow_self_approval"], json!(true));

    // 4. Invitation lifecycle: create/list/delete + local accept atomicity.
    let invitation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
        &json!({ "invited_email": "Second@Example.COM", "role": "organization_member" }),
    )
    .await?;
    assert_eq!(
        invitation.status,
        StatusCode::CREATED,
        "{}",
        invitation.body
    );
    let invitation_token = invitation
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing invitation token"))?;
    let invitations = send_get(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
    )
    .await?;
    assert_eq!(invitations.status, StatusCode::OK);
    assert_eq!(
        invitations.body["items"]
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item.get("invited_email"))
            .and_then(Value::as_str),
        Some("second@example.com")
    );
    let temp_invitation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
        &json!({ "invited_email": "temp@example.com", "role": "organization_member" }),
    )
    .await?;
    let temp_id = temp_invitation
        .text_field(&["id"])
        .ok_or_else(|| test_error("missing temp invitation id"))?;
    let deleted = send_delete(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations?invitation_id={temp_id}"),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let wrong_token = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": "not-a-token", "password": INVALID_TOKEN_PASSWORD }),
    )
    .await?;
    assert_eq!(wrong_token.status, StatusCode::UNAUTHORIZED);
    let accepted = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": invitation_token, "password": INVITEE_PASSWORD }),
    )
    .await?;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
    let second = session_from_reply(&accepted)?;
    let second_id = second.user_id;
    let accepted_at: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT accepted_at FROM organization_invitations WHERE organization_id = $1 AND invited_email = 'second@example.com'",
    )
    .bind(head_organization)
    .fetch_one(&superuser)
    .await?;
    assert!(accepted_at.is_some());
    let reuse = send_post_json(
        &client,
        &format!("{base}/v1/auth/local/accept-invitation"),
        &HashMap::new(),
        &json!({ "token": invitation_token, "password": INVITEE_PASSWORD }),
    )
    .await?;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        superuser_count(
            &superuser,
            "SELECT count(*) FROM bff_sessions WHERE user_id = $1",
            second_id
        )
        .await?,
        1
    );

    // Concurrent acceptance of the same token has exactly one winner.
    let race_invitation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
        &json!({ "invited_email": "race@example.com", "role": "organization_member" }),
    )
    .await?;
    let race_token = race_invitation
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing race token"))?;
    let race_payload = json!({ "token": race_token, "password": RACE_PASSWORD });
    let race_url = format!("{base}/v1/auth/local/accept-invitation");
    let empty_headers: HashMap<&str, String> = HashMap::new();
    let race_a = send_post_json(&client, &race_url, &empty_headers, &race_payload);
    let race_b = send_post_json(&client, &race_url, &empty_headers, &race_payload);
    let (race_a, race_b) = tokio::try_join!(race_a, race_b)?;
    assert_eq!(
        [race_a.status, race_b.status]
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        [race_a.status, race_b.status]
            .iter()
            .filter(|status| **status == StatusCode::UNAUTHORIZED)
            .count(),
        1
    );
    let race_users: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE oidc_subject = 'race@example.com'")
            .fetch_one(&superuser)
            .await?;
    assert_eq!(race_users, 1);

    // create_local_user_for_invitation() without a valid invite token -> 42501.
    let invalid_function = sqlx::query_scalar::<_, Uuid>(
        "SELECT create_local_user_for_invitation('invalid-token-hash', $1, 'invalid@example.com', 'hash')",
    )
    .bind(Uuid::now_v7())
    .fetch_one(pools.app())
    .await;
    match invalid_function {
        Ok(_) => {
            return Err(test_error(
                "invalid invitation token unexpectedly succeeded",
            ));
        }
        Err(error) => {
            let code = error
                .as_database_error()
                .and_then(|database_error| database_error.code())
                .map(|code| code.into_owned());
            assert_eq!(code.as_deref(), Some("42501"));
        }
    }

    // Rollback leaves neither a user nor a partial membership.
    let rollback_invitation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
        &json!({ "invited_email": "rollback@example.com", "role": "organization_member" }),
    )
    .await?;
    let rollback_token = rollback_invitation
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing rollback token"))?;
    let rollback_hash = xfeat_server::auth::crypto::sha256_hex(rollback_token.as_bytes());
    let rollback_user = Uuid::now_v7();
    let mut rollback_tx = pools.app().begin().await?;
    let inserted: Uuid = sqlx::query_scalar(
        "SELECT create_local_user_for_invitation($1, $2, 'rollback@example.com', 'hash')",
    )
    .bind(&rollback_hash)
    .bind(rollback_user)
    .fetch_one(&mut *rollback_tx)
    .await?;
    assert_eq!(inserted, rollback_user);
    rollback_tx.rollback().await?;
    assert_eq!(
        superuser_count(
            &superuser,
            "SELECT count(*) FROM users WHERE id = $1",
            rollback_user
        )
        .await?,
        0
    );
    let rollback_lookup: i64 =
        sqlx::query_scalar("SELECT count(*) FROM invitation_token_lookup WHERE token_sha256 = $1")
            .bind(&rollback_hash)
            .fetch_one(&superuser)
            .await?;
    assert_eq!(rollback_lookup, 1);

    // 5. OIDC invitation acceptance: mandatory case-insensitive email match, then accept.
    let oidc_invitation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/invitations"),
        &owner_headers,
        &json!({ "invited_email": "oidc-invitee@example.com", "role": "organization_member" }),
    )
    .await?;
    let oidc_token = oidc_invitation
        .text_field(&["token"])
        .ok_or_else(|| test_error("missing oidc invitation token"))?;
    let (jwks_uri, jwks_handle) = spawn_mock_jwks([0x77; 32]).await?;
    let oidc_auth = AuthService::new(
        oidc_config(jwks_uri),
        Arc::clone(&pools),
        Arc::clone(&signing),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let oidc_iam = IamService::new(oidc_auth.clone())
        .with_xtdb(Arc::clone(&router))
        .with_bootstrap_policy(BootstrapPolicy {
            allow_self_serve_organization_creation: true,
            bootstrap_admin_emails: Vec::new(),
        });
    let oidc_server = spawn_api_server("127.0.0.1:0", oidc_auth, oidc_iam)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let oidc_base = format!("http://{}", oidc_server.address());
    let now = chrono::Utc::now().timestamp();
    let wrong_claims = json!({
        "iss": OIDC_ISSUER,
        "sub": "oidc-wrong-user",
        "aud": OIDC_CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "email": "wrong@example.com",
    });
    let wrong_jwt = sign_jwt(&[0x77; 32], "k1", &wrong_claims)?;
    let wrong_accept = send_post_json(
        &client,
        &format!("{oidc_base}/v1/invitations/{oidc_token}/accept"),
        &HashMap::from([("authorization", format!("Bearer {wrong_jwt}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(wrong_accept.status, StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_accept.error_code().as_deref(),
        Some("INVITATION_EMAIL_MISMATCH")
    );
    let octal_claims = json!({
        "iss": OIDC_ISSUER,
        "sub": "oidc-right-user",
        "aud": OIDC_CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "email": "OIDC-INVITEE@Example.com",
    });
    let oidc_jwt = sign_jwt(&[0x77; 32], "k1", &octal_claims)?;
    let oidc_accept = send_post_json(
        &client,
        &format!("{oidc_base}/v1/invitations/{oidc_token}/accept"),
        &HashMap::from([("authorization", format!("Bearer {oidc_jwt}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(oidc_accept.status, StatusCode::OK, "{}", oidc_accept.body);
    assert_eq!(oidc_accept.body["role"], json!("organization_member"));
    let oidc_reuse = send_post_json(
        &client,
        &format!("{oidc_base}/v1/invitations/{oidc_token}/accept"),
        &HashMap::from([("authorization", format!("Bearer {oidc_jwt}"))]),
        &json!({}),
    )
    .await?;
    assert_eq!(oidc_reuse.status, StatusCode::UNAUTHORIZED);
    oidc_server.shutdown().await;
    jwks_handle.abort();

    // 6. Teams, team_memberships and duplicate slug 409.
    let team = send_post_json(
        &client,
        &format!("{base}/v1/teams"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "slug": "core-team",
            "display_name": "Core Team",
        }),
    )
    .await?;
    assert_eq!(team.status, StatusCode::CREATED, "{}", team.body);
    let team_id = Uuid::parse_str(
        &team
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing team id"))?,
    )?;
    let duplicate_team = send_post_json(
        &client,
        &format!("{base}/v1/teams"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "slug": "core-team",
            "display_name": "Core Team Duplicate",
        }),
    )
    .await?;
    assert_eq!(duplicate_team.status, StatusCode::CONFLICT);
    assert_eq!(
        duplicate_team.error_code().as_deref(),
        Some("SLUG_ALREADY_EXISTS")
    );
    let added_member = send_post_json(
        &client,
        &format!("{base}/v1/teams/{team_id}/members"),
        &owner_headers,
        &json!({ "user_id": second_id, "team_role": "team_member" }),
    )
    .await?;
    assert_eq!(
        added_member.status,
        StatusCode::CREATED,
        "{}",
        added_member.body
    );
    let team_members = send_get(
        &client,
        &format!("{base}/v1/teams/{team_id}/members"),
        &owner_headers,
    )
    .await?;
    assert_eq!(team_members.status, StatusCode::OK);
    assert_eq!(team_members.body["items"].as_array().map(Vec::len), Some(1));

    // 7. Child organization creation, policy floor and tenant isolation.
    let child = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/children"),
        &owner_headers,
        &json!({
            "slug": "child-organization",
            "display_name": "Child Organization",
            "owner_user_id": second_id,
        }),
    )
    .await?;
    assert_eq!(child.status, StatusCode::CREATED, "{}", child.body);
    let child_organization = Uuid::parse_str(
        &child
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing child id"))?,
    )?;
    assert_eq!(
        child.body["parent_organization_id"],
        json!(head_organization)
    );
    let children = send_get(
        &client,
        &format!("{base}/v1/organizations/{head_organization}/children"),
        &owner_headers,
    )
    .await?;
    assert_eq!(children.status, StatusCode::OK);
    assert_eq!(children.body["items"].as_array().map(Vec::len), Some(1));
    let head_owner_child_access = send_get(
        &client,
        &format!("{base}/v1/organizations/{child_organization}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(head_owner_child_access.status, StatusCode::FORBIDDEN);
    let second_headers = headers_for(&second);
    let second_child_access = send_get(
        &client,
        &format!("{base}/v1/organizations/{child_organization}"),
        &second_headers,
    )
    .await?;
    assert_eq!(second_child_access.status, StatusCode::OK);
    let child_project = send_post_json(
        &client,
        &format!("{base}/v1/projects"),
        &second_headers,
        &json!({
            "organization_id": child_organization,
            "slug": "child-project",
            "display_name": "Child Project",
        }),
    )
    .await?;
    assert_eq!(
        child_project.status,
        StatusCode::CREATED,
        "{}",
        child_project.body
    );
    let child_project_id = Uuid::parse_str(
        &child_project
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing child project id"))?,
    )?;
    let isolated = send_get(
        &client,
        &format!("{base}/v1/projects/{child_project_id}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(isolated.status, StatusCode::NOT_FOUND);
    let isolated_list = send_get(
        &client,
        &format!("{base}/v1/projects?organization_id={child_organization}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(isolated_list.status, StatusCode::FORBIDDEN);

    let floor_one = json!({
        "version": 1,
        "isolation": { "required_isolation_tier": "microvm" },
        "network": { "egress_allowlist": ["api.anthropic.com:443"] },
    });
    let floor_set = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{child_organization}/policy-floor"),
        &owner_headers,
        &json!({ "parent_policy_floor": floor_one }),
    )
    .await?;
    assert_eq!(floor_set.status, StatusCode::OK, "{}", floor_set.body);
    let floor_weaker = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{child_organization}/policy-floor"),
        &owner_headers,
        &json!({
            "parent_policy_floor": {
                "version": 1,
                "isolation": { "required_isolation_tier": "userspace_kernel" },
            }
        }),
    )
    .await?;
    assert_eq!(floor_weaker.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        floor_weaker.error_code().as_deref(),
        Some("SANDBOX_POLICY_WEAKENING")
    );
    let child_weaker = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{child_organization}"),
        &second_headers,
        &json!({
            "policy": {
                "sandbox_policy": {
                    "version": 1,
                    "isolation": { "required_isolation_tier": "userspace_kernel" },
                }
            }
        }),
    )
    .await?;
    assert_eq!(child_weaker.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 8. Projects: create, duplicate slug 409, list, effective policy.
    let project_policy = json!({
        "version": 1,
        "isolation": { "required_isolation_tier": "microvm", "allow_nested_docker": false },
        "network": { "default": "deny", "egress_allowlist": ["api.anthropic.com:443"] },
    });
    let project_one = send_post_json(
        &client,
        &format!("{base}/v1/projects"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "slug": "project-one",
            "display_name": "Project One",
            "owner_team_id": team_id,
            "require_attested_sandbox": true,
            "sandbox_policy": project_policy,
        }),
    )
    .await?;
    assert_eq!(
        project_one.status,
        StatusCode::CREATED,
        "{}",
        project_one.body
    );
    let project_one_id = Uuid::parse_str(
        &project_one
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing project one id"))?,
    )?;
    let duplicate_project = send_post_json(
        &client,
        &format!("{base}/v1/projects"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "slug": "project-one",
            "display_name": "Project One Duplicate",
        }),
    )
    .await?;
    assert_eq!(duplicate_project.status, StatusCode::CONFLICT);
    assert_eq!(
        duplicate_project.error_code().as_deref(),
        Some("SLUG_ALREADY_EXISTS")
    );
    let project_two = send_post_json(
        &client,
        &format!("{base}/v1/projects"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "slug": "project-two",
            "display_name": "Project Two",
            "owner_team_id": team_id,
        }),
    )
    .await?;
    assert_eq!(
        project_two.status,
        StatusCode::CREATED,
        "{}",
        project_two.body
    );
    let project_two_id = Uuid::parse_str(
        &project_two
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing project two id"))?,
    )?;
    let projects = send_get(
        &client,
        &format!("{base}/v1/projects?organization_id={head_organization}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(projects.status, StatusCode::OK);
    assert_eq!(projects.body["items"].as_array().map(Vec::len), Some(2));
    let effective = send_get(
        &client,
        &format!("{base}/v1/projects/{project_one_id}/effective-policy"),
        &owner_headers,
    )
    .await?;
    assert_eq!(effective.status, StatusCode::OK);
    assert_eq!(
        effective.body["isolation"]["required_isolation_tier"],
        json!("microvm")
    );
    assert_eq!(
        effective.body["network"]["egress_allowlist"],
        json!(["api.anthropic.com:443"])
    );

    // 9. Agents, tasks, retry_on_agent_error and DAG dependencies.
    let agent_one = send_post_json(
        &client,
        &format!("{base}/v1/agents"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "owner_team_id": team_id,
            "project_id": project_one_id,
            "name": "agent-one",
            "agent_runtime_kind": "mock_deterministic",
            "node_selector": {
                "allowed_sandbox_runtimes": ["kata"],
                "required_isolation_tier": "microvm"
            },
        }),
    )
    .await?;
    assert_eq!(agent_one.status, StatusCode::CREATED, "{}", agent_one.body);
    let agent_one_id = Uuid::parse_str(
        &agent_one
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing agent one id"))?,
    )?;
    let agent_two = send_post_json(
        &client,
        &format!("{base}/v1/agents"),
        &owner_headers,
        &json!({
            "organization_id": head_organization,
            "owner_team_id": team_id,
            "project_id": project_two_id,
            "name": "agent-two",
            "agent_runtime_kind": "mock_deterministic",
            "node_selector": {
                "allowed_sandbox_runtimes": ["kata"],
                "required_isolation_tier": "microvm"
            },
        }),
    )
    .await?;
    assert_eq!(agent_two.status, StatusCode::CREATED, "{}", agent_two.body);
    let agent_two_id = Uuid::parse_str(
        &agent_two
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing agent two id"))?,
    )?;

    let task_a = send_post_json(
        &client,
        &format!("{base}/v1/tasks"),
        &owner_headers,
        &json!({
            "project_id": project_one_id,
            "title": "Task A",
            "assigned_agent_id": agent_one_id,
        }),
    )
    .await?;
    assert_eq!(task_a.status, StatusCode::CREATED, "{}", task_a.body);
    assert_eq!(task_a.body["retry_on_agent_error"], json!(false));
    let task_a_id = Uuid::parse_str(
        &task_a
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing task a id"))?,
    )?;
    let task_b = send_post_json(
        &client,
        &format!("{base}/v1/tasks"),
        &owner_headers,
        &json!({
            "project_id": project_one_id,
            "title": "Task B",
            "assigned_agent_id": agent_one_id,
        }),
    )
    .await?;
    assert_eq!(task_b.status, StatusCode::CREATED, "{}", task_b.body);
    let task_b_id = Uuid::parse_str(
        &task_b
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing task b id"))?,
    )?;
    let task_b_patched = send_patch_json(
        &client,
        &format!("{base}/v1/tasks/{task_b_id}"),
        &owner_headers,
        &json!({ "retry_on_agent_error": true }),
    )
    .await?;
    assert_eq!(task_b_patched.status, StatusCode::OK);
    assert_eq!(task_b_patched.body["retry_on_agent_error"], json!(true));

    let task_c = send_post_json(
        &client,
        &format!("{base}/v1/tasks"),
        &owner_headers,
        &json!({
            "project_id": project_two_id,
            "title": "Task C",
            "assigned_agent_id": agent_two_id,
        }),
    )
    .await?;
    let task_c_id = Uuid::parse_str(
        &task_c
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing task c id"))?,
    )?;
    let task_d = send_post_json(
        &client,
        &format!("{base}/v1/tasks"),
        &owner_headers,
        &json!({
            "project_id": project_two_id,
            "title": "Task D",
            "assigned_agent_id": agent_two_id,
        }),
    )
    .await?;
    let task_d_id = Uuid::parse_str(
        &task_d
            .text_field(&["id"])
            .ok_or_else(|| test_error("missing task d id"))?,
    )?;

    let cross_project = send_post_json(
        &client,
        &format!("{base}/v1/tasks/{task_c_id}/dependencies"),
        &owner_headers,
        &json!({ "blocked_by_task_id": task_b_id }),
    )
    .await?;
    assert_eq!(cross_project.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        cross_project.error_code().as_deref(),
        Some("CROSS_PROJECT_DEPENDENCY")
    );

    // Concurrent opposite edges: exactly one wins, the other is rejected as a cycle.
    let edge_ab_url = format!("{base}/v1/tasks/{task_a_id}/dependencies");
    let edge_b_to_a_url = format!("{base}/v1/tasks/{task_b_id}/dependencies");
    let edge_ab_body = json!({ "blocked_by_task_id": task_b_id });
    let edge_b_to_a_body = json!({ "blocked_by_task_id": task_a_id });
    let edge_a = send_post_json(&client, &edge_ab_url, &owner_headers, &edge_ab_body);
    let edge_b = send_post_json(&client, &edge_b_to_a_url, &owner_headers, &edge_b_to_a_body);
    let (edge_a, edge_b) = tokio::try_join!(edge_a, edge_b)?;
    let edge_statuses = [edge_a.status, edge_b.status];
    assert_eq!(
        edge_statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count(),
        1,
        "{:?} / {:?}",
        edge_a.body,
        edge_b.body
    );
    assert_eq!(
        edge_statuses
            .iter()
            .filter(|status| **status == StatusCode::UNPROCESSABLE_ENTITY)
            .count(),
        1
    );
    let cycle_reply = if edge_a.status == StatusCode::UNPROCESSABLE_ENTITY {
        &edge_a
    } else {
        &edge_b
    };
    assert_eq!(cycle_reply.error_code().as_deref(), Some("DAG_CYCLE"));

    let edge_cd = send_post_json(
        &client,
        &format!("{base}/v1/tasks/{task_c_id}/dependencies"),
        &owner_headers,
        &json!({ "blocked_by_task_id": task_d_id }),
    )
    .await?;
    assert_eq!(edge_cd.status, StatusCode::CREATED, "{}", edge_cd.body);
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_one_id}")
        )
        .await?,
        1
    );
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_two_id}")
        )
        .await?,
        1
    );
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("teams:{head_organization}")
        )
        .await?,
        1
    );
    let removed_edge = send_delete(
        &client,
        &format!("{base}/v1/tasks/{task_c_id}/dependencies/{task_d_id}"),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(removed_edge.status, StatusCode::OK, "{}", removed_edge.body);
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_two_id}")
        )
        .await?,
        2
    );
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_one_id}")
        )
        .await?,
        1
    );

    // Concurrent team creation retries the dag_versions CAS and keeps every increment.
    let teams_url = format!("{base}/v1/teams");
    let retry_team_one_body = json!({
        "organization_id": head_organization,
        "slug": "retry-team-one",
        "display_name": "Retry Team One",
    });
    let retry_team_two_body = json!({
        "organization_id": head_organization,
        "slug": "retry-team-two",
        "display_name": "Retry Team Two",
    });
    let retry_team_three_body = json!({
        "organization_id": head_organization,
        "slug": "retry-team-three",
        "display_name": "Retry Team Three",
    });
    let retry_team_one = send_post_json(&client, &teams_url, &owner_headers, &retry_team_one_body);
    let retry_team_two = send_post_json(&client, &teams_url, &owner_headers, &retry_team_two_body);
    let retry_team_three =
        send_post_json(&client, &teams_url, &owner_headers, &retry_team_three_body);
    let (retry_team_one, retry_team_two, retry_team_three) =
        tokio::try_join!(retry_team_one, retry_team_two, retry_team_three)?;
    for created in [&retry_team_one, &retry_team_two, &retry_team_three] {
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        assert!(created.header("x-tx-id").is_some());
    }
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("teams:{head_organization}")
        )
        .await?,
        4
    );

    // Deleting a task with dependencies removes the edges and bumps project dag_versions.
    let re_added_edge = send_post_json(
        &client,
        &format!("{base}/v1/tasks/{task_c_id}/dependencies"),
        &owner_headers,
        &json!({ "blocked_by_task_id": task_d_id }),
    )
    .await?;
    assert_eq!(
        re_added_edge.status,
        StatusCode::CREATED,
        "{}",
        re_added_edge.body
    );
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_two_id}")
        )
        .await?,
        3
    );
    let deleted_task = send_delete(
        &client,
        &format!("{base}/v1/tasks/{task_d_id}"),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(
        deleted_task.status,
        StatusCode::NO_CONTENT,
        "{}",
        deleted_task.body
    );
    assert_eq!(
        xtdb_version(
            &router,
            head_organization,
            &format!("project:{project_two_id}")
        )
        .await?,
        4
    );
    let deleted_task_read = send_get(
        &client,
        &format!("{base}/v1/tasks/{task_d_id}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(deleted_task_read.status, StatusCode::NOT_FOUND);
    let dependency_client = router
        .client_for(head_organization)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let remaining_edges = dependency_client
        .query(
            &format!(
                "SELECT CAST(_id AS VARCHAR) AS id FROM task_dependencies \
                 WHERE task_id = UUID '{task_d_id}' OR blocked_by_task_id = UUID '{task_d_id}'"
            ),
            &[],
        )
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(remaining_edges.is_empty());

    // 10. Runs, cancel and basic manifest.
    let run = send_post_json(
        &client,
        &format!("{base}/v1/tasks/{task_a_id}/runs"),
        &owner_headers,
        &json!({ "execution_mode": "remote_team" }),
    )
    .await?;
    assert_eq!(run.status, StatusCode::CREATED, "{}", run.body);
    assert!(run.header("x-tx-id").is_some());
    assert_eq!(run.body["status"], json!("queued"));
    assert_eq!(
        run.body["effective_node_selector"]["required_isolation_tier"],
        json!("microvm")
    );
    assert_eq!(
        run.body["effective_node_selector"]["allowed_sandbox_runtimes"],
        json!(["kata"])
    );
    let run_id = Uuid::parse_str(
        &run.text_field(&["id"])
            .ok_or_else(|| test_error("missing run id"))?,
    )?;
    let fetched_run =
        send_get(&client, &format!("{base}/v1/runs/{run_id}"), &owner_headers).await?;
    assert_eq!(fetched_run.status, StatusCode::OK);
    assert_eq!(fetched_run.body["id"], json!(run_id));
    let task_runs = send_get(
        &client,
        &format!("{base}/v1/tasks/{task_a_id}/runs"),
        &owner_headers,
    )
    .await?;
    assert_eq!(task_runs.status, StatusCode::OK);
    assert_eq!(task_runs.body["items"].as_array().map(Vec::len), Some(1));
    let project_runs = send_get(
        &client,
        &format!("{base}/v1/runs?project_id={project_one_id}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(project_runs.status, StatusCode::OK);
    assert_eq!(project_runs.body["items"].as_array().map(Vec::len), Some(1));

    let missing_manifest = send_get(
        &client,
        &format!("{base}/v1/runs/{run_id}/manifest"),
        &owner_headers,
    )
    .await?;
    assert_eq!(missing_manifest.status, StatusCode::NOT_FOUND);
    assert_eq!(
        missing_manifest.error_code().as_deref(),
        Some("CONTEXT_MANIFEST_NOT_AVAILABLE")
    );
    let xtdb_client = router
        .client_for(head_organization)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let manifest_sql = format!(
        "INSERT INTO context_manifests RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{head_organization}', run_id: UUID '{run_id}', \
         assigned_node_id: NULL, snapshot_system_time: TIMESTAMP '2026-12-29T00:00:00.000000Z', \
         snapshot_valid_time: TIMESTAMP '2026-12-29T00:00:00.000000Z', \
         snapshot_tx_id: 1::BIGINT, task_version: 1::BIGINT, agent_profile_version: 1::BIGINT, \
         skill_bundles_pinned: '[]', skills_lock_sha256: 'lock', \
         agent_config_snapshot_s3_key: 'organizations/{head_organization}/manifests/{run_id}/agent.json', \
         agent_config_sha256: 'sha', required_isolation_tier: 'microvm', \
         selected_sandbox_runtime: 'kata', sandbox_attestation_status: 'operator_managed', \
         effective_sandbox_policy_s3_key: 'organizations/{head_organization}/manifests/{run_id}/policy.yaml', \
         sandbox_policy_sha256: 'sha', workspace_repositories: '[]', \
         sandbox_image_digest: 'sha256:00', memory_references: '[]', \
         secret_ids_bound: '[]', secret_names_bound: ['GIT_PAT', 'LLM_API_KEY'], \
         prompt_bundle_s3_key: 'organizations/{head_organization}/manifests/{run_id}/prompt.json', \
         prompt_bundle_sha256: 'sha', prompt_bundle_size_bytes: 10::BIGINT }};"
    );
    xtdb_client
        .batch_execute(&manifest_sql)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let manifest = send_get(
        &client,
        &format!("{base}/v1/runs/{run_id}/manifest"),
        &owner_headers,
    )
    .await?;
    assert_eq!(manifest.status, StatusCode::OK, "{}", manifest.body);
    assert_eq!(manifest.body["run_id"], json!(run_id));
    assert_eq!(manifest.body["required_isolation_tier"], json!("microvm"));
    assert_eq!(manifest.body["prompt_bundle_size_bytes"], json!(10));
    assert_eq!(
        manifest.body["secret_names_bound"],
        json!(["GIT_PAT", "LLM_API_KEY"])
    );

    let cancelled = send_post_json(
        &client,
        &format!("{base}/v1/runs/{run_id}/cancel"),
        &owner_headers,
        &json!({}),
    )
    .await?;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert_eq!(cancelled.body["status"], json!("cancelled"));
    assert_eq!(cancelled.body["fencing_token"], json!(1));
    assert!(cancelled.header("x-tx-id").is_some());
    let cancel_again = send_post_json(
        &client,
        &format!("{base}/v1/runs/{run_id}/cancel"),
        &owner_headers,
        &json!({}),
    )
    .await?;
    assert_eq!(cancel_again.status, StatusCode::CONFLICT);
    assert_eq!(
        cancel_again.error_code().as_deref(),
        Some("INVALID_STATE_TRANSITION")
    );
    let replay = send_post_json(
        &client,
        &format!("{base}/v1/runs/{run_id}/replay"),
        &owner_headers,
        &json!({ "replay_mode": "frozen_context" }),
    )
    .await?;
    assert_eq!(replay.status, StatusCode::CREATED, "{}", replay.body);
    assert_eq!(replay.body["replay_of_run_id"], json!(run_id));
    assert_eq!(replay.body["replay_mode"], json!("frozen_context"));
    assert_eq!(replay.body["status"], json!("queued"));

    // 11. Audit events: organization_admin+ or auditor; members are denied.
    let audit = send_get(
        &client,
        &format!("{base}/v1/audit-events?organization_id={head_organization}"),
        &owner_headers,
    )
    .await?;
    assert_eq!(audit.status, StatusCode::OK);
    let actions: Vec<String> = audit.body["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("action")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    for expected in [
        "project.create",
        "team.create",
        "task.create",
        "run.create",
        "run.cancel",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "missing audit action {expected}: {actions:?}"
        );
    }
    let member_audit = send_get(
        &client,
        &format!("{base}/v1/audit-events?organization_id={head_organization}"),
        &second_headers,
    )
    .await?;
    assert_eq!(member_audit.status, StatusCode::FORBIDDEN);
    assert_eq!(
        member_audit.error_code().as_deref(),
        Some("AUDIT_ACCESS_DENIED")
    );

    // 12. Terminal provisioning classification: no active xtdb_clusters row -> 422.
    sqlx::query("UPDATE xtdb_clusters SET is_active = false WHERE id = 'xf21-local-shared'")
        .execute(&owner_pool)
        .await?;
    let no_cluster = send_post_json(
        &client,
        &format!("{base}/v1/organizations"),
        &owner_headers,
        &json!({ "slug": "no-cluster-organization", "display_name": "No Cluster Organization" }),
    )
    .await?;
    assert_eq!(no_cluster.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        no_cluster.error_code().as_deref(),
        Some("NO_ACTIVE_XTDB_CLUSTER")
    );

    server.shutdown().await;
    pools.close().await;
    Ok(())
}

async fn superuser_count(pool: &PgPool, sql: &'static str, value: Uuid) -> TestResult<i64> {
    Ok(sqlx::query_scalar(sql).bind(value).fetch_one(pool).await?)
}

#[test]
fn openapi_contract_covers_xf21_routes() -> TestResult {
    let document = include_str!("../../../api/openapi.yaml");
    for path in [
        "/v1/organizations:",
        "/v1/organizations/{organization_id}:",
        "/v1/organizations/{organization_id}/children:",
        "/v1/organizations/{organization_id}/policy-floor:",
        "/v1/organizations/{organization_id}/invitations:",
        "/v1/invitations/{token}/accept:",
        "/v1/projects:",
        "/v1/projects/{project_id}:",
        "/v1/projects/{project_id}/effective-policy:",
        "/v1/teams:",
        "/v1/teams/{team_id}:",
        "/v1/teams/{team_id}/members:",
        "/v1/agents:",
        "/v1/agents/{agent_id}:",
        "/v1/tasks:",
        "/v1/tasks/{task_id}:",
        "/v1/tasks/{task_id}/dependencies:",
        "/v1/tasks/{task_id}/dependencies/{blocked_by_task_id}:",
        "/v1/tasks/{task_id}/runs:",
        "/v1/runs:",
        "/v1/runs/{run_id}:",
        "/v1/runs/{run_id}/cancel:",
        "/v1/runs/{run_id}/manifest:",
        "/v1/audit-events:",
    ] {
        assert!(document.contains(path), "missing OpenAPI path {path}");
    }
    for token in [
        "X-Tx-Id",
        "idempotency_key",
        "operationId: listOrganizations",
        "operationId: bootstrapOrganization",
        "operationId: acceptInvitation",
        "operationId: createProject",
        "operationId: getProjectEffectivePolicy",
        "operationId: createTeam",
        "operationId: createTask",
        "operationId: addTaskDependency",
        "operationId: createTaskRun",
        "operationId: cancelRun",
        "operationId: getRunManifest",
        "operationId: listAuditEvents",
        "DAG_CYCLE",
        "CROSS_PROJECT_DEPENDENCY",
        "SLUG_ALREADY_EXISTS",
        "INVITATION_EMAIL_MISMATCH",
        "NO_ACTIVE_XTDB_CLUSTER",
    ] {
        assert!(document.contains(token), "missing OpenAPI token {token}");
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep_test_imports() {
    let _ = (Command::new("true"), sha2::Sha256::new());
}
