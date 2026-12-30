//! XF-20 integration tests: RBAC/ABAC `AuthContext`, IAM REST API,
//! `Idempotency-Key` isolation/409 and `X-Min-Tx-Id` stale-read behavior.
//!
//! Run with `mise run spike:xf20:test` against the pinned PostgreSQL 19 image.

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{PgPools, PgPoolsConfig, TenantPrincipal, TenantSigner};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::{
    AuthContext, AuthError, AuthMode, AuthService, AuthServiceConfig, BootstrapIdempotencyStart,
    HttpReply, IamService, RateLimitPolicy, SessionConfig, begin_bootstrap_pg_idempotency,
    finish_bootstrap_pg_idempotency, spawn_api_server,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf20-k1";
const KEY: [u8; 32] = [0x6B; 32];
const SESSION_COOKIE: &str = "xfeat_bff_session";
const CSRF_COOKIE: &str = "xfeat_csrf";
const PUBLIC_ORIGIN: &str = "https://app.example";
const PASSWORD: &str = "correct horse battery staple";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

async fn connect_owner() -> TestResult<PgPool> {
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF20_OWNER_URL")?)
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
        .connect(&required_env("XFEAT_XF20_SUPERUSER_URL")?)
        .await?)
}

async fn connect_pools() -> TestResult<Arc<PgPools>> {
    let pools = PgPools::connect(
        &PgPoolsConfig::new(
            required_env("XFEAT_XF20_APP_URL")?,
            required_env("XFEAT_XF20_PROJECTOR_URL")?,
            required_env("XFEAT_XF20_ADMIN_URL")?,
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
            ip_max_attempts: 1000,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 100,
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
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::DELETE, url, headers, None).await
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

struct Session {
    cookie_token: String,
    csrf_token: String,
    user_id: Uuid,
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

struct Fixture {
    organization_id: Uuid,
    project1: Uuid,
    project2: Uuid,
    run_id: Uuid,
    owner: Session,
    admin: Session,
    member: Session,
    member2: Session,
    auditor: Session,
    new_user: Uuid,
    member2_id: Uuid,
    admin_id: Uuid,
    secret2: Uuid,
}

async fn seed_fixture(
    owner: &PgPool,
    superuser: &PgPool,
    client: &reqwest::Client,
    base: &str,
) -> TestResult<Fixture> {
    let password_hash = PasswordHasher::new(1)?
        .hash_password(PASSWORD.to_string())
        .await?;
    let organization_id = Uuid::now_v7();
    let organization_database = format!(
        "organization_{}",
        organization_id.to_string().replace('-', "_")
    );
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf20-shared', 'shared_cluster', 'kafka', 'xf20-dsn', 100, true)",
    )
    .execute(owner)
    .await?;
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, \
          provisioning_status, policy) \
         VALUES ($1, 'xf20-organization', 'XF-20 Organization', 'shared_cluster', 'xf20-shared', $2, 'active', '{}'::jsonb)",
    )
    .bind(organization_id)
    .bind(&organization_database)
    .execute(owner)
    .await?;
    sqlx::query(
        "INSERT INTO sync_watermarks \
         (organization_id, last_observed_tx_id, last_applied_tx_id, blocked_at_tx_id) \
         VALUES ($1, 100, 5, NULL)",
    )
    .bind(organization_id)
    .execute(superuser)
    .await?;

    let accounts = [
        ("owner@example.com", "organization_owner", "Owner"),
        ("admin@example.com", "organization_admin", "Admin"),
        ("member@example.com", "organization_member", "Member"),
        ("member2@example.com", "organization_member", "Member Two"),
        ("auditor@example.com", "organization_auditor", "Auditor"),
    ];
    let mut ids = Vec::new();
    for (login, role, display_name) in accounts {
        let user_id = Uuid::now_v7();
        ids.push(user_id);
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
            .bind(&password_hash)
            .execute(owner)
            .await?;
        let member_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organization_user_profiles \
             (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(member_id)
        .bind(login)
        .bind(display_name)
        .bind(vec![0x11_u8; 32])
        .execute(superuser)
        .await?;
        sqlx::query(
            "INSERT INTO organization_memberships (organization_id, user_id, role) \
             VALUES ($1, $2, $3)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(role)
        .execute(superuser)
        .await?;
    }
    let owner_id = ids[0];
    let admin_id = ids[1];
    let member_id = ids[2];
    let member2_id = ids[3];
    let _auditor_id = ids[4];

    let new_user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled) \
         VALUES ($1, 'local', 'newuser@example.com', false)",
    )
    .bind(new_user)
    .execute(owner)
    .await?;
    sqlx::query("INSERT INTO local_user_credentials (user_id, password_hash) VALUES ($1, $2)")
        .bind(new_user)
        .bind(&password_hash)
        .execute(owner)
        .await?;

    let project1 = Uuid::now_v7();
    let project2 = Uuid::now_v7();
    for (project_id, slug) in [(project1, "project-one"), (project2, "project-two")] {
        sqlx::query(
            "INSERT INTO projection_projects \
             (id, organization_id, owner_team_id, slug, display_name, status, source_tx_id) \
             VALUES ($1, $2, $3, $4, $4, 'active', 1)",
        )
        .bind(project_id)
        .bind(organization_id)
        .bind(Uuid::now_v7())
        .bind(slug)
        .execute(superuser)
        .await?;
    }
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_admin')",
    )
    .bind(organization_id)
    .bind(member_id)
    .bind(project1)
    .execute(superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_viewer')",
    )
    .bind(organization_id)
    .bind(member_id)
    .bind(project2)
    .execute(superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_member')",
    )
    .bind(organization_id)
    .bind(member2_id)
    .bind(project2)
    .execute(superuser)
    .await?;

    let secret2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO secrets \
         (id, organization_id, project_id, name, delivery_mode, allowed_hosts, \
          dek_encrypted, ciphertext, nonce, updated_by_user_id) \
         VALUES ($1, $2, $3, 'project-two-secret', 'egress_proxy', ARRAY['api.example.test'], \
                 decode('01','hex'), decode('02','hex'), decode('03','hex'), $4)",
    )
    .bind(secret2)
    .bind(organization_id)
    .bind(project2)
    .bind(owner_id)
    .execute(superuser)
    .await?;

    let run_id = Uuid::now_v7();
    let member_member_id: Uuid = sqlx::query_scalar(
        "SELECT organization_member_id FROM organization_user_profiles \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_id)
    .bind(member_id)
    .fetch_one(superuser)
    .await?;
    sqlx::query(
        "INSERT INTO projection_runs \
         (id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, execution_mode, status, fencing_token, \
          source_tx_id, source_system_from) \
         VALUES ($1, $2, $3, $4, $5, $6, 'remote_team', 'queued', 1, 1, now())",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(project1)
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(member_member_id)
    .execute(superuser)
    .await?;

    let owner = local_login(client, base, "owner@example.com").await?;
    let admin = local_login(client, base, "admin@example.com").await?;
    let member = local_login(client, base, "member@example.com").await?;
    let member2 = local_login(client, base, "member2@example.com").await?;
    let auditor = local_login(client, base, "auditor@example.com").await?;
    Ok(Fixture {
        organization_id,
        project1,
        project2,
        run_id,
        owner,
        admin,
        member,
        member2,
        auditor,
        new_user,
        member2_id,
        admin_id,
        secret2,
    })
}

async fn load_auth_context(
    pools: &PgPools,
    signing: &TenantSigner,
    organization_id: Uuid,
    user_id: Uuid,
) -> TestResult<Result<AuthContext, AuthError>> {
    let organization = OrganizationId::from_uuid(organization_id)
        .map_err(|error| test_error(error.to_string()))?;
    let user = UserId::from_uuid(user_id).map_err(|error| test_error(error.to_string()))?;
    let mut tenant_tx = pools
        .begin_tenant_tx(
            organization,
            TenantPrincipal::InteractiveUser(user),
            signing,
        )
        .await?;
    let loaded = AuthContext::load(tenant_tx.connection(), user, organization).await;
    tenant_tx.rollback().await?;
    Ok(loaded)
}

fn auth_load_error(result: Result<AuthContext, AuthError>) -> TestResult<AuthError> {
    match result {
        Err(error) => Ok(error),
        Ok(_) => Err(test_error("expected AuthContext::load to fail")),
    }
}

fn assert_not_organization_member(
    result: Result<AuthContext, AuthError>,
    expected_message: &str,
) -> TestResult {
    let error = auth_load_error(result)?;
    assert_eq!(error.status(), 403);
    assert_eq!(error.code(), "NOT_ORGANIZATION_MEMBER");
    assert_eq!(error.message(), expected_message);
    assert_eq!(error.reason(), None);
    Ok(())
}

async fn verify_auth_context_load_fails_closed(
    owner_pool: PgPool,
    superuser: PgPool,
    pools: Arc<PgPools>,
    signing: Arc<TenantSigner>,
) -> TestResult {
    reset_database(&owner_pool).await?;

    let organization_id = Uuid::now_v7();
    let organization_database = format!(
        "organization_{}",
        organization_id.to_string().replace('-', "_")
    );
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf20-shared', 'shared_cluster', 'kafka', 'xf20-dsn', 100, true)",
    )
    .execute(&owner_pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, \
          provisioning_status, policy) \
         VALUES ($1, 'xf20-auth-context', 'XF-20 Auth Context', 'shared_cluster', \
                 'xf20-shared', $2, 'active', '{}'::jsonb)",
    )
    .bind(organization_id)
    .bind(&organization_database)
    .execute(&owner_pool)
    .await?;

    let login_names = [
        "missing-profile@example.com",
        "erased-profile@example.com",
        "erased-profile-full@example.com",
        "missing-membership@example.com",
        "invalid-project-role@example.com",
        "missing-membership-invalid-project-role@example.com",
    ];
    let mut user_ids = Vec::with_capacity(login_names.len());
    for login in login_names {
        let user_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled) \
             VALUES ($1, 'local', $2, false)",
        )
        .bind(user_id)
        .bind(login)
        .execute(&owner_pool)
        .await?;
        user_ids.push(user_id);
    }
    let [
        missing_profile_user,
        erased_profile_user,
        erased_full_profile_user,
        missing_membership_user,
        invalid_project_role_user,
        missing_membership_invalid_project_role_user,
    ] = user_ids.as_slice()
    else {
        return Err(test_error("expected six seeded users"));
    };
    let missing_profile_user = *missing_profile_user;
    let erased_profile_user = *erased_profile_user;
    let erased_full_profile_user = *erased_full_profile_user;
    let missing_membership_user = *missing_membership_user;
    let invalid_project_role_user = *invalid_project_role_user;
    let missing_membership_invalid_project_role_user =
        *missing_membership_invalid_project_role_user;

    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name, \
          pseudonym_salt, is_erased) \
         VALUES ($1, $2, NULL, NULL, NULL, NULL, true)",
    )
    .bind(organization_id)
    .bind(erased_profile_user)
    .execute(&superuser)
    .await?;

    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name, \
          pseudonym_salt, is_erased) \
         VALUES ($1, $2, $3, 'erased-profile-full@example.com', 'Erased Full', $4, true)",
    )
    .bind(organization_id)
    .bind(erased_full_profile_user)
    .bind(Uuid::now_v7())
    .bind(vec![0x22_u8; 32])
    .execute(&superuser)
    .await?;

    for (user_id, email) in [
        (missing_membership_user, "missing-membership@example.com"),
        (
            invalid_project_role_user,
            "invalid-project-role@example.com",
        ),
        (
            missing_membership_invalid_project_role_user,
            "missing-membership-invalid-project-role@example.com",
        ),
    ] {
        sqlx::query(
            "INSERT INTO organization_user_profiles \
             (organization_id, user_id, organization_member_id, email, display_name, \
              pseudonym_salt, is_erased) \
             VALUES ($1, $2, $3, $4, $5, $6, false)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(Uuid::now_v7())
        .bind(email)
        .bind("Auth Context User")
        .bind(vec![0x11_u8; 32])
        .execute(&superuser)
        .await?;
    }

    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'organization_member')",
    )
    .bind(organization_id)
    .bind(invalid_project_role_user)
    .execute(&superuser)
    .await?;

    // The schema CHECK forbids invalid stored project roles; within one
    // transaction relax it, seed the fail-closed fixtures, and re-add it as
    // NOT VALID so failures roll back the DDL and new writes stay checked.
    let mut schema_tx = superuser.begin().await?;
    sqlx::query(
        "ALTER TABLE organization_membership_projects \
         DROP CONSTRAINT organization_membership_projects_project_role_check",
    )
    .execute(&mut *schema_tx)
    .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_owner')",
    )
    .bind(organization_id)
    .bind(invalid_project_role_user)
    .bind(Uuid::now_v7())
    .execute(&mut *schema_tx)
    .await?;
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *schema_tx)
        .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_owner')",
    )
    .bind(organization_id)
    .bind(missing_membership_invalid_project_role_user)
    .bind(Uuid::now_v7())
    .execute(&mut *schema_tx)
    .await?;
    sqlx::query("SET LOCAL session_replication_role = origin")
        .execute(&mut *schema_tx)
        .await?;
    sqlx::query(
        "ALTER TABLE organization_membership_projects \
         ADD CONSTRAINT organization_membership_projects_project_role_check \
         CHECK (project_role IN ('project_admin', 'project_member', 'project_viewer')) NOT VALID",
    )
    .execute(&mut *schema_tx)
    .await?;
    schema_tx.commit().await?;

    let profile_message = "the authenticated user has no active profile in this organization";
    let membership_message = "the authenticated user has no active membership in this organization";

    assert_not_organization_member(
        load_auth_context(&pools, &signing, organization_id, missing_profile_user).await?,
        profile_message,
    )?;
    assert_not_organization_member(
        load_auth_context(&pools, &signing, organization_id, erased_profile_user).await?,
        profile_message,
    )?;
    assert_not_organization_member(
        load_auth_context(&pools, &signing, organization_id, erased_full_profile_user).await?,
        profile_message,
    )?;
    assert_not_organization_member(
        load_auth_context(&pools, &signing, organization_id, missing_membership_user).await?,
        membership_message,
    )?;
    assert_not_organization_member(
        load_auth_context(
            &pools,
            &signing,
            organization_id,
            missing_membership_invalid_project_role_user,
        )
        .await?,
        membership_message,
    )?;

    let invalid_role_error = auth_load_error(
        load_auth_context(&pools, &signing, organization_id, invalid_project_role_user).await?,
    )?;
    assert_eq!(invalid_role_error.status(), 500);
    assert_eq!(invalid_role_error.code(), "INTERNAL_ERROR");
    assert_eq!(invalid_role_error.message(), "authentication service error");
    assert_eq!(
        invalid_role_error.reason(),
        Some("unexpected project role 'project_owner'")
    );

    let mut cleanup_tx = superuser.begin().await?;
    sqlx::query(
        "DELETE FROM organization_membership_projects \
         WHERE organization_id = $1 AND project_role = 'project_owner'",
    )
    .bind(organization_id)
    .execute(&mut *cleanup_tx)
    .await?;
    sqlx::query(
        "ALTER TABLE organization_membership_projects \
         VALIDATE CONSTRAINT organization_membership_projects_project_role_check",
    )
    .execute(&mut *cleanup_tx)
    .await?;
    cleanup_tx.commit().await?;
    Ok(())
}

#[ignore = "requires PostgreSQL 19; run mise run spike:xf20:test"]
#[tokio::test]
async fn rbac_iam_idempotency_and_watermark() -> TestResult {
    let owner_pool = connect_owner().await?;
    let superuser = connect_superuser().await?;
    reset_database(&owner_pool).await?;
    let pools = connect_pools().await?;
    let signing = signer();
    let auth = AuthService::new(local_config(), Arc::clone(&pools), Arc::clone(&signing))
        .map_err(|error| test_error(error.to_string()))?;
    let iam = IamService::new(auth.clone()).with_stale_read_timeout(Duration::from_millis(600));
    let server = spawn_api_server("127.0.0.1:0", auth, iam)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", server.address());
    let client = http_client()?;
    let fixture = seed_fixture(&owner_pool, &superuser, &client, &base).await?;
    let organization = fixture.organization_id;

    // 1. Auditor receives 403 on mutations and replay, but can read.
    let auditor_headers = auth_headers(&fixture.auditor.cookie_token, &fixture.auditor.csrf_token);
    let auditor_list = send_get(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &auditor_headers,
    )
    .await?;
    assert_eq!(auditor_list.status, StatusCode::OK);
    let auditor_mutation = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &auditor_headers,
        &json!({ "user_id": fixture.new_user, "role": "organization_member" }),
    )
    .await?;
    assert_eq!(auditor_mutation.status, StatusCode::FORBIDDEN);
    assert_eq!(
        auditor_mutation.text_field(&["error", "code"]).as_deref(),
        Some("AUDITOR_READ_ONLY")
    );
    let auditor_patch_organization = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{organization}"),
        &auditor_headers,
        &json!({ "display_name": "Auditor Attempt" }),
    )
    .await?;
    assert_eq!(auditor_patch_organization.status, StatusCode::FORBIDDEN);
    let auditor_project_mutation = send_post_json(
        &client,
        &format!("{base}/v1/projects/{}/memberships", fixture.project1),
        &auditor_headers,
        &json!({ "user_id": fixture.member2_id, "project_role": "project_member" }),
    )
    .await?;
    assert_eq!(auditor_project_mutation.status, StatusCode::FORBIDDEN);
    let auditor_profile = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &auditor_headers,
        &json!({ "display_name": "Auditor Changed" }),
    )
    .await?;
    assert_eq!(auditor_profile.status, StatusCode::FORBIDDEN);
    let auditor_grant = send_post_json(
        &client,
        &format!("{base}/v1/agent-grants"),
        &auditor_headers,
        &json!({
            "agent_id": Uuid::now_v7().to_string(),
            "project_ids": [fixture.project1.to_string()],
            "allowed_scopes": ["run:read"]
        }),
    )
    .await?;
    assert_eq!(auditor_grant.status, StatusCode::FORBIDDEN);
    let auditor_replay = send_post_json(
        &client,
        &format!("{base}/v1/runs/{}/replay", fixture.run_id),
        &auditor_headers,
        &json!({}),
    )
    .await?;
    assert_eq!(auditor_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(
        auditor_replay.text_field(&["error", "code"]).as_deref(),
        Some("RUN_REPLAY_FORBIDDEN")
    );

    // 2. organization_admin cannot assign/remove organization_owner, invite
    //    with that role, or change allow_self_approval.
    let admin_headers = auth_headers(&fixture.admin.cookie_token, &fixture.admin.csrf_token);
    let admin_assign_owner = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &admin_headers,
        &json!({ "user_id": fixture.new_user, "role": "organization_owner" }),
    )
    .await?;
    assert_eq!(admin_assign_owner.status, StatusCode::FORBIDDEN);
    assert_eq!(
        admin_assign_owner.text_field(&["error", "code"]).as_deref(),
        Some("ORGANIZATION_OWNER_REQUIRED")
    );
    let admin_demote_owner = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &admin_headers,
        &json!({ "role": "organization_admin" }),
    )
    .await?;
    assert_eq!(admin_demote_owner.status, StatusCode::FORBIDDEN);
    let admin_delete_owner = send_delete(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &admin_headers,
    )
    .await?;
    assert_eq!(admin_delete_owner.status, StatusCode::FORBIDDEN);
    let admin_invite_owner = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/invitations"),
        &admin_headers,
        &json!({ "invited_email": "new-owner@example.com", "role": "organization_owner" }),
    )
    .await?;
    assert_eq!(admin_invite_owner.status, StatusCode::FORBIDDEN);
    assert_eq!(
        admin_invite_owner.text_field(&["error", "code"]).as_deref(),
        Some("ORGANIZATION_OWNER_REQUIRED")
    );
    let admin_self_approval = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{organization}"),
        &admin_headers,
        &json!({ "policy": { "allow_self_approval": true } }),
    )
    .await?;
    assert_eq!(admin_self_approval.status, StatusCode::FORBIDDEN);
    assert_eq!(
        admin_self_approval
            .text_field(&["error", "code"])
            .as_deref(),
        Some("ALLOW_SELF_APPROVAL_OWNER_ONLY")
    );
    let stored_policy: Value = sqlx::query_scalar("SELECT policy FROM organizations WHERE id = $1")
        .bind(organization)
        .fetch_one(&superuser)
        .await?;
    assert_eq!(stored_policy.get("allow_self_approval"), None);

    // 3. organization_owner may change allow_self_approval.
    let owner_headers = auth_headers(&fixture.owner.cookie_token, &fixture.owner.csrf_token);
    let owner_self_approval = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{organization}"),
        &owner_headers,
        &json!({ "policy": { "allow_self_approval": true } }),
    )
    .await?;
    assert_eq!(owner_self_approval.status, StatusCode::OK);
    assert_eq!(
        owner_self_approval.body["policy"]["allow_self_approval"],
        json!(true)
    );
    let stored_policy: Value = sqlx::query_scalar("SELECT policy FROM organizations WHERE id = $1")
        .bind(organization)
        .fetch_one(&superuser)
        .await?;
    assert_eq!(stored_policy.get("allow_self_approval"), Some(&json!(true)));
    let admin_same_value = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{organization}"),
        &admin_headers,
        &json!({ "policy": { "allow_self_approval": true } }),
    )
    .await?;
    assert_eq!(admin_same_value.status, StatusCode::OK);
    let admin_change_value = send_patch_json(
        &client,
        &format!("{base}/v1/organizations/{organization}"),
        &admin_headers,
        &json!({ "policy": { "allow_self_approval": false } }),
    )
    .await?;
    assert_eq!(admin_change_value.status, StatusCode::FORBIDDEN);

    // 4. Last organization_owner is protected from demotion/removal.
    let demote_last_owner = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &owner_headers,
        &json!({ "role": "organization_admin" }),
    )
    .await?;
    assert_eq!(demote_last_owner.status, StatusCode::CONFLICT);
    assert_eq!(
        demote_last_owner.text_field(&["error", "code"]).as_deref(),
        Some("LAST_ORGANIZATION_OWNER")
    );
    let delete_last_owner = send_delete(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &owner_headers,
    )
    .await?;
    assert_eq!(delete_last_owner.status, StatusCode::CONFLICT);
    // Appoint a successor, demote the original owner, then re-promote it.
    let appoint_owner = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.admin_id
        ),
        &owner_headers,
        &json!({ "role": "organization_owner" }),
    )
    .await?;
    assert_eq!(appoint_owner.status, StatusCode::OK);
    let demote_original = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &owner_headers,
        &json!({ "role": "organization_admin" }),
    )
    .await?;
    assert_eq!(demote_original.status, StatusCode::OK);
    // Admin is now the promoted organization_owner and can re-appoint the original.
    let readmin_owner = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.owner.user_id
        ),
        &admin_headers,
        &json!({ "role": "organization_owner" }),
    )
    .await?;
    assert_eq!(readmin_owner.status, StatusCode::OK);
    let demote_last_again = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.admin_id
        ),
        &admin_headers,
        &json!({ "role": "organization_admin" }),
    )
    .await?;
    assert_eq!(demote_last_again.status, StatusCode::OK);

    // 5. Membership add/update/delete with profile creation and project roles.
    let add_member = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &owner_headers,
        &json!({
            "user_id": fixture.new_user,
            "role": "organization_member",
            "email": "newuser@example.com",
            "display_name": "New User",
            "project_roles": [{ "project_id": fixture.project1, "project_role": "project_member" }]
        }),
    )
    .await?;
    assert_eq!(add_member.status, StatusCode::CREATED);
    assert_eq!(
        add_member.text_field(&["role"]).as_deref(),
        Some("organization_member")
    );
    let new_membership_role: String = sqlx::query_scalar(
        "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(fixture.new_user)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(new_membership_role, "organization_member");
    let project_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_membership_projects \
         WHERE organization_id = $1 AND user_id = $2 AND project_id = $3",
    )
    .bind(organization)
    .bind(fixture.new_user)
    .bind(fixture.project1)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(project_rows, 1);
    let update_to_auditor = send_patch_json(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.new_user
        ),
        &owner_headers,
        &json!({ "role": "organization_auditor" }),
    )
    .await?;
    assert_eq!(update_to_auditor.status, StatusCode::OK);
    assert_eq!(
        update_to_auditor.text_field(&["role"]).as_deref(),
        Some("organization_auditor")
    );
    let cleared_project_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_membership_projects \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(fixture.new_user)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(cleared_project_rows, 0);
    let delete_member = send_delete(
        &client,
        &format!(
            "{base}/v1/organizations/{organization}/memberships/{}",
            fixture.new_user
        ),
        &owner_headers,
    )
    .await?;
    assert_eq!(delete_member.status, StatusCode::NO_CONTENT);
    let memberships_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(fixture.new_user)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(memberships_left, 0);

    // 6. Project memberships: project_admin on project1 can manage, viewer on project2 cannot.
    let member_headers = auth_headers(&fixture.member.cookie_token, &fixture.member.csrf_token);
    let add_project_member = send_post_json(
        &client,
        &format!("{base}/v1/projects/{}/memberships", fixture.project1),
        &member_headers,
        &json!({ "user_id": fixture.member2_id, "project_role": "project_viewer" }),
    )
    .await?;
    assert_eq!(add_project_member.status, StatusCode::CREATED);
    let patch_project_member = send_patch_json(
        &client,
        &format!(
            "{base}/v1/projects/{}/memberships/{}",
            fixture.project1, fixture.member2_id
        ),
        &member_headers,
        &json!({ "user_id": fixture.member2_id, "project_role": "project_member" }),
    )
    .await?;
    assert_eq!(patch_project_member.status, StatusCode::OK);
    let delete_project_member = send_delete(
        &client,
        &format!(
            "{base}/v1/projects/{}/memberships/{}",
            fixture.project1, fixture.member2_id
        ),
        &member_headers,
    )
    .await?;
    assert_eq!(delete_project_member.status, StatusCode::NO_CONTENT);
    let forbidden_project = send_post_json(
        &client,
        &format!("{base}/v1/projects/{}/memberships", fixture.project2),
        &member_headers,
        &json!({ "user_id": fixture.member2_id, "project_role": "project_admin" }),
    )
    .await?;
    assert_eq!(forbidden_project.status, StatusCode::FORBIDDEN);
    let list_projects = send_get(
        &client,
        &format!("{base}/v1/projects/{}/memberships", fixture.project1),
        &member_headers,
    )
    .await?;
    assert_eq!(list_projects.status, StatusCode::OK);

    // 7. /v1/me/profile read/update and ownership isolation.
    let profile_get = send_get(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member_headers,
    )
    .await?;
    assert_eq!(profile_get.status, StatusCode::OK);
    assert_eq!(
        profile_get.text_field(&["email"]).as_deref(),
        Some("member@example.com")
    );
    let profile_patch = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member_headers,
        &json!({ "display_name": "Renamed Member" }),
    )
    .await?;
    assert_eq!(profile_patch.status, StatusCode::OK);
    assert_eq!(
        profile_patch.text_field(&["display_name"]).as_deref(),
        Some("Renamed Member")
    );

    // 8. Agent grants: project_admin grants own project only; auditor cannot delete.
    let grant_body = json!({
        "agent_id": Uuid::now_v7().to_string(),
        "project_ids": [fixture.project1.to_string()],
        "allowed_scopes": ["run:read", "memory:search"]
    });
    let create_grant = send_post_json(
        &client,
        &format!("{base}/v1/agent-grants"),
        &member_headers,
        &grant_body,
    )
    .await?;
    assert_eq!(create_grant.status, StatusCode::CREATED);
    let grant_id = create_grant
        .text_field(&["id"])
        .ok_or_else(|| test_error("missing grant id"))?;
    let wrong_project_grant = send_post_json(
        &client,
        &format!("{base}/v1/agent-grants"),
        &member_headers,
        &json!({
            "agent_id": Uuid::now_v7().to_string(),
            "project_ids": [fixture.project2.to_string()],
            "allowed_scopes": ["run:read"]
        }),
    )
    .await?;
    assert_eq!(wrong_project_grant.status, StatusCode::FORBIDDEN);
    let wrong_secret_grant = send_post_json(
        &client,
        &format!("{base}/v1/agent-grants"),
        &member_headers,
        &json!({
            "agent_id": Uuid::now_v7().to_string(),
            "project_ids": [fixture.project1.to_string()],
            "allowed_scopes": ["run:read"],
            "allowed_secret_ids": [fixture.secret2.to_string()]
        }),
    )
    .await?;
    assert_eq!(wrong_secret_grant.status, StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_secret_grant.text_field(&["error", "code"]).as_deref(),
        Some("SECRET_OUT_OF_GRANT_SCOPE")
    );
    let list_grants = send_get(
        &client,
        &format!("{base}/v1/agent-grants?organization_id={organization}"),
        &member_headers,
    )
    .await?;
    assert_eq!(list_grants.status, StatusCode::OK);
    assert_eq!(
        list_grants.body["items"]
            .as_array()
            .map(Vec::len)
            .unwrap_or_default(),
        1
    );
    let auditor_delete_grant = send_delete(
        &client,
        &format!("{base}/v1/agent-grants/{grant_id}"),
        &auditor_headers,
    )
    .await?;
    assert_eq!(auditor_delete_grant.status, StatusCode::FORBIDDEN);
    let delete_grant = send_delete(
        &client,
        &format!("{base}/v1/agent-grants/{grant_id}"),
        &member_headers,
    )
    .await?;
    assert_eq!(delete_grant.status, StatusCode::NO_CONTENT);
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT revoked_at FROM agent_grants WHERE organization_id = $1 AND id = $2",
    )
    .bind(organization)
    .bind(Uuid::parse_str(&grant_id).map_err(|error| test_error(error.to_string()))?)
    .fetch_one(&superuser)
    .await?;
    assert!(revoked_at.is_some());

    // 9. Idempotency-Key: same-body replay, 409 mismatch, isolation between users.
    let member_idem_headers = {
        let mut headers = auth_headers(&fixture.member.cookie_token, &fixture.member.csrf_token);
        headers.insert("idempotency-key", "shared-key-1".to_string());
        headers
    };
    let member2_idem_headers = {
        let mut headers = auth_headers(&fixture.member2.cookie_token, &fixture.member2.csrf_token);
        headers.insert("idempotency-key", "shared-key-1".to_string());
        headers
    };
    let first = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member_idem_headers,
        &json!({ "display_name": "Idem A" }),
    )
    .await?;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        first.text_field(&["display_name"]).as_deref(),
        Some("Idem A")
    );
    let replay = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member_idem_headers,
        &json!({ "display_name": "Idem A" }),
    )
    .await?;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(
        replay.text_field(&["display_name"]).as_deref(),
        Some("Idem A")
    );
    assert_eq!(
        replay.header("idempotency-replayed").as_deref(),
        Some("true")
    );
    let conflict = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member_idem_headers,
        &json!({ "display_name": "Idem A changed" }),
    )
    .await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(
        conflict.text_field(&["error", "code"]).as_deref(),
        Some("IDEMPOTENCY_KEY_MISMATCH")
    );
    let other_user_same_key = send_patch_json(
        &client,
        &format!("{base}/v1/me/profile?organization_id={organization}"),
        &member2_idem_headers,
        &json!({ "display_name": "Idem B" }),
    )
    .await?;
    assert_eq!(other_user_same_key.status, StatusCode::OK);
    assert_eq!(
        other_user_same_key.text_field(&["display_name"]).as_deref(),
        Some("Idem B")
    );
    let member_display: String = sqlx::query_scalar(
        "SELECT display_name FROM organization_user_profiles \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(fixture.member.user_id)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(member_display, "Idem A");
    let idem_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT principal_id, idempotency_key FROM idempotency_keys \
         WHERE organization_id = $1 ORDER BY principal_id",
    )
    .bind(organization)
    .fetch_all(&superuser)
    .await?;
    assert_eq!(idem_rows.len(), 2);
    assert!(idem_rows.iter().any(|(principal, key)| {
        principal == &format!("user:{}", fixture.member.user_id) && key == "shared-key-1"
    }));
    assert!(idem_rows.iter().any(|(principal, key)| {
        principal == &format!("user:{}", fixture.member2.user_id) && key == "shared-key-1"
    }));
    // Resource creation replay must not create a second invitation or token.
    let invite_headers = {
        let mut headers = auth_headers(&fixture.owner.cookie_token, &fixture.owner.csrf_token);
        headers.insert("idempotency-key", "invite-key-1".to_string());
        headers
    };
    let invite_body = json!({
        "invited_email": "idem@example.com",
        "role": "organization_member",
        "initial_project_roles": []
    });
    let invite_first = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/invitations"),
        &invite_headers,
        &invite_body,
    )
    .await?;
    assert_eq!(invite_first.status, StatusCode::CREATED);
    let invite_replay = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/invitations"),
        &invite_headers,
        &invite_body,
    )
    .await?;
    assert_eq!(invite_replay.status, StatusCode::CREATED);
    assert_eq!(
        invite_first.text_field(&["id"]),
        invite_replay.text_field(&["id"])
    );
    assert_eq!(
        invite_first.text_field(&["token"]),
        invite_replay.text_field(&["token"])
    );
    let invitation_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_invitations \
         WHERE organization_id = $1 AND invited_email = 'idem@example.com'",
    )
    .bind(organization)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(invitation_count, 1);
    let invite_conflict = send_post_json(
        &client,
        &format!("{base}/v1/organizations/{organization}/invitations"),
        &invite_headers,
        &json!({
            "invited_email": "different@example.com",
            "role": "organization_member",
            "initial_project_roles": []
        }),
    )
    .await?;
    assert_eq!(invite_conflict.status, StatusCode::CONFLICT);

    // 10. X-Min-Tx-Id: timeout 504, allow-stale 200, wait until watermark catches up.
    let mut stale_timeout_headers = owner_headers.clone();
    stale_timeout_headers.insert("x-min-tx-id", "10".to_string());
    let timeout_reply = send_get(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &stale_timeout_headers,
    )
    .await?;
    assert_eq!(timeout_reply.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        timeout_reply.text_field(&["error", "code"]).as_deref(),
        Some("STALE_READ_TIMEOUT")
    );
    assert_eq!(timeout_reply.header("retry-after").as_deref(), Some("1"));
    assert_eq!(
        timeout_reply.header("x-watermark-tx-id").as_deref(),
        Some("5")
    );
    let mut allow_stale_headers = owner_headers.clone();
    allow_stale_headers.insert("x-min-tx-id", "10".to_string());
    allow_stale_headers.insert("x-allow-stale-read", "true".to_string());
    let stale_reply = send_get(
        &client,
        &format!("{base}/v1/organizations/{organization}/memberships"),
        &allow_stale_headers,
    )
    .await?;
    assert_eq!(stale_reply.status, StatusCode::OK);
    assert_eq!(stale_reply.header("x-stale-read").as_deref(), Some("true"));
    assert_eq!(
        stale_reply.header("x-watermark-tx-id").as_deref(),
        Some("5")
    );
    let mut wait_headers = owner_headers.clone();
    wait_headers.insert("x-min-tx-id", "6".to_string());
    let url = format!("{base}/v1/organizations/{organization}/memberships");
    let wait_client = client.clone();
    let pending = tokio::spawn(async move { send_get(&wait_client, &url, &wait_headers).await });
    tokio::time::sleep(Duration::from_millis(120)).await;
    sqlx::query("UPDATE sync_watermarks SET last_applied_tx_id = 6 WHERE organization_id = $1")
        .bind(organization)
        .execute(&superuser)
        .await?;
    let wait_reply = pending
        .await
        .map_err(|error| test_error(error.to_string()))??;
    assert_eq!(wait_reply.status, StatusCode::OK);
    assert_eq!(wait_reply.header("x-stale-read"), None);
    assert_eq!(wait_reply.header("x-watermark-tx-id").as_deref(), Some("6"));

    // 11. Global bootstrap_idempotency_keys helper: replay, 409 and principal isolation.
    let bootstrap_principal_a = format!("user:{}", Uuid::now_v7());
    let bootstrap_principal_b = format!("user:{}", Uuid::now_v7());
    let bootstrap_body = br#"{"slug":"a"}"#;
    let mut tx = pools.app().begin().await?;
    let pending = match begin_bootstrap_pg_idempotency(
        &mut tx,
        &bootstrap_principal_a,
        "POST",
        "/v1/organizations",
        Some("bootstrap-key"),
        bootstrap_body,
        Duration::from_secs(60),
    )
    .await?
    {
        BootstrapIdempotencyStart::Execute(Some(pending)) => pending,
        _ => return Err(test_error("expected fresh bootstrap idempotency claim")),
    };
    let reply = HttpReply {
        status: 201,
        body: json!({ "id": "organization-a" }),
    };
    finish_bootstrap_pg_idempotency(&mut tx, &Some(pending), &reply).await?;
    tx.commit().await?;

    let mut tx = pools.app().begin().await?;
    match begin_bootstrap_pg_idempotency(
        &mut tx,
        &bootstrap_principal_a,
        "POST",
        "/v1/organizations",
        Some("bootstrap-key"),
        bootstrap_body,
        Duration::from_secs(60),
    )
    .await?
    {
        BootstrapIdempotencyStart::Replayed(replayed) => {
            assert_eq!(replayed.status, 201);
            assert_eq!(replayed.body, json!({ "id": "organization-a" }));
        }
        _ => return Err(test_error("expected bootstrap replay")),
    }
    tx.rollback().await?;

    let mut tx = pools.app().begin().await?;
    match begin_bootstrap_pg_idempotency(
        &mut tx,
        &bootstrap_principal_a,
        "POST",
        "/v1/organizations",
        Some("bootstrap-key"),
        br#"{"slug":"different"}"#,
        Duration::from_secs(60),
    )
    .await
    {
        Err(error) => {
            assert_eq!(error.status(), 409);
            assert_eq!(error.code(), "IDEMPOTENCY_KEY_MISMATCH");
        }
        _ => return Err(test_error("expected bootstrap idempotency conflict")),
    }
    tx.rollback().await?;

    let mut tx = pools.app().begin().await?;
    let pending_b = match begin_bootstrap_pg_idempotency(
        &mut tx,
        &bootstrap_principal_b,
        "POST",
        "/v1/organizations",
        Some("bootstrap-key"),
        br#"{"slug":"b"}"#,
        Duration::from_secs(60),
    )
    .await?
    {
        BootstrapIdempotencyStart::Execute(Some(pending)) => pending,
        _ => return Err(test_error("expected isolated bootstrap claim for user B")),
    };
    let reply_b = HttpReply {
        status: 201,
        body: json!({ "id": "organization-b" }),
    };
    finish_bootstrap_pg_idempotency(&mut tx, &Some(pending_b), &reply_b).await?;
    tx.commit().await?;
    let bootstrap_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM bootstrap_idempotency_keys")
        .fetch_one(&superuser)
        .await?;
    assert_eq!(bootstrap_rows, 2);

    // 12. Clean shutdown.
    server.shutdown().await;
    verify_auth_context_load_fails_closed(
        owner_pool.clone(),
        superuser.clone(),
        Arc::clone(&pools),
        Arc::clone(&signing),
    )
    .await?;
    Ok(())
}

#[test]
fn openapi_contract_covers_xf20_routes() -> TestResult {
    let contract = include_str!("../../../api/openapi.yaml");
    assert!(contract.contains("openapi: 3.1.0"));
    for route in [
        "/v1/organizations/{organization_id}",
        "/v1/organizations/{organization_id}/memberships",
        "/v1/organizations/{organization_id}/memberships/{user_id}",
        "/v1/organizations/{organization_id}/invitations",
        "/v1/projects/{project_id}/memberships",
        "/v1/projects/{project_id}/memberships/{user_id}",
        "/v1/me/profile",
        "/v1/agent-grants",
        "/v1/agent-grants/{grant_id}",
        "/v1/runs/{run_id}/replay",
    ] {
        assert!(contract.contains(route), "OpenAPI path missing: {route}");
    }
    for header in [
        "Idempotency-Key",
        "X-Tx-Id",
        "X-Min-Tx-Id",
        "X-Allow-Stale-Read",
        "X-Stale-Read",
    ] {
        assert!(
            contract.contains(header),
            "OpenAPI header missing: {header}"
        );
    }
    for code in [
        "IDEMPOTENCY_KEY_MISMATCH",
        "STALE_READ_TIMEOUT",
        "AUDITOR_READ_ONLY",
        "ORGANIZATION_OWNER_REQUIRED",
        "ALLOW_SELF_APPROVAL_OWNER_ONLY",
        "LAST_ORGANIZATION_OWNER",
    ] {
        assert!(
            contract.contains(code),
            "OpenAPI error code missing: {code}"
        );
    }
    Ok(())
}
