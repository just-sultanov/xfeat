//! XF-26 integration tests for `internal_egress_allowlist` storage/merge/RBAC,
//! save-time `secret_proxy_bindings` target validation, platform egress policy
//! snapshots, and additive `FetchRunSecrets` binding metadata.
//!
//! Run with `mise run test:integration -- -p xfeat-server` against
//! PostgreSQL 19 + XTDB 2.2.1 (Docker).

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use common::auth::{create_local_user, local_auth_config};
use common::http::{ApiSession, build_router, rest_json, session_headers};
use common::nodes::{
    SeededNode, create_join_token, generate_csr, mtls_channel, public_tls_channel,
};
use common::postgres::{
    connect_owner_from_config, connect_pools_from_config, connect_superuser_from_config,
    reset_database, signer,
};
use common::{TestResult, sql_literal, test_error};
use reqwest::Method;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;
use xfeat_core::OrganizationId;
use xfeat_core::egress::PlatformEgressPolicy;
use xfeat_proto::worker_v1::{
    self, EnrollNodeRequest, FetchRunSecretsResponse, SecretProxyBindingMode,
    worker_service_client::WorkerServiceClient,
};
use xfeat_secrets::{PgEnvelopeSecretBackend, SecretBackend};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::iam::http::ApiServerHandle;
use xfeat_server::run_jwt::RunScopedJwtKeyRing;
use xfeat_server::worker::ca::NodeCertAuthority;
use xfeat_server::worker::grpc::{
    EnrollRateLimiter, WorkerGrpcServerHandle, WorkerGrpcService, spawn_worker_grpc_server,
};
use xfeat_server::{AuthService, BootstrapPolicy, IamService, spawn_api_server};
use xfeat_test_support::postgres::PostgresConfig;
use xfeat_test_support::stacks::{PostgresXtdbLocalStack, SharedStack};
use xfeat_xtdb::{XtdbClient, XtdbTenantRouter};

const KEY_ID: &str = "xf26-k1";
const KEY: [u8; 32] = [0x26; 32];
const JWT_SEED: [u8; 32] = [0x26; 32];
const PASSWORD: &str = "correct horse battery staple";
const CANARY_ONE: &str = "sk-ant-test-fixture-only-xf26-canary-one";
const CANARY_TWO: &str = "sk-ant-test-fixture-only-xf26-canary-two";
const CLUSTER_ID: &str = "xf26-local-shared";

static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();
static SETUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct TestEnv {
    _stack: Arc<PostgresXtdbLocalStack>,
    _config: PostgresConfig,
    owner: PgPool,
    superuser: PgPool,
    _router: Arc<XtdbTenantRouter>,
    auth: AuthService,
    _iam: IamService,
    base: String,
    http: reqwest::Client,
    session: ApiSession,
    organization_id: Uuid,
    owner_member_id: Uuid,
    xtdb: XtdbClient,
    password_hash: String,
    ca_pem: String,
    grpc_port: u16,
    grpc_server: WorkerGrpcServerHandle,
    api_server: ApiServerHandle,
}

impl TestEnv {
    fn headers(&self) -> HashMap<String, String> {
        session_headers(&self.session)
    }

    async fn shutdown(self) {
        self.grpc_server.shutdown().await;
        self.api_server.shutdown().await;
    }
}

async fn backend_with_versions(
    versions: &[(u32, u8)],
    active: u32,
) -> TestResult<Arc<dyn SecretBackend>> {
    let keys: BTreeMap<u32, [u8; 32]> = versions
        .iter()
        .map(|(version, fill)| (*version, [*fill; 32]))
        .collect();
    let backend = PgEnvelopeSecretBackend::new(keys, active)
        .map_err(|error| test_error(error.to_string()))?;
    Ok(Arc::new(backend))
}

async fn setup_with_platform(platform_policy: Option<PlatformEgressPolicy>) -> TestResult<TestEnv> {
    let backend = backend_with_versions(&[(1, 0x26)], 1).await?;
    let _setup_guard = SETUP_LOCK.lock().await;
    let stack = STACK.get_or_try_init(PostgresXtdbLocalStack::start).await?;
    let database = stack.create_isolated_database().await?;
    let configuration = database.config().clone();
    let owner = connect_owner_from_config(&configuration, 2).await?;
    let superuser = connect_superuser_from_config(&configuration, 2).await?;
    reset_database(&owner, KEY_ID, KEY).await?;
    let pools = connect_pools_from_config(&configuration, 2).await?;
    let signing = signer(KEY_ID, KEY);
    let xtdb_port = stack.xtdb_config().pgwire_port();

    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ($1, 'shared_cluster', 'local', 'xf26-dsn', 100, true)",
    )
    .bind(CLUSTER_ID)
    .execute(&owner)
    .await?;
    let router = build_router(&pools, xtdb_port, CLUSTER_ID, "xf26-dsn").await?;
    let auth = AuthService::new(
        local_auth_config(),
        Arc::clone(&pools),
        Arc::clone(&signing),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let mut iam = IamService::new(auth.clone())
        .with_xtdb(Arc::clone(&router))
        .with_bootstrap_policy(BootstrapPolicy {
            allow_self_serve_organization_creation: true,
            bootstrap_admin_emails: Vec::new(),
        })
        .with_audit_ip_hmac_key([0x26; 32])
        .with_secret_backend(backend);
    if let Some(platform_policy) = platform_policy {
        iam = iam.with_platform_egress_policy(platform_policy);
    }
    let api_server = spawn_api_server("127.0.0.1:0", auth.clone(), iam.clone())
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", api_server.address());
    let http = common::http::http_client()?;
    let hasher = PasswordHasher::new(1)?;
    let password_hash = hasher.hash_password(PASSWORD.to_string()).await?;
    let owner_user_id = create_local_user(&owner, "owner@example.com", &password_hash).await?;
    let login = auth
        .local_login("127.0.0.1", "owner@example.com", PASSWORD)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let session = ApiSession {
        cookie: login.material.session_token,
        csrf: login.material.csrf_token,
    };
    let (status, organization_value) = rest_json(
        &http,
        Method::POST,
        &format!("{base}/v1/organizations"),
        &session_headers(&session),
        Some(&json!({
            "slug": format!("xf26-organization-{}", Uuid::now_v7()),
            "display_name": "XF-26 Organization",
            "xtdb_cluster_id": CLUSTER_ID,
            "retention_days": 30
        })),
    )
    .await?;
    if status != StatusCode::CREATED {
        return Err(test_error(format!(
            "organization bootstrap failed: {status} {organization_value}"
        )));
    }
    let organization_id = Uuid::parse_str(
        organization_value["id"]
            .as_str()
            .ok_or_else(|| test_error("organization id missing"))?,
    )?;
    let owner_member_id: Uuid = sqlx::query_scalar(
        "SELECT organization_member_id FROM organization_user_profiles \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_id)
    .bind(owner_user_id)
    .fetch_one(&superuser)
    .await?;
    let _organization_core = OrganizationId::from_uuid(organization_id)?;
    let xtdb = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;

    let ca = NodeCertAuthority::generate().map_err(|error| test_error(error.to_string()))?;
    let server_cert = ca
        .issue_server_certificate(&["localhost".to_string()])
        .map_err(|error| test_error(error.to_string()))?;
    let ca_pem = ca.ca_certificate_pem().to_string();
    let jwt_keyring = Arc::new(
        RunScopedJwtKeyRing::from_seed("xf26-run-k1", JWT_SEED)
            .map_err(|error| test_error(error.to_string()))?,
    );
    let grpc_service = WorkerGrpcService::new(iam.clone(), ca.clone(), jwt_keyring)
        .with_enroll_rate_limiter(Arc::new(EnrollRateLimiter::with_limits(
            1000,
            Duration::from_secs(60),
        )));
    let grpc_server = spawn_worker_grpc_server("127.0.0.1:0", grpc_service, &server_cert)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let grpc_port = grpc_server.address().port();

    Ok(TestEnv {
        _stack: stack,
        _config: configuration,
        owner,
        superuser,
        _router: router,
        auth,
        _iam: iam,
        base,
        http,
        session,
        organization_id,
        owner_member_id,
        xtdb,
        password_hash,
        ca_pem,
        grpc_port,
        grpc_server,
        api_server,
    })
}

async fn setup() -> TestResult<TestEnv> {
    setup_with_platform(None).await
}

struct Member {
    user_id: Uuid,
    session: ApiSession,
}

impl Member {
    fn headers(&self) -> HashMap<String, String> {
        session_headers(&self.session)
    }
}

async fn login_user(env: &TestEnv, login: &str) -> TestResult<ApiSession> {
    let issued = env
        .auth
        .local_login("127.0.0.1", login, PASSWORD)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    Ok(ApiSession {
        cookie: issued.material.session_token,
        csrf: issued.material.csrf_token,
    })
}

async fn create_member(env: &TestEnv, login: &str, organization_role: &str) -> TestResult<Member> {
    let user_id = create_local_user(&env.owner, login, &env.password_hash).await?;
    let member_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(env.organization_id)
    .bind(user_id)
    .bind(member_id)
    .bind(login)
    .bind(login)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, $3)",
    )
    .bind(env.organization_id)
    .bind(user_id)
    .bind(organization_role)
    .execute(&env.superuser)
    .await?;
    let session = login_user(env, login).await?;
    Ok(Member { user_id, session })
}

async fn create_unaffiliated_user(env: &TestEnv, login: &str) -> TestResult<ApiSession> {
    let _user_id = create_local_user(&env.owner, login, &env.password_hash).await?;
    login_user(env, login).await
}

async fn put_secret(
    env: &TestEnv,
    headers: &HashMap<String, String>,
    secret_id: Uuid,
    body: &Value,
) -> TestResult<(StatusCode, Value)> {
    rest_json(
        &env.http,
        Method::PUT,
        &format!("{}/v1/secrets/{secret_id}", env.base),
        headers,
        Some(body),
    )
    .await
}

fn secret_body(
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    name: &str,
    allowed_hosts: Vec<&str>,
    value: &str,
) -> Value {
    json!({
        "project_id": project_id,
        "shareable_with_project_ids": shareable_with_project_ids,
        "name": name,
        "delivery_mode": "egress_proxy",
        "allowed_hosts": allowed_hosts,
        "value": value,
    })
}

fn binding_json(secret_id: Uuid, env_name: &str, mode: &str, url: &str) -> Value {
    json!({
        "mode": mode,
        "local_upstream_env": env_name,
        "secret_id": secret_id.to_string(),
        "upstream_url": url,
        "inject_header": "x-api-key",
    })
}

fn sandbox_policy_with_bindings(bindings: Vec<Value>) -> Value {
    json!({
        "version": 1,
        "network": {
            "default": "deny",
            "egress_allowlist": ["api.example.test:443"],
            "secret_proxy_bindings": bindings,
        }
    })
}

fn error_code(value: &Value) -> Option<&str> {
    value["error"]["code"].as_str()
}

async fn create_project(
    env: &TestEnv,
    headers: &HashMap<String, String>,
    organization_id: Uuid,
    slug_prefix: &str,
) -> TestResult<Uuid> {
    let (status, project) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        headers,
        Some(&json!({
            "organization_id": organization_id,
            "slug": format!("{slug_prefix}-{}", Uuid::now_v7()),
            "display_name": slug_prefix
        })),
    )
    .await?;
    if status != StatusCode::CREATED {
        return Err(test_error(format!(
            "project creation failed: {status} {project}"
        )));
    }
    Uuid::parse_str(
        project["id"]
            .as_str()
            .ok_or_else(|| test_error("project id missing"))?,
    )
    .map_err(Into::into)
}

async fn grant_project_role(
    env: &TestEnv,
    user_id: Uuid,
    project_id: Uuid,
    project_role: &str,
) -> TestResult {
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) VALUES ($1, $2, $3, $4)",
    )
    .bind(env.organization_id)
    .bind(user_id)
    .bind(project_id)
    .bind(project_role)
    .execute(&env.superuser)
    .await?;
    Ok(())
}

async fn create_team_and_lead(env: &TestEnv) -> TestResult<(Uuid, Member)> {
    let (status, team) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/teams", env.base),
        &env.headers(),
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-team-{}", Uuid::now_v7()),
            "display_name": "XF-26 Team"
        })),
    )
    .await?;
    if status != StatusCode::CREATED {
        return Err(test_error(format!("team creation failed: {status} {team}")));
    }
    let team_id = Uuid::parse_str(
        team["id"]
            .as_str()
            .ok_or_else(|| test_error("team id missing"))?,
    )?;
    let lead = create_member(
        env,
        &format!("team-lead-{}@example.com", Uuid::now_v7()),
        "organization_member",
    )
    .await?;
    sqlx::query(
        "INSERT INTO team_memberships (organization_id, team_id, user_id, team_role) \
         VALUES ($1, $2, $3, 'team_lead')",
    )
    .bind(env.organization_id)
    .bind(team_id)
    .bind(lead.user_id)
    .execute(&env.superuser)
    .await?;
    Ok((team_id, lead))
}

#[tokio::test]
async fn organization_internal_egress_allowlist_validation_merge_rbac_and_bootstrap() -> TestResult
{
    let env = setup().await?;
    let valid_entry = json!({
        "hostname": "api.internal.test",
        "pinned_ip_cidr": "10.0.0.0/8",
        "port": 443
    });
    let owner_headers = env.headers();
    let organization_url = format!("{}/v1/organizations/{}", env.base, env.organization_id);

    // Valid typed allowlist persists in organizations.policy.
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({ "internal_egress_allowlist": [valid_entry.clone()] })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );
    let (status, fetched) = rest_json(
        &env.http,
        Method::GET,
        &organization_url,
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert_eq!(
        fetched["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    // Malformed shapes and non-lowercase hostnames return 422 VALIDATION_FAILED
    // and leave the stored policy unchanged.
    for bad in [
        json!({}),
        json!([{"hostname": "API.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 443}]),
        json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.1/8", "port": 443}]),
        json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "0.0.0.0/0", "port": 443}]),
        json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 0}]),
        json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 443, "extra": true}]),
        json!([{"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": "443"}]),
        json!([valid_entry.clone(), valid_entry.clone()]),
    ] {
        let (status, body) = rest_json(
            &env.http,
            Method::PATCH,
            &organization_url,
            &owner_headers,
            Some(&json!({ "internal_egress_allowlist": bad })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body), Some("VALIDATION_FAILED"), "{body}");
    }
    let (_, fetched) = rest_json(
        &env.http,
        Method::GET,
        &organization_url,
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(
        fetched["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    // Merge semantics: policy updates preserve stored allowlist and other keys;
    // allowlist updates replace only that key; malformed embedded allowlist
    // fails atomically.
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({ "policy": { "allow_self_approval": true } })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"]["allow_self_approval"], json!(true));
    assert_eq!(
        body["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({ "policy": { "custom_policy_key": "kept" } })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"]["allow_self_approval"], json!(true));
    assert_eq!(body["policy"]["custom_policy_key"], json!("kept"));
    assert_eq!(
        body["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({
            "policy": { "sandbox_policy": sandbox_policy_with_bindings(Vec::new()) },
            "internal_egress_allowlist": [valid_entry.clone()]
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"]["allow_self_approval"], json!(true));
    assert_eq!(body["policy"]["custom_policy_key"], json!("kept"));
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({
            "policy": { "sandbox_policy": sandbox_policy_with_bindings(Vec::new()), "internal_egress_allowlist": "bad" }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(error_code(&body), Some("VALIDATION_FAILED"), "{body}");
    let (_, fetched) = rest_json(
        &env.http,
        Method::GET,
        &organization_url,
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(fetched["policy"]["allow_self_approval"], json!(true));
    assert_eq!(
        fetched["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    // RBAC: organization_member, organization_auditor and outsiders cannot
    // update the allowlist; the stored value stays unchanged.
    let member = create_member(&env, "member@example.com", "organization_member").await?;
    let auditor = create_member(&env, "auditor@example.com", "organization_auditor").await?;
    let outsider_session = create_unaffiliated_user(&env, "outsider@example.com").await?;
    for headers in [
        member.headers(),
        auditor.headers(),
        session_headers(&outsider_session),
    ] {
        let (status, body) = rest_json(
            &env.http,
            Method::PATCH,
            &organization_url,
            &headers,
            Some(&json!({ "internal_egress_allowlist": [] })),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (_, fetched) = rest_json(
        &env.http,
        Method::GET,
        &organization_url,
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(
        fetched["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    // Bootstrap and child organization creation validate allowlist shape.
    let bootstrap_url = format!("{}/v1/organizations", env.base);
    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &bootstrap_url,
        &owner_headers,
        Some(&json!({
            "slug": format!("xf26-invalid-bootstrap-{}", Uuid::now_v7()),
            "display_name": "Invalid Bootstrap",
            "xtdb_cluster_id": CLUSTER_ID,
            "policy": { "internal_egress_allowlist": [
                {"hostname": "API.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 443}
            ] }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(error_code(&body), Some("VALIDATION_FAILED"), "{body}");
    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &bootstrap_url,
        &owner_headers,
        Some(&json!({
            "slug": format!("xf26-valid-bootstrap-{}", Uuid::now_v7()),
            "display_name": "Valid Bootstrap",
            "xtdb_cluster_id": CLUSTER_ID,
            "policy": { "internal_egress_allowlist": [valid_entry.clone()] }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    let children_url = format!(
        "{}/v1/organizations/{}/children",
        env.base, env.organization_id
    );
    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &children_url,
        &owner_headers,
        Some(&json!({
            "slug": format!("xf26-invalid-child-{}", Uuid::now_v7()),
            "display_name": "Invalid Child",
            "policy": { "internal_egress_allowlist": [
                {"hostname": "api.internal.test", "pinned_ip_cidr": "10.0.0.0/8", "port": 0}
            ] }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(error_code(&body), Some("VALIDATION_FAILED"), "{body}");
    let (status, child) = rest_json(
        &env.http,
        Method::POST,
        &children_url,
        &owner_headers,
        Some(&json!({
            "slug": format!("xf26-valid-child-{}", Uuid::now_v7()),
            "display_name": "Valid Child",
            "policy": { "internal_egress_allowlist": [valid_entry.clone()] }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{child}");
    let child_id = Uuid::parse_str(
        child["id"]
            .as_str()
            .ok_or_else(|| test_error("child organization id missing"))?,
    )?;
    let (status, child_summary) = rest_json(
        &env.http,
        Method::GET,
        &format!("{}/v1/organizations/{child_id}", env.base),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{child_summary}");
    assert_eq!(
        child_summary["policy"]["internal_egress_allowlist"],
        json!([valid_entry])
    );

    // Policy-floor save path validates secret_proxy_bindings targets against
    // the child organization's secrets (none exist yet -> fail closed).
    let floor_url = format!("{}/v1/organizations/{}/policy-floor", env.base, child_id);
    let missing_secret = Uuid::now_v7();
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &floor_url,
        &owner_headers,
        Some(&json!({
            "parent_policy_floor": sandbox_policy_with_bindings(vec![binding_json(
                missing_secret,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        error_code(&body),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{body}"
    );

    // Accepted policy-floor save: the parent owner is also the child
    // organization's owner and can reference a secret visible in the child.
    let child_project = create_project(&env, &owner_headers, child_id, "xf26-child").await?;
    let child_secret = Uuid::now_v7();
    let mut child_secret_body = secret_body(
        Some(child_project),
        Vec::new(),
        "xf26-child-secret",
        vec!["api.example.test"],
        CANARY_ONE,
    );
    child_secret_body["organization_id"] = json!(child_id.to_string());
    let (status, body) = put_secret(&env, &owner_headers, child_secret, &child_secret_body).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &floor_url,
        &owner_headers,
        Some(&json!({
            "parent_policy_floor": sandbox_policy_with_bindings(vec![binding_json(
                child_secret,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["parent_policy_floor"]["network"]["secret_proxy_bindings"][0]["secret_id"],
        json!(child_secret.to_string())
    );
    assert!(!body.to_string().contains(CANARY_ONE));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn save_time_secret_proxy_binding_target_validation_covers_save_paths() -> TestResult {
    let env = setup().await?;
    let owner_headers = env.headers();

    // Create a project and a project-visible secret with allowed_hosts.
    let (status, project) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-project-{}", Uuid::now_v7()),
            "display_name": "XF-26 Project"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{project}");
    let project_id = Uuid::parse_str(
        project["id"]
            .as_str()
            .ok_or_else(|| test_error("project id missing"))?,
    )?;

    let secret_id = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            Some(project_id),
            Vec::new(),
            "xf26-egress-secret",
            vec!["api.example.test", "svc.example.test:8443"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let wildcard_secret = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        wildcard_secret,
        &secret_body(
            Some(project_id),
            Vec::new(),
            "xf26-wildcard-secret",
            vec!["*.example.test"],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Organization policy save accepts bare-host (443) and explicit host:port.
    let organization_url = format!("{}/v1/organizations/{}", env.base, env.organization_id);
    for (upstream_url, env_name) in [
        ("https://api.example.test", "ANTHROPIC_BASE_URL"),
        ("https://api.example.test:443", "ANTHROPIC_BASE_URL"),
        ("https://svc.example.test:8443", "OPENAI_BASE_URL"),
    ] {
        let policy = sandbox_policy_with_bindings(vec![binding_json(
            secret_id,
            env_name,
            "base_url_rewrite",
            upstream_url,
        )]);
        let (status, body) = rest_json(
            &env.http,
            Method::PATCH,
            &organization_url,
            &owner_headers,
            Some(&json!({ "policy": { "sandbox_policy": policy } })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["policy"]["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
            json!(upstream_url)
        );
    }
    let rejections = [
        binding_json(
            secret_id,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://api.example.test:8443",
        ),
        binding_json(
            secret_id,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://other.example.test",
        ),
        binding_json(
            secret_id,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://evil-api.example.test",
        ),
        binding_json(
            secret_id,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://api.example.test.evil",
        ),
        binding_json(
            wildcard_secret,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://api.example.test",
        ),
        binding_json(
            Uuid::now_v7(),
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://api.example.test",
        ),
    ];
    for bad_binding in rejections {
        let (status, body) = rest_json(
            &env.http,
            Method::PATCH,
            &organization_url,
            &owner_headers,
            Some(&json!({
                "policy": { "sandbox_policy": sandbox_policy_with_bindings(vec![bad_binding]) }
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(
            error_code(&body),
            Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
            "{body}"
        );
        assert!(!body.to_string().contains(CANARY_ONE));
        assert!(!body.to_string().contains(CANARY_TWO));
    }
    let non_https = binding_json(
        secret_id,
        "ANTHROPIC_BASE_URL",
        "base_url_rewrite",
        "http://api.example.test",
    );
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({
            "policy": { "sandbox_policy": sandbox_policy_with_bindings(vec![non_https]) }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(!body.to_string().contains(CANARY_ONE));
    // The last accepted policy remains stored after every rejection.
    let (_, fetched) = rest_json(
        &env.http,
        Method::GET,
        &organization_url,
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(
        fetched["policy"]["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://svc.example.test:8443"),
        "rejected updates must leave stored policy unchanged"
    );

    // Clear organization-level bindings so child layers can define their own.
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({ "policy": { "sandbox_policy": null } })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Project update accepts a valid binding and rejects invalid targets
    // atomically; project create rejects a cross-project secret reference.
    let project_url = format!("{}/v1/projects/{project_id}", env.base);
    let valid_project_policy = sandbox_policy_with_bindings(vec![binding_json(
        secret_id,
        "ANTHROPIC_BASE_URL",
        "base_url_rewrite",
        "https://svc.example.test:8443",
    )]);
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &project_url,
        &owner_headers,
        Some(&json!({ "sandbox_policy": valid_project_policy })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://svc.example.test:8443")
    );
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &project_url,
        &owner_headers,
        Some(&json!({
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://wrong.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        error_code(&body),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{body}"
    );
    let (_, fetched_project) =
        rest_json(&env.http, Method::GET, &project_url, &owner_headers, None).await?;
    assert_eq!(
        fetched_project["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://svc.example.test:8443")
    );

    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-cross-project-{}", Uuid::now_v7()),
            "display_name": "Cross Project",
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        error_code(&body),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{body}"
    );

    // Clear the project bindings before agent-layer save-path testing so the
    // agent policy layer is not rejected by subset/weakening checks first.
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &project_url,
        &owner_headers,
        Some(&json!({
            "sandbox_policy": { "version": 1, "network": { "default": "deny" } }
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Agent create/update save paths.
    let (status, team) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/teams", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-team-{}", Uuid::now_v7()),
            "display_name": "XF-26 Team"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{team}");
    let team_id = Uuid::parse_str(
        team["id"]
            .as_str()
            .ok_or_else(|| test_error("team id missing"))?,
    )?;
    let (status, agent) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/agents", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "owner_team_id": team_id,
            "project_id": project_id,
            "name": "XF-26 Agent",
            "agent_runtime_kind": "mock_deterministic",
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{agent}");
    let agent_id = Uuid::parse_str(
        agent["id"]
            .as_str()
            .ok_or_else(|| test_error("agent id missing"))?,
    )?;
    let agent_url = format!("{}/v1/agents/{agent_id}", env.base);
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &agent_url,
        &owner_headers,
        Some(&json!({
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test:8443"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        error_code(&body),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{body}"
    );
    let (_, fetched_agent) =
        rest_json(&env.http, Method::GET, &agent_url, &owner_headers, None).await?;
    assert_eq!(
        fetched_agent["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://api.example.test")
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn save_time_validation_requires_caller_secret_rights_and_normalizes_oracle() -> TestResult {
    let env = setup().await?;
    let owner_headers = env.headers();
    let project_a =
        create_project(&env, &owner_headers, env.organization_id, "xf26-oracle-a").await?;
    let project_b =
        create_project(&env, &owner_headers, env.organization_id, "xf26-oracle-b").await?;
    let secret_a = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_a,
        &secret_body(
            Some(project_a),
            Vec::new(),
            "xf26-oracle-secret-a",
            vec!["a.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret_b = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_b,
        &secret_body(
            Some(project_b),
            Vec::new(),
            "xf26-oracle-secret-b",
            vec!["b.example.test"],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let shared_organization_secret = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        shared_organization_secret,
        &secret_body(
            None,
            vec![project_a],
            "xf26-oracle-shared-organization",
            vec!["shared.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unshared_organization_secret = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        unshared_organization_secret,
        &secret_body(
            None,
            Vec::new(),
            "xf26-oracle-unshared-organization",
            vec!["private.example.test"],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let project_admin =
        create_member(&env, "project-admin-a@example.com", "organization_member").await?;
    grant_project_role(&env, project_admin.user_id, project_a, "project_admin").await?;
    let project_url = format!("{}/v1/projects/{project_a}", env.base);
    let valid_a = binding_json(
        secret_a,
        "ANTHROPIC_BASE_URL",
        "base_url_rewrite",
        "https://a.example.test",
    );

    // Same generic denial whether the second secret is missing, belongs to
    // another project, or is an unshared organization secret.
    let missing = Uuid::now_v7();
    let candidates = [
        binding_json(
            secret_b,
            "OPENAI_BASE_URL",
            "base_url_rewrite",
            "https://b.example.test",
        ),
        binding_json(
            missing,
            "OPENAI_BASE_URL",
            "base_url_rewrite",
            "https://b.example.test",
        ),
        binding_json(
            unshared_organization_secret,
            "OPENAI_BASE_URL",
            "base_url_rewrite",
            "https://private.example.test",
        ),
    ];
    let mut baseline: Option<(StatusCode, Value)> = None;
    for candidate in candidates {
        let (status, body) = rest_json(
            &env.http,
            Method::PATCH,
            &project_url,
            &project_admin.headers(),
            Some(&json!({
                "sandbox_policy": sandbox_policy_with_bindings(vec![
                    valid_a.clone(),
                    candidate,
                ])
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(
            error_code(&body),
            Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
            "{body}"
        );
        let rendered = body.to_string();
        assert!(!rendered.contains(&secret_b.to_string()));
        assert!(!rendered.contains(&missing.to_string()));
        assert!(!rendered.contains(&unshared_organization_secret.to_string()));
        assert!(!rendered.contains(CANARY_ONE));
        assert!(!rendered.contains(CANARY_TWO));
        if let Some((baseline_status, baseline_body)) = &baseline {
            assert_eq!(&status, baseline_status);
            assert_eq!(&body, baseline_body, "errors must not form an oracle");
        } else {
            baseline = Some((status, body));
        }
    }

    // Project-share visibility allows a project admin to bind an organization
    // secret explicitly shared with their project.
    let shared_binding = binding_json(
        shared_organization_secret,
        "ANTHROPIC_BASE_URL",
        "base_url_rewrite",
        "https://shared.example.test",
    );
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &project_url,
        &project_admin.headers(),
        Some(&json!({
            "sandbox_policy": sandbox_policy_with_bindings(vec![shared_binding])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A team lead without project rights cannot save a team-scoped agent
    // binding to a project-scoped secret.
    let (team_id, team_lead) = create_team_and_lead(&env).await?;
    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/agents", env.base),
        &team_lead.headers(),
        Some(&json!({
            "organization_id": env.organization_id,
            "owner_team_id": team_id,
            "project_id": null,
            "name": "Team-scoped agent",
            "agent_runtime_kind": "mock_deterministic",
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_a,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://a.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        error_code(&body),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{body}"
    );
    assert!(!body.to_string().contains(&secret_a.to_string()));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn update_agent_move_requires_destination_project_authorization() -> TestResult {
    let env = setup().await?;
    let owner_headers = env.headers();
    let project_a =
        create_project(&env, &owner_headers, env.organization_id, "xf26-move-a").await?;
    let project_b =
        create_project(&env, &owner_headers, env.organization_id, "xf26-move-b").await?;
    let (status, team) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/teams", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-move-team-{}", Uuid::now_v7()),
            "display_name": "Move Team"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{team}");
    let team_id = Uuid::parse_str(
        team["id"]
            .as_str()
            .ok_or_else(|| test_error("team id missing"))?,
    )?;
    let (status, agent) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/agents", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "owner_team_id": team_id,
            "project_id": project_a,
            "name": "Move Agent",
            "agent_runtime_kind": "mock_deterministic"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{agent}");
    let agent_id = Uuid::parse_str(
        agent["id"]
            .as_str()
            .ok_or_else(|| test_error("agent id missing"))?,
    )?;
    let agent_url = format!("{}/v1/agents/{agent_id}", env.base);
    let project_admin =
        create_member(&env, "move-admin-a@example.com", "organization_member").await?;
    grant_project_role(&env, project_admin.user_id, project_a, "project_admin").await?;

    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &agent_url,
        &project_admin.headers(),
        Some(&json!({ "project_id": project_b })),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (_, stored) = rest_json(&env.http, Method::GET, &agent_url, &owner_headers, None).await?;
    assert_eq!(stored["project_id"], json!(project_a.to_string()));

    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &agent_url,
        &project_admin.headers(),
        Some(&json!({ "name": "Renamed Agent" })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], json!("Renamed Agent"));
    assert_eq!(body["project_id"], json!(project_a.to_string()));

    env.shutdown().await;
    Ok(())
}

async fn seed_work_for_existing_project(
    env: &TestEnv,
    member_id: Uuid,
    project_id: Uuid,
    slug: &str,
) -> TestResult<(Uuid, Uuid)> {
    let team_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let organization_id = env.organization_id;
    let sql = format!(
        "INSERT INTO agents RECORDS {{ _id: UUID '{agent_id}', organization_id: UUID '{organization_id}', \
         owner_team_id: UUID '{team_id}', project_id: UUID '{project_id}', name: {}, \
         profile_version: 1::BIGINT, gitops_source_url: NULL, agent_runtime_kind: 'mock_deterministic', \
         model_id: 'mock-model', sandbox_image: 'sha256:abc123', node_selector: '{{}}', \
         sandbox_policy: '{{}}', skill_references: '[]', skills_lock_sha256: 'lock-sha', \
         default_repositories: '[]', capabilities: '{{}}', delegation_policy: 'auto_accept', \
         allowed_caller_project_ids: '[]', system_prompt_sha256: 'prompt-sha', is_active: true }}; \
         INSERT INTO tasks RECORDS {{ _id: UUID '{task_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', parent_task_id: NULL, title: {}, description: 'work', \
         status: 'ready', priority: 20::BIGINT, assigned_agent_id: UUID '{agent_id}', \
         node_selector: '{{}}', retry_on_agent_error: false, \
         created_by_organization_member_id: UUID '{member_id}', version: 1::BIGINT }};",
        sql_literal(slug),
        sql_literal(&format!("task-{slug}")),
    );
    env.xtdb.batch_execute(&sql).await?;
    Ok((agent_id, task_id))
}

async fn seed_work(
    env: &TestEnv,
    member_id: Uuid,
    slug: &str,
    project_policy: &Value,
    agent_policy: &Value,
) -> TestResult<(Uuid, Uuid, Uuid)> {
    let project_id = Uuid::now_v7();
    let team_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let organization_id = env.organization_id;
    let sql = format!(
        "INSERT INTO projects RECORDS {{ _id: UUID '{project_id}', organization_id: UUID '{organization_id}', \
         owner_team_id: UUID '{team_id}', slug: {}, display_name: {}, status: 'active', \
         require_attested_sandbox: false, sandbox_policy: {}, \
         created_by_organization_member_id: UUID '{member_id}' }}; \
         INSERT INTO agents RECORDS {{ _id: UUID '{agent_id}', organization_id: UUID '{organization_id}', \
         owner_team_id: UUID '{team_id}', project_id: UUID '{project_id}', name: {}, \
         profile_version: 1::BIGINT, gitops_source_url: NULL, agent_runtime_kind: 'mock_deterministic', \
         model_id: 'mock-model', sandbox_image: 'sha256:abc123', node_selector: '{{}}', \
         sandbox_policy: {}, skill_references: '[]', skills_lock_sha256: 'lock-sha', \
         default_repositories: '[]', capabilities: '{{}}', delegation_policy: 'auto_accept', \
         allowed_caller_project_ids: '[]', system_prompt_sha256: 'prompt-sha', is_active: true }}; \
         INSERT INTO tasks RECORDS {{ _id: UUID '{task_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', parent_task_id: NULL, title: {}, description: 'work', \
         status: 'ready', priority: 20::BIGINT, assigned_agent_id: UUID '{agent_id}', \
         node_selector: '{{}}', retry_on_agent_error: false, \
         created_by_organization_member_id: UUID '{member_id}', version: 1::BIGINT }};",
        sql_literal(slug),
        sql_literal(slug),
        sql_literal(&project_policy.to_string()),
        sql_literal(slug),
        sql_literal(&agent_policy.to_string()),
        sql_literal(&format!("task-{slug}")),
    );
    env.xtdb.batch_execute(&sql).await?;
    Ok((project_id, agent_id, task_id))
}

async fn enroll_node(
    env: &TestEnv,
    token: &str,
    scope: worker_v1::WorkerNodeScope,
    name: &str,
) -> TestResult<SeededNode> {
    let channel = public_tls_channel(env.grpc_port, &env.ca_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let (key, csr) = generate_csr()?;
    let request = EnrollNodeRequest {
        join_token: token.to_string(),
        name: name.to_string(),
        scope: scope as i32,
        project_id: None,
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        sandbox_runtimes: vec![worker_v1::SandboxRuntime::Kata as i32],
        installed_agent_runtimes: vec![worker_v1::AgentRuntimeKind::MockDeterministic as i32],
        max_concurrency: 8,
        labels: HashMap::new(),
        certificate_request_pem: csr,
        attestation_status: None,
    };
    let response = client
        .enroll_node(request)
        .await
        .map_err(|status| test_error(format!("EnrollNode failed: {status}")))?
        .into_inner();
    Ok(SeededNode {
        node_id: Uuid::parse_str(&response.node_id)?,
        cert_pem: response.certificate_pem,
        key_pem: key.serialize_pem(),
    })
}

async fn create_shared_node(env: &TestEnv, name: &str) -> TestResult<SeededNode> {
    let token = create_join_token(
        &env.http,
        &env.base,
        &env.session,
        &json!({ "organization_id": env.organization_id, "scope": "shared_organization" }),
    )
    .await?;
    enroll_node(
        env,
        &token,
        worker_v1::WorkerNodeScope::SharedOrganization,
        name,
    )
    .await
}

async fn seed_run(
    env: &TestEnv,
    project_id: Uuid,
    agent_id: Uuid,
    task_id: Uuid,
    node_id: Uuid,
) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    let organization_id = env.organization_id;
    let xtdb_sql = format!(
        "INSERT INTO runs RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', task_id: UUID '{task_id}', agent_id: UUID '{agent_id}', \
         triggered_by_organization_member_id: UUID '{member}', assigned_node_id: UUID '{node_id}', \
         selected_sandbox_runtime: 'kata', effective_node_selector: '{{}}', \
         execution_mode: 'remote_team', replay_of_run_id: NULL, replay_mode: NULL, \
         source_erased: false, status: 'running', fencing_token: 1::BIGINT, \
         snapshot_system_time: NULL, snapshot_valid_time: NULL, snapshot_tx_id: NULL, \
         context_manifest_id: NULL, pty_recording_s3_key: NULL, pty_recording_sha256: NULL, \
         pty_recording_size_bytes: NULL, workspace_snapshot_s3_key: NULL, \
         workspace_snapshot_sha256: NULL, workspace_snapshot_size_bytes: NULL, \
         exit_code: NULL, error_summary: NULL }};",
        member = env.owner_member_id,
    );
    env.xtdb.batch_execute(&xtdb_sql).await?;
    sqlx::query(
        "INSERT INTO run_queue \
         (run_id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, required_scope, target_node_id, \
          agent_runtime_kind, required_isolation_tier, require_attested_sandbox, \
          allowed_sandbox_runtimes, required_labels, priority, status, \
          queue_version_tx_id, attempt, resume_count, max_attempts, fencing_token) \
         VALUES ($1, $2, $3, $4, $5, $6, 'shared_organization', $7, \
                 'mock_deterministic', 'microvm', false, ARRAY['kata'], \
                 '{}'::jsonb, 20, 'leased', 0, 0, 0, 3, 1)",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(project_id)
    .bind(task_id)
    .bind(agent_id)
    .bind(env.owner_member_id)
    .bind(node_id)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO run_leases \
         (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, \
          lease_expires_at, cancel_requested, heartbeat_at) \
         VALUES ($1, $2, $3, 'kata', 1, now() + interval '1 hour', false, now())",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(node_id)
    .execute(&env.superuser)
    .await?;
    Ok(run_id)
}

async fn fetch_secrets_call(
    env: &TestEnv,
    node: &SeededNode,
    run_id: Uuid,
    secret_ids: Vec<String>,
) -> TestResult<Result<FetchRunSecretsResponse, tonic::Status>> {
    let channel = mtls_channel(env.grpc_port, &env.ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let result = client
        .fetch_run_secrets(worker_v1::FetchRunSecretsRequest {
            run_id: run_id.to_string(),
            fencing_token: 1,
            secret_ids,
        })
        .await;
    Ok(result.map(|response| response.into_inner()))
}

#[tokio::test]
async fn inherited_organization_bindings_do_not_block_project_or_team_agent_saves() -> TestResult {
    let env = setup().await?;
    let owner_headers = env.headers();
    let project_a =
        create_project(&env, &owner_headers, env.organization_id, "xf26-inherit-a").await?;
    let (project_b, agent_id, task_id) = seed_work(
        &env,
        env.owner_member_id,
        "xf26-inherit-fetch",
        &json!({}),
        &json!({}),
    )
    .await?;
    let secret_id = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            None,
            vec![project_a, project_b],
            "xf26-inherited-organization-binding",
            vec!["api.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let organization_url = format!("{}/v1/organizations/{}", env.base, env.organization_id);
    let inherited_policy = sandbox_policy_with_bindings(vec![binding_json(
        secret_id,
        "ANTHROPIC_BASE_URL",
        "base_url_rewrite",
        "https://api.example.test",
    )]);
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &organization_url,
        &owner_headers,
        Some(&json!({ "policy": { "sandbox_policy": inherited_policy } })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A valid inherited organization binding must not block project creation or
    // an unrelated display-name update when the project has no sandbox policy.
    let (status, created_project) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-inherit-new-{}", Uuid::now_v7()),
            "display_name": "Inherited Project"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{created_project}");
    let new_project_id = Uuid::parse_str(
        created_project["id"]
            .as_str()
            .ok_or_else(|| test_error("new project id missing"))?,
    )?;
    let new_project_url = format!("{}/v1/projects/{new_project_id}", env.base);
    let (status, updated) = rest_json(
        &env.http,
        Method::PATCH,
        &new_project_url,
        &owner_headers,
        Some(&json!({ "display_name": "Inherited Project Renamed" })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["display_name"], json!("Inherited Project Renamed"));

    let (status, effective) = rest_json(
        &env.http,
        Method::GET,
        &format!("{}/v1/projects/{new_project_id}/effective-policy", env.base),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{effective}");
    assert_eq!(
        effective["network"]["secret_proxy_bindings"][0]["secret_id"],
        json!(secret_id.to_string())
    );
    assert_eq!(
        effective["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://api.example.test")
    );

    // FetchRunSecrets re-checks and delivers the inherited binding.
    let node = create_shared_node(&env, "xf26-inherit-node").await?;
    let run_id = seed_run(&env, project_b, agent_id, task_id, node.node_id).await?;
    let response = fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()])
        .await?
        .map_err(|status| test_error(format!("fetch failed: {status}")))?;
    assert_eq!(response.secrets.len(), 1);
    let binding = &response.secrets[0].secret_proxy_bindings;
    assert_eq!(binding.len(), 1);
    assert_eq!(binding[0].binding_id, "ANTHROPIC_BASE_URL");
    assert_eq!(binding[0].upstream_url, "https://api.example.test");
    assert_eq!(response.secrets[0].secret_value, CANARY_ONE.as_bytes());

    // Team-scoped agent create/update with the same inherited organization
    // binding succeeds when its own agent policy has no bindings.
    let (team_id, team_lead) = create_team_and_lead(&env).await?;
    let (status, agent) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/agents", env.base),
        &team_lead.headers(),
        Some(&json!({
            "organization_id": env.organization_id,
            "owner_team_id": team_id,
            "project_id": null,
            "name": "Inherited Team Agent",
            "agent_runtime_kind": "mock_deterministic"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{agent}");
    let team_agent_id = Uuid::parse_str(
        agent["id"]
            .as_str()
            .ok_or_else(|| test_error("team agent id missing"))?,
    )?;
    let team_agent_url = format!("{}/v1/agents/{team_agent_id}", env.base);
    let (status, updated_agent) = rest_json(
        &env.http,
        Method::PATCH,
        &team_agent_url,
        &team_lead.headers(),
        Some(&json!({ "name": "Inherited Team Agent Renamed" })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{updated_agent}");
    assert_eq!(updated_agent["name"], json!("Inherited Team Agent Renamed"));

    // An unauthorized own-layer binding still fails closed with the generic
    // error and leaves the stored agent policy unchanged.
    let (status, rejected) = rest_json(
        &env.http,
        Method::PATCH,
        &team_agent_url,
        &team_lead.headers(),
        Some(&json!({
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{rejected}");
    assert_eq!(
        error_code(&rejected),
        Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
        "{rejected}"
    );
    let rendered = rejected.to_string();
    assert!(!rendered.contains(&secret_id.to_string()));
    assert!(!rendered.contains(CANARY_ONE));
    assert!(!rendered.contains("api.example.test"));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn project_create_accepts_organization_secret_binding_until_shared_for_fetch() -> TestResult {
    let env = setup().await?;
    let owner_headers = env.headers();
    let secret_id = Uuid::now_v7();
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            None,
            Vec::new(),
            "xf26-project-create-organization-secret",
            vec!["api.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let slug = format!("xf26-create-binding-{}", Uuid::now_v7());
    let (status, created) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        &owner_headers,
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": slug,
            "display_name": "Project With Initial Binding",
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(!created.to_string().contains(CANARY_ONE));
    assert_eq!(
        created["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["secret_id"],
        json!(secret_id.to_string())
    );
    assert_eq!(
        created["sandbox_policy"]["network"]["secret_proxy_bindings"][0]["upstream_url"],
        json!("https://api.example.test")
    );
    let project_id = Uuid::parse_str(
        created["id"]
            .as_str()
            .ok_or_else(|| test_error("created project id missing"))?,
    )?;

    let (status, effective) = rest_json(
        &env.http,
        Method::GET,
        &format!("{}/v1/projects/{project_id}/effective-policy", env.base),
        &owner_headers,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{effective}");
    assert_eq!(
        effective["network"]["secret_proxy_bindings"][0]["secret_id"],
        json!(secret_id.to_string())
    );

    // Before the organization secret is shared with the new project,
    // FetchRunSecrets enforces project/share visibility fail-closed.
    let (agent_id, task_id) =
        seed_work_for_existing_project(&env, env.owner_member_id, project_id, &slug).await?;
    let node = create_shared_node(&env, "xf26-project-create-node").await?;
    let run_id = seed_run(&env, project_id, agent_id, task_id, node.node_id).await?;
    let denied = match fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()]).await? {
        Ok(_) => {
            return Err(test_error(
                "unshared organization secret must not be delivered to the new project",
            ));
        }
        Err(status) => status,
    };
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    assert!(!denied.message().contains(CANARY_ONE));
    assert!(!denied.message().contains(&secret_id.to_string()));

    // Sharing the secret with the new project makes the initial binding and
    // secret value deliverable.
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            None,
            vec![project_id],
            "xf26-project-create-organization-secret",
            vec!["api.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()])
        .await?
        .map_err(|status| test_error(format!("shared fetch failed: {status}")))?;
    assert_eq!(response.secrets.len(), 1);
    assert_eq!(response.secrets[0].secret_value, CANARY_ONE.as_bytes());
    assert_eq!(response.secrets[0].secret_proxy_bindings.len(), 1);
    assert_eq!(
        response.secrets[0].secret_proxy_bindings[0].binding_id,
        "ANTHROPIC_BASE_URL"
    );
    assert_eq!(
        response.secrets[0].secret_proxy_bindings[0].upstream_url,
        "https://api.example.test"
    );

    // Missing and host-mismatched targets still return the same generic 422
    // without oracle detail; project-scoped secrets of another project are
    // rejected by the new-project visibility rule (covered by the save-path
    // test above).
    let missing_secret = Uuid::now_v7();
    for bad_binding in [
        binding_json(
            missing_secret,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://api.example.test",
        ),
        binding_json(
            secret_id,
            "ANTHROPIC_BASE_URL",
            "base_url_rewrite",
            "https://other.example.test",
        ),
    ] {
        let (status, body) = rest_json(
            &env.http,
            Method::POST,
            &format!("{}/v1/projects", env.base),
            &owner_headers,
            Some(&json!({
                "organization_id": env.organization_id,
                "slug": format!("xf26-create-reject-{}", Uuid::now_v7()),
                "display_name": "Rejected Create Binding",
                "sandbox_policy": sandbox_policy_with_bindings(vec![bad_binding])
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(
            error_code(&body),
            Some("SECRET_PROXY_TARGET_NOT_ALLOWED"),
            "{body}"
        );
        let rendered = body.to_string();
        assert!(!rendered.contains(&secret_id.to_string()));
        assert!(!rendered.contains(&missing_secret.to_string()));
        assert!(!rendered.contains(CANARY_ONE));
        assert!(!rendered.contains("api.example.test"));
        assert!(!rendered.contains("other.example.test"));
    }

    // A non-manager cannot create a project; no secret or host detail leaks.
    let member = create_member(
        &env,
        &format!("xf26-create-member-{}@example.com", Uuid::now_v7()),
        "organization_member",
    )
    .await?;
    let (status, body) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/projects", env.base),
        &member.headers(),
        Some(&json!({
            "organization_id": env.organization_id,
            "slug": format!("xf26-create-member-{}", Uuid::now_v7()),
            "display_name": "Member Create",
            "sandbox_policy": sandbox_policy_with_bindings(vec![binding_json(
                secret_id,
                "ANTHROPIC_BASE_URL",
                "base_url_rewrite",
                "https://api.example.test"
            )])
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.to_string().contains(CANARY_ONE));
    assert!(!body.to_string().contains(&secret_id.to_string()));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_delivers_multi_bindings_snapshot_allowlist_and_rechecks_targets()
-> TestResult {
    let platform_policy =
        PlatformEgressPolicy::parse_config(Some("93.184.216.34/32"), Some("10.5.0.0/16"))
            .map_err(|error| test_error(error.to_string()))?;
    let env = setup_with_platform(Some(platform_policy)).await?;
    let owner_headers = env.headers();
    let allowlist_entry = json!({
        "hostname": "internal.example.test",
        "pinned_ip_cidr": "10.0.0.0/8",
        "port": 443
    });
    let (status, body) = rest_json(
        &env.http,
        Method::PATCH,
        &format!("{}/v1/organizations/{}", env.base, env.organization_id),
        &owner_headers,
        Some(&json!({ "internal_egress_allowlist": [allowlist_entry.clone()] })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let secret_id = Uuid::now_v7();
    let project_policy = json!({
        "version": 1,
        "filesystem": {
            "rootfs_read_only": true,
            "read_only_mounts": ["/run/xfeat/ca-bundle.pem"]
        },
        "network": {
            "default": "deny",
            "egress_allowlist": ["api.example.test:443"],
            "secret_proxy_bindings": [
                binding_json(
                    secret_id,
                    "ANTHROPIC_BASE_URL",
                    "base_url_rewrite",
                    "https://api.example.test"
                ),
                binding_json(
                    secret_id,
                    "OPENAI_BASE_URL",
                    "ephemeral_ca_mitm",
                    "https://api.example.test:443"
                )
            ]
        }
    });
    let (project_id, agent_id, task_id) = seed_work(
        &env,
        env.owner_member_id,
        "xf26-fetch-project",
        &project_policy,
        &json!({}),
    )
    .await?;
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            Some(project_id),
            Vec::new(),
            "xf26-fetch-secret",
            vec!["api.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let node = create_shared_node(&env, "xf26-fetch-node").await?;
    let run_id = seed_run(&env, project_id, agent_id, task_id, node.node_id).await?;
    let response = fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()])
        .await?
        .map_err(|status| test_error(format!("fetch failed: {status}")))?;
    assert_eq!(response.secrets.len(), 1);
    let secret = &response.secrets[0];
    assert_eq!(secret.secret_id, secret_id.to_string());
    assert_eq!(secret.secret_value, CANARY_ONE.as_bytes());
    assert_eq!(secret.secret_proxy_bindings.len(), 2);
    assert_eq!(
        secret.secret_proxy_bindings[0].binding_id,
        "ANTHROPIC_BASE_URL"
    );
    assert_eq!(
        secret.secret_proxy_bindings[0].mode,
        SecretProxyBindingMode::BaseUrlRewrite as i32
    );
    assert_eq!(
        secret.secret_proxy_bindings[0].local_upstream_env,
        "ANTHROPIC_BASE_URL"
    );
    assert_eq!(
        secret.secret_proxy_bindings[0].upstream_url,
        "https://api.example.test"
    );
    assert_eq!(
        secret.secret_proxy_bindings[1].binding_id,
        "OPENAI_BASE_URL"
    );
    assert_eq!(
        secret.secret_proxy_bindings[1].mode,
        SecretProxyBindingMode::EphemeralCaMitm as i32
    );
    assert_eq!(
        secret.secret_proxy_bindings[1].upstream_url,
        "https://api.example.test:443"
    );
    // Legacy singular fields stay populated from the first binding.
    assert_eq!(
        secret.local_upstream_env.as_deref(),
        Some("ANTHROPIC_BASE_URL")
    );
    assert_eq!(
        secret.upstream_url.as_deref(),
        Some("https://api.example.test")
    );
    assert_eq!(secret.inject_header.as_deref(), Some("x-api-key"));

    let snapshot = response
        .platform_egress_policy
        .as_ref()
        .ok_or_else(|| test_error("platform egress policy snapshot missing"))?;
    for mandatory in xfeat_core::MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS {
        assert!(
            snapshot.denylist_cidrs.iter().any(|cidr| cidr == mandatory),
            "missing mandatory CIDR {mandatory}"
        );
    }
    assert!(
        snapshot
            .denylist_cidrs
            .iter()
            .any(|cidr| cidr == "93.184.216.34/32")
    );
    assert_eq!(snapshot.allowlist_cidrs, vec!["10.5.0.0/16".to_string()]);
    assert_eq!(response.internal_egress_allowlist.len(), 1);
    assert_eq!(
        response.internal_egress_allowlist[0].hostname,
        "internal.example.test"
    );
    assert_eq!(
        response.internal_egress_allowlist[0].pinned_ip_cidr,
        "10.0.0.0/8"
    );
    assert_eq!(response.internal_egress_allowlist[0].port, 443);
    assert!(!format!("{:?}", response.internal_egress_allowlist).contains(CANARY_ONE));

    // Empty requests still deliver the effective egress policy snapshot.
    let empty = fetch_secrets_call(&env, &node, run_id, Vec::new())
        .await?
        .map_err(|status| test_error(format!("empty fetch failed: {status}")))?;
    assert!(empty.secrets.is_empty());
    assert!(empty.platform_egress_policy.is_some());
    assert_eq!(empty.internal_egress_allowlist.len(), 1);

    // Narrowing the secret's allowed_hosts after policy save fails closed at
    // fetch time without returning secret bytes.
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            Some(project_id),
            Vec::new(),
            "xf26-fetch-secret",
            vec!["other.example.test"],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let denied = match fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()]).await? {
        Ok(_) => return Err(test_error("narrowed allowed_hosts must fail closed")),
        Err(status) => status,
    };
    assert_eq!(denied.code(), tonic::Code::FailedPrecondition);
    assert!(!denied.message().contains(CANARY_TWO));
    let (status, body) = put_secret(
        &env,
        &owner_headers,
        secret_id,
        &secret_body(
            Some(project_id),
            Vec::new(),
            "xf26-fetch-secret",
            vec!["api.example.test"],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let restored = fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()])
        .await?
        .map_err(|status| test_error(format!("restored fetch failed: {status}")))?;
    assert_eq!(restored.secrets.len(), 1);

    // Corrupted stored organization allowlist fails closed on fetch.
    sqlx::query(
        "UPDATE organizations SET policy = jsonb_set(policy, '{internal_egress_allowlist}', \
         '[{\"hostname\":\"UPPER.internal.test\",\"pinned_ip_cidr\":\"10.0.0.0/8\",\"port\":443}]'::jsonb) \
         WHERE id = $1",
    )
    .bind(env.organization_id)
    .execute(&env.superuser)
    .await?;
    let corrupted =
        match fetch_secrets_call(&env, &node, run_id, vec![secret_id.to_string()]).await? {
            Ok(_) => return Err(test_error("corrupted stored allowlist must fail closed")),
            Err(status) => status,
        };
    assert_eq!(corrupted.code(), tonic::Code::FailedPrecondition);
    assert!(!corrupted.message().contains(CANARY_ONE));

    env.shutdown().await;
    Ok(())
}

#[test]
fn openapi_contract_covers_internal_egress_allowlist_and_binding_semantics() -> TestResult {
    let document = include_str!("../../../api/openapi.yaml");
    assert!(document.contains("openapi: 3.1.0"));
    let Some(start) = document.find("    InternalEgressAllowlistEntry:\n") else {
        return Err(test_error("InternalEgressAllowlistEntry schema missing"));
    };
    let Some(offset) = document[start..].find("    Organization:\n") else {
        return Err(test_error("InternalEgressAllowlistEntry boundary missing"));
    };
    let block = &document[start..start + offset];
    assert!(block.contains("required: [hostname, pinned_ip_cidr, port]"));
    assert!(block.contains("additionalProperties: false"));
    assert!(block.contains("hostname:"));
    assert!(block.contains("pinned_ip_cidr:"));
    assert!(block.contains("port:"));
    assert!(block.contains("maximum: 65535"));
    assert!(block.contains("lowercase ASCII"));
    assert!(block.contains("(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])"));
    assert!(!block.contains("(?:[1-9]|[12][0-9]|3[0-2])"));
    assert!(block.contains("IPv6 entries such as `fd00:1::/48` are"));
    assert!(block.contains("`/1..32` for IPv4, `/1..128` for IPv6"));
    assert!(document.contains("$ref: \"#/components/schemas/InternalEgressAllowlistEntry\""));
    assert!(document.contains("SECRET_PROXY_TARGET_NOT_ALLOWED"));
    let Some(policy_start) = document.find("    OrganizationPolicy:\n") else {
        return Err(test_error("OrganizationPolicy schema missing"));
    };
    let Some(policy_offset) = document[policy_start..].find("    Organization:\n") else {
        return Err(test_error("OrganizationPolicy boundary missing"));
    };
    let policy_block = &document[policy_start..policy_start + policy_offset];
    assert!(policy_block.contains("additionalProperties: true"));
    assert!(policy_block.contains("internal_egress_allowlist:"));
    assert!(policy_block.contains("sandbox_policy:"));
    assert!(policy_block.contains("$ref: \"#/components/schemas/InternalEgressAllowlistEntry\""));
    assert!(policy_block.contains("$ref: \"#/components/schemas/SandboxPolicy\""));
    assert!(document.contains("$ref: \"#/components/schemas/OrganizationPolicy\""));
    assert!(document.contains("non-lowercase input is"));
    assert!(document.contains("bare\n            hostname matches only port"));
    assert!(document.contains("wildcard entries\n            match nothing"));
    assert!(document.contains("platform_egress_denylist"));
    assert!(document.contains("rejected with `422 VALIDATION_FAILED`, not normalized"));
    assert!(document.contains("secret_proxy_bindings"));
    let normalized = document.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        normalized
            .contains("unconditionally fail-closed with `422 SECRET_PROXY_TARGET_NOT_ALLOWED`")
    );
    assert!(normalized.contains("Later policy-floor updates"));
    assert!(normalized.contains("team-wide profile requires"));
    assert!(
        normalized.contains(
            "inherited organization/floor bindings are validated at their own save points"
        )
    );
    assert!(
        normalized.contains("inherited organization/project bindings are re-checked fail-closed")
    );
    assert!(normalized.contains("secret-management rights or explicit project/share visibility"));
    assert!(
        normalized
            .contains("organization-management rule: the caller needs secret-management rights")
    );
    assert!(normalized.contains("`FetchRunSecrets` still enforces project/share visibility"));
    assert!(normalized.contains("rejected fail-closed with `422 SECRET_PROXY_TARGET_NOT_ALLOWED`"));
    assert!(normalized.contains("without per-binding index, existence or allowed-host metadata"));
    Ok(())
}
