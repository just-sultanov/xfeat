//! XF-25 integration tests: secret envelope backend against PostgreSQL rows,
//! REST `/v1/secrets` metadata-only list, PUT upsert/validation/idempotency,
//! DELETE reference conflicts, force unlink/audit/partial-failure retry, and
//! gRPC `FetchRunSecrets` policy/fencing behavior.
//!
//! Run with `mise run test:integration -- -p xfeat-server` against
//! PostgreSQL 19 + XTDB 2.2.1.

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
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
use xfeat_proto::worker_v1::{
    self, EnrollNodeRequest, FetchRunSecretsResponse, worker_service_client::WorkerServiceClient,
};
use xfeat_secrets::{
    EncryptedSecret, PgEnvelopeSecretBackend, SecretAad, SecretBackend, SecretBackendError,
    key_version_from_i32,
};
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

const KEY_ID: &str = "xf25-k1";
const KEY: [u8; 32] = [0x75; 32];
const JWT_SEED: [u8; 32] = [0x25; 32];
const PASSWORD: &str = "correct horse battery staple";
const CANARY_ONE: &str = "xf25-canary-secret-one";
const CANARY_TWO: &str = "xf25-canary-secret-two";
const CANARY_ROTATED: &str = "xf25-canary-secret-rotated";

static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();
static SETUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug)]
struct RawReply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    text: String,
    body: Value,
}

impl RawReply {
    fn error_code(&self) -> Option<&str> {
        self.body["error"]["code"].as_str()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn raw_rest(
    http: &reqwest::Client,
    method: Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&Value>,
) -> TestResult<RawReply> {
    let mut request = http.request(method, url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await?;
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(RawReply {
        status,
        headers,
        text,
        body,
    })
}

fn backend_with_versions(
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

fn v1_backend() -> TestResult<Arc<dyn SecretBackend>> {
    backend_with_versions(&[(1, 0x25)], 1)
}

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
    owner_user_id: Uuid,
    organization_id: Uuid,
    owner_member_id: Uuid,
    xtdb: XtdbClient,
    password_hash: String,
    ca_pem: String,
    grpc_port: u16,
    grpc_server: WorkerGrpcServerHandle,
    api_server: ApiServerHandle,
    backend: Option<Arc<dyn SecretBackend>>,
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

async fn setup_with_backend(backend: Option<Arc<dyn SecretBackend>>) -> TestResult<TestEnv> {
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
         VALUES ('xf25-local-shared', 'shared_cluster', 'local', 'xf25-dsn', 100, true)",
    )
    .execute(&owner)
    .await?;
    let router = build_router(&pools, xtdb_port, "xf25-local-shared", "xf25-dsn").await?;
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
        .with_audit_ip_hmac_key([0x25; 32]);
    if let Some(backend) = backend.clone() {
        iam = iam.with_secret_backend(backend);
    }
    let api_server = spawn_api_server("127.0.0.1:0", auth.clone(), iam.clone())
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", api_server.address());
    let http = reqwest::Client::builder().build()?;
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
            "slug": format!("xf25-organization-{}", Uuid::now_v7()),
            "display_name": "XF-25 Organization",
            "xtdb_cluster_id": "xf25-local-shared",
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
        RunScopedJwtKeyRing::from_seed("xf25-run-k1", JWT_SEED)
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
        owner_user_id,
        organization_id,
        owner_member_id,
        xtdb,
        password_hash,
        ca_pem,
        grpc_port,
        grpc_server,
        api_server,
        backend,
    })
}

async fn setup() -> TestResult<TestEnv> {
    setup_with_backend(Some(v1_backend()?)).await
}

struct Member {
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

async fn create_member(
    env: &TestEnv,
    login: &str,
    organization_role: &str,
    project_roles: &[(Uuid, &str)],
) -> TestResult<Member> {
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
    for (project_id, project_role) in project_roles {
        sqlx::query(
            "INSERT INTO organization_membership_projects \
             (organization_id, user_id, project_id, project_role) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(env.organization_id)
        .bind(user_id)
        .bind(project_id)
        .bind(project_role)
        .execute(&env.superuser)
        .await?;
    }
    let session = login_user(env, login).await?;
    let _ = (user_id, member_id);
    Ok(Member { session })
}

async fn create_unaffiliated_user(env: &TestEnv, login: &str) -> TestResult<ApiSession> {
    let _user_id = create_local_user(&env.owner, login, &env.password_hash).await?;
    login_user(env, login).await
}

struct SeedWork {
    project_id: Uuid,
    agent_id: Uuid,
    task_id: Uuid,
}

async fn seed_work(
    env: &TestEnv,
    member_id: Uuid,
    slug: &str,
    project_policy: &Value,
    agent_policy: &Value,
) -> TestResult<SeedWork> {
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
    let _ = team_id;
    Ok(SeedWork {
        project_id,
        agent_id,
        task_id,
    })
}

async fn put_secret(
    env: &TestEnv,
    headers: &HashMap<String, String>,
    secret_id: Uuid,
    body: &Value,
) -> TestResult<RawReply> {
    raw_rest(
        &env.http,
        Method::PUT,
        &format!("{}/v1/secrets/{secret_id}", env.base),
        headers,
        Some(body),
    )
    .await
}

async fn get_secrets(
    env: &TestEnv,
    headers: &HashMap<String, String>,
    query: Option<&str>,
) -> TestResult<RawReply> {
    let url = match query {
        Some(query) => format!("{}/v1/secrets?{query}", env.base),
        None => format!("{}/v1/secrets", env.base),
    };
    raw_rest(&env.http, Method::GET, &url, headers, None).await
}

async fn delete_secret(
    env: &TestEnv,
    headers: &HashMap<String, String>,
    secret_id: Uuid,
    query: Option<&str>,
) -> TestResult<RawReply> {
    let url = match query {
        Some(query) => format!("{}/v1/secrets/{secret_id}?{query}", env.base),
        None => format!("{}/v1/secrets/{secret_id}", env.base),
    };
    raw_rest(&env.http, Method::DELETE, &url, headers, None).await
}

fn secret_body(
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    name: &str,
    delivery_mode: &str,
    allowed_hosts: Vec<String>,
    value: &str,
) -> Value {
    json!({
        "project_id": project_id,
        "shareable_with_project_ids": shareable_with_project_ids,
        "name": name,
        "delivery_mode": delivery_mode,
        "allowed_hosts": allowed_hosts,
        "value": value,
    })
}

fn secret_body_for_organization(
    organization_id: Uuid,
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    name: &str,
    delivery_mode: &str,
    allowed_hosts: Vec<String>,
    value: &str,
) -> Value {
    let mut body = secret_body(
        project_id,
        shareable_with_project_ids,
        name,
        delivery_mode,
        allowed_hosts,
        value,
    );
    body["organization_id"] = json!(organization_id);
    body
}

fn with_idempotency(mut headers: HashMap<String, String>, key: &str) -> HashMap<String, String> {
    headers.insert("idempotency-key".to_string(), key.to_string());
    headers
}

#[derive(sqlx::FromRow)]
struct DbSecretRow {
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    name: String,
    delivery_mode: String,
    allowed_hosts: Vec<String>,
    dek_encrypted: Vec<u8>,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_version: i32,
    updated_by_user_id: Uuid,
    updated_at: chrono::DateTime<Utc>,
}

impl DbSecretRow {
    fn encrypted(&self) -> Result<EncryptedSecret, SecretBackendError> {
        Ok(EncryptedSecret::new(
            self.ciphertext.clone(),
            self.nonce.clone(),
            self.dek_encrypted.clone(),
            key_version_from_i32(self.key_version)?,
        ))
    }
}

async fn fetch_db_secret(env: &TestEnv, secret_id: Uuid) -> TestResult<Option<DbSecretRow>> {
    fetch_db_secret_in_organization(env, env.organization_id, secret_id).await
}

async fn fetch_db_secret_in_organization(
    env: &TestEnv,
    organization_id: Uuid,
    secret_id: Uuid,
) -> TestResult<Option<DbSecretRow>> {
    let row: Option<DbSecretRow> = sqlx::query_as(
        "SELECT project_id, shareable_with_project_ids, name, delivery_mode, allowed_hosts, \
         dek_encrypted, ciphertext, nonce, key_version, updated_by_user_id, updated_at \
         FROM secrets WHERE organization_id = $1 AND id = $2",
    )
    .bind(organization_id)
    .bind(secret_id)
    .fetch_optional(&env.superuser)
    .await?;
    Ok(row)
}

fn secrets_aad(
    organization_id: Uuid,
    project_id: Option<Uuid>,
    secret_id: Uuid,
    key_version: u32,
) -> SecretAad {
    SecretAad::Secrets {
        organization_id,
        project_id,
        secret_id,
        key_version,
    }
}

#[tokio::test]
async fn secret_aad_cross_table_and_field_binding_against_pg_rows() -> TestResult {
    let backend = v1_backend()?;
    let env = setup_with_backend(Some(backend.clone())).await?;
    let work = seed_work(
        &env,
        env.owner_member_id,
        "aad-project",
        &json!({}),
        &json!({}),
    )
    .await?;

    let secret_id = Uuid::now_v7();
    let credential_id = Uuid::now_v7();
    let subject_member_id = Uuid::now_v7();
    let secrets_aad_v1 = secrets_aad(env.organization_id, Some(work.project_id), secret_id, 1);
    let credentials_aad_v1 = SecretAad::UserProviderCredentials {
        organization_id: env.organization_id,
        owner_user_id: env.owner_user_id,
        credential_id,
        provider: "anthropic".to_string(),
        key_version: 1,
    };
    let subject_aad_v1 = SecretAad::SubjectS3Keys {
        organization_id: env.organization_id,
        organization_member_id: subject_member_id,
        key_version: 1,
    };

    let secret_record = backend.encrypt_secret(&secrets_aad_v1, CANARY_ONE.as_bytes())?;
    let credential_record = backend.encrypt_secret(&credentials_aad_v1, CANARY_ONE.as_bytes())?;
    let subject_record = backend.encrypt_secret(&subject_aad_v1, CANARY_ONE.as_bytes())?;

    sqlx::query(
        "INSERT INTO secrets \
         (id, organization_id, project_id, name, delivery_mode, allowed_hosts, \
          dek_encrypted, ciphertext, nonce, key_version, updated_by_user_id) \
         VALUES ($1, $2, $3, 'aad-secret', 'egress_proxy', ARRAY['api.example.test'], \
                 $4, $5, $6, 1, $7)",
    )
    .bind(secret_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(&secret_record.dek_encrypted)
    .bind(&secret_record.ciphertext)
    .bind(&secret_record.nonce)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO user_provider_credentials \
         (id, organization_id, owner_user_id, provider, auth_mode, \
          dek_encrypted, ciphertext, nonce, key_version) \
         VALUES ($1, $2, $3, 'anthropic', 'api_key', $4, $5, $6, 1)",
    )
    .bind(credential_id)
    .bind(env.organization_id)
    .bind(env.owner_user_id)
    .bind(&credential_record.dek_encrypted)
    .bind(&credential_record.ciphertext)
    .bind(&credential_record.nonce)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO subject_s3_keys \
         (organization_id, organization_member_id, dek_encrypted, key_version, is_destroyed) \
         VALUES ($1, $2, $3, 1, false)",
    )
    .bind(env.organization_id)
    .bind(subject_member_id)
    .bind(&subject_record.dek_encrypted)
    .execute(&env.superuser)
    .await?;

    let stored_secret = fetch_db_secret(&env, secret_id)
        .await?
        .ok_or_else(|| test_error("secrets row missing"))?;
    let stored_secret_record = stored_secret.encrypted()?;
    assert_eq!(
        backend
            .decrypt_secret(&secrets_aad_v1, &stored_secret_record)?
            .as_bytes(),
        CANARY_ONE.as_bytes()
    );
    assert!(
        backend
            .decrypt_secret(&credentials_aad_v1, &stored_secret_record)
            .is_err()
    );
    assert!(
        backend
            .decrypt_secret(&subject_aad_v1, &stored_secret_record)
            .is_err()
    );

    let stored_credential: (Vec<u8>, Vec<u8>, Vec<u8>, i32) = sqlx::query_as(
        "SELECT dek_encrypted, ciphertext, nonce, key_version \
         FROM user_provider_credentials WHERE id = $1",
    )
    .bind(credential_id)
    .fetch_one(&env.superuser)
    .await?;
    let credential_from_db = EncryptedSecret::new(
        stored_credential.1,
        stored_credential.2,
        stored_credential.0,
        key_version_from_i32(stored_credential.3)?,
    );
    assert_eq!(
        backend
            .decrypt_secret(&credentials_aad_v1, &credential_from_db)?
            .as_bytes(),
        CANARY_ONE.as_bytes()
    );
    assert!(
        backend
            .decrypt_secret(&secrets_aad_v1, &credential_from_db)
            .is_err()
    );
    assert!(
        backend
            .decrypt_secret(&subject_aad_v1, &credential_from_db)
            .is_err()
    );

    let stored_subject: Vec<u8> = sqlx::query_scalar(
        "SELECT dek_encrypted FROM subject_s3_keys \
         WHERE organization_id = $1 AND organization_member_id = $2",
    )
    .bind(env.organization_id)
    .bind(subject_member_id)
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(stored_subject.len(), 12 + 32 + 16);
    assert!(
        xfeat_secrets::unwrap_subject_s3_key(
            &[0x25_u8; 32],
            env.organization_id,
            subject_member_id,
            1,
            &stored_subject,
        )
        .is_ok()
    );

    let wrong_field_aads = [
        secrets_aad(env.organization_id, None, secret_id, 1),
        secrets_aad(env.organization_id, Some(Uuid::now_v7()), secret_id, 1),
        secrets_aad(
            env.organization_id,
            Some(work.project_id),
            Uuid::now_v7(),
            1,
        ),
        secrets_aad(env.organization_id, Some(work.project_id), secret_id, 2),
        SecretAad::UserProviderCredentials {
            organization_id: env.organization_id,
            owner_user_id: Uuid::now_v7(),
            credential_id,
            provider: "anthropic".to_string(),
            key_version: 1,
        },
        SecretAad::UserProviderCredentials {
            organization_id: env.organization_id,
            owner_user_id: env.owner_user_id,
            credential_id,
            provider: "openai".to_string(),
            key_version: 1,
        },
        SecretAad::SubjectS3Keys {
            organization_id: env.organization_id,
            organization_member_id: Uuid::now_v7(),
            key_version: 1,
        },
    ];
    for aad in &wrong_field_aads {
        assert!(backend.decrypt_secret(aad, &stored_secret_record).is_err());
    }

    // A project scope change invalidates the old ciphertext under the new row AAD.
    let changed_project = Uuid::now_v7();
    sqlx::query("UPDATE secrets SET project_id = $1 WHERE id = $2")
        .bind(changed_project)
        .bind(secret_id)
        .execute(&env.superuser)
        .await?;
    let changed_aad = secrets_aad(env.organization_id, Some(changed_project), secret_id, 1);
    assert!(
        backend
            .decrypt_secret(&changed_aad, &stored_secret_record)
            .is_err()
    );

    // Same plaintext produces distinct per-row DEK envelopes and nonces.
    assert_ne!(secret_record.dek_encrypted, credential_record.dek_encrypted);
    assert_ne!(secret_record.dek_encrypted, subject_record.dek_encrypted);
    assert_ne!(secret_record.nonce, credential_record.nonce);
    assert_ne!(secret_record.nonce, subject_record.nonce);
    let second_secret = backend.encrypt_secret(&secrets_aad_v1, CANARY_ONE.as_bytes())?;
    assert_ne!(second_secret.ciphertext, secret_record.ciphertext);
    assert_ne!(second_secret.dek_encrypted, secret_record.dek_encrypted);
    assert_ne!(second_secret.nonce, secret_record.nonce);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn key_version_rotation_and_unknown_version_fail_closed() -> TestResult {
    let v1 = backend_with_versions(&[(1, 0x25)], 1)?;
    let v1_v2 = backend_with_versions(&[(1, 0x25), (2, 0x52)], 2)?;
    let env = setup_with_backend(Some(v1_v2.clone())).await?;
    let work = seed_work(
        &env,
        env.owner_member_id,
        "rotation-project",
        &json!({}),
        &json!({}),
    )
    .await?;
    let secret_id = Uuid::now_v7();
    let aad_v1 = secrets_aad(env.organization_id, Some(work.project_id), secret_id, 1);
    let old_record = v1.encrypt_secret(&aad_v1, CANARY_ROTATED.as_bytes())?;
    sqlx::query(
        "INSERT INTO secrets \
         (id, organization_id, project_id, name, delivery_mode, allowed_hosts, \
          dek_encrypted, ciphertext, nonce, key_version, updated_by_user_id) \
         VALUES ($1, $2, $3, 'rotation-secret', 'egress_proxy', ARRAY['api.example.test'], \
                 $4, $5, $6, 1, $7)",
    )
    .bind(secret_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(&old_record.dek_encrypted)
    .bind(&old_record.ciphertext)
    .bind(&old_record.nonce)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;

    // Reads with the multi-version keyring select v1 by stored key_version.
    let stored = fetch_db_secret(&env, secret_id)
        .await?
        .ok_or_else(|| test_error("rotation secret missing"))?;
    assert_eq!(
        v1_v2
            .decrypt_secret(&aad_v1, &stored.encrypted()?)?
            .as_bytes(),
        CANARY_ROTATED.as_bytes()
    );

    // A new PUT writes under active version 2 with the v2 AAD.
    let new_secret_id = Uuid::now_v7();
    let create = put_secret(
        &env,
        &env.headers(),
        new_secret_id,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "active-v2-secret",
            "egress_proxy",
            vec!["api.example.test".to_string()],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(create.status, StatusCode::OK, "{}", create.text);
    let new_row = fetch_db_secret(&env, new_secret_id)
        .await?
        .ok_or_else(|| test_error("new v2 secret missing"))?;
    assert_eq!(new_row.key_version, 2);
    let aad_v2 = secrets_aad(env.organization_id, Some(work.project_id), new_secret_id, 2);
    assert_eq!(
        v1_v2
            .decrypt_secret(&aad_v2, &new_row.encrypted()?)?
            .as_bytes(),
        CANARY_TWO.as_bytes()
    );

    // Rotation helper re-encrypts the old row to v2 with fresh DEK/nonce/ciphertext.
    let rotated = v1_v2.rotate_secret(&aad_v1, &stored.encrypted()?)?;
    assert_eq!(rotated.key_version, 2);
    assert_ne!(rotated.ciphertext, old_record.ciphertext);
    assert_ne!(rotated.nonce, old_record.nonce);
    assert_ne!(rotated.dek_encrypted, old_record.dek_encrypted);
    let rotated_aad = aad_v1.with_key_version(2);
    assert_eq!(
        v1_v2.decrypt_secret(&rotated_aad, &rotated)?.as_bytes(),
        CANARY_ROTATED.as_bytes()
    );
    sqlx::query(
        "UPDATE secrets SET dek_encrypted = $2, ciphertext = $3, nonce = $4, key_version = 2 \
         WHERE organization_id = $1 AND id = $5",
    )
    .bind(env.organization_id)
    .bind(&rotated.dek_encrypted)
    .bind(&rotated.ciphertext)
    .bind(&rotated.nonce)
    .bind(secret_id)
    .execute(&env.superuser)
    .await?;
    let rotated_row = fetch_db_secret(&env, secret_id)
        .await?
        .ok_or_else(|| test_error("rotated secret missing"))?;
    assert_eq!(rotated_row.key_version, 2);
    assert_eq!(
        v1_v2
            .decrypt_secret(&rotated_aad, &rotated_row.encrypted()?)?
            .as_bytes(),
        CANARY_ROTATED.as_bytes()
    );

    // Unknown stored key_version fails closed and never falls back to active.
    let unknown_aad = secrets_aad(env.organization_id, Some(work.project_id), secret_id, 9);
    let mut unknown_record = rotated.clone();
    unknown_record.key_version = 9;
    assert_eq!(
        v1_v2.decrypt_secret(&unknown_aad, &unknown_record),
        Err(SecretBackendError::UnknownKeyVersion(9))
    );
    let only_v2 = backend_with_versions(&[(2, 0x52)], 2)?;
    assert_eq!(
        only_v2.decrypt_secret(&aad_v1, &old_record),
        Err(SecretBackendError::UnknownKeyVersion(1))
    );

    // No rotation REST endpoint is exposed.
    let rotate = raw_rest(
        &env.http,
        Method::POST,
        &format!("{}/v1/secrets/{secret_id}/rotate", env.base),
        &env.headers(),
        Some(&json!({})),
    )
    .await?;
    assert!(
        rotate.status == StatusCode::NOT_FOUND || rotate.status == StatusCode::METHOD_NOT_ALLOWED,
        "unexpected rotation route status {}",
        rotate.status
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn metadata_only_get_and_rbac() -> TestResult {
    let env = setup().await?;
    let work = seed_work(
        &env,
        env.owner_member_id,
        "rbac-project",
        &json!({}),
        &json!({}),
    )
    .await?;
    let project_secret = Uuid::now_v7();
    let organization_secret = Uuid::now_v7();
    let create_project_secret = put_secret(
        &env,
        &env.headers(),
        project_secret,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "project-secret",
            "egress_proxy",
            vec!["api.example.test".to_string()],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        create_project_secret.status,
        StatusCode::OK,
        "{}",
        create_project_secret.text
    );
    let create_organization_secret = put_secret(
        &env,
        &env.headers(),
        organization_secret,
        &secret_body(
            None,
            vec![work.project_id],
            "organization-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        create_organization_secret.status,
        StatusCode::OK,
        "{}",
        create_organization_secret.text
    );

    let list = get_secrets(&env, &env.headers(), None).await?;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    assert!(!list.text.contains(CANARY_ONE));
    assert!(!list.text.contains(CANARY_TWO));
    for forbidden in ["ciphertext", "dek_encrypted", "\"nonce\"", "\"value\""] {
        assert!(!list.text.contains(forbidden), "list leaked {forbidden}");
    }
    let items = list.body["items"]
        .as_array()
        .ok_or_else(|| test_error("secret list items missing"))?;
    assert_eq!(items.len(), 2);
    let first = items
        .iter()
        .find(|item| item["id"] == json!(project_secret))
        .ok_or_else(|| test_error("project secret missing from list"))?;
    for field in [
        "id",
        "name",
        "delivery_mode",
        "project_id",
        "shareable_with_project_ids",
        "allowed_hosts",
        "key_version",
        "updated_by_user_id",
        "updated_at",
    ] {
        assert!(first.get(field).is_some(), "missing secret field {field}");
    }
    assert_eq!(first["name"], "project-secret");
    assert_eq!(first["delivery_mode"], "egress_proxy");
    assert_eq!(first["key_version"], 1);
    assert!(first.get("secret_id").is_none());
    assert!(first.get("value").is_none());

    let filtered = get_secrets(
        &env,
        &env.headers(),
        Some(&format!(
            "organization_id={}&project_id={}",
            env.organization_id, work.project_id
        )),
    )
    .await?;
    assert_eq!(filtered.status, StatusCode::OK, "{}", filtered.text);
    let filtered_items = filtered.body["items"]
        .as_array()
        .ok_or_else(|| test_error("filtered items missing"))?;
    assert_eq!(filtered_items.len(), 1);
    assert_eq!(filtered_items[0]["id"], json!(project_secret));

    // Project admin can list own project's secrets only; other roles are denied.
    let project_admin = create_member(
        &env,
        "project-admin@example.com",
        "organization_member",
        &[(work.project_id, "project_admin")],
    )
    .await?;
    let project_admin_list = get_secrets(
        &env,
        &project_admin.headers(),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert_eq!(
        project_admin_list.status,
        StatusCode::OK,
        "{}",
        project_admin_list.text
    );
    let project_admin_items = project_admin_list.body["items"]
        .as_array()
        .ok_or_else(|| test_error("project admin items missing"))?;
    assert_eq!(project_admin_items.len(), 1);
    assert_eq!(project_admin_items[0]["id"], json!(project_secret));
    assert!(!project_admin_list.text.contains("organization-secret"));
    let admin_created_secret = Uuid::now_v7();
    let admin_put = put_secret(
        &env,
        &project_admin.headers(),
        admin_created_secret,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "project-admin-created",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(admin_put.status, StatusCode::OK, "{}", admin_put.text);
    let viewer = create_member(
        &env,
        "viewer-put-delete@example.com",
        "organization_member",
        &[(work.project_id, "project_viewer")],
    )
    .await?;
    let viewer_put = put_secret(
        &env,
        &viewer.headers(),
        Uuid::now_v7(),
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "viewer-forbidden-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        viewer_put.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_put.text
    );
    let viewer_delete = delete_secret(&env, &viewer.headers(), project_secret, None).await?;
    assert_eq!(
        viewer_delete.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_delete.text
    );
    let admin_delete =
        delete_secret(&env, &project_admin.headers(), admin_created_secret, None).await?;
    assert_eq!(
        admin_delete.status,
        StatusCode::NO_CONTENT,
        "{}",
        admin_delete.text
    );

    for (login, role, project_role) in [
        (
            "project-viewer@example.com",
            "organization_member",
            "project_viewer",
        ),
        (
            "project-member@example.com",
            "organization_member",
            "project_member",
        ),
    ] {
        let member = create_member(&env, login, role, &[(work.project_id, project_role)]).await?;
        let denied = get_secrets(
            &env,
            &member.headers(),
            Some(&format!("organization_id={}", env.organization_id)),
        )
        .await?;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text);
        assert_eq!(denied.error_code(), Some("SECRET_ACCESS_DENIED"));
    }
    let auditor = create_member(&env, "auditor@example.com", "organization_auditor", &[]).await?;
    let auditor_denied = get_secrets(
        &env,
        &auditor.headers(),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert_eq!(auditor_denied.status, StatusCode::FORBIDDEN);
    let outsider = create_unaffiliated_user(&env, "outsider@example.com").await?;
    let outsider_denied = get_secrets(
        &env,
        &session_headers(&outsider),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert_eq!(outsider_denied.status, StatusCode::FORBIDDEN);
    let unauthenticated = raw_rest(
        &env.http,
        Method::GET,
        &format!("{}/v1/secrets", env.base),
        &HashMap::new(),
        None,
    )
    .await?;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    let missing_csrf = raw_rest(
        &env.http,
        Method::PUT,
        &format!("{}/v1/secrets/{}", env.base, Uuid::now_v7()),
        &HashMap::from([(
            "cookie".to_string(),
            format!("xfeat_bff_session={}", env.session.cookie),
        )]),
        Some(&secret_body(
            None,
            Vec::new(),
            "no-csrf",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        )),
    )
    .await?;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);

    // Cross-tenant: a second organization's secret never appears, and another
    // tenant user cannot resolve this tenant's secret id path.
    let (status, second_organization) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/organizations", env.base),
        &env.headers(),
        Some(&json!({
            "slug": format!("xf25-organization-b-{}", Uuid::now_v7()),
            "display_name": "XF-25 Organization B",
            "xtdb_cluster_id": "xf25-local-shared",
            "retention_days": 30
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{second_organization}");
    let second_organization_id = Uuid::parse_str(
        second_organization["id"]
            .as_str()
            .ok_or_else(|| test_error("second organization id missing"))?,
    )?;
    let second_secret_id = Uuid::now_v7();
    let second_create = put_secret(
        &env,
        &env.headers(),
        second_secret_id,
        &secret_body(
            None,
            Vec::new(),
            "second-organization-secret",
            "egress_proxy",
            Vec::new(),
            "cross-tenant-canary",
        ),
    )
    .await?;
    // Body without organization_id is ambiguous when the user belongs to two
    // organizations; provide organization_id explicitly.
    assert_eq!(second_create.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut second_body = secret_body(
        None,
        Vec::new(),
        "second-organization-secret",
        "egress_proxy",
        Vec::new(),
        "cross-tenant-canary",
    );
    second_body["organization_id"] = json!(second_organization_id);
    let second_create = put_secret(&env, &env.headers(), second_secret_id, &second_body).await?;
    assert_eq!(
        second_create.status,
        StatusCode::OK,
        "{}",
        second_create.text
    );

    let organization_a_list = get_secrets(
        &env,
        &env.headers(),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert!(
        !organization_a_list
            .text
            .contains("second-organization-secret")
    );
    assert!(!organization_a_list.text.contains("cross-tenant-canary"));

    let second_owner = create_unaffiliated_user(&env, "second-owner@example.com").await?;
    // Make second_owner an owner of the second organization.
    let second_owner_user_id: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM local_user_credentials lc JOIN users u ON u.id = lc.user_id \
         WHERE u.oidc_subject = 'second-owner@example.com'",
    )
    .fetch_one(&env.superuser)
    .await?;
    let second_member_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name) \
         VALUES ($1, $2, $3, 'second-owner@example.com', 'Second Owner')",
    )
    .bind(second_organization_id)
    .bind(second_owner_user_id)
    .bind(second_member_id)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'organization_owner')",
    )
    .bind(second_organization_id)
    .bind(second_owner_user_id)
    .execute(&env.superuser)
    .await?;
    let second_headers = session_headers(&second_owner);
    // Another tenant user cannot resolve this tenant's secret id path.
    let cross_delete = delete_secret(&env, &second_headers, project_secret, None).await?;
    assert_eq!(cross_delete.status, StatusCode::NOT_FOUND);
    let cross_get = get_secrets(
        &env,
        &second_headers,
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert_eq!(cross_get.status, StatusCode::FORBIDDEN);

    // Cross-tenant PUT with the same UUID creates a second tenant-scoped row
    // instead of leaking existence via a global primary-key 409.
    let mut same_uuid_body = secret_body(
        None,
        Vec::new(),
        "second-organization-same-uuid",
        "egress_proxy",
        Vec::new(),
        CANARY_ONE,
    );
    same_uuid_body["organization_id"] = json!(second_organization_id);
    let same_uuid_create =
        put_secret(&env, &second_headers, project_secret, &same_uuid_body).await?;
    assert_eq!(
        same_uuid_create.status,
        StatusCode::OK,
        "{}",
        same_uuid_create.text
    );
    assert_eq!(same_uuid_create.body["id"], json!(project_secret));
    assert_eq!(
        same_uuid_create.body["name"],
        "second-organization-same-uuid"
    );
    let organization_a_secret = fetch_db_secret(&env, project_secret)
        .await?
        .ok_or_else(|| test_error("organization A secret disappeared"))?;
    assert_eq!(organization_a_secret.name, "project-secret");
    let rows_with_same_id: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets WHERE id = $1")
        .bind(project_secret)
        .fetch_one(&env.superuser)
        .await?;
    assert_eq!(rows_with_same_id, 2);
    let primary_key_definition: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
         WHERE conrelid = 'public.secrets'::regclass AND conname = 'secrets_pkey'",
    )
    .fetch_one(&env.superuser)
    .await?;
    assert!(
        primary_key_definition.contains("(organization_id, id)"),
        "unexpected secrets primary key: {primary_key_definition}"
    );
    let redundant_unique_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint \
         WHERE conrelid = 'public.secrets'::regclass \
           AND conname = 'secrets_organization_id_id_key'",
    )
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(redundant_unique_count, 0);
    let organization_a_after = get_secrets(
        &env,
        &env.headers(),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert_eq!(organization_a_after.status, StatusCode::OK);
    assert!(organization_a_after.text.contains("project-secret"));
    assert!(
        !organization_a_after
            .text
            .contains("second-organization-same-uuid")
    );
    let organization_b_after = get_secrets(
        &env,
        &second_headers,
        Some(&format!("organization_id={}", second_organization_id)),
    )
    .await?;
    assert_eq!(organization_b_after.status, StatusCode::OK);
    assert!(
        organization_b_after
            .text
            .contains("second-organization-same-uuid")
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn multi_organization_secret_resolution_is_tenant_scoped() -> TestResult {
    let env = setup().await?;
    let (status, second_organization) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/organizations", env.base),
        &env.headers(),
        Some(&json!({
            "slug": format!("xf25-multi-organization-{}", Uuid::now_v7()),
            "display_name": "XF-25 Multi Organization",
            "xtdb_cluster_id": "xf25-local-shared",
            "retention_days": 30
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{second_organization}");
    let organization_a = env.organization_id;
    let organization_b = Uuid::parse_str(
        second_organization["id"]
            .as_str()
            .ok_or_else(|| test_error("second organization id missing"))?,
    )?;
    let shared_secret_id = Uuid::now_v7();

    // One user owns both organizations: explicit-organization PUT creates the same UUID
    // independently in each tenant without cross-organization 422/existence leak.
    let create_a = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_a,
            None,
            Vec::new(),
            "multi-organization-a",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(create_a.status, StatusCode::OK, "{}", create_a.text);
    let create_b = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_b,
            None,
            Vec::new(),
            "multi-organization-b",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(create_b.status, StatusCode::OK, "{}", create_b.text);
    assert_eq!(create_b.body["id"], json!(shared_secret_id));
    assert_eq!(create_b.body["name"], "multi-organization-b");

    let update_a = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_a,
            None,
            Vec::new(),
            "multi-organization-a-updated",
            "egress_proxy",
            Vec::new(),
            CANARY_ROTATED,
        ),
    )
    .await?;
    assert_eq!(update_a.status, StatusCode::OK, "{}", update_a.text);
    let row_a = fetch_db_secret_in_organization(&env, organization_a, shared_secret_id)
        .await?
        .ok_or_else(|| test_error("organization A secret missing"))?;
    let row_b = fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
        .await?
        .ok_or_else(|| test_error("organization B secret missing"))?;
    assert_eq!(row_a.name, "multi-organization-a-updated");
    assert_eq!(row_b.name, "multi-organization-b");
    let rows_with_shared_id: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets WHERE id = $1")
        .bind(shared_secret_id)
        .fetch_one(&env.superuser)
        .await?;
    assert_eq!(rows_with_shared_id, 2);

    let list_a = get_secrets(
        &env,
        &env.headers(),
        Some(&format!("organization_id={organization_a}")),
    )
    .await?;
    assert_eq!(list_a.status, StatusCode::OK, "{}", list_a.text);
    assert!(list_a.text.contains("multi-organization-a-updated"));
    assert!(!list_a.text.contains("multi-organization-b"));
    assert!(!list_a.text.contains(CANARY_ONE));
    assert!(!list_a.text.contains(CANARY_ROTATED));
    let list_b = get_secrets(
        &env,
        &env.headers(),
        Some(&format!("organization_id={organization_b}")),
    )
    .await?;
    assert_eq!(list_b.status, StatusCode::OK, "{}", list_b.text);
    assert!(list_b.text.contains("multi-organization-b"));
    assert!(!list_b.text.contains("multi-organization-a-updated"));
    assert!(!list_b.text.contains(CANARY_TWO));

    // A non-member cannot probe the UUID through explicit-organization PUT: membership
    // is checked before any secret lookup.
    let outsider_session =
        create_unaffiliated_user(&env, "multi-organization-outsider@example.com").await?;
    let (status, third_organization) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/organizations", env.base),
        &session_headers(&outsider_session),
        Some(&json!({
            "slug": format!("xf25-multi-organization-c-{}", Uuid::now_v7()),
            "display_name": "XF-25 Third Organization",
            "xtdb_cluster_id": "xf25-local-shared",
            "retention_days": 30
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{third_organization}");
    let organization_c = Uuid::parse_str(
        third_organization["id"]
            .as_str()
            .ok_or_else(|| test_error("third organization id missing"))?,
    )?;
    let non_member_put = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_c,
            None,
            Vec::new(),
            "multi-organization-c-attempt",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        non_member_put.status,
        StatusCode::FORBIDDEN,
        "{}",
        non_member_put.text
    );
    assert_eq!(non_member_put.error_code(), Some("NOT_ORGANIZATION_MEMBER"));
    assert_eq!(
        fetch_db_secret_in_organization(&env, organization_a, shared_secret_id)
            .await?
            .map(|row| row.name),
        Some("multi-organization-a-updated".to_string())
    );
    assert_eq!(
        fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
            .await?
            .map(|row| row.name),
        Some("multi-organization-b".to_string())
    );

    // DELETE without a selector is ambiguous when both accessible organizations contain
    // the same UUID and leaves both rows intact.
    let ambiguous_delete = delete_secret(&env, &env.headers(), shared_secret_id, None).await?;
    assert_eq!(
        ambiguous_delete.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        ambiguous_delete.text
    );
    assert_eq!(
        ambiguous_delete.error_code(),
        Some("SECRET_ORGANIZATION_REQUIRED")
    );
    assert!(
        fetch_db_secret_in_organization(&env, organization_a, shared_secret_id)
            .await?
            .is_some()
    );
    assert!(
        fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
            .await?
            .is_some()
    );

    // Explicit selector deletes only the target organization; replay is scoped
    // to that organization and canonical selector path.
    let selector_headers =
        with_idempotency(env.headers(), "xf25-multi-organization-selector-delete");
    let delete_a = delete_secret(
        &env,
        &selector_headers,
        shared_secret_id,
        Some(&format!("organization_id={organization_a}")),
    )
    .await?;
    assert_eq!(delete_a.status, StatusCode::NO_CONTENT, "{}", delete_a.text);
    let replay_a = delete_secret(
        &env,
        &selector_headers,
        shared_secret_id,
        Some(&format!("organization_id={organization_a}")),
    )
    .await?;
    assert_eq!(replay_a.status, StatusCode::NO_CONTENT, "{}", replay_a.text);
    assert_eq!(replay_a.header("idempotency-replayed"), Some("true"));
    assert!(
        fetch_db_secret_in_organization(&env, organization_a, shared_secret_id)
            .await?
            .is_none()
    );
    let remaining_b = fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
        .await?
        .ok_or_else(|| test_error("organization B secret was deleted from wrong organization"))?;
    assert_eq!(remaining_b.name, "multi-organization-b");
    let selector_path = format!("/v1/secrets/{shared_secret_id}?organization_id={organization_a}");
    let selector_idem_a: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'DELETE' \
           AND path = $3 AND idempotency_key = $4",
    )
    .bind(organization_a)
    .bind(format!("user:{}", env.owner_user_id))
    .bind(&selector_path)
    .bind("xf25-multi-organization-selector-delete")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(selector_idem_a, 1);
    let selector_idem_b: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'DELETE' \
           AND idempotency_key = $3",
    )
    .bind(organization_b)
    .bind(format!("user:{}", env.owner_user_id))
    .bind("xf25-multi-organization-selector-delete")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(selector_idem_b, 0);

    // Recreate in A and verify omitted-selector replay resolves the sole
    // matching organization record when a secret exists only in one organization.
    let recreate_a = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_a,
            None,
            Vec::new(),
            "multi-organization-a-recreated",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(recreate_a.status, StatusCode::OK, "{}", recreate_a.text);
    let omitted_replay_secret = Uuid::now_v7();
    let create_omitted = put_secret(
        &env,
        &env.headers(),
        omitted_replay_secret,
        &secret_body_for_organization(
            organization_a,
            None,
            Vec::new(),
            "multi-organization-omitted-replay",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        create_omitted.status,
        StatusCode::OK,
        "{}",
        create_omitted.text
    );
    let omitted_headers = with_idempotency(env.headers(), "xf25-multi-organization-omitted-replay");
    let omitted_first = delete_secret(&env, &omitted_headers, omitted_replay_secret, None).await?;
    assert_eq!(
        omitted_first.status,
        StatusCode::NO_CONTENT,
        "{}",
        omitted_first.text
    );
    let omitted_replayed =
        delete_secret(&env, &omitted_headers, omitted_replay_secret, None).await?;
    assert_eq!(
        omitted_replayed.status,
        StatusCode::NO_CONTENT,
        "{}",
        omitted_replayed.text
    );
    assert_eq!(
        omitted_replayed.header("idempotency-replayed"),
        Some("true")
    );
    let omitted_path = format!("/v1/secrets/{omitted_replay_secret}");
    let omitted_idem_a: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'DELETE' \
           AND path = $3 AND idempotency_key = $4",
    )
    .bind(organization_a)
    .bind(format!("user:{}", env.owner_user_id))
    .bind(&omitted_path)
    .bind("xf25-multi-organization-omitted-replay")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(omitted_idem_a, 1);
    let omitted_idem_b: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'DELETE' \
           AND idempotency_key = $3",
    )
    .bind(organization_b)
    .bind(format!("user:{}", env.owner_user_id))
    .bind("xf25-multi-organization-omitted-replay")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(omitted_idem_b, 0);

    // A non-admin organization containing the same UUID does not block the
    // managed organization and cannot be used to probe or update the secret.
    sqlx::query(
        "UPDATE organization_memberships SET role = 'organization_member' \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_b)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let non_admin_put = put_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        &secret_body_for_organization(
            organization_b,
            None,
            Vec::new(),
            "multi-organization-b-nonadmin-attempt",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        non_admin_put.status,
        StatusCode::FORBIDDEN,
        "{}",
        non_admin_put.text
    );
    assert_eq!(
        fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
            .await?
            .map(|row| row.name),
        Some("multi-organization-b".to_string())
    );
    let delete_managed_only = delete_secret(&env, &env.headers(), shared_secret_id, None).await?;
    assert_eq!(
        delete_managed_only.status,
        StatusCode::NO_CONTENT,
        "{}",
        delete_managed_only.text
    );
    assert!(
        fetch_db_secret_in_organization(&env, organization_a, shared_secret_id)
            .await?
            .is_none()
    );
    assert!(
        fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
            .await?
            .is_some()
    );
    let forbidden_existing = delete_secret(
        &env,
        &env.headers(),
        shared_secret_id,
        Some(&format!("organization_id={organization_b}")),
    )
    .await?;
    assert_eq!(
        forbidden_existing.status,
        StatusCode::FORBIDDEN,
        "{}",
        forbidden_existing.text
    );
    let forbidden_missing = delete_secret(
        &env,
        &env.headers(),
        Uuid::now_v7(),
        Some(&format!("organization_id={organization_b}")),
    )
    .await?;
    assert_eq!(
        forbidden_missing.status,
        StatusCode::FORBIDDEN,
        "{}",
        forbidden_missing.text
    );
    assert_eq!(
        forbidden_existing.error_code(),
        forbidden_missing.error_code()
    );
    let unmanaged_only_delete = delete_secret(&env, &env.headers(), shared_secret_id, None).await?;
    assert_eq!(
        unmanaged_only_delete.status,
        StatusCode::NOT_FOUND,
        "{}",
        unmanaged_only_delete.text
    );
    assert!(
        fetch_db_secret_in_organization(&env, organization_b, shared_secret_id)
            .await?
            .is_some()
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn put_secret_create_update_validation_and_idempotency() -> TestResult {
    let env = setup().await?;
    let backend = env
        .backend
        .as_ref()
        .ok_or_else(|| test_error("test backend missing"))?
        .clone();
    let work = seed_work(
        &env,
        env.owner_member_id,
        "put-project",
        &json!({}),
        &json!({}),
    )
    .await?;
    let secret_id = Uuid::now_v7();
    let create = put_secret(
        &env,
        &env.headers(),
        secret_id,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "put-secret",
            "egress_proxy",
            vec!["api.example.test".to_string()],
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(create.status, StatusCode::OK, "{}", create.text);
    assert!(!create.text.contains(CANARY_ONE));
    assert!(!create.text.contains("ciphertext"));
    assert!(!create.text.contains("nonce"));
    assert!(!create.text.contains("dek_encrypted"));
    assert!(!create.text.contains("\"value\""));
    assert_eq!(create.body["id"], json!(secret_id));
    assert_eq!(create.body["name"], "put-secret");
    assert_eq!(create.body["delivery_mode"], "egress_proxy");
    assert_eq!(create.body["key_version"], 1);
    assert_eq!(create.body["project_id"], json!(work.project_id));
    assert!(create.body.get("value").is_none());

    let stored = fetch_db_secret(&env, secret_id)
        .await?
        .ok_or_else(|| test_error("created secret row missing"))?;
    assert_ne!(stored.ciphertext, CANARY_ONE.as_bytes());
    assert_eq!(stored.nonce.len(), 12);
    assert_eq!(stored.dek_encrypted.len(), 60);
    assert_eq!(stored.key_version, 1);
    assert_eq!(stored.updated_by_user_id, env.owner_user_id);
    assert_eq!(stored.project_id, Some(work.project_id));
    assert_eq!(stored.name, "put-secret");
    assert_eq!(stored.delivery_mode, "egress_proxy");
    assert_eq!(stored.shareable_with_project_ids, Vec::<Uuid>::new());
    assert!(stored.updated_at <= Utc::now());
    let aad = secrets_aad(env.organization_id, Some(work.project_id), secret_id, 1);
    assert_eq!(
        backend
            .decrypt_secret(&aad, &stored.encrypted()?)?
            .as_bytes(),
        CANARY_ONE.as_bytes()
    );

    // Update same id changes ciphertext/nonce/value and keeps metadata-only response.
    let update = put_secret(
        &env,
        &env.headers(),
        secret_id,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "put-secret",
            "egress_proxy",
            vec![
                "api.example.test".to_string(),
                "second.example.test".to_string(),
            ],
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(update.status, StatusCode::OK, "{}", update.text);
    assert!(!update.text.contains(CANARY_TWO));
    let updated = fetch_db_secret(&env, secret_id)
        .await?
        .ok_or_else(|| test_error("updated secret row missing"))?;
    assert_ne!(updated.ciphertext, stored.ciphertext);
    assert_ne!(updated.nonce, stored.nonce);
    assert_eq!(updated.allowed_hosts.len(), 2);
    assert_eq!(updated.updated_by_user_id, env.owner_user_id);
    assert_eq!(updated.name, "put-secret");
    assert_eq!(updated.delivery_mode, "egress_proxy");
    assert!(updated.updated_at >= stored.updated_at);
    assert_eq!(
        backend
            .decrypt_secret(&aad, &updated.encrypted()?)?
            .as_bytes(),
        CANARY_TWO.as_bytes()
    );

    // Duplicate (organization_id, project_id, name) conflicts.
    let duplicate = put_secret(
        &env,
        &env.headers(),
        Uuid::now_v7(),
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "put-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.text);
    assert_eq!(duplicate.error_code(), Some("RESOURCE_ALREADY_EXISTS"));

    // Organization-level secret with a shareable project allowlist and NULLS NOT DISTINCT conflict.
    let organization_secret_id = Uuid::now_v7();
    let organization_create = put_secret(
        &env,
        &env.headers(),
        organization_secret_id,
        &secret_body(
            None,
            vec![work.project_id],
            "organization-level",
            "git_gateway",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        organization_create.status,
        StatusCode::OK,
        "{}",
        organization_create.text
    );
    assert!(organization_create.body["project_id"].is_null());
    assert_eq!(
        organization_create.body["shareable_with_project_ids"],
        json!([work.project_id])
    );
    let organization_duplicate = put_secret(
        &env,
        &env.headers(),
        Uuid::now_v7(),
        &secret_body(
            None,
            Vec::new(),
            "organization-level",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(organization_duplicate.status, StatusCode::CONFLICT);

    // Same name in a different project is allowed.
    let other_work = seed_work(
        &env,
        env.owner_member_id,
        "put-project-2",
        &json!({}),
        &json!({}),
    )
    .await?;
    let same_name_other_project = put_secret(
        &env,
        &env.headers(),
        Uuid::now_v7(),
        &secret_body(
            Some(other_work.project_id),
            Vec::new(),
            "put-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(same_name_other_project.status, StatusCode::OK);

    // webhook_signing delivery mode is valid at rest.
    let webhook_secret = put_secret(
        &env,
        &env.headers(),
        Uuid::now_v7(),
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "webhook-secret",
            "webhook_signing",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        webhook_secret.status,
        StatusCode::OK,
        "{}",
        webhook_secret.text
    );
    assert_eq!(webhook_secret.body["delivery_mode"], "webhook_signing");

    // Validation errors.
    let validation_secret = Uuid::now_v7();
    let cases: Vec<(String, Value)> = vec![
        (
            validation_secret.to_string(),
            json!({"name": "missing-value", "delivery_mode": "egress_proxy"}),
        ),
        (
            validation_secret.to_string(),
            secret_body(None, Vec::new(), "empty", "egress_proxy", Vec::new(), ""),
        ),
        (
            validation_secret.to_string(),
            secret_body(None, Vec::new(), "blank", "egress_proxy", Vec::new(), "   "),
        ),
        (
            validation_secret.to_string(),
            json!({"name": "non-string", "delivery_mode": "egress_proxy", "value": 123}),
        ),
        (
            validation_secret.to_string(),
            secret_body(
                None,
                Vec::new(),
                "bad-mode",
                "invalid_mode",
                Vec::new(),
                "x",
            ),
        ),
        (
            validation_secret.to_string(),
            secret_body(None, Vec::new(), "", "egress_proxy", Vec::new(), "x"),
        ),
        (
            validation_secret.to_string(),
            secret_body(
                None,
                Vec::new(),
                "bad-host",
                "egress_proxy",
                vec!["bad host".to_string()],
                "x",
            ),
        ),
        (
            validation_secret.to_string(),
            secret_body(
                None,
                Vec::new(),
                "oversized",
                "egress_proxy",
                Vec::new(),
                &"x".repeat(65_537),
            ),
        ),
        (
            validation_secret.to_string(),
            json!({"name": "unknown", "delivery_mode": "egress_proxy", "value": "x", "extra": true}),
        ),
    ];
    for (path_id, body) in cases {
        let response = raw_rest(
            &env.http,
            Method::PUT,
            &format!("{}/v1/secrets/{path_id}", env.base),
            &env.headers(),
            Some(&body),
        )
        .await?;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            response.text
        );
    }
    let malformed_path = raw_rest(
        &env.http,
        Method::PUT,
        &format!("{}/v1/secrets/not-a-uuid", env.base),
        &env.headers(),
        Some(&secret_body(
            None,
            Vec::new(),
            "x",
            "egress_proxy",
            Vec::new(),
            "x",
        )),
    )
    .await?;
    assert_eq!(malformed_path.status, StatusCode::UNPROCESSABLE_ENTITY);
    let uuid_v4 = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
    let non_v7 = put_secret(
        &env,
        &env.headers(),
        uuid_v4,
        &secret_body(None, Vec::new(), "v4", "egress_proxy", Vec::new(), "x"),
    )
    .await?;
    assert_eq!(non_v7.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        fetch_db_secret(&env, validation_secret).await?.is_none(),
        "invalid creates must not leave rows"
    );

    // Idempotency: replay returns stored metadata without re-encryption.
    let idem_secret = Uuid::now_v7();
    let idem_body = secret_body(
        None,
        Vec::new(),
        "idempotent-secret",
        "egress_proxy",
        Vec::new(),
        CANARY_ONE,
    );
    let idem_headers = with_idempotency(env.headers(), "xf25-put-idem-1");
    let first = put_secret(&env, &idem_headers, idem_secret, &idem_body).await?;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    let stored_request_hash: String = sqlx::query_scalar(
        "SELECT request_hash FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'PUT' \
           AND path = $3 AND idempotency_key = $4",
    )
    .bind(env.organization_id)
    .bind(format!("user:{}", env.owner_user_id))
    .bind(format!("/v1/secrets/{idem_secret}"))
    .bind("xf25-put-idem-1")
    .fetch_one(&env.superuser)
    .await?;
    assert!(stored_request_hash.starts_with("hmac-sha256:"));
    assert_eq!(stored_request_hash.len(), "hmac-sha256:".len() + 64);
    let raw_idem_body = serde_json::to_vec(&idem_body)?;
    let plain_request_hash = format!(
        "sha256:{}",
        xfeat_server::auth::crypto::sha256_hex(&raw_idem_body)
    );
    assert_ne!(stored_request_hash, plain_request_hash);
    let first_row = fetch_db_secret(&env, idem_secret)
        .await?
        .ok_or_else(|| test_error("idempotent secret missing"))?;
    let replay = put_secret(&env, &idem_headers, idem_secret, &idem_body).await?;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.text);
    assert_eq!(replay.header("idempotency-replayed"), Some("true"));
    assert_eq!(replay.body, first.body);
    let replay_row = fetch_db_secret(&env, idem_secret)
        .await?
        .ok_or_else(|| test_error("idempotent secret missing after replay"))?;
    assert_eq!(replay_row.ciphertext, first_row.ciphertext);
    assert_eq!(replay_row.nonce, first_row.nonce);

    let mismatch_body = secret_body(
        None,
        Vec::new(),
        "idempotent-secret",
        "egress_proxy",
        Vec::new(),
        CANARY_TWO,
    );
    let mismatch = put_secret(&env, &idem_headers, idem_secret, &mismatch_body).await?;
    assert_eq!(mismatch.status, StatusCode::CONFLICT, "{}", mismatch.text);
    assert_eq!(mismatch.error_code(), Some("IDEMPOTENCY_KEY_MISMATCH"));
    let unchanged = fetch_db_secret(&env, idem_secret)
        .await?
        .ok_or_else(|| test_error("idempotent secret missing after mismatch"))?;
    assert_eq!(unchanged.ciphertext, first_row.ciphertext);

    // Equivalent UUID path spellings (canonical, simple/uppercase) share one
    // canonical idempotency path record and replay rather than re-encrypt.
    let path_secret = Uuid::now_v7();
    let path_body = secret_body(
        None,
        Vec::new(),
        "idempotent-path-spelling",
        "egress_proxy",
        Vec::new(),
        CANARY_ONE,
    );
    let path_headers = with_idempotency(env.headers(), "xf25-put-path-spelling");
    let canonical_first = put_secret(&env, &path_headers, path_secret, &path_body).await?;
    assert_eq!(
        canonical_first.status,
        StatusCode::OK,
        "{}",
        canonical_first.text
    );
    let canonical_row = fetch_db_secret(&env, path_secret)
        .await?
        .ok_or_else(|| test_error("canonical path secret missing"))?;
    let alternate_spelling = path_secret.simple().to_string().to_uppercase();
    let alternate_replay = raw_rest(
        &env.http,
        Method::PUT,
        &format!("{}/v1/secrets/{alternate_spelling}", env.base),
        &path_headers,
        Some(&path_body),
    )
    .await?;
    assert_eq!(
        alternate_replay.status,
        StatusCode::OK,
        "{}",
        alternate_replay.text
    );
    assert_eq!(
        alternate_replay.header("idempotency-replayed"),
        Some("true")
    );
    assert_eq!(alternate_replay.body, canonical_first.body);
    let alternate_row = fetch_db_secret(&env, path_secret)
        .await?
        .ok_or_else(|| test_error("canonical path secret missing after replay"))?;
    assert_eq!(alternate_row.ciphertext, canonical_row.ciphertext);
    assert_eq!(alternate_row.nonce, canonical_row.nonce);
    let canonical_idem_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'PUT' \
           AND path = $3 AND idempotency_key = $4",
    )
    .bind(env.organization_id)
    .bind(format!("user:{}", env.owner_user_id))
    .bind(format!("/v1/secrets/{path_secret}"))
    .bind("xf25-put-path-spelling")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(canonical_idem_count, 1);
    let alternate_idem_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys \
         WHERE organization_id = $1 AND principal_id = $2 AND method = 'PUT' \
           AND path = $3 AND idempotency_key = $4",
    )
    .bind(env.organization_id)
    .bind(format!("user:{}", env.owner_user_id))
    .bind(format!("/v1/secrets/{alternate_spelling}"))
    .bind("xf25-put-path-spelling")
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(alternate_idem_count, 0);

    // Another principal using the same key gets an independent record.
    let second_admin =
        create_member(&env, "idem-admin@example.com", "organization_admin", &[]).await?;
    let other_secret = Uuid::now_v7();
    let other_response = put_secret(
        &env,
        &with_idempotency(second_admin.headers(), "xf25-put-idem-1"),
        other_secret,
        &secret_body(
            None,
            Vec::new(),
            "other-principal-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        other_response.status,
        StatusCode::OK,
        "{}",
        other_response.text
    );
    assert_ne!(other_response.header("idempotency-replayed"), Some("true"));
    assert_eq!(other_response.body["id"], json!(other_secret));

    // Concurrent duplicate same key/body serializes to one row and consistent responses.
    let concurrent_secret = Uuid::now_v7();
    let concurrent_body = secret_body(
        None,
        Vec::new(),
        "concurrent-secret",
        "egress_proxy",
        Vec::new(),
        CANARY_ONE,
    );
    let concurrent_headers = with_idempotency(env.headers(), "xf25-put-concurrent");
    let first_future = put_secret(
        &env,
        &concurrent_headers,
        concurrent_secret,
        &concurrent_body,
    );
    let second_future = put_secret(
        &env,
        &concurrent_headers,
        concurrent_secret,
        &concurrent_body,
    );
    let (left, right) = tokio::join!(first_future, second_future);
    let left = left?;
    let right = right?;
    assert_eq!(left.status, StatusCode::OK, "{}", left.text);
    assert_eq!(right.status, StatusCode::OK, "{}", right.text);
    assert_eq!(left.body, right.body);
    let concurrent_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM secrets WHERE organization_id = $1 AND id = $2")
            .bind(env.organization_id)
            .bind(concurrent_secret)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(concurrent_count, 1);

    // Changing scope while active webhooks depend on the secret conflicts and keeps state.
    let scope_secret = Uuid::now_v7();
    let scope_create = put_secret(
        &env,
        &env.headers(),
        scope_secret,
        &secret_body(
            None,
            vec![work.project_id],
            "scope-conflict-secret",
            "webhook_signing",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(scope_create.status, StatusCode::OK, "{}", scope_create.text);
    let webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/a', $4, $5)",
    )
    .bind(webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(scope_secret)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let scope_update = put_secret(
        &env,
        &env.headers(),
        scope_secret,
        &secret_body(
            None,
            Vec::new(),
            "scope-conflict-secret",
            "webhook_signing",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        scope_update.status,
        StatusCode::CONFLICT,
        "{}",
        scope_update.text
    );
    assert_eq!(scope_update.error_code(), Some("SECRET_SCOPE_CONFLICT"));
    let scope_row = fetch_db_secret(&env, scope_secret)
        .await?
        .ok_or_else(|| test_error("scope secret missing after conflict"))?;
    assert_eq!(scope_row.shareable_with_project_ids, vec![work.project_id]);

    // Changing delivery_mode while any webhook row references the secret conflicts.
    let delivery_update = put_secret(
        &env,
        &env.headers(),
        scope_secret,
        &secret_body(
            None,
            vec![work.project_id],
            "scope-conflict-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        delivery_update.status,
        StatusCode::CONFLICT,
        "{}",
        delivery_update.text
    );
    assert_eq!(delivery_update.error_code(), Some("SECRET_SCOPE_CONFLICT"));
    let delivery_row = fetch_db_secret(&env, scope_secret)
        .await?
        .ok_or_else(|| test_error("scope secret missing after delivery conflict"))?;
    assert_eq!(delivery_row.delivery_mode, "webhook_signing");

    // Database trigger regression: direct delivery_mode updates fail while any
    // webhook row references the secret (active and inactive rows).
    let direct_update = sqlx::query(
        "UPDATE secrets SET delivery_mode = 'egress_proxy' \
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(scope_secret)
    .execute(&env.superuser)
    .await;
    assert!(
        direct_update.is_err(),
        "DB trigger must reject delivery_mode change"
    );
    if let Err(error) = direct_update {
        assert!(format!("{error}").contains("delivery_mode"), "{error}");
    }

    let inactive_secret = Uuid::now_v7();
    let inactive_create = put_secret(
        &env,
        &env.headers(),
        inactive_secret,
        &secret_body(
            None,
            vec![work.project_id],
            "inactive-delivery-conflict-secret",
            "webhook_signing",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(
        inactive_create.status,
        StatusCode::OK,
        "{}",
        inactive_create.text
    );
    let inactive_webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, is_active, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/inactive', $4, false, $5)",
    )
    .bind(inactive_webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(inactive_secret)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let inactive_rest_update = put_secret(
        &env,
        &env.headers(),
        inactive_secret,
        &secret_body(
            None,
            vec![work.project_id],
            "inactive-delivery-conflict-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        inactive_rest_update.status,
        StatusCode::CONFLICT,
        "{}",
        inactive_rest_update.text
    );
    assert_eq!(
        inactive_rest_update.error_code(),
        Some("SECRET_SCOPE_CONFLICT")
    );
    let inactive_db_update = sqlx::query(
        "UPDATE secrets SET delivery_mode = 'egress_proxy' \
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(inactive_secret)
    .execute(&env.superuser)
    .await;
    assert!(
        inactive_db_update.is_err(),
        "DB trigger must reject delivery_mode change for inactive webhook rows"
    );

    // Webhook trigger regression: active or inactive stored rows cannot
    // reference a secret whose delivery_mode is not webhook_signing; success
    // cases above (active scope_secret, inactive inactive_secret) reference
    // webhook_signing secrets.
    let non_webhook_secret = secret_id;
    for (is_active, label) in [(true, "active"), (false, "inactive")] {
        let rejected_id = Uuid::now_v7();
        let result = sqlx::query(
            "INSERT INTO webhooks \
             (id, organization_id, project_id, direction, provider_kind, target_url, \
              signing_secret_id, is_active, created_by_user_id) \
             VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/bad', $4, $5, $6)",
        )
        .bind(rejected_id)
        .bind(env.organization_id)
        .bind(work.project_id)
        .bind(non_webhook_secret)
        .bind(is_active)
        .bind(env.owner_user_id)
        .execute(&env.superuser)
        .await;
        assert!(
            result.is_err(),
            "{label} webhook must reject non-webhook_signing secret"
        );
        if let Err(error) = result {
            assert!(
                format!("{error}").contains("webhook_signing"),
                "unexpected webhook trigger error: {error}"
            );
        }
    }
    let update_to_non_webhook = sqlx::query(
        "UPDATE webhooks SET signing_secret_id = $3 \
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .bind(non_webhook_secret)
    .execute(&env.superuser)
    .await;
    assert!(
        update_to_non_webhook.is_err(),
        "updating webhook to non-webhook_signing secret must fail"
    );
    if let Err(error) = update_to_non_webhook {
        assert!(
            format!("{error}").contains("webhook_signing"),
            "unexpected webhook trigger error: {error}"
        );
    }
    let webhook_still_valid: (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT signing_secret_id, is_active FROM webhooks WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(webhook_still_valid, (Some(scope_secret), true));

    env.shutdown().await;
    Ok(())
}

fn binding_json(secret_id: Uuid, env_name: &str, url: &str, header: &str) -> Value {
    json!({
        "mode": "base_url_rewrite",
        "local_upstream_env": env_name,
        "secret_id": secret_id.to_string(),
        "upstream_url": url,
        "inject_header": header,
    })
}

fn policy_with_bindings(bindings: Vec<Value>) -> Value {
    json!({
        "version": 1,
        "network": {
            "default": "deny",
            "egress_allowlist": ["api.example.test:443", "agent.example.test:443", "git.example.test:443"],
            "secret_proxy_bindings": bindings,
        }
    })
}

async fn create_repositories_table(env: &TestEnv) -> TestResult<()> {
    env.xtdb
        .batch_execute("CREATE TABLE repositories (_id, organization_id, auth_secret_id);")
        .await?;
    Ok(())
}

async fn insert_repository(
    env: &TestEnv,
    repository_id: Uuid,
    auth_secret_id: Option<Uuid>,
) -> TestResult<()> {
    let secret_literal = match auth_secret_id {
        Some(secret_id) => format!("UUID '{secret_id}'"),
        None => "NULL".to_string(),
    };
    let sql = format!(
        "INSERT INTO repositories RECORDS {{ _id: UUID '{repository_id}', \
         organization_id: UUID '{}', auth_secret_id: {secret_literal} }};",
        env.organization_id
    );
    env.xtdb.batch_execute(&sql).await?;
    Ok(())
}

async fn insert_agent_grant(
    env: &TestEnv,
    agent_id: Uuid,
    project_ids: &[Uuid],
    allowed_secret_ids: &[Uuid],
) -> TestResult<Uuid> {
    let grant_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO agent_grants \
         (id, organization_id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, \
          granted_by_user_id) \
         VALUES ($1, $2, $3, $4, ARRAY['memory.search'], $5, $6)",
    )
    .bind(grant_id)
    .bind(env.organization_id)
    .bind(agent_id)
    .bind(project_ids.to_vec())
    .bind(allowed_secret_ids.to_vec())
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    Ok(grant_id)
}

#[tokio::test]
async fn delete_secret_reference_conflicts_and_details() -> TestResult {
    let env = setup().await?;
    let secret_webhook = Uuid::now_v7();
    let secret_inactive = Uuid::now_v7();
    let secret_grant = Uuid::now_v7();
    let secret_project = Uuid::now_v7();
    let secret_agent = Uuid::now_v7();
    let secret_repository = Uuid::now_v7();
    let secret_combined = Uuid::now_v7();
    let other_secret = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![
        binding_json(
            secret_project,
            "ANTHROPIC_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
        binding_json(
            secret_combined,
            "OPENAI_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
    ]);
    let agent_policy = policy_with_bindings(vec![
        binding_json(
            secret_agent,
            "ANTHROPIC_BASE_URL",
            "https://agent.example.test:443",
            "x-api-key",
        ),
        binding_json(
            secret_combined,
            "OPENAI_BASE_URL",
            "https://agent.example.test:443",
            "x-api-key",
        ),
    ]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "delete-reference-project",
        &project_policy,
        &agent_policy,
    )
    .await?;
    for (id, name, delivery_mode) in [
        (secret_webhook, "webhook-reference", "webhook_signing"),
        (
            secret_inactive,
            "inactive-webhook-reference",
            "webhook_signing",
        ),
        (secret_grant, "grant-reference", "egress_proxy"),
        (secret_project, "project-reference", "egress_proxy"),
        (secret_agent, "agent-reference", "egress_proxy"),
        (secret_repository, "repository-reference", "egress_proxy"),
        (secret_combined, "combined-reference", "webhook_signing"),
        (other_secret, "other-reference", "egress_proxy"),
    ] {
        let response = put_secret(
            &env,
            &env.headers(),
            id,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                name,
                delivery_mode,
                vec!["api.example.test".to_string()],
                CANARY_ONE,
            ),
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
    let webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/a', $4, $5)",
    )
    .bind(webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(secret_webhook)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let inactive_webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, is_active, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/b', $4, false, $5)",
    )
    .bind(inactive_webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(secret_inactive)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let combined_webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/c', $4, $5)",
    )
    .bind(combined_webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(secret_combined)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let grant_id = insert_agent_grant(
        &env,
        work.agent_id,
        &[work.project_id],
        &[secret_grant, other_secret],
    )
    .await?;
    let combined_grant_id =
        insert_agent_grant(&env, work.agent_id, &[work.project_id], &[secret_combined]).await?;
    create_repositories_table(&env).await?;
    let repository_id = Uuid::now_v7();
    insert_repository(&env, repository_id, Some(secret_repository)).await?;
    let combined_repository_id = Uuid::now_v7();
    insert_repository(&env, combined_repository_id, Some(secret_combined)).await?;
    let unreferenced_repository_id = Uuid::now_v7();
    insert_repository(&env, unreferenced_repository_id, Some(other_secret)).await?;

    let cases: Vec<(Uuid, &str, Uuid, &str)> = vec![
        (secret_webhook, "postgresql", webhook_id, "webhook"),
        (
            secret_inactive,
            "postgresql",
            inactive_webhook_id,
            "webhook",
        ),
        (secret_grant, "postgresql", grant_id, "agent_grant"),
        (secret_project, "xtdb", work.project_id, "project"),
        (secret_agent, "xtdb", work.agent_id, "agent"),
        (secret_repository, "xtdb", repository_id, "repository"),
    ];
    for (secret_id, store, entity_id, entity_type) in &cases {
        let response = delete_secret(&env, &env.headers(), *secret_id, None).await?;
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.text);
        assert_eq!(response.error_code(), Some("SECRET_REFERENCES_EXIST"));
        assert!(!response.text.contains(CANARY_ONE));
        let dependencies = response.body["error"]["details"]["dependencies"]
            .as_array()
            .ok_or_else(|| test_error("dependencies missing"))?;
        assert_eq!(dependencies.len(), 1, "{}", response.text);
        assert_eq!(dependencies[0]["store"], *store);
        assert_eq!(dependencies[0]["entity_type"], *entity_type);
        assert_eq!(dependencies[0]["entity_id"], json!(entity_id));
        assert!(
            fetch_db_secret(&env, *secret_id).await?.is_some(),
            "conflicting delete must not remove secret {secret_id}"
        );
    }
    let grant_allowed: Vec<Uuid> =
        sqlx::query_scalar("SELECT allowed_secret_ids FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(grant_allowed, vec![secret_grant, other_secret]);

    // Multiple stores combine sorted deterministic dependency details without values.
    let combined_first = delete_secret(&env, &env.headers(), secret_combined, None).await?;
    let combined_second = delete_secret(&env, &env.headers(), secret_combined, None).await?;
    assert_eq!(combined_first.status, StatusCode::CONFLICT);
    assert_eq!(combined_second.status, StatusCode::CONFLICT);
    assert_eq!(
        combined_first.body["error"]["details"],
        combined_second.body["error"]["details"]
    );
    assert!(!combined_first.text.contains(CANARY_ONE));
    assert!(!combined_first.text.contains("ciphertext"));
    assert!(!combined_first.text.contains("nonce"));
    let combined_deps = combined_first.body["error"]["details"]["dependencies"]
        .as_array()
        .ok_or_else(|| test_error("combined dependencies missing"))?;
    assert_eq!(combined_deps.len(), 5, "{}", combined_first.text);
    let mut sort_keys: Vec<(String, String, String, String)> = combined_deps
        .iter()
        .map(|dep| {
            Ok((
                dep["store"]
                    .as_str()
                    .ok_or_else(|| test_error("store missing"))?
                    .to_string(),
                dep["entity_type"]
                    .as_str()
                    .ok_or_else(|| test_error("entity_type missing"))?
                    .to_string(),
                dep["entity_id"]
                    .as_str()
                    .ok_or_else(|| test_error("entity_id missing"))?
                    .to_string(),
                dep["field"]
                    .as_str()
                    .ok_or_else(|| test_error("field missing"))?
                    .to_string(),
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    let sorted = {
        let mut copy = sort_keys.clone();
        copy.sort();
        copy
    };
    assert_eq!(sort_keys, sorted);
    sort_keys.clear();
    let combined_ids: Vec<(String, Uuid)> = combined_deps
        .iter()
        .map(|dep| {
            Ok((
                dep["entity_type"]
                    .as_str()
                    .ok_or_else(|| test_error("entity_type missing"))?
                    .to_string(),
                Uuid::parse_str(
                    dep["entity_id"]
                        .as_str()
                        .ok_or_else(|| test_error("entity_id missing"))?,
                )?,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    for expected in [
        ("webhook", combined_webhook_id),
        ("project", work.project_id),
        ("agent", work.agent_id),
        ("agent_grant", combined_grant_id),
        ("repository", combined_repository_id),
    ] {
        assert!(
            combined_ids.contains(&(expected.0.to_string(), expected.1)),
            "combined dependency missing {expected:?}: {combined_first:?}"
        );
    }

    // organizations.policy_json secret references are an explicit follow-up gap:
    // they do not block deletion of an otherwise unreferenced secret.
    let policy_only_secret = Uuid::now_v7();
    let policy_create = put_secret(
        &env,
        &env.headers(),
        policy_only_secret,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "policy-only-reference",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(policy_create.status, StatusCode::OK);
    sqlx::query(
        "UPDATE organizations SET policy = jsonb_build_object('secret_reference', $1::TEXT) \
         WHERE id = $2",
    )
    .bind(policy_only_secret.to_string())
    .bind(env.organization_id)
    .execute(&env.superuser)
    .await?;
    let unreferenced_delete = delete_secret(&env, &env.headers(), policy_only_secret, None).await?;
    assert_eq!(
        unreferenced_delete.status,
        StatusCode::NO_CONTENT,
        "{}",
        unreferenced_delete.text
    );
    assert!(fetch_db_secret(&env, policy_only_secret).await?.is_none());
    let list_after = get_secrets(
        &env,
        &env.headers(),
        Some(&format!("organization_id={}", env.organization_id)),
    )
    .await?;
    assert!(!list_after.text.contains("policy-only-reference"));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_secret_force_unlinks_pg_and_xtdb_and_audits() -> TestResult {
    let env = setup().await?;
    let target_secret = Uuid::now_v7();
    let other_secret = Uuid::now_v7();
    let third_secret = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![
        binding_json(
            target_secret,
            "ANTHROPIC_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
        binding_json(
            other_secret,
            "OPENAI_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
    ]);
    let agent_policy = policy_with_bindings(vec![
        binding_json(
            target_secret,
            "ANTHROPIC_BASE_URL",
            "https://agent.example.test:443",
            "x-api-key",
        ),
        binding_json(
            other_secret,
            "OPENAI_BASE_URL",
            "https://agent.example.test:443",
            "x-api-key",
        ),
    ]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "force-unlink-project",
        &project_policy,
        &agent_policy,
    )
    .await?;
    for (id, name, delivery_mode) in [
        (target_secret, "force-target", "webhook_signing"),
        (other_secret, "force-other", "egress_proxy"),
        (third_secret, "force-third", "egress_proxy"),
    ] {
        let response = put_secret(
            &env,
            &env.headers(),
            id,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                name,
                delivery_mode,
                vec!["api.example.test".to_string()],
                CANARY_ONE,
            ),
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
    let webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/force', $4, $5)",
    )
    .bind(webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(target_secret)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let delivery_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhook_deliveries \
         (id, organization_id, webhook_id, event_id, payload, status) \
         VALUES ($1, $2, $3, 'evt-force', '{}'::jsonb, 'delivered')",
    )
    .bind(delivery_id)
    .bind(env.organization_id)
    .bind(webhook_id)
    .execute(&env.superuser)
    .await?;
    let grant_id = insert_agent_grant(
        &env,
        work.agent_id,
        &[work.project_id],
        &[other_secret, target_secret, third_secret],
    )
    .await?;
    let non_referencing_grant_id =
        insert_agent_grant(&env, work.agent_id, &[work.project_id], &[other_secret]).await?;
    create_repositories_table(&env).await?;
    let repository_id = Uuid::now_v7();
    insert_repository(&env, repository_id, Some(target_secret)).await?;
    let other_repository_id = Uuid::now_v7();
    insert_repository(&env, other_repository_id, Some(other_secret)).await?;

    let force = delete_secret(&env, &env.headers(), target_secret, Some("force=true")).await?;
    assert_eq!(force.status, StatusCode::NO_CONTENT, "{}", force.text);
    assert!(force.text.is_empty());
    assert!(!force.text.contains(CANARY_ONE));
    assert!(fetch_db_secret(&env, target_secret).await?.is_none());
    assert!(fetch_db_secret(&env, other_secret).await?.is_some());

    let webhook_row: Option<(bool, Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT is_active, signing_secret_id, direction, target_url \
         FROM webhooks WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .fetch_optional(&env.superuser)
    .await?;
    assert_eq!(
        webhook_row,
        Some((
            false,
            None,
            "outbound".to_string(),
            "https://hooks.example.test/force".to_string()
        ))
    );
    let delivery_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM webhook_deliveries WHERE organization_id = $1 AND webhook_id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(delivery_count, 1);
    let grant_allowed: Vec<Uuid> =
        sqlx::query_scalar("SELECT allowed_secret_ids FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(grant_allowed, vec![other_secret, third_secret]);
    let non_referencing_allowed: Vec<Uuid> =
        sqlx::query_scalar("SELECT allowed_secret_ids FROM agent_grants WHERE id = $1")
            .bind(non_referencing_grant_id)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(non_referencing_allowed, vec![other_secret]);

    let project_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
                 FROM projects WHERE _id = UUID '{}'",
                work.project_id
            ),
            &[],
        )
        .await?;
    let project_policy_value: Value =
        serde_json::from_str(&project_rows[0].try_get::<_, String>("sandbox_policy")?)?;
    let project_bindings = project_policy_value["network"]["secret_proxy_bindings"]
        .as_array()
        .ok_or_else(|| test_error("project bindings missing"))?;
    assert_eq!(project_bindings.len(), 1);
    assert_eq!(
        project_bindings[0]["secret_id"],
        json!(other_secret.to_string())
    );
    assert_eq!(
        project_policy_value["network"]["egress_allowlist"][0],
        "api.example.test:443"
    );
    assert_eq!(project_policy_value["version"], 1);

    let agent_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
                 FROM agents WHERE _id = UUID '{}'",
                work.agent_id
            ),
            &[],
        )
        .await?;
    let agent_policy_value: Value =
        serde_json::from_str(&agent_rows[0].try_get::<_, String>("sandbox_policy")?)?;
    let agent_bindings = agent_policy_value["network"]["secret_proxy_bindings"]
        .as_array()
        .ok_or_else(|| test_error("agent bindings missing"))?;
    assert_eq!(agent_bindings.len(), 1);
    assert_eq!(
        agent_bindings[0]["secret_id"],
        json!(other_secret.to_string())
    );

    let repository_value: Option<String> = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(auth_secret_id AS VARCHAR) AS auth_secret_id \
                 FROM repositories WHERE _id = UUID '{repository_id}'"
            ),
            &[],
        )
        .await?
        .first()
        .map(|row| row.try_get::<_, Option<String>>("auth_secret_id"))
        .transpose()?
        .flatten();
    assert!(repository_value.is_none());
    let other_repository_value: Option<String> = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(auth_secret_id AS VARCHAR) AS auth_secret_id \
                 FROM repositories WHERE _id = UUID '{other_repository_id}'"
            ),
            &[],
        )
        .await?
        .first()
        .map(|row| row.try_get::<_, Option<String>>("auth_secret_id"))
        .transpose()?
        .flatten();
    assert_eq!(other_repository_value, Some(other_secret.to_string()));

    let audit_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(action AS VARCHAR) AS action, CAST(resource_type AS VARCHAR) AS resource_type, \
                 CAST(resource_id AS VARCHAR) AS resource_id, CAST(actor_type AS VARCHAR) AS actor_type, \
                 CAST(actor_id AS VARCHAR) AS actor_id, CAST(decision AS VARCHAR) AS decision, \
                 CAST(metadata AS VARCHAR) AS metadata \
                 FROM audit_events WHERE organization_id = UUID '{}' AND resource_id = UUID '{target_secret}'",
                env.organization_id
            ),
            &[],
        )
        .await?;
    assert!(!audit_rows.is_empty(), "force delete audit event missing");
    let audit = &audit_rows[0];
    assert_eq!(audit.try_get::<_, String>("action")?, "secret.force_delete");
    assert_eq!(audit.try_get::<_, String>("resource_type")?, "secret");
    assert_eq!(
        audit.try_get::<_, String>("resource_id")?,
        target_secret.to_string()
    );
    assert_eq!(
        audit.try_get::<_, String>("actor_type")?,
        "organization_member"
    );
    assert_eq!(
        audit.try_get::<_, String>("actor_id")?,
        env.owner_member_id.to_string()
    );
    assert_eq!(audit.try_get::<_, String>("decision")?, "allow");
    let audit_metadata = audit.try_get::<_, String>("metadata")?;
    assert!(!audit_metadata.contains(CANARY_ONE));
    let audit_json: Value = serde_json::from_str(&audit_metadata)?;
    assert_eq!(audit_json["force"], true);

    let domain_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(event_type AS VARCHAR) AS event_type, CAST(entity_type AS VARCHAR) AS entity_type, \
                 CAST(entity_id AS VARCHAR) AS entity_id, CAST(payload AS VARCHAR) AS payload \
                 FROM domain_events WHERE organization_id = UUID '{}' AND entity_id = UUID '{target_secret}'",
                env.organization_id
            ),
            &[],
        )
        .await?;
    assert!(!domain_rows.is_empty(), "force delete domain event missing");
    let domain = &domain_rows[0];
    assert_eq!(
        domain.try_get::<_, String>("event_type")?,
        "secret.force_deleted"
    );
    assert_eq!(domain.try_get::<_, String>("entity_type")?, "secret");
    assert_eq!(
        domain.try_get::<_, String>("entity_id")?,
        target_secret.to_string()
    );
    let domain_payload = domain.try_get::<_, String>("payload")?;
    assert!(!domain_payload.contains(CANARY_ONE));

    // Non-canonical force values are rejected with 422 and no side effects.
    let second_target = Uuid::now_v7();
    let second_create = put_secret(
        &env,
        &env.headers(),
        second_target,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "force-second-target",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(
        second_create.status,
        StatusCode::OK,
        "{}",
        second_create.text
    );
    let update_policy = policy_with_bindings(vec![
        binding_json(
            other_secret,
            "OPENAI_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
        binding_json(
            second_target,
            "ANTHROPIC_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
    ]);
    env.xtdb
        .batch_execute(&format!(
            "UPDATE projects SET sandbox_policy = {} WHERE _id = UUID '{}';",
            sql_literal(&update_policy.to_string()),
            work.project_id
        ))
        .await?;
    for query in [
        "force=false",
        "force=1",
        "force=TRUE",
        "force=",
        "force",
        "force=true&force=true",
    ] {
        let response = delete_secret(&env, &env.headers(), second_target, Some(query)).await?;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "query {query}: {}",
            response.text
        );
        assert_eq!(response.error_code(), Some("INVALID_FORCE_PARAMETER"));
    }
    assert!(fetch_db_secret(&env, second_target).await?.is_some());
    let second_policy_after = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
                 FROM projects WHERE _id = UUID '{}'",
                work.project_id
            ),
            &[],
        )
        .await?;
    let second_policy_json: Value =
        serde_json::from_str(&second_policy_after[0].try_get::<_, String>("sandbox_policy")?)?;
    assert_eq!(
        second_policy_json["network"]["secret_proxy_bindings"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    let already_deleted =
        delete_secret(&env, &env.headers(), target_secret, Some("force=true")).await?;
    assert_eq!(already_deleted.status, StatusCode::NOT_FOUND);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_secret_force_partial_failure_and_retry() -> TestResult {
    let env = setup().await?;
    let target_secret = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![binding_json(
        target_secret,
        "ANTHROPIC_BASE_URL",
        "https://api.example.test:443",
        "x-api-key",
    )]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "partial-failure-project",
        &project_policy,
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let create = put_secret(
        &env,
        &env.headers(),
        target_secret,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "partial-failure-secret",
            "webhook_signing",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(create.status, StatusCode::OK, "{}", create.text);
    let webhook_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webhooks \
         (id, organization_id, project_id, direction, provider_kind, target_url, \
          signing_secret_id, created_by_user_id) \
         VALUES ($1, $2, $3, 'outbound', 'generic_xfeat', 'https://hooks.example.test/partial', $4, $5)",
    )
    .bind(webhook_id)
    .bind(env.organization_id)
    .bind(work.project_id)
    .bind(target_secret)
    .bind(env.owner_user_id)
    .execute(&env.superuser)
    .await?;
    let grant_id =
        insert_agent_grant(&env, work.agent_id, &[work.project_id], &[target_secret]).await?;

    let function_sql = format!(
        "CREATE FUNCTION xf25_fail_secret_delete() RETURNS TRIGGER LANGUAGE plpgsql AS $$ \
         BEGIN IF OLD.id = UUID '{target_secret}' THEN \
         RAISE EXCEPTION 'injected secret delete failure'; END IF; RETURN OLD; END; $$"
    );
    sqlx::query(sqlx::AssertSqlSafe(function_sql))
        .execute(&env.superuser)
        .await?;
    sqlx::query(
        "CREATE TRIGGER xf25_fail_secret_delete_trigger BEFORE DELETE ON secrets \
         FOR EACH ROW EXECUTE FUNCTION xf25_fail_secret_delete()",
    )
    .execute(&env.superuser)
    .await?;

    let headers = with_idempotency(env.headers(), "xf25-force-retry");
    let failed = delete_secret(&env, &headers, target_secret, Some("force=true")).await?;
    assert!(
        !failed.status.is_success(),
        "injected failure must return error: {}",
        failed.text
    );
    assert!(fetch_db_secret(&env, target_secret).await?.is_some());
    let webhook_after_failure: (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT signing_secret_id, is_active FROM webhooks WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(webhook_after_failure, (Some(target_secret), true));
    let grant_after_failure: Vec<Uuid> =
        sqlx::query_scalar("SELECT allowed_secret_ids FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(grant_after_failure, vec![target_secret]);

    // XTDB unlink + audit committed before the failed PostgreSQL transaction.
    let project_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
                 FROM projects WHERE _id = UUID '{}'",
                work.project_id
            ),
            &[],
        )
        .await?;
    let policy_value: Value =
        serde_json::from_str(&project_rows[0].try_get::<_, String>("sandbox_policy")?)?;
    assert_eq!(
        policy_value["network"]["secret_proxy_bindings"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    let audit_query = format!(
        "SELECT CAST(_id AS VARCHAR) AS id FROM audit_events \
         WHERE organization_id = UUID '{}' AND resource_id = UUID '{target_secret}' \
           AND action = 'secret.force_delete'",
        env.organization_id
    );
    let audit_count_after_failure = env.xtdb.query(&audit_query, &[]).await?.len();
    assert!(audit_count_after_failure >= 1);

    sqlx::query("DROP TRIGGER xf25_fail_secret_delete_trigger ON secrets")
        .execute(&env.superuser)
        .await?;
    sqlx::query("DROP FUNCTION xf25_fail_secret_delete()")
        .execute(&env.superuser)
        .await?;
    let retried = delete_secret(&env, &headers, target_secret, Some("force=true")).await?;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text);
    assert!(fetch_db_secret(&env, target_secret).await?.is_none());
    let webhook_after_retry: (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT signing_secret_id, is_active FROM webhooks WHERE organization_id = $1 AND id = $2",
    )
    .bind(env.organization_id)
    .bind(webhook_id)
    .fetch_one(&env.superuser)
    .await?;
    assert_eq!(webhook_after_retry, (None, false));
    let grant_after_retry: Vec<Uuid> =
        sqlx::query_scalar("SELECT allowed_secret_ids FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(&env.superuser)
            .await?;
    assert!(grant_after_retry.is_empty());
    let audit_count_after_retry = env.xtdb.query(&audit_query, &[]).await?.len();
    assert!(audit_count_after_retry >= audit_count_after_failure);

    // Replay of the stored DELETE idempotency response does not repeat XTDB audit.
    let replayed = delete_secret(&env, &headers, target_secret, Some("force=true")).await?;
    assert_eq!(replayed.status, StatusCode::NO_CONTENT, "{}", replayed.text);
    assert_eq!(replayed.header("idempotency-replayed"), Some("true"));
    let audit_count_after_replay = env.xtdb.query(&audit_query, &[]).await?.len();
    assert_eq!(audit_count_after_replay, audit_count_after_retry);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_secret_missing_repositories_table_is_empty_set() -> TestResult {
    let env = setup().await?;
    let secret_unreferenced = Uuid::now_v7();
    let create_unreferenced = put_secret(
        &env,
        &env.headers(),
        secret_unreferenced,
        &secret_body(
            None,
            Vec::new(),
            "no-repository-unreferenced",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(create_unreferenced.status, StatusCode::OK);
    // Fresh organization database has no repositories table; the reference
    // query yields an empty set and deletion succeeds.
    let delete_unreferenced =
        delete_secret(&env, &env.headers(), secret_unreferenced, None).await?;
    assert_eq!(
        delete_unreferenced.status,
        StatusCode::NO_CONTENT,
        "{}",
        delete_unreferenced.text
    );

    let referenced_secret = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![binding_json(
        referenced_secret,
        "ANTHROPIC_BASE_URL",
        "https://api.example.test:443",
        "x-api-key",
    )]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "missing-repository-project",
        &project_policy,
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let create_referenced = put_secret(
        &env,
        &env.headers(),
        referenced_secret,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "no-repository-referenced",
            "egress_proxy",
            Vec::new(),
            CANARY_TWO,
        ),
    )
    .await?;
    assert_eq!(create_referenced.status, StatusCode::OK);
    let conflict = delete_secret(&env, &env.headers(), referenced_secret, None).await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.text);
    assert_eq!(conflict.error_code(), Some("SECRET_REFERENCES_EXIST"));
    let deps = conflict.body["error"]["details"]["dependencies"]
        .as_array()
        .ok_or_else(|| test_error("missing dependencies"))?;
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0]["entity_type"], "project");
    assert_eq!(deps[0]["entity_id"], json!(work.project_id));

    // Force path handles the absent repositories table and unlinks the project.
    let forced = delete_secret(&env, &env.headers(), referenced_secret, Some("force=true")).await?;
    assert_eq!(forced.status, StatusCode::NO_CONTENT, "{}", forced.text);
    let project_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy \
                 FROM projects WHERE _id = UUID '{}'",
                work.project_id
            ),
            &[],
        )
        .await?;
    let policy_value: Value =
        serde_json::from_str(&project_rows[0].try_get::<_, String>("sandbox_policy")?)?;
    assert_eq!(
        policy_value["network"]["secret_proxy_bindings"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    env.shutdown().await;
    Ok(())
}

async fn enroll_node(
    env: &TestEnv,
    token: &str,
    scope: worker_v1::WorkerNodeScope,
    project_id: Option<Uuid>,
    attestation: Option<worker_v1::SandboxAttestationStatus>,
    name: &str,
) -> TestResult<SeededNode> {
    let channel = public_tls_channel(env.grpc_port, &env.ca_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let (key, csr) = generate_csr()?;
    let request = EnrollNodeRequest {
        join_token: token.to_string(),
        name: name.to_string(),
        scope: scope as i32,
        project_id: project_id.map(|value| value.to_string()),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        sandbox_runtimes: vec![worker_v1::SandboxRuntime::Kata as i32],
        installed_agent_runtimes: vec![worker_v1::AgentRuntimeKind::MockDeterministic as i32],
        max_concurrency: 8,
        labels: HashMap::new(),
        certificate_request_pem: csr,
        attestation_status: attestation.map(|value| value as i32),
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

async fn seed_run(
    env: &TestEnv,
    work: &SeedWork,
    member_id: Uuid,
    node_id: Uuid,
    status: &str,
    fencing_token: i64,
) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    let organization_id = env.organization_id;
    let xtdb_sql = format!(
        "INSERT INTO runs RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project}', task_id: UUID '{task}', agent_id: UUID '{agent}', \
         triggered_by_organization_member_id: UUID '{member_id}', assigned_node_id: UUID '{node_id}', \
         selected_sandbox_runtime: 'kata', effective_node_selector: '{{}}', \
         execution_mode: 'remote_team', replay_of_run_id: NULL, replay_mode: NULL, \
         source_erased: false, status: {}, fencing_token: {fencing_token}::BIGINT, \
         snapshot_system_time: NULL, snapshot_valid_time: NULL, snapshot_tx_id: NULL, \
         context_manifest_id: NULL, pty_recording_s3_key: NULL, pty_recording_sha256: NULL, \
         pty_recording_size_bytes: NULL, workspace_snapshot_s3_key: NULL, \
         workspace_snapshot_sha256: NULL, workspace_snapshot_size_bytes: NULL, \
         exit_code: NULL, error_summary: NULL }};",
        sql_literal(status),
        project = work.project_id,
        task = work.task_id,
        agent = work.agent_id,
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
                 '{}'::jsonb, 20, 'leased', 0, 0, 0, 3, $8)",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(work.project_id)
    .bind(work.task_id)
    .bind(work.agent_id)
    .bind(member_id)
    .bind(node_id)
    .bind(fencing_token)
    .execute(&env.superuser)
    .await?;
    sqlx::query(
        "INSERT INTO run_leases \
         (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, \
          lease_expires_at, cancel_requested, heartbeat_at) \
         VALUES ($1, $2, $3, 'kata', $4, now() + interval '1 hour', false, now())",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(node_id)
    .bind(fencing_token)
    .execute(&env.superuser)
    .await?;
    Ok(run_id)
}

async fn fetch_secrets_call(
    env: &TestEnv,
    node: &SeededNode,
    run_id: &str,
    fencing_token: u64,
    secret_ids: Vec<String>,
) -> TestResult<Result<FetchRunSecretsResponse, tonic::Status>> {
    let channel = mtls_channel(env.grpc_port, &env.ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let result = client
        .fetch_run_secrets(worker_v1::FetchRunSecretsRequest {
            run_id: run_id.to_string(),
            fencing_token,
            secret_ids,
        })
        .await;
    Ok(result.map(|response| response.into_inner()))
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
        None,
        None,
        name,
    )
    .await
}

async fn create_personal_node(
    env: &TestEnv,
    name: &str,
    attestation: Option<worker_v1::SandboxAttestationStatus>,
) -> TestResult<SeededNode> {
    let token = create_join_token(
        &env.http,
        &env.base,
        &env.session,
        &json!({ "organization_id": env.organization_id, "scope": "personal_local" }),
    )
    .await?;
    enroll_node(
        env,
        &token,
        worker_v1::WorkerNodeScope::PersonalLocal,
        None,
        attestation,
        name,
    )
    .await
}

fn id_strings(ids: &[Uuid]) -> Vec<String> {
    ids.iter().map(Uuid::to_string).collect()
}

#[tokio::test]
async fn fetch_run_secrets_success_order_dedupe_and_fields() -> TestResult {
    let env = setup().await?;
    let s1 = Uuid::now_v7();
    let s2 = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![
        binding_json(
            s1,
            "ANTHROPIC_BASE_URL",
            "https://api.example.test:443",
            "x-api-key",
        ),
        binding_json(
            s2,
            "OPENAI_BASE_URL",
            "https://git.example.test:443",
            "x-api-key",
        ),
    ]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "fetch-success-project",
        &project_policy,
        &json!({}),
    )
    .await?;
    assert_eq!(
        put_secret(
            &env,
            &env.headers(),
            s1,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                "fetch-s1",
                "egress_proxy",
                vec!["api.example.test".to_string()],
                CANARY_ONE,
            ),
        )
        .await?
        .status,
        StatusCode::OK
    );
    assert_eq!(
        put_secret(
            &env,
            &env.headers(),
            s2,
            &secret_body(
                None,
                vec![work.project_id],
                "fetch-s2",
                "git_gateway",
                vec!["git.example.test".to_string()],
                CANARY_TWO,
            ),
        )
        .await?
        .status,
        StatusCode::OK
    );
    let node = create_shared_node(&env, "fetch-success-node").await?;
    let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 1).await?;
    let response = fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[s2, s1, s2]),
    )
    .await?
    .map_err(|status| test_error(format!("fetch failed: {status}")))?;
    let secrets = response.secrets;
    assert_eq!(secrets.len(), 2);
    assert_eq!(secrets[0].secret_id, s2.to_string());
    assert_eq!(secrets[1].secret_id, s1.to_string());
    assert_eq!(
        secrets[0].delivery_mode,
        worker_v1::SecretDeliveryMode::GitGateway as i32
    );
    assert_eq!(
        secrets[1].delivery_mode,
        worker_v1::SecretDeliveryMode::EgressProxy as i32
    );
    assert_eq!(secrets[0].secret_value, CANARY_TWO.as_bytes());
    assert_eq!(secrets[1].secret_value, CANARY_ONE.as_bytes());
    assert_eq!(secrets[0].allowed_hosts, vec!["git.example.test"]);
    assert_eq!(secrets[1].allowed_hosts, vec!["api.example.test"]);
    assert_eq!(
        secrets[1].local_upstream_env.as_deref(),
        Some("ANTHROPIC_BASE_URL")
    );
    assert_eq!(
        secrets[1].upstream_url.as_deref(),
        Some("https://api.example.test:443")
    );
    assert_eq!(secrets[1].inject_header.as_deref(), Some("x-api-key"));
    assert_eq!(
        secrets[0].local_upstream_env.as_deref(),
        Some("OPENAI_BASE_URL")
    );
    assert!(secrets[0].expires_at.is_none());
    assert!(secrets[1].expires_at.is_none());
    assert_eq!(secrets[0].key_version, 1);
    assert_eq!(secrets[1].key_version, 1);

    let empty = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, Vec::new())
        .await?
        .map_err(|status| test_error(format!("empty fetch failed: {status}")))?;
    assert!(empty.secrets.is_empty());

    let unknown = Uuid::now_v7();
    let unknown_error =
        match fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[unknown]))
            .await?
        {
            Ok(_) => return Err(test_error("unknown secret must be denied")),
            Err(status) => status,
        };
    assert_eq!(unknown_error.code(), tonic::Code::PermissionDenied);
    assert!(!unknown_error.message().contains(CANARY_ONE));
    let malformed_error = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        vec!["not-a-uuid".to_string()],
    )
    .await?
    {
        Ok(_) => return Err(test_error("malformed secret id must be denied")),
        Err(status) => status,
    };
    assert_eq!(malformed_error.code(), tonic::Code::PermissionDenied);
    assert_eq!(malformed_error.message(), unknown_error.message());

    let mixed_error = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[s1, unknown, s2]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("mixed allowed/denied request must fail closed")),
        Err(status) => status,
    };
    assert_eq!(mixed_error.code(), tonic::Code::PermissionDenied);
    assert_eq!(mixed_error.message(), unknown_error.message());
    assert!(!mixed_error.message().contains(CANARY_ONE));
    assert!(!mixed_error.message().contains(CANARY_TWO));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_personal_local_refused_unattested_and_attested() -> TestResult {
    let env = setup().await?;
    let s1 = Uuid::now_v7();
    let project_policy = policy_with_bindings(vec![binding_json(
        s1,
        "ANTHROPIC_BASE_URL",
        "https://api.example.test:443",
        "x-api-key",
    )]);
    let work = seed_work(
        &env,
        env.owner_member_id,
        "personal-local-project",
        &project_policy,
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    assert_eq!(
        put_secret(
            &env,
            &env.headers(),
            s1,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                "personal-local-secret",
                "egress_proxy",
                vec!["api.example.test".to_string()],
                CANARY_ONE,
            ),
        )
        .await?
        .status,
        StatusCode::OK
    );
    let unknown_version_secret = Uuid::now_v7();
    assert_eq!(
        put_secret(
            &env,
            &env.headers(),
            unknown_version_secret,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                "unknown-version-secret",
                "egress_proxy",
                vec!["api.example.test".to_string()],
                CANARY_TWO,
            ),
        )
        .await?
        .status,
        StatusCode::OK
    );
    sqlx::query("UPDATE secrets SET key_version = 9 WHERE organization_id = $1 AND id = $2")
        .bind(env.organization_id)
        .bind(unknown_version_secret)
        .execute(&env.superuser)
        .await?;

    let unattested = create_personal_node(&env, "personal-unattested", None).await?;
    let attested = create_personal_node(
        &env,
        "personal-attested",
        Some(worker_v1::SandboxAttestationStatus::Attested),
    )
    .await?;
    let attested_status: String =
        sqlx::query_scalar("SELECT attestation_status FROM worker_nodes WHERE id = $1")
            .bind(attested.node_id)
            .fetch_one(&env.superuser)
            .await?;
    assert_eq!(attested_status, "attested");

    for node in [&unattested, &attested] {
        let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 1).await?;
        let denied = match fetch_secrets_call(&env, node, &run_id.to_string(), 1, id_strings(&[s1]))
            .await?
        {
            Ok(_) => {
                return Err(test_error(
                    "personal_local must never receive corporate secrets",
                ));
            }
            Err(status) => status,
        };
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        assert!(!denied.message().contains(CANARY_ONE));
        let unknown_denied = match fetch_secrets_call(
            &env,
            node,
            &run_id.to_string(),
            1,
            id_strings(&[unknown_version_secret]),
        )
        .await?
        {
            Ok(_) => return Err(test_error("personal_local unknown-version must be denied")),
            Err(status) => status,
        };
        assert_eq!(unknown_denied.code(), tonic::Code::PermissionDenied);
        assert_eq!(unknown_denied.message(), denied.message());
    }

    // A shared operator node with the same unknown-version secret fails closed
    // at decryption rather than returning a partial or generic authorization success.
    let shared = create_shared_node(&env, "shared-unknown-version").await?;
    let shared_run = seed_run(
        &env,
        &work,
        env.owner_member_id,
        shared.node_id,
        "running",
        1,
    )
    .await?;
    let shared_error = match fetch_secrets_call(
        &env,
        &shared,
        &shared_run.to_string(),
        1,
        id_strings(&[unknown_version_secret]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("unknown key_version must fail closed")),
        Err(status) => status,
    };
    assert_ne!(shared_error.code(), tonic::Code::PermissionDenied);
    assert!(!shared_error.message().contains(CANARY_TWO));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_zombie_fencing_and_lease() -> TestResult {
    let env = setup().await?;
    let s1 = Uuid::now_v7();
    let work = seed_work(
        &env,
        env.owner_member_id,
        "zombie-project",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    assert_eq!(
        put_secret(
            &env,
            &env.headers(),
            s1,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                "zombie-secret",
                "egress_proxy",
                Vec::new(),
                CANARY_ONE,
            ),
        )
        .await?
        .status,
        StatusCode::OK
    );
    let node = create_shared_node(&env, "zombie-node").await?;
    let second_node = create_shared_node(&env, "zombie-node-2").await?;
    let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 2).await?;
    let baseline = fetch_secrets_call(&env, &node, &run_id.to_string(), 2, id_strings(&[s1]))
        .await?
        .map_err(|status| test_error(format!("baseline fetch failed: {status}")))?;
    assert_eq!(baseline.secrets.len(), 1);

    let stale = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("stale fencing_token must be rejected"))?;
    assert_eq!(stale.code(), tonic::Code::FailedPrecondition);

    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() - interval '1 minute' WHERE run_id = $1",
    )
    .bind(run_id)
    .execute(&env.superuser)
    .await?;
    let expired = fetch_secrets_call(&env, &node, &run_id.to_string(), 2, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("expired lease must be rejected"))?;
    assert_eq!(expired.code(), tonic::Code::FailedPrecondition);
    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() + interval '1 hour' WHERE run_id = $1",
    )
    .bind(run_id)
    .execute(&env.superuser)
    .await?;

    sqlx::query("UPDATE run_leases SET node_id = $2 WHERE run_id = $1")
        .bind(run_id)
        .bind(second_node.node_id)
        .execute(&env.superuser)
        .await?;
    let wrong_node = fetch_secrets_call(&env, &node, &run_id.to_string(), 2, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("wrong-node lease must be rejected"))?;
    assert_eq!(wrong_node.code(), tonic::Code::FailedPrecondition);
    sqlx::query("UPDATE run_leases SET node_id = $2 WHERE run_id = $1")
        .bind(run_id)
        .bind(node.node_id)
        .execute(&env.superuser)
        .await?;

    sqlx::query("DELETE FROM run_leases WHERE run_id = $1")
        .bind(run_id)
        .execute(&env.superuser)
        .await?;
    let missing_lease = fetch_secrets_call(&env, &node, &run_id.to_string(), 2, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("missing lease must be rejected"))?;
    assert_eq!(missing_lease.code(), tonic::Code::FailedPrecondition);
    sqlx::query(
        "INSERT INTO run_leases \
         (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, \
          lease_expires_at, cancel_requested, heartbeat_at) \
         VALUES ($1, $2, $3, 'kata', 2, now() + interval '1 hour', false, now())",
    )
    .bind(run_id)
    .bind(env.organization_id)
    .bind(node.node_id)
    .execute(&env.superuser)
    .await?;

    env.xtdb
        .batch_execute(&format!(
            "UPDATE runs SET status = 'waiting_human' WHERE _id = UUID '{run_id}';"
        ))
        .await?;
    let paused = fetch_secrets_call(&env, &node, &run_id.to_string(), 2, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("paused run with leftover lease must be rejected"))?;
    assert_eq!(paused.code(), tonic::Code::FailedPrecondition);
    env.xtdb
        .batch_execute(&format!(
            "UPDATE runs SET status = 'running' WHERE _id = UUID '{run_id}';"
        ))
        .await?;

    let unknown_run = fetch_secrets_call(
        &env,
        &node,
        &Uuid::now_v7().to_string(),
        2,
        id_strings(&[s1]),
    )
    .await?
    .err()
    .ok_or_else(|| test_error("unknown run must be not_found"))?;
    assert_eq!(unknown_run.code(), tonic::Code::NotFound);
    let malformed_run = fetch_secrets_call(&env, &node, "not-a-uuid", 2, id_strings(&[s1]))
        .await?
        .err()
        .ok_or_else(|| test_error("malformed run_id must be invalid_argument"))?;
    assert_eq!(malformed_run.code(), tonic::Code::InvalidArgument);

    // A call without an enrolled client certificate is unauthenticated.
    let channel = public_tls_channel(env.grpc_port, &env.ca_pem).await?;
    let mut anonymous_client = WorkerServiceClient::new(channel);
    let anonymous = anonymous_client
        .fetch_run_secrets(worker_v1::FetchRunSecretsRequest {
            run_id: run_id.to_string(),
            fencing_token: 2,
            secret_ids: id_strings(&[s1]),
        })
        .await
        .err()
        .ok_or_else(|| test_error("unauthenticated FetchRunSecrets must fail"))?;
    assert_eq!(anonymous.code(), tonic::Code::Unauthenticated);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn secret_unconfigured_backend_fails_closed() -> TestResult {
    let env = setup_with_backend(None).await?;
    let secret_id = Uuid::now_v7();
    let put = put_secret(
        &env,
        &env.headers(),
        secret_id,
        &secret_body(
            None,
            Vec::new(),
            "unconfigured-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(put.status, StatusCode::SERVICE_UNAVAILABLE, "{}", put.text);
    assert_eq!(put.error_code(), Some("SECRET_BACKEND_UNAVAILABLE"));
    let get = get_secrets(&env, &env.headers(), None).await?;
    assert_eq!(get.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(get.error_code(), Some("SECRET_BACKEND_UNAVAILABLE"));
    let delete = delete_secret(&env, &env.headers(), secret_id, None).await?;
    assert_eq!(delete.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(delete.error_code(), Some("SECRET_BACKEND_UNAVAILABLE"));

    let work = seed_work(
        &env,
        env.owner_member_id,
        "unconfigured-project",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let node = create_shared_node(&env, "unconfigured-node").await?;
    let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 1).await?;
    let error = fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[Uuid::now_v7()]),
    )
    .await?
    .err()
    .ok_or_else(|| test_error("unconfigured FetchRunSecrets must fail"))?;
    assert_eq!(error.code(), tonic::Code::Unavailable);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_project_organization_share_and_cross_tenant() -> TestResult {
    let env = setup().await?;
    let s_project_a = Uuid::now_v7();
    let s_project_b = Uuid::now_v7();
    let s_organization_shared = Uuid::now_v7();
    let s_organization_unshared = Uuid::now_v7();
    let work_a = seed_work(
        &env,
        env.owner_member_id,
        "share-project-a",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let work_b = seed_work(
        &env,
        env.owner_member_id,
        "share-project-b",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    for (id, project_id, shareable, name, value) in [
        (
            s_project_a,
            Some(work_a.project_id),
            Vec::new(),
            "project-a",
            CANARY_ONE,
        ),
        (
            s_project_b,
            Some(work_b.project_id),
            Vec::new(),
            "project-b",
            CANARY_TWO,
        ),
        (
            s_organization_shared,
            None,
            vec![work_a.project_id],
            "organization-shared",
            CANARY_ONE,
        ),
        (
            s_organization_unshared,
            None,
            vec![work_b.project_id],
            "organization-unshared",
            CANARY_TWO,
        ),
    ] {
        let response = put_secret(
            &env,
            &env.headers(),
            id,
            &secret_body(
                project_id,
                shareable,
                name,
                "egress_proxy",
                Vec::new(),
                value,
            ),
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
    let node = create_shared_node(&env, "share-node").await?;
    let run_id = seed_run(
        &env,
        &work_a,
        env.owner_member_id,
        node.node_id,
        "running",
        1,
    )
    .await?;
    let allowed = fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[s_project_a, s_organization_shared]),
    )
    .await?
    .map_err(|status| test_error(format!("project/organization share fetch failed: {status}")))?;
    assert_eq!(allowed.secrets.len(), 2);
    assert_eq!(allowed.secrets[0].secret_id, s_project_a.to_string());
    assert_eq!(
        allowed.secrets[1].secret_id,
        s_organization_shared.to_string()
    );

    let unknown_id = Uuid::now_v7();
    let unknown_error = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[unknown_id]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("unknown secret must be denied")),
        Err(status) => status,
    };
    assert_eq!(unknown_error.code(), tonic::Code::PermissionDenied);
    for denied_id in [s_project_b, s_organization_unshared] {
        let denied = match fetch_secrets_call(
            &env,
            &node,
            &run_id.to_string(),
            1,
            id_strings(&[denied_id]),
        )
        .await?
        {
            Ok(_) => return Err(test_error("out-of-scope secret must be denied")),
            Err(status) => status,
        };
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        assert_eq!(denied.message(), unknown_error.message());
    }

    let mixed = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[s_project_a, s_project_b]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("mixed request must not return partial secrets")),
        Err(status) => status,
    };
    assert_eq!(mixed.code(), tonic::Code::PermissionDenied);
    assert_eq!(mixed.message(), unknown_error.message());

    // Cross-tenant secret id produces the same generic permission_denied.
    let second_organization_body = json!({
        "slug": format!("xf25-run-organization-b-{}", Uuid::now_v7()),
        "display_name": "XF-25 Run Organization B",
        "xtdb_cluster_id": "xf25-local-shared",
        "retention_days": 30
    });
    let (status, second_organization) = rest_json(
        &env.http,
        Method::POST,
        &format!("{}/v1/organizations", env.base),
        &env.headers(),
        Some(&second_organization_body),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{second_organization}");
    let second_organization_id = Uuid::parse_str(
        second_organization["id"]
            .as_str()
            .ok_or_else(|| test_error("second organization id missing"))?,
    )?;
    let cross_secret_id = Uuid::now_v7();
    let mut cross_body = secret_body(
        None,
        Vec::new(),
        "cross-tenant-run-secret",
        "egress_proxy",
        Vec::new(),
        CANARY_TWO,
    );
    cross_body["organization_id"] = json!(second_organization_id);
    let cross_create = put_secret(&env, &env.headers(), cross_secret_id, &cross_body).await?;
    assert_eq!(cross_create.status, StatusCode::OK, "{}", cross_create.text);
    let cross_denied = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[cross_secret_id]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("cross-tenant secret must be denied")),
        Err(status) => status,
    };
    assert_eq!(cross_denied.code(), tonic::Code::PermissionDenied);
    assert_eq!(cross_denied.message(), unknown_error.message());

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_webhook_signing_denied() -> TestResult {
    let env = setup().await?;
    let webhook_secret = Uuid::now_v7();
    let valid_secret = Uuid::now_v7();
    let work = seed_work(
        &env,
        env.owner_member_id,
        "webhook-fetch-project",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    for (id, name, delivery_mode, value) in [
        (
            webhook_secret,
            "fetch-webhook",
            "webhook_signing",
            CANARY_ONE,
        ),
        (valid_secret, "fetch-valid", "egress_proxy", CANARY_TWO),
    ] {
        let response = put_secret(
            &env,
            &env.headers(),
            id,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                name,
                delivery_mode,
                Vec::new(),
                value,
            ),
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
    // A grant allowing the webhook secret does not override delivery-mode denial.
    insert_agent_grant(
        &env,
        work.agent_id,
        &[work.project_id],
        &[webhook_secret, valid_secret],
    )
    .await?;
    let node = create_shared_node(&env, "webhook-fetch-node").await?;
    let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 1).await?;
    let valid = fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[valid_secret]),
    )
    .await?
    .map_err(|status| test_error(format!("valid secret fetch failed: {status}")))?;
    assert_eq!(valid.secrets.len(), 1);
    assert_eq!(valid.secrets[0].secret_id, valid_secret.to_string());

    let denied = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[webhook_secret]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("webhook_signing secret must be denied")),
        Err(status) => status,
    };
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    assert_eq!(
        denied.message(),
        "requested secret is not available for this run"
    );
    let mixed = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[valid_secret, webhook_secret]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("mixed webhook_signing request must fail closed")),
        Err(status) => status,
    };
    assert_eq!(mixed.code(), tonic::Code::PermissionDenied);
    assert!(!mixed.message().contains(CANARY_ONE));
    assert!(!mixed.message().contains(CANARY_TWO));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_agent_grants_union_narrowing() -> TestResult {
    let env = setup().await?;
    let s1 = Uuid::now_v7();
    let s2 = Uuid::now_v7();
    let s3 = Uuid::now_v7();
    let s_other = Uuid::now_v7();
    let work_a = seed_work(
        &env,
        env.owner_member_id,
        "grant-project-a",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let work_b = seed_work(
        &env,
        env.owner_member_id,
        "grant-project-b",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    for (id, project_id, name, value) in [
        (s1, work_a.project_id, "grant-s1", CANARY_ONE),
        (s2, work_a.project_id, "grant-s2", CANARY_TWO),
        (s3, work_a.project_id, "grant-s3", CANARY_ONE),
        (s_other, work_b.project_id, "grant-other", CANARY_TWO),
    ] {
        let response = put_secret(
            &env,
            &env.headers(),
            id,
            &secret_body(
                Some(project_id),
                Vec::new(),
                name,
                "egress_proxy",
                Vec::new(),
                value,
            ),
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
    let node = create_shared_node(&env, "grant-node").await?;
    let run_id = seed_run(
        &env,
        &work_a,
        env.owner_member_id,
        node.node_id,
        "running",
        1,
    )
    .await?;
    let grant_a = insert_agent_grant(&env, work_a.agent_id, &[work_a.project_id], &[s1]).await?;
    let grant_b = insert_agent_grant(&env, work_a.agent_id, &[work_a.project_id], &[s2]).await?;
    // No active grant restricts only by project scope.
    let union_ok = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s1, s2]))
        .await?
        .map_err(|status| test_error(format!("grant union request failed: {status}")))?;
    assert_eq!(union_ok.secrets.len(), 2);
    let s3_denied =
        match fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s3])).await? {
            Ok(_) => return Err(test_error("s3 outside grant union must be denied")),
            Err(status) => status,
        };
    assert_eq!(s3_denied.code(), tonic::Code::PermissionDenied);

    // Revoked/expired grants are ignored; empty union means project scope applies.
    sqlx::query("UPDATE agent_grants SET revoked_at = now() WHERE id = $1")
        .bind(grant_a)
        .execute(&env.superuser)
        .await?;
    sqlx::query("UPDATE agent_grants SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(grant_b)
        .execute(&env.superuser)
        .await?;
    let project_only = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s3]))
        .await?
        .map_err(|status| test_error(format!("project-only request failed: {status}")))?;
    assert_eq!(project_only.secrets.len(), 1);

    // Grants for other agent/project pairs are ignored.
    insert_agent_grant(&env, work_a.agent_id, &[work_b.project_id], &[s1]).await?;
    insert_agent_grant(&env, work_b.agent_id, &[work_a.project_id], &[s1]).await?;
    let unaffected = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s3]))
        .await?
        .map_err(|status| test_error(format!("other grant request failed: {status}")))?;
    assert_eq!(unaffected.secrets.len(), 1);

    // Empty allowed_secret_ids union does not restrict project scope.
    let empty_grant = insert_agent_grant(&env, work_a.agent_id, &[work_a.project_id], &[]).await?;
    let empty_union = fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s3]))
        .await?
        .map_err(|status| test_error(format!("empty union request failed: {status}")))?;
    assert_eq!(empty_union.secrets.len(), 1);
    sqlx::query("UPDATE agent_grants SET revoked_at = now() WHERE id = $1")
        .bind(empty_grant)
        .execute(&env.superuser)
        .await?;

    // A non-empty active union narrows access and a grant cannot override project scope.
    let narrow_grant =
        insert_agent_grant(&env, work_a.agent_id, &[work_a.project_id], &[s1]).await?;
    let s3_narrowed =
        match fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s3])).await? {
            Ok(_) => return Err(test_error("s3 must be outside active grant union")),
            Err(status) => status,
        };
    assert_eq!(s3_narrowed.code(), tonic::Code::PermissionDenied);
    sqlx::query("UPDATE agent_grants SET allowed_secret_ids = $2 WHERE id = $1")
        .bind(narrow_grant)
        .bind(vec![s_other, s1])
        .execute(&env.superuser)
        .await?;
    let other_project_denied =
        match fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s_other]))
            .await?
        {
            Ok(_) => return Err(test_error("grant must not override project scope")),
            Err(status) => status,
        };
    assert_eq!(other_project_denied.code(), tonic::Code::PermissionDenied);
    let s1_still_allowed =
        fetch_secrets_call(&env, &node, &run_id.to_string(), 1, id_strings(&[s1]))
            .await?
            .map_err(|status| test_error(format!("s1 grant request failed: {status}")))?;
    assert_eq!(s1_still_allowed.secrets.len(), 1);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fetch_run_secrets_no_secret_leakage_in_audit_and_logs() -> TestResult {
    let env = setup().await?;
    let secret_id = Uuid::now_v7();
    let work = seed_work(
        &env,
        env.owner_member_id,
        "leak-project",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    let headers = with_idempotency(env.headers(), "xf25-leak-put");
    let create = put_secret(
        &env,
        &headers,
        secret_id,
        &secret_body(
            Some(work.project_id),
            Vec::new(),
            "leak-secret",
            "egress_proxy",
            Vec::new(),
            CANARY_ONE,
        ),
    )
    .await?;
    assert_eq!(create.status, StatusCode::OK, "{}", create.text);
    assert!(!create.text.contains(CANARY_ONE));

    let node = create_shared_node(&env, "leak-node").await?;
    let run_id = seed_run(&env, &work, env.owner_member_id, node.node_id, "running", 1).await?;
    let fetched = fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[secret_id]),
    )
    .await?
    .map_err(|status| test_error(format!("leak fetch failed: {status}")))?;
    assert_eq!(fetched.secrets[0].secret_value, CANARY_ONE.as_bytes());

    let denied = match fetch_secrets_call(
        &env,
        &node,
        &run_id.to_string(),
        1,
        id_strings(&[Uuid::now_v7()]),
    )
    .await?
    {
        Ok(_) => return Err(test_error("unknown secret must be denied")),
        Err(status) => status,
    };
    assert!(!denied.message().contains(CANARY_ONE));

    let list = get_secrets(&env, &env.headers(), None).await?;
    assert!(!list.text.contains(CANARY_ONE));
    let stored: (Vec<u8>, Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT dek_encrypted, ciphertext, nonce FROM secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_one(&env.superuser)
            .await?;
    for bytes in [&stored.0, &stored.1, &stored.2] {
        assert!(
            !bytes
                .windows(CANARY_ONE.len())
                .any(|window| window == CANARY_ONE.as_bytes())
        );
    }
    let idempotency_bodies: Vec<String> = sqlx::query_scalar(
        "SELECT response_body::TEXT FROM idempotency_keys WHERE organization_id = $1",
    )
    .bind(env.organization_id)
    .fetch_all(&env.superuser)
    .await?;
    for body in &idempotency_bodies {
        assert!(!body.contains(CANARY_ONE));
    }

    let force = delete_secret(&env, &env.headers(), secret_id, Some("force=true")).await?;
    assert_eq!(force.status, StatusCode::NO_CONTENT, "{}", force.text);
    assert!(force.text.is_empty());
    let audit_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(action AS VARCHAR) AS action, CAST(metadata AS VARCHAR) AS metadata \
                 FROM audit_events WHERE organization_id = UUID '{}'",
                env.organization_id
            ),
            &[],
        )
        .await?;
    for row in &audit_rows {
        let action: String = row.try_get("action")?;
        let metadata: String = row.try_get("metadata")?;
        assert!(!action.contains(CANARY_ONE));
        assert!(!metadata.contains(CANARY_ONE));
    }
    let domain_rows = env
        .xtdb
        .query(
            &format!(
                "SELECT CAST(payload AS VARCHAR) AS payload FROM domain_events \
                 WHERE organization_id = UUID '{}'",
                env.organization_id
            ),
            &[],
        )
        .await?;
    for row in &domain_rows {
        let payload: String = row.try_get("payload")?;
        assert!(!payload.contains(CANARY_ONE));
    }

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_secret_races_agent_grant_creation_safely() -> TestResult {
    let env = setup().await?;
    let work = seed_work(
        &env,
        env.owner_member_id,
        "grant-race-project",
        &policy_with_bindings(Vec::new()),
        &policy_with_bindings(Vec::new()),
    )
    .await?;
    sqlx::query(
        "INSERT INTO projection_projects \
         (id, organization_id, owner_team_id, slug, display_name, status, sandbox_policy, source_tx_id) \
         VALUES ($1, $2, $3, 'grant-race-project', 'Grant Race Project', 'active', '{}'::jsonb, 0)",
    )
    .bind(work.project_id)
    .bind(env.organization_id)
    .bind(Uuid::now_v7())
    .execute(&env.superuser)
    .await?;

    for index in 0..6 {
        let secret_id = Uuid::now_v7();
        let create = put_secret(
            &env,
            &env.headers(),
            secret_id,
            &secret_body(
                Some(work.project_id),
                Vec::new(),
                &format!("grant-race-secret-{index}"),
                "egress_proxy",
                Vec::new(),
                CANARY_ONE,
            ),
        )
        .await?;
        assert_eq!(create.status, StatusCode::OK, "{}", create.text);
        let headers = env.headers();
        let grant_body = json!({
            "agent_id": work.agent_id,
            "project_ids": [work.project_id],
            "allowed_scopes": ["memory.search"],
            "allowed_secret_ids": [secret_id],
        });
        let grant_url = format!("{}/v1/agent-grants", env.base);
        let grant_future = raw_rest(
            &env.http,
            Method::POST,
            &grant_url,
            &headers,
            Some(&grant_body),
        );
        let delete_future = delete_secret(&env, &headers, secret_id, None);
        let (grant_reply, delete_reply) = tokio::join!(grant_future, delete_future);
        let grant_reply = grant_reply?;
        let delete_reply = delete_reply?;
        let secret_exists = fetch_db_secret(&env, secret_id).await?.is_some();
        let live_grant_references: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agent_grants \
             WHERE organization_id = $1 AND $2 = ANY(allowed_secret_ids)",
        )
        .bind(env.organization_id)
        .bind(secret_id)
        .fetch_one(&env.superuser)
        .await?;
        if secret_exists {
            assert_eq!(
                delete_reply.status,
                StatusCode::CONFLICT,
                "{}",
                delete_reply.text
            );
            assert_eq!(
                grant_reply.status,
                StatusCode::CREATED,
                "{}",
                grant_reply.text
            );
            assert!(live_grant_references >= 1);
        } else {
            assert_eq!(
                delete_reply.status,
                StatusCode::NO_CONTENT,
                "{}",
                delete_reply.text
            );
            assert_eq!(
                grant_reply.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{}",
                grant_reply.text
            );
            assert_eq!(live_grant_references, 0);
        }
    }

    env.shutdown().await;
    Ok(())
}

#[test]
fn openapi_contract_covers_xf25_routes() -> TestResult {
    let document = include_str!("../../../api/openapi.yaml");
    assert!(document.contains("openapi: 3.1.0"));
    for path in ["/v1/secrets:", "/v1/secrets/{secret_id}:"] {
        assert!(document.contains(path), "missing OpenAPI path {path}");
    }
    for token in [
        "operationId: listSecrets",
        "operationId: putSecret",
        "operationId: deleteSecret",
        "secret_id",
        "force",
        "INVALID_FORCE_PARAMETER",
        "SECRET_REFERENCES_EXIST",
        "SECRET_ORGANIZATION_REQUIRED",
        "SECRET_BACKEND_UNAVAILABLE",
        "SecretReferencesConflictDetails",
        "SecretDependency",
        "PutSecretRequest",
        "SecretListResponse",
        "writeOnly: true",
        "Idempotency-Key",
        "details",
        "secret_delete_organization_id",
    ] {
        assert!(document.contains(token), "missing OpenAPI token {token}");
    }
    assert!(document.contains("#/components/parameters/secret_delete_organization_id"));
    assert!(document.contains("enum: [\"true\"]"));
    assert!(document.contains("SecretReferencesConflictErrorEnvelope"));
    assert!(document.contains("const: SECRET_REFERENCES_EXIST"));
    assert!(!document.contains("EmptyErrorDetails"));
    assert!(document.contains("additionalProperties: true"));
    assert!(document.contains("UTF-8 bytes"));
    assert!(document.contains("Trimmed before validation"));
    assert!(document.contains("pattern: \"\\\\S\""));
    assert!(document.contains("allowed_hosts"));
    assert!(document.contains("no cross-organization scan"));
    assert!(document.contains("?organization_id=<uuid>"));
    assert!(document.contains("?force=true&organization_id=<uuid>"));
    assert!(document.contains("replay is scoped to the resolved organization"));
    assert!(document.contains("A non-managed organization where the"));
    assert!(document.contains("same UUID exists does not block a managed organization"));
    assert!(!document.contains("organization_id does not match the existing secret"));
    let Some(conflict_start) = document.find("    SecretReferenceConflict:\n") else {
        return Err(test_error("SecretReferenceConflict response missing"));
    };
    let Some(conflict_end) = document[conflict_start..].find("    SecretBackendUnavailable:\n")
    else {
        return Err(test_error(
            "SecretReferenceConflict response boundary missing",
        ));
    };
    let conflict_block = &document[conflict_start..conflict_start + conflict_end];
    assert!(conflict_block.contains("oneOf:"));
    assert!(conflict_block.contains("SecretReferencesConflictErrorEnvelope"));
    assert!(conflict_block.contains("IdempotencyKeyMismatchErrorEnvelope"));
    assert!(!conflict_block.contains("schemas/ErrorEnvelope"));
    assert!(conflict_block.contains("IDEMPOTENCY_KEY_MISMATCH"));
    assert!(document.contains("distinct path-scoped idempotency"));
    assert!(!document.contains("different `force` path variant"));
    assert!(!document.contains("different force query/path"));
    let Some(reference_schema_start) =
        document.find("    SecretReferencesConflictErrorEnvelope:\n")
    else {
        return Err(test_error(
            "SecretReferencesConflictErrorEnvelope schema missing",
        ));
    };
    let Some(mismatch_schema_offset) =
        document[reference_schema_start..].find("    IdempotencyKeyMismatchErrorEnvelope:\n")
    else {
        return Err(test_error(
            "IdempotencyKeyMismatchErrorEnvelope schema missing",
        ));
    };
    let mismatch_schema_start = reference_schema_start + mismatch_schema_offset;
    let reference_schema_block = &document[reference_schema_start..mismatch_schema_start];
    assert!(reference_schema_block.contains("const: SECRET_REFERENCES_EXIST"));
    assert!(reference_schema_block.contains("SecretReferencesConflictDetails"));
    assert!(reference_schema_block.contains("additionalProperties: false"));
    let Some(mismatch_schema_end_offset) =
        document[mismatch_schema_start..].find("    OrganizationRole:\n")
    else {
        return Err(test_error(
            "IdempotencyKeyMismatchErrorEnvelope schema boundary missing",
        ));
    };
    let mismatch_schema_block =
        &document[mismatch_schema_start..mismatch_schema_start + mismatch_schema_end_offset];
    assert!(mismatch_schema_block.contains("const: IDEMPOTENCY_KEY_MISMATCH"));
    assert!(mismatch_schema_block.contains("maxProperties: 0"));
    assert!(mismatch_schema_block.contains("additionalProperties: false"));
    assert!(!document.contains("/v1/me/provider-credentials"));
    Ok(())
}
