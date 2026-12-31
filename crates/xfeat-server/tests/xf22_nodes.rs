//! XF-22 integration tests: worker_nodes registry, mTLS enrollment/rotation,
//! HeartbeatNode, ClaimRun/PrepareRunContext/ReportRunTransition/ExtendLease,
//! CommitUsage `released -> committed_late`, Run-Scoped JWT intersection and
//! zombie/stale-worker rejection on every active run-scoped RPC.
//!
//! Run with `mise run test:integration -- -p xfeat-server` against
//! PostgreSQL 19 + XTDB 2.2.1.

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::auth::{create_local_user, local_auth_config};
use common::http::{ApiSession, build_router, rest_json, session_headers};
use common::mock_s3::spawn_mock_s3;
use common::nodes::{
    SeededNode, create_join_token, generate_csr, mtls_channel, public_tls_channel,
};
use common::postgres::{
    connect_owner_from_config, connect_pools_from_config, connect_superuser_from_config,
    reset_database, signer,
};
use common::{TestResult, sql_literal, test_error};
use reqwest::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;
use xfeat_core::{OrganizationId, OrganizationMemberId, RunId};
use xfeat_proto::worker_v1::{
    self, ClaimRunRequest, CommitUsageRequest, EnrollNodeRequest, ExtendLeaseRequest,
    HeartbeatNodeRequest, PrepareRunContextRequest, RegisterWorkspaceBaseBundleRequest,
    RenewNodeCertRequest, ReportRunTransitionRequest, StreamRunIoRequest,
    worker_service_client::WorkerServiceClient,
};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::run_jwt::{RunScopedJwtClaims, RunScopedJwtKeyRing};
use xfeat_server::worker::ca::NodeCertAuthority;
use xfeat_server::worker::grpc::{EnrollRateLimiter, WorkerGrpcService, spawn_worker_grpc_server};
use xfeat_server::{AuthService, BootstrapPolicy, IamService, spawn_api_server};
use xfeat_store::{S3BlobStore, S3Client, S3Config};
use xfeat_test_support::stacks::{PostgresXtdbLocalStack, SharedStack};
use xfeat_xtdb::XtdbClient;

const KEY_ID: &str = "xf22-k1";
const KEY: [u8; 32] = [0x66; 32];
const JWT_SEED: [u8; 32] = [0x22; 32];
const PASSWORD: &str = "correct horse battery staple";

static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();

#[allow(clippy::too_many_arguments)]
async fn enroll_node(
    token: &str,
    scope: worker_v1::WorkerNodeScope,
    project_id: Option<Uuid>,
    runtimes: &[worker_v1::SandboxRuntime],
    attestation: Option<worker_v1::SandboxAttestationStatus>,
    name: &str,
    server_port: u16,
    ca_pem: &str,
) -> TestResult<SeededNode> {
    let channel = public_tls_channel(server_port, ca_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let (key, csr) = generate_csr()?;
    let request = EnrollNodeRequest {
        join_token: token.to_string(),
        name: name.to_string(),
        scope: scope as i32,
        project_id: project_id.map(|value| value.to_string()),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        sandbox_runtimes: runtimes.iter().map(|value| *value as i32).collect(),
        installed_agent_runtimes: vec![worker_v1::AgentRuntimeKind::MockDeterministic as i32],
        max_concurrency: 4,
        labels: HashMap::new(),
        certificate_request_pem: csr,
        attestation_status: attestation.map(|value| value as i32),
    };
    let response = client
        .enroll_node(request)
        .await
        .map_err(|status| test_error(format!("EnrollNode failed: {status}")))?
        .into_inner();
    let node_id = Uuid::parse_str(&response.node_id)?;
    Ok(SeededNode {
        node_id,
        cert_pem: response.certificate_pem,
        key_pem: key.serialize_pem(),
    })
}

struct SeededWork {
    project_id: Uuid,
    task_id: Uuid,
    agent_id: Uuid,
}

async fn seed_project_agent_task(
    xtdb: &XtdbClient,
    organization_id: Uuid,
    member_id: Uuid,
    slug: &str,
    timeout_sec: u64,
) -> TestResult<SeededWork> {
    let project_id = Uuid::now_v7();
    let team_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let policy = json!({
        "version": 1,
        "resources": { "timeout_sec": timeout_sec },
    });
    let sql = format!(
        "INSERT INTO projects RECORDS {{ _id: UUID '{project_id}', organization_id: UUID '{organization_id}', \
         owner_team_id: UUID '{team_id}', slug: {}, display_name: {}, status: 'active', \
         require_attested_sandbox: false, sandbox_policy: {}, \
         created_by_organization_member_id: UUID '{member_id}' }}; \
         INSERT INTO agents RECORDS {{ _id: UUID '{agent_id}', organization_id: UUID '{organization_id}', \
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
        sql_literal(slug),
        sql_literal(&policy.to_string()),
        sql_literal(slug),
        sql_literal(&format!("task-{slug}")),
    );
    xtdb.batch_execute(&sql).await?;
    Ok(SeededWork {
        project_id,
        task_id,
        agent_id,
    })
}

#[allow(clippy::too_many_arguments)]
async fn seed_run(
    superuser: &PgPool,
    xtdb: &XtdbClient,
    organization_id: Uuid,
    member_id: Uuid,
    work: &SeededWork,
    target_node_id: Uuid,
    required_scope: &str,
    required_isolation_tier: &str,
    require_attested_sandbox: bool,
    allowed_sandbox_runtimes: &[&str],
) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    let selector = json!({
        "required_scope": required_scope,
        "required_isolation_tier": required_isolation_tier,
        "require_attested_sandbox": require_attested_sandbox,
        "allowed_sandbox_runtimes": allowed_sandbox_runtimes,
        "agent_runtime_kind": "mock_deterministic",
        "required_labels": {},
        "priority": 20,
    });
    let xtdb_sql = format!(
        "INSERT INTO runs RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project}', task_id: UUID '{task}', agent_id: UUID '{agent}', \
         triggered_by_organization_member_id: UUID '{member_id}', assigned_node_id: NULL, \
         selected_sandbox_runtime: NULL, effective_node_selector: {}, \
         execution_mode: 'remote_team', replay_of_run_id: NULL, replay_mode: NULL, \
         source_erased: false, status: 'queued', fencing_token: 0::BIGINT, \
         snapshot_system_time: NULL, snapshot_valid_time: NULL, snapshot_tx_id: NULL, \
         context_manifest_id: NULL, pty_recording_s3_key: NULL, pty_recording_sha256: NULL, \
         pty_recording_size_bytes: NULL, workspace_snapshot_s3_key: NULL, \
         workspace_snapshot_sha256: NULL, workspace_snapshot_size_bytes: NULL, \
         exit_code: NULL, error_summary: NULL }};",
        sql_literal(&selector.to_string()),
        project = work.project_id,
        task = work.task_id,
        agent = work.agent_id,
    );
    xtdb.batch_execute(&xtdb_sql).await?;
    let allowed: Vec<String> = allowed_sandbox_runtimes
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    sqlx::query(
        "INSERT INTO run_queue \
         (run_id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, required_scope, target_node_id, \
          agent_runtime_kind, required_isolation_tier, require_attested_sandbox, \
          allowed_sandbox_runtimes, required_labels, priority, status, \
          queue_version_tx_id, attempt, resume_count, max_attempts, fencing_token) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'mock_deterministic', $9, $10, $11, \
                 '{}'::jsonb, 20, 'ready', 0, 0, 0, 3, 0)",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(work.project_id)
    .bind(work.task_id)
    .bind(work.agent_id)
    .bind(member_id)
    .bind(required_scope)
    .bind(target_node_id)
    .bind(required_isolation_tier)
    .bind(require_attested_sandbox)
    .bind(&allowed)
    .execute(superuser)
    .await?;
    Ok(run_id)
}

#[tokio::test]
async fn worker_registry_mtls_claim_prepare_fencing_and_usage() -> TestResult {
    let stack = STACK.get_or_try_init(PostgresXtdbLocalStack::start).await?;
    let database = stack.create_isolated_database().await?;
    let configuration = database.config();
    let owner = connect_owner_from_config(configuration, 2).await?;
    let superuser = connect_superuser_from_config(configuration, 2).await?;
    reset_database(&owner, KEY_ID, KEY).await?;
    let pools = connect_pools_from_config(configuration, 16).await?;
    let signing = signer(KEY_ID, KEY);
    let xtdb_port = stack.xtdb_config().pgwire_port();

    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf22-local-shared', 'shared_cluster', 'local', 'xf22-dsn', 100, true)",
    )
    .execute(&owner)
    .await?;
    let router = build_router(&pools, xtdb_port, "xf22-local-shared", "xf22-dsn").await?;
    let auth = AuthService::new(
        local_auth_config(),
        Arc::clone(&pools),
        Arc::clone(&signing),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let iam = IamService::new(auth.clone())
        .with_xtdb(Arc::clone(&router))
        .with_bootstrap_policy(BootstrapPolicy {
            allow_self_serve_organization_creation: true,
            bootstrap_admin_emails: Vec::new(),
        })
        .with_audit_ip_hmac_key([0x22; 32]);
    let api_server = spawn_api_server("127.0.0.1:0", auth.clone(), iam.clone())
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let base = format!("http://{}", api_server.address());
    let http = reqwest::Client::builder().build()?;

    let password_hash = PasswordHasher::new(1)?
        .hash_password(PASSWORD.to_string())
        .await?;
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
        reqwest::Method::POST,
        &format!("{base}/v1/organizations"),
        &session_headers(&session),
        Some(&json!({
            "slug": "xf22-organization",
            "display_name": "XF-22 Organization",
            "xtdb_cluster_id": "xf22-local-shared",
            "retention_days": 30
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{organization_value}");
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

    // Seed a second organization member for the personal_local owner check.
    let other_user_id = Uuid::now_v7();
    let other_member_id = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, oidc_issuer, oidc_subject) VALUES ($1, 'local', 'other@example.com')")
        .bind(other_user_id)
        .execute(&superuser)
        .await?;
    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name) \
         VALUES ($1, $2, $3, 'other@example.com', 'Other')",
    )
    .bind(organization_id)
    .bind(other_user_id)
    .bind(other_member_id)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'organization_member')",
    )
    .bind(organization_id)
    .bind(other_user_id)
    .execute(&superuser)
    .await?;

    let organization_core = OrganizationId::from_uuid(organization_id)?;
    let xtdb = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;

    // Issue join tokens over REST for each node scope.
    let shared_token = create_join_token(
        &http,
        &base,
        &session,
        &json!({ "organization_id": organization_id, "scope": "shared_organization" }),
    )
    .await?;
    let shared_token_2 = create_join_token(
        &http,
        &base,
        &session,
        &json!({ "organization_id": organization_id, "scope": "shared_organization" }),
    )
    .await?;
    let personal_token = create_join_token(
        &http,
        &base,
        &session,
        &json!({ "organization_id": organization_id, "scope": "personal_local" }),
    )
    .await?;
    let work_a =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "project-a", 120).await?;
    let work_b =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "project-b", 120).await?;
    let dedicated_token = create_join_token(
        &http,
        &base,
        &session,
        &json!({
            "organization_id": organization_id,
            "scope": "project_dedicated",
            "project_id": work_a.project_id
        }),
    )
    .await?;

    // Internal CA + gRPC server with the mock S3 blob store.
    let ca = NodeCertAuthority::generate().map_err(|error| test_error(error.to_string()))?;
    let server_cert = ca
        .issue_server_certificate(&["localhost".to_string()])
        .map_err(|error| test_error(error.to_string()))?;
    let ca_pem = ca.ca_certificate_pem().to_string();
    let jwt_keyring = Arc::new(
        RunScopedJwtKeyRing::from_seed("xf22-run-k1", JWT_SEED)
            .map_err(|error| test_error(error.to_string()))?,
    );
    let s3_address = spawn_mock_s3().await?;
    let s3_client = S3Client::new(S3Config {
        endpoint: format!("http://{s3_address}"),
        region: "us-east-1".to_string(),
        access_key_id: "xf22-access".to_string(),
        secret_access_key: "xf22-secret".to_string(),
        bucket: "xfeat-blobs".to_string(),
    })
    .map_err(|error| test_error(error.to_string()))?;
    let blob_store = Arc::new(S3BlobStore::new(
        s3_client,
        pools.app().clone(),
        Arc::clone(&signing),
    ));
    let grpc_service = WorkerGrpcService::new(iam.clone(), ca.clone(), Arc::clone(&jwt_keyring))
        .with_blob_store(blob_store)
        .with_enroll_rate_limiter(Arc::new(EnrollRateLimiter::with_limits(
            100,
            Duration::from_secs(60),
        )));
    let grpc_server = spawn_worker_grpc_server("127.0.0.1:0", grpc_service, &server_cert)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let grpc_port = grpc_server.address().port();

    // Invalid join token: single UNAUTHENTICATED error.
    {
        let channel = public_tls_channel(grpc_port, &ca_pem).await?;
        let mut client = WorkerServiceClient::new(channel);
        let (_, csr) = generate_csr()?;
        let error = client
            .enroll_node(EnrollNodeRequest {
                join_token: "00".repeat(32),
                name: "invalid".to_string(),
                scope: worker_v1::WorkerNodeScope::SharedOrganization as i32,
                project_id: None,
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                sandbox_runtimes: vec![worker_v1::SandboxRuntime::Kata as i32],
                installed_agent_runtimes: vec![
                    worker_v1::AgentRuntimeKind::MockDeterministic as i32,
                ],
                max_concurrency: 2,
                labels: HashMap::new(),
                certificate_request_pem: csr,
                attestation_status: None,
            })
            .await;
        assert!(error.is_err());
        if let Err(status) = error {
            assert_eq!(status.code(), tonic::Code::Unauthenticated);
        }
    }

    let kata_node = enroll_node(
        &shared_token,
        worker_v1::WorkerNodeScope::SharedOrganization,
        None,
        &[worker_v1::SandboxRuntime::Kata],
        None,
        "kata-node",
        grpc_port,
        &ca_pem,
    )
    .await?;
    let gvisor_node = enroll_node(
        &shared_token_2,
        worker_v1::WorkerNodeScope::SharedOrganization,
        None,
        &[worker_v1::SandboxRuntime::Gvisor],
        None,
        "gvisor-node",
        grpc_port,
        &ca_pem,
    )
    .await?;
    let personal_node = enroll_node(
        &personal_token,
        worker_v1::WorkerNodeScope::PersonalLocal,
        None,
        &[worker_v1::SandboxRuntime::Gvisor],
        None,
        "personal-node",
        grpc_port,
        &ca_pem,
    )
    .await?;
    let dedicated_node = enroll_node(
        &dedicated_token,
        worker_v1::WorkerNodeScope::ProjectDedicated,
        Some(work_a.project_id),
        &[worker_v1::SandboxRuntime::Kata],
        None,
        "dedicated-node",
        grpc_port,
        &ca_pem,
    )
    .await?;

    let tier_rows: Vec<(Uuid, Vec<String>, String)> = sqlx::query_as(
        "SELECT id, supported_isolation_tiers, attestation_status FROM worker_nodes \
         WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_all(&superuser)
    .await?;
    let tier_for = |node_id: Uuid| -> Option<(Vec<String>, String)> {
        tier_rows
            .iter()
            .find(|row| row.0 == node_id)
            .map(|row| (row.1.clone(), row.2.clone()))
    };
    assert_eq!(
        tier_for(kata_node.node_id),
        Some((vec!["microvm".to_string()], "operator_managed".to_string()))
    );
    assert_eq!(
        tier_for(gvisor_node.node_id),
        Some((
            vec!["userspace_kernel".to_string()],
            "operator_managed".to_string()
        ))
    );
    assert_eq!(
        tier_for(personal_node.node_id).map(|value| value.1),
        Some("unattested".to_string())
    );

    // Token was atomically consumed and the global lookup row was removed.
    let shared_token_hash = xfeat_server::worker::ca::sha256_hex(shared_token.as_bytes());
    let consumed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM node_join_tokens WHERE organization_id = $1 \
         AND token_sha256 = $2 AND consumed_at IS NOT NULL",
    )
    .bind(organization_id)
    .bind(&shared_token_hash)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(consumed, 1);
    let lookup_null: Option<Uuid> = sqlx::query_scalar(
        "SELECT organization_id FROM node_join_token_lookup WHERE token_sha256 = $1",
    )
    .bind(&shared_token_hash)
    .fetch_optional(&superuser)
    .await?;
    assert!(lookup_null.is_none());

    // REST PATCH rejects immutable fields; HeartbeatNode restores online status.
    let (patch_status, patch_body) = rest_json(
        &http,
        reqwest::Method::PATCH,
        &format!("{base}/v1/nodes/{}", kata_node.node_id),
        &session_headers(&session),
        Some(&json!({
            "scope": "project_dedicated",
            "labels": { "gpu": "yes" },
            "attestation_status": "attested",
            "sandbox_runtimes": ["gvisor"],
            "installed_agent_runtimes": ["codex_cli"],
            "max_concurrency": 99,
            "supported_isolation_tiers": ["userspace_kernel"]
        })),
    )
    .await?;
    assert_eq!(
        patch_status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{patch_body}"
    );
    assert_eq!(patch_body["error"]["code"], json!("IMMUTABLE_NODE_FIELD"));
    let (status, _) = rest_json(
        &http,
        reqwest::Method::PATCH,
        &format!("{base}/v1/nodes/{}", kata_node.node_id),
        &session_headers(&session),
        Some(&json!({ "status": "offline" })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    {
        let channel =
            mtls_channel(grpc_port, &ca_pem, &kata_node.cert_pem, &kata_node.key_pem).await?;
        let mut client = WorkerServiceClient::new(channel);
        let heartbeat = client
            .heartbeat_node(HeartbeatNodeRequest {})
            .await
            .map_err(|status| test_error(format!("heartbeat failed: {status}")))?
            .into_inner();
        assert!(heartbeat.server_time.is_some());
    }
    let node_status: String = sqlx::query_scalar("SELECT status FROM worker_nodes WHERE id = $1")
        .bind(kata_node.node_id)
        .fetch_one(&superuser)
        .await?;
    assert_eq!(node_status, "online");

    // Agent grant narrows Run-Scoped JWT permissions.
    let grant_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO agent_grants \
         (id, organization_id, agent_id, project_ids, allowed_scopes, allowed_secret_ids, granted_by_user_id) \
         VALUES ($1, $2, $3, $4, $5, '{}', $6)",
    )
    .bind(grant_id)
    .bind(organization_id)
    .bind(work_a.agent_id)
    .bind(vec![work_a.project_id])
    .bind(vec![
        "memory.search".to_string(),
        "ui.render_surface".to_string(),
        "not_in_user_role_scopes".to_string(),
    ])
    .bind(owner_user_id)
    .execute(&superuser)
    .await?;

    // ClaimRun: Kata claims a userspace_kernel run, selecting kata (higher rank).
    let kata_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        kata_node.node_id,
        "shared_organization",
        "userspace_kernel",
        false,
        &[],
    )
    .await?;
    let mut kata_client = WorkerServiceClient::new(
        mtls_channel(grpc_port, &ca_pem, &kata_node.cert_pem, &kata_node.key_pem).await?,
    );
    let claimed = kata_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("Kata ClaimRun returned no run"))?;
    assert_eq!(claimed.run_id, kata_run.to_string());
    assert_eq!(
        claimed.selected_sandbox_runtime,
        worker_v1::SandboxRuntime::Kata as i32
    );
    assert_eq!(claimed.fencing_token, 1);
    assert_eq!(claimed.attempt, 0);
    assert_eq!(claimed.timeout_sec, 120);
    assert_eq!(
        claimed.required_isolation_tier,
        worker_v1::IsolationTier::UserspaceKernel as i32
    );
    assert!(claimed.lease_expires_at.is_some());
    let lease_delta = claimed
        .lease_expires_at
        .as_ref()
        .map(|timestamp| timestamp.seconds - Utc::now().timestamp())
        .unwrap_or(0);
    assert!(
        (20..=30).contains(&lease_delta),
        "lease TTL was {lease_delta}s"
    );

    // Run-Scoped JWT claims, TTL and scope intersection.
    let verified = jwt_keyring
        .verify(&claimed.run_scoped_jwt)
        .map_err(|error| test_error(error.to_string()))?;
    let claims: &RunScopedJwtClaims = &verified.claims;
    assert_eq!(claims.run_id, RunId::from_uuid(kata_run)?);
    assert_eq!(claims.organization_id, organization_core);
    assert_eq!(
        claims.organization_member_id,
        Some(OrganizationMemberId::from_uuid(owner_member_id)?)
    );
    assert_eq!(claims.fencing_token, 1);
    assert_eq!(claims.exp - claims.iat, 120);
    assert_eq!(
        claims.permissions,
        vec!["memory.search".to_string(), "ui.render_surface".to_string()]
    );

    // gVisor rejects a microvm-only run.
    let microvm_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        gvisor_node.node_id,
        "shared_organization",
        "microvm",
        false,
        &[],
    )
    .await?;
    let mut gvisor_client = WorkerServiceClient::new(
        mtls_channel(
            grpc_port,
            &ca_pem,
            &gvisor_node.cert_pem,
            &gvisor_node.key_pem,
        )
        .await?,
    );
    let rejected = gvisor_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("gVisor ClaimRun failed: {status}")))?
        .into_inner();
    assert!(
        rejected.run.is_none(),
        "gVisor must reject microvm run {microvm_run}"
    );

    // Unattested personal_local rejects require_attested_sandbox=true.
    let attested_personal_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        personal_node.node_id,
        "personal_local",
        "userspace_kernel",
        true,
        &[],
    )
    .await?;
    let mut personal_client = WorkerServiceClient::new(
        mtls_channel(
            grpc_port,
            &ca_pem,
            &personal_node.cert_pem,
            &personal_node.key_pem,
        )
        .await?,
    );
    let rejected = personal_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("personal ClaimRun failed: {status}")))?
        .into_inner();
    assert!(
        rejected.run.is_none(),
        "unattested personal node must reject attested run {attested_personal_run}"
    );

    // personal_local claims only its owner's run (not another member's run).
    let other_member_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        other_member_id,
        &work_a,
        personal_node.node_id,
        "personal_local",
        "userspace_kernel",
        false,
        &[],
    )
    .await?;
    let rejected = personal_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("personal owner-check ClaimRun failed: {status}")))?
        .into_inner();
    assert!(
        rejected.run.is_none(),
        "personal node must not claim another member's run {other_member_run}"
    );
    let owned_personal_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        personal_node.node_id,
        "personal_local",
        "userspace_kernel",
        false,
        &[],
    )
    .await?;
    let personal_claim = personal_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("personal ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("personal node did not claim owner run"))?;
    assert_eq!(personal_claim.run_id, owned_personal_run.to_string());

    // project_dedicated does not claim another project's run.
    let mut dedicated_client = WorkerServiceClient::new(
        mtls_channel(
            grpc_port,
            &ca_pem,
            &dedicated_node.cert_pem,
            &dedicated_node.key_pem,
        )
        .await?,
    );
    let other_project_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_b,
        dedicated_node.node_id,
        "project_dedicated",
        "microvm",
        false,
        &[],
    )
    .await?;
    let rejected = dedicated_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("dedicated cross-project ClaimRun failed: {status}")))?
        .into_inner();
    assert!(
        rejected.run.is_none(),
        "project_dedicated node must not claim other project's run {other_project_run}"
    );
    let dedicated_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        dedicated_node.node_id,
        "project_dedicated",
        "microvm",
        false,
        &[],
    )
    .await?;
    let dedicated_claim = dedicated_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("dedicated ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("project_dedicated node did not claim own project run"))?;
    assert_eq!(dedicated_claim.run_id, dedicated_run.to_string());

    // PrepareRunContext idempotency: snapshot valid time preserved and S3 references pinned.
    sqlx::query(
        "UPDATE sync_watermarks SET last_observed_tx_id = 1000000, \
         last_applied_tx_id = 1000000, blocked_at_tx_id = NULL WHERE organization_id = $1",
    )
    .bind(organization_id)
    .execute(&superuser)
    .await?;
    let prepared = kata_client
        .prepare_run_context(PrepareRunContextRequest {
            run_id: kata_run.to_string(),
            fencing_token: 1,
        })
        .await
        .map_err(|status| test_error(format!("PrepareRunContext failed: {status}")))?
        .into_inner();
    let manifest = prepared
        .manifest
        .clone()
        .ok_or_else(|| test_error("PrepareRunContext missing manifest"))?;
    assert_eq!(
        manifest.selected_sandbox_runtime,
        worker_v1::SandboxRuntime::Kata as i32
    );
    assert!(manifest.prompt_bundle_size_bytes > 0);
    assert!(manifest.secret_names_bound.is_empty());
    assert!(manifest.snapshot_system_time.is_some());
    assert!(manifest.snapshot_valid_time.is_some());
    assert_eq!(
        manifest.snapshot_system_time, manifest.snapshot_valid_time,
        "snapshot system and valid time come from the same XTDB clock read"
    );
    assert!(manifest.snapshot_tx_id >= 0);
    let first_valid = manifest.snapshot_valid_time;
    let first_prompt_key = manifest.prompt_bundle_s3_key.clone();
    let prepared_retry = kata_client
        .prepare_run_context(PrepareRunContextRequest {
            run_id: kata_run.to_string(),
            fencing_token: 1,
        })
        .await
        .map_err(|status| test_error(format!("PrepareRunContext retry failed: {status}")))?
        .into_inner();
    let retry_manifest = prepared_retry
        .manifest
        .ok_or_else(|| test_error("retry missing manifest"))?;
    assert_eq!(retry_manifest.snapshot_valid_time, first_valid);
    assert_eq!(retry_manifest.prompt_bundle_s3_key, first_prompt_key);
    assert_eq!(
        retry_manifest.snapshot_system_time,
        manifest.snapshot_system_time
    );
    let references: Vec<(String, String)> = sqlx::query_as(
        "SELECT s3_key, state FROM s3_blob_references \
         WHERE organization_id = $1 AND entity_type = 'context_manifest' AND entity_id = $2",
    )
    .bind(organization_id)
    .bind(kata_run)
    .fetch_all(&superuser)
    .await?;
    assert_eq!(references.len(), 3);
    assert!(references.iter().all(|(_, state)| state == "pinned"));
    assert!(references.iter().any(|(key, _)| key == &first_prompt_key));

    // PrepareRunContext uses the canonical xfeat-core policy hash and uploaded
    // canonical policy bytes: reordered stored JSON yields the same hash, the
    // policy blob key is pinned and the manifest hash is 64 lowercase hex.
    let noncanonical_policy = r#"{ "resources": { "timeout_sec": 77 }, "version": 1 }"#;
    xtdb.batch_execute(&format!(
        "UPDATE projects SET sandbox_policy = {} WHERE _id = UUID '{}';",
        sql_literal(noncanonical_policy),
        work_b.project_id
    ))
    .await?;
    let canonical_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_b,
        kata_node.node_id,
        "shared_organization",
        "userspace_kernel",
        false,
        &[],
    )
    .await?;
    let canonical_claim = kata_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("canonical ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("kata node did not claim canonical policy run"))?;
    assert_eq!(canonical_claim.run_id, canonical_run.to_string());
    let canonical_prepared = kata_client
        .prepare_run_context(PrepareRunContextRequest {
            run_id: canonical_run.to_string(),
            fencing_token: canonical_claim.fencing_token,
        })
        .await
        .map_err(|status| test_error(format!("canonical PrepareRunContext failed: {status}")))?
        .into_inner();
    let canonical_manifest = canonical_prepared
        .manifest
        .ok_or_else(|| test_error("canonical PrepareRunContext missing manifest"))?;
    let expected_policy = xfeat_core::SandboxPolicy::from_json_str(
        r#"{"version":1,"resources":{"timeout_sec":77}}"#,
    )?;
    let expected_policy_sha256 = expected_policy.canonical_sha256_hex()?;
    assert_eq!(expected_policy_sha256.len(), 64);
    assert!(
        expected_policy_sha256
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
    );
    assert_eq!(
        canonical_manifest.sandbox_policy_sha256, expected_policy_sha256,
        "manifest hash must be the canonical xfeat-core policy hash"
    );
    assert!(
        canonical_manifest
            .effective_sandbox_policy_s3_key
            .ends_with(&format!(
                "/manifests/{canonical_run}/effective_sandbox_policy.json"
            )),
        "unexpected policy key {}",
        canonical_manifest.effective_sandbox_policy_s3_key
    );
    let canonical_retry = kata_client
        .prepare_run_context(PrepareRunContextRequest {
            run_id: canonical_run.to_string(),
            fencing_token: canonical_claim.fencing_token,
        })
        .await
        .map_err(|status| test_error(format!("canonical retry failed: {status}")))?
        .into_inner()
        .manifest
        .ok_or_else(|| test_error("canonical retry missing manifest"))?;
    assert_eq!(
        canonical_retry.sandbox_policy_sha256,
        expected_policy_sha256
    );
    assert_eq!(
        canonical_retry.effective_sandbox_policy_s3_key,
        canonical_manifest.effective_sandbox_policy_s3_key
    );
    let canonical_references: Vec<(String, String)> = sqlx::query_as(
        "SELECT s3_key, state FROM s3_blob_references \
         WHERE organization_id = $1 AND entity_type = 'context_manifest' AND entity_id = $2",
    )
    .bind(organization_id)
    .bind(canonical_run)
    .fetch_all(&superuser)
    .await?;
    assert_eq!(canonical_references.len(), 3);
    assert!(
        canonical_references
            .iter()
            .all(|(_, state)| state == "pinned")
    );
    assert!(
        canonical_references
            .iter()
            .any(|(key, _)| key == &canonical_manifest.effective_sandbox_policy_s3_key)
    );

    // A malformed stored policy layer returns an explicit error instead of
    // silently falling back to SandboxPolicy::default().
    let invalid_policy_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_b,
        kata_node.node_id,
        "shared_organization",
        "userspace_kernel",
        false,
        &[],
    )
    .await?;
    let invalid_policy_claim = kata_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("invalid-policy ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("kata node did not claim invalid-policy run"))?;
    assert_eq!(invalid_policy_claim.run_id, invalid_policy_run.to_string());
    xtdb.batch_execute(&format!(
        "UPDATE projects SET sandbox_policy = {} WHERE _id = UUID '{}';",
        sql_literal(r#"{"isolation":{"required_isolation_tier":"host_direct"}}"#),
        work_b.project_id
    ))
    .await?;
    let invalid_policy_error = kata_client
        .prepare_run_context(PrepareRunContextRequest {
            run_id: invalid_policy_run.to_string(),
            fencing_token: invalid_policy_claim.fencing_token,
        })
        .await
        .err()
        .ok_or_else(|| test_error("invalid stored policy was silently accepted"))?;
    assert_eq!(invalid_policy_error.code(), tonic::Code::InvalidArgument);
    assert!(
        invalid_policy_error
            .message()
            .contains("invalid stored project sandbox_policy"),
        "unexpected invalid policy error: {}",
        invalid_policy_error.message()
    );

    // Zombie worker: bump authoritative XTDB token while leave lease active.
    xtdb.batch_execute(&format!(
        "UPDATE runs SET fencing_token = 2::BIGINT WHERE _id = UUID '{kata_run}';"
    ))
    .await?;
    let zombie_error =
        |status: tonic::Status| -> bool { status.code() == tonic::Code::FailedPrecondition };
    assert!(zombie_error(
        kata_client
            .prepare_run_context(PrepareRunContextRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale PrepareRunContext not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .register_workspace_base_bundle(RegisterWorkspaceBaseBundleRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
                repository_id: None,
                workspace_base_bundle_s3_key: "organizations/x/base".to_string(),
                workspace_base_bundle_sha256: "00".to_string(),
                workspace_base_bundle_size_bytes: 1,
                base_commit_sha: "0000".to_string(),
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale RegisterWorkspaceBaseBundle not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .extend_lease(ExtendLeaseRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale ExtendLease not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .report_run_transition(ReportRunTransitionRequest {
                run_id: kata_run.to_string(),
                transition_id: Uuid::now_v7().to_string(),
                expected_from_status: worker_v1::RunStatus::Leased as i32,
                to_status: worker_v1::RunStatus::Running as i32,
                fencing_token: 1,
                exit_code: None,
                error_summary: None,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale ReportRunTransition not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .pause_run_for_human(worker_v1::PauseRunForHumanRequest {
                run_id: kata_run.to_string(),
                transition_id: Uuid::now_v7().to_string(),
                expected_from_status: worker_v1::RunStatus::Running as i32,
                fencing_token: 1,
                workspace_snapshot_s3_key: "organizations/x/ws".to_string(),
                workspace_snapshot_sha256: "00".to_string(),
                workspace_snapshot_size_bytes: 1,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale PauseRunForHuman not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .reserve_budget(worker_v1::ReserveBudgetRequest {
                run_id: kata_run.to_string(),
                attempt: 0,
                request_id: "r1".to_string(),
                fencing_token: 1,
                estimated_usd: "1.00".to_string(),
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale ReserveBudget not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .extend_budget_reservation(worker_v1::ExtendBudgetReservationRequest {
                run_id: kata_run.to_string(),
                attempt: 0,
                request_id: "r1".to_string(),
                fencing_token: 1,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale ExtendBudgetReservation not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .fetch_run_secrets(worker_v1::FetchRunSecretsRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
                secret_ids: Vec::new(),
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale FetchRunSecrets not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .get_artifact_upload_url(worker_v1::GetArtifactUploadUrlRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
                upload_id: Uuid::now_v7().to_string(),
                artifact_kind: "pty".to_string(),
                content_length: 1,
                sha256: "00".to_string(),
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale GetArtifactUploadUrl not rejected"))?
    ));
    assert!(zombie_error(
        kata_client
            .upload_artifact_chunk(worker_v1::UploadArtifactChunkRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
                upload_id: Uuid::now_v7().to_string(),
                offset: 0,
                data: vec![1],
                final_chunk: true,
                sha256: None,
            })
            .await
            .err()
            .ok_or_else(|| test_error("stale UploadArtifactChunk not rejected"))?
    ));
    {
        let outbound = tokio_stream::iter(vec![StreamRunIoRequest {
            body: Some(worker_v1::stream_run_io_request::Body::Open(
                worker_v1::RunIoOpen {
                    run_id: kata_run.to_string(),
                    fencing_token: 1,
                    attempt: 0,
                    run_scoped_jwt: claimed.run_scoped_jwt.clone(),
                },
            )),
        }]);
        assert!(zombie_error(
            kata_client
                .stream_run_io(outbound)
                .await
                .err()
                .ok_or_else(|| test_error("stale StreamRunIO not rejected"))?
        ));
    }
    // Restore authoritative token, expire the lease: second independent condition.
    xtdb.batch_execute(&format!(
        "UPDATE runs SET fencing_token = 1::BIGINT WHERE _id = UUID '{kata_run}';"
    ))
    .await?;
    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() - interval '1 second' WHERE run_id = $1",
    )
    .bind(kata_run)
    .execute(&superuser)
    .await?;
    assert!(zombie_error(
        kata_client
            .extend_lease(ExtendLeaseRequest {
                run_id: kata_run.to_string(),
                fencing_token: 1,
            })
            .await
            .err()
            .ok_or_else(|| test_error("expired lease not rejected"))?
    ));
    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() + interval '25 seconds' WHERE run_id = $1",
    )
    .bind(kata_run)
    .execute(&superuser)
    .await?;

    // ExtendLease and ReportRunTransition (journal replay, token bump, lease release).
    let extended = kata_client
        .extend_lease(ExtendLeaseRequest {
            run_id: kata_run.to_string(),
            fencing_token: 1,
        })
        .await
        .map_err(|status| test_error(format!("ExtendLease failed: {status}")))?
        .into_inner();
    assert!(extended.lease_expires_at.is_some());
    let running_transition_id = Uuid::now_v7();
    let running = kata_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: kata_run.to_string(),
            transition_id: running_transition_id.to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: 1,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("leased->running failed: {status}")))?
        .into_inner();
    assert_eq!(running.fencing_token, 1);
    assert!(!running.replayed);
    let replayed = kata_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: kata_run.to_string(),
            transition_id: running_transition_id.to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: 1,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("replay transition failed: {status}")))?
        .into_inner();
    assert!(replayed.replayed);
    assert_eq!(replayed.fencing_token, 1);
    let succeeded = kata_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: kata_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Succeeded as i32,
            fencing_token: 1,
            exit_code: Some(0),
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("running->succeeded failed: {status}")))?
        .into_inner();
    assert_eq!(succeeded.fencing_token, 2);
    let lease_count: i64 = sqlx::query_scalar("SELECT count(*) FROM run_leases WHERE run_id = $1")
        .bind(kata_run)
        .fetch_one(&superuser)
        .await?;
    assert_eq!(lease_count, 0);

    // CommitUsage: reserved -> committed and released -> committed_late,
    // authorized by stored reservation without requiring active run_leases.
    let budget_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO budgets \
         (id, organization_id, scope_kind, scope_id, limit_usd, reserved_usd, spent_usd) \
         VALUES ($1, $2, 'project', $3, 100.0000, 5.0000, 0.0000)",
    )
    .bind(budget_id)
    .bind(organization_id)
    .bind(work_a.project_id)
    .execute(&superuser)
    .await?;
    let reserved_event_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO usage_events \
         (id, organization_id, run_id, attempt, request_id, fencing_token, reserved_budget_ids, \
          project_id, task_id, status, reserved_usd, actual_usd, expires_at) \
         VALUES ($1, $2, $3, 0, 'req-reserved', 1, $4, $5, $6, 'reserved', 5.0000, 0.0000, now() + interval '5 minutes')",
    )
    .bind(reserved_event_id)
    .bind(organization_id)
    .bind(kata_run)
    .bind(vec![budget_id])
    .bind(work_a.project_id)
    .bind(work_a.task_id)
    .execute(&superuser)
    .await?;
    let committed = kata_client
        .commit_usage(CommitUsageRequest {
            run_id: kata_run.to_string(),
            attempt: 0,
            request_id: "req-reserved".to_string(),
            fencing_token: 1,
            actual_usd: "2.50".to_string(),
            input_tokens: 100,
            output_tokens: 50,
            turns: 2,
        })
        .await
        .map_err(|status| test_error(format!("CommitUsage reserved failed: {status}")))?
        .into_inner();
    assert_eq!(
        committed.status,
        worker_v1::UsageEventStatus::Committed as i32
    );
    assert_eq!(committed.actual_usd, "2.50");
    let budget_row: (String, String) = sqlx::query_as(
        "SELECT CAST(reserved_usd AS VARCHAR), CAST(spent_usd AS VARCHAR) FROM budgets WHERE id = $1",
    )
    .bind(budget_id)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(budget_row.0, "0.0000");
    assert_eq!(budget_row.1, "2.5000");

    let released_event_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO usage_events \
         (id, organization_id, run_id, attempt, request_id, fencing_token, reserved_budget_ids, \
          project_id, task_id, status, reserved_usd, actual_usd, expires_at) \
         VALUES ($1, $2, $3, 1, 'req-released', 2, $4, $5, $6, 'released', 4.0000, 0.0000, now() - interval '1 minute')",
    )
    .bind(released_event_id)
    .bind(organization_id)
    .bind(kata_run)
    .bind(vec![budget_id])
    .bind(work_a.project_id)
    .bind(work_a.task_id)
    .execute(&superuser)
    .await?;
    let late = kata_client
        .commit_usage(CommitUsageRequest {
            run_id: kata_run.to_string(),
            attempt: 1,
            request_id: "req-released".to_string(),
            fencing_token: 2,
            actual_usd: "3.00".to_string(),
            input_tokens: 10,
            output_tokens: 20,
            turns: 1,
        })
        .await
        .map_err(|status| test_error(format!("CommitUsage released failed: {status}")))?
        .into_inner();
    assert_eq!(
        late.status,
        worker_v1::UsageEventStatus::CommittedLate as i32
    );
    assert_eq!(late.actual_usd, "3.00");
    let late_status: String = sqlx::query_scalar("SELECT status FROM usage_events WHERE id = $1")
        .bind(released_event_id)
        .fetch_one(&superuser)
        .await?;
    assert_eq!(late_status, "committed_late");
    let budget_row: (String, String) = sqlx::query_as(
        "SELECT CAST(reserved_usd AS VARCHAR), CAST(spent_usd AS VARCHAR) FROM budgets WHERE id = $1",
    )
    .bind(budget_id)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(budget_row.0, "0.0000");
    assert_eq!(budget_row.1, "5.5000");
    let wrong_fencing = kata_client
        .commit_usage(CommitUsageRequest {
            run_id: kata_run.to_string(),
            attempt: 1,
            request_id: "req-released".to_string(),
            fencing_token: 9,
            actual_usd: "3.00".to_string(),
            input_tokens: 10,
            output_tokens: 20,
            turns: 1,
        })
        .await;
    assert!(wrong_fencing.is_err());

    // RenewNodeCert rotates the certificate; old cert and revoked node are rejected.
    let (new_key, new_csr) = generate_csr()?;
    let renewed = gvisor_client
        .renew_node_cert(RenewNodeCertRequest {
            certificate_request_pem: new_csr,
        })
        .await
        .map_err(|status| test_error(format!("RenewNodeCert failed: {status}")))?
        .into_inner();
    assert_ne!(renewed.cert_fingerprint.len(), 0);
    let new_cert_pem = renewed.certificate_pem;
    let new_key_pem = new_key.serialize_pem();
    let mut renewed_client = WorkerServiceClient::new(
        mtls_channel(grpc_port, &ca_pem, &new_cert_pem, &new_key_pem).await?,
    );
    assert!(
        renewed_client
            .heartbeat_node(HeartbeatNodeRequest {})
            .await
            .is_ok()
    );
    let old_rejected = gvisor_client.heartbeat_node(HeartbeatNodeRequest {}).await;
    assert!(
        old_rejected.is_err(),
        "old rotated certificate must be rejected"
    );
    if let Err(status) = old_rejected {
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
    let (revoke_status, _) = rest_json(
        &http,
        reqwest::Method::DELETE,
        &format!("{base}/v1/nodes/{}", gvisor_node.node_id),
        &session_headers(&session),
        None,
    )
    .await?;
    assert_eq!(revoke_status, StatusCode::NO_CONTENT);
    let revoked_error = renewed_client.heartbeat_node(HeartbeatNodeRequest {}).await;
    assert!(
        revoked_error.is_err(),
        "revoked node certificate must be rejected"
    );
    if let Err(status) = revoked_error {
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    // REST node list includes registered nodes; project node boundaries remained intact.
    let (list_status, list_body) = rest_json(
        &http,
        reqwest::Method::GET,
        &format!("{base}/v1/nodes?organization_id={organization_id}"),
        &session_headers(&session),
        None,
    )
    .await?;
    assert_eq!(list_status, StatusCode::OK);
    let items = list_body["items"]
        .as_array()
        .ok_or_else(|| test_error("node list missing items"))?;
    assert_eq!(items.len(), 4);

    grpc_server.shutdown().await;
    api_server.shutdown().await;
    Ok(())
}

#[test]
fn openapi_contract_covers_xf22_routes() -> TestResult {
    let document = include_str!("../../../api/openapi.yaml");
    for path in [
        "/v1/nodes/join-tokens:",
        "/v1/nodes:",
        "/v1/nodes/{node_id}:",
    ] {
        assert!(document.contains(path), "missing OpenAPI path {path}");
    }
    for token in [
        "operationId: createNodeJoinToken",
        "operationId: listNodes",
        "operationId: updateNode",
        "operationId: deleteNode",
        "IMMUTABLE_NODE_FIELD",
        "NODE_JOIN_TOKEN_FORBIDDEN",
        "WorkerNode",
        "NodeJoinTokenResponse",
    ] {
        assert!(document.contains(token), "missing OpenAPI token {token}");
    }
    Ok(())
}
