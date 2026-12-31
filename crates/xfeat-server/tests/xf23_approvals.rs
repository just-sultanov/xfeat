//! XF-23 integration tests: ApprovalService lost-wakeup/resume/rejection,
//! strict `PauseRunForHuman` ordering + snapshot pinning, human-wait expiry,
//! `LeaseReaper`/`ClaimReconciler`, agent retry separation, cancellation
//! wiring and one-time artifact upload issuance/promotion.
//!
//! Run with `mise run test:integration -- -p xfeat-server` against
//! PostgreSQL 19 + XTDB 2.2.1.

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use common::auth::{create_local_user, local_auth_config};
use common::http::{ApiSession, build_router, rest_json, rest_json_with_headers, session_headers};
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
use sha2::Digest as _;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;
use xfeat_core::OrganizationId;
use xfeat_proto::worker_v1::{
    self, ClaimRunRequest, ExtendLeaseRequest, GetArtifactUploadUrlRequest,
    ReportRunTransitionRequest, StreamRunIoRequest, UploadArtifactChunkRequest,
    worker_service_client::WorkerServiceClient,
};
use xfeat_server::auth::password::PasswordHasher;
use xfeat_server::reaper::{LEASE_REAPER_INTERVAL, LeaseReaper};
use xfeat_server::run_jwt::RunScopedJwtKeyRing;
use xfeat_server::worker::ca::NodeCertAuthority;
use xfeat_server::worker::grpc::{EnrollRateLimiter, WorkerGrpcService, spawn_worker_grpc_server};
use xfeat_server::{
    AuthService, BootstrapPolicy, HandlerRegistry, IamService, LeaderFence, Metrics, Projector,
    spawn_api_server,
};
use xfeat_store::{S3BlobStore, S3Client, S3Config};
use xfeat_test_support::stacks::{PostgresXtdbLocalStack, SharedStack};
use xfeat_xtdb::XtdbClient;

const KEY_ID: &str = "xf23-k1";
const KEY: [u8; 32] = [0x5B; 32];
const JWT_SEED: [u8; 32] = [0x23; 32];
const PASSWORD: &str = "correct horse battery staple";
const LEAD_PASSWORD: &str = "lead user password";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();

async fn enroll_node(token: &str, server_port: u16, ca_pem: &str) -> TestResult<SeededNode> {
    let channel = public_tls_channel(server_port, ca_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let (key, csr) = generate_csr()?;
    let request = worker_v1::EnrollNodeRequest {
        join_token: token.to_string(),
        name: "xf23-node".to_string(),
        scope: worker_v1::WorkerNodeScope::SharedOrganization as i32,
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

fn timestamp_literal(value: chrono::DateTime<Utc>) -> String {
    format!(
        "TIMESTAMP '{}'",
        value.to_rfc3339_opts(SecondsFormat::Micros, true)
    )
}

struct SeededWork {
    team_id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    agent_id: Uuid,
}

async fn seed_project_agent_task(
    xtdb: &XtdbClient,
    organization_id: Uuid,
    member_id: Uuid,
    slug: &str,
    retry_on_agent_error: bool,
) -> TestResult<SeededWork> {
    let team_id = Uuid::now_v7();
    let project_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let policy = json!({
        "version": 1,
        "resources": { "timeout_sec": 120, "human_wait_timeout_sec": 60 },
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
         status: 'in_progress', priority: 20::BIGINT, assigned_agent_id: UUID '{agent_id}', \
         node_selector: '{{}}', retry_on_agent_error: {retry_on_agent_error}, \
         created_by_organization_member_id: UUID '{member_id}', version: 1::BIGINT }};",
        sql_literal(slug),
        sql_literal(slug),
        sql_literal(&policy.to_string()),
        sql_literal(slug),
        sql_literal(&format!("task-{slug}")),
    );
    xtdb.batch_execute(&sql).await?;
    Ok(SeededWork {
        team_id,
        project_id,
        task_id,
        agent_id,
    })
}

async fn seed_run(
    superuser: &PgPool,
    xtdb: &XtdbClient,
    organization_id: Uuid,
    member_id: Uuid,
    work: &SeededWork,
    node_id: Uuid,
) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    let selector = json!({
        "required_scope": "shared_organization",
        "required_isolation_tier": "userspace_kernel",
        "require_attested_sandbox": false,
        "allowed_sandbox_runtimes": ["kata"],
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
    sqlx::query(
        "INSERT INTO run_queue \
         (run_id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, required_scope, target_node_id, \
          agent_runtime_kind, required_isolation_tier, require_attested_sandbox, \
          allowed_sandbox_runtimes, required_labels, priority, status, \
          queue_version_tx_id, attempt, resume_count, max_attempts, fencing_token) \
         VALUES ($1, $2, $3, $4, $5, $6, 'shared_organization', $7, \
                 'mock_deterministic', 'userspace_kernel', false, $8, \
                 '{}'::jsonb, 20, 'ready', 0, 0, 0, 3, 0)",
    )
    .bind(run_id)
    .bind(organization_id)
    .bind(work.project_id)
    .bind(work.task_id)
    .bind(work.agent_id)
    .bind(member_id)
    .bind(node_id)
    .bind(vec!["kata".to_string()])
    .execute(superuser)
    .await?;
    Ok(run_id)
}

async fn insert_approval(
    xtdb: &XtdbClient,
    organization_id: Uuid,
    project_id: Uuid,
    team_id: Uuid,
    run_id: Uuid,
    status: &str,
) -> TestResult<Uuid> {
    let approval_id = Uuid::now_v7();
    let now = Utc::now();
    let sql = format!(
        "INSERT INTO approvals RECORDS {{ \
           _id: UUID '{approval_id}', organization_id: UUID '{organization_id}', \
           project_id: UUID '{project_id}', target_project_id: UUID '{project_id}', \
           run_id: UUID '{run_id}', approval_kind: 'repository_access_rw', \
           target_resource_type: 'repository', target_resource_id: UUID '{target}', \
           owner_team_id: UUID '{team_id}', escalated_to_team_id: NULL, \
           escalation_level: 0::BIGINT, context_sha256: 'context-sha', status: '{status}', \
           created_at: {created}, escalated_at: NULL, \
           decided_by_organization_member_id: NULL, expires_at: {expires} }};",
        target = Uuid::now_v7(),
        created = timestamp_literal(now),
        expires = timestamp_literal(now + chrono::Duration::hours(24)),
    );
    xtdb.batch_execute(&sql).await?;
    Ok(approval_id)
}

struct Claimed {
    run_id: Uuid,
    fencing_token: u64,
    jwt: String,
}

async fn claim_and_start_running(
    node: &SeededNode,
    grpc_port: u16,
    ca_pem: &str,
    xtdb: &XtdbClient,
    superuser: &PgPool,
    organization_id: Uuid,
) -> TestResult<Claimed> {
    let channel = mtls_channel(grpc_port, ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    let claim = client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("ClaimRun failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("ClaimRun returned no run"))?;
    let run_id = Uuid::parse_str(&claim.run_id)?;
    let token = claim.fencing_token;
    client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: run_id.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: token,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("leased->running failed: {status}")))?;
    let _ = (xtdb, superuser, organization_id);
    Ok(Claimed {
        run_id,
        fencing_token: token,
        jwt: claim.run_scoped_jwt,
    })
}

async fn call_pause(
    node: &SeededNode,
    grpc_port: u16,
    ca_pem: &str,
    run_id: Uuid,
    token: u64,
    snapshot_key: &str,
    transition_id: Uuid,
) -> TestResult<worker_v1::PauseRunForHumanResponse> {
    let channel = mtls_channel(grpc_port, ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut client = WorkerServiceClient::new(channel);
    Ok(client
        .pause_run_for_human(worker_v1::PauseRunForHumanRequest {
            run_id: run_id.to_string(),
            transition_id: transition_id.to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            fencing_token: token,
            workspace_snapshot_s3_key: snapshot_key.to_string(),
            workspace_snapshot_sha256: "aa".repeat(32),
            workspace_snapshot_size_bytes: 42,
        })
        .await
        .map_err(|status| test_error(format!("PauseRunForHuman failed: {status}")))?
        .into_inner())
}

async fn run_status(xtdb: &XtdbClient, run_id: Uuid) -> TestResult<(String, i64)> {
    let rows = xtdb
        .query(
            "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token \
             FROM runs WHERE _id = $1::UUID",
            &[&run_id.to_string()],
        )
        .await?;
    let row = rows.first().ok_or_else(|| test_error("run not found"))?;
    Ok((row.try_get("status")?, row.try_get("fencing_token")?))
}

async fn approval_status(xtdb: &XtdbClient, approval_id: Uuid) -> TestResult<String> {
    let rows = xtdb
        .query(
            "SELECT CAST(status AS VARCHAR) AS status FROM approvals WHERE _id = $1::UUID",
            &[&approval_id.to_string()],
        )
        .await?;
    let row = rows
        .first()
        .ok_or_else(|| test_error("approval not found"))?;
    Ok(row.try_get("status")?)
}

async fn queue_row(
    superuser: &PgPool,
    run_id: Uuid,
) -> TestResult<(String, i64, i32, i32, Option<chrono::DateTime<Utc>>)> {
    let row = sqlx::query(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token, \
         attempt, resume_count, human_wait_expires_at FROM run_queue WHERE run_id = $1",
    )
    .bind(run_id)
    .fetch_one(superuser)
    .await?;
    Ok((
        row.try_get("status")?,
        row.try_get("fencing_token")?,
        row.try_get("attempt")?,
        row.try_get("resume_count")?,
        row.try_get("human_wait_expires_at")?,
    ))
}

async fn lease_count(superuser: &PgPool, run_id: Uuid) -> TestResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM run_leases WHERE run_id = $1")
            .bind(run_id)
            .fetch_one(superuser)
            .await?,
    )
}

async fn promote_for_claim(superuser: &PgPool, run_id: Uuid) -> TestResult {
    sqlx::query(
        "UPDATE run_queue SET visible_at = now() + interval '1 hour' \
         WHERE status = 'ready' AND run_id <> $1",
    )
    .bind(run_id)
    .execute(superuser)
    .await?;
    sqlx::query("UPDATE run_queue SET visible_at = now() WHERE run_id = $1")
        .bind(run_id)
        .execute(superuser)
        .await?;
    Ok(())
}

#[tokio::test]
async fn approvals_pause_reaper_cancel_and_artifact_upload() -> TestResult {
    let stack = STACK.get_or_try_init(PostgresXtdbLocalStack::start).await?;
    let database = stack.create_isolated_database().await?;
    let configuration = database.config();
    let owner = connect_owner_from_config(configuration, 4).await?;
    let superuser = connect_superuser_from_config(configuration, 4).await?;
    reset_database(&owner, KEY_ID, KEY).await?;
    let pools = connect_pools_from_config(configuration, 24).await?;
    let signing = signer(KEY_ID, KEY);
    let xtdb_port = stack.xtdb_config().pgwire_port();

    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf23-local-shared', 'shared_cluster', 'local', 'xf23-dsn', 100, true)",
    )
    .execute(&owner)
    .await?;
    let router = build_router(&pools, xtdb_port, "xf23-local-shared", "xf23-dsn").await?;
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
        .with_audit_ip_hmac_key([0x23; 32]);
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
        reqwest::Method::POST,
        &format!("{base}/v1/organizations"),
        &session_headers(&session),
        Some(&json!({
            "slug": "xf23-organization",
            "display_name": "XF-23 Organization",
            "xtdb_cluster_id": "xf23-local-shared",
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
    let organization_core = OrganizationId::from_uuid(organization_id)?;
    let xtdb = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    sqlx::query(
        "INSERT INTO sync_watermarks (organization_id, last_observed_tx_id, last_applied_tx_id) \
         VALUES ($1, 0, 0) ON CONFLICT (organization_id) DO NOTHING",
    )
    .bind(organization_id)
    .execute(&superuser)
    .await?;

    // Seed work A and lead user with team lead + project member rights.
    let work_a =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "work-a", false).await?;
    let lead_member_id = Uuid::now_v7();
    let lead_hash = hasher.hash_password(LEAD_PASSWORD.to_string()).await?;
    let lead_user_id = create_local_user(&owner, "lead@example.com", &lead_hash).await?;
    sqlx::query(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name) \
         VALUES ($1, $2, $3, 'lead@example.com', 'Lead')",
    )
    .bind(organization_id)
    .bind(lead_user_id)
    .bind(lead_member_id)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'organization_member')",
    )
    .bind(organization_id)
    .bind(lead_user_id)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1, $2, $3, 'project_member')",
    )
    .bind(organization_id)
    .bind(lead_user_id)
    .bind(work_a.project_id)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "INSERT INTO team_memberships (organization_id, team_id, user_id, team_role) \
         VALUES ($1, $2, $3, 'team_lead')",
    )
    .bind(organization_id)
    .bind(work_a.team_id)
    .bind(lead_user_id)
    .execute(&superuser)
    .await?;
    let lead_login = auth
        .local_login("127.0.0.1", "lead@example.com", LEAD_PASSWORD)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let lead_session = ApiSession {
        cookie: lead_login.material.session_token,
        csrf: lead_login.material.csrf_token,
    };

    // Node + internal CA + gRPC server.
    let ca = NodeCertAuthority::generate().map_err(|error| test_error(error.to_string()))?;
    let server_cert = ca
        .issue_server_certificate(&["localhost".to_string()])
        .map_err(|error| test_error(error.to_string()))?;
    let ca_pem = ca.ca_certificate_pem().to_string();
    let jwt_keyring = Arc::new(
        RunScopedJwtKeyRing::from_seed("xf23-run-k1", JWT_SEED)
            .map_err(|error| test_error(error.to_string()))?,
    );
    let s3_address = spawn_mock_s3().await?;
    let s3_client = S3Client::new(S3Config {
        endpoint: format!("http://{s3_address}"),
        region: "us-east-1".to_string(),
        access_key_id: "xf23-access".to_string(),
        secret_access_key: "xf23-secret".to_string(),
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
    let token = create_join_token(
        &http,
        &base,
        &session,
        &json!({ "organization_id": organization_id, "scope": "shared_organization" }),
    )
    .await?;
    let node = enroll_node(&token, grpc_port, &ca_pem).await?;

    // Leader lease for direct LeaseReaper passes.
    sqlx::query(
        "INSERT INTO leader_leases (lease_name, holder_id, epoch, lease_expires_at, updated_at) \
         VALUES ('control_plane_primary', 'xf23-test', 1, now() + interval '1 hour', now())",
    )
    .execute(&superuser)
    .await?;
    let fence = LeaderFence {
        lease_name: "control_plane_primary".to_string(),
        holder_id: "xf23-test".to_string(),
        epoch: 1,
    };
    let reaper = LeaseReaper::new(
        Arc::clone(&router),
        pools.projector().clone(),
        Arc::clone(&signing),
        Arc::new(Metrics::new()),
    );

    // ---- 1. Pause waiting_human, snapshot pending -> pinned, approvals list ----
    let pause_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    let pending_a = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        pause_run,
        "pending",
    )
    .await?;
    promote_for_claim(&superuser, pause_run).await?;
    let claimed = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed.run_id, pause_run);
    let snapshot_key = format!(
        "organizations/{organization_id}/runs/{pause_run}/workspace-snapshots/snap.tar.enc"
    );
    sqlx::query(
        "INSERT INTO s3_blob_references \
         (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
         VALUES ($1, $2, 'workspace_snapshot', $3, 'pending', now() + interval '24 hours')",
    )
    .bind(organization_id)
    .bind(&snapshot_key)
    .bind(pause_run)
    .execute(&superuser)
    .await?;
    let pause_transition = Uuid::now_v7();
    let paused = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        pause_run,
        claimed.fencing_token,
        &snapshot_key,
        pause_transition,
    )
    .await?;
    assert_eq!(paused.status, worker_v1::RunStatus::WaitingHuman as i32);
    assert_eq!(paused.fencing_token, claimed.fencing_token + 1);
    let (status, token_after_pause) = run_status(&xtdb, pause_run).await?;
    assert_eq!((status.as_str(), token_after_pause), ("waiting_human", 2));
    let (q_status, _, _, resume, human_wait) = queue_row(&superuser, pause_run).await?;
    assert_eq!(q_status, "paused_waiting_human");
    assert_eq!(resume, 0);
    assert!(human_wait.is_some(), "human_wait_expires_at must be set");
    assert_eq!(lease_count(&superuser, pause_run).await?, 0);
    let (reference_state, pinned_until): (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT state, pinned_until FROM s3_blob_references \
         WHERE organization_id = $1 AND s3_key = $2",
    )
    .bind(organization_id)
    .bind(&snapshot_key)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(reference_state, "pinned");
    assert!(pinned_until.is_some());
    // Idempotent replay T1 and zombie worker rejection.
    let replay = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        pause_run,
        claimed.fencing_token,
        &snapshot_key,
        pause_transition,
    )
    .await?;
    assert_eq!(replay.status, worker_v1::RunStatus::WaitingHuman as i32);
    assert_eq!(replay.fencing_token, 2);
    let channel = mtls_channel(grpc_port, &ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut worker_client = WorkerServiceClient::new(channel);
    let zombie = worker_client
        .extend_lease(ExtendLeaseRequest {
            run_id: pause_run.to_string(),
            fencing_token: claimed.fencing_token,
        })
        .await;
    assert!(
        zombie.is_err(),
        "zombie worker after pause must be rejected"
    );
    if let Err(status) = zombie {
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    // GET /v1/approvals as lead + approve last pending -> waiting_human -> queued.
    let (status, approvals) = rest_json(
        &http,
        reqwest::Method::GET,
        &format!("{base}/v1/approvals?organization_id={organization_id}&status=pending"),
        &session_headers(&lead_session),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{approvals}");
    let items = approvals["items"]
        .as_array()
        .ok_or_else(|| test_error("approval list missing items"))?;
    assert!(
        items.iter().any(|item| item["id"] == json!(pending_a)),
        "lead must see pending approval"
    );
    // Owner is not a team lead and must not be able to decide.
    let (owner_decide_status, _) = rest_json(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_a}/decide"),
        &session_headers(&session),
        Some(&json!({ "decision": "approve" })),
    )
    .await?;
    assert_eq!(owner_decide_status, StatusCode::FORBIDDEN);
    let approve_headers = {
        let mut headers = session_headers(&lead_session);
        headers.insert("idempotency-key".to_string(), "xf23-approve-1".to_string());
        headers
    };
    let approve_body = json!({ "decision": "approve" });
    let (decide_status, decide_headers, decided) = rest_json_with_headers(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_a}/decide"),
        &approve_headers,
        Some(&approve_body),
    )
    .await?;
    assert_eq!(decide_status, StatusCode::OK, "{decided}");
    assert_eq!(decided["status"], json!("approved"));
    assert!(
        decide_headers
            .get("x-tx-id")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok())
            .is_some(),
        "fresh approval decision must return X-Tx-Id"
    );
    assert_ne!(
        decide_headers
            .get("idempotency-replayed")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
    let (run_state, run_token) = run_status(&xtdb, pause_run).await?;
    assert_eq!((run_state.as_str(), run_token), ("queued", 3));
    let (q_status, q_token, _, resume, human_wait) = queue_row(&superuser, pause_run).await?;
    assert_eq!(q_status, "ready");
    assert_eq!(q_token, 3);
    assert_eq!(resume, 1);
    assert!(human_wait.is_none());
    let (replay_status, replay_headers, replayed) = rest_json_with_headers(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_a}/decide"),
        &approve_headers,
        Some(&approve_body),
    )
    .await?;
    assert_eq!(replay_status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, decided);
    assert_eq!(
        replay_headers
            .get("idempotency-replayed")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
    assert!(
        replay_headers.get("x-tx-id").is_none(),
        "replay must not return a fresh X-Tx-Id"
    );
    let (run_state, run_token) = run_status(&xtdb, pause_run).await?;
    assert_eq!((run_state.as_str(), run_token), ("queued", 3));
    let (q_status, q_token, _, resume, human_wait) = queue_row(&superuser, pause_run).await?;
    assert_eq!((q_status.as_str(), q_token, resume), ("ready", 3, 1));
    assert!(human_wait.is_none());
    let (mismatch_status, _, mismatch_value) = rest_json_with_headers(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_a}/decide"),
        &approve_headers,
        Some(&json!({ "decision": "reject" })),
    )
    .await?;
    assert_eq!(mismatch_status, StatusCode::CONFLICT, "{mismatch_value}");
    assert_eq!(
        mismatch_value["error"]["code"],
        json!("IDEMPOTENCY_KEY_MISMATCH")
    );

    // ---- 2. Multiple pending approvals: approve first stays waiting_human, reject second fails run ----
    let reject_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    let pending_r1 = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        reject_run,
        "pending",
    )
    .await?;
    let pending_r2 = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        reject_run,
        "pending",
    )
    .await?;
    let pending_r3 = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        reject_run,
        "pending",
    )
    .await?;
    promote_for_claim(&superuser, reject_run).await?;
    let claimed2 = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed2.run_id, reject_run);
    let reject_snapshot =
        format!("organizations/{organization_id}/runs/{reject_run}/workspace-snapshots/reject.enc");
    let _ = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        reject_run,
        claimed2.fencing_token,
        &reject_snapshot,
        Uuid::now_v7(),
    )
    .await?;
    let (st, rejected) = rest_json(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_r1}/decide"),
        &session_headers(&lead_session),
        Some(&json!({ "decision": "approve" })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK, "{rejected}");
    assert_eq!(approval_status(&xtdb, pending_r1).await?, "approved");
    let (run_state, _) = run_status(&xtdb, reject_run).await?;
    assert_eq!(
        run_state, "waiting_human",
        "other pending approval must keep run waiting"
    );
    let (still_pending_status, still_pending) = rest_json(
        &http,
        reqwest::Method::GET,
        &format!("{base}/v1/approvals?organization_id={organization_id}&status=pending"),
        &session_headers(&lead_session),
        None,
    )
    .await?;
    assert_eq!(still_pending_status, StatusCode::OK, "{still_pending}");
    let reject_headers = {
        let mut headers = session_headers(&lead_session);
        headers.insert("idempotency-key".to_string(), "xf23-reject-2".to_string());
        headers
    };
    let reject_body = json!({ "decision": "reject" });
    let (st, reject_response_headers, rejected) = rest_json_with_headers(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_r2}/decide"),
        &reject_headers,
        Some(&reject_body),
    )
    .await?;
    assert_eq!(st, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["status"], json!("rejected"));
    assert!(
        reject_response_headers
            .get("x-tx-id")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok())
            .is_some(),
        "fresh rejection must return X-Tx-Id"
    );
    assert_eq!(approval_status(&xtdb, pending_r3).await?, "expired");
    let (run_state, run_token) = run_status(&xtdb, reject_run).await?;
    assert_eq!((run_state.as_str(), run_token), ("failed", 3));
    let task_rows = xtdb
        .query(
            "SELECT CAST(status AS VARCHAR) AS status FROM tasks WHERE _id = $1::UUID",
            &[&work_a.task_id.to_string()],
        )
        .await?;
    assert_eq!(task_rows[0].try_get::<_, String>("status")?, "failed");
    let (q_status, q_token, _, _, human_wait) = queue_row(&superuser, reject_run).await?;
    assert_eq!(q_status, "completed");
    assert_eq!(q_token, 3);
    assert!(human_wait.is_none());
    assert_eq!(lease_count(&superuser, reject_run).await?, 0);
    let (reject_replay_status, reject_replay_headers, reject_replayed) = rest_json_with_headers(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/approvals/{pending_r2}/decide"),
        &reject_headers,
        Some(&reject_body),
    )
    .await?;
    assert_eq!(reject_replay_status, StatusCode::OK, "{reject_replayed}");
    assert_eq!(reject_replayed, rejected);
    assert_eq!(
        reject_replay_headers
            .get("idempotency-replayed")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
    assert!(reject_replay_headers.get("x-tx-id").is_none());
    let (q_status, q_token, _, _, human_wait) = queue_row(&superuser, reject_run).await?;
    assert_eq!((q_status.as_str(), q_token), ("completed", 3));
    assert!(human_wait.is_none());

    // ---- 3. Pause lost-wakeup (all approvals already approved) ----
    let lw_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    let _ = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        lw_run,
        "approved",
    )
    .await?;
    promote_for_claim(&superuser, lw_run).await?;
    let claimed3 = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed3.run_id, lw_run);
    let lw_snapshot =
        format!("organizations/{organization_id}/runs/{lw_run}/workspace-snapshots/lw.enc");
    let paused_lw = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        lw_run,
        claimed3.fencing_token,
        &lw_snapshot,
        Uuid::now_v7(),
    )
    .await?;
    assert_eq!(paused_lw.status, worker_v1::RunStatus::Queued as i32);
    let (state, token) = run_status(&xtdb, lw_run).await?;
    assert_eq!((state.as_str(), token), ("queued", 2));
    let (q_status, q_token, _, resume, human_wait) = queue_row(&superuser, lw_run).await?;
    assert_eq!((q_status.as_str(), q_token, resume), ("ready", 2, 1));
    assert!(human_wait.is_none());
    assert_eq!(lease_count(&superuser, lw_run).await?, 0);

    // ---- 4. human_wait_expires_at sweep ----
    let expiry_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    let expiry_approval = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        expiry_run,
        "pending",
    )
    .await?;
    promote_for_claim(&superuser, expiry_run).await?;
    let claimed4 = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed4.run_id, expiry_run);
    let expiry_snapshot =
        format!("organizations/{organization_id}/runs/{expiry_run}/workspace-snapshots/expiry.enc");
    let _ = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        expiry_run,
        claimed4.fencing_token,
        &expiry_snapshot,
        Uuid::now_v7(),
    )
    .await?;
    sqlx::query("UPDATE run_queue SET human_wait_expires_at = now() - interval '1 second' WHERE run_id = $1")
        .bind(expiry_run)
        .execute(&superuser)
        .await?;
    let report = reaper
        .reap_once(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert_eq!(report.human_waits_expired, 1, "{report:?}");
    let (state, token) = run_status(&xtdb, expiry_run).await?;
    assert_eq!((state.as_str(), token), ("timed_out", 3));
    assert_eq!(approval_status(&xtdb, expiry_approval).await?, "expired");
    let task_rows = xtdb
        .query(
            "SELECT CAST(status AS VARCHAR) AS status FROM tasks WHERE _id = $1::UUID",
            &[&work_a.task_id.to_string()],
        )
        .await?;
    assert_eq!(task_rows[0].try_get::<_, String>("status")?, "failed");
    let (q_status, q_token, _, _, human_wait) = queue_row(&superuser, expiry_run).await?;
    assert_eq!(q_status, "completed");
    assert_eq!(q_token, 3);
    assert!(human_wait.is_none());
    assert_eq!(lease_count(&superuser, expiry_run).await?, 0);

    // ---- 5. retry_on_agent_error false / true / exhausted ----
    let work_false = seed_project_agent_task(
        &xtdb,
        organization_id,
        owner_member_id,
        "retry-false",
        false,
    )
    .await?;
    let false_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_false,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, false_run).await?;
    let claimed_false = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_false.run_id, false_run);
    let failed_false = worker_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: false_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Failed as i32,
            fencing_token: claimed_false.fencing_token,
            exit_code: Some(1),
            error_summary: Some("agent failure".to_string()),
        })
        .await
        .map_err(|status| test_error(format!("agent fail report failed: {status}")))?
        .into_inner();
    assert_eq!(failed_false.status, worker_v1::RunStatus::Failed as i32);
    let (state, _) = run_status(&xtdb, false_run).await?;
    assert_eq!(state, "failed");
    let (q_status, _, attempt, _, _) = queue_row(&superuser, false_run).await?;
    assert_eq!((q_status.as_str(), attempt), ("completed", 0));

    let work_true =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "retry-true", true)
            .await?;
    let true_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_true,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, true_run).await?;
    let claimed_true = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_true.run_id, true_run);
    let failed_true = worker_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: true_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Failed as i32,
            fencing_token: claimed_true.fencing_token,
            exit_code: Some(1),
            error_summary: Some("agent failure retry".to_string()),
        })
        .await
        .map_err(|status| test_error(format!("agent retry report failed: {status}")))?
        .into_inner();
    assert_eq!(failed_true.status, worker_v1::RunStatus::Queued as i32);
    let (state, token) = run_status(&xtdb, true_run).await?;
    assert_eq!((state.as_str(), token), ("queued", 2));
    let (q_status, q_token, attempt, _, _) = queue_row(&superuser, true_run).await?;
    assert_eq!((q_status.as_str(), q_token, attempt), ("ready", 2, 1));
    let visible_at: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT visible_at FROM run_queue WHERE run_id = $1")
            .bind(true_run)
            .fetch_one(&superuser)
            .await?;
    assert!(
        visible_at > Utc::now(),
        "backoff must move visible_at into the future"
    );

    // Exhausted retry -> timed_out + dead_letter + task.failed.
    sqlx::query(
        "UPDATE run_queue SET attempt = 2, max_attempts = 3, visible_at = now() WHERE run_id = $1",
    )
    .bind(true_run)
    .execute(&superuser)
    .await?;
    promote_for_claim(&superuser, true_run).await?;
    // Reuse the queued retry run: claim it again and fail with retry exhausted.
    let rechannel = mtls_channel(grpc_port, &ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut retry_client = WorkerServiceClient::new(rechannel);
    let reclaim = retry_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("reclaim failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("reclaim returned no run"))?;
    assert_eq!(Uuid::parse_str(&reclaim.run_id)?, true_run);
    retry_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: true_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: reclaim.fencing_token,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("second running failed: {status}")))?;
    let exhausted = retry_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: true_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Failed as i32,
            fencing_token: reclaim.fencing_token,
            exit_code: Some(1),
            error_summary: Some("exhausted".to_string()),
        })
        .await
        .map_err(|status| test_error(format!("exhausted report failed: {status}")))?
        .into_inner();
    assert_eq!(exhausted.status, worker_v1::RunStatus::TimedOut as i32);
    let (state, _) = run_status(&xtdb, true_run).await?;
    assert_eq!(state, "timed_out");
    let (q_status, _, attempt, _, _) = queue_row(&superuser, true_run).await?;
    assert_eq!((q_status.as_str(), attempt), ("dead_letter", 3));

    // ---- 6. T1 -> T2 -> repeat T1 journal replay ----
    let journal_work =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "journal", false).await?;
    let journal_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &journal_work,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, journal_run).await?;
    let channel = mtls_channel(grpc_port, &ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut journal_client = WorkerServiceClient::new(channel);
    let claim = journal_client
        .claim_run(ClaimRunRequest {})
        .await
        .map_err(|status| test_error(format!("journal claim failed: {status}")))?
        .into_inner()
        .run
        .ok_or_else(|| test_error("journal claim empty"))?;
    assert_eq!(Uuid::parse_str(&claim.run_id)?, journal_run);
    let t1_id = Uuid::now_v7();
    let t1 = journal_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: journal_run.to_string(),
            transition_id: t1_id.to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: claim.fencing_token,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("T1 failed: {status}")))?
        .into_inner();
    assert_eq!(t1.fencing_token, claim.fencing_token);
    let t2 = journal_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: journal_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Succeeded as i32,
            fencing_token: claim.fencing_token,
            exit_code: Some(0),
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("T2 failed: {status}")))?
        .into_inner();
    assert_eq!(t2.fencing_token, claim.fencing_token + 1);
    let repeat_t1 = journal_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: journal_run.to_string(),
            transition_id: t1_id.to_string(),
            expected_from_status: worker_v1::RunStatus::Leased as i32,
            to_status: worker_v1::RunStatus::Running as i32,
            fencing_token: claim.fencing_token,
            exit_code: None,
            error_summary: None,
        })
        .await
        .map_err(|status| test_error(format!("repeat T1 failed: {status}")))?
        .into_inner();
    assert!(repeat_t1.replayed);
    assert_eq!(repeat_t1.status, worker_v1::RunStatus::Running as i32);
    assert_eq!(repeat_t1.fencing_token, claim.fencing_token);

    // ---- 7. Failure point 1->2: expired claiming bumps token; delayed Phase 2 ASSERT rejects ----
    let fp12_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    sqlx::query(
        "UPDATE run_queue SET status = 'claiming', claiming_node_id = $2, claim_id = $3, \
         claim_expires_at = now() - interval '1 second' WHERE run_id = $1",
    )
    .bind(fp12_run)
    .bind(node.node_id)
    .bind(Uuid::now_v7())
    .execute(&superuser)
    .await?;
    let report = reaper
        .reap_once(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(report.claims_expired_with_token_bump >= 1, "{report:?}");
    let (state, token) = run_status(&xtdb, fp12_run).await?;
    assert_eq!((state.as_str(), token), ("queued", 1));
    let (q_status, q_token, attempt, _, _) = queue_row(&superuser, fp12_run).await?;
    assert_eq!((q_status.as_str(), q_token, attempt), ("ready", 1, 0));
    let delayed_phase2 = xtdb
        .batch_execute(&format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = UUID '{fp12_run}' AND status = 'queued' AND fencing_token = 0::BIGINT), 'delayed phase 2 must be rejected'; \
             UPDATE runs SET status = 'leased', fencing_token = 1::BIGINT WHERE _id = UUID '{fp12_run}';"
        ))
        .await;
    assert!(
        delayed_phase2.is_err(),
        "delayed Phase 2 must hit ASSERT rejection"
    );

    // ---- 8. Synchronize XTDB queued with stale PG leased / run_leases ----
    let sync_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    xtdb.batch_execute(&format!(
        "UPDATE runs SET status = 'queued', fencing_token = 5::BIGINT WHERE _id = UUID '{sync_run}'; \
         INSERT INTO domain_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'run', entity_id: UUID '{sync_run}', event_type: 'run.resumed', actor_type: 'worker_node', actor_id: NULL, payload: '{{\"resume_count_incremented\":true}}', event_batch_id: UUID '{}' }};",
        Uuid::now_v7(),
        Uuid::now_v7(),
    ))
    .await?;
    sqlx::query("UPDATE run_queue SET status = 'leased', fencing_token = 0 WHERE run_id = $1")
        .bind(sync_run)
        .execute(&superuser)
        .await?;
    sqlx::query(
        "INSERT INTO run_leases \
         (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, lease_expires_at) \
         VALUES ($1, $2, $3, 'kata', 0, now() + interval '25 seconds')",
    )
    .bind(sync_run)
    .bind(organization_id)
    .bind(node.node_id)
    .execute(&superuser)
    .await?;
    let report = reaper
        .reap_once(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(report.queued_synchronized >= 1, "{report:?}");
    let (q_status, q_token, attempt, resume, _) = queue_row(&superuser, sync_run).await?;
    assert_eq!(
        (q_status.as_str(), q_token, attempt, resume),
        ("ready", 5, 0, 1)
    );
    assert_eq!(lease_count(&superuser, sync_run).await?, 0);

    // ---- 9. Failure point 3: expired lease returns attempt++ with backoff, dead_letter at max ----
    let lease_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, lease_run).await?;
    let claimed_lease = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_lease.run_id, lease_run);
    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() - interval '1 second' WHERE run_id = $1",
    )
    .bind(lease_run)
    .execute(&superuser)
    .await?;
    let report = reaper
        .reap_once(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(report.leases_reaped >= 1, "{report:?}");
    let (state, token) = run_status(&xtdb, lease_run).await?;
    assert_eq!((state.as_str(), token), ("queued", 2));
    let (q_status, q_token, attempt, _, _) = queue_row(&superuser, lease_run).await?;
    assert_eq!((q_status.as_str(), q_token, attempt), ("ready", 2, 1));
    let visible_at: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT visible_at FROM run_queue WHERE run_id = $1")
            .bind(lease_run)
            .fetch_one(&superuser)
            .await?;
    assert!(visible_at > Utc::now());
    assert!(visible_at < Utc::now() + chrono::Duration::seconds(45));
    // Exhausted infrastructure failure -> timed_out + dead_letter.
    let dead_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, dead_run).await?;
    let claimed_dead = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_dead.run_id, dead_run);
    sqlx::query("UPDATE run_queue SET attempt = 3 WHERE run_id = $1")
        .bind(dead_run)
        .execute(&superuser)
        .await?;
    sqlx::query(
        "UPDATE run_leases SET lease_expires_at = now() - interval '1 second' WHERE run_id = $1",
    )
    .bind(dead_run)
    .execute(&superuser)
    .await?;
    let _ = reaper
        .reap_once(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let (state, _) = run_status(&xtdb, dead_run).await?;
    assert_eq!(state, "timed_out");
    let (q_status, _, attempt, _, _) = queue_row(&superuser, dead_run).await?;
    assert_eq!(q_status, "dead_letter");
    assert!(attempt >= 3);
    let task_rows = xtdb
        .query(
            "SELECT CAST(status AS VARCHAR) AS status FROM tasks WHERE _id = $1::UUID",
            &[&work_a.task_id.to_string()],
        )
        .await?;
    assert_eq!(task_rows[0].try_get::<_, String>("status")?, "failed");

    // ---- 10. Cancellation wiring: cancel_requested + StreamRunIO CancelRun ----
    let cancel_work =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "cancel", false).await?;
    let cancel_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &cancel_work,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, cancel_run).await?;
    let claimed_cancel = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_cancel.run_id, cancel_run);
    let (cancel_status, cancel_body) = rest_json(
        &http,
        reqwest::Method::POST,
        &format!("{base}/v1/runs/{cancel_run}/cancel"),
        &session_headers(&session),
        None,
    )
    .await?;
    assert_eq!(cancel_status, StatusCode::OK, "{cancel_body}");
    assert_eq!(cancel_body["status"], json!("running"));
    let cancel_flag: bool =
        sqlx::query_scalar("SELECT cancel_requested FROM run_leases WHERE run_id = $1")
            .bind(cancel_run)
            .fetch_one(&superuser)
            .await?;
    assert!(cancel_flag);
    let channel = mtls_channel(grpc_port, &ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut cancel_client = WorkerServiceClient::new(channel);
    let extended = cancel_client
        .extend_lease(ExtendLeaseRequest {
            run_id: cancel_run.to_string(),
            fencing_token: claimed_cancel.fencing_token,
        })
        .await
        .map_err(|status| test_error(format!("ExtendLease cancel check failed: {status}")))?
        .into_inner();
    assert!(extended.cancel_requested);
    let outbound = tokio_stream::iter(vec![StreamRunIoRequest {
        body: Some(worker_v1::stream_run_io_request::Body::Open(
            worker_v1::RunIoOpen {
                run_id: cancel_run.to_string(),
                fencing_token: claimed_cancel.fencing_token,
                attempt: 0,
                run_scoped_jwt: claimed_cancel.jwt.clone(),
            },
        )),
    }]);
    let mut inbound = cancel_client
        .stream_run_io(outbound)
        .await
        .map_err(|status| test_error(format!("StreamRunIO failed: {status}")))?
        .into_inner();
    let message = tokio::time::timeout(Duration::from_secs(5), inbound.message())
        .await
        .map_err(|_| test_error("timed out waiting for CancelRun"))?
        .map_err(|status| test_error(format!("stream message error: {status}")))?;
    match message.and_then(|value| value.body) {
        Some(worker_v1::stream_run_io_response::Body::CancelRun(cancel)) => {
            assert_eq!(cancel.reason, "cancel_requested");
        }
        other => return Err(test_error(format!("expected CancelRun, got {other:?}"))),
    }
    cancel_client
        .report_run_transition(ReportRunTransitionRequest {
            run_id: cancel_run.to_string(),
            transition_id: Uuid::now_v7().to_string(),
            expected_from_status: worker_v1::RunStatus::Running as i32,
            to_status: worker_v1::RunStatus::Cancelled as i32,
            fencing_token: claimed_cancel.fencing_token,
            exit_code: None,
            error_summary: Some("cancelled".to_string()),
        })
        .await
        .map_err(|status| test_error(format!("cancel confirmation failed: {status}")))?;
    let (q_status, _, _, _, _) = queue_row(&superuser, cancel_run).await?;
    assert_eq!(q_status, "completed");

    // ---- 11. GetArtifactUploadUrl one-time + Content-Length + sha256 promotion ----
    let upload_work =
        seed_project_agent_task(&xtdb, organization_id, owner_member_id, "upload", false).await?;
    let upload_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &upload_work,
        node.node_id,
    )
    .await?;
    promote_for_claim(&superuser, upload_run).await?;
    let claimed_upload = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_upload.run_id, upload_run);
    let channel = mtls_channel(grpc_port, &ca_pem, &node.cert_pem, &node.key_pem).await?;
    let mut upload_client = WorkerServiceClient::new(channel);
    let body = b"hello artifact".to_vec();
    let sha = sha2::Sha256::digest(&body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let upload_id = Uuid::now_v7().to_string();
    let issued = upload_client
        .get_artifact_upload_url(GetArtifactUploadUrlRequest {
            run_id: upload_run.to_string(),
            fencing_token: claimed_upload.fencing_token,
            upload_id: upload_id.clone(),
            artifact_kind: "pty".to_string(),
            content_length: body.len() as u64,
            sha256: sha.clone(),
        })
        .await
        .map_err(|status| test_error(format!("GetArtifactUploadUrl failed: {status}")))?
        .into_inner();
    assert_eq!(issued.upload_id, upload_id);
    assert_eq!(
        issued.s3_key,
        format!("organizations/{organization_id}/staging/{upload_run}/{upload_id}")
    );
    let content_length_text = body.len().to_string();
    assert_eq!(
        issued.required_headers.get("Content-Length"),
        Some(&content_length_text)
    );
    assert!(issued.upload_url.contains("X-Amz-Signature="));
    assert!(issued.expires_at.is_some());
    let duplicate = upload_client
        .get_artifact_upload_url(GetArtifactUploadUrlRequest {
            run_id: upload_run.to_string(),
            fencing_token: claimed_upload.fencing_token,
            upload_id: upload_id.clone(),
            artifact_kind: "pty".to_string(),
            content_length: body.len() as u64,
            sha256: sha.clone(),
        })
        .await;
    assert!(duplicate.is_err(), "upload_id issuance must be one-time");
    if let Err(status) = duplicate {
        assert_eq!(status.code(), tonic::Code::AlreadyExists);
    }
    let uploaded = upload_client
        .upload_artifact_chunk(UploadArtifactChunkRequest {
            run_id: upload_run.to_string(),
            fencing_token: claimed_upload.fencing_token,
            upload_id: upload_id.clone(),
            offset: 0,
            data: body.clone(),
            final_chunk: true,
            sha256: Some(sha),
        })
        .await
        .map_err(|status| test_error(format!("UploadArtifactChunk failed: {status}")))?
        .into_inner();
    assert!(uploaded.completed);
    assert_eq!(uploaded.uploaded_bytes, body.len() as u64);
    let promoted = uploaded
        .s3_key
        .ok_or_else(|| test_error("promoted s3_key missing"))?;
    assert!(promoted.contains(&format!("/artifacts/{upload_run}/")));

    // ---- 12. Projector fallback: pause snapshot pending -> pinned and run_queue close ----
    let fallback_run = seed_run(
        &superuser,
        &xtdb,
        organization_id,
        owner_member_id,
        &work_a,
        node.node_id,
    )
    .await?;
    let _fallback_approval = insert_approval(
        &xtdb,
        organization_id,
        work_a.project_id,
        work_a.team_id,
        fallback_run,
        "pending",
    )
    .await?;
    let fallback_snapshot = format!(
        "organizations/{organization_id}/runs/{fallback_run}/workspace-snapshots/fallback.enc"
    );
    sqlx::query(
        "INSERT INTO s3_blob_references \
         (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
         VALUES ($1, $2, 'workspace_snapshot', $3, 'pending', now() + interval '24 hours')",
    )
    .bind(organization_id)
    .bind(&fallback_snapshot)
    .bind(fallback_run)
    .execute(&superuser)
    .await?;
    let before_pause_rows = xtdb
        .query(
            "SELECT COALESCE(MAX(CAST(_id AS BIGINT)), 0) AS tx_id FROM xt.txs",
            &[],
        )
        .await?;
    let before_pause_tx: i64 = before_pause_rows[0].try_get("tx_id")?;
    promote_for_claim(&superuser, fallback_run).await?;
    let claimed_fallback = claim_and_start_running(
        &node,
        grpc_port,
        &ca_pem,
        &xtdb,
        &superuser,
        organization_id,
    )
    .await?;
    assert_eq!(claimed_fallback.run_id, fallback_run);
    let _ = call_pause(
        &node,
        grpc_port,
        &ca_pem,
        fallback_run,
        claimed_fallback.fencing_token,
        &fallback_snapshot,
        Uuid::now_v7(),
    )
    .await?;
    // Simulate fast-path PG failure after the XTDB pause commit.
    sqlx::query(
        "UPDATE run_queue SET status = 'leased', fencing_token = 1, queue_version_tx_id = 0, \
         human_wait_expires_at = NULL WHERE run_id = $1",
    )
    .bind(fallback_run)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "UPDATE s3_blob_references SET state = 'pending', pinned_until = NULL, \
         pending_expires_at = now() + interval '24 hours' \
         WHERE organization_id = $1 AND s3_key = $2",
    )
    .bind(organization_id)
    .bind(&fallback_snapshot)
    .execute(&superuser)
    .await?;
    sqlx::query(
        "UPDATE sync_watermarks SET last_observed_tx_id = $2, last_applied_tx_id = $2, \
         blocked_at_tx_id = NULL WHERE organization_id = $1",
    )
    .bind(organization_id)
    .bind(before_pause_tx)
    .execute(&superuser)
    .await?;
    let projector = Projector::new(
        Arc::clone(&router),
        pools.projector().clone(),
        Arc::clone(&signing),
        Arc::new(HandlerRegistry::block1_default()),
        Arc::new(Metrics::new()),
    );
    let _ = projector
        .process_cycle(&fence)
        .await
        .map_err(|error| test_error(error.to_string()))?;
    let (reference_state, pinned_until): (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT state, pinned_until FROM s3_blob_references \
         WHERE organization_id = $1 AND s3_key = $2",
    )
    .bind(organization_id)
    .bind(&fallback_snapshot)
    .fetch_one(&superuser)
    .await?;
    assert_eq!(
        reference_state, "pinned",
        "Projector fallback must pin pause snapshot"
    );
    assert!(pinned_until.is_some());
    let (q_status, q_token, _, resume, human_wait) = queue_row(&superuser, fallback_run).await?;
    assert_eq!(
        (q_status.as_str(), q_token, resume),
        ("paused_waiting_human", 2, 0)
    );
    assert!(human_wait.is_some());

    // ---- 13. p95 return SLO arithmetic: run lease TTL + reaper interval + first backoff <= 45 s ----
    assert!(
        xfeat_core::RUN_LEASE_TTL_SECONDS + LEASE_REAPER_INTERVAL.as_secs() + 5 <= 45,
        "first-attempt retry must fit within p95 <= 45 s"
    );
    let _ = SHA256_EMPTY;
    let _ = organization_core;

    grpc_server.shutdown().await;
    api_server.shutdown().await;
    Ok(())
}

#[test]
fn openapi_contract_covers_xf23_routes() -> TestResult {
    let document = include_str!("../../../api/openapi.yaml");
    for path in ["/v1/approvals:", "/v1/approvals/{approval_id}/decide:"] {
        assert!(document.contains(path), "missing OpenAPI path {path}");
    }
    for token in [
        "operationId: listApprovals",
        "operationId: decideApproval",
        "SELF_APPROVAL_FORBIDDEN",
        "APPROVAL_TEAM_LEAD_REQUIRED",
        "APPROVAL_PROJECT_ACCESS_DENIED",
        "APPROVAL_NOT_PENDING",
        "ApprovalListResponse",
        "DecideApprovalRequest",
    ] {
        assert!(document.contains(token), "missing OpenAPI token {token}");
    }
    Ok(())
}
