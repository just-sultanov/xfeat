#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

use xfeat_runtime::{SessionSnapshot, SnapshotLimits};
use xfeat_store::{S3Client, S3Config, generate_subject_dek, wrap_subject_dek};
use xfeat_worker::control_plane::{
    ApprovalDecisionRequest, ClaimRunRequest, PauseOutcome, PauseXtDbRequest,
    ProjectorPauseApplyRequest, SnapshotPointer, claim_run, decide_approval_approve,
    pause_run_for_human_xtdb, prepare_run_context, projector_apply_pause_fallback,
    verify_active_worker_lease,
};
use xfeat_worker::gvisor::{GuestRole, GvisorGuestSandbox, GvisorStartSpec, current_uid_gid};
use xfeat_worker::pause::{
    NoopObserver, PauseCoordinator, PauseObserver, PauseRequest, PauseStep, PauseStepDetails,
    RestoreRequest, ResumeReport, SandboxError, SandboxSession, WORKSPACE_SNAPSHOT_ENTITY_TYPE,
};
use xfeat_xtdb::{
    LocalConfig, SecondaryDatabaseConfig, XtdbClient, organization_database_name,
    organization_local_log_path, organization_local_storage_path,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const KEK: [u8; 32] = [0x5a; 32];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PauseResumeConfig {
    pg_port: u16,
    pg_password: String,
    xtdb_port: u16,
    s3_url: String,
    s3_region: String,
    s3_access_key: String,
    s3_secret_key: String,
}

fn work_root() -> Result<PathBuf, TestError> {
    std::env::current_dir().map_err(|error| {
        test_error(format!(
            "failed to resolve the pause-resume system test work directory: {error}"
        ))
    })
}

fn load_config() -> Result<PauseResumeConfig, TestError> {
    let config_path = work_root()?.join("config.json");
    let contents = fs::read_to_string(&config_path).map_err(|error| {
        test_error(format!(
            "failed to read {}: {error}; run mise run test:system:pause-resume",
            config_path.display()
        ))
    })?;
    serde_json::from_str(&contents).map_err(|error| {
        test_error(format!(
            "invalid {}: {error}; run mise run test:system:pause-resume",
            config_path.display()
        ))
    })
}

fn short_id() -> String {
    Uuid::now_v7()
        .to_string()
        .chars()
        .take(8)
        .collect::<String>()
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

async fn pg_connect() -> Result<Client, TestError> {
    let pause_config = load_config()?;
    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(pause_config.pg_port)
        .user("xfeat")
        .password(pause_config.pg_password)
        .dbname("xfeat")
        .application_name("xfeat-worker-xf8-spike");
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn xtdb_admin_connect(database: &str) -> Result<Client, TestError> {
    let pause_config = load_config()?;
    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(pause_config.xtdb_port)
        .user("xtdb")
        .dbname(database)
        .application_name("xfeat-worker-xf8-spike");
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn xtdb_client(database: &str) -> Result<XtdbClient, TestError> {
    let pause_config = load_config()?;
    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(pause_config.xtdb_port)
        .user("xtdb")
        .dbname(database)
        .application_name("xfeat-worker-xf8-spike");
    Ok(XtdbClient::new(config, database, 4)?)
}

fn data_s3() -> Result<S3Client, TestError> {
    let pause_config = load_config()?;
    let config = S3Config {
        endpoint: pause_config.s3_url,
        region: pause_config.s3_region,
        access_key_id: pause_config.s3_access_key,
        secret_access_key: pause_config.s3_secret_key,
        bucket: "xfeat-blobs".to_string(),
    };
    Ok(S3Client::new(config)?)
}

struct TestContext {
    pg: Client,
    xtdb: XtdbClient,
    organization_id: Uuid,
    organization_member_id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    run_id: Uuid,
    node_a: Uuid,
    node_b: Uuid,
    approval_id: Uuid,
}

async fn seed_organization(
    pg: &Client,
    organization_id: Uuid,
    organization_member_id: Uuid,
) -> Result<(), TestError> {
    pg.execute(
        "INSERT INTO xtdb_clusters (id, isolation_mode, log_backend, pgwire_dsn_secret_name) \
         VALUES ('xf8-local', 'shared_cluster', 'local', 'xf8-dsn') \
         ON CONFLICT (id) DO NOTHING",
        &[],
    )
    .await?;
    let database_name = organization_database_name(organization_id);
    let slug = format!("xf8-{organization_id}");
    pg.execute(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, provisioning_status) \
         VALUES ($1, $2, $3, 'shared_cluster', 'xf8-local', $4, 'active')",
        &[
            &organization_id,
            &slug,
            &slug,
            &database_name,
        ],
    )
    .await?;
    let user_id = Uuid::now_v7();
    pg.execute(
        "INSERT INTO users (id, oidc_issuer, oidc_subject) VALUES ($1, 'xf8-spike', $2)",
        &[&user_id, &format!("xf8-owner-{user_id}")],
    )
    .await?;
    pg.execute(
        "INSERT INTO organization_user_profiles \
         (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &organization_id,
            &user_id,
            &organization_member_id,
            &format!("xf8-{user_id}@spike.invalid"),
            &"XF8 Spike Member".to_string(),
            &vec![0x42_u8; 32],
        ],
    )
    .await?;
    pg.execute(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'organization_owner')",
        &[&organization_id, &user_id],
    )
    .await?;
    Ok(())
}

async fn seed_node(
    pg: &Client,
    organization_id: Uuid,
    node_id: Uuid,
    name: &str,
) -> Result<(), TestError> {
    pg.execute(
        "INSERT INTO worker_nodes \
         (id, organization_id, name, scope, attestation_status, status, os, arch, \
          supported_isolation_tiers, sandbox_runtimes, installed_agent_runtimes, \
          max_concurrency, cert_fingerprint) \
         VALUES ($1, $2, $3, 'shared_organization', 'operator_managed', 'online', \
                 'linux', 'x86_64', ARRAY['userspace_kernel']::TEXT[], \
                 ARRAY['gvisor']::TEXT[], ARRAY['mock_deterministic']::TEXT[], 4, $4)",
        &[
            &node_id,
            &organization_id,
            &name.to_string(),
            &format!("xf8-cert-{node_id}"),
        ],
    )
    .await?;
    Ok(())
}

async fn setup_context(approval_status: &str) -> Result<TestContext, TestError> {
    let pg = pg_connect().await?;
    let organization_id = Uuid::now_v7();
    let organization_member_id = Uuid::now_v7();
    seed_organization(&pg, organization_id, organization_member_id).await?;
    let node_a = Uuid::now_v7();
    let node_b = Uuid::now_v7();
    seed_node(&pg, organization_id, node_a, "xf8-node-a").await?;
    seed_node(&pg, organization_id, node_b, "xf8-node-b").await?;

    let database_name = organization_database_name(organization_id);
    let admin = xtdb_admin_connect("xtdb").await?;
    let secondary = SecondaryDatabaseConfig::Local(LocalConfig {
        log_path: organization_local_log_path("/var/lib/xtdb", organization_id),
        storage_path: organization_local_storage_path("/var/lib/xtdb", organization_id),
    });
    admin
        .batch_execute(&secondary.attach_database_sql(&database_name))
        .await?;
    let xtdb = xtdb_client(&database_name).await?;
    xtdb.batch_execute(
        "CREATE TABLE tasks (_id, organization_id, project_id, title, status); \
         CREATE TABLE runs (_id, organization_id, project_id, task_id, agent_id, \
            triggered_by_organization_member_id, assigned_node_id, selected_sandbox_runtime, \
            status, fencing_token, context_manifest_id, workspace_snapshot_s3_key, \
            workspace_snapshot_sha256, workspace_snapshot_size_bytes); \
         CREATE TABLE run_transitions (_id, organization_id, run_id, transition_id, \
            from_status, to_status, resulting_fencing_token, response); \
         CREATE TABLE context_manifests (_id, organization_id, run_id, assigned_node_id, \
            snapshot_system_time, snapshot_tx_id, snapshot_valid_time, task_version, \
            agent_profile_version, skill_bundles_pinned, skills_lock_sha256, \
            agent_config_snapshot_s3_key, agent_config_sha256, required_isolation_tier, \
            selected_sandbox_runtime, sandbox_attestation_status, \
            effective_sandbox_policy_s3_key, sandbox_policy_sha256, \
            workspace_repositories, sandbox_image_digest, memory_references, \
            secret_ids_bound, secret_names_bound, prompt_bundle_s3_key, \
            prompt_bundle_sha256, prompt_bundle_size_bytes); \
         CREATE TABLE context_manifest_events (_id, organization_id, run_id, \
            context_manifest_id, event_kind, payload); \
         CREATE TABLE approvals (_id, organization_id, project_id, run_id, approval_kind, \
            target_resource_type, target_resource_id, status, created_at, expires_at, \
            decided_by_organization_member_id); \
         CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, \
            event_type, actor_type, actor_id, payload, event_batch_id); \
         CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, action, \
            resource_type, resource_id, decision, client_ip_hmac, metadata);",
    )
    .await?;

    let project_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let run_id = Uuid::now_v7();
    let approval_id = Uuid::now_v7();
    let approval_record = format!(
        "INSERT INTO approvals RECORDS {{ _id: UUID '{approval_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', run_id: UUID '{run_id}', approval_kind: 'repository_access_rw', \
         target_resource_type: 'repository', target_resource_id: UUID '{project_id}', status: {}, \
         created_at: TIMESTAMP '2026-12-28T12:00:00Z', expires_at: TIMESTAMP '2030-12-28T12:00:00Z' }};",
        sql_literal(approval_status)
    );
    xtdb.batch_execute(&format!(
        "INSERT INTO tasks RECORDS {{ _id: UUID '{task_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', title: 'XF-8 pause/resume', status: 'ready' }}; \
         INSERT INTO runs RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
         project_id: UUID '{project_id}', task_id: UUID '{task_id}', agent_id: UUID '{agent_id}', \
         triggered_by_organization_member_id: UUID '{organization_member_id}', \
         assigned_node_id: UUID '{node_a}', selected_sandbox_runtime: 'gvisor', status: 'running', \
         fencing_token: 1::BIGINT, context_manifest_id: UUID '{run_id}', \
         workspace_snapshot_s3_key: NULL, workspace_snapshot_sha256: NULL, \
         workspace_snapshot_size_bytes: NULL }}; \
         INSERT INTO context_manifests RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
         run_id: UUID '{run_id}', assigned_node_id: UUID '{node_a}', \
         snapshot_system_time: TIMESTAMP '2026-12-28T12:00:00Z', snapshot_tx_id: 0::BIGINT, \
         snapshot_valid_time: TIMESTAMP '2026-12-28T12:00:00Z', task_version: 1::BIGINT, \
         agent_profile_version: 1::BIGINT, skill_bundles_pinned: '[]', skills_lock_sha256: '00', \
         agent_config_snapshot_s3_key: 'organizations/{organization_id}/manifests/{run_id}/agent_config.json', \
         agent_config_sha256: '00', required_isolation_tier: 'userspace_kernel', \
         selected_sandbox_runtime: 'gvisor', sandbox_attestation_status: 'operator_managed', \
         effective_sandbox_policy_s3_key: 'organizations/{organization_id}/manifests/{run_id}/sandbox_policy.yaml', \
         sandbox_policy_sha256: '00', workspace_repositories: '[]', \
         sandbox_image_digest: 'sha256:0000', memory_references: '[]', secret_ids_bound: '[]', \
         secret_names_bound: ['GIT_PAT'], \
         prompt_bundle_s3_key: 'organizations/{organization_id}/manifests/{run_id}/prompt.json', \
         prompt_bundle_sha256: '00', prompt_bundle_size_bytes: 1::BIGINT }}; {approval_record}"
    ))
    .await?;

    let dek = generate_subject_dek().map_err(|error| test_error(format!("DEK: {error}")))?;
    let wrapped = wrap_subject_dek(&KEK, organization_id, organization_member_id, 1, &dek)
        .map_err(|error| test_error(format!("wrap DEK: {error}")))?;
    pg.execute(
        "INSERT INTO subject_s3_keys \
         (organization_id, organization_member_id, dek_encrypted, key_version, is_destroyed) \
         VALUES ($1, $2, $3, 1, false)",
        &[&organization_id, &organization_member_id, &wrapped],
    )
    .await?;

    pg.execute(
        &format!(
            "INSERT INTO run_queue \
             (run_id, organization_id, project_id, task_id, agent_id, \
              triggered_by_organization_member_id, required_scope, agent_runtime_kind, \
              required_isolation_tier, require_attested_sandbox, allowed_sandbox_runtimes, \
              priority, status, queue_version_tx_id, attempt, resume_count, max_attempts, fencing_token) \
             VALUES ('{run_id}'::UUID, '{organization_id}'::UUID, '{project_id}'::UUID, \
                     '{task_id}'::UUID, '{agent_id}'::UUID, '{organization_member_id}'::UUID, \
                     'shared_organization', 'mock_deterministic', 'userspace_kernel', false, \
                     ARRAY['gvisor']::TEXT[], 20, 'leased', 1::BIGINT, 0, 0, 3, 1::BIGINT)"
        ),
        &[],
    )
    .await?;
    pg.execute(
        &format!(
            "INSERT INTO run_leases \
             (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, \
              lease_expires_at, cancel_requested, heartbeat_at) \
             VALUES ('{run_id}'::UUID, '{organization_id}'::UUID, '{node_a}'::UUID, \
                     'gvisor', 1::BIGINT, now() + interval '25 seconds', false, now())"
        ),
        &[],
    )
    .await?;

    Ok(TestContext {
        pg,
        xtdb,
        organization_id,
        organization_member_id,
        project_id,
        task_id,
        run_id,
        node_a,
        node_b,
        approval_id,
    })
}

fn synthetic_snapshot(session_id: &str, node: &str, turns: u32) -> SessionSnapshot {
    let mut snapshot = SessionSnapshot::default();
    snapshot.workspace_files.insert(
        "repository/src/main.txt".to_string(),
        format!("main file for session {session_id} on {node}\n").into_bytes(),
    );
    let mut transcript = String::new();
    for turn in 1..=turns {
        snapshot.workspace_files.insert(
            format!("agent/turn-{turn}.txt"),
            format!("session={session_id} node={node} turn={turn}\n").into_bytes(),
        );
        transcript.push_str(&format!(
            "{{\"turn\":{turn},\"node\":\"{node}\",\"text\":\"agent work\"}}\n"
        ));
    }
    snapshot
        .session_files
        .insert("transcript.jsonl".to_string(), transcript.into_bytes());
    snapshot.session_files.insert(
        "acp_state.json".to_string(),
        json!({"session_id": session_id, "node": node, "last_turn": turns})
            .to_string()
            .into_bytes(),
    );
    snapshot
}

struct StaticSandbox {
    snapshot: SessionSnapshot,
    stopped: bool,
}

impl StaticSandbox {
    fn new(snapshot: SessionSnapshot) -> Self {
        Self {
            snapshot,
            stopped: false,
        }
    }
}

impl SandboxSession for StaticSandbox {
    async fn quiesce_and_export(&mut self) -> Result<SessionSnapshot, SandboxError> {
        Ok(self.snapshot.clone())
    }

    async fn restore_and_resume(
        &mut self,
        snapshot: &SessionSnapshot,
        target_node: &str,
    ) -> Result<ResumeReport, SandboxError> {
        Ok(ResumeReport {
            session_id: "static".to_string(),
            turns_before: snapshot.workspace_files.len() as u32,
            turns_after: snapshot.workspace_files.len() as u32 + 1,
            node: target_node.to_string(),
        })
    }

    async fn export_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError> {
        Ok(self.snapshot.clone())
    }

    async fn stop(&mut self) -> Result<(), SandboxError> {
        self.stopped = true;
        Ok(())
    }
}

async fn xtdb_run_state(xtdb: &XtdbClient, run_id: Uuid) -> Result<(String, i64), TestError> {
    let sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token \
         FROM runs WHERE _id = UUID '{run_id}'"
    );
    let rows = xtdb.query(&sql, &[]).await?;
    let row = rows
        .first()
        .ok_or_else(|| test_error("runs row is missing in XTDB"))?;
    Ok((row.try_get("status")?, row.try_get("fencing_token")?))
}

struct PgQueueState {
    status: String,
    fencing_token: i64,
    attempt: i32,
    resume_count: i32,
    has_human_wait: bool,
}

async fn pg_queue_state(pg: &Client, run_id: Uuid) -> Result<PgQueueState, TestError> {
    let row = pg
        .query_one(
            "SELECT status, fencing_token, attempt, resume_count, \
                    (human_wait_expires_at IS NOT NULL) AS has_human_wait \
             FROM run_queue WHERE run_id = $1",
            &[&run_id],
        )
        .await?;
    Ok(PgQueueState {
        status: row.try_get("status")?,
        fencing_token: row.try_get("fencing_token")?,
        attempt: row.try_get("attempt")?,
        resume_count: row.try_get("resume_count")?,
        has_human_wait: row.try_get("has_human_wait")?,
    })
}

async fn pg_lease_count(pg: &Client, run_id: Uuid) -> Result<i64, TestError> {
    let row = pg
        .query_one(
            "SELECT count(*)::BIGINT AS leases FROM run_leases WHERE run_id = $1",
            &[&run_id],
        )
        .await?;
    Ok(row.try_get("leases")?)
}

async fn pg_snapshot_references(
    pg: &Client,
    organization_id: Uuid,
) -> Result<Vec<(String, bool)>, TestError> {
    let rows = pg
        .query(
            "SELECT state, (pinned_until IS NOT NULL) AS pinned FROM s3_blob_references \
             WHERE organization_id = $1 AND entity_type = $2 ORDER BY s3_key",
            &[&organization_id, &WORKSPACE_SNAPSHOT_ENTITY_TYPE],
        )
        .await?;
    let mut references = Vec::new();
    for row in rows {
        references.push((row.try_get("state")?, row.try_get("pinned")?));
    }
    Ok(references)
}

async fn xtdb_transition_count(xtdb: &XtdbClient, run_id: Uuid) -> Result<i64, TestError> {
    let sql = format!(
        "SELECT count(*)::BIGINT AS transitions FROM run_transitions WHERE run_id = UUID '{run_id}'"
    );
    let rows = xtdb.query(&sql, &[]).await?;
    let row = rows
        .first()
        .ok_or_else(|| test_error("run_transitions count row is missing"))?;
    Ok(row.try_get("transitions")?)
}

struct MainPauseObserver<'a> {
    pg: &'a Client,
    xtdb: &'a XtdbClient,
    run_id: Uuid,
    organization_id: Uuid,
    log: Arc<Mutex<Vec<String>>>,
}

impl PauseObserver for MainPauseObserver<'_> {
    async fn observe(&self, step: PauseStep, details: &PauseStepDetails<'_>) -> Result<(), String> {
        let leases = pg_lease_count(self.pg, self.run_id)
            .await
            .map_err(|error| error.to_string())?;
        let references = pg_snapshot_references(self.pg, self.organization_id)
            .await
            .map_err(|error| error.to_string())?;
        let queue = pg_queue_state(self.pg, self.run_id)
            .await
            .map_err(|error| error.to_string())?;
        let (run_status, run_token) = xtdb_run_state(self.xtdb, self.run_id)
            .await
            .map_err(|error| error.to_string())?;
        let mut record = format!(
            "{step:?}: leases={leases} references={references:?} queue_status={} queue_token={} run_status={run_status} run_token={run_token}",
            queue.status, queue.fencing_token
        );
        let check = |condition: bool, message: &str| -> Result<(), String> {
            if condition {
                Ok(())
            } else {
                Err(format!("{message}: {record}"))
            }
        };
        match step {
            PauseStep::SandboxQuiesced => {
                check(
                    leases == 1
                        && references.is_empty()
                        && queue.status == "leased"
                        && queue.fencing_token == 1
                        && run_status == "running"
                        && run_token == 1,
                    "lease/reference state changed before snapshot upload",
                )?;
            }
            PauseStep::SnapshotUploaded => {
                check(
                    leases == 1
                        && references.is_empty()
                        && run_status == "running"
                        && run_token == 1,
                    "snapshot uploaded before pending reference registration",
                )?;
            }
            PauseStep::ReferenceRegisteredPending => {
                check(
                    leases == 1
                        && references == vec![(String::from("pending"), false)]
                        && queue.status == "leased"
                        && queue.fencing_token == 1
                        && run_status == "running"
                        && run_token == 1,
                    "pending reference must precede PauseRunForHuman",
                )?;
            }
            PauseStep::XtDbPauseCommitted => {
                check(
                    details.outcome == Some(PauseOutcome::WaitingHuman)
                        && details.new_fencing_token == Some(2)
                        && details.s3_key.ends_with(".tar.enc"),
                    "unexpected pause commit details",
                )?;
                check(
                    leases == 1
                        && references == vec![(String::from("pending"), false)]
                        && queue.status == "leased"
                        && queue.fencing_token == 1
                        && run_status == "waiting_human"
                        && run_token == 2,
                    "XTDB commit happened without early lease release or pin",
                )?;
            }
            PauseStep::SnapshotPinned => {
                check(
                    leases == 1
                        && references == vec![(String::from("pinned"), true)]
                        && queue.status == "leased"
                        && queue.fencing_token == 1,
                    "snapshot pin must precede lease release",
                )?;
            }
            PauseStep::LeaseReleased => {
                check(
                    leases == 0
                        && references == vec![(String::from("pinned"), true)]
                        && queue.status == "paused_waiting_human"
                        && queue.fencing_token == 2
                        && queue.has_human_wait
                        && queue.resume_count == 0
                        && queue.attempt == 0
                        && run_status == "waiting_human"
                        && run_token == 2,
                    "lease release must follow snapshot pin and carry the new fence",
                )?;
            }
        }
        record.push_str(&format!(" outcome={:?}", details.outcome));
        if let Ok(mut log) = self.log.lock() {
            log.push(record);
        }
        Ok(())
    }
}

struct FailAtStep {
    fail_step: PauseStep,
}

impl PauseObserver for FailAtStep {
    async fn observe(
        &self,
        step: PauseStep,
        _details: &PauseStepDetails<'_>,
    ) -> Result<(), String> {
        if step == self.fail_step {
            return Err(format!("injected failure at {step:?}"));
        }
        Ok(())
    }
}

fn pause_request(context: &TestContext, node_id: Uuid, fencing_token: i64) -> PauseRequest {
    PauseRequest {
        organization_id: context.organization_id,
        organization_member_id: context.organization_member_id,
        run_id: context.run_id,
        project_id: context.project_id,
        task_id: context.task_id,
        node_id,
        fencing_token,
        transition_id: Uuid::now_v7(),
        limits: SnapshotLimits::new(16, 8),
        retention_days: 90,
        human_wait_timeout_sec: 86_400.0,
    }
}

#[tokio::test]
async fn pause_resume_on_second_node_without_orphaned_snapshot_or_early_lease_release() -> TestResult
{
    let context = setup_context("pending").await?;
    let s3 = data_s3()?;
    let work_dir = work_root()?;
    let runsc = work_dir.join("gvisor").join("runsc");
    let rootfs = work_dir.join("rootfs");
    let sandboxes_dir = work_dir.join("sandboxes");
    let (uid, gid) = current_uid_gid().map_err(|error| test_error(error.to_string()))?;
    let session_id = format!("session-{}", Uuid::now_v7());
    let container_a = format!("a-{}", short_id());
    let mut sandbox_a = GvisorGuestSandbox::start(&GvisorStartSpec {
        runsc: runsc.clone(),
        rootfs: rootfs.clone(),
        work_root: sandboxes_dir.clone(),
        container_id: container_a.clone(),
        role: GuestRole::Agent,
        node_label: "node-a".to_string(),
        session_id: session_id.clone(),
        initial_turns: 3,
        uid,
        gid,
    })
    .await
    .map_err(|error| test_error(error.to_string()))?;
    println!("xf8: sandbox_a ready: {}", sandbox_a.ready_line());

    verify_active_worker_lease(
        &context.xtdb,
        &context.pg,
        context.organization_id,
        context.run_id,
        context.node_a,
        1,
    )
    .await?;

    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let observer_log = Arc::new(Mutex::new(Vec::new()));
    let observer = MainPauseObserver {
        pg: &context.pg,
        xtdb: &context.xtdb,
        run_id: context.run_id,
        organization_id: context.organization_id,
        log: Arc::clone(&observer_log),
    };
    let request = pause_request(&context, context.node_a, 1);
    let transition_id = request.transition_id;
    let pause = coordinator
        .pause_run(&mut sandbox_a, &request, &observer)
        .await?;
    println!(
        "xf8: pause committed outcome={:?} token={} s3_key={} sha256={} size={} workspace_bytes={} session_bytes={}",
        pause.outcome,
        pause.new_fencing_token,
        pause.s3_key,
        pause.sha256_hex,
        pause.size_bytes,
        pause.workspace_bytes,
        pause.session_bytes
    );
    assert_eq!(pause.outcome, PauseOutcome::WaitingHuman);
    assert_eq!(pause.new_fencing_token, 2);
    assert!(pause.workspace_bytes > 0);
    assert!(pause.session_bytes > 0);
    assert_eq!(
        sandbox_a.ready_line(),
        format!("READY role=agent session_id={session_id} turns=3 node=node-a")
    );
    let steps: Vec<String> = observer_log
        .lock()
        .map_err(|_| test_error("observer log poisoned"))?
        .clone();
    println!("xf8: pause_order_steps={} steps={steps:?}", steps.len());
    assert_eq!(steps.len(), 6);

    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("waiting_human", 2));
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 0);
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "paused_waiting_human");
    assert_eq!(queue.fencing_token, 2);
    assert!(queue.has_human_wait);
    assert_eq!(queue.resume_count, 0);
    assert_eq!(queue.attempt, 0);
    let references = pg_snapshot_references(&context.pg, context.organization_id).await?;
    assert_eq!(references, vec![(String::from("pinned"), true)]);

    let object = s3.get_object(&pause.s3_key).await?;
    assert_eq!(object.body.len() as i64, pause.size_bytes);
    assert_eq!(sha256_hex(&object.body), pause.sha256_hex);
    let raw_text = String::from_utf8_lossy(&object.body);
    assert!(!raw_text.contains("turn-1.txt"));
    assert!(!raw_text.contains(&session_id));
    let keys = s3
        .list_objects(&format!(
            "organizations/{}/runs/{}/workspace-snapshots/",
            context.organization_id, context.run_id
        ))
        .await?
        .keys;
    assert_eq!(keys, vec![pause.s3_key.clone()]);
    assert_eq!(
        pause.s3_key,
        format!(
            "organizations/{}/runs/{}/workspace-snapshots/{}-{}.tar.enc",
            context.organization_id, request.run_id, request.fencing_token, transition_id
        )
    );
    println!(
        "xf8: snapshot_encrypted=true plaintext_absent=true object_count={} references={references:?}",
        keys.len()
    );

    let replay_request = PauseXtDbRequest {
        organization_id: context.organization_id,
        run_id: context.run_id,
        task_id: context.task_id,
        transition_id,
        fencing_token: 1,
        snapshot: SnapshotPointer {
            s3_key: pause.s3_key.clone(),
            sha256_hex: pause.sha256_hex.clone(),
            size_bytes: pause.size_bytes,
        },
        actor_organization_member_id: context.organization_member_id,
    };
    let replay = pause_run_for_human_xtdb(&context.xtdb, &replay_request).await?;
    assert!(replay.replay);
    assert_eq!(replay.outcome, PauseOutcome::WaitingHuman);
    assert_eq!(replay.new_fencing_token, 2);
    assert_eq!(
        xtdb_transition_count(&context.xtdb, context.run_id).await?,
        1
    );
    println!("xf8: pause_replay idempotent=true transition_rows=1");

    assert!(
        verify_active_worker_lease(
            &context.xtdb,
            &context.pg,
            context.organization_id,
            context.run_id,
            context.node_a,
            1,
        )
        .await
        .is_err(),
        "old node lease must be rejected after pause"
    );
    assert!(
        prepare_run_context(
            &context.xtdb,
            &context.pg,
            context.organization_id,
            context.run_id,
            context.node_a,
            1,
        )
        .await
        .is_err(),
        "stale worker PrepareRunContext must be rejected"
    );
    println!("xf8: stale_worker_rejected=true old_token=1");

    let resume = decide_approval_approve(
        &context.xtdb,
        &context.pg,
        &ApprovalDecisionRequest {
            organization_id: context.organization_id,
            run_id: context.run_id,
            approval_id: context.approval_id,
            actor_organization_member_id: context.organization_member_id,
            transition_id: Uuid::now_v7(),
        },
    )
    .await?;
    assert_eq!(resume.new_fencing_token, 3);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("queued", 3));
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "ready");
    assert_eq!(queue.fencing_token, 3);
    assert_eq!(queue.resume_count, 1);
    assert_eq!(queue.attempt, 0);
    assert!(!queue.has_human_wait);
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 0);
    println!(
        "xf8: approval_resumed token={} queue_status={} resume_count={} attempt={}",
        resume.new_fencing_token, queue.status, queue.resume_count, queue.attempt
    );

    let claim = claim_run(
        &context.xtdb,
        &context.pg,
        &ClaimRunRequest {
            organization_id: context.organization_id,
            run_id: context.run_id,
            node_id: context.node_b,
            selected_sandbox_runtime: "gvisor".to_string(),
            claim_id: Uuid::now_v7(),
            actor_organization_member_id: context.organization_member_id,
        },
    )
    .await?;
    assert_eq!(claim.previous_fencing_token, 3);
    assert_eq!(claim.fencing_token, 4);
    assert_eq!(claim.attempt, 0);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("leased", 4));
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "leased");
    assert_eq!(queue.fencing_token, 4);
    assert_eq!(queue.attempt, 0);
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 1);
    verify_active_worker_lease(
        &context.xtdb,
        &context.pg,
        context.organization_id,
        context.run_id,
        context.node_b,
        4,
    )
    .await?;
    println!(
        "xf8: claimed_on_node_b token={} attempt=0",
        claim.fencing_token
    );

    let run_context = prepare_run_context(
        &context.xtdb,
        &context.pg,
        context.organization_id,
        context.run_id,
        context.node_b,
        claim.fencing_token,
    )
    .await?;
    assert!(run_context.node_reassigned);
    assert_eq!(run_context.manifest_assigned_node_id, context.node_a);
    assert_eq!(run_context.current_node_id, context.node_b);
    assert_eq!(run_context.manifest_selected_sandbox_runtime, "gvisor");
    assert_eq!(run_context.attempt, 0);
    assert_eq!(run_context.resume_count, 1);
    let snapshot_pointer = run_context
        .snapshot
        .clone()
        .ok_or_else(|| test_error("PrepareRunContext lost the pause snapshot pointer"))?;
    assert_eq!(snapshot_pointer.s3_key, pause.s3_key);
    let event_id = run_context
        .context_manifest_event_id
        .ok_or_else(|| test_error("run_node_reassigned event was not recorded"))?;
    let event_sql = format!(
        "SELECT CAST(event_kind AS VARCHAR) AS event_kind, CAST(payload AS VARCHAR) AS payload \
         FROM context_manifest_events WHERE _id = UUID '{event_id}'"
    );
    let event_rows = context.xtdb.query(&event_sql, &[]).await?;
    let event_row = event_rows
        .first()
        .ok_or_else(|| test_error("context_manifest_events row is missing"))?;
    let event_kind: String = event_row.try_get("event_kind")?;
    let payload: String = event_row.try_get("payload")?;
    assert_eq!(event_kind, "run_node_reassigned");
    assert!(payload.contains(&context.node_a.to_string()));
    assert!(payload.contains(&context.node_b.to_string()));
    println!(
        "xf8: prepare_run_context run_node_reassigned=true event_id={event_id} attempt={} resume_count={}",
        run_context.attempt, run_context.resume_count
    );

    let container_b = format!("b-{}", short_id());
    let mut sandbox_b = GvisorGuestSandbox::start(&GvisorStartSpec {
        runsc: runsc.clone(),
        rootfs: rootfs.clone(),
        work_root: sandboxes_dir.clone(),
        container_id: container_b.clone(),
        role: GuestRole::Restore,
        node_label: "node-b".to_string(),
        session_id: session_id.clone(),
        initial_turns: 0,
        uid,
        gid,
    })
    .await
    .map_err(|error| test_error(error.to_string()))?;
    println!("xf8: sandbox_b ready: {}", sandbox_b.ready_line());
    let restored = coordinator
        .resume_run(
            &mut sandbox_b,
            &RestoreRequest {
                organization_id: context.organization_id,
                organization_member_id: context.organization_member_id,
                run_id: context.run_id,
                pointer: snapshot_pointer,
                limits: SnapshotLimits::new(16, 8),
                target_node_label: "node-b".to_string(),
            },
        )
        .await?;
    assert_eq!(restored.session.session_id, session_id);
    assert_eq!(restored.session.turns_before, 3);
    assert_eq!(restored.session.turns_after, 4);
    assert_eq!(restored.session.node, "node-b");
    let transcript = restored
        .final_snapshot
        .transcript()
        .ok_or_else(|| test_error("restored transcript is missing"))?;
    assert!(transcript.contains("\"turn\":4"));
    assert!(transcript.contains("\"node\":\"node-b\""));
    let acp_state = restored
        .final_snapshot
        .acp_state()
        .ok_or_else(|| test_error("restored ACP state is missing"))?;
    let acp_value: serde_json::Value = serde_json::from_str(acp_state)?;
    assert_eq!(acp_value["session_id"], session_id);
    assert_eq!(acp_value["node"], "node-b");
    assert_eq!(acp_value["last_turn"], 4);
    for (path, bytes) in &restored.restored_snapshot.workspace_files {
        assert_eq!(
            restored.final_snapshot.workspace_files.get(path),
            Some(bytes),
            "restored workspace file {path} changed"
        );
    }
    let resumed_marker = restored
        .final_snapshot
        .workspace_files
        .get("resumed-by-node-b.txt")
        .ok_or_else(|| test_error("semantic restart marker file is missing"))?;
    assert!(String::from_utf8_lossy(resumed_marker).contains("at turn 4"));
    println!(
        "xf8: resume_on_node_b session_id={} turns={}->{} node={} workspace_files={} transcript_turns=4",
        restored.session.session_id,
        restored.session.turns_before,
        restored.session.turns_after,
        restored.session.node,
        restored.final_snapshot.workspace_files.len()
    );

    assert_eq!(
        pg_snapshot_references(&context.pg, context.organization_id).await?,
        vec![(String::from("pinned"), true)]
    );
    let keys = s3
        .list_objects(&format!(
            "organizations/{}/runs/{}/workspace-snapshots/",
            context.organization_id, context.run_id
        ))
        .await?
        .keys;
    assert_eq!(keys, vec![pause.s3_key.clone()]);
    assert_eq!(
        pause.s3_key,
        format!(
            "organizations/{}/runs/{}/workspace-snapshots/{}-{}.tar.enc",
            context.organization_id, request.run_id, request.fencing_token, transition_id
        )
    );
    println!(
        "xf8: no_orphaned_snapshots=true pinned_references=1 objects=1 old_sandbox_stopped=true"
    );
    Ok(())
}

#[tokio::test]
async fn pause_failure_before_xtdb_commit_keeps_lease_and_compensates_snapshot() -> TestResult {
    let context = setup_context("pending").await?;
    let s3 = data_s3()?;
    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let snapshot = synthetic_snapshot("session-fail", "node-a", 2);

    // Wrong fencing token: PauseRunForHuman's ASSERT rejects before commit.
    let mut sandbox = StaticSandbox::new(snapshot.clone());
    let request = pause_request(&context, context.node_a, 0);
    let error = coordinator
        .pause_run(&mut sandbox, &request, &NoopObserver)
        .await
        .err()
        .ok_or_else(|| test_error("stale token pause unexpectedly succeeded"))?;
    assert!(!error.xtdb_committed);
    assert!(
        !sandbox.stopped,
        "sandbox must not stop on pre-commit failure"
    );
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 1);
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "leased");
    assert_eq!(queue.fencing_token, 1);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("running", 1));
    assert!(
        pg_snapshot_references(&context.pg, context.organization_id)
            .await?
            .is_empty()
    );
    let keys = s3
        .list_objects(&format!(
            "organizations/{}/runs/{}/workspace-snapshots/",
            context.organization_id, context.run_id
        ))
        .await?
        .keys;
    assert!(
        keys.is_empty(),
        "failed pause left orphaned objects: {keys:?}"
    );
    println!(
        "xf8: pre_commit_failure xtdb_committed=false compensated_references=0 objects=0 lease_present=true run_status={run_status} token={run_token}"
    );

    // Oversized workspace snapshot is rejected before any upload/reference/pause.
    let mut oversize = SessionSnapshot::default();
    oversize
        .workspace_files
        .insert("big.bin".to_string(), vec![1_u8; 2 * 1024 * 1024]);
    let mut sandbox = StaticSandbox::new(oversize);
    let mut tight = pause_request(&context, context.node_a, 1);
    tight.limits = SnapshotLimits::new(1, 8);
    let error = coordinator
        .pause_run(&mut sandbox, &tight, &NoopObserver)
        .await
        .err()
        .ok_or_else(|| test_error("oversized snapshot unexpectedly succeeded"))?;
    assert!(!error.xtdb_committed);
    assert!(error.message.contains("workspace size"));
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 1);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("running", 1));
    assert!(
        pg_snapshot_references(&context.pg, context.organization_id)
            .await?
            .is_empty()
    );
    println!("xf8: oversize_snapshot_rejected=true lease_present=true references=0");
    Ok(())
}

#[tokio::test]
async fn observer_failures_before_xtdb_commit_compensate_snapshot_and_keep_lease() -> TestResult {
    let context = setup_context("pending").await?;
    let s3 = data_s3()?;
    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let snapshot = synthetic_snapshot("session-observer-fail", "node-a", 2);

    for fail_step in [
        PauseStep::SnapshotUploaded,
        PauseStep::ReferenceRegisteredPending,
    ] {
        let mut sandbox = StaticSandbox::new(snapshot.clone());
        let request = pause_request(&context, context.node_a, 1);
        let observer = FailAtStep { fail_step };
        let error = coordinator
            .pause_run(&mut sandbox, &request, &observer)
            .await
            .err()
            .ok_or_else(|| {
                test_error(format!(
                    "injected {fail_step:?} observer failure unexpectedly succeeded"
                ))
            })?;
        assert!(!error.xtdb_committed);
        assert!(
            !sandbox.stopped,
            "sandbox must not stop on pre-commit failure"
        );
        assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 1);
        let queue = pg_queue_state(&context.pg, context.run_id).await?;
        assert_eq!(queue.status, "leased");
        assert_eq!(queue.fencing_token, 1);
        let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
        assert_eq!((run_status.as_str(), run_token), ("running", 1));
        assert!(
            pg_snapshot_references(&context.pg, context.organization_id)
                .await?
                .is_empty()
        );
        let keys = s3
            .list_objects(&format!(
                "organizations/{}/runs/{}/workspace-snapshots/",
                context.organization_id, context.run_id
            ))
            .await?
            .keys;
        assert!(
            keys.is_empty(),
            "failed pause at {fail_step:?} left orphaned objects: {keys:?}"
        );
        println!(
            "xf8: observer_pre_commit_failure step={fail_step:?} xtdb_committed=false compensated_references=0 objects=0 lease_present=true run_status={run_status} token={run_token}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn projector_fallback_pins_snapshot_and_keeps_lease_on_after_commit_failure() -> TestResult {
    let context = setup_context("pending").await?;
    let s3 = data_s3()?;
    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let mut sandbox = StaticSandbox::new(synthetic_snapshot("session-fallback", "node-a", 2));
    let request = pause_request(&context, context.node_a, 1);
    let s3_key_prefix = format!(
        "organizations/{}/runs/{}/workspace-snapshots/",
        context.organization_id, context.run_id
    );
    let fail = FailAtStep {
        fail_step: PauseStep::XtDbPauseCommitted,
    };
    let error = coordinator
        .pause_run(&mut sandbox, &request, &fail)
        .await
        .err()
        .ok_or_else(|| test_error("injected post-commit failure did not fire"))?;
    assert!(error.xtdb_committed);
    assert_eq!(error.outcome, Some(PauseOutcome::WaitingHuman));
    assert_eq!(error.new_fencing_token, Some(2));
    let tx_id = error
        .xtdb_tx_id
        .ok_or_else(|| test_error("post-commit error lost xtdb tx id"))?;
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("waiting_human", 2));
    let references = pg_snapshot_references(&context.pg, context.organization_id).await?;
    assert_eq!(references, vec![(String::from("pending"), false)]);
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 1);
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "leased");
    assert_eq!(queue.fencing_token, 1);
    let keys = s3.list_objects(&s3_key_prefix).await?.keys;
    assert_eq!(keys.len(), 1);
    println!(
        "xf8: after_commit_failure xtdb_committed=true run_token=2 snapshot_state=pending lease_present=true queue_status={} objects=1",
        queue.status
    );

    let applied = projector_apply_pause_fallback(
        &context.xtdb,
        &context.pg,
        &ProjectorPauseApplyRequest {
            organization_id: context.organization_id,
            run_id: context.run_id,
            entity_type: WORKSPACE_SNAPSHOT_ENTITY_TYPE.to_string(),
            retention_days: 90,
            queue_tx_id: Some(tx_id),
            human_wait_timeout_sec: 86_400.0,
        },
    )
    .await?;
    assert_eq!(applied.outcome, PauseOutcome::WaitingHuman);
    assert_eq!(applied.new_fencing_token, 2);
    assert_eq!(applied.pinned_rows, 1);
    assert_eq!(applied.lease_release.updated_queue_rows, 1);
    assert_eq!(applied.lease_release.deleted_lease_rows, 1);
    assert_eq!(
        pg_snapshot_references(&context.pg, context.organization_id).await?,
        vec![(String::from("pinned"), true)]
    );
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 0);
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "paused_waiting_human");
    assert_eq!(queue.fencing_token, 2);
    assert!(queue.has_human_wait);

    let replay = projector_apply_pause_fallback(
        &context.xtdb,
        &context.pg,
        &ProjectorPauseApplyRequest {
            organization_id: context.organization_id,
            run_id: context.run_id,
            entity_type: WORKSPACE_SNAPSHOT_ENTITY_TYPE.to_string(),
            retention_days: 90,
            queue_tx_id: Some(tx_id),
            human_wait_timeout_sec: 86_400.0,
        },
    )
    .await?;
    assert_eq!(replay.pinned_rows, 0);
    assert_eq!(
        pg_snapshot_references(&context.pg, context.organization_id).await?,
        vec![(String::from("pinned"), true)]
    );
    println!(
        "xf8: projector_fallback pinned_snapshot=true lease_released=true idempotent_replay=true queue_status={}",
        queue.status
    );
    Ok(())
}

#[tokio::test]
async fn preapproved_pause_lost_wakeup_queues_without_waiting() -> TestResult {
    let context = setup_context("approved").await?;
    let s3 = data_s3()?;
    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let mut sandbox = StaticSandbox::new(synthetic_snapshot("session-lost", "node-a", 2));
    let request = pause_request(&context, context.node_a, 1);
    let result = coordinator
        .pause_run(&mut sandbox, &request, &NoopObserver)
        .await?;
    assert_eq!(result.outcome, PauseOutcome::QueuedLostWakeup);
    assert_eq!(result.new_fencing_token, 2);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("queued", 2));
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "ready");
    assert_eq!(queue.fencing_token, 2);
    assert_eq!(queue.resume_count, 1);
    assert_eq!(queue.attempt, 0);
    assert!(!queue.has_human_wait);
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 0);
    assert_eq!(
        pg_snapshot_references(&context.pg, context.organization_id).await?,
        vec![(String::from("pinned"), true)]
    );
    let transition_sql = format!(
        "SELECT CAST(to_status AS VARCHAR) AS to_status FROM run_transitions WHERE run_id = UUID '{}'",
        context.run_id
    );
    let transition_rows = context.xtdb.query(&transition_sql, &[]).await?;
    let to_status: String = transition_rows
        .first()
        .ok_or_else(|| test_error("lost-wakeup transition row is missing"))?
        .try_get("to_status")?;
    assert_eq!(to_status, "queued");
    println!(
        "xf8: lost_wakeup outcome=queued queue_status=ready resume_count=1 attempt=0 lease_present=false snapshot_pinned=true"
    );
    Ok(())
}

#[tokio::test]
async fn rejected_approval_pause_fails_run_and_releases_lease() -> TestResult {
    let context = setup_context("rejected").await?;
    let s3 = data_s3()?;
    let coordinator = PauseCoordinator::new(&s3, &context.pg, &context.xtdb, &KEK);
    let mut sandbox = StaticSandbox::new(synthetic_snapshot("session-rejected", "node-a", 2));
    let request = pause_request(&context, context.node_a, 1);
    let result = coordinator
        .pause_run(&mut sandbox, &request, &NoopObserver)
        .await?;
    assert_eq!(result.outcome, PauseOutcome::Failed);
    assert_eq!(result.new_fencing_token, 2);
    let (run_status, run_token) = xtdb_run_state(&context.xtdb, context.run_id).await?;
    assert_eq!((run_status.as_str(), run_token), ("failed", 2));
    let task_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status FROM tasks WHERE _id = UUID '{}'",
        context.task_id
    );
    let task_rows = context.xtdb.query(&task_sql, &[]).await?;
    let task_status: String = task_rows
        .first()
        .ok_or_else(|| test_error("task row is missing after rejected pause"))?
        .try_get("status")?;
    assert_eq!(task_status, "failed");
    let queue = pg_queue_state(&context.pg, context.run_id).await?;
    assert_eq!(queue.status, "completed");
    assert_eq!(queue.fencing_token, 2);
    assert_eq!(queue.resume_count, 0);
    assert_eq!(queue.attempt, 0);
    assert!(!queue.has_human_wait);
    assert_eq!(pg_lease_count(&context.pg, context.run_id).await?, 0);
    assert_eq!(
        pg_snapshot_references(&context.pg, context.organization_id).await?,
        vec![(String::from("pinned"), true)]
    );
    println!(
        "xf8: rejected_approval outcome=failed task_status=failed queue_status=completed lease_present=false snapshot_pinned=true"
    );
    Ok(())
}
