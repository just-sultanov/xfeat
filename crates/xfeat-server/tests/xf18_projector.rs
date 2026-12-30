//! XF-18 integration tests: Projector watermarks/DLQ/ERASE/SAVEPOINT retries,
//! Reconciler replay/window/daily checks, stale-read gate and SIGKILL leader
//! failover with measured latency and projection/export recovery.
//!
//! Run with `mise run spike:xf18:test` against the pinned PostgreSQL 19,
//! XTDB 2.2.1, Kafka 4.4.0 and SeaweedFS 4.59 images.

use std::error::Error;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgConnection, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{PgPools, PgPoolsConfig, TenantPrincipal, TenantSigner, TenantTx};
use xfeat_server::{
    AuditKeyRing, BackgroundRuntime, DEFAULT_STALE_READ_TIMEOUT, DomainEventRecord, HandlerError,
    HandlerFuture, HandlerOutcome, HandlerRegistry, LeaderLeaseController, Metrics,
    ProjectionHandler, Projector, ProjectorConfig, Reconciler, ReconcilerConfig, StaleReadOutcome,
    WatermarkGate, WormAuditExporter, verify_exported_chain, verify_leader_epoch,
};
use xfeat_store::{S3Client, S3Config};
use xfeat_xtdb::{
    KafkaClusterSettings, XtdbClient, XtdbClusterConfig, XtdbClusterConnection, XtdbTenantRouter,
    organization_database_name,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf18-k1";
const KEY: [u8; 32] = [0x77; 32];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_u16(name: &str, default: u16) -> u16 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn signer() -> Arc<TenantSigner> {
    Arc::new(TenantSigner::new(KEY_ID, KEY))
}

fn parse_organization(uuid: Uuid) -> TestResult<OrganizationId> {
    OrganizationId::from_uuid(uuid).map_err(|error| test_error(error.to_string()))
}

fn parse_user(uuid: Uuid) -> TestResult<UserId> {
    UserId::from_uuid(uuid).map_err(|error| test_error(error.to_string()))
}

fn router_config(kafka_port: u16) -> TestResult<XtdbTenantRouter> {
    let config = XtdbClusterConfig::shared_kafka(
        "xf18-shared",
        XtdbClusterConnection::new("127.0.0.1", kafka_port, "xtdb"),
        KafkaClusterSettings {
            cluster_alias: "kafkaCluster".to_string(),
            remote_alias: "s3Remote".to_string(),
            bucket: "xfeat-xtdb".to_string(),
            endpoint: "http://seaweedfs:8333".to_string(),
            region: "us-east-1".to_string(),
            path_style_access_enabled: true,
            auto_create_topic: true,
            preflight_s3_endpoint: Some(env_or("XFEAT_XF18_S3_DATA_URL", "http://127.0.0.1:38433")),
            preflight_kafka_bootstrap_servers: Some(env_or(
                "XFEAT_XF18_KAFKA_BOOTSTRAP_SERVERS",
                "127.0.0.1:39492",
            )),
        },
        100,
    );
    XtdbTenantRouter::new(vec![config]).map_err(|error| test_error(error.to_string()))
}

fn schema_initialization_sql() -> Vec<String> {
    vec![
        "CREATE TABLE projects (_id, organization_id, owner_team_id, slug, display_name, \
         status, require_attested_sandbox, sandbox_policy);"
            .to_string(),
        "CREATE TABLE tasks (_id, organization_id, project_id, parent_task_id, title, \
         description, status, priority, assigned_agent_id, node_selector, \
         retry_on_agent_error, created_by_organization_member_id, version);"
            .to_string(),
        "CREATE TABLE runs (_id, organization_id, project_id, task_id, agent_id, \
         triggered_by_organization_member_id, assigned_node_id, selected_sandbox_runtime, \
         effective_node_selector, execution_mode, source_erased, status, fencing_token, \
         snapshot_system_time, snapshot_valid_time, context_manifest_id, \
         pty_recording_s3_key, workspace_snapshot_s3_key, exit_code, error_summary);"
            .to_string(),
        "CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, \
         event_type, actor_type, actor_id, payload, event_batch_id);"
            .to_string(),
        "CREATE TABLE context_manifests (_id, organization_id, run_id, \
         agent_config_snapshot_s3_key, effective_sandbox_policy_s3_key, \
         prompt_bundle_s3_key, skill_bundles_pinned);"
            .to_string(),
        "CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, action, \
         resource_type, resource_id, decision, client_ip_hmac, metadata);"
            .to_string(),
    ]
}

async fn connect_owner() -> TestResult<PgPool> {
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF18_OWNER_URL")?)
        .await?;
    xfeat_pg::MIGRATOR.run(&owner).await?;
    Ok(owner)
}

async fn connect_pools() -> TestResult<PgPools> {
    PgPools::connect(
        &PgPoolsConfig::new(
            required_env("XFEAT_XF18_APP_URL")?,
            required_env("XFEAT_XF18_PROJECTOR_URL")?,
            required_env("XFEAT_XF18_ADMIN_URL")?,
        )
        .with_max_connections(4),
    )
    .await
    .map_err(|error| test_error(error.to_string()))
}

async fn seed_keyring(owner: &PgPool) -> TestResult {
    sqlx::query("UPDATE tenant_context_keyring SET is_active = false WHERE key_id <> $1")
        .bind(KEY_ID)
        .execute(owner)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE \
         SET key_material = EXCLUDED.key_material, is_active = true",
    )
    .bind(KEY_ID)
    .bind(KEY.as_slice())
    .execute(owner)
    .await?;
    Ok(())
}

async fn seed_cluster(owner: &PgPool) -> TestResult {
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf18-shared', 'shared_cluster', 'kafka', 'xf18-shared-dsn', 100, true) \
         ON CONFLICT (id) DO UPDATE SET isolation_mode = EXCLUDED.isolation_mode, \
           log_backend = EXCLUDED.log_backend, max_databases = EXCLUDED.max_databases, \
           is_active = true",
    )
    .execute(owner)
    .await?;
    Ok(())
}

async fn seed_organization(owner: &PgPool, organization_id: Uuid, label: &str) -> TestResult {
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, \
          xtdb_database_name, provisioning_status) \
         VALUES ($1, $2, $3, 'shared_cluster', 'xf18-shared', $4, 'active')",
    )
    .bind(organization_id)
    .bind(format!("xf18-{label}-{organization_id}"))
    .bind(format!("XF-18 {label} {organization_id}"))
    .bind(organization_database_name(organization_id))
    .execute(owner)
    .await?;
    Ok(())
}

async fn provision_organization_database(
    router: &XtdbTenantRouter,
    organization_id: Uuid,
) -> TestResult {
    router
        .provision_organization_database(
            organization_id,
            "xf18-shared",
            &schema_initialization_sql(),
        )
        .await
        .map_err(|error| test_error(format!("XTDB provisioning failed: {error}")))?;
    Ok(())
}

async fn commit_metadata_tx(
    client: &XtdbClient,
    request_id: &str,
    batch_id: &str,
    body: &str,
) -> TestResult<i64> {
    let sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: {}, event_batch_id: {} }}); \
         {} COMMIT;",
        sql_literal(request_id),
        sql_literal(batch_id),
        body
    );
    client
        .batch_execute(&sql)
        .await
        .map_err(|error| test_error(format!("XTDB commit failed: {error:?}")))?;
    lookup_tx_by_metadata(client, request_id).await
}

async fn lookup_tx_by_metadata(client: &XtdbClient, marker: &str) -> TestResult<i64> {
    let pattern = format!("%{marker}%");
    let rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs \
             WHERE CAST(user_metadata AS VARCHAR) LIKE $1::VARCHAR ORDER BY _id ASC LIMIT 1",
            &[&pattern],
        )
        .await?;
    let row = rows
        .first()
        .ok_or_else(|| test_error(format!("xt.txs row for metadata marker {marker} not found")))?;
    row.try_get("tx_id").map_err(Into::into)
}

async fn latest_tx_id(client: &XtdbClient) -> TestResult<i64> {
    let rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id DESC LIMIT 1",
            &[],
        )
        .await?;
    let row = rows.first().ok_or_else(|| test_error("xt.txs is empty"))?;
    row.try_get("tx_id").map_err(Into::into)
}

fn event_values(
    organization_id: Uuid,
    entity_type: &str,
    entity_id: Uuid,
    event_type: &str,
    actor_id: Uuid,
    payload: &str,
    batch_id: &str,
) -> String {
    format!(
        "{{ _id: UUID '{}', organization_id: UUID '{organization_id}', \
         entity_type: {}, entity_id: UUID '{entity_id}', event_type: {}, \
         actor_type: 'organization_member', actor_id: UUID '{actor_id}', \
         payload: {}, event_batch_id: '{}' }}",
        Uuid::now_v7(),
        sql_literal(entity_type),
        sql_literal(event_type),
        sql_literal(payload),
        batch_id,
    )
}

fn project_record(organization_id: Uuid, project_id: Uuid, team_id: Uuid, slug: &str) -> String {
    format!(
        "{{ _id: UUID '{project_id}', organization_id: UUID '{organization_id}', \
         owner_team_id: UUID '{team_id}', slug: {}, display_name: {}, status: 'active', \
         require_attested_sandbox: true, \
         sandbox_policy: '{{\"resources\":{{\"cpu_cores\":1}}}}' }}",
        sql_literal(slug),
        sql_literal(&format!("Project {slug}")),
    )
}

async fn organization_projection_status(
    owner: &PgPool,
    organization_id: Uuid,
) -> TestResult<String> {
    let status: String =
        sqlx::query_scalar("SELECT projection_status FROM organizations WHERE id = $1")
            .bind(organization_id)
            .fetch_one(owner)
            .await?;
    Ok(status)
}

async fn watermark_row(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
) -> TestResult<(i64, i64, Option<i64>)> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let row: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT last_observed_tx_id, last_applied_tx_id, blocked_at_tx_id \
         FROM sync_watermarks WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_optional(&mut *tx.connection())
    .await?;
    tx.rollback().await?;
    row.ok_or_else(|| test_error("sync_watermarks row missing"))
}

async fn count_projection(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
    table: &str,
    id: Uuid,
) -> TestResult<i64> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let sql = format!("SELECT count(*) FROM {table} WHERE organization_id = $1 AND id = $2");
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(id)
        .fetch_one(&mut *tx.connection())
        .await?;
    tx.rollback().await?;
    Ok(count)
}

async fn count_dead_letter(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
) -> TestResult<i64> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM projector_dead_letter WHERE organization_id = $1")
            .bind(organization_id)
            .fetch_one(&mut *tx.connection())
            .await?;
    tx.rollback().await?;
    Ok(count)
}

async fn dead_letter_row(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
) -> TestResult<(i64, Uuid, String, String)> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let rows: Vec<(i64, Uuid, String, String)> = sqlx::query_as(
        "SELECT source_tx_id, event_id, entity_type, error_detail \
         FROM projector_dead_letter WHERE organization_id = $1 ORDER BY created_at LIMIT 1",
    )
    .bind(organization_id)
    .fetch_all(&mut *tx.connection())
    .await?;
    tx.rollback().await?;
    rows.into_iter()
        .next()
        .ok_or_else(|| test_error("projector_dead_letter row missing"))
}

async fn s3_blob_state(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
    s3_key: &str,
) -> TestResult<Option<(String, Option<DateTime<Utc>>)>> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let row: Option<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT state, pinned_until FROM s3_blob_references \
         WHERE organization_id = $1 AND s3_key = $2 LIMIT 1",
    )
    .bind(organization_id)
    .bind(s3_key)
    .fetch_optional(&mut *tx.connection())
    .await?;
    tx.rollback().await?;
    Ok(row)
}

#[derive(Clone)]
struct TogglePoisonHandler {
    enabled: Arc<AtomicBool>,
}

impl ProjectionHandler for TogglePoisonHandler {
    fn name(&self) -> &str {
        "xf18_toggle_poison_probe"
    }

    fn handles(&self, event: &DomainEventRecord) -> bool {
        event.entity_type == "poison_probe"
    }

    fn apply<'a>(
        &'a self,
        _connection: &'a mut PgConnection,
        _xtdb: &'a XtdbClient,
        _organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome> {
        let enabled = Arc::clone(&self.enabled);
        let event_id = event.event_id;
        Box::pin(async move {
            if enabled.load(Ordering::Relaxed) {
                Err(HandlerError::Stable(format!(
                    "simulated poison event {event_id}"
                )))
            } else {
                Ok(HandlerOutcome::Applied)
            }
        })
    }
}

async fn with_projector_config(
    router: Arc<XtdbTenantRouter>,
    pools: &PgPools,
    signer: Arc<TenantSigner>,
    registry: Arc<HandlerRegistry>,
    metrics: Arc<Metrics>,
) -> Projector {
    Projector::new(router, pools.projector().clone(), signer, registry, metrics).with_config(
        ProjectorConfig {
            tx_batch_limit: 2,
            event_max_attempts: 3,
            batch_max_retries: 5,
            organization_concurrency: 4,
            statement_timeout_ms: 5_000,
            poll_interval: Duration::from_millis(100),
        },
    )
}

#[ignore = "requires XTDB/PostgreSQL/SeaweedFS XF-18 stack; run mise run spike:xf18:test"]
#[tokio::test]
async fn projector_reconciler_and_stale_read_governance() -> TestResult {
    let owner = connect_owner().await?;
    seed_keyring(&owner).await?;
    seed_cluster(&owner).await?;
    let pools = connect_pools().await?;
    let signing = signer();
    let kafka_port = env_u16("XFEAT_XF18_XTDB_KAFKA_PORT", 36436);
    let router = Arc::new(router_config(kafka_port)?);
    let metrics = Arc::new(Metrics::new());
    let poison_enabled = Arc::new(AtomicBool::new(false));
    let registry = Arc::new(HandlerRegistry::block1_default().register(Arc::new(
        TogglePoisonHandler {
            enabled: Arc::clone(&poison_enabled),
        },
    )));
    let projector = Arc::new(
        with_projector_config(
            Arc::clone(&router),
            &pools,
            Arc::clone(&signing),
            Arc::clone(&registry),
            Arc::clone(&metrics),
        )
        .await,
    );

    let organization_id = Uuid::now_v7();
    sqlx::query("UPDATE organizations SET provisioning_status = 'provisioning' WHERE id <> $1")
        .bind(organization_id)
        .execute(&owner)
        .await?;
    seed_organization(&owner, organization_id, "governance").await?;
    provision_organization_database(&router, organization_id).await?;
    let xtdb = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;

    let leader = Arc::new(LeaderLeaseController::new(
        pools.projector().clone(),
        "xf18-governance-leader",
        Arc::clone(&metrics),
    ));
    let lease = leader
        .tick()
        .await
        .map_err(|error| test_error(error.to_string()))?
        .ok_or_else(|| test_error("governance leader lease was not acquired"))?;
    let fence = lease.fence();
    assert_eq!(lease.epoch, 1);
    assert!(leader.is_leader());
    {
        let parsed_organization_id = parse_organization(organization_id)?;
        let user_id = parse_user(Uuid::now_v7())?;
        let mut tx = TenantTx::begin(
            pools.app(),
            parsed_organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            &signing,
        )
        .await?;
        verify_leader_epoch(tx.connection(), &fence)
            .await
            .map_err(|error| test_error(error.to_string()))?;
        tx.rollback().await?;
    }
    assert_eq!(
        leader.heartbeat_interval(),
        Duration::from_secs(3),
        "R7-LEASE-01 heartbeat"
    );
    assert_eq!(leader.ttl(), Duration::from_secs(15), "R7-LEASE-01 TTL");

    let actor_id = Uuid::now_v7();
    let team_id = Uuid::now_v7();
    let project_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    let run_id = Uuid::now_v7();
    let key_one = format!("organizations/{organization_id}/manifests/agent.json.zst");
    let key_two = format!("organizations/{organization_id}/manifests/policy.yaml.zst");
    let key_three = format!("organizations/{organization_id}/manifests/prompt.json.zst");
    let key_four = format!("organizations/{organization_id}/skills/rust.tar.zst");

    {
        let parsed_organization_id = parse_organization(organization_id)?;
        let mut tx = TenantTx::begin(
            pools.projector(),
            parsed_organization_id,
            TenantPrincipal::Projector,
            &signing,
        )
        .await?;
        for key in [&key_one, &key_two, &key_three, &key_four] {
            sqlx::query(
                "INSERT INTO s3_blob_references \
                 (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
                 VALUES ($1, $2, 'run', $3, 'pending', now() + interval '24 hours')",
            )
            .bind(organization_id)
            .bind(key)
            .bind(run_id)
            .execute(&mut *tx.connection())
            .await?;
        }
        tx.commit().await?;
    }

    let tx1_batch = Uuid::now_v7().to_string();
    let tx1_request = Uuid::now_v7().to_string();
    let tx1_events = [
        event_values(
            organization_id,
            "project",
            project_id,
            "project.created",
            actor_id,
            "{}",
            &tx1_batch,
        ),
        event_values(
            organization_id,
            "project",
            project_id,
            "project.updated",
            actor_id,
            "{\"revision\":2}",
            &tx1_batch,
        ),
        event_values(
            organization_id,
            "task",
            task_id,
            "task.created",
            actor_id,
            "{}",
            &tx1_batch,
        ),
        event_values(
            organization_id,
            "run",
            run_id,
            "run.queued",
            actor_id,
            "{}",
            &tx1_batch,
        ),
        event_values(
            organization_id,
            "context_manifest",
            run_id,
            "context_manifest.created",
            actor_id,
            "{}",
            &tx1_batch,
        ),
        event_values(
            organization_id,
            "blob_reference",
            run_id,
            "blob_reference.pin",
            actor_id,
            &format!("{{\"s3_key\":\"{key_one}\"}}"),
            &tx1_batch,
        ),
    ];
    let tx1_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO tasks RECORDS {{ \
           _id: UUID '{task_id}', organization_id: UUID '{organization_id}', \
           project_id: UUID '{project_id}', parent_task_id: NULL, title: 'XF-18 task', \
           description: '', status: 'ready', priority: 12, assigned_agent_id: NULL, \
           node_selector: '{{}}', retry_on_agent_error: false, \
           created_by_organization_member_id: UUID '{actor_id}', version: 1 \
         }}; \
         INSERT INTO runs RECORDS {{ \
           _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
           project_id: UUID '{project_id}', task_id: UUID '{task_id}', \
           agent_id: UUID '{}', triggered_by_organization_member_id: UUID '{actor_id}', \
           assigned_node_id: NULL, selected_sandbox_runtime: NULL, \
           effective_node_selector: '{{\"required_scope\":\"shared_organization\",\"required_isolation_tier\":\"microvm\",\"require_attested_sandbox\":true,\"allowed_sandbox_runtimes\":[\"kata\"],\"agent_runtime_kind\":\"mock_deterministic\",\"required_labels\":{{}},\"priority\":20,\"target_node_id\":null}}', \
           execution_mode: 'remote_team', source_erased: false, status: 'queued', \
           fencing_token: 0::BIGINT, snapshot_system_time: NULL, snapshot_valid_time: NULL, \
           context_manifest_id: NULL, pty_recording_s3_key: NULL, \
           workspace_snapshot_s3_key: NULL, exit_code: NULL, error_summary: NULL \
         }}; \
         INSERT INTO context_manifests RECORDS {{ \
           _id: UUID '{run_id}', organization_id: UUID '{organization_id}', \
           run_id: UUID '{run_id}', \
           agent_config_snapshot_s3_key: {}, \
           effective_sandbox_policy_s3_key: {}, \
           prompt_bundle_s3_key: {}, \
           skill_bundles_pinned: '[{{\"bundle_s3_key\":\"{key_four}\"}}]' \
         }}; \
         INSERT INTO domain_events RECORDS {};",
        project_record(organization_id, project_id, team_id, "xf18-big-batch"),
        Uuid::now_v7(),
        sql_literal(&key_one),
        sql_literal(&key_two),
        sql_literal(&key_three),
        tx1_events.join(", "),
    );
    let tx1_id = commit_metadata_tx(&xtdb, &tx1_request, &tx1_batch, &tx1_body).await?;

    let first_report = projector.process_cycle(&fence).await?;
    assert!(
        first_report.errors.is_empty(),
        "errors: {:?}",
        first_report.errors
    );
    let organization_report = first_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("first cycle report missing organization"))?;
    assert_eq!(
        organization_report.applied_events, 6,
        "big transaction applied in full"
    );
    assert!(organization_report.applied_txs >= 1);
    assert_eq!(organization_report.blocked_at_tx_id, None);
    assert_eq!(
        organization_report.last_applied_tx_id,
        organization_report.last_observed_tx_id
    );
    assert!(organization_report.last_applied_tx_id >= tx1_id);

    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_projects",
            project_id
        )
        .await?,
        1
    );
    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_tasks",
            task_id
        )
        .await?,
        1
    );
    assert_eq!(
        count_projection(&pools, &signing, organization_id, "projection_runs", run_id).await?,
        1
    );
    for key in [&key_one, &key_two, &key_three, &key_four] {
        let state = s3_blob_state(&pools, &signing, organization_id, key)
            .await?
            .ok_or_else(|| test_error(format!("blob reference {key} missing")))?;
        assert_eq!(state.0, "pinned", "blob {key} must be pinned");
        assert!(state.1.is_some(), "pinned_until must be set for {key}");
    }
    let queue_row: (String, i32, String, i64) = {
        let parsed_organization_id = parse_organization(organization_id)?;
        let mut tx = TenantTx::begin(
            pools.projector(),
            parsed_organization_id,
            TenantPrincipal::Projector,
            &signing,
        )
        .await?;
        let row: (String, i32, String, i64) = sqlx::query_as(
            "SELECT status, priority, required_scope, fencing_token FROM run_queue \
             WHERE organization_id = $1 AND run_id = $2",
        )
        .bind(organization_id)
        .bind(run_id)
        .fetch_one(&mut *tx.connection())
        .await?;
        tx.rollback().await?;
        row
    };
    assert_eq!(
        queue_row,
        (
            "ready".to_string(),
            20,
            "shared_organization".to_string(),
            0
        )
    );
    assert_eq!(
        organization_projection_status(&owner, organization_id).await?,
        "healthy"
    );

    // 2. ERASE before projection: the event is safely skipped with a metric.
    let erased_project = Uuid::now_v7();
    let batch2 = Uuid::now_v7().to_string();
    let request2 = Uuid::now_v7().to_string();
    let tx2_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {};",
        project_record(organization_id, erased_project, team_id, "xf18-erased"),
        event_values(
            organization_id,
            "project",
            erased_project,
            "project.created",
            actor_id,
            "{}",
            &batch2
        ),
    );
    commit_metadata_tx(&xtdb, &request2, &batch2, &tx2_body).await?;
    xtdb.batch_execute(&format!(
        "ERASE FROM projects WHERE _id = UUID '{erased_project}';"
    ))
    .await?;
    let erase_tx_id = latest_tx_id(&xtdb).await?;
    let erased_before = metrics.erased_skip_total();
    let erase_report = projector.process_cycle(&fence).await?;
    assert!(erase_report.errors.is_empty());
    let erase_organization = erase_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("erase cycle report missing organization"))?;
    assert!(erase_organization.erased_skipped >= 1);
    assert!(erase_organization.last_applied_tx_id >= erase_tx_id);
    assert!(metrics.erased_skip_total() > erased_before);
    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_projects",
            erased_project
        )
        .await?,
        0
    );

    // 3. Poison event -> DLQ, blocked watermark, degraded organization, stale read.
    poison_enabled.store(true, Ordering::Relaxed);
    let poison_event_id = Uuid::now_v7();
    let poison_batch = Uuid::now_v7().to_string();
    let poison_request = Uuid::now_v7().to_string();
    let poison_event = format!(
        "{{ _id: UUID '{poison_event_id}', organization_id: UUID '{organization_id}', \
         entity_type: 'poison_probe', entity_id: UUID '{}', event_type: 'poison.test', \
         actor_type: 'organization_member', actor_id: UUID '{actor_id}', \
         payload: '{{\"simulate_poison\":true}}', event_batch_id: '{poison_batch}' }}",
        Uuid::now_v7()
    );
    let poison_tx_id = commit_metadata_tx(
        &xtdb,
        &poison_request,
        &poison_batch,
        &format!("INSERT INTO domain_events RECORDS {poison_event};"),
    )
    .await?;

    let after_poison_project = Uuid::now_v7();
    let after_batch = Uuid::now_v7().to_string();
    let after_request = Uuid::now_v7().to_string();
    let after_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {};",
        project_record(
            organization_id,
            after_poison_project,
            team_id,
            "xf18-after-poison"
        ),
        event_values(
            organization_id,
            "project",
            after_poison_project,
            "project.created",
            actor_id,
            "{}",
            &after_batch
        ),
    );
    let after_tx_id = commit_metadata_tx(&xtdb, &after_request, &after_batch, &after_body).await?;

    let poison_report = projector.process_cycle(&fence).await?;
    assert!(poison_report.errors.is_empty());
    let poison_organization = poison_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("poison cycle report missing organization"))?;
    assert_eq!(poison_organization.blocked_at_tx_id, Some(poison_tx_id));
    assert!(poison_organization.last_applied_tx_id < poison_tx_id);
    assert!(poison_organization.last_observed_tx_id >= after_tx_id);
    assert!(poison_organization.dead_lettered >= 1);

    let (observed, applied, blocked) = watermark_row(&pools, &signing, organization_id).await?;
    assert!(observed >= after_tx_id);
    assert!(applied < poison_tx_id);
    assert_eq!(blocked, Some(poison_tx_id));
    assert_eq!(
        organization_projection_status(&owner, organization_id).await?,
        "degraded"
    );
    let dlq = dead_letter_row(&pools, &signing, organization_id).await?;
    assert_eq!(dlq.0, poison_tx_id);
    assert_eq!(dlq.1, poison_event_id);
    assert_eq!(dlq.2, "poison_probe");
    assert!(dlq.3.contains("simulated poison"));
    assert!(metrics.dead_letter_total() >= 1);
    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_projects",
            after_poison_project
        )
        .await?,
        0
    );

    let gate = WatermarkGate::new(pools.app().clone(), Arc::clone(&signing));
    let user_id = parse_user(Uuid::now_v7())?;
    let principal = TenantPrincipal::InteractiveUser(user_id);
    let parsed_organization_id = parse_organization(organization_id)?;
    let stale = gate
        .check_read(
            parsed_organization_id,
            principal,
            after_tx_id,
            true,
            Duration::from_millis(100),
        )
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(matches!(stale, StaleReadOutcome::StaleAllowed { .. }));
    assert_eq!(stale.http_status(), 200);
    assert!(stale.is_stale_read_header_set());
    assert!(
        stale
            .headers()
            .contains(&("X-Stale-Read".to_string(), "true".to_string()))
    );
    assert_eq!(stale.watermark_tx_id(), applied);
    let timeout_outcome = gate
        .check_read(
            parsed_organization_id,
            principal,
            after_tx_id,
            false,
            Duration::from_millis(100),
        )
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(matches!(
        timeout_outcome,
        StaleReadOutcome::StaleTimeout { .. }
    ));
    assert_eq!(timeout_outcome.http_status(), 504);
    assert!(
        timeout_outcome
            .headers()
            .contains(&("Retry-After".to_string(), "1".to_string()))
    );
    assert_eq!(DEFAULT_STALE_READ_TIMEOUT, Duration::from_secs(2));

    // 4. Reconciler replays the DLQ once the poison is fixed.
    poison_enabled.store(false, Ordering::Relaxed);
    let reconciler = Reconciler::new(
        Arc::clone(&router),
        pools.projector().clone(),
        Arc::clone(&signing),
        Arc::clone(&projector),
        Arc::clone(&metrics),
    );
    let reconcile_report = reconciler.reconcile_once(&fence).await?;
    assert!(reconcile_report.replay_errors.is_empty());
    let replayed = reconcile_report
        .replayed
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("reconciler did not replay degraded organization"))?;
    assert!(replayed.replayed_dead_letter);
    assert_eq!(replayed.blocked_at_tx_id, None);
    assert!(replayed.last_applied_tx_id >= after_tx_id);

    let (observed, applied, blocked) = watermark_row(&pools, &signing, organization_id).await?;
    assert_eq!(blocked, None);
    assert_eq!(applied, observed);
    assert!(applied >= after_tx_id);
    assert_eq!(
        organization_projection_status(&owner, organization_id).await?,
        "healthy"
    );
    assert_eq!(
        count_dead_letter(&pools, &signing, organization_id).await?,
        0
    );
    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_projects",
            after_poison_project
        )
        .await?,
        1
    );
    let fresh = gate
        .check_read(
            parsed_organization_id,
            principal,
            after_tx_id,
            false,
            Duration::from_millis(500),
        )
        .await
        .map_err(|error| test_error(error.to_string()))?;
    assert!(matches!(fresh, StaleReadOutcome::Fresh { .. }));
    assert!(fresh.watermark_tx_id() >= after_tx_id);

    // 5. ASSERT conflict (committed = false) advances last_applied_tx_id.
    let abort_request = Uuid::now_v7().to_string();
    let abort_batch = Uuid::now_v7().to_string();
    let abort_sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: {}, event_batch_id: {} }}); \
         ASSERT 1 = 0, 'xf18 abort probe'; \
         INSERT INTO projects RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', \
           owner_team_id: UUID '{team_id}', slug: 'xf18-aborted', display_name: 'Aborted', \
           status: 'active', require_attested_sandbox: true, sandbox_policy: '{{}}' }}; \
         COMMIT;",
        sql_literal(&abort_request),
        sql_literal(&abort_batch),
        Uuid::now_v7(),
    );
    let abort_error = xtdb
        .batch_execute(&abort_sql)
        .await
        .err()
        .ok_or_else(|| test_error("aborted tx unexpectedly committed"))?;
    assert!(
        abort_error.to_string().contains("assert")
            || abort_error.to_string().contains("xf18 abort probe")
    );
    let abort_tx_id = lookup_tx_by_metadata(&xtdb, &abort_request).await?;
    let abort_report = projector.process_cycle(&fence).await?;
    assert!(abort_report.errors.is_empty());
    let abort_organization = abort_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("abort cycle report missing organization"))?;
    assert_eq!(abort_organization.dead_lettered, 0);
    assert_eq!(abort_organization.blocked_at_tx_id, None);
    assert!(abort_organization.last_applied_tx_id >= abort_tx_id);
    assert_eq!(
        count_dead_letter(&pools, &signing, organization_id).await?,
        0
    );

    // 6. 40001 / 40P01 restart the whole batch PG transaction.
    let retries_before = metrics.serialization_retries_total();
    sqlx::raw_sql(
        "DROP TRIGGER IF EXISTS xf18_retry_probe_trg ON projection_projects; \
         DROP SEQUENCE IF EXISTS xf18_retry_probe_seq; \
         CREATE SEQUENCE xf18_retry_probe_seq; \
         CREATE OR REPLACE FUNCTION xf18_retry_probe_fn() RETURNS TRIGGER \
         LANGUAGE plpgsql AS $$ \
         DECLARE n BIGINT; \
         BEGIN \
           SELECT nextval('xf18_retry_probe_seq') INTO n; \
           IF n = 1 THEN RAISE EXCEPTION 'xf18 serialization probe' USING ERRCODE = '40001'; \
           ELSIF n = 2 THEN RAISE EXCEPTION 'xf18 deadlock probe' USING ERRCODE = '40P01'; \
           END IF; \
           RETURN NEW; \
         END; $$; \
         CREATE TRIGGER xf18_retry_probe_trg BEFORE INSERT ON projection_projects \
         FOR EACH ROW EXECUTE FUNCTION xf18_retry_probe_fn();",
    )
    .execute(&owner)
    .await?;
    sqlx::raw_sql("GRANT USAGE, SELECT ON SEQUENCE xf18_retry_probe_seq TO xfeat_projector;")
        .execute(&owner)
        .await?;
    let retry_project = Uuid::now_v7();
    let retry_batch = Uuid::now_v7().to_string();
    let retry_request = Uuid::now_v7().to_string();
    let retry_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {};",
        project_record(
            organization_id,
            retry_project,
            team_id,
            "xf18-serialization-retry"
        ),
        event_values(
            organization_id,
            "project",
            retry_project,
            "project.created",
            actor_id,
            "{}",
            &retry_batch
        ),
    );
    let retry_tx_id = commit_metadata_tx(&xtdb, &retry_request, &retry_batch, &retry_body).await?;
    let retry_report = projector.process_cycle(&fence).await?;
    assert!(retry_report.errors.is_empty(), "{:?}", retry_report.errors);
    let retry_organization = retry_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("retry cycle report missing organization"))?;
    assert!(retry_organization.serialization_retries >= 2);
    assert_eq!(retry_organization.blocked_at_tx_id, None);
    assert!(retry_organization.last_applied_tx_id >= retry_tx_id);
    assert!(metrics.serialization_retries_total() >= retries_before + 2);
    assert_eq!(
        count_projection(
            &pools,
            &signing,
            organization_id,
            "projection_projects",
            retry_project
        )
        .await?,
        1
    );
    sqlx::raw_sql("DROP TRIGGER IF EXISTS xf18_retry_probe_trg ON projection_projects;")
        .execute(&owner)
        .await?;

    // 7. Reconciler sliding-window drift detection and daily cursor pass.
    let drift_project = Uuid::now_v7();
    let drift_batch = Uuid::now_v7().to_string();
    let drift_request = Uuid::now_v7().to_string();
    let drift_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {};",
        project_record(organization_id, drift_project, team_id, "xf18-drift"),
        event_values(
            organization_id,
            "project",
            drift_project,
            "project.created",
            actor_id,
            "{}",
            &drift_batch
        ),
    );
    commit_metadata_tx(&xtdb, &drift_request, &drift_batch, &drift_body).await?;
    let drift_pass = projector.process_cycle(&fence).await?;
    assert!(drift_pass.errors.is_empty());
    {
        let parsed_organization_id = parse_organization(organization_id)?;
        let mut tx = TenantTx::begin(
            pools.projector(),
            parsed_organization_id,
            TenantPrincipal::Projector,
            &signing,
        )
        .await?;
        sqlx::query("DELETE FROM projection_projects WHERE organization_id = $1 AND id = $2")
            .bind(organization_id)
            .bind(drift_project)
            .execute(&mut *tx.connection())
            .await?;
        tx.commit().await?;
    }
    let window_report = reconciler.reconcile_once(&fence).await?;
    let window_check = window_report
        .window_checks
        .iter()
        .find(|check| check.organization_id == organization_id)
        .ok_or_else(|| test_error("window reconcile check missing"))?;
    assert!(
        window_check
            .mismatches
            .iter()
            .any(|mismatch| mismatch.entity_type == "project"
                && mismatch.entity_id == drift_project
                && mismatch.missing_in_postgres),
        "expected drift mismatch: {:?}",
        window_check.mismatches
    );

    let daily_reconciler = Reconciler::new(
        Arc::clone(&router),
        pools.projector().clone(),
        Arc::clone(&signing),
        Arc::clone(&projector),
        Arc::clone(&metrics),
    )
    .with_config(ReconcilerConfig {
        interval: Duration::from_millis(500),
        window: Duration::ZERO,
        daily_interval: Duration::from_millis(500),
        daily_section_txs: 2,
    });
    let daily_report = daily_reconciler.run_daily_pass().await?;
    let daily_organization = daily_report
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("daily reconcile report missing organization"))?;
    assert!(
        daily_organization.sections >= 2,
        "section cursor must advance"
    );
    assert!(
        daily_organization
            .mismatches
            .iter()
            .any(|mismatch| mismatch.entity_id == drift_project),
        "daily reconciliation must detect old drift: {:?}",
        daily_organization.mismatches
    );
    let daily_second = daily_reconciler.run_daily_pass().await?;
    let daily_organization_second = daily_second
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("second daily report missing organization"))?;
    assert_eq!(
        daily_organization_second.sections, 0,
        "daily cursor is incremental"
    );

    eprintln!(
        "xf18 governance: organizations=1 big_tx_events=6 erased_skip={} \
         poison_tx={poison_tx_id} blocked_at={poison_tx_id} observed={after_tx_id} \
         dlq_replayed=true stale_read_headers=true abort_tx_advanced=true \
         serialization_retries={} window_mismatches={} daily_sections={}",
        metrics.erased_skip_total(),
        metrics.serialization_retries_total(),
        window_check.mismatches.len(),
        daily_organization.sections,
    );
    Ok(())
}

// --- Leader failover test with real child processes and SIGKILL ------------

fn child_env_common(command: &mut Command, holder_id: &str, http_port: u16) -> TestResult {
    command
        .env("XFEAT_XF18_CHILD", "1")
        .env("XFEAT_XF18_HOLDER_ID", holder_id)
        .env("XFEAT_XF18_HTTP_PORT", http_port.to_string())
        .env(
            "XFEAT_XF18_OWNER_URL",
            required_env("XFEAT_XF18_OWNER_URL")?,
        )
        .env("XFEAT_XF18_APP_URL", required_env("XFEAT_XF18_APP_URL")?)
        .env(
            "XFEAT_XF18_PROJECTOR_URL",
            required_env("XFEAT_XF18_PROJECTOR_URL")?,
        )
        .env(
            "XFEAT_XF18_ADMIN_URL",
            required_env("XFEAT_XF18_ADMIN_URL")?,
        )
        .env(
            "XFEAT_XF18_XTDB_KAFKA_PORT",
            env_u16("XFEAT_XF18_XTDB_KAFKA_PORT", 36436).to_string(),
        )
        .env(
            "XFEAT_XF18_S3_DATA_URL",
            env_or("XFEAT_XF18_S3_DATA_URL", "http://127.0.0.1:38433"),
        )
        .env(
            "XFEAT_XF18_KAFKA_BOOTSTRAP_SERVERS",
            env_or("XFEAT_XF18_KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:39492"),
        )
        .env(
            "XFEAT_XF18_S3_WORM_URL",
            env_or("XFEAT_XF18_S3_WORM_URL", "http://127.0.0.1:38434"),
        )
        .env(
            "XFEAT_XF18_S3_ACCESS_KEY",
            env_or("XFEAT_XF18_S3_ACCESS_KEY", "xfeat-dev-s3-access-key"),
        )
        .env(
            "XFEAT_XF18_S3_SECRET_KEY",
            env_or("XFEAT_XF18_S3_SECRET_KEY", "xfeat-dev-s3-secret-key"),
        );
    Ok(())
}

fn free_port() -> TestResult<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok(port)
}

struct ReplicaChild {
    child: Child,
}

impl ReplicaChild {
    fn spawn(holder_id: &str, http_port: u16) -> TestResult<Self> {
        let exe = std::env::current_exe()?;
        let mut command = Command::new(exe);
        command
            .args(["--exact", "xf18_replica_child", "--ignored", "--nocapture"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        child_env_common(&mut command, holder_id, http_port)?;
        let child = command.spawn()?;
        Ok(Self { child })
    }

    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ReplicaChild {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

async fn http_get(port: u16, path: &str) -> TestResult<(u16, String)> {
    let host = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect(&host).await?;
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| test_error("malformed HTTP response"))?;
    let head = std::str::from_utf8(&response[..header_end])?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| test_error("missing HTTP status"))?;
    let body = String::from_utf8_lossy(&response[header_end + 4..]).to_string();
    Ok((status, body))
}

async fn wait_ready_z(port: u16, want_ready: bool, timeout: Duration) -> TestResult<Duration> {
    let start = Instant::now();
    let deadline = start + timeout;
    loop {
        if let Ok((status, _)) = http_get(port, "/readyz").await {
            let ready = status == 200;
            if ready == want_ready {
                return Ok(start.elapsed());
            }
        }
        if Instant::now() >= deadline {
            return Err(test_error(format!(
                "timed out waiting for /readyz on port {port} ready={want_ready}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn leader_row(owner: &PgPool) -> TestResult<(String, i64, DateTime<Utc>, DateTime<Utc>)> {
    let row: Option<(String, i64, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT holder_id, epoch, lease_expires_at, now() FROM leader_leases \
         WHERE lease_name = 'control_plane_primary'",
    )
    .fetch_optional(owner)
    .await?;
    row.ok_or_else(|| test_error("leader_leases row missing"))
}

async fn count_project_slug(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: Uuid,
    slug: &str,
) -> TestResult<i64> {
    let parsed_organization_id = parse_organization(organization_id)?;
    let mut tx = TenantTx::begin(
        pools.projector(),
        parsed_organization_id,
        TenantPrincipal::Projector,
        signer,
    )
    .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM projection_projects \
         WHERE organization_id = $1 AND slug = $2",
    )
    .bind(organization_id)
    .bind(slug)
    .fetch_one(&mut *tx.connection())
    .await?;
    tx.rollback().await?;
    Ok(count)
}

#[test]
#[ignore = "internal child process fixture for xf18 failover test"]
fn xf18_replica_child() -> TestResult {
    if std::env::var("XFEAT_XF18_CHILD").as_deref() != Ok("1") {
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let pools = connect_pools().await?;
        let signing = signer();
        let kafka_port = env_u16("XFEAT_XF18_XTDB_KAFKA_PORT", 36436);
        let router = Arc::new(router_config(kafka_port)?);
        let metrics = Arc::new(Metrics::new());
        let holder_id = required_env("XFEAT_XF18_HOLDER_ID")?;
        let http_port = env_u16("XFEAT_XF18_HTTP_PORT", 0);
        let leader = Arc::new(LeaderLeaseController::new(
            pools.projector().clone(),
            holder_id,
            Arc::clone(&metrics),
        ));
        let registry = Arc::new(HandlerRegistry::block1_default());
        let poll_ms = env_u64("XFEAT_XF18_PROJECTOR_POLL_MS", 100);
        let projector = Arc::new(
            Projector::new(
                Arc::clone(&router),
                pools.projector().clone(),
                Arc::clone(&signing),
                registry,
                Arc::clone(&metrics),
            )
            .with_config(ProjectorConfig {
                poll_interval: Duration::from_millis(poll_ms),
                ..ProjectorConfig::default()
            }),
        );
        let reconciler_interval_ms = env_u64("XFEAT_XF18_RECONCILER_INTERVAL_MS", 1_000);
        let reconciler = Arc::new(
            Reconciler::new(
                Arc::clone(&router),
                pools.projector().clone(),
                Arc::clone(&signing),
                Arc::clone(&projector),
                Arc::clone(&metrics),
            )
            .with_config(ReconcilerConfig {
                interval: Duration::from_millis(reconciler_interval_ms),
                ..ReconcilerConfig::default()
            }),
        );
        let worm = S3Client::new(S3Config {
            endpoint: env_or("XFEAT_XF18_S3_WORM_URL", "http://127.0.0.1:38434"),
            region: "us-east-1".to_string(),
            access_key_id: env_or("XFEAT_XF18_S3_ACCESS_KEY", "xfeat-dev-s3-access-key"),
            secret_access_key: env_or("XFEAT_XF18_S3_SECRET_KEY", "xfeat-dev-s3-secret-key"),
            bucket: "xfeat-audit-worm".to_string(),
        })?;
        let signing_key = SigningKey::from_bytes(&[0x33_u8; 32]);
        let ring = AuditKeyRing::new("xf18-worm-k1", signing_key);
        let exporter =
            WormAuditExporter::new(worm, Arc::clone(&router), pools.projector().clone(), ring)
                .with_export_interval(Duration::from_millis(env_u64(
                    "XFEAT_XF18_WORM_INTERVAL_MS",
                    200,
                )));
        let runtime = BackgroundRuntime {
            leader,
            projector,
            reconciler,
            worm_exporter: Some(Arc::new(exporter)),
            metrics,
            http_bind: Some(format!("127.0.0.1:{http_port}")),
        };
        let _handle = runtime
            .start()
            .await
            .map_err(|error| test_error(error.to_string()))?;
        std::future::pending::<()>().await;
        Ok(())
    })
}

#[ignore = "requires XTDB/PostgreSQL/SeaweedFS XF-18 stack; run mise run spike:xf18:test"]
#[tokio::test]
async fn leader_failover_sigkill_measures_latency_and_recovers_projection() -> TestResult {
    let owner = connect_owner().await?;
    seed_keyring(&owner).await?;
    seed_cluster(&owner).await?;
    let pools = connect_pools().await?;
    let signing = signer();
    let kafka_port = env_u16("XFEAT_XF18_XTDB_KAFKA_PORT", 36436);
    let router = Arc::new(router_config(kafka_port)?);

    let organization_id = Uuid::now_v7();
    sqlx::query("UPDATE organizations SET provisioning_status = 'provisioning' WHERE id <> $1")
        .bind(organization_id)
        .execute(&owner)
        .await?;
    sqlx::query("DELETE FROM leader_leases")
        .execute(&owner)
        .await?;
    seed_organization(&owner, organization_id, "failover").await?;
    provision_organization_database(&router, organization_id).await?;
    let xtdb = router
        .client_for(organization_id)
        .await
        .map_err(|error| test_error(error.to_string()))?;

    let port_a = free_port()?;
    let port_b = free_port()?;
    let holder_a = "xf18-replica-a".to_string();
    let holder_b = "xf18-replica-b".to_string();
    let mut replica_a = ReplicaChild::spawn(&holder_a, port_a)?;
    let mut replica_b = ReplicaChild::spawn(&holder_b, port_b)?;

    // Wait until exactly one replica owns the lease and serves /readyz=200.
    let deadline = Instant::now() + Duration::from_secs(20);
    let active_is_a = loop {
        let a_ready = http_get(port_a, "/readyz")
            .await
            .is_ok_and(|(status, _)| status == 200);
        let b_ready = http_get(port_b, "/readyz")
            .await
            .is_ok_and(|(status, _)| status == 200);
        if a_ready && !b_ready {
            break true;
        }
        if b_ready && !a_ready {
            break false;
        }
        if Instant::now() >= deadline {
            return Err(test_error(format!(
                "expected exactly one ready replica, got a={a_ready} b={b_ready}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let (active_holder, active_port, standby_holder, standby_port) = if active_is_a {
        (holder_a.clone(), port_a, holder_b.clone(), port_b)
    } else {
        (holder_b.clone(), port_b, holder_a.clone(), port_a)
    };
    wait_ready_z(standby_port, false, Duration::from_secs(5)).await?;
    let (ready_holder, ready_epoch, _ready_expiry, _ready_now) = leader_row(&owner).await?;
    assert_eq!(ready_holder, active_holder);
    assert_eq!(ready_epoch, 1);

    let (status, metrics_body) = http_get(active_port, "/metrics").await?;
    assert_eq!(status, 200);
    assert!(
        metrics_body.contains("xfeat_projector_erased_skip_total"),
        "baseline /metrics must expose projector metrics"
    );
    assert!(metrics_body.contains("xfeat_leader_is_leader 1"));

    // Commit a transaction just before killing the active replica; the
    // standby must project it after promotion (no gap, no duplicate).
    let team_id = Uuid::now_v7();
    let actor_id = Uuid::now_v7();
    let pre_project = Uuid::now_v7();
    let pre_audit = Uuid::now_v7();
    let pre_batch = Uuid::now_v7().to_string();
    let pre_request = Uuid::now_v7().to_string();
    let pre_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {}; \
         INSERT INTO audit_events RECORDS {{ \
           _id: UUID '{pre_audit}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{actor_id}', \
           action: 'project.create', resource_type: 'project', resource_id: UUID '{pre_project}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf18-failover', metadata: '{{}}' \
         }};",
        project_record(organization_id, pre_project, team_id, "xf18-pre-kill"),
        event_values(
            organization_id,
            "project",
            pre_project,
            "project.created",
            actor_id,
            "{}",
            &pre_batch
        ),
    );
    let pre_tx_id = commit_metadata_tx(&xtdb, &pre_request, &pre_batch, &pre_body).await?;

    // Ensure the active replica holds a fresh lease snapshot before SIGKILL.
    let (old_holder, old_epoch, _old_expiry_before, _) = leader_row(&owner).await?;
    assert_eq!(old_holder, active_holder);
    let kill_started = Instant::now();
    if active_is_a {
        replica_a.kill_and_wait();
    } else {
        replica_b.kill_and_wait();
    }
    let after_kill = leader_row(&owner).await?;
    let (post_kill_holder, post_kill_epoch, old_expires_at, post_kill_now) = after_kill;
    assert_eq!(post_kill_holder, old_holder);
    assert_eq!(post_kill_epoch, old_epoch);
    assert!(
        old_expires_at > post_kill_now,
        "killed leader must still have an unexpired lease at kill time"
    );

    // Standby must not acquire before lease_expires_at < database_now().
    let acquire_deadline = Instant::now() + Duration::from_secs(40);
    let (new_holder, new_epoch, _new_expiry, first_acquire_db_now) = loop {
        let (holder, epoch, expiry, db_now) = leader_row(&owner).await?;
        if holder != old_holder {
            break (holder, epoch, expiry, db_now);
        }
        if Instant::now() >= acquire_deadline {
            return Err(test_error("standby did not acquire leader lease in time"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let failover_latency = kill_started.elapsed();
    assert_eq!(new_holder, standby_holder);
    assert_eq!(new_epoch, old_epoch + 1);
    assert!(
        first_acquire_db_now > old_expires_at,
        "standby acquired at {first_acquire_db_now} before old expiry {old_expires_at}"
    );
    let remaining_at_kill_ms = old_expires_at
        .signed_duration_since(post_kill_now)
        .num_milliseconds();
    assert!(remaining_at_kill_ms > 0);
    assert!(
        failover_latency.as_millis() as i64 >= remaining_at_kill_ms - 1_000,
        "failover latency {}ms unexpectedly shorter than remaining lease {}ms",
        failover_latency.as_millis(),
        remaining_at_kill_ms
    );
    let ready_latency = wait_ready_z(standby_port, true, Duration::from_secs(10)).await?;

    // Projection recovers after failover: post-kill event plus pre-kill event.
    let post_project = Uuid::now_v7();
    let post_audit = Uuid::now_v7();
    let post_batch = Uuid::now_v7().to_string();
    let post_request = Uuid::now_v7().to_string();
    let post_body = format!(
        "INSERT INTO projects RECORDS {}; \
         INSERT INTO domain_events RECORDS {}; \
         INSERT INTO audit_events RECORDS {{ \
           _id: UUID '{post_audit}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{actor_id}', \
           action: 'project.create', resource_type: 'project', resource_id: UUID '{post_project}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf18-failover', metadata: '{{}}' \
         }};",
        project_record(
            organization_id,
            post_project,
            team_id,
            "xf18-after-failover"
        ),
        event_values(
            organization_id,
            "project",
            post_project,
            "project.created",
            actor_id,
            "{}",
            &post_batch
        ),
    );
    let post_tx_id = commit_metadata_tx(&xtdb, &post_request, &post_batch, &post_body).await?;

    let projection_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let pre_count =
            count_project_slug(&pools, &signing, organization_id, "xf18-pre-kill").await?;
        let post_count =
            count_project_slug(&pools, &signing, organization_id, "xf18-after-failover").await?;
        if pre_count == 1 && post_count == 1 {
            break;
        }
        if Instant::now() >= projection_deadline {
            return Err(test_error(format!(
                "projection recovery failed: pre_count={pre_count} post_count={post_count}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (observed, applied, blocked) = watermark_row(&pools, &signing, organization_id).await?;
    assert_eq!(blocked, None);
    assert_eq!(observed, applied);
    assert!(applied >= pre_tx_id.max(post_tx_id));
    assert_eq!(
        organization_projection_status(&owner, organization_id).await?,
        "healthy"
    );

    // Standby /metrics and WormAuditExporter wiring under the new leader.
    let (status, standby_metrics) = http_get(standby_port, "/metrics").await?;
    assert_eq!(status, 200);
    assert!(standby_metrics.contains("xfeat_leader_is_leader 1"));
    assert!(standby_metrics.contains("xfeat_projector_erased_skip_total"));
    let worm_s3 = S3Client::new(S3Config {
        endpoint: env_or("XFEAT_XF18_S3_WORM_URL", "http://127.0.0.1:38434"),
        region: "us-east-1".to_string(),
        access_key_id: env_or("XFEAT_XF18_S3_ACCESS_KEY", "xfeat-dev-s3-access-key"),
        secret_access_key: env_or("XFEAT_XF18_S3_SECRET_KEY", "xfeat-dev-s3-secret-key"),
        bucket: "xfeat-audit-worm".to_string(),
    })?;
    let prefix = format!("organizations/{organization_id}/audit/segments/");
    let worm_ring = AuditKeyRing::new("xf18-worm-k1", SigningKey::from_bytes(&[0x33_u8; 32]));
    let worm_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let listed = worm_s3.list_objects(&prefix).await?;
        if listed.keys.iter().any(|key| key.ends_with(".jsonl.zst"))
            && let Ok(chain) = verify_exported_chain(&worm_s3, &worm_ring, organization_id).await
            && chain.event_count >= 2
        {
            break;
        }
        if Instant::now() >= worm_deadline {
            return Err(test_error(
                "WormAuditExporter did not export both audits under the promoted leader",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    eprintln!(
        "xf18 failover: old_holder={old_holder} old_epoch={old_epoch} \
         new_holder={new_holder} new_epoch={new_epoch} \
         remaining_at_kill_ms={remaining_at_kill_ms} \
         failover_latency_ms={} ready_latency_ms={} \
         projection_recovered=true worm_exported=true",
        failover_latency.as_millis(),
        ready_latency.as_millis(),
    );
    Ok(())
}
