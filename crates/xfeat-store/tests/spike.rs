use std::error::Error;
use std::process::Command;

use std::time::{Duration as StdDuration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;
use xfeat_store::{
    ErasureLedger, LedgerEventPayload, LedgerStage, S3Client, S3Config, TenantContext,
    TenantContextSigner, decrypt_blob, encrypt_blob, generate_subject_dek, unwrap_subject_dek,
    wrap_subject_dek,
};
use xfeat_xtdb::{
    KafkaS3Config, SecondaryDatabaseConfig, organization_database_name, organization_storage_prefix,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const WORM_BUCKET: &str = "xfeat-audit-worm";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_u16(name: &str, default: u16) -> u16 {
    env_or(name, &default.to_string())
        .parse()
        .unwrap_or(default)
}

fn s3_client(
    endpoint_env: &str,
    default_endpoint: &str,
    bucket: &str,
) -> Result<S3Client, TestError> {
    let config = S3Config {
        endpoint: env_or(endpoint_env, default_endpoint),
        region: "us-east-1".to_string(),
        access_key_id: env_or("XFEAT_STORE_SPIKE_S3_ACCESS_KEY", "xfeat-dev-s3-access-key"),
        secret_access_key: env_or("XFEAT_STORE_SPIKE_S3_SECRET_KEY", "xfeat-dev-s3-secret-key"),
        bucket: bucket.to_string(),
    };
    Ok(S3Client::new(config)?)
}

fn worm_s3() -> Result<S3Client, TestError> {
    s3_client(
        "XFEAT_STORE_SPIKE_S3_WORM_URL",
        "http://127.0.0.1:28333",
        WORM_BUCKET,
    )
}

fn data_s3(bucket: &str) -> Result<S3Client, TestError> {
    s3_client(
        "XFEAT_STORE_SPIKE_S3_DATA_URL",
        "http://127.0.0.1:18333",
        bucket,
    )
}

fn docker(args: &[&str]) -> Result<String, TestError> {
    let output = Command::new("docker").args(args).output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "docker {} failed: {}\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn pg_port() -> u16 {
    env_u16("XFEAT_STORE_SPIKE_PG_PORT", 15432)
}

fn xtdb_port() -> u16 {
    env_u16("XFEAT_STORE_SPIKE_XTDB_PORT", 15436)
}

fn xtdb_health_url() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_XTDB_HEALTH_URL",
        "http://127.0.0.1:18081",
    )
}

async fn pg_connect() -> Result<Client, TestError> {
    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(pg_port())
        .user("xfeat")
        .password(env_or(
            "XFEAT_STORE_SPIKE_PG_PASSWORD",
            "xfeat-dev-local-postgres",
        ))
        .dbname("xfeat")
        .application_name("xfeat-store-xf9-spike");
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn xtdb_connect(database: &str) -> Result<Client, TestError> {
    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(xtdb_port())
        .user("xtdb")
        .dbname(database)
        .application_name("xfeat-store-xf9-spike");
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn http_get_path(base_url: &str, path: &str) -> Result<(u16, String), TestError> {
    let host_port = base_url
        .strip_prefix("http://")
        .unwrap_or(base_url)
        .trim_end_matches('/');
    let mut stream = TcpStream::connect(host_port).await?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: {host_port}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| test_error("malformed HTTP response"))?;
    let header_text = std::str::from_utf8(&raw[..header_end])?;
    let status = header_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| test_error("missing HTTP status"))?;
    let body = String::from_utf8_lossy(&raw[header_end + 4..]).into_owned();
    Ok((status, body))
}

async fn fetch_xtdb_metrics() -> Result<String, TestError> {
    let (status, body) = http_get_path(&xtdb_health_url(), "/metrics").await?;
    if status != 200 {
        return Err(test_error(format!("XTDB metrics returned HTTP {status}")));
    }
    Ok(body)
}

fn metric_value(body: &str, metric: &str, db: Option<&str>) -> Option<f64> {
    for line in body.lines() {
        if line.starts_with('#') || !line.starts_with(metric) {
            continue;
        }
        if let Some(db) = db
            && !line.contains(&format!("db=\"{db}\""))
        {
            continue;
        }
        let rest = line.strip_prefix(metric)?;
        let Some(next) = rest.chars().next() else {
            continue;
        };
        if next != '{' && !next.is_whitespace() {
            continue;
        }
        return line.split_whitespace().last()?.parse::<f64>().ok();
    }
    None
}

fn epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn stage_receipt_digest(stage: &str, request_id: Uuid) -> [u8; 32] {
    sha256_bytes(format!("{stage}:{request_id}").as_bytes())
}

const TENANT_KEY_ID: &str = "spike-k1";
const TENANT_KEY: [u8; 32] = [0x5a; 32];

async fn seed_tenant_keyring(pg: &Client) -> Result<(), TestError> {
    pg.execute(
        "DELETE FROM tenant_context_keyring WHERE key_id <> $1",
        &[&TENANT_KEY_ID],
    )
    .await?;
    pg.execute(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE SET key_material = EXCLUDED.key_material, is_active = true",
        &[&TENANT_KEY_ID, &TENANT_KEY.as_slice()],
    )
    .await?;
    Ok(())
}

fn tenant_signer() -> TenantContextSigner {
    TenantContextSigner::new(TENANT_KEY_ID, TENANT_KEY)
}

async fn advance_erasure(
    pg: &mut Client,
    organization_id: Uuid,
    principal: &str,
    request_id: Uuid,
    stage: &str,
    receipt: [u8; 32],
    erasure_tx_id: Option<i64>,
) -> Result<(), TestError> {
    let signer = tenant_signer();
    let tx = pg.transaction().await?;
    signer
        .set_context(
            &tx,
            &TenantContext::service(organization_id, principal, Uuid::now_v7().to_string()),
        )
        .await?;
    let verified_at = Utc::now();
    let receipt_bytes: &[u8] = &receipt;
    tx.query(
        "SELECT advance_erasure_request($1::UUID, $2::TEXT, $3::BYTEA, $4::TIMESTAMPTZ, $5::BIGINT)",
        &[&request_id, &stage, &receipt_bytes, &verified_at, &erasure_tx_id],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn erasure_ledger() -> Result<ErasureLedger, TestError> {
    let s3 = worm_s3()?;
    Ok(ErasureLedger::new(
        s3,
        ErasureLedger::signing_key_for_tests(),
        "spike-erasure-k1",
        365,
    ))
}

async fn insert_organization_fixture(
    pg: &Client,
    organization_id: Uuid,
    owner_user_id: Uuid,
    member_user_id: Uuid,
    organization_member_id: Uuid,
) -> Result<(), TestError> {
    let database_name = organization_database_name(organization_id);
    let slug = format!("spike-{organization_id}");
    pg.execute(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, provisioning_status) \
         VALUES ($1, $2, $3, 'shared_cluster', 'spike-shared', $4, 'active')",
        &[&organization_id, &slug, &slug, &database_name],
    )
    .await?;
    for (user_id, role) in [
        (owner_user_id, "organization_owner"),
        (member_user_id, "organization_member"),
    ] {
        pg.execute(
            "INSERT INTO users (id, oidc_issuer, oidc_subject) VALUES ($1, 'spike', $2)",
            &[&user_id, &user_id.to_string()],
        )
        .await?;
        let profile_member_id = if user_id == member_user_id {
            organization_member_id
        } else {
            Uuid::now_v7()
        };
        pg.execute(
            "INSERT INTO organization_user_profiles \
             (organization_id, user_id, organization_member_id, email, display_name, pseudonym_salt) \
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                &organization_id,
                &user_id,
                &profile_member_id,
                &format!("{role}-{user_id}@spike.invalid"),
                &format!("Spike {role}"),
                &vec![0x42_u8; 32],
            ],
        )
        .await?;
        pg.execute(
            "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, $3)",
            &[&organization_id, &user_id, &role],
        )
        .await?;
    }
    Ok(())
}

fn xtdb_kafka_config(organization_id: Uuid) -> SecondaryDatabaseConfig {
    SecondaryDatabaseConfig::KafkaS3(KafkaS3Config {
        cluster_alias: "kafkaCluster".to_string(),
        topic: format!("xtdb-organization-{organization_id}"),
        replica_topic: format!("xtdb-organization-{organization_id}-replica"),
        auto_create_topic: true,
        bucket: "xfeat-xtdb".to_string(),
        prefix: organization_storage_prefix(organization_id),
        remote_alias: "s3Remote".to_string(),
        endpoint: "http://seaweedfs:8333".to_string(),
        region: "us-east-1".to_string(),
        path_style_access_enabled: true,
    })
}

async fn attach_organization_database(
    admin: &Client,
    organization_id: Uuid,
) -> Result<(String, Client), TestError> {
    let database_name = organization_database_name(organization_id);
    let config = xtdb_kafka_config(organization_id);
    admin
        .batch_execute(&config.attach_database_sql(&database_name))
        .await?;
    let client = xtdb_connect(&database_name).await?;
    Ok((database_name, client))
}

fn error_code(error: &tokio_postgres::Error) -> Option<String> {
    let db_error = error.as_db_error()?;
    if let Some(detail) = db_error.detail()
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(detail)
        && let Some(code) = value.get("code").and_then(|value| value.as_str())
    {
        return Some(code.to_string());
    }
    Some(format!(
        "sqlstate:{}:{}",
        db_error.code().code(),
        db_error.message()
    ))
}

async fn wait_for_detached(
    admin: &Client,
    database_name: &str,
) -> Result<(usize, StdDuration), TestError> {
    let probe_sql = format!("ATTACH DATABASE {database_name} WITH $$ partitions: 2 $$;");
    let started = Instant::now();
    let deadline = started + StdDuration::from_secs(30);
    let mut attempts = 0_usize;
    loop {
        attempts += 1;
        match admin.batch_execute(&probe_sql).await {
            Ok(()) => return Err(test_error("teardown probe unexpectedly attached database")),
            Err(error) => {
                let code = error_code(&error);
                if code.as_deref() == Some("xtdb/multi-partition-not-yet-enabled") {
                    return Ok((attempts, started.elapsed()));
                }
                if code.as_deref() != Some("xtdb/db-being-detached") {
                    return Err(Box::new(error));
                }
            }
        }
        if Instant::now() > deadline {
            return Err(test_error(format!(
                "timed out waiting for database {database_name} teardown"
            )));
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
}

async fn delete_s3_prefix(s3: &S3Client, prefix: &str) -> Result<usize, TestError> {
    let listed = s3.list_objects(prefix).await?;
    let mut deleted = 0_usize;
    for key in listed.keys {
        let response = s3.delete_object(&key).await?;
        if !(200..300).contains(&response.status) {
            return Err(test_error(format!(
                "delete {key} returned HTTP {}",
                response.status
            )));
        }
        deleted += 1;
    }
    Ok(deleted)
}

fn utility_image() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_PG_IMAGE",
        "pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837",
    )
}

fn repository_root() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_REPOSITORY_ROOT",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../.."),
    )
}

fn backup_volume() -> String {
    env_or("XFEAT_STORE_SPIKE_BACKUP_VOLUME", "xfeat-xf9-backup")
}

fn network_name() -> String {
    env_or("XFEAT_STORE_SPIKE_NETWORK", "xfeat-xf9-net")
}

fn s3_data_container_name() -> String {
    env_or("XFEAT_STORE_SPIKE_S3_DATA_CONTAINER", "xfeat-xf9-s3-data")
}

fn s3_data_volume_name() -> String {
    env_or("XFEAT_STORE_SPIKE_S3_DATA_VOLUME", "xfeat-xf9-s3-data")
}

fn kafka_container_name() -> String {
    env_or("XFEAT_STORE_SPIKE_KAFKA_CONTAINER", "xfeat-xf9-kafka")
}

fn kafka_volume_name() -> String {
    env_or("XFEAT_STORE_SPIKE_KAFKA_VOLUME", "xfeat-xf9-kafka-data")
}

fn pg_container_name() -> String {
    env_or("XFEAT_STORE_SPIKE_PG_CONTAINER", "xfeat-xf9-pg")
}

fn pg_restore_volume_name() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_PG_RESTORE_VOLUME",
        "xfeat-xf9-pg-restore-data",
    )
}

fn xtdb_container_name() -> String {
    env_or("XFEAT_STORE_SPIKE_XTDB_CONTAINER", "xfeat-xf9-xtdb")
}

fn xtdb_image() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_XTDB_IMAGE",
        "ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c",
    )
}

fn seaweed_image() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_SEAWEED_IMAGE",
        "chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef",
    )
}

fn kafka_image() -> String {
    env_or(
        "XFEAT_STORE_SPIKE_KAFKA_IMAGE",
        "apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f",
    )
}

fn pg_image() -> String {
    utility_image()
}

fn snapshot_volume(volume: &str, archive_name: &str) -> Result<(), TestError> {
    let backup = backup_volume();
    let image = utility_image();
    docker(&[
        "run",
        "--rm",
        "-v",
        &format!("{volume}:/from:ro"),
        "-v",
        &format!("{backup}:/to"),
        &image,
        "bash",
        "-c",
        &format!("tar -C /from -cpzf /to/{archive_name} ."),
    ])?;
    Ok(())
}

fn restore_volume(volume: &str, archive_name: &str) -> Result<(), TestError> {
    let _ = docker(&["volume", "rm", "-f", volume]);
    docker(&["volume", "create", volume])?;
    let backup = backup_volume();
    let image = utility_image();
    docker(&[
        "run",
        "--rm",
        "-v",
        &format!("{volume}:/to"),
        "-v",
        &format!("{backup}:/from:ro"),
        &image,
        "bash",
        "-c",
        &format!("tar -C /to -xpzf /from/{archive_name} ."),
    ])?;
    Ok(())
}

fn wait_http_status(
    url: &str,
    path: &str,
    expected: u16,
    timeout_secs: u64,
) -> Result<(), TestError> {
    let deadline = Instant::now() + StdDuration::from_secs(timeout_secs);
    loop {
        let status = Command::new("curl")
            .args([
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "2",
            ])
            .arg(format!("{url}{path}"))
            .output()
            .ok()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string());
        if status.as_deref() == Some(&expected.to_string()) {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(test_error(format!(
                "timed out waiting for {url}{path} to return {expected}"
            )));
        }
        std::thread::sleep(StdDuration::from_millis(250));
    }
}

fn xtdb_container_logs() -> String {
    Command::new("docker")
        .args(["logs", &xtdb_container_name()])
        .output()
        .map(|output| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
        .unwrap_or_default()
}

fn xtdb_node_started_count() -> usize {
    xtdb_container_logs().matches("Node started").count()
}

async fn xtdb_pgwire_probe() -> bool {
    let Ok(Ok(client)) =
        tokio::time::timeout(StdDuration::from_secs(2), xtdb_connect("xtdb")).await
    else {
        return false;
    };
    matches!(
        tokio::time::timeout(StdDuration::from_secs(2), client.simple_query("SELECT 1")).await,
        Ok(Ok(_))
    )
}

// D7: `/healthz/ready` alone is not a startup gate for the Kafka/S3 primary
// (it did not respond on an empty primary Kafka database while pgwire and the
// node were healthy). Wait for a new `Node started` log line and a real pgwire
// query; production composite readiness remains XF-30/XF-60.
async fn wait_xtdb_health(
    phase: &str,
    prior_node_started: usize,
    timeout_secs: u64,
) -> Result<(), TestError> {
    let deadline = Instant::now() + StdDuration::from_secs(timeout_secs);
    loop {
        if xtdb_node_started_count() > prior_node_started && xtdb_pgwire_probe().await {
            return Ok(());
        }
        if Instant::now() > deadline {
            let logs = xtdb_container_logs();
            return Err(test_error(format!(
                "XTDB {phase} within {timeout_secs}s (waiting for a new 'Node started' log line and a pgwire SELECT 1 probe):\n{logs}"
            )));
        }
        tokio::time::sleep(StdDuration::from_millis(250)).await;
    }
}

fn wait_kafka_ready() -> Result<(), TestError> {
    let container = kafka_container_name();
    let deadline = Instant::now() + StdDuration::from_secs(90);
    loop {
        if let Ok(output) = Command::new("docker")
            .args([
                "exec",
                &container,
                "/opt/kafka/bin/kafka-broker-api-versions.sh",
                "--bootstrap-server",
                "127.0.0.1:9092",
            ])
            .output()
            && output.status.success()
        {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(test_error("Kafka did not become ready"));
        }
        std::thread::sleep(StdDuration::from_millis(500));
    }
}

async fn wait_pg_promoted() -> Result<(), TestError> {
    let deadline = Instant::now() + StdDuration::from_secs(90);
    loop {
        if let Ok(client) = pg_connect().await
            && let Ok(row) = client
                .query_one("SELECT pg_is_in_recovery() AS in_recovery", &[])
                .await
        {
            let in_recovery: bool = row.get("in_recovery");
            if !in_recovery {
                return Ok(());
            }
        }
        if Instant::now() > deadline {
            let logs = Command::new("docker")
                .args(["logs", "--tail", "120", &pg_container_name()])
                .output()
                .map(|output| {
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                })
                .unwrap_or_default();
            return Err(test_error(format!(
                "PostgreSQL did not finish PITR promotion:\n{logs}"
            )));
        }
        tokio::time::sleep(StdDuration::from_millis(250)).await;
    }
}

fn start_s3_data_container() -> Result<(), TestError> {
    let container = s3_data_container_name();
    let volume = s3_data_volume_name();
    let network = network_name();
    let access_key = env_or("XFEAT_STORE_SPIKE_S3_ACCESS_KEY", "xfeat-dev-s3-access-key");
    let secret_key = env_or("XFEAT_STORE_SPIKE_S3_SECRET_KEY", "xfeat-dev-s3-secret-key");
    docker(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        &network,
        "--network-alias",
        "seaweedfs",
        "-p",
        "127.0.0.1:18333:8333",
        "-p",
        "127.0.0.1:18888:8888",
        "-p",
        "127.0.0.1:19333:9333",
        "-v",
        &format!("{volume}:/data"),
        "-e",
        &format!("AWS_ACCESS_KEY_ID={access_key}"),
        "-e",
        &format!("AWS_SECRET_ACCESS_KEY={secret_key}"),
        "-e",
        "S3_REGION=us-east-1",
        &seaweed_image(),
        "server",
        "-ip=seaweedfs",
        "-ip.bind=0.0.0.0",
        "-master.port=9333",
        "-master.telemetry=false",
        "-volume.port=8080",
        "-filer",
        "-filer.port=8888",
        "-s3",
        "-s3.port=8333",
        "-s3.ip.bind=0.0.0.0",
    ])?;
    wait_http_status("http://127.0.0.1:18888", "/", 200, 90)?;
    wait_http_status("http://127.0.0.1:18333", "/", 403, 90)?;
    Ok(())
}

fn start_kafka_container() -> Result<(), TestError> {
    let container = kafka_container_name();
    let volume = kafka_volume_name();
    let network = network_name();
    docker(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        &network,
        "--network-alias",
        "kafka",
        "-p",
        "127.0.0.1:19092:9092",
        "-v",
        &format!("{volume}:/var/lib/kafka/data"),
        "-e",
        "KAFKA_NODE_ID=1",
        "-e",
        "KAFKA_PROCESS_ROLES=broker,controller",
        "-e",
        "KAFKA_LISTENERS=PLAINTEXT://:9092,CONTROLLER://:9093",
        "-e",
        "KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://kafka:9092",
        "-e",
        "KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER",
        "-e",
        "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
        "-e",
        "KAFKA_CONTROLLER_QUORUM_VOTERS=1@kafka:9093",
        "-e",
        "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1",
        "-e",
        "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1",
        "-e",
        "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1",
        "-e",
        "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0",
        "-e",
        "KAFKA_NUM_PARTITIONS=1",
        "-e",
        "KAFKA_LOG_DIRS=/var/lib/kafka/data",
        &kafka_image(),
    ])?;
    wait_kafka_ready()?;
    Ok(())
}

fn start_xtdb_container() -> Result<(), TestError> {
    let container = xtdb_container_name();
    let network = network_name();
    let fixture = format!(
        "{}/crates/xfeat-store/tests/fixtures/xtdb-xf9.yaml",
        repository_root()
    );
    let access_key = env_or("XFEAT_STORE_SPIKE_S3_ACCESS_KEY", "xfeat-dev-s3-access-key");
    let secret_key = env_or("XFEAT_STORE_SPIKE_S3_SECRET_KEY", "xfeat-dev-s3-secret-key");
    docker(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        &network,
        "--network-alias",
        "xtdb",
        "-p",
        "127.0.0.1:15436:5432",
        "-p",
        "127.0.0.1:18081:8080",
        "-v",
        &format!("{fixture}:/config/config.yaml:ro"),
        "-e",
        "KAFKA_BOOTSTRAP_SERVERS=kafka:9092",
        "-e",
        "XTDB_LOG_TOPIC=xtdb-log",
        "-e",
        "XTDB_REPLICA_LOG_TOPIC=xtdb-log-replica",
        "-e",
        "XTDB_S3_BUCKET=xfeat-xtdb",
        "-e",
        "XTDB_S3_ENDPOINT=http://seaweedfs:8333",
        "-e",
        "AWS_REGION=us-east-1",
        "-e",
        &format!("AWS_ACCESS_KEY_ID={access_key}"),
        "-e",
        &format!("AWS_SECRET_ACCESS_KEY={secret_key}"),
        &xtdb_image(),
        "-f",
        "/config/config.yaml",
    ])?;
    Ok(())
}

async fn wait_compaction_confirmation(
    database_name: &str,
    erase_epoch: f64,
    baseline_compactor_jobs: f64,
) -> Result<(f64, f64, f64), TestError> {
    let deadline = Instant::now() + StdDuration::from_secs(45);
    loop {
        let metrics = fetch_xtdb_metrics().await?;
        let upload = metric_value(
            &metrics,
            "xtdb_block_last_upload_time_seconds",
            Some(database_name),
        )
        .ok_or_else(|| test_error("missing block upload metric"))?;
        let job_count =
            metric_value(&metrics, "compactor_job_timer_seconds_count", None).unwrap_or(0.0);
        let jobs_available =
            metric_value(&metrics, "compactor_jobs_available", None).unwrap_or(1.0);
        if upload > erase_epoch && job_count > baseline_compactor_jobs && jobs_available == 0.0 {
            return Ok((upload, job_count, jobs_available));
        }
        if Instant::now() > deadline {
            return Err(test_error(format!(
                "timed out waiting for compaction: upload={upload} erase_epoch={erase_epoch} jobs={job_count} baseline={baseline_compactor_jobs} available={jobs_available}"
            )));
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "requires the XF-9 spike stack started by mise run spike:xf9:test"]
async fn worm_object_lock_and_signed_segments() -> TestResult {
    let s3 = worm_s3()?;
    let lock = s3.get_bucket_object_lock(WORM_BUCKET).await?;
    if !lock.enabled {
        return Err(test_error(
            "xfeat-audit-worm must be created with -withLock",
        ));
    }
    let versioning = s3.get_bucket_versioning(WORM_BUCKET).await?;
    if versioning != "Enabled" {
        return Err(test_error(format!(
            "expected bucket versioning Enabled, got {versioning:?}"
        )));
    }
    println!("WORM bucket: object_lock=enabled versioning=Enabled");

    let key = format!("spike-worm-test/{}/compliance.jsonl", Uuid::now_v7());
    let retain_until = (Utc::now() + Duration::days(365))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let put = s3
        .put_object(
            &key,
            b"{\"segment\":\"compliance\"}\n",
            &[
                ("x-amz-object-lock-mode", "COMPLIANCE"),
                ("x-amz-object-lock-retain-until-date", retain_until.as_str()),
                ("x-amz-object-lock-legal-hold", "ON"),
            ],
        )
        .await?;
    if put.status != 200 {
        return Err(test_error(format!(
            "PUT compliance segment returned {}",
            put.status
        )));
    }
    let version_id = put
        .header("x-amz-version-id")
        .ok_or_else(|| test_error("PUT did not return x-amz-version-id"))?
        .to_string();
    let retention = s3.get_object_retention(&key, Some(&version_id)).await?;
    if retention.mode != "COMPLIANCE" || retention.retain_until_date != retain_until {
        return Err(test_error(format!(
            "unexpected retention: {} until {}",
            retention.mode, retention.retain_until_date
        )));
    }
    let legal_hold = s3.get_object_legal_hold(&key, Some(&version_id)).await?;
    if legal_hold != "ON" {
        return Err(test_error(format!(
            "expected legal hold ON, got {legal_hold:?}"
        )));
    }
    let delete = s3
        .delete_object_version(WORM_BUCKET, &key, &version_id, false)
        .await?;
    if delete.status != 403 {
        return Err(test_error(format!(
            "expected delete of COMPLIANCE version to be denied with 403, got {}",
            delete.status
        )));
    }
    let bypass_delete = s3
        .delete_object_version(WORM_BUCKET, &key, &version_id, true)
        .await?;
    if bypass_delete.status != 403 {
        return Err(test_error(format!(
            "expected bypass-governance delete to be denied with 403, got {}",
            bypass_delete.status
        )));
    }
    let shorten = s3
        .put_object_retention(&key, "COMPLIANCE", "2027-01-01T00:00:00Z")
        .await?;
    if shorten.status != 403 {
        return Err(test_error(format!(
            "expected shortening COMPLIANCE retention to be denied with 403, got {}",
            shorten.status
        )));
    }
    let downgrade = s3
        .put_object_retention(&key, "GOVERNANCE", "2027-01-01T00:00:00Z")
        .await?;
    if downgrade.status != 403 {
        return Err(test_error(format!(
            "expected changing COMPLIANCE to GOVERNANCE to be denied with 403, got {}",
            downgrade.status
        )));
    }
    let retention_after = s3.get_object_retention(&key, Some(&version_id)).await?;
    if retention_after.mode != "COMPLIANCE" || retention_after.retain_until_date != retain_until {
        return Err(test_error("retention changed after denied mutation"));
    }
    println!(
        "WORM compliance: mode=COMPLIANCE legal_hold=ON delete_denied=403 bypass_denied=403 shorten_denied=403 mode_switch_denied=403"
    );

    let hold_key = format!("spike-worm-test/{}/legal-hold.jsonl", Uuid::now_v7());
    let hold_put = s3
        .put_object(
            &hold_key,
            b"{\"segment\":\"legal-hold\"}\n",
            &[("x-amz-object-lock-legal-hold", "ON")],
        )
        .await?;
    let hold_version = hold_put
        .header("x-amz-version-id")
        .ok_or_else(|| test_error("PUT legal hold object did not return version id"))?
        .to_string();
    let hold_delete = s3
        .delete_object_version(WORM_BUCKET, &hold_key, &hold_version, false)
        .await?;
    if hold_delete.status != 403 {
        return Err(test_error(format!(
            "expected legal hold delete denial, got {}",
            hold_delete.status
        )));
    }
    let release = s3.put_object_legal_hold(&hold_key, "OFF").await?;
    if release.status != 200 {
        return Err(test_error(format!(
            "expected legal hold release to succeed with 200, got {}",
            release.status
        )));
    }
    let release_delete = s3
        .delete_object_version(WORM_BUCKET, &hold_key, &hold_version, false)
        .await?;
    if release_delete.status != 204 {
        return Err(test_error(format!(
            "expected delete after legal-hold release to succeed with 204, got {}",
            release_delete.status
        )));
    }
    println!("WORM legal hold: held_delete_denied=403 released_delete=204");

    let signing_key: SigningKey = ErasureLedger::signing_key_for_tests();
    let ledger = ErasureLedger::new(s3.clone(), signing_key, "spike-erasure-k1", 365);
    let organization_id = Uuid::now_v7();
    let erasure_request_id = Uuid::now_v7();
    let target_id = Uuid::now_v7();
    let member_id = Uuid::now_v7();
    let stage = LedgerStage::Requested;
    let payload = LedgerEventPayload {
        schema_version: 1,
        event_id: LedgerEventPayload::deterministic_event_id(erasure_request_id, stage),
        erasure_request_id,
        organization_id,
        stage,
        subject_kind: "user_pii".to_string(),
        target_ids: vec![target_id],
        organization_member_ids: vec![member_id],
        erasure_tx_id: None,
        recorded_at: Utc::now(),
    };
    let (event, receipt) = ledger.append_event(&payload).await?;
    if event.payload != payload {
        return Err(test_error("ledger append returned a different payload"));
    }
    if receipt.event_id() != payload.event_id || receipt.organization_id() != organization_id {
        return Err(test_error("ledger receipt metadata mismatch"));
    }
    if receipt.segment_version_id().is_empty() || receipt.receipt_sha256_bytes()?.len() != 32 {
        return Err(test_error("ledger receipt missing version or digest"));
    }
    let segment_key = ErasureLedger::segment_key(organization_id, &payload.event_id);
    let stored = s3.get_object(&segment_key).await?;
    let stored_retention = s3
        .get_object_retention(&segment_key, Some(receipt.segment_version_id()))
        .await?;
    if stored_retention.mode != "COMPLIANCE" {
        return Err(test_error(
            "ledger segment is not under COMPLIANCE retention",
        ));
    }
    let stored_hold = s3
        .get_object_legal_hold(&segment_key, Some(receipt.segment_version_id()))
        .await?;
    if stored_hold != "ON" {
        return Err(test_error("ledger segment is not under legal hold"));
    }
    let (event_again, receipt_again) = ledger.append_event(&payload).await?;
    if event_again.payload.event_id != payload.event_id
        || receipt_again.segment_version_id() != receipt.segment_version_id()
    {
        return Err(test_error("idempotent ledger append created a new version"));
    }
    let verified = ledger
        .load_verified_events(&format!("organizations/{organization_id}/"))
        .await?;
    if verified.len() != 1 || verified[0].0.payload != payload {
        return Err(test_error(format!(
            "expected one verified ledger event, got {}",
            verified.len()
        )));
    }
    let event_id_prefix: String = payload.event_id.chars().take(12).collect();
    println!(
        "erasure ledger: event_id_prefix={event_id_prefix} version={} signature_verified=true receipt_sha256_present=true",
        receipt.segment_version_id(),
    );

    // Overwriting the current version must not change the fact that the signed
    // segment bytes no longer match the signature stored in the sidecar.
    let tampered = s3
        .put_object(&segment_key, b"{\"tampered\":true}", &[])
        .await?;
    if tampered.status != 200 {
        return Err(test_error(
            "expected SeaweedFS versioning to allow a new version",
        ));
    }
    let tampered_verified = ledger
        .load_verified_events(&format!("organizations/{organization_id}/"))
        .await;
    if tampered_verified.is_ok() {
        return Err(test_error(
            "tampered current ledger segment must fail signed verification",
        ));
    }
    let old_original = s3
        .get_object_in_bucket(
            WORM_BUCKET,
            &segment_key,
            Some(receipt.segment_version_id()),
        )
        .await?;
    if old_original.body != stored.body {
        return Err(test_error("original WORM version was not preserved"));
    }
    println!(
        "erasure ledger tamper check: tampered_current_rejected=true original_version_preserved=true"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the XF-9 spike stack started by mise run spike:xf9:test"]
async fn organization_purge_and_async_detach() -> TestResult {
    let mut pg = pg_connect().await?;
    seed_tenant_keyring(&pg).await?;
    pg.execute(
        "INSERT INTO xtdb_clusters (id, isolation_mode, log_backend, pgwire_dsn_secret_name) \
         VALUES ('spike-shared', 'shared_cluster', 'kafka', 'spike-dsn') \
         ON CONFLICT (id) DO NOTHING",
        &[],
    )
    .await?;

    let admin = xtdb_connect("xtdb").await?;
    let organization_a = Uuid::now_v7();
    let organization_b = Uuid::now_v7();
    let owner_a = Uuid::now_v7();
    let member_a = Uuid::now_v7();
    let member_id_a = Uuid::now_v7();
    let owner_b = Uuid::now_v7();
    let member_b = Uuid::now_v7();
    let member_id_b = Uuid::now_v7();
    insert_organization_fixture(&pg, organization_a, owner_a, member_a, member_id_a).await?;
    insert_organization_fixture(&pg, organization_b, owner_b, member_b, member_id_b).await?;

    let (database_a, xtdb_a) = attach_organization_database(&admin, organization_a).await?;
    let (database_b, xtdb_b) = attach_organization_database(&admin, organization_b).await?;
    let marker_a = format!("organization-purge-secret-{organization_a}");
    let marker_b = format!("organization-keep-secret-{organization_b}");
    let task_a = Uuid::now_v7();
    let task_b = Uuid::now_v7();
    let key_reference_a = format!("kms://xtdb/storage/{organization_a}");
    let key_reference_b = format!("kms://xtdb/storage/{organization_b}");
    for (client, organization, member_id, task_id, marker, key_reference) in [
        (
            &xtdb_a,
            organization_a,
            member_id_a,
            task_a,
            marker_a.as_str(),
            key_reference_a.as_str(),
        ),
        (
            &xtdb_b,
            organization_b,
            member_id_b,
            task_b,
            marker_b.as_str(),
            key_reference_b.as_str(),
        ),
    ] {
        client
            .batch_execute(
                "CREATE TABLE tasks (_id, organization_id, title, created_by_organization_member_id); \
                 CREATE TABLE organization_controls (_id, organization_id, xtdb_storage_kms_key_reference, worker_cache_kms_key_reference, cache_epoch);",
            )
            .await?;
        client
            .batch_execute(&format!(
                "INSERT INTO tasks RECORDS {{ _id: UUID '{task_id}', organization_id: UUID '{organization}', title: {}, created_by_organization_member_id: UUID '{member_id}' }}; \
                 INSERT INTO organization_controls RECORDS {{ _id: {}, organization_id: UUID '{organization}', xtdb_storage_kms_key_reference: {}, worker_cache_kms_key_reference: NULL, cache_epoch: 0::BIGINT }};",
                sql_literal(marker),
                sql_literal(&format!("organization:{organization}")),
                sql_literal(key_reference),
            ))
            .await?;
    }

    let blobs = data_s3("xfeat-blobs")?;
    let xtdb_store = data_s3("xfeat-xtdb")?;
    let blob_key_a = format!("organizations/{organization_a}/pty/recording.enc");
    let staging_key_a = format!("organizations/{organization_a}/staging/pending.bin");
    let blob_key_b = format!("organizations/{organization_b}/pty/recording.enc");
    blobs
        .put_object(&blob_key_a, marker_a.as_bytes(), &[])
        .await?;
    blobs
        .put_object(&staging_key_a, b"staging-secret", &[])
        .await?;
    blobs
        .put_object(&blob_key_b, marker_b.as_bytes(), &[])
        .await?;

    for (organization, member_id, blob_key) in [
        (organization_a, member_id_a, blob_key_a.as_str()),
        (organization_b, member_id_b, blob_key_b.as_str()),
    ] {
        pg.execute(
            "INSERT INTO subject_s3_keys (organization_id, organization_member_id, dek_encrypted, key_version, is_destroyed) \
             VALUES ($1, $2, $3, 1, false)",
            &[&organization, &member_id, &vec![0x77_u8; 48]],
        )
        .await?;
        pg.execute(
            "INSERT INTO s3_blob_references (organization_id, s3_key, entity_type, entity_id, state, pinned_until) \
             VALUES ($1, $2, 'pty_recording', $3, 'pinned', now() + interval '30 days')",
            &[&organization, &blob_key, &Uuid::now_v7()],
        )
        .await?;
    }

    let insert_epoch = epoch_seconds();
    let upload_deadline = Instant::now() + StdDuration::from_secs(45);
    loop {
        let metrics = fetch_xtdb_metrics().await?;
        let upload_a = metric_value(
            &metrics,
            "xtdb_block_last_upload_time_seconds",
            Some(&database_a),
        )
        .unwrap_or(0.0);
        let upload_b = metric_value(
            &metrics,
            "xtdb_block_last_upload_time_seconds",
            Some(&database_b),
        )
        .unwrap_or(0.0);
        if upload_a >= insert_epoch && upload_b >= insert_epoch {
            break;
        }
        if Instant::now() > upload_deadline {
            return Err(test_error("timed out waiting for XTDB block uploads"));
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    let baseline_compactor_jobs = metric_value(
        &fetch_xtdb_metrics().await?,
        "compactor_job_timer_seconds_count",
        None,
    )
    .unwrap_or(0.0);

    // Step 1: owner requests organization purge; create the external ledger
    // `requested` event and verify its WORM read-after-write receipt.
    let request_id = {
        let signer = tenant_signer();
        let tx = pg.transaction().await?;
        signer
            .set_context(
                &tx,
                &TenantContext::interactive_user(
                    organization_a,
                    owner_a,
                    Uuid::now_v7().to_string(),
                ),
            )
            .await?;
        let row = tx
            .query_one("SELECT mark_organization_purging()", &[])
            .await?;
        let request_id: Uuid = row.get(0);
        tx.commit().await?;
        request_id
    };
    let ledger = erasure_ledger()?;
    let requested_payload = LedgerEventPayload {
        schema_version: 1,
        event_id: LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Requested),
        erasure_request_id: request_id,
        organization_id: organization_a,
        stage: LedgerStage::Requested,
        subject_kind: "organization_purge".to_string(),
        target_ids: Vec::new(),
        organization_member_ids: Vec::new(),
        erasure_tx_id: None,
        recorded_at: Utc::now(),
    };
    let (_, requested_receipt) = ledger.append_event(&requested_payload).await?;
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "requested",
        requested_receipt.receipt_sha256_bytes()?,
        None,
    )
    .await?;
    let requested_event_prefix: String = requested_payload.event_id.chars().take(12).collect();
    println!(
        "organization purge requested: request_id={request_id} ledger_event_prefix={requested_event_prefix} receipt_sha256_present=true"
    );

    // Capture the opaque XTDB storage key reference BEFORE ERASE.
    let key_reference_row = xtdb_a
        .query_one(
            &format!(
                "SELECT xtdb_storage_kms_key_reference FROM organization_controls WHERE organization_id = UUID '{organization_a}'"
            ),
            &[],
        )
        .await?;
    let captured_key_reference: String = key_reference_row.get(0);
    if captured_key_reference != key_reference_a {
        return Err(test_error("captured the wrong XTDB storage key reference"));
    }
    {
        let signer = tenant_signer();
        let tx = pg.transaction().await?;
        signer
            .set_context(
                &tx,
                &TenantContext::service(
                    organization_a,
                    "organization_purge",
                    Uuid::now_v7().to_string(),
                ),
            )
            .await?;
        tx.query(
            "SELECT record_organization_xtdb_storage_kms_key_reference($1::UUID, $2::TEXT)",
            &[&request_id, &captured_key_reference],
        )
        .await?;
        tx.commit().await?;
    }

    // Step 3: ERASE all organization data in XTDB and record the tx id.
    let as_of_before = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let erase_epoch = epoch_seconds();
    xtdb_a
        .batch_execute(&format!(
            "ERASE FROM tasks WHERE organization_id = UUID '{organization_a}'; \
             ERASE FROM organization_controls WHERE organization_id = UUID '{organization_a}';"
        ))
        .await?;
    let tx_row = xtdb_a
        .query_one(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id DESC LIMIT 1",
            &[],
        )
        .await?;
    let erasure_tx_id: i64 = tx_row.get("tx_id");
    let history_rows = xtdb_a
        .query(
            &format!(
                "SELECT COUNT(*) AS count FROM tasks FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE organization_id = UUID '{organization_a}'"
            ),
            &[],
        )
        .await?;
    let history_a: i64 = history_rows[0].try_get("count")?;
    let as_of_rows = xtdb_a
        .query(
            &format!(
                "SELECT COUNT(*) AS count FROM tasks FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR ALL VALID_TIME WHERE organization_id = UUID '{organization_a}'"
            ),
            &[&as_of_before],
        )
        .await?;
    let as_of_a: i64 = as_of_rows[0].try_get("count")?;
    let current_rows = xtdb_a
        .query(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE organization_id = UUID '{organization_a}'"),
            &[],
        )
        .await?;
    let current_a: i64 = current_rows[0].try_get("count")?;
    if current_a != 0 || history_a != 0 || as_of_a != 0 {
        return Err(test_error(format!(
            "ERASE did not remove all target versions: current={current_a} history={history_a} as_of={as_of_a}"
        )));
    }
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "xtdb_erased",
        stage_receipt_digest("xtdb_erased", request_id),
        Some(erasure_tx_id),
    )
    .await?;
    println!(
        "organization purge xtdb_erased: tx_id={erasure_tx_id} current={current_a} history={history_a} as_of={as_of_a}"
    );

    // Step 4: delete all xfeat-blobs objects for organization A (including
    // staging) and destroy the subject DEKs; organization B must survive.
    let deleted_blobs =
        delete_s3_prefix(&blobs, &format!("organizations/{organization_a}/")).await?;
    let remaining_a = blobs
        .list_objects(&format!("organizations/{organization_a}/"))
        .await?;
    if !remaining_a.keys.is_empty() || deleted_blobs < 2 {
        return Err(test_error(format!(
            "organization A blobs were not fully deleted: deleted={deleted_blobs} remaining={}",
            remaining_a.keys.len()
        )));
    }
    let kept_b = blobs
        .list_objects(&format!("organizations/{organization_b}/"))
        .await?;
    if kept_b.keys.len() != 1 {
        return Err(test_error(format!(
            "organization B blobs changed during purge: {:?}",
            kept_b.keys
        )));
    }
    pg.execute(
        "UPDATE subject_s3_keys SET is_destroyed = true, dek_encrypted = NULL, destroyed_at = now() \
         WHERE organization_id = $1",
        &[&organization_a],
    )
    .await?;
    pg.execute(
        "DELETE FROM s3_blob_references WHERE organization_id = $1",
        &[&organization_a],
    )
    .await?;
    let destroyed_keys: bool = pg
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM subject_s3_keys WHERE organization_id = $1 AND is_destroyed AND dek_encrypted IS NULL) AS present",
            &[&organization_a],
        )
        .await?
        .get("present");
    if !destroyed_keys {
        return Err(test_error("organization A subject DEK was not destroyed"));
    }
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "s3_cleaned",
        stage_receipt_digest("s3_cleaned", request_id),
        None,
    )
    .await?;
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "worker_cache_not_provisioned",
        stage_receipt_digest("worker_cache_not_provisioned", request_id),
        None,
    )
    .await?;
    println!(
        "organization purge s3_cleaned: deleted_blobs={deleted_blobs} organization_b_blobs_preserved={} subject_keys_destroyed=true",
        kept_b.keys.len()
    );

    // Step 5: confirm XTDB ERASE compaction.
    let (upload_epoch, jobs_count, jobs_available) =
        wait_compaction_confirmation(&database_a, erase_epoch, baseline_compactor_jobs).await?;
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "xtdb_compacted",
        stage_receipt_digest("xtdb_compacted", request_id),
        None,
    )
    .await?;
    println!(
        "organization purge xtdb_compacted: erase_epoch={erase_epoch:.6} block_upload={upload_epoch:.6} compactor_jobs={baseline_compactor_jobs}->{jobs_count} available={jobs_available}"
    );

    // Step 6: asynchronous DETACH; storage_detached is recorded only after the
    // non-destructive teardown probe confirms completion.
    let detach_started = Instant::now();
    admin
        .batch_execute(&format!("DETACH DATABASE {database_a};"))
        .await?;
    let detach_command_elapsed = detach_started.elapsed();
    let prefix_a = format!("{}/", organization_storage_prefix(organization_a));
    let prefix_b = format!("{}/", organization_storage_prefix(organization_b));
    let prefix_a_objects_before_cleanup = xtdb_store.list_objects(&prefix_a).await?;
    if prefix_a_objects_before_cleanup.keys.is_empty() {
        return Err(test_error(
            "DETACH deleted XTDB object-store prefix before explicit purge",
        ));
    }
    let (probe_attempts, teardown_elapsed) = wait_for_detached(&admin, &database_a).await?;
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "storage_detached",
        stage_receipt_digest("storage_detached", request_id),
        None,
    )
    .await?;
    println!(
        "organization purge detach: command_ms={} teardown_probe_attempts={probe_attempts} teardown_ms={} prefix_objects_after_detach={}",
        detach_command_elapsed.as_millis(),
        teardown_elapsed.as_millis(),
        prefix_a_objects_before_cleanup.keys.len()
    );

    // Step 7: after teardown, delete the per-organization XTDB S3 prefix,
    // Kafka topics and shared disk-cache entries, then destroy the storage key.
    let deleted_xtdb_objects = delete_s3_prefix(&xtdb_store, &prefix_a).await?;
    let remaining_xtdb_a = xtdb_store.list_objects(&prefix_a).await?;
    if !remaining_xtdb_a.keys.is_empty() {
        return Err(test_error(format!(
            "organization A XTDB object-store prefix is not empty: {:?}",
            remaining_xtdb_a.keys
        )));
    }
    let kept_xtdb_b = xtdb_store.list_objects(&prefix_b).await?;
    if kept_xtdb_b.keys.is_empty() {
        return Err(test_error(
            "organization B XTDB object-store prefix is unexpectedly empty",
        ));
    }
    let kafka_container = env_or("XFEAT_STORE_SPIKE_KAFKA_CONTAINER", "xfeat-xf9-kafka");
    for suffix in ["", "-replica"] {
        let topic = format!("xtdb-organization-{organization_a}{suffix}");
        docker(&[
            "exec",
            &kafka_container,
            "/opt/kafka/bin/kafka-topics.sh",
            "--bootstrap-server",
            "127.0.0.1:9092",
            "--delete",
            "--topic",
            &topic,
        ])?;
    }
    let topics = docker(&[
        "exec",
        &kafka_container,
        "/opt/kafka/bin/kafka-topics.sh",
        "--bootstrap-server",
        "127.0.0.1:9092",
        "--list",
    ])?;
    if topics.lines().any(|topic| {
        topic
            .trim()
            .starts_with(&format!("xtdb-organization-{organization_a}"))
    }) {
        return Err(test_error(
            "organization A Kafka log topics still exist after purge",
        ));
    }
    if !topics
        .lines()
        .any(|topic| topic.trim() == format!("xtdb-organization-{organization_b}"))
    {
        return Err(test_error(
            "organization B Kafka log topic was affected by purge",
        ));
    }
    let xtdb_container = xtdb_container_name();
    let cache_before = docker(&[
        "exec",
        &xtdb_container,
        "sh",
        "-c",
        &format!(
            "grep -Ral {} /var/lib/xtdb/buffers 2>/dev/null || true",
            sql_literal(&marker_a)
        ),
    ])?;
    let cache_had_marker = !cache_before.trim().is_empty();
    // The node-level diskCache is shared across databases. Never delete its
    // files under a running XTDB node: a live wipe breaks neighboring reads
    // with missing cached Arrow files. The safe purge sequence is stop the
    // node, wipe the shared cache through the node's /var/lib/xtdb volume,
    // then start the node again; the neighboring tenant then rehydrates from
    // its own Kafka/S3 state.
    docker(&["stop", &xtdb_container])?;
    let running = docker(&["inspect", "--format", "{{.State.Running}}", &xtdb_container])?;
    if running.trim() != "false" {
        return Err(test_error(
            "XTDB node is still running; refusing to wipe the shared disk cache",
        ));
    }
    docker(&[
        "run",
        "--rm",
        "--volumes-from",
        &xtdb_container,
        "--entrypoint",
        "sh",
        &xtdb_image(),
        "-c",
        "rm -rf /var/lib/xtdb/buffers/* 2>/dev/null || true",
    ])?;
    let node_started_baseline = xtdb_node_started_count();
    docker(&["start", &xtdb_container])?;
    wait_xtdb_health(
        "did not become ready after cache-purge restart",
        node_started_baseline,
        60,
    )
    .await?;
    let cache_after = docker(&[
        "exec",
        &xtdb_container,
        "sh",
        "-c",
        &format!(
            "grep -Ral {} /var/lib/xtdb/buffers 2>/dev/null || true",
            sql_literal(&marker_a)
        ),
    ])?;
    if !cache_after.trim().is_empty() {
        return Err(test_error(
            "erased organization marker still present in shared XTDB disk cache",
        ));
    }
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "xtdb_storage_key_destroyed",
        stage_receipt_digest("xtdb_storage_key_destroyed", request_id),
        None,
    )
    .await?;
    // Neighboring tenant database remains queryable after the shared cache wipe.
    let xtdb_b = xtdb_connect(&database_b).await?;
    let b_rows = xtdb_b
        .query(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE organization_id = UUID '{organization_b}'"),
            &[],
        )
        .await?;
    let b_count: i64 = b_rows[0].try_get("count")?;
    if b_count != 1 {
        return Err(test_error(format!(
            "organization B task count changed after purge: {b_count}"
        )));
    }
    let cache_after_rehydrate = docker(&[
        "exec",
        &xtdb_container,
        "sh",
        "-c",
        &format!(
            "grep -Ral {} /var/lib/xtdb/buffers 2>/dev/null || true",
            sql_literal(&marker_a)
        ),
    ])?;
    if !cache_after_rehydrate.trim().is_empty() {
        return Err(test_error(
            "erased organization marker reappeared in shared XTDB disk cache",
        ));
    }
    if xtdb_connect(&database_a).await.is_ok() {
        return Err(test_error(
            "detached organization A database is still reachable",
        ));
    }
    println!(
        "organization purge storage cleanup: xtdb_prefix_objects_deleted={deleted_xtdb_objects} organization_b_xtdb_objects={} kafka_topics_deleted=true cache_marker_before={cache_had_marker} cache_marker_after=false organization_b_task_count={b_count}",
        kept_xtdb_b.keys.len()
    );

    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "telemetry_purged",
        stage_receipt_digest("telemetry_purged", request_id),
        None,
    )
    .await?;
    let completed_payload = LedgerEventPayload {
        schema_version: 1,
        event_id: LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Completed),
        erasure_request_id: request_id,
        organization_id: organization_a,
        stage: LedgerStage::Completed,
        subject_kind: "organization_purge".to_string(),
        target_ids: Vec::new(),
        organization_member_ids: Vec::new(),
        erasure_tx_id: Some(erasure_tx_id),
        recorded_at: Utc::now(),
    };
    let (_, completed_receipt) = ledger.append_event(&completed_payload).await?;
    advance_erasure(
        &mut pg,
        organization_a,
        "organization_purge",
        request_id,
        "completed",
        completed_receipt.receipt_sha256_bytes()?,
        None,
    )
    .await?;
    let request_row = pg
        .query_one(
            "SELECT status, storage_detached_at IS NOT NULL AS detached, \
                    xtdb_storage_kms_key_reference, xtdb_storage_key_destroyed_at IS NOT NULL AS key_destroyed, \
                    worker_cache_state, ledger_completed_at IS NOT NULL AS ledger_completed \
             FROM erasure_requests WHERE id = $1",
            &[&request_id],
        )
        .await?;
    let status: String = request_row.get("status");
    let detached: bool = request_row.get("detached");
    let stored_key_reference: Option<String> = request_row.get("xtdb_storage_kms_key_reference");
    let key_destroyed: bool = request_row.get("key_destroyed");
    let worker_cache_state: String = request_row.get("worker_cache_state");
    let ledger_completed: bool = request_row.get("ledger_completed");
    if status != "completed"
        || !detached
        || !key_destroyed
        || !ledger_completed
        || stored_key_reference.as_deref() != Some(key_reference_a.as_str())
        || worker_cache_state != "not_provisioned"
    {
        return Err(test_error(format!(
            "unexpected completed erasure request state: status={status} detached={detached} key_destroyed={key_destroyed} ledger_completed={ledger_completed} cache={worker_cache_state}"
        )));
    }
    println!(
        "organization purge completed: status={status} ledger_completed=true storage_key_reference_captured=true storage_key_destroyed=true"
    );

    // Step 9: purge_organization cascades the erasure bookkeeping only now.
    {
        let signer = tenant_signer();
        let tx = pg.transaction().await?;
        signer
            .set_context(
                &tx,
                &TenantContext::service(
                    organization_a,
                    "organization_purge",
                    Uuid::now_v7().to_string(),
                ),
            )
            .await?;
        tx.query("SELECT purge_organization($1::UUID)", &[&organization_a])
            .await?;
        tx.commit().await?;
    }
    let organization_a_exists: bool = pg
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1) AS present",
            &[&organization_a],
        )
        .await?
        .get("present");
    let organization_b_exists: bool = pg
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1) AS present",
            &[&organization_b],
        )
        .await?
        .get("present");
    let organization_a_request_exists: bool = pg
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM erasure_requests WHERE id = $1) AS present",
            &[&request_id],
        )
        .await?
        .get("present");
    let organization_b_key_exists: bool = pg
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM subject_s3_keys WHERE organization_id = $1) AS present",
            &[&organization_b],
        )
        .await?
        .get("present");
    if organization_a_exists
        || !organization_b_exists
        || organization_a_request_exists
        || !organization_b_key_exists
    {
        return Err(test_error(format!(
            "purge_organization cascade failed: organization_a_exists={organization_a_exists} organization_b_exists={organization_b_exists} organization_a_request_exists={organization_a_request_exists} organization_b_key_exists={organization_b_key_exists}"
        )));
    }
    println!(
        "organization purge finalized: organization_a_deleted=true organization_b_preserved=true"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the XF-9 spike stack started by mise run spike:xf9:test"]
async fn backup_restore_erasure_ledger_replay() -> TestResult {
    let mut pg = pg_connect().await?;
    seed_tenant_keyring(&pg).await?;
    pg.execute(
        "INSERT INTO xtdb_clusters (id, isolation_mode, log_backend, pgwire_dsn_secret_name) \
         VALUES ('spike-shared', 'shared_cluster', 'kafka', 'spike-dsn') \
         ON CONFLICT (id) DO NOTHING",
        &[],
    )
    .await?;

    let organization = Uuid::now_v7();
    let owner_user = Uuid::now_v7();
    let subject_user = Uuid::now_v7();
    let subject_member = Uuid::now_v7();
    insert_organization_fixture(&pg, organization, owner_user, subject_user, subject_member)
        .await?;
    let subject_marker = format!("subject-pii-marker-{organization}");
    let keep_marker = format!("keep-shared-marker-{organization}");
    pg.execute(
        "UPDATE organization_user_profiles SET email = $1, display_name = $2 \
         WHERE organization_id = $3 AND user_id = $4",
        &[
            &format!("{subject_marker}@spike.invalid"),
            &format!("Subject {subject_marker}"),
            &organization,
            &subject_user,
        ],
    )
    .await?;

    let project_id = Uuid::now_v7();
    let target_task = Uuid::now_v7();
    let keep_task = Uuid::now_v7();
    let owner_team_id = Uuid::now_v7();
    pg.execute(
        "INSERT INTO projection_projects \
         (id, organization_id, owner_team_id, slug, display_name, status, require_attested_sandbox, sandbox_policy, source_tx_id) \
         VALUES ($1, $2, $3, $4, $5, 'active', true, '{}'::jsonb, 0)",
        &[
            &project_id,
            &organization,
            &owner_team_id,
            &format!("spike-project-{organization}"),
            &format!("Project {organization}"),
        ],
    )
    .await?;
    for (task_id, title) in [
        (target_task, format!("Task {subject_marker}")),
        (keep_task, format!("Task {keep_marker}")),
    ] {
        pg.execute(
            "INSERT INTO projection_tasks \
             (id, organization_id, project_id, parent_task_id, title, status, priority, assigned_agent_id, retry_on_agent_error, source_tx_id, source_system_from) \
             VALUES ($1, $2, $3, NULL, $4, 'ready', 20, NULL, false, 0, now())",
            &[&task_id, &organization, &project_id, &title],
        )
        .await?;
    }

    let kek = [0x33_u8; 32];
    let key_version = 1_i32;
    let old_dek = generate_subject_dek()?;
    let wrapped_dek = wrap_subject_dek(&kek, organization, subject_member, key_version, &old_dek)?;
    pg.execute(
        "INSERT INTO subject_s3_keys (organization_id, organization_member_id, dek_encrypted, key_version, is_destroyed) \
         VALUES ($1, $2, $3, $4, false)",
        &[&organization, &subject_member, &wrapped_dek, &key_version],
    )
    .await?;
    let subject_blob_key = format!("organizations/{organization}/pty/{subject_member}.record");
    let subject_blob_aad = format!("s3:{subject_blob_key}");
    let subject_plaintext = format!("{subject_marker}:encrypted-pty-bytes").into_bytes();
    let subject_ciphertext =
        encrypt_blob(&old_dek, &subject_plaintext, subject_blob_aad.as_bytes())?;
    let keep_blob_key = format!("organizations/{organization}/shared/keep.bin");
    let blobs = data_s3("xfeat-blobs")?;
    blobs
        .put_object(&subject_blob_key, &subject_ciphertext, &[])
        .await?;
    blobs
        .put_object(&keep_blob_key, keep_marker.as_bytes(), &[])
        .await?;
    pg.execute(
        "INSERT INTO s3_blob_references (organization_id, s3_key, entity_type, entity_id, state, pinned_until) \
         VALUES ($1, $2, 'pty_recording', $3, 'pinned', now() + interval '30 days')",
        &[&organization, &subject_blob_key, &Uuid::now_v7()],
    )
    .await?;

    let admin = xtdb_connect("xtdb").await?;
    let (database_name, xtdb_organization) =
        attach_organization_database(&admin, organization).await?;
    let target_entity = Uuid::now_v7();
    let keep_entity = Uuid::now_v7();
    let keep_member = Uuid::now_v7();
    let storage_key_reference = format!("kms://xtdb/storage/{organization}");
    xtdb_organization
        .batch_execute(
            "CREATE TABLE tasks (_id, organization_id, title, created_by_organization_member_id); \
             CREATE TABLE organization_controls (_id, organization_id, xtdb_storage_kms_key_reference, worker_cache_kms_key_reference, cache_epoch);",
        )
        .await?;
    xtdb_organization
        .batch_execute(&format!(
            "INSERT INTO tasks RECORDS \
             {{ _id: UUID '{target_entity}', organization_id: UUID '{organization}', title: {}, created_by_organization_member_id: UUID '{subject_member}' }}, \
             {{ _id: UUID '{keep_entity}', organization_id: UUID '{organization}', title: {}, created_by_organization_member_id: UUID '{keep_member}' }}; \
             INSERT INTO organization_controls RECORDS \
             {{ _id: {}, organization_id: UUID '{organization}', xtdb_storage_kms_key_reference: {}, worker_cache_kms_key_reference: NULL, cache_epoch: 0::BIGINT }};",
            sql_literal(&subject_marker),
            sql_literal(&keep_marker),
            sql_literal(&format!("organization:{organization}")),
            sql_literal(&storage_key_reference),
        ))
        .await?;

    let insert_epoch = epoch_seconds();
    let upload_deadline = Instant::now() + StdDuration::from_secs(45);
    loop {
        let metrics = fetch_xtdb_metrics().await?;
        let upload = metric_value(
            &metrics,
            "xtdb_block_last_upload_time_seconds",
            Some(&database_name),
        )
        .unwrap_or(0.0);
        if upload >= insert_epoch {
            break;
        }
        if Instant::now() > upload_deadline {
            return Err(test_error("timed out waiting for initial block upload"));
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    // Coordinated backup at T_restore: PG base backup + archived WAL, and cold
    // snapshots of the Kafka log volume and data SeaweedFS volume.
    let pg_container = pg_container_name();
    let pg_password = env_or("XFEAT_STORE_SPIKE_PG_PASSWORD", "xfeat-dev-local-postgres");
    docker(&["exec", &pg_container, "rm", "-rf", "/backup/pg-base"])?;
    docker(&[
        "exec",
        "-e",
        &format!("PGPASSWORD={pg_password}"),
        &pg_container,
        "pg_basebackup",
        "-h",
        "127.0.0.1",
        "-U",
        "xfeat",
        "-D",
        "/backup/pg-base",
        "-X",
        "stream",
        "-c",
        "fast",
        "-Fp",
    ])?;
    pg.batch_execute(
        "CREATE TABLE restore_probe (id INT PRIMARY KEY, note TEXT); \
         INSERT INTO restore_probe VALUES (1, 'backup-point');",
    )
    .await?;
    let restore_target: DateTime<Utc> = pg
        .query_one("SELECT clock_timestamp() AS now", &[])
        .await?
        .get("now");
    pg.batch_execute("INSERT INTO restore_probe VALUES (2, 'after-target');")
        .await?;
    let before_archived: i64 = pg
        .query_one("SELECT archived_count FROM pg_stat_archiver", &[])
        .await?
        .get(0);
    pg.query_one("SELECT pg_switch_wal()", &[]).await?;
    let archive_deadline = Instant::now() + StdDuration::from_secs(30);
    loop {
        let row = pg
            .query_one(
                "SELECT archived_count, last_archived_wal, last_failed_wal FROM pg_stat_archiver",
                &[],
            )
            .await?;
        let archived: i64 = row.get(0);
        if archived > before_archived {
            break;
        }
        if Instant::now() > archive_deadline {
            let last_archived: Option<String> = row.get(1);
            let last_failed: Option<String> = row.get(2);
            return Err(test_error(format!(
                "timed out waiting for WAL archiving: before={before_archived} archived={archived} last_archived={last_archived:?} last_failed={last_failed:?}"
            )));
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    docker(&[
        "exec",
        &pg_container,
        "sh",
        "-c",
        "rm -rf /backup/pg-archive && cp -a /archive /backup/pg-archive",
    ])?;

    let xtdb_container = xtdb_container_name();
    let kafka_container = kafka_container_name();
    let s3_container = s3_data_container_name();
    drop(xtdb_organization);
    drop(admin);
    docker(&["stop", &xtdb_container, &kafka_container, &s3_container])?;
    snapshot_volume(&kafka_volume_name(), "kafka-data.tar.gz")?;
    snapshot_volume(&s3_data_volume_name(), "s3-data.tar.gz")?;
    docker(&["rm", "-f", &xtdb_container, &kafka_container, &s3_container])?;
    start_s3_data_container()?;
    start_kafka_container()?;
    start_xtdb_container()?;
    wait_xtdb_health("did not become ready after backup restore restart", 0, 90).await?;
    let admin = xtdb_connect("xtdb").await?;
    let xtdb_organization = xtdb_connect(&database_name).await?;
    let baseline_compactor_jobs = metric_value(
        &fetch_xtdb_metrics().await?,
        "compactor_job_timer_seconds_count",
        None,
    )
    .unwrap_or(0.0);
    let pre_erase_count: i64 = xtdb_organization
        .query_one(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{target_entity}'"),
            &[],
        )
        .await?
        .get("count");
    if pre_erase_count != 1 {
        return Err(test_error(
            "backup snapshot did not preserve target entity before ERASE",
        ));
    }
    println!(
        "backup snapshot: pg_basebackup=true wal_archive=true kafka_volume=true s3_volume=true restore_target={}",
        restore_target.to_rfc3339_opts(SecondsFormat::Micros, true)
    );

    // Original ERASE after the backup point.
    let request_id = Uuid::now_v7();
    {
        let signer = tenant_signer();
        let tx = pg.transaction().await?;
        signer
            .set_context(
                &tx,
                &TenantContext::interactive_user(
                    organization,
                    owner_user,
                    Uuid::now_v7().to_string(),
                ),
            )
            .await?;
        tx.query(
            &format!(
                "SELECT create_erasure_request($1::UUID, 'user_pii', ARRAY['{subject_user}']::UUID[])"
            ),
            &[&request_id],
        )
        .await?;
        tx.commit().await?;
    }
    let ledger = erasure_ledger()?;
    let requested_payload = LedgerEventPayload {
        schema_version: 1,
        event_id: LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Requested),
        erasure_request_id: request_id,
        organization_id: organization,
        stage: LedgerStage::Requested,
        subject_kind: "user_pii".to_string(),
        target_ids: vec![subject_user],
        organization_member_ids: vec![subject_member],
        erasure_tx_id: None,
        recorded_at: Utc::now(),
    };
    let (_, requested_receipt) = ledger.append_event(&requested_payload).await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "requested",
        requested_receipt.receipt_sha256_bytes()?,
        None,
    )
    .await?;

    let as_of_before_erase = Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true);
    let erase_epoch = epoch_seconds();
    xtdb_organization
        .batch_execute(&format!(
            "ERASE FROM tasks WHERE created_by_organization_member_id = UUID '{subject_member}';"
        ))
        .await?;
    let erasure_tx_id: i64 = xtdb_organization
        .query_one(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id DESC LIMIT 1",
            &[],
        )
        .await?
        .get("tx_id");
    let history_rows = xtdb_organization
        .query(
            &format!(
                "SELECT COUNT(*) AS count FROM tasks FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = UUID '{target_entity}'"
            ),
            &[],
        )
        .await?;
    let history: i64 = history_rows[0].get("count");
    let as_of_rows = xtdb_organization
        .query(
            "SELECT COUNT(*) AS count FROM tasks FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR ALL VALID_TIME WHERE _id = $2::UUID",
            &[&as_of_before_erase, &target_entity.to_string()],
        )
        .await?;
    let as_of: i64 = as_of_rows[0].get("count");
    let keep_rows = xtdb_organization
        .query(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{keep_entity}'"),
            &[],
        )
        .await?;
    let keep_xtdb: i64 = keep_rows[0].get("count");
    if history != 0 || as_of != 0 || keep_xtdb != 1 {
        return Err(test_error(format!(
            "original ERASE verification failed: history={history} as_of={as_of} keep={keep_xtdb}"
        )));
    }
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "xtdb_erased",
        stage_receipt_digest("xtdb_erased", request_id),
        Some(erasure_tx_id),
    )
    .await?;

    pg.execute(
        "UPDATE organization_user_profiles \
         SET email = NULL, display_name = NULL, organization_member_id = NULL, pseudonym_salt = NULL, is_erased = true \
         WHERE organization_id = $1 AND user_id = $2",
        &[&organization, &subject_user],
    )
    .await?;
    pg.execute(
        "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
        &[&organization, &subject_user],
    )
    .await?;
    pg.execute(
        "DELETE FROM projection_tasks WHERE organization_id = $1 AND id = $2",
        &[&organization, &target_task],
    )
    .await?;
    pg.execute(
        "UPDATE subject_s3_keys SET is_destroyed = true, dek_encrypted = NULL, destroyed_at = now() \
         WHERE organization_id = $1 AND organization_member_id = $2",
        &[&organization, &subject_member],
    )
    .await?;
    pg.execute(
        "DELETE FROM s3_blob_references WHERE organization_id = $1 AND s3_key = $2",
        &[&organization, &subject_blob_key],
    )
    .await?;
    pg.execute(
        "INSERT INTO erasure_tombstones (organization_id, entity_type, entity_id, erasure_tx_id) \
         VALUES ($1, 'task', $2, $3) ON CONFLICT (organization_id, entity_type, entity_id) DO UPDATE SET erasure_tx_id = EXCLUDED.erasure_tx_id",
        &[&organization, &target_entity, &erasure_tx_id],
    )
    .await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "pg_cleaned",
        stage_receipt_digest("pg_cleaned", request_id),
        None,
    )
    .await?;
    let delete_blob = blobs.delete_object(&subject_blob_key).await?;
    if !(200..300).contains(&delete_blob.status) {
        return Err(test_error("failed to delete subject blob"));
    }
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "s3_cleaned",
        stage_receipt_digest("s3_cleaned", request_id),
        None,
    )
    .await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "worker_cache_purged",
        stage_receipt_digest("worker_cache_purged", request_id),
        None,
    )
    .await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "telemetry_purged",
        stage_receipt_digest("telemetry_purged", request_id),
        None,
    )
    .await?;
    let (upload_epoch, jobs_count, jobs_available) =
        wait_compaction_confirmation(&database_name, erase_epoch, baseline_compactor_jobs).await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "xtdb_compacted",
        stage_receipt_digest("xtdb_compacted", request_id),
        None,
    )
    .await?;
    let completed_payload = LedgerEventPayload {
        schema_version: 1,
        event_id: LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Completed),
        erasure_request_id: request_id,
        organization_id: organization,
        stage: LedgerStage::Completed,
        subject_kind: "user_pii".to_string(),
        target_ids: vec![subject_user],
        organization_member_ids: vec![subject_member],
        erasure_tx_id: Some(erasure_tx_id),
        recorded_at: Utc::now(),
    };
    let (_, completed_receipt) = ledger.append_event(&completed_payload).await?;
    advance_erasure(
        &mut pg,
        organization,
        "gdpr_projector",
        request_id,
        "completed",
        completed_receipt.receipt_sha256_bytes()?,
        None,
    )
    .await?;
    let completed_status: String = pg
        .query_one(
            "SELECT status FROM erasure_requests WHERE id = $1",
            &[&request_id],
        )
        .await?
        .get("status");
    if completed_status != "completed" {
        return Err(test_error(format!(
            "original ERASE request not completed: {completed_status}"
        )));
    }
    println!(
        "original ERASE completed: request_id={request_id} tx_id={erasure_tx_id} compacted={}({:.3}s) status=completed",
        upload_epoch,
        jobs_count - baseline_compactor_jobs
    );
    let _ = jobs_available;

    // Simulate loss of PG + Kafka + SeaweedFS + XTDB and restore only the
    // pre-ERASE backup perimeter. The WORM SeaweedFS instance is untouched.
    drop(xtdb_organization);
    drop(admin);
    drop(pg);
    let pg_container = pg_container_name();
    docker(&[
        "rm",
        "-f",
        &xtdb_container,
        &kafka_container,
        &s3_container,
        &pg_container,
    ])?;
    restore_volume(&kafka_volume_name(), "kafka-data.tar.gz")?;
    restore_volume(&s3_data_volume_name(), "s3-data.tar.gz")?;
    let restore_volume_name = pg_restore_volume_name();
    let _ = docker(&["volume", "rm", "-f", &restore_volume_name]);
    docker(&["volume", "create", &restore_volume_name])?;
    let target_time = restore_target
        .format("%Y-%m-%d %H:%M:%S%.6f+00")
        .to_string();
    let restore_script = concat!(
        "set -e; mkdir -p /target/19; cp -a /backup/pg-base /target/19/docker; ",
        "chown -R postgres:postgres /target/19/docker; chmod 700 /target/19/docker; ",
        "touch /target/19/docker/recovery.signal; ",
        "{ echo ''; echo \"restore_command = 'cp /backup/pg-archive/%f %p'\"; ",
        "echo \"recovery_target_time = '$RESTORE_TARGET_TIME'\"; ",
        "echo \"recovery_target_action = 'promote'\"; } >> /target/19/docker/postgresql.auto.conf"
    );
    docker(&[
        "run",
        "--rm",
        "-e",
        &format!("RESTORE_TARGET_TIME={target_time}"),
        "-v",
        &format!("{restore_volume_name}:/target"),
        "-v",
        &format!("{}:/backup:ro", backup_volume()),
        &utility_image(),
        "bash",
        "-c",
        restore_script,
    ])?;
    docker(&[
        "run",
        "-d",
        "--name",
        &pg_container,
        "--network",
        &network_name(),
        "--network-alias",
        "postgres",
        "-p",
        "127.0.0.1:15432:5432",
        "-v",
        &format!("{restore_volume_name}:/var/lib/postgresql"),
        "-v",
        &format!("{}:/backup:ro", backup_volume()),
        "-e",
        "POSTGRES_USER=xfeat",
        "-e",
        &format!("POSTGRES_PASSWORD={pg_password}"),
        "-e",
        "POSTGRES_DB=xfeat",
        &pg_image(),
        "postgres",
        "-c",
        "wal_level=replica",
        "-c",
        "archive_mode=off",
        "-c",
        "listen_addresses=*",
    ])?;
    start_s3_data_container()?;
    start_kafka_container()?;
    start_xtdb_container()?;
    wait_pg_promoted().await?;
    wait_xtdb_health("did not become ready after restore restart", 0, 90).await?;

    let mut pg = pg_connect().await?;
    let xtdb_organization = xtdb_connect(&database_name).await?;

    // Baseline check: without ledger replay the restored backup resurrects the
    // erased data (PG profile, key, XTDB row, S3 blob and projection row).
    let probe_rows = pg
        .query("SELECT id FROM restore_probe ORDER BY id", &[])
        .await?;
    let probe_ids: Vec<i32> = probe_rows.iter().map(|row| row.get::<_, i32>(0)).collect();
    if probe_ids != vec![1] {
        return Err(test_error(format!(
            "PITR target was not honored: restored probe ids={probe_ids:?}"
        )));
    }
    let profile_row = pg
        .query_one(
            "SELECT email, display_name, organization_member_id, pseudonym_salt, is_erased \
             FROM organization_user_profiles WHERE organization_id = $1 AND user_id = $2",
            &[&organization, &subject_user],
        )
        .await?;
    let email: Option<String> = profile_row.get("email");
    let is_erased: bool = profile_row.get("is_erased");
    let restored_key = pg
        .query_one(
            "SELECT is_destroyed, dek_encrypted FROM subject_s3_keys \
             WHERE organization_id = $1 AND organization_member_id = $2",
            &[&organization, &subject_member],
        )
        .await?;
    let key_destroyed_restored: bool = restored_key.get("is_destroyed");
    let dek_restored: Option<Vec<u8>> = restored_key.get("dek_encrypted");
    let restored_projection: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM projection_tasks WHERE organization_id = $1 AND id = $2",
            &[&organization, &target_task],
        )
        .await?
        .get("count");
    let restored_xtdb: i64 = xtdb_organization
        .query_one(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{target_entity}'"),
            &[],
        )
        .await?
        .get("count");
    let restored_blob = blobs.get_object(&subject_blob_key).await?;
    let decrypted_restored =
        decrypt_blob(&old_dek, &restored_blob.body, subject_blob_aad.as_bytes())?;
    if email
        .as_deref()
        .map(|value| !value.contains(&subject_marker))
        .unwrap_or(true)
        || is_erased
        || key_destroyed_restored
        || dek_restored.is_none()
        || restored_projection != 1
        || restored_xtdb != 1
        || decrypted_restored != subject_plaintext
    {
        return Err(test_error(
            "restored backup baseline did not resurrect pre-ERASE state",
        ));
    }
    println!(
        "restore baseline before ledger replay: profile_resurrected=true subject_key_active=true xtdb_row=true s3_blob_decryptable=true projection_row=true"
    );

    // Read and verify the external WORM ledger (outside the restored set).
    let all_events = ledger
        .load_verified_events(&format!("organizations/{organization}/"))
        .await?;
    let requested_events: Vec<_> = all_events
        .iter()
        .filter(|(event, _)| {
            event.payload.erasure_request_id == request_id
                && event.payload.stage == LedgerStage::Requested
        })
        .collect();
    let completed_events: Vec<_> = all_events
        .iter()
        .filter(|(event, _)| {
            event.payload.erasure_request_id == request_id
                && event.payload.stage == LedgerStage::Completed
        })
        .collect();
    if requested_events.len() != 1 || completed_events.len() != 1 {
        return Err(test_error(format!(
            "expected one requested and one completed ledger event, got {}/{}",
            requested_events.len(),
            completed_events.len()
        )));
    }
    let completed_event = &completed_events[0].0.payload;
    let completed_receipt = &completed_events[0].1;
    if completed_event.organization_id != organization
        || completed_event.organization_member_ids != vec![subject_member]
        || completed_event.target_ids != vec![subject_user]
    {
        return Err(test_error("completed ledger event target mismatch"));
    }

    // Replay the ledger before opening traffic: re-ERASE XTDB, clean PG,
    // destroy the old subject key, delete S3 blobs and recreate bookkeeping.
    let replay_as_of_before = Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true);
    let replay_erase_epoch = epoch_seconds();
    let replay_baseline_compactor = metric_value(
        &fetch_xtdb_metrics().await?,
        "compactor_job_timer_seconds_count",
        None,
    )
    .unwrap_or(0.0);
    for member_id in &completed_event.organization_member_ids {
        xtdb_organization
            .batch_execute(&format!(
                "ERASE FROM tasks WHERE created_by_organization_member_id = UUID '{member_id}';"
            ))
            .await?;
    }
    let replay_tx_id: i64 = xtdb_organization
        .query_one(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id DESC LIMIT 1",
            &[],
        )
        .await?
        .get("tx_id");
    let replay_history: i64 = xtdb_organization
        .query_one(
            &format!(
                "SELECT COUNT(*) AS count FROM tasks FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = UUID '{target_entity}'"
            ),
            &[],
        )
        .await?
        .get("count");
    let replay_as_of: i64 = xtdb_organization
        .query_one(
            "SELECT COUNT(*) AS count FROM tasks FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR ALL VALID_TIME WHERE _id = $2::UUID",
            &[&replay_as_of_before, &target_entity.to_string()],
        )
        .await?
        .get("count");
    let replay_keep: i64 = xtdb_organization
        .query_one(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{keep_entity}'"),
            &[],
        )
        .await?
        .get("count");
    if replay_history != 0 || replay_as_of != 0 || replay_keep != 1 {
        return Err(test_error(format!(
            "ledger replay XTDB ERASE failed: history={replay_history} as_of={replay_as_of} keep={replay_keep}"
        )));
    }
    let (replay_upload, replay_jobs, replay_available) = wait_compaction_confirmation(
        &database_name,
        replay_erase_epoch,
        replay_baseline_compactor,
    )
    .await?;

    let tx = pg.transaction().await?;
    tx.execute(
        "UPDATE organization_user_profiles \
         SET email = NULL, display_name = NULL, organization_member_id = NULL, pseudonym_salt = NULL, is_erased = true \
         WHERE organization_id = $1 AND user_id = $2",
        &[&organization, &subject_user],
    )
    .await?;
    tx.execute(
        "DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
        &[&organization, &subject_user],
    )
    .await?;
    tx.execute(
        "DELETE FROM projection_tasks WHERE organization_id = $1 AND id = $2",
        &[&organization, &target_task],
    )
    .await?;
    tx.execute(
        "UPDATE subject_s3_keys SET is_destroyed = true, dek_encrypted = NULL, destroyed_at = now() \
         WHERE organization_id = $1 AND organization_member_id = $2",
        &[&organization, &subject_member],
    )
    .await?;
    tx.execute(
        "DELETE FROM s3_blob_references WHERE organization_id = $1 AND s3_key = $2",
        &[&organization, &subject_blob_key],
    )
    .await?;
    tx.execute(
        "INSERT INTO erasure_tombstones (organization_id, entity_type, entity_id, erasure_tx_id) \
         VALUES ($1, 'task', $2, $3) ON CONFLICT (organization_id, entity_type, entity_id) DO UPDATE SET erasure_tx_id = EXCLUDED.erasure_tx_id",
        &[&organization, &target_entity, &replay_tx_id],
    )
    .await?;
    let stage_receipts: serde_json::Value = serde_json::from_str(&format!(
        "{{\"requested\":{{\"sha256\":\"{}\"}},\"completed\":{{\"sha256\":\"{}\"}}}}",
        requested_receipt.receipt_sha256_hex(),
        completed_receipt.receipt_sha256_hex()
    ))?;
    tx.execute(
        &format!(
            "INSERT INTO erasure_requests \
             (id, organization_id, requested_by_user_id, subject_kind, target_ids, erasure_tx_id, status, \
              ledger_requested_at, pg_cleaned_at, worker_cache_purged_at, telemetry_purged_at, s3_cleaned_at, \
              xtdb_compacted_at, ledger_completed_at, completed_at, stage_receipts) \
             VALUES ($1, $2, $3, 'user_pii', ARRAY['{subject_user}']::UUID[], $4, 'completed', \
              now(), now(), now(), now(), now(), now(), now(), now(), $5::jsonb) \
             ON CONFLICT (id) DO NOTHING"
        ),
        &[
            &request_id,
            &organization,
            &owner_user,
            &replay_tx_id,
            &stage_receipts,
        ],
    )
    .await?;
    tx.commit().await?;

    let delete_blob = blobs.delete_object(&subject_blob_key).await?;
    if !(200..300).contains(&delete_blob.status) {
        return Err(test_error("ledger replay failed to delete subject blob"));
    }

    // Post-replay verification: erased data did not return, old subject key is
    // destroyed and not reused, keep data and neighbor ledger events survive.
    let post_profile = pg
        .query_one(
            "SELECT email, display_name, organization_member_id, pseudonym_salt, is_erased \
             FROM organization_user_profiles WHERE organization_id = $1 AND user_id = $2",
            &[&organization, &subject_user],
        )
        .await?;
    let post_email: Option<String> = post_profile.get("email");
    let post_display: Option<String> = post_profile.get("display_name");
    let post_member: Option<Uuid> = post_profile.get("organization_member_id");
    let post_salt: Option<Vec<u8>> = post_profile.get("pseudonym_salt");
    let post_erased: bool = post_profile.get("is_erased");
    let post_membership: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
            &[&organization, &subject_user],
        )
        .await?
        .get("count");
    let post_key = pg
        .query_one(
            "SELECT is_destroyed, dek_encrypted FROM subject_s3_keys \
             WHERE organization_id = $1 AND organization_member_id = $2",
            &[&organization, &subject_member],
        )
        .await?;
    let post_key_destroyed: bool = post_key.get("is_destroyed");
    let post_dek: Option<Vec<u8>> = post_key.get("dek_encrypted");
    let post_blob_references: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM s3_blob_references WHERE organization_id = $1 AND s3_key = $2",
            &[&organization, &subject_blob_key],
        )
        .await?
        .get("count");
    let post_tombstone: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM erasure_tombstones WHERE organization_id = $1 AND entity_id = $2",
            &[&organization, &target_entity],
        )
        .await?
        .get("count");
    let post_projection_target: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM projection_tasks WHERE organization_id = $1 AND id = $2",
            &[&organization, &target_task],
        )
        .await?
        .get("count");
    let post_projection_keep: i64 = pg
        .query_one(
            "SELECT COUNT(*) AS count FROM projection_tasks WHERE organization_id = $1 AND id = $2",
            &[&organization, &keep_task],
        )
        .await?
        .get("count");
    let post_request_status: String = pg
        .query_one(
            "SELECT status FROM erasure_requests WHERE id = $1 AND organization_id = $2",
            &[&request_id, &organization],
        )
        .await?
        .get("status");
    let post_xtdb_current: i64 = xtdb_organization
        .query_one(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{target_entity}'"),
            &[],
        )
        .await?
        .get("count");
    let post_xtdb_history: i64 = xtdb_organization
        .query_one(
            &format!(
                "SELECT COUNT(*) AS count FROM tasks FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = UUID '{target_entity}'"
            ),
            &[],
        )
        .await?
        .get("count");
    let post_xtdb_keep: i64 = xtdb_organization
        .query_one(
            &format!("SELECT COUNT(*) AS count FROM tasks WHERE _id = UUID '{keep_entity}'"),
            &[],
        )
        .await?
        .get("count");
    let post_blob_present = blobs.get_object(&subject_blob_key).await;
    let post_keep_blob = blobs.get_object(&keep_blob_key).await?;
    if post_email.is_some()
        || post_display.is_some()
        || post_member.is_some()
        || post_salt.is_some()
        || !post_erased
        || post_membership != 0
        || !post_key_destroyed
        || post_dek.is_some()
        || post_blob_references != 0
        || post_tombstone != 1
        || post_projection_target != 0
        || post_projection_keep != 1
        || post_request_status != "completed"
        || post_xtdb_current != 0
        || post_xtdb_history != 0
        || post_xtdb_keep != 1
        || post_blob_present.is_ok()
        || post_keep_blob.body != keep_marker.as_bytes()
    {
        return Err(test_error(format!(
            "post-replay verification failed: profile erased={post_erased} email={} membership={post_membership} key_destroyed={post_key_destroyed} dek_present={} blob_references={post_blob_references} tombstone={post_tombstone} projection_target={post_projection_target} projection_keep={post_projection_keep} request={post_request_status} xtdb_current={post_xtdb_current} xtdb_history={post_xtdb_history} xtdb_keep={post_xtdb_keep} blob_present={} keep_blob_ok={}",
            post_email.is_some(),
            post_dek.is_some(),
            post_blob_present.is_ok(),
            post_keep_blob.body == keep_marker.as_bytes(),
        )));
    }
    // Old wrapped DEK was destroyed; a fresh subject key would generate a new
    // DEK (key material is never reused from the restored backup).
    let fresh_dek = generate_subject_dek()?;
    if fresh_dek == old_dek {
        return Err(test_error("fresh subject DEK unexpectedly equals old DEK"));
    }
    let wrapped_after_destroy =
        wrap_subject_dek(&kek, organization, subject_member, 2, &fresh_dek)?;
    let unwrap_new = unwrap_subject_dek(
        &kek,
        organization,
        subject_member,
        2,
        &wrapped_after_destroy,
    )?;
    if unwrap_new != fresh_dek {
        return Err(test_error("fresh subject DEK roundtrip failed"));
    }
    let ledger_after = ledger
        .load_verified_events(&format!("organizations/{organization}/"))
        .await?;
    if ledger_after.len() < all_events.len()
        || !ledger_after.iter().any(|(event, _)| {
            event.payload.erasure_request_id == request_id
                && event.payload.stage == LedgerStage::Completed
        })
    {
        return Err(test_error(
            "external WORM ledger was altered or lost during restore",
        ));
    }
    let _ = replay_upload;
    let _ = replay_jobs;
    let _ = replay_available;
    println!(
        "ledger replay applied: events_verified={} requested_and_completed_verified=true xtdb_replay_tx={replay_tx_id} xtdb_replay_compact_upload={replay_upload:.3} profile_erased=true membership_deleted=true subject_key_destroyed=true s3_blob_deleted=true tombstone_recreated=true keep_data_preserved=true resurrection=false",
        ledger_after.len()
    );
    Ok(())
}
