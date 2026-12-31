//! XTDB concurrency, idempotency, erasure, `AS OF` latency, transaction
//! correlation, projector and recovery integration tests migrated from
//! XF-3/XF-4.
//!
//! Run with `mise run test:integration -- -p xfeat-xtdb`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

use xfeat_test_support::stacks::{SharedStack, XtdbKafkaS3Stack};
use xfeat_test_support::xtdb::{XtdbKafkaS3, XtdbLaunchOptions, XtdbMode, XtdbVolume};
use xfeat_xtdb::{
    KafkaS3Config, LocalConfig, SecondaryDatabaseConfig, organization_database_name,
    organization_kafka_replica_topic, organization_kafka_topic, organization_local_log_path,
    organization_local_storage_path, organization_storage_prefix,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const IDEMPOTENCY_CLIENTS: usize = 10;
const IDEMPOTENCY_ROUNDS: usize = 10;
const AS_OF_RECORD_COUNT: usize = 10_000;
const AS_OF_BATCH_SIZE: usize = 500;

static STACK: SharedStack<XtdbKafkaS3Stack> = SharedStack::new();

// Bound extra-node JVM memory so parallel tests and concurrent runs fit the local Docker VM.
fn bounded_extra_node_options(stack: &XtdbKafkaS3Stack, mode: XtdbMode) -> XtdbLaunchOptions {
    stack
        .xtdb_launch_options(mode)
        .with_env("JDK_JAVA_OPTIONS", "-Xmx512m")
}

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn base_config(endpoint: SocketAddr, database: &str) -> tokio_postgres::Config {
    let host = endpoint.ip().to_string();
    let mut config = tokio_postgres::Config::new();
    config
        .host(&host)
        .port(endpoint.port())
        .user("xtdb")
        .dbname(database)
        .application_name("xfeat-xtdb-integration");
    config
}

async fn connect(endpoint: SocketAddr, database: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = base_config(endpoint, database).connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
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

fn error_text(error: &tokio_postgres::Error) -> String {
    if let Some(db_error) = error.as_db_error() {
        return format!("{}: {}", db_error.code().code(), db_error.message());
    }
    error.to_string()
}

fn is_assert_failed(error: &tokio_postgres::Error) -> bool {
    error_code(error).as_deref() == Some("xtdb/assert-failed")
}

fn kafka_secondary_config(
    settings: &XtdbKafkaS3,
    organization_id: Uuid,
) -> SecondaryDatabaseConfig {
    SecondaryDatabaseConfig::KafkaS3(KafkaS3Config {
        cluster_alias: "kafkaCluster".to_string(),
        topic: organization_kafka_topic(organization_id),
        replica_topic: organization_kafka_replica_topic(organization_id),
        auto_create_topic: true,
        bucket: settings.bucket.clone(),
        prefix: organization_storage_prefix(organization_id),
        remote_alias: "s3Remote".to_string(),
        endpoint: settings.s3_endpoint.clone(),
        region: settings.region.clone(),
        path_style_access_enabled: true,
    })
}

fn local_secondary_config(organization_id: Uuid) -> SecondaryDatabaseConfig {
    SecondaryDatabaseConfig::Local(LocalConfig {
        log_path: organization_local_log_path("/var/lib/xtdb", organization_id),
        storage_path: organization_local_storage_path("/var/lib/xtdb", organization_id),
    })
}

async fn attach_organization_database(
    admin: &Client,
    stack: &XtdbKafkaS3Stack,
) -> Result<(Uuid, String, String, Client), TestError> {
    let organization_id = Uuid::now_v7();
    let database_name = organization_database_name(organization_id);
    let prefix = organization_storage_prefix(organization_id);
    let config = kafka_secondary_config(stack.kafka_s3(), organization_id);
    admin
        .batch_execute(&config.attach_database_sql(&database_name))
        .await?;
    let client = connect(stack.xtdb().config().pgwire_endpoint, &database_name).await?;
    Ok((organization_id, database_name, prefix, client))
}

async fn wait_for_detached(admin: &Client, database_name: &str) -> Result<Duration, TestError> {
    let probe_sql = format!("ATTACH DATABASE {database_name} WITH $$ partitions: 2 $$;");
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    loop {
        match admin.batch_execute(&probe_sql).await {
            Ok(()) => return Err(test_error("teardown probe unexpectedly attached database")),
            Err(error) => {
                let code = error_code(&error);
                if code.as_deref() == Some("xtdb/multi-partition-not-yet-enabled") {
                    return Ok(started.elapsed());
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
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn decode_chunked_bytes(mut input: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut output = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| test_error("malformed chunked response"))?;
        let size_line = std::str::from_utf8(&input[..line_end])?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line);
        let size = usize::from_str_radix(size_hex.trim(), 16)?;
        if size == 0 {
            break;
        }
        let rest = &input[line_end + 2..];
        if rest.len() < size + 2 {
            return Err(test_error("truncated chunked response"));
        }
        output.extend_from_slice(&rest[..size]);
        input = &rest[size + 2..];
    }
    Ok(output)
}

async fn http_request(
    host: &str,
    method: &str,
    path: &str,
    accept: &str,
) -> Result<(u16, Vec<u8>), TestError> {
    let mut stream = TcpStream::connect(host).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    );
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
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = &response[header_end + 4..];
    let body = if chunked {
        decode_chunked_bytes(body)?
    } else {
        body.to_vec()
    };
    Ok((status, body))
}

async fn filer_delete_prefix(filer: SocketAddr, prefix: &str) -> Result<(), TestError> {
    let host = filer.to_string();
    let path = format!("/buckets/xfeat-xtdb/{prefix}?recursive=true");
    let (status, _body) = http_request(&host, "DELETE", &path, "application/json").await?;
    if status != 200 && status != 204 && status != 404 {
        return Err(test_error(format!(
            "filer DELETE {path} returned HTTP {status}"
        )));
    }
    Ok(())
}

async fn filer_list(filer: SocketAddr, prefix: &str) -> Result<Vec<serde_json::Value>, TestError> {
    let host = filer.to_string();
    let path = format!("/buckets/xfeat-xtdb/{prefix}");
    let (status, body) = http_request(&host, "GET", &path, "application/json").await?;
    if status == 404 {
        return Ok(Vec::new());
    }
    if status != 200 {
        return Err(test_error(format!(
            "filer GET {path} returned HTTP {status}"
        )));
    }
    let value: serde_json::Value = serde_json::from_slice(&body)?;
    Ok(value
        .get("Entries")
        .and_then(|entries| entries.as_array())
        .cloned()
        .unwrap_or_default())
}

async fn filer_get_bytes(filer: SocketAddr, path: &str) -> Result<Vec<u8>, TestError> {
    let host = filer.to_string();
    let (status, body) = http_request(&host, "GET", path, "*/*").await?;
    if status != 200 {
        return Err(test_error(format!(
            "filer GET {path} returned HTTP {status}"
        )));
    }
    Ok(body)
}

async fn cleanup_database(
    admin: &Client,
    database_name: &str,
    prefix: &str,
    filer: SocketAddr,
) -> Result<(), TestError> {
    admin
        .batch_execute(&format!("DETACH DATABASE {database_name};"))
        .await?;
    let _ = wait_for_detached(admin, database_name).await?;
    let _ = filer_delete_prefix(filer, prefix).await;
    Ok(())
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
        // Exact metric name: next char must be `{` or whitespace.
        let Some(next) = rest.chars().next() else {
            continue;
        };
        if next != '{' && !next.is_whitespace() {
            continue;
        }
        let value = line.split_whitespace().last()?.parse::<f64>().ok()?;
        return Some(value);
    }
    None
}

async fn fetch_metrics(health_endpoint: SocketAddr) -> Result<String, TestError> {
    let host = health_endpoint.to_string();
    let (status, body) = http_request(&host, "GET", "/metrics", "text/plain").await?;
    if status != 200 {
        return Err(test_error(format!(
            "metrics endpoint returned HTTP {status}"
        )));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

async fn metric(
    health_endpoint: SocketAddr,
    metric_name: &str,
    db: Option<&str>,
) -> Result<f64, TestError> {
    let body = fetch_metrics(health_endpoint).await?;
    metric_value(&body, metric_name, db)
        .ok_or_else(|| test_error(format!("metric {metric_name} not found for db={db:?}")))
}

fn epoch_seconds() -> Result<f64, TestError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64())
}

fn percentile_ms(samples: &mut [f64], percentile: f64) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = ((percentile * samples.len() as f64).ceil() as usize).saturating_sub(1);
    samples[rank.min(samples.len() - 1)]
}

// ---------------------------------------------------------------------------
// XF-3.1: concurrent idempotency_records
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum AttemptResult {
    Committed,
    AssertionFailed,
    Unexpected(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IdempotencyOutcome {
    Created {
        response_status: i64,
        response_body: String,
    },
    Replayed {
        response_status: i64,
        response_body: String,
    },
    IdempotencyKeyMismatch,
    Unexpected(String),
}

struct IdempotencyRequest {
    key: String,
    organization_id: Uuid,
    request_hash: String,
    response_body: String,
    expires_at: &'static str,
}

async fn run_idempotent_request(
    client: &Client,
    request: &IdempotencyRequest,
) -> Result<IdempotencyOutcome, TestError> {
    let entity_id = Uuid::now_v7();
    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    let sql = format!(
        concat!(
            "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); ",
            "ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; ",
            "INSERT INTO idempotency_records RECORDS {{ ",
            "_id: {}, organization_id: UUID '{}', principal_id: {}, method: 'POST', path: '/v1/tasks', ",
            "request_hash: {}, result_entity_type: 'task', result_entity_id: UUID '{}', ",
            "response_status: 201::BIGINT, response_body: {}, expires_at: TIMESTAMP '{}' ",
            "}}; COMMIT;"
        ),
        request_id,
        batch_id,
        sql_literal(&request.key),
        sql_literal(&request.key),
        request.organization_id,
        sql_literal(&format!("member:{}", request.organization_id)),
        sql_literal(&request.request_hash),
        entity_id,
        sql_literal(&request.response_body),
        request.expires_at,
    );

    let attempt = match client.batch_execute(&sql).await {
        Ok(()) => AttemptResult::Committed,
        Err(error) if is_assert_failed(&error) => AttemptResult::AssertionFailed,
        Err(error) => AttemptResult::Unexpected(error_text(&error)),
    };

    let rows = client
        .query(
            &format!(
                "SELECT request_hash, response_status, response_body FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP",
                sql_literal(&request.key),
            ),
            &[],
        )
        .await
        .map_err(|error| test_error(format!("reading idempotency record failed: {error}")))?;
    let row = rows
        .first()
        .ok_or_else(|| test_error("idempotency record is missing after transaction resolution"))?;
    let stored_hash: String = row.try_get("request_hash")?;
    let response_status: i64 = row.try_get("response_status")?;
    let response_body: String = row.try_get("response_body")?;

    match attempt {
        AttemptResult::Committed => {
            if stored_hash != request.request_hash || response_body != request.response_body {
                return Err(test_error(format!(
                    "committed idempotency record differs from its insert: stored_hash={stored_hash:?} stored_body={response_body:?}"
                )));
            }
            Ok(IdempotencyOutcome::Created {
                response_status,
                response_body,
            })
        }
        AttemptResult::AssertionFailed => {
            if stored_hash == request.request_hash {
                // Saved response is replayed (HTTP 200-style replay).
                Ok(IdempotencyOutcome::Replayed {
                    response_status,
                    response_body,
                })
            } else {
                // request_hash mismatch -> HTTP 409 Conflict, body is not returned.
                Ok(IdempotencyOutcome::IdempotencyKeyMismatch)
            }
        }
        AttemptResult::Unexpected(text) => Ok(IdempotencyOutcome::Unexpected(text)),
    }
}

async fn seed_idempotency_table(client: &Client) -> Result<(), TestError> {
    client
        .batch_execute(
            "CREATE TABLE idempotency_records (_id, organization_id, principal_id, method, path, request_hash, result_entity_type, result_entity_id, response_status, response_body, expires_at);",
        )
        .await?;
    Ok(())
}

async fn count_idempotency_rows(
    client: &Client,
    key: &str,
    sql_suffix: &str,
) -> Result<i64, TestError> {
    let rows = client
        .query(
            &format!(
                "SELECT COUNT(*) AS count FROM idempotency_records {sql_suffix} _id = {}",
                sql_literal(key)
            ),
            &[],
        )
        .await?;
    Ok(rows[0].try_get::<_, i64>("count")?)
}

async fn run_concurrent_idempotency_round(
    clients: &[Arc<Client>],
    requests: Vec<IdempotencyRequest>,
) -> Result<Vec<IdempotencyOutcome>, TestError> {
    let barrier = Arc::new(Barrier::new(clients.len()));
    let mut handles = Vec::with_capacity(clients.len());
    for (client, request) in clients.iter().cloned().zip(requests) {
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            run_idempotent_request(&client, &request).await
        }));
    }
    let mut outcomes = Vec::with_capacity(handles.len());
    for handle in handles {
        outcomes.push(handle.await??);
    }
    Ok(outcomes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_idempotency_records_is_deterministic() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, prefix, client) =
        attach_organization_database(&admin, &stack).await?;
    seed_idempotency_table(&client).await?;

    let mut clients = Vec::with_capacity(IDEMPOTENCY_CLIENTS);
    for _ in 0..IDEMPOTENCY_CLIENTS {
        clients.push(Arc::new(connect(endpoint, &database_name).await?));
    }

    let mut total_created = 0_usize;
    let mut total_replayed = 0_usize;
    let mut total_idempotency_key_mismatch = 0_usize;

    for round in 0..IDEMPOTENCY_ROUNDS {
        let key = format!("sha256:xf3-same-{round}");
        let request_hash = format!("sha256:payload-{round}");
        let requests = (0..IDEMPOTENCY_CLIENTS)
            .map(|client_index| IdempotencyRequest {
                key: key.clone(),
                organization_id,
                request_hash: request_hash.clone(),
                response_body: format!("{{\"round\":{round},\"writer\":{client_index}}}"),
                expires_at: "2035-01-01T00:00:00Z",
            })
            .collect();
        let outcomes = run_concurrent_idempotency_round(&clients, requests).await?;
        let created: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| match outcome {
                IdempotencyOutcome::Created { .. } => Some(index),
                _ => None,
            })
            .collect();
        assert_eq!(
            created.len(),
            1,
            "round {round}: exactly one concurrent client must commit, outcomes={outcomes:?}"
        );
        let winner = created[0];
        let winner_body = format!("{{\"round\":{round},\"writer\":{winner}}}");
        let mut replayed = 0_usize;
        for (index, outcome) in outcomes.iter().enumerate() {
            match outcome {
                IdempotencyOutcome::Created {
                    response_status,
                    response_body,
                } => {
                    assert_eq!(index, winner);
                    assert_eq!(*response_status, 201);
                    assert_eq!(response_body, &winner_body);
                }
                IdempotencyOutcome::Replayed {
                    response_status,
                    response_body,
                } => {
                    replayed += 1;
                    assert_ne!(index, winner);
                    assert_eq!(*response_status, 201);
                    assert_eq!(
                        response_body, &winner_body,
                        "round {round}: losing client must read the winner's saved response"
                    );
                }
                IdempotencyOutcome::IdempotencyKeyMismatch => {
                    panic!("round {round}: same request_hash must not return 409");
                }
                IdempotencyOutcome::Unexpected(text) => {
                    panic!("round {round}: unexpected outcome: {text}");
                }
            }
        }
        assert_eq!(replayed, IDEMPOTENCY_CLIENTS - 1);
        total_created += 1;
        total_replayed += replayed;

        let rows = client
            .query(
                &format!(
                    "SELECT COUNT(*) AS count FROM idempotency_records WHERE _id = {}",
                    sql_literal(&key)
                ),
                &[],
            )
            .await?;
        let count: i64 = rows[0].try_get("count")?;
        assert_eq!(
            count, 1,
            "round {round}: exactly one idempotency row must exist"
        );
    }

    // Mixed request_hash rounds: 5 clients share one hash, 5 another. The single
    // winner's group gets saved-response replays (4), the other group gets 409 (5).
    for round in 0..IDEMPOTENCY_ROUNDS {
        let key = format!("sha256:xf3-mixed-{round}");
        let hash_a = format!("sha256:mixed-a-{round}");
        let hash_b = format!("sha256:mixed-b-{round}");
        let requests: Vec<_> = (0..IDEMPOTENCY_CLIENTS)
            .map(|client_index| IdempotencyRequest {
                key: key.clone(),
                organization_id,
                request_hash: if client_index < IDEMPOTENCY_CLIENTS / 2 {
                    hash_a.clone()
                } else {
                    hash_b.clone()
                },
                response_body: format!("{{\"round\":{round},\"writer\":{client_index}}}"),
                expires_at: "2035-01-01T00:00:00Z",
            })
            .collect();
        let original_hashes: Vec<String> =
            requests.iter().map(|r| r.request_hash.clone()).collect();
        let outcomes = run_concurrent_idempotency_round(&clients, requests).await?;
        let created: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| match outcome {
                IdempotencyOutcome::Created { .. } => Some(index),
                _ => None,
            })
            .collect();
        assert_eq!(
            created.len(),
            1,
            "mixed round {round}: exactly one client must commit, outcomes={outcomes:?}"
        );
        let winner = created[0];
        let winner_body = format!("{{\"round\":{round},\"writer\":{winner}}}");
        let winner_hash = &original_hashes[winner];
        let mut replayed = 0_usize;
        let mut conflicts = 0_usize;
        for (index, outcome) in outcomes.iter().enumerate() {
            match outcome {
                IdempotencyOutcome::Created { .. } => assert_eq!(index, winner),
                IdempotencyOutcome::Replayed {
                    response_status,
                    response_body,
                } => {
                    replayed += 1;
                    assert_eq!(*response_status, 201);
                    assert_eq!(response_body, &winner_body);
                    assert_eq!(
                        &original_hashes[index], winner_hash,
                        "only matching request_hash may replay the saved response"
                    );
                }
                IdempotencyOutcome::IdempotencyKeyMismatch => {
                    conflicts += 1;
                    assert_ne!(
                        &original_hashes[index], winner_hash,
                        "mismatching request_hash must yield 409 Conflict"
                    );
                }
                IdempotencyOutcome::Unexpected(text) => {
                    panic!("mixed round {round}: unexpected outcome: {text}");
                }
            }
        }
        assert_eq!(replayed, IDEMPOTENCY_CLIENTS / 2 - 1);
        assert_eq!(conflicts, IDEMPOTENCY_CLIENTS / 2);
        total_created += 1;
        total_replayed += replayed;
        total_idempotency_key_mismatch += conflicts;
    }

    // Expired key: all 10 clients pass ASSERT on the expired row concurrently;
    // serialization must still allow exactly one overwrite/commit.
    for round in 0..2 {
        let key = format!("sha256:xf3-expired-{round}");
        let old_body = format!("{{\"expired\":true,\"round\":{round}}}");
        client
            .batch_execute(&format!(
                "INSERT INTO idempotency_records RECORDS {{ _id: {key}, organization_id: UUID '{organization_id}', principal_id: 'member:expired', method: 'POST', path: '/v1/tasks', request_hash: 'sha256:old-{round}', result_entity_type: 'task', result_entity_id: UUID '{}', response_status: 500::BIGINT, response_body: {}, expires_at: TIMESTAMP '2020-01-01T00:00:00Z' }};",
                Uuid::now_v7(),
                sql_literal(&old_body),
                key = sql_literal(&key),
            ))
            .await?;
        let request_hash = format!("sha256:new-expired-{round}");
        let requests: Vec<_> = (0..IDEMPOTENCY_CLIENTS)
            .map(|client_index| IdempotencyRequest {
                key: key.clone(),
                organization_id,
                request_hash: request_hash.clone(),
                response_body: format!(
                    "{{\"expired\":false,\"round\":{round},\"writer\":{client_index}}}"
                ),
                expires_at: "2035-01-01T00:00:00Z",
            })
            .collect();
        let outcomes = run_concurrent_idempotency_round(&clients, requests).await?;
        let created: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| match outcome {
                IdempotencyOutcome::Created { .. } => Some(index),
                _ => None,
            })
            .collect();
        assert_eq!(
            created.len(),
            1,
            "expired round {round}: exactly one client must overwrite, outcomes={outcomes:?}"
        );
        let winner = created[0];
        let winner_body = format!("{{\"expired\":false,\"round\":{round},\"writer\":{winner}}}");
        let mut replayed = 0_usize;
        for (index, outcome) in outcomes.iter().enumerate() {
            match outcome {
                IdempotencyOutcome::Created {
                    response_status,
                    response_body,
                } => {
                    assert_eq!(index, winner);
                    assert_eq!(*response_status, 201);
                    assert_eq!(response_body, &winner_body);
                }
                IdempotencyOutcome::Replayed {
                    response_status,
                    response_body,
                } => {
                    replayed += 1;
                    assert_eq!(*response_status, 201);
                    assert_eq!(response_body, &winner_body);
                }
                IdempotencyOutcome::IdempotencyKeyMismatch => {
                    panic!("expired round {round}: same request_hash must not yield 409");
                }
                IdempotencyOutcome::Unexpected(text) => {
                    panic!("expired round {round}: unexpected outcome: {text}");
                }
            }
        }
        assert_eq!(replayed, IDEMPOTENCY_CLIENTS - 1);
        total_created += 1;
        total_replayed += replayed;
        let old_exists = client
            .query(
                &format!(
                    "SELECT COUNT(*) AS count FROM idempotency_records WHERE _id = {} AND response_body = {}",
                    sql_literal(&key),
                    sql_literal(&old_body)
                ),
                &[],
            )
            .await?;
        let old_count: i64 = old_exists[0].try_get("count")?;
        assert_eq!(old_count, 0, "expired saved body must be overwritten");
    }

    // ERASE on idempotency_records destroys prior history and allows key reuse.
    let erased_key = format!("sha256:xf3-erased-{organization_id}");
    let erased_body = format!("{{\"pii\":\"erase-marker-{organization_id}\"}}");
    client
        .batch_execute(&format!(
            "INSERT INTO idempotency_records RECORDS {{ _id: {key}, organization_id: UUID '{organization_id}', principal_id: 'member:erase', method: 'POST', path: '/v1/tasks', request_hash: 'sha256:erase-old', result_entity_type: 'task', result_entity_id: UUID '{entity}', response_status: 201::BIGINT, response_body: {body}, expires_at: TIMESTAMP '2035-01-01T00:00:00Z' }};",
            key = sql_literal(&erased_key),
            body = sql_literal(&erased_body),
            entity = Uuid::now_v7(),
        ))
        .await?;
    let row = client
        .query(
            &format!(
                "SELECT _system_from FROM idempotency_records WHERE _id = {}",
                sql_literal(&erased_key)
            ),
            &[],
        )
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| test_error("erased idempotency record was not inserted"))?;
    let before_erase: DateTime<Utc> = row.try_get("_system_from")?;
    let before_erase_text = before_erase.to_rfc3339_opts(SecondsFormat::Micros, true);

    assert_eq!(
        count_idempotency_rows(&client, &erased_key, "WHERE").await?,
        1
    );

    client
        .batch_execute(&format!(
            "ERASE FROM idempotency_records WHERE _id = {};",
            sql_literal(&erased_key)
        ))
        .await?;
    assert_eq!(
        count_idempotency_rows(&client, &erased_key, "WHERE").await?,
        0,
        "ERASED idempotency record must disappear from current state"
    );
    assert_eq!(
        count_idempotency_rows(
            &client,
            &erased_key,
            "FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE"
        )
        .await?,
        0,
        "ERASED idempotency record must disappear from FOR ALL SYSTEM_TIME"
    );
    let as_of_old_rows = client
        .query(
            "SELECT COUNT(*) AS count FROM idempotency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::VARCHAR",
            &[&before_erase_text, &erased_key],
        )
        .await?;
    let as_of_old_count: i64 = as_of_old_rows[0].try_get("count")?;
    assert_eq!(
        as_of_old_count, 0,
        "ERASED idempotency record must disappear from prior system-time AS OF queries"
    );

    let new_body = format!("{{\"reused\":true,\"id\":\"{organization_id}\"}}");
    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    client
        .batch_execute(&format!(
            "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{request_id}', event_batch_id: '{batch_id}' }}); ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; INSERT INTO idempotency_records RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', principal_id: 'member:erase', method: 'POST', path: '/v1/tasks', request_hash: 'sha256:erase-new', result_entity_type: 'task', result_entity_id: UUID '{}', response_status: 200::BIGINT, response_body: {}, expires_at: TIMESTAMP '2035-01-01T00:00:00Z' }}; COMMIT;",
            sql_literal(&erased_key),
            sql_literal(&erased_key),
            Uuid::now_v7(),
            sql_literal(&new_body),
        ))
        .await?;
    assert_eq!(
        count_idempotency_rows(&client, &erased_key, "WHERE").await?,
        1,
        "key must be reusable after ERASE"
    );
    assert_eq!(
        count_idempotency_rows(
            &client,
            &erased_key,
            "FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE"
        )
        .await?,
        1,
        "history must contain only the post-erase recreated version"
    );
    let new_rows = client
        .query(
            &format!(
                "SELECT response_body FROM idempotency_records FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = {}",
                sql_literal(&erased_key)
            ),
            &[],
        )
        .await?;
    let stored_body: String = new_rows[0].try_get("response_body")?;
    assert_eq!(stored_body, new_body, "old erased body must not survive");
    let as_of_old_after_reuse = client
        .query(
            "SELECT COUNT(*) AS count FROM idempotency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::VARCHAR",
            &[&before_erase_text, &erased_key],
        )
        .await?;
    let as_of_old_after_reuse_count: i64 = as_of_old_after_reuse[0].try_get("count")?;
    assert_eq!(
        as_of_old_after_reuse_count, 0,
        "re-creating the key must not resurrect erased prior history"
    );

    eprintln!(
        "idempotency_records concurrent: rounds={IDEMPOTENCY_ROUNDS} same_hash + {IDEMPOTENCY_ROUNDS} mixed_hash, clients={IDEMPOTENCY_CLIENTS}, created={total_created}, replayed={total_replayed}, idempotency_key_mismatch={total_idempotency_key_mismatch}, deterministic=100%"
    );

    cleanup_database(&admin, &database_name, &prefix, filer).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XF-3.3: ERASE and compaction confirmation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erase_compaction_confirmation_and_idempotency_reuse() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let health_endpoint = stack.xtdb().config().health_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, prefix, client) =
        attach_organization_database(&admin, &stack).await?;
    let client = Arc::new(client);

    client
        .batch_execute(
            "CREATE TABLE people (_id, organization_id, name, status); CREATE TABLE idempotency_records (_id, organization_id, principal_id, method, path, request_hash, result_entity_type, result_entity_id, response_status, response_body, expires_at);",
        )
        .await?;

    let target_id = Uuid::now_v7();
    let keep_id = Uuid::now_v7();
    let marker = format!("pii-marker-{organization_id}");
    let insert_time = epoch_seconds()?;
    let sql = format!(
        "INSERT INTO people RECORDS {{ _id: UUID '{target_id}', organization_id: UUID '{organization_id}', name: {}, status: 'active' }}, {{ _id: UUID '{keep_id}', organization_id: UUID '{organization_id}', name: 'keep-me', status: 'active' }};",
        sql_literal(&marker),
    );
    client.batch_execute(&sql).await?;

    let idem_key = format!("sha256:xf3-erase-{organization_id}");
    let idem_body = format!("{{\"pii\":\"{marker}\"}}");
    client
        .batch_execute(&format!(
            "INSERT INTO idempotency_records RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', principal_id: 'member:erase', method: 'POST', path: '/v1/tasks', request_hash: 'sha256:erase-spike', result_entity_type: 'task', result_entity_id: UUID '{entity}', response_status: 201::BIGINT, response_body: {}, expires_at: TIMESTAMP '2035-01-01T00:00:00Z' }};",
            sql_literal(&idem_key),
            sql_literal(&idem_body),
            entity = Uuid::now_v7(),
        ))
        .await?;

    // Wait for the insert block to land in object storage before ERASE so the
    // erased data exists in a flushed block (not only in the live index).
    let upload_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let upload = metric(
            health_endpoint,
            "xtdb_block_last_upload_time_seconds",
            Some(&database_name),
        )
        .await?;
        if upload >= insert_time {
            break;
        }
        if Instant::now() > upload_deadline {
            return Err(test_error("timed out waiting for pre-erase block upload"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let baseline_compactor_jobs =
        metric(health_endpoint, "compactor_job_timer_seconds_count", None).await?;

    let as_of_before_erase = Utc::now();
    let as_of_before_text = as_of_before_erase.to_rfc3339_opts(SecondsFormat::Micros, true);
    let before_rows = client
        .query(
            "SELECT COUNT(*) AS count FROM people FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
            &[&as_of_before_text, &target_id.to_string()],
        )
        .await?;
    let before_count: i64 = before_rows[0].try_get("count")?;
    assert_eq!(before_count, 1, "target must be visible before ERASE");

    let t_erase = epoch_seconds()?;
    client
        .batch_execute(&format!(
            "ERASE FROM people WHERE _id = UUID '{target_id}'; ERASE FROM idempotency_records WHERE _id = {};",
            sql_literal(&idem_key)
        ))
        .await?;

    let verify_erased = || {
        let client = client.clone();
        let target_id = target_id.to_string();
        let as_of_before_text = as_of_before_text.clone();
        let idem_key = idem_key.clone();
        async move {
            let current_rows = client
                .query(
                    "SELECT COUNT(*) AS count FROM people WHERE _id = $1::UUID",
                    &[&target_id],
                )
                .await?;
            let current: i64 = current_rows[0].try_get("count")?;
            let history_rows = client
                .query(
                    "SELECT COUNT(*) AS count FROM people FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = $1::UUID",
                    &[&target_id],
                )
                .await?;
            let history: i64 = history_rows[0].try_get("count")?;
            let as_of_rows = client
                .query(
                    "SELECT COUNT(*) AS count FROM people FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
                    &[&as_of_before_text, &target_id],
                )
                .await?;
            let as_of: i64 = as_of_rows[0].try_get("count")?;
            let keep_rows = client
                .query(
                    "SELECT COUNT(*) AS count FROM people WHERE _id = $1::UUID",
                    &[&keep_id.to_string()],
                )
                .await?;
            let keep: i64 = keep_rows[0].try_get("count")?;
            let idem_rows = client
                .query(
                    &format!(
                        "SELECT COUNT(*) AS count FROM idempotency_records FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = {}",
                        sql_literal(&idem_key)
                    ),
                    &[],
                )
                .await?;
            let idem: i64 = idem_rows[0].try_get("count")?;
            Ok::<_, TestError>((current, history, as_of, keep, idem))
        }
    };

    let (current, history, as_of, keep, idem) = verify_erased().await?;
    assert_eq!(current, 0, "ERASE must hide target immediately");
    assert_eq!(
        history, 0,
        "ERASE must remove target from FOR ALL SYSTEM_TIME"
    );
    assert_eq!(as_of, 0, "ERASE must remove target from prior AS OF");
    assert_eq!(keep, 1, "unrelated row must survive ERASE");
    assert_eq!(idem, 0, "ERASE must remove idempotency_records entry");

    // Exact confirmation mechanism available through public XTDB 2.2.1
    // surfaces: the block containing ERASE must be uploaded and the compactor
    // must have run a job after the baseline, with no jobs left pending.
    let confirm_started = Instant::now();
    let deadline = confirm_started + Duration::from_secs(30);
    let (observed_upload, observed_jobs_count, observed_jobs_available) = loop {
        let metrics_body = fetch_metrics(health_endpoint).await?;
        let upload = metric_value(
            &metrics_body,
            "xtdb_block_last_upload_time_seconds",
            Some(&database_name),
        )
        .ok_or_else(|| test_error("missing block upload metric"))?;
        let job_count =
            metric_value(&metrics_body, "compactor_job_timer_seconds_count", None).unwrap_or(0.0);
        let jobs_available =
            metric_value(&metrics_body, "compactor_jobs_available", None).unwrap_or(1.0);
        if upload > t_erase && job_count > baseline_compactor_jobs && jobs_available == 0.0 {
            break (upload, job_count, jobs_available);
        }
        if Instant::now() > deadline {
            return Err(test_error(format!(
                "timed out waiting for ERASE/compaction confirmation: upload={upload} t_erase={t_erase} jobs_count={job_count} baseline={baseline_compactor_jobs} jobs_available={jobs_available}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let confirmation_elapsed = confirm_started.elapsed();

    let (current, history, as_of, keep, idem) = verify_erased().await?;
    assert_eq!(current, 0);
    assert_eq!(history, 0);
    assert_eq!(as_of, 0);
    assert_eq!(keep, 1);
    assert_eq!(idem, 0);
    eprintln!(
        "ERASE compaction confirmation: target_people={target_id} target_idempotency={idem_key} erase_epoch={t_erase:.6} block_upload_epoch={observed_upload:.6} compactor_jobs={baseline_compactor_jobs}->{observed_jobs_count} jobs_available={observed_jobs_available} wait={confirmation_elapsed:?} all_system_time=0"
    );

    // Observability check of the object-store compacted outputs: newer L1
    // compaction files drop the erased value, while superseded files remain
    // until the GC retention horizon (see docs/spikes/XF-3.md).
    for (table, prefix_suffix) in [
        ("people", format!("{prefix}/v06/tables/public$people/data")),
        (
            "idempotency_records",
            format!("{prefix}/v06/tables/public$idempotency_records/data"),
        ),
    ] {
        let entries = filer_list(filer, &prefix_suffix).await?;
        for entry in entries {
            let full_path = entry
                .get("FullPath")
                .and_then(|value| value.as_str())
                .ok_or_else(|| test_error("filer entry missing FullPath"))?;
            let bytes = filer_get_bytes(filer, full_path).await?;
            let contains_marker = bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes());
            let file_name = full_path.rsplit('/').next().unwrap_or(full_path);
            eprintln!(
                "ERASE object-store data: table={table} file={file_name} bytes={} contains_erased_marker={contains_marker}",
                bytes.len()
            );
        }
    }

    // Reuse the erased idempotency key after ERASE.
    let new_hash = "sha256:erase-reused";
    let new_body = "{\"reused\":true}";
    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    client
        .batch_execute(&format!(
            "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{request_id}', event_batch_id: '{batch_id}' }}); ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; INSERT INTO idempotency_records RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', principal_id: 'member:erase', method: 'POST', path: '/v1/tasks', request_hash: {}, result_entity_type: 'task', result_entity_id: UUID '{}', response_status: 200::BIGINT, response_body: {}, expires_at: TIMESTAMP '2035-01-01T00:00:00Z' }}; COMMIT;",
            sql_literal(&idem_key),
            sql_literal(&idem_key),
            sql_literal(new_hash),
            Uuid::now_v7(),
            sql_literal(new_body),
        ))
        .await?;
    let rows = client
        .query(
            &format!(
                "SELECT response_body FROM idempotency_records FOR ALL VALID_TIME FOR ALL SYSTEM_TIME WHERE _id = {}",
                sql_literal(&idem_key)
            ),
            &[],
        )
        .await?;
    assert_eq!(
        rows.len(),
        1,
        "reused key must have exactly one history row"
    );
    let stored_body: String = rows[0].try_get("response_body")?;
    assert_eq!(stored_body, new_body);

    cleanup_database(&admin, &database_name, &prefix, filer).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XF-3.4: FOR SYSTEM_TIME AS OF p95 on 10,000 records
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn as_of_latency_on_10000_records() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, prefix, client) =
        attach_organization_database(&admin, &stack).await?;
    client
        .batch_execute("CREATE TABLE latency_records (_id, organization_id, seq, payload);")
        .await?;

    let mut ids = Vec::with_capacity(AS_OF_RECORD_COUNT);
    let insert_started = Instant::now();
    for batch_start in (0..AS_OF_RECORD_COUNT).step_by(AS_OF_BATCH_SIZE) {
        let batch_end = (batch_start + AS_OF_BATCH_SIZE).min(AS_OF_RECORD_COUNT);
        let mut records = String::with_capacity(AS_OF_BATCH_SIZE * 120);
        for index in batch_start..batch_end {
            let id = Uuid::now_v7();
            ids.push(id);
            if index > batch_start {
                records.push_str(", ");
            }
            records.push_str(&format!(
                "{{ _id: UUID '{id}', organization_id: UUID '{organization_id}', seq: {index}::BIGINT, payload: '{{\"n\":{index},\"text\":\"latency-payload-{index}\"}}' }}"
            ));
        }
        client
            .batch_execute(&format!("INSERT INTO latency_records RECORDS {records};"))
            .await?;
    }
    let insert_elapsed = insert_started.elapsed();
    let count_rows = client
        .query("SELECT COUNT(*) AS count FROM latency_records", &[])
        .await?;
    let count: i64 = count_rows[0].try_get("count")?;
    assert_eq!(count as usize, AS_OF_RECORD_COUNT);

    let last_id = ids
        .last()
        .ok_or_else(|| test_error("no latency record ids"))?
        .to_string();
    let as_of_rows = client
        .query(
            "SELECT _system_from FROM latency_records WHERE _id = $1::UUID",
            &[&last_id],
        )
        .await?;
    let as_of: DateTime<Utc> = as_of_rows[0].try_get("_system_from")?;
    let as_of_text = as_of.to_rfc3339_opts(SecondsFormat::Micros, true);

    // Warm up.
    for _ in 0..10 {
        let rows = client
            .query(
                "SELECT COUNT(*) AS count FROM latency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ",
                &[&as_of_text],
            )
            .await?;
        let scanned: i64 = rows[0].try_get("count")?;
        assert_eq!(scanned as usize, AS_OF_RECORD_COUNT);
    }
    for id in ids.iter().take(10) {
        let id_text = id.to_string();
        let rows = client
            .query(
                "SELECT _id FROM latency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
                &[&as_of_text, &id_text],
            )
            .await?;
        assert_eq!(rows.len(), 1);
    }

    let samples = 100_usize;
    let mut full_scan_ms = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        let rows = client
            .query(
                "SELECT COUNT(*) AS count FROM latency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ",
                &[&as_of_text],
            )
            .await?;
        full_scan_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        let scanned: i64 = rows[0].try_get("count")?;
        assert_eq!(scanned as usize, AS_OF_RECORD_COUNT);
    }

    let point_samples = 200_usize;
    let mut point_ms = Vec::with_capacity(point_samples);
    for iteration in 0..point_samples {
        let id_text = ids[iteration % ids.len()].to_string();
        let started = Instant::now();
        let rows = client
            .query(
                "SELECT CAST(_id AS VARCHAR) AS id, CAST(payload AS VARCHAR) AS payload FROM latency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
                &[&as_of_text, &id_text],
            )
            .await?;
        point_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(rows.len(), 1);
        let payload: String = rows[0].try_get("payload")?;
        assert!(payload.contains("latency-payload-"));
    }

    let full_p50 = percentile_ms(&mut full_scan_ms.clone(), 0.50);
    let full_p95 = percentile_ms(&mut full_scan_ms.clone(), 0.95);
    let full_p99 = percentile_ms(&mut full_scan_ms.clone(), 0.99);
    let point_p50 = percentile_ms(&mut point_ms.clone(), 0.50);
    let point_p95 = percentile_ms(&mut point_ms.clone(), 0.95);
    let point_p99 = percentile_ms(&mut point_ms.clone(), 0.99);
    eprintln!(
        "AS OF 10k records: insert={insert_elapsed:?} full_scan(n={samples}) p50={full_p50:.2}ms p95={full_p95:.2}ms p99={full_p99:.2}ms; point_lookup(n={point_samples}) p50={point_p50:.2}ms p95={point_p95:.2}ms p99={point_p99:.2}ms"
    );
    assert!(
        full_p95 <= 60.0,
        "full-scan AS OF p95 {full_p95:.2} ms exceeds 60 ms DoD threshold"
    );
    assert!(
        point_p95 <= 60.0,
        "point-lookup AS OF p95 {point_p95:.2} ms exceeds 60 ms DoD threshold"
    );

    cleanup_database(&admin, &database_name, &prefix, filer).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XF-4: X-Tx-Id, xt.txs ordering/correlation, Projector watermarks, SKIP_DBS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedTx {
    tx_id: i64,
    committed: String,
    system_time_text: String,
    metadata_text: Option<String>,
    error_text: Option<String>,
}

fn parse_xtdb_timestamp(text: &str) -> Result<DateTime<Utc>, TestError> {
    let normalized = normalize_xtdb_timestamp(text)?;
    DateTime::parse_from_rfc3339(&normalized)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| test_error(format!("invalid XTDB timestamp '{text}': {error}")))
}

fn normalize_xtdb_timestamp(text: &str) -> Result<String, TestError> {
    let without_bracket_zone = text.strip_suffix("[UTC]").unwrap_or(text);
    if without_bracket_zone.contains('[') || without_bracket_zone.contains(']') {
        return Err(test_error(format!(
            "invalid XTDB timestamp '{text}': unsupported bracket zone notation"
        )));
    }
    let normalized = without_bracket_zone.replace(' ', "T");
    let Some((datetime_prefix, timezone_suffix)) = split_timestamp_timezone(&normalized) else {
        return Ok(normalized);
    };
    let Some((date_part, time_part)) = datetime_prefix.split_once('T') else {
        return Ok(normalized);
    };
    if date_part.is_empty() || time_part.is_empty() {
        return Ok(normalized);
    }
    let normalized_time = if time_part.matches(':').count() == 1 {
        format!("{time_part}:00")
    } else {
        time_part.to_owned()
    };
    Ok(format!("{date_part}T{normalized_time}{timezone_suffix}"))
}

fn split_timestamp_timezone(normalized: &str) -> Option<(&str, &str)> {
    if let Some(last) = normalized.chars().last()
        && (last == 'Z' || last == 'z')
    {
        let split = normalized.len().checked_sub(last.len_utf8())?;
        return Some((&normalized[..split], &normalized[split..]));
    }
    let time_start = normalized.find('T')?.checked_add('T'.len_utf8())?;
    let time_tail = &normalized[time_start..];
    let offset_index = time_tail.find(['+', '-'])?;
    let split = time_start.checked_add(offset_index)?;
    Some((&normalized[..split], &normalized[split..]))
}

#[test]
fn xtdb_timestamp_parser_accepts_xtdb_forms_and_rejects_invalid_values() -> TestResult {
    let minute = parse_xtdb_timestamp("2026-12-31T08:00Z[UTC]")?;
    let expected_minute = DateTime::parse_from_rfc3339("2026-12-31T08:00:00Z")?.with_timezone(&Utc);
    assert_eq!(minute, expected_minute);
    assert_eq!(minute.to_rfc3339(), "2026-12-31T08:00:00+00:00");

    let seconds = parse_xtdb_timestamp("2026-12-31T08:00:01Z[UTC]")?;
    assert_eq!(seconds.timestamp(), minute.timestamp() + 1);
    assert_eq!(seconds.to_rfc3339(), "2026-12-31T08:00:01+00:00");

    let subseconds = parse_xtdb_timestamp("2026-12-31T08:00:01.123456Z[UTC]")?;
    assert_eq!(subseconds.timestamp(), seconds.timestamp());
    assert_eq!(subseconds.timestamp_subsec_micros(), 123_456);

    let without_bracket = parse_xtdb_timestamp("2026-12-31T08:00:01.5Z")?;
    assert_eq!(without_bracket.timestamp(), seconds.timestamp());
    assert_eq!(without_bracket.timestamp_subsec_millis(), 500);

    let offset_suffix = parse_xtdb_timestamp("2026-12-31T08:00:01+00:00[UTC]")?;
    assert_eq!(offset_suffix, seconds);

    let spaced = parse_xtdb_timestamp("2026-12-31 08:00Z[UTC]")?;
    assert_eq!(spaced, minute);

    for invalid in [
        "",
        "not-a-timestamp",
        "2026-12-31T08:00:01",
        "2026-12-31T08:60Z[UTC]",
        "2026-12-31T25:00Z[UTC]",
        "2026-12-31T08:00.5Z[UTC]",
        "2026-12-31T08:00Z[PST]",
    ] {
        let error = parse_xtdb_timestamp(invalid)
            .err()
            .ok_or_else(|| test_error(format!("timestamp must be rejected: {invalid}")))?;
        assert!(
            error.to_string().contains("invalid XTDB timestamp"),
            "invalid timestamp error must identify the input: {error}"
        );
    }
    Ok(())
}

async fn query_txs_after(
    client: &Client,
    after_tx_id: i64,
    limit: i64,
) -> Result<Vec<RecordedTx>, TestError> {
    let sql = format!(
        "SELECT CAST(_id AS BIGINT) AS tx_id, CAST(committed AS VARCHAR) AS committed, CAST(system_time AS VARCHAR) AS system_time_text, CAST(user_metadata AS VARCHAR) AS metadata_text, CAST(error AS VARCHAR) AS error_text FROM xt.txs WHERE _id > {after_tx_id}::BIGINT ORDER BY _id ASC LIMIT {limit};"
    );
    let rows = client.query(&sql, &[]).await.map_err(|error| {
        test_error(format!("xt.txs batch query failed: {}", error_text(&error)))
    })?;
    rows.into_iter()
        .map(|row| {
            Ok(RecordedTx {
                tx_id: row.try_get("tx_id")?,
                committed: row.try_get("committed")?,
                system_time_text: row.try_get("system_time_text")?,
                metadata_text: row.try_get("metadata_text")?,
                error_text: row.try_get("error_text")?,
            })
        })
        .collect()
}

async fn query_txs_by_metadata(
    client: &Client,
    marker: &str,
) -> Result<Vec<RecordedTx>, TestError> {
    let sql = format!(
        "SELECT CAST(_id AS BIGINT) AS tx_id, CAST(committed AS VARCHAR) AS committed, CAST(system_time AS VARCHAR) AS system_time_text, CAST(user_metadata AS VARCHAR) AS metadata_text, CAST(error AS VARCHAR) AS error_text FROM xt.txs WHERE CAST(user_metadata AS VARCHAR) LIKE {} ORDER BY _id ASC;",
        sql_literal(&format!("%{marker}%"))
    );
    let rows = client.query(&sql, &[]).await.map_err(|error| {
        test_error(format!(
            "xt.txs metadata lookup failed: {}",
            error_text(&error)
        ))
    })?;
    rows.into_iter()
        .map(|row| {
            Ok(RecordedTx {
                tx_id: row.try_get("tx_id")?,
                committed: row.try_get("committed")?,
                system_time_text: row.try_get("system_time_text")?,
                metadata_text: row.try_get("metadata_text")?,
                error_text: row.try_get("error_text")?,
            })
        })
        .collect()
}

async fn observe_tx_ids_once(
    client: &Client,
    seen: &mut HashSet<i64>,
    max_seen: &mut Option<i64>,
    late_lower: &mut Vec<i64>,
) -> Result<(), TestError> {
    let rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id ASC;",
            &[],
        )
        .await
        .map_err(|error| test_error(format!("observer query failed: {}", error_text(&error))))?;
    for row in rows {
        let tx_id: i64 = row.try_get("tx_id")?;
        if seen.insert(tx_id) {
            if let Some(previous_max) = *max_seen
                && tx_id < previous_max
            {
                late_lower.push(tx_id);
            }
            if max_seen.is_none_or(|previous_max| tx_id > previous_max) {
                *max_seen = Some(tx_id);
            }
        }
    }
    Ok(())
}

async fn query_all_txs(client: &Client) -> Result<Vec<RecordedTx>, TestError> {
    let rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id, CAST(committed AS VARCHAR) AS committed, CAST(system_time AS VARCHAR) AS system_time_text, CAST(user_metadata AS VARCHAR) AS metadata_text, CAST(error AS VARCHAR) AS error_text FROM xt.txs ORDER BY _id ASC;",
            &[],
        )
        .await
        .map_err(|error| test_error(format!("xt.txs full query failed: {}", error_text(&error))))?;
    rows.into_iter()
        .map(|row| {
            Ok(RecordedTx {
                tx_id: row.try_get("tx_id")?,
                committed: row.try_get("committed")?,
                system_time_text: row.try_get("system_time_text")?,
                metadata_text: row.try_get("metadata_text")?,
                error_text: row.try_get("error_text")?,
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x_tx_id_correlation_and_system_time_uniqueness_under_concurrency() -> TestResult {
    const WRITERS: usize = 16;
    const TX_PER_WRITER: usize = 5;
    const ABORT_WRITERS: usize = 4;

    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, prefix, client) =
        attach_organization_database(&admin, &stack).await?;
    client
        .batch_execute(
            "CREATE TABLE probe_entities (_id, organization_id, label); CREATE TABLE probe_events (_id, organization_id, entity_type, entity_id, event_type, actor_type, actor_id, payload, event_batch_id);",
        )
        .await?;

    let first_rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id ASC LIMIT 1;",
            &[],
        )
        .await?;
    let first_tx_id: i64 = first_rows
        .first()
        .ok_or_else(|| test_error("fresh organization has no xt.txs rows"))?
        .try_get("tx_id")?;
    assert_eq!(
        first_tx_id, 0,
        "fresh organization_<uuid_with_underscores> database starts xt.txs._id at 0"
    );

    let actor_id = Uuid::parse_str("0193f1a0-4100-7000-8000-000000000001")?;
    let singleton_batch_id = Uuid::now_v7().to_string();
    let singleton_request_id = Uuid::now_v7().to_string();
    let singleton_entity_id = Uuid::now_v7();
    let singleton_event_id = Uuid::now_v7();
    let singleton_sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); \
         INSERT INTO probe_entities RECORDS {{ _id: UUID '{}', organization_id: UUID '{}', label: 'singleton' }}; \
         INSERT INTO probe_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{}', entity_type: 'probe_entity', entity_id: UUID '{}', event_type: 'probe.created', actor_type: 'organization_member', actor_id: UUID '{}', payload: '{{}}', event_batch_id: '{}' }}; \
         COMMIT;",
        singleton_request_id,
        singleton_batch_id,
        singleton_entity_id,
        organization_id,
        singleton_event_id,
        organization_id,
        singleton_entity_id,
        actor_id,
        singleton_batch_id
    );
    client.batch_execute(&singleton_sql).await?;

    let token_rows = client.query("SHOW AWAIT_TOKEN;", &[]).await?;
    let await_token: String = token_rows
        .first()
        .ok_or_else(|| test_error("SHOW AWAIT_TOKEN returned no row"))?
        .try_get(0)?;
    assert!(!await_token.is_empty());

    let await_connection = connect(endpoint, &database_name).await?;
    await_connection
        .batch_execute(&format!(
            "BEGIN READ ONLY WITH (AWAIT_TOKEN = {});",
            sql_literal(&await_token)
        ))
        .await?;
    let awaited_rows = await_connection
        .query(
            &format!(
                "SELECT _id FROM probe_entities WHERE _id = UUID '{}';",
                singleton_entity_id
            ),
            &[],
        )
        .await?;
    assert_eq!(
        awaited_rows.len(),
        1,
        "AWAIT_TOKEN read transaction must observe the committed entity"
    );
    await_connection.batch_execute("COMMIT;").await?;

    let singleton_txs = query_txs_by_metadata(&client, &singleton_request_id).await?;
    assert_eq!(singleton_txs.len(), 1);
    let singleton_tx = &singleton_txs[0];
    assert_eq!(singleton_tx.committed, "true");
    let singleton_meta = singleton_tx
        .metadata_text
        .as_deref()
        .ok_or_else(|| test_error("singleton tx metadata missing"))?;
    assert!(singleton_meta.contains(&singleton_batch_id));
    assert!(singleton_meta.contains(&singleton_request_id));

    let join_rows = client
        .query(
            &format!(
                "SELECT CAST(t._id AS BIGINT) AS tx_id, CAST(t.system_time AS VARCHAR) AS tx_system_time, CAST(d._system_from AS VARCHAR) AS event_system_time, d.event_batch_id AS event_batch_id \
                 FROM probe_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
                 JOIN xt.txs t ON d._system_from = t.system_time \
                 WHERE t._id = {}::BIGINT;",
                singleton_tx.tx_id
            ),
            &[],
        )
        .await?;
    assert_eq!(join_rows.len(), 1);
    let joined_batch_id: String = join_rows[0].try_get("event_batch_id")?;
    assert_eq!(joined_batch_id, singleton_batch_id);
    let tx_system_time: String = join_rows[0].try_get("tx_system_time")?;
    let event_system_time: String = join_rows[0].try_get("event_system_time")?;
    assert_eq!(
        parse_xtdb_timestamp(&tx_system_time)?,
        parse_xtdb_timestamp(&event_system_time)?
    );

    let done = Arc::new(AtomicBool::new(false));
    let observer_done = done.clone();
    let observer_database = database_name.clone();
    let observer_handle = tokio::spawn(async move {
        let observer = connect(endpoint, &observer_database)
            .await
            .map_err(|error| error.to_string())?;
        let mut seen = HashSet::new();
        let mut max_seen: Option<i64> = None;
        let mut late_lower = Vec::new();
        let mut snapshots = 0_usize;
        loop {
            observe_tx_ids_once(&observer, &mut seen, &mut max_seen, &mut late_lower)
                .await
                .map_err(|error| error.to_string())?;
            snapshots += 1;
            if observer_done.load(Ordering::Relaxed) {
                observe_tx_ids_once(&observer, &mut seen, &mut max_seen, &mut late_lower)
                    .await
                    .map_err(|error| error.to_string())?;
                snapshots += 1;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok::<_, String>((seen, late_lower, snapshots))
    });

    let barrier = Arc::new(Barrier::new(WRITERS));
    let mut writer_handles = Vec::with_capacity(WRITERS);
    for writer_index in 0..WRITERS {
        let writer_database = database_name.clone();
        let writer_barrier = barrier.clone();
        writer_handles.push(tokio::spawn(async move {
            let writer = connect(endpoint, &writer_database)
                .await
                .map_err(|error| error.to_string())?;
            writer_barrier.wait().await;
            for round in 0..TX_PER_WRITER {
                let batch_id = Uuid::now_v7().to_string();
                let request_id = Uuid::now_v7().to_string();
                let entity_id = Uuid::now_v7();
                let event_id = Uuid::now_v7();
                let sql = format!(
                    "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); \
                     INSERT INTO probe_entities RECORDS {{ _id: UUID '{}', organization_id: UUID '{}', label: 'writer-{writer_index}-round-{round}' }}; \
                     INSERT INTO probe_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{}', entity_type: 'probe_entity', entity_id: UUID '{}', event_type: 'probe.created', actor_type: 'organization_member', actor_id: UUID '{}', payload: '{{}}', event_batch_id: '{}' }}; \
                     COMMIT;",
                    request_id,
                    batch_id,
                    entity_id,
                    organization_id,
                    event_id,
                    organization_id,
                    entity_id,
                    actor_id,
                    batch_id
                );
                writer
                    .batch_execute(&sql)
                    .await
                    .map_err(|error| format!("writer {writer_index} round {round}: {}", error_text(&error)))?;
            }
            Ok::<(), String>(())
        }));
    }
    for handle in writer_handles {
        handle
            .await
            .map_err(|error| test_error(format!("writer task failed: {error}")))??;
    }

    let abort_barrier = Arc::new(Barrier::new(ABORT_WRITERS));
    let mut abort_handles = Vec::with_capacity(ABORT_WRITERS);
    for index in 0..ABORT_WRITERS {
        let abort_database = database_name.clone();
        let abort_gate = abort_barrier.clone();
        abort_handles.push(tokio::spawn(async move {
            let batch_id = Uuid::now_v7().to_string();
            let request_id = Uuid::now_v7().to_string();
            let connection = connect(endpoint, &abort_database)
                .await
                .map_err(|error| error.to_string())?;
            abort_gate.wait().await;
            let entity_id = Uuid::now_v7();
            let sql = format!(
                "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); \
                 ASSERT 1 = 0, 'intentional xf-4 abort probe {index}'; \
                 INSERT INTO probe_entities RECORDS {{ _id: UUID '{}', organization_id: UUID '{}', label: 'aborted-{index}' }}; \
                 COMMIT;",
                request_id,
                batch_id,
                entity_id,
                organization_id
            );
            let error = connection
                .batch_execute(&sql)
                .await
                .err()
                .ok_or_else(|| format!("aborted writer {index} unexpectedly committed"))?;
            let code = error_code(&error);
            if code.as_deref() != Some("xtdb/assert-failed") {
                return Err(format!(
                    "aborted writer {index} returned unexpected error: {}",
                    error_text(&error)
                ));
            }
            Ok::<_, String>((request_id, batch_id))
        }));
    }
    let mut aborted_requests = Vec::with_capacity(ABORT_WRITERS);
    for handle in abort_handles {
        let pair = handle
            .await
            .map_err(|error| test_error(format!("abort task failed: {error}")))??;
        aborted_requests.push(pair);
    }

    done.store(true, Ordering::Relaxed);
    let (observed_ids, late_lower_ids, snapshot_count) = observer_handle
        .await
        .map_err(|error| test_error(format!("observer task failed: {error}")))??;

    let all_txs = query_all_txs(&client).await?;
    let all_ids: Vec<i64> = all_txs.iter().map(|tx| tx.tx_id).collect();
    let requested_committed = 1 + WRITERS * TX_PER_WRITER;
    let mut distinct_system_times = HashSet::new();
    let mut previous_time: Option<DateTime<Utc>> = None;
    let mut committed_metadata_txs = 0_usize;
    let mut aborted_txs = 0_usize;
    for tx in &all_txs {
        let parsed_time = parse_xtdb_timestamp(&tx.system_time_text)?;
        assert!(
            distinct_system_times.insert(parsed_time),
            "duplicate xt.txs.system_time for tx {}",
            tx.tx_id
        );
        if let Some(previous) = previous_time {
            assert!(
                parsed_time > previous,
                "xt.txs.system_time must advance monotonically with _id at tx {}",
                tx.tx_id
            );
        }
        previous_time = Some(parsed_time);
        if tx.committed == "false" {
            aborted_txs += 1;
            assert!(
                tx.error_text
                    .as_deref()
                    .is_some_and(|text| !text.is_empty()),
                "aborted tx {} must carry a terminal error",
                tx.tx_id
            );
        }
        if let Some(metadata) = tx.metadata_text.as_deref()
            && metadata.contains("event_batch_id")
            && tx.committed == "true"
        {
            committed_metadata_txs += 1;
        }
    }
    assert_eq!(committed_metadata_txs, requested_committed);
    assert_eq!(aborted_txs, ABORT_WRITERS);
    for (request_id, _) in &aborted_requests {
        let rows = query_txs_by_metadata(&client, request_id).await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].committed, "false");
        assert!(
            rows[0]
                .error_text
                .as_deref()
                .is_some_and(|text| !text.is_empty())
        );
    }
    assert!(
        late_lower_ids.is_empty(),
        "observer saw late lower xt.txs._id values: {late_lower_ids:?}"
    );
    let all_id_set: HashSet<i64> = all_ids.iter().copied().collect();
    assert_eq!(
        observed_ids, all_id_set,
        "observer must have observed every xt.txs row exactly once"
    );

    let raw_events = client
        .query(
            "SELECT CAST(event_batch_id AS VARCHAR) AS event_batch_id FROM probe_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME;",
            &[],
        )
        .await?;
    let joined_events = client
        .query(
            "SELECT CAST(t._id AS BIGINT) AS tx_id, CAST(t.committed AS VARCHAR) AS committed, CAST(t.user_metadata AS VARCHAR) AS metadata_text, CAST(d.event_batch_id AS VARCHAR) AS event_batch_id \
             FROM probe_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
             JOIN xt.txs t ON d._system_from = t.system_time \
             ORDER BY t._id ASC, d._id ASC;",
            &[],
        )
        .await?;
    assert_eq!(
        joined_events.len(),
        raw_events.len(),
        "system_time join must match every domain event exactly once"
    );
    assert_eq!(raw_events.len(), requested_committed);
    for row in &joined_events {
        let committed: String = row.try_get("committed")?;
        let metadata: Option<String> = row.try_get("metadata_text")?;
        let event_batch_id: String = row.try_get("event_batch_id")?;
        assert_eq!(committed, "true");
        assert!(
            metadata
                .as_deref()
                .is_some_and(|text| text.contains(&event_batch_id)),
            "event_batch_id {event_batch_id} must match user_metadata"
        );
    }

    eprintln!(
        "XF-4 X-Tx-Id: await_token_obtained=true request_metadata_tx_id={}; event_join_rows={};",
        singleton_tx.tx_id,
        joined_events.len()
    );
    eprintln!(
        "XF-4 system_time concurrency: txs={} distinct_system_time={} committed_metadata_txs={committed_metadata_txs} aborted_txs={aborted_txs} observer_snapshots={snapshot_count} late_lower_ids={late_lower_ids:?} first_tx_id={first_tx_id}",
        all_txs.len(),
        distinct_system_times.len()
    );

    cleanup_database(&admin, &database_name, &prefix, filer).await?;
    Ok(())
}

// --- XF-4 two-step Projector simulation -----------------------------------

#[derive(Debug, Clone)]
struct ProjectorEvent {
    tx_id: i64,
    event_id: String,
    event_type: String,
    event_batch_id: String,
    payload: String,
}

struct SimulatedProjector {
    tx_batch_limit: i64,
    last_observed: i64,
    last_applied: i64,
    blocked_at: Option<i64>,
    pending_txs: VecDeque<RecordedTx>,
    pending_events: HashMap<i64, Vec<ProjectorEvent>>,
    applied_txs: Vec<i64>,
    applied_events: Vec<ProjectorEvent>,
    step2_event_counts: HashMap<i64, usize>,
    observed_batches: Vec<Vec<i64>>,
    repaired_poison: bool,
}

impl SimulatedProjector {
    fn new(tx_batch_limit: i64) -> Self {
        Self {
            tx_batch_limit,
            last_observed: -1,
            last_applied: -1,
            blocked_at: None,
            pending_txs: VecDeque::new(),
            pending_events: HashMap::new(),
            applied_txs: Vec::new(),
            applied_events: Vec::new(),
            step2_event_counts: HashMap::new(),
            observed_batches: Vec::new(),
            repaired_poison: false,
        }
    }

    async fn observe(&mut self, client: &Client) -> Result<usize, TestError> {
        let txs = query_txs_after(client, self.last_observed, self.tx_batch_limit).await?;
        if txs.is_empty() {
            self.observed_batches.push(Vec::new());
            return Ok(0);
        }
        let min_tx_id = txs
            .first()
            .ok_or_else(|| test_error("empty tx batch"))?
            .tx_id;
        let max_tx_id = txs
            .last()
            .ok_or_else(|| test_error("empty tx batch"))?
            .tx_id;
        if let Some(previous_batch) = self.observed_batches.last()
            && let Some(previous_max) = previous_batch.last()
            && min_tx_id <= *previous_max
        {
            return Err(test_error(format!(
                "projector observed late lower tx id {min_tx_id} after {previous_max}"
            )));
        }

        let sql = format!(
            "SELECT CAST(t._id AS BIGINT) AS tx_id, CAST(d._id AS VARCHAR) AS event_id, CAST(d.event_type AS VARCHAR) AS event_type, CAST(d.event_batch_id AS VARCHAR) AS event_batch_id, CAST(d.payload AS VARCHAR) AS payload \
             FROM domain_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
             JOIN xt.txs t ON d._system_from = t.system_time \
             WHERE t.committed = true AND t._id BETWEEN {min_tx_id}::BIGINT AND {max_tx_id}::BIGINT \
             ORDER BY t._id ASC, d._id ASC;"
        );
        let event_rows = client.query(&sql, &[]).await.map_err(|error| {
            test_error(format!(
                "projector step 2 query failed: {}",
                error_text(&error)
            ))
        })?;
        let mut grouped_events: HashMap<i64, Vec<ProjectorEvent>> = HashMap::new();
        for row in event_rows {
            let event = ProjectorEvent {
                tx_id: row.try_get("tx_id")?,
                event_id: row.try_get("event_id")?,
                event_type: row.try_get("event_type")?,
                event_batch_id: row.try_get("event_batch_id")?,
                payload: row.try_get("payload")?,
            };
            grouped_events.entry(event.tx_id).or_default().push(event);
        }

        for tx in &txs {
            let tx_events = grouped_events.remove(&tx.tx_id).unwrap_or_default();
            self.step2_event_counts.insert(tx.tx_id, tx_events.len());
            if !tx_events.is_empty() {
                if tx.committed != "true" {
                    return Err(test_error(format!(
                        "aborted tx {} unexpectedly owns domain_events",
                        tx.tx_id
                    )));
                }
                let metadata = tx.metadata_text.as_deref().unwrap_or("");
                let mut batch_ids = HashSet::new();
                for event in &tx_events {
                    if event.event_batch_id.is_empty() || !metadata.contains(&event.event_batch_id)
                    {
                        return Err(test_error(format!(
                            "tx {} event_batch_id correlation is ambiguous or missing",
                            tx.tx_id
                        )));
                    }
                    batch_ids.insert(event.event_batch_id.clone());
                }
                if batch_ids.len() != 1 {
                    return Err(test_error(format!(
                        "tx {} carries multiple event_batch_id values: {batch_ids:?}",
                        tx.tx_id
                    )));
                }
            } else if tx.committed != "true"
                && tx.error_text.as_deref().is_none_or(|text| text.is_empty())
            {
                return Err(test_error(format!(
                    "aborted tx {} has no terminal error marker",
                    tx.tx_id
                )));
            }
            self.pending_events.insert(tx.tx_id, tx_events);
            self.pending_txs.push_back(tx.clone());
        }
        if !grouped_events.is_empty() {
            return Err(test_error(format!(
                "step 2 returned events outside selected tx prefix: {grouped_events:?}"
            )));
        }
        self.last_observed = max_tx_id;
        self.observed_batches
            .push(txs.iter().map(|tx| tx.tx_id).collect());
        Ok(txs.len())
    }

    fn apply(&mut self) {
        while let Some(tx) = self.pending_txs.front().cloned() {
            if tx.tx_id <= self.last_applied {
                self.pending_txs.pop_front();
                self.pending_events.remove(&tx.tx_id);
                continue;
            }
            let events = self
                .pending_events
                .get(&tx.tx_id)
                .cloned()
                .unwrap_or_default();
            let has_poison = events
                .iter()
                .any(|event| event.payload.contains("\"simulate_poison\":true"));
            if has_poison && !self.repaired_poison {
                self.blocked_at = Some(tx.tx_id);
                break;
            }
            if !events.is_empty() {
                self.applied_events.extend(events);
            }
            self.last_applied = tx.tx_id;
            if self.blocked_at == Some(tx.tx_id) {
                self.blocked_at = None;
            }
            self.applied_txs.push(tx.tx_id);
            self.pending_txs.pop_front();
            self.pending_events.remove(&tx.tx_id);
        }
    }
}

fn applied_event_count(projector: &SimulatedProjector, tx_id: i64) -> usize {
    projector
        .applied_events
        .iter()
        .filter(|event| event.tx_id == tx_id)
        .count()
}

async fn commit_metadata_tx(
    client: &Client,
    request_id: &str,
    batch_id: &str,
    body: &str,
) -> Result<i64, TestError> {
    let sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); {body} COMMIT;",
        request_id, batch_id
    );
    client
        .batch_execute(&sql)
        .await
        .map_err(|error| test_error(format!("metadata tx failed: {}", error_text(&error))))?;
    let rows = query_txs_by_metadata(client, request_id).await?;
    if rows.len() != 1 {
        return Err(test_error(format!(
            "expected one xt.txs row for request {request_id}, found {}",
            rows.len()
        )));
    }
    Ok(rows[0].tx_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_step_projector_batch_integrity_watermarks_and_erase() -> TestResult {
    const TX_BATCH_LIMIT: i64 = 4;
    const BIG_BATCH_EVENTS: usize = 12;

    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, prefix, client) =
        attach_organization_database(&admin, &stack).await?;

    client
        .batch_execute(
            "CREATE TABLE projector_entities (_id, organization_id, label); CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, event_type, actor_type, actor_id, payload, event_batch_id);",
        )
        .await?;
    let first_tx_id: i64 = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs ORDER BY _id ASC LIMIT 1;",
            &[],
        )
        .await?
        .first()
        .ok_or_else(|| test_error("fresh organization has no xt.txs rows"))?
        .try_get("tx_id")?;
    assert_eq!(first_tx_id, 0);

    let actor_id = Uuid::parse_str("0193f1a0-4100-7000-8000-000000000001")?;
    let entity_one = Uuid::now_v7();
    let entity_two = Uuid::now_v7();
    let entity_three = Uuid::now_v7();

    let tx1_batch = Uuid::now_v7().to_string();
    let tx1_request = Uuid::now_v7().to_string();
    let tx1_sql = format!(
        "INSERT INTO projector_entities RECORDS {{ _id: UUID '{entity_one}', organization_id: UUID '{organization_id}', label: 'entity-one' }}; \
         INSERT INTO domain_events RECORDS \
         {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_one}', event_type: 'entity.created', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: '{{}}', event_batch_id: '{tx1_batch}' }}, \
         {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_one}', event_type: 'entity.labeled', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: '{{}}', event_batch_id: '{tx1_batch}' }};",
        Uuid::now_v7(),
        Uuid::now_v7()
    );
    let tx1_id = commit_metadata_tx(&client, &tx1_request, &tx1_batch, &tx1_sql).await?;

    let tx2_batch = Uuid::now_v7().to_string();
    let tx2_request = Uuid::now_v7().to_string();
    let mut big_event_values = Vec::with_capacity(BIG_BATCH_EVENTS);
    for index in 0..BIG_BATCH_EVENTS {
        big_event_values.push(format!(
            "{{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_one}', event_type: 'entity.big.{index}', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: '{{\"index\":{index}}}', event_batch_id: '{tx2_batch}' }}",
            Uuid::now_v7()
        ));
    }
    let tx2_sql = format!(
        "INSERT INTO domain_events RECORDS {}; UPDATE projector_entities SET label = 'entity-one-big' WHERE _id = UUID '{entity_one}';",
        big_event_values.join(", ")
    );
    let tx2_id = commit_metadata_tx(&client, &tx2_request, &tx2_batch, &tx2_sql).await?;

    let tx3_batch = Uuid::now_v7().to_string();
    let tx3_request = Uuid::now_v7().to_string();
    let poison_payload = r#"{"simulate_poison":true}"#;
    let tx3_sql = format!(
        "INSERT INTO projector_entities RECORDS {{ _id: UUID '{entity_two}', organization_id: UUID '{organization_id}', label: 'entity-two' }}; \
         INSERT INTO domain_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_two}', event_type: 'entity.poison', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: {}, event_batch_id: '{tx3_batch}' }};",
        Uuid::now_v7(),
        sql_literal(poison_payload)
    );
    let tx3_id = commit_metadata_tx(&client, &tx3_request, &tx3_batch, &tx3_sql).await?;

    let tx4_batch = Uuid::now_v7().to_string();
    let tx4_request = Uuid::now_v7().to_string();
    let tx4_sql = format!(
        "INSERT INTO projector_entities RECORDS {{ _id: UUID '{entity_three}', organization_id: UUID '{organization_id}', label: 'erase-target' }}; \
         INSERT INTO domain_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_three}', event_type: 'erase_target.created', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: '{{}}', event_batch_id: '{tx4_batch}' }};",
        Uuid::now_v7()
    );
    let tx4_id = commit_metadata_tx(&client, &tx4_request, &tx4_batch, &tx4_sql).await?;

    let tx5_batch = Uuid::now_v7().to_string();
    let tx5_request = Uuid::now_v7().to_string();
    let abort_sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{tx5_request}', event_batch_id: '{tx5_batch}' }}); \
         ASSERT 1 = 0, 'projector abort probe'; \
         INSERT INTO projector_entities RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', label: 'aborted' }}; \
         COMMIT;",
        Uuid::now_v7()
    );
    let abort_error = client
        .batch_execute(&abort_sql)
        .await
        .err()
        .ok_or_else(|| test_error("aborted projector transaction unexpectedly committed"))?;
    assert_eq!(
        error_code(&abort_error).as_deref(),
        Some("xtdb/assert-failed")
    );
    let abort_rows = query_txs_by_metadata(&client, &tx5_request).await?;
    assert_eq!(abort_rows.len(), 1);
    assert_eq!(abort_rows[0].committed, "false");
    assert!(
        abort_rows[0]
            .error_text
            .as_deref()
            .is_some_and(|text| !text.is_empty())
    );
    let tx5_id = abort_rows[0].tx_id;

    let tx6_batch = Uuid::now_v7().to_string();
    let tx6_request = Uuid::now_v7().to_string();
    let erase_body = format!("ERASE FROM projector_entities WHERE _id = UUID '{entity_three}';");
    let tx6_id = commit_metadata_tx(&client, &tx6_request, &tx6_batch, &erase_body).await?;
    let still_there = client
        .query(
            &format!(
                "SELECT CAST(_id AS VARCHAR) AS id FROM projector_entities FOR ALL SYSTEM_TIME FOR ALL VALID_TIME WHERE _id = UUID '{entity_three}';"
            ),
            &[],
        )
        .await?;
    assert!(
        still_there.is_empty(),
        "ERASE must remove the entity from all system/valid time"
    );
    let erase_events = client
        .query(
            &format!(
                "SELECT CAST(t._id AS BIGINT) AS tx_id FROM domain_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d JOIN xt.txs t ON d._system_from = t.system_time WHERE t._id = {tx6_id}::BIGINT;"
            ),
            &[],
        )
        .await?;
    assert!(
        erase_events.is_empty(),
        "ERASE transaction must not create domain_events"
    );

    let tx7_batch = Uuid::now_v7().to_string();
    let tx7_request = Uuid::now_v7().to_string();
    let tx7_sql = format!(
        "INSERT INTO domain_events RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_id}', entity_type: 'projector_entity', entity_id: UUID '{entity_one}', event_type: 'after.erase', actor_type: 'organization_member', actor_id: UUID '{actor_id}', payload: '{{}}', event_batch_id: '{tx7_batch}' }};",
        Uuid::now_v7()
    );
    let tx7_id = commit_metadata_tx(&client, &tx7_request, &tx7_batch, &tx7_sql).await?;

    let all_txs_before = query_all_txs(&client).await?;
    let all_ids_before: Vec<i64> = all_txs_before.iter().map(|tx| tx.tx_id).collect();
    let expected_max_tx_id = *all_ids_before
        .last()
        .ok_or_else(|| test_error("no xt.txs rows before projector run"))?;

    let mut projector = SimulatedProjector::new(TX_BATCH_LIMIT);
    loop {
        let observed = projector.observe(&client).await?;
        projector.apply();
        if observed == 0 {
            break;
        }
    }

    let observed_ids: Vec<i64> = projector
        .observed_batches
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        observed_ids, all_ids_before,
        "projector enumeration must cover the exact ordered xt.txs set without gaps or late lower IDs"
    );
    assert_eq!(projector.blocked_at, Some(tx3_id));
    assert!(
        projector.last_applied < tx3_id,
        "applied watermark must not jump over the poison transaction"
    );
    assert!(
        projector.last_observed >= tx7_id,
        "observed watermark may advance while the prefix is blocked"
    );
    assert_eq!(projector.step2_event_counts.get(&tx1_id), Some(&2));
    assert_eq!(
        projector.step2_event_counts.get(&tx2_id),
        Some(&BIG_BATCH_EVENTS)
    );
    assert_eq!(applied_event_count(&projector, tx1_id), 2);
    assert_eq!(applied_event_count(&projector, tx2_id), BIG_BATCH_EVENTS);
    assert!(!projector.applied_txs.contains(&tx3_id));
    assert!(!projector.applied_txs.contains(&tx6_id));
    assert!(
        projector.last_applied < tx6_id,
        "ERASE barrier must not be satisfied while a poison tx blocks the prefix"
    );

    projector.repaired_poison = true;
    projector.apply();
    assert_eq!(projector.blocked_at, None);
    assert_eq!(projector.last_applied, projector.last_observed);
    assert_eq!(projector.last_applied, expected_max_tx_id);
    assert!(projector.applied_txs.contains(&tx3_id));
    assert!(projector.applied_txs.contains(&tx4_id));
    assert!(projector.applied_txs.contains(&tx5_id));
    assert!(
        projector.applied_txs.contains(&tx6_id),
        "empty ERASE transaction must advance applied watermark"
    );
    assert!(projector.applied_txs.contains(&tx7_id));
    assert_eq!(applied_event_count(&projector, tx5_id), 0);
    assert_eq!(applied_event_count(&projector, tx6_id), 0);
    assert_eq!(
        projector.applied_events.len(),
        2 + BIG_BATCH_EVENTS + 1 + 1 + 1
    );
    let applied_event_ids: HashSet<&str> = projector
        .applied_events
        .iter()
        .map(|event| event.event_id.as_str())
        .collect();
    assert_eq!(applied_event_ids.len(), projector.applied_events.len());
    assert_eq!(
        projector
            .applied_events
            .iter()
            .filter(|event| event.event_type.starts_with("entity.big."))
            .count(),
        BIG_BATCH_EVENTS
    );
    assert!(projector.last_applied >= tx6_id);

    eprintln!(
        "XF-4 projectors: tx_batch_limit={TX_BATCH_LIMIT} observed_batches={} observed_txs={} blocked_at={} max_applied={} big_tx_events={} erases_without_events=1 aborted_txs_advanced=1 applied_events={} poison_after_repair={} initial_tx_id={first_tx_id}",
        projector.observed_batches.len(),
        observed_ids.len(),
        tx3_id,
        projector.last_applied,
        BIG_BATCH_EVENTS,
        projector.applied_events.len(),
        projector.repaired_poison
    );

    cleanup_database(&admin, &database_name, &prefix, filer).await?;
    Ok(())
}

// --- XF-4.3: XTDB_SKIP_DBS recovery runbook -------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skip_dbs_runbook_recovers_organization_b_log_failure() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let volume = XtdbVolume::create().await?;
    let filer = stack.seaweedfs().data_filer_endpoint();

    let organization_a_id = Uuid::now_v7();
    let organization_a_database = organization_database_name(organization_a_id);
    let organization_a_prefix = organization_storage_prefix(organization_a_id);
    let organization_b_id = Uuid::now_v7();
    let organization_b_database = organization_database_name(organization_b_id);

    let initial_node = stack
        .start_xtdb_with(
            bounded_extra_node_options(&stack, XtdbMode::Recovery).with_volume(volume.clone()),
        )
        .await?;
    let initial_endpoint = initial_node.config().pgwire_endpoint;
    eprintln!("XF-4 recovery phase: initial node ready");

    let admin = connect(initial_endpoint, "xtdb").await?;
    let organization_a_config = kafka_secondary_config(stack.kafka_s3(), organization_a_id);
    admin
        .batch_execute(&organization_a_config.attach_database_sql(&organization_a_database))
        .await?;
    admin
        .batch_execute(
            &local_secondary_config(organization_b_id)
                .attach_database_sql(&organization_b_database),
        )
        .await?;

    let client_a = connect(initial_endpoint, &organization_a_database).await?;
    let client_b = connect(initial_endpoint, &organization_b_database).await?;
    client_a
        .batch_execute("CREATE TABLE recovery_items (_id, organization_id, label);")
        .await?;
    client_b
        .batch_execute("CREATE TABLE recovery_items (_id, organization_id, label);")
        .await?;
    let item_a = Uuid::now_v7();
    let item_b = Uuid::now_v7();
    client_a
        .batch_execute(&format!(
            "INSERT INTO recovery_items RECORDS {{ _id: UUID '{item_a}', organization_id: UUID '{organization_a_id}', label: 'organization-a-before' }}, {{ _id: UUID '{}', organization_id: UUID '{organization_a_id}', label: 'organization-a-before-2' }};",
            Uuid::now_v7()
        ))
        .await?;
    client_b
        .batch_execute(&format!(
            "INSERT INTO recovery_items RECORDS {{ _id: UUID '{item_b}', organization_id: UUID '{organization_b_id}', label: 'organization-b-before' }}, {{ _id: UUID '{}', organization_id: UUID '{organization_b_id}', label: 'organization-b-before-2' }};",
            Uuid::now_v7()
        ))
        .await?;
    let before_b = client_b
        .query(
            "SELECT CAST(_id AS VARCHAR) AS id FROM recovery_items ORDER BY _id ASC;",
            &[],
        )
        .await?;
    assert_eq!(before_b.len(), 2);
    drop(client_a);
    drop(client_b);
    drop(admin);
    // Let the primary catalog block and both secondary databases flush their blocks.
    tokio::time::sleep(Duration::from_secs(4)).await;
    drop(initial_node);

    let organization_b_log_path = organization_local_log_path("/var/lib/xtdb", organization_b_id);
    let organization_b_log_backup = format!("{organization_b_log_path}.backup");
    volume
        .run_shell(&format!(
            "rm -rf {organization_b_log_backup} && cp -a {organization_b_log_path} {organization_b_log_backup} && rm -rf {organization_b_log_path}"
        ))
        .await?;
    eprintln!("XF-4 recovery phase: organization_b log backed up and removed");

    let failure_logs = match stack
        .start_xtdb_with(
            bounded_extra_node_options(&stack, XtdbMode::Recovery).with_volume(volume.clone()),
        )
        .await
    {
        Ok(unexpected) => {
            drop(unexpected);
            return Err(test_error(
                "recovery XTDB unexpectedly became ready with a missing organization_b log",
            ));
        }
        Err(error) => error.to_string(),
    };
    assert!(
        failure_logs.contains(&organization_b_database)
            || failure_logs.contains("log state")
            || failure_logs.contains("out-of-sync"),
        "startup failure logs did not identify the organization_b log problem:\n{failure_logs}"
    );
    eprintln!("XF-4 recovery phase: startup without skip failed as expected");

    let skip_node = stack
        .start_xtdb_with(
            bounded_extra_node_options(&stack, XtdbMode::Recovery)
                .with_volume(volume.clone())
                .with_skip_databases(&organization_b_database),
        )
        .await?;
    let skip_endpoint = skip_node.config().pgwire_endpoint;
    eprintln!("XF-4 recovery phase: node ready with XTDB_SKIP_DBS");
    let admin = connect(skip_endpoint, "xtdb").await?;
    let client_a = connect(skip_endpoint, &organization_a_database).await?;
    let rows_a = client_a
        .query(
            "SELECT CAST(label AS VARCHAR) AS label FROM recovery_items ORDER BY _id ASC;",
            &[],
        )
        .await?;
    assert_eq!(rows_a.len(), 2);
    client_a
        .batch_execute(&format!(
            "INSERT INTO recovery_items RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_a_id}', label: 'organization-a-during-skip' }};",
            Uuid::now_v7()
        ))
        .await?;
    let dormant_connect = connect(skip_endpoint, &organization_b_database).await;
    assert!(
        dormant_connect.is_err(),
        "dormant organization_b must not accept connections while skipped"
    );
    let cross_query = admin
        .query(
            &format!("SELECT CAST(_id AS VARCHAR) AS id FROM {organization_b_database}.public.recovery_items;"),
            &[],
        )
        .await;
    assert!(
        cross_query.is_err(),
        "dormant organization_b must be excluded from cross-database queries"
    );
    drop(client_a);
    drop(admin);
    drop(skip_node);

    volume
        .run_shell(&format!(
            "rm -rf {organization_b_log_path} && mv {organization_b_log_backup} {organization_b_log_path}"
        ))
        .await?;
    eprintln!("XF-4 recovery phase: organization_b log restored");
    let restored_node = stack
        .start_xtdb_with(
            bounded_extra_node_options(&stack, XtdbMode::Recovery).with_volume(volume.clone()),
        )
        .await?;
    let restored_endpoint = restored_node.config().pgwire_endpoint;
    eprintln!("XF-4 recovery phase: node ready after removing XTDB_SKIP_DBS");
    let client_a = connect(restored_endpoint, &organization_a_database).await?;
    let client_b = connect(restored_endpoint, &organization_b_database).await?;
    let rows_a_after = client_a
        .query(
            "SELECT CAST(label AS VARCHAR) AS label FROM recovery_items ORDER BY _id ASC;",
            &[],
        )
        .await?;
    assert_eq!(rows_a_after.len(), 3);
    let rows_b_after = client_b
        .query(
            "SELECT CAST(label AS VARCHAR) AS label FROM recovery_items ORDER BY _id ASC;",
            &[],
        )
        .await?;
    assert_eq!(rows_b_after.len(), 2);
    client_b
        .batch_execute(&format!(
            "INSERT INTO recovery_items RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_b_id}', label: 'organization-b-recovered' }};",
            Uuid::now_v7()
        ))
        .await?;
    let rows_b_recovered = client_b
        .query(
            "SELECT CAST(label AS VARCHAR) AS label FROM recovery_items ORDER BY _id ASC;",
            &[],
        )
        .await?;
    assert_eq!(rows_b_recovered.len(), 3);
    drop(client_a);
    drop(client_b);
    drop(restored_node);

    let _ = filer_delete_prefix(filer, &organization_a_prefix).await;
    drop(volume);

    eprintln!(
        "XF-4 XTDB_SKIP_DBS: startup_without_skip=failed_as_expected skip_ready=ok organization_a_writable=ok organization_b_dormant=ok restore_log_and_restart=ok organization_a_rows=3 organization_b_rows=3 topics_cleanup=fixture_cleanup"
    );
    Ok(())
}
