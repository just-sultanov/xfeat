//! XTDB integration tests for pgwire types, time travel, deadpool, dynamic
//! `ATTACH`/`DETACH`, authorization and the pgwire router allowlist.
//!
//! Run with `mise run test:integration -- -p xfeat-xtdb`.

use std::error::Error;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

use xfeat_test_support::stacks::{SharedStack, XtdbKafkaS3Stack};
use xfeat_test_support::xtdb::{XtdbKafkaS3, XtdbLaunchOptions, XtdbMode};
use xfeat_xtdb::{
    DatabaseAllowlist, KafkaS3Config, LocalConfig, PgwireRouter, SecondaryDatabaseConfig,
    SqlValidator, XtdbClient, XtdbError, organization_database_name,
    organization_kafka_replica_topic, organization_kafka_topic, organization_local_log_path,
    organization_local_storage_path, organization_storage_prefix,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const AUTHZ_XTDB_PASSWORD: &str = "xtdb-password";
const AUTHZ_ALICE_PASSWORD: &str = "alice-password";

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

fn base_config(
    endpoint: SocketAddr,
    user: &str,
    database: &str,
    password: Option<&str>,
) -> tokio_postgres::Config {
    let host = endpoint.ip().to_string();
    let mut config = tokio_postgres::Config::new();
    config
        .host(&host)
        .port(endpoint.port())
        .user(user)
        .dbname(database)
        .application_name("xfeat-xtdb-integration");
    if let Some(password) = password {
        config.password(password);
    }
    config
}

async fn connect_config(config: tokio_postgres::Config) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn connect(
    endpoint: SocketAddr,
    user: &str,
    database: &str,
    password: Option<&str>,
) -> Result<Client, tokio_postgres::Error> {
    connect_config(base_config(endpoint, user, database, password)).await
}

fn error_code(error: &tokio_postgres::Error) -> Option<String> {
    if let Some(db_error) = error.as_db_error() {
        if let Some(detail) = db_error.detail()
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(detail)
            && let Some(code) = value.get("code").and_then(|value| value.as_str())
        {
            return Some(code.to_string());
        }
        return Some(format!(
            "sqlstate:{}:{}",
            db_error.code().code(),
            db_error.message()
        ));
    }
    None
}

fn error_text(error: &tokio_postgres::Error) -> String {
    if let Some(db_error) = error.as_db_error() {
        return format!("{}: {}", db_error.code().code(), db_error.message());
    }
    error.to_string()
}

async fn wait_for_detached(admin: &Client, database_name: &str) -> Result<Duration, TestError> {
    let probe_sql = format!("ATTACH DATABASE {database_name} WITH $$ partitions: 2 $$;");
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);

    loop {
        match admin.batch_execute(&probe_sql).await {
            Ok(()) => {
                return Err(test_error(
                    "teardown probe unexpectedly attached the database",
                ));
            }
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

async fn attach_with_retry(admin: &Client, attach_sql: &str) -> Result<(u32, Duration), TestError> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let mut attempts = 0_u32;

    loop {
        attempts += 1;
        match admin.batch_execute(attach_sql).await {
            Ok(()) => return Ok((attempts, started.elapsed())),
            Err(error) => {
                let code = error_code(&error);
                if code.as_deref() != Some("xtdb/db-being-detached") {
                    return Err(Box::new(error));
                }
            }
        }
        if Instant::now() > deadline {
            return Err(test_error(
                "timed out retrying ATTACH after db-being-detached",
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct DetachReattachResult {
    attempts: u32,
    db_exists_responses: u32,
    being_detached_responses: u32,
    elapsed: Duration,
}

async fn attach_concurrently_with_detach(
    admin: &Client,
    attach_sql: &str,
) -> Result<DetachReattachResult, TestError> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let mut attempts = 0_u32;
    let mut db_exists_responses = 0_u32;
    let mut being_detached_responses = 0_u32;

    loop {
        attempts += 1;
        match admin.batch_execute(attach_sql).await {
            Ok(()) => {
                return Ok(DetachReattachResult {
                    attempts,
                    db_exists_responses,
                    being_detached_responses,
                    elapsed: started.elapsed(),
                });
            }
            Err(error) => {
                let code = error_code(&error);
                match code.as_deref() {
                    Some("xtdb/db-exists") => db_exists_responses += 1,
                    Some("xtdb/db-being-detached") => being_detached_responses += 1,
                    _ => return Err(Box::new(error)),
                }
            }
        }
        if Instant::now() > deadline {
            return Err(test_error(
                "timed out retrying ATTACH concurrently with DETACH",
            ));
        }
        // Poll continuously through the async teardown window instead of sleeping;
        // a 20 ms gap can let DETACH finish before the next ATTACH is sent.
        tokio::task::yield_now().await;
    }
}

fn decode_chunked(mut input: &str) -> Result<String, TestError> {
    let mut output = String::new();
    loop {
        let (size_line, rest) = input
            .split_once("\r\n")
            .ok_or_else(|| test_error("malformed chunked filer response"))?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line);
        let size = usize::from_str_radix(size_hex.trim(), 16)?;
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            return Err(test_error("truncated chunked filer response"));
        }
        output.push_str(&rest[..size]);
        input = &rest[size + 2..];
    }
    Ok(output)
}

async fn filer_request(
    filer: SocketAddr,
    method: &str,
    path: &str,
) -> Result<(u16, String), TestError> {
    let host = filer.to_string();
    let mut stream = TcpStream::connect(filer).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    let response = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| test_error("malformed HTTP response from filer"))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| test_error("missing HTTP status from filer"))?;
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if chunked {
        decode_chunked(body)?
    } else {
        body.to_string()
    };
    Ok((status, body))
}

async fn filer_entries(filer: SocketAddr, prefix: &str) -> Result<Vec<String>, TestError> {
    let path = format!("/buckets/xfeat-xtdb/{prefix}");
    let (status, body) = filer_request(filer, "GET", &path).await?;
    if status == 404 {
        return Ok(Vec::new());
    }
    if status != 200 {
        return Err(test_error(format!(
            "filer GET {path} returned HTTP {status}"
        )));
    }
    let value: serde_json::Value = serde_json::from_str(&body)?;
    let entries = value
        .get("Entries")
        .and_then(|entries| entries.as_array())
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("FullPath").and_then(|path| path.as_str()))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(entries)
}

async fn wait_for_filer_entries(
    filer: SocketAddr,
    prefix: &str,
    timeout: Duration,
) -> Result<Vec<String>, TestError> {
    let deadline = Instant::now() + timeout;
    loop {
        let entries = filer_entries(filer, prefix).await?;
        if !entries.is_empty() {
            return Ok(entries);
        }
        if Instant::now() > deadline {
            return Err(test_error(format!(
                "timed out waiting for objects under {prefix}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn filer_delete_prefix(filer: SocketAddr, prefix: &str) -> Result<(), TestError> {
    let path = format!("/buckets/xfeat-xtdb/{prefix}?recursive=true");
    let (status, _body) = filer_request(filer, "DELETE", &path).await?;
    if status != 200 && status != 204 && status != 404 {
        return Err(test_error(format!(
            "filer DELETE {path} returned HTTP {status}"
        )));
    }
    Ok(())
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

async fn insert_project_rows(
    client: &Client,
    organization_id: Uuid,
    count: usize,
) -> Result<(), TestError> {
    for index in 0..count {
        let project_id = Uuid::now_v7();
        let sql = format!(
            "INSERT INTO projects RECORDS {{ _id: UUID '{project_id}', organization_id: UUID '{organization_id}', slug: 'project-{index}', display_name: 'Project {index}', status: 'active', retry_count: {index}::BIGINT }};"
        );
        client.batch_execute(&sql).await?;
    }
    Ok(())
}

#[tokio::test]
async fn types_time_travel_and_deadpool_roundtrip() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb", "xtdb", None).await?;
    let organization_id = Uuid::now_v7();
    let database_name = organization_database_name(organization_id);
    let prefix = organization_storage_prefix(organization_id);
    let config = kafka_secondary_config(stack.kafka_s3(), organization_id);
    let attach_sql = config.attach_database_sql(&database_name);

    admin.batch_execute(&attach_sql).await?;

    let client = XtdbClient::new(
        base_config(endpoint, "xtdb", &database_name, None),
        database_name.clone(),
        4,
    )?;

    let project_id = Uuid::now_v7();
    let created_at =
        DateTime::parse_from_rfc3339("2026-12-27T12:34:56.789123Z")?.with_timezone(&Utc);
    let linked_project_id = Uuid::now_v7();
    let insert_sql = format!(
        "INSERT INTO projects RECORDS {{ _id: UUID '{project_id}', organization_id: UUID '{organization_id}', slug: 'spike-project', display_name: 'Spike Project', status: 'active', retry_count: 42::BIGINT, created_at: TIMESTAMP '{}', tags: ['rust', 'xtdb'], allowed_project_ids: [UUID '{linked_project_id}'], numbers: [1::BIGINT, 2::BIGINT], payload: '{{\"k\":1,\"nested\":{{\"a\":true}}}}', meta: {{ owner: 'team-a', levels: [1, 2] }} }};",
        created_at.to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    client.batch_execute(&insert_sql).await?;

    let project_id_text = project_id.to_string();
    let rows = client
        .query(
            "SELECT _id, organization_id, retry_count, created_at, tags, allowed_project_ids, numbers, payload, CAST(meta AS VARCHAR) AS meta_text FROM projects WHERE _id = $1::UUID",
            &[&project_id_text],
        )
        .await
        .map_err(|error| test_error(format!("typed SELECT failed: {error}")))?;
    let row = rows
        .first()
        .ok_or_else(|| test_error("project row was not returned"))?;
    for column in row.columns() {
        eprintln!(
            "column {}: type={} oid={}",
            column.name(),
            column.type_().name(),
            column.type_().oid()
        );
    }
    let returned_id: Uuid = row.try_get("_id")?;
    let returned_organization_id: Uuid = row.try_get("organization_id")?;
    let retry_count: i64 = row.try_get("retry_count")?;
    let returned_created_at: DateTime<Utc> = row.try_get("created_at")?;
    let tags: Vec<String> = row.try_get("tags")?;
    let allowed_project_ids: serde_json::Value = row.try_get("allowed_project_ids")?;
    let numbers: Vec<i64> = row.try_get("numbers")?;
    let payload: String = row.try_get("payload")?;
    let meta_text: String = row.try_get("meta_text")?;

    assert_eq!(returned_id, project_id);
    assert_eq!(returned_organization_id, organization_id);
    assert_eq!(retry_count, 42);
    assert_eq!(returned_created_at, created_at);
    assert_eq!(tags, vec!["rust".to_string(), "xtdb".to_string()]);
    assert_eq!(allowed_project_ids.as_array().map(Vec::len), Some(1));
    assert_eq!(
        allowed_project_ids
            .get(0)
            .and_then(|value| value.as_str())
            .map(|value| value.to_string()),
        Some(linked_project_id.to_string())
    );
    assert_eq!(numbers, vec![1_i64, 2_i64]);
    let payload: serde_json::Value = serde_json::from_str(&payload)
        .map_err(|error| test_error(format!("payload parse failed: {error}; value={payload:?}")))?;
    assert_eq!(payload.get("k").and_then(|value| value.as_i64()), Some(1));
    assert_eq!(
        payload
            .get("nested")
            .and_then(|value| value.get("a"))
            .and_then(|value| value.as_bool()),
        Some(true)
    );
    // XTDB returns native RECORD values as an EDN-like string when cast to VARCHAR;
    // application JSON payloads therefore stay in JSON-encoded VARCHAR columns.
    assert!(
        meta_text.contains("team-a"),
        "unexpected native record text: {meta_text}"
    );

    let system_rows = client
        .query(
            "SELECT _system_from FROM projects WHERE _id = $1::UUID",
            &[&project_id_text],
        )
        .await
        .map_err(|error| test_error(format!("system_from SELECT failed: {error}")))?;
    let system_from: DateTime<Utc> = system_rows
        .first()
        .ok_or_else(|| test_error("system_from row was not returned"))?
        .try_get("_system_from")?;

    let system_from_text = system_from.to_rfc3339_opts(SecondsFormat::Micros, true);
    let time_travel_rows = client
        .query(
            "SELECT _id, slug FROM projects FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR VALID_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
            &[&system_from_text, &project_id_text],
        )
        .await
        .map_err(|error| test_error(format!("time travel SELECT failed: {error}")))?;
    assert_eq!(time_travel_rows.len(), 1);
    let slug: String = time_travel_rows[0].try_get("slug")?;
    assert_eq!(slug, "spike-project");

    let binary_uuid_param = client
        .query("SELECT $1::UUID AS value", &[&project_id])
        .await;
    assert!(binary_uuid_param.is_err());
    let binary_bigint_param = client.query("SELECT $1::BIGINT AS value", &[&42_i64]).await;
    assert!(binary_bigint_param.is_err());
    let binary_timestamp_param = client
        .query("SELECT $1::TIMESTAMPTZ AS value", &[&system_from])
        .await;
    eprintln!(
        "binary DateTime<Utc> TIMESTAMPTZ parameter accepted: {}",
        binary_timestamp_param.is_ok()
    );

    let earlier = system_from - ChronoDuration::seconds(1);
    let earlier_text = earlier.to_rfc3339_opts(SecondsFormat::Micros, true);
    let before_insert_rows = client
        .query(
            "SELECT _id FROM projects FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR VALID_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID",
            &[&earlier_text, &project_id_text],
        )
        .await
        .map_err(|error| test_error(format!("earlier time travel SELECT failed: {error}")))?;
    assert!(before_insert_rows.is_empty());

    let cross_database_error = client
        .query("SELECT * FROM xtdb.projects", &[])
        .await
        .err()
        .ok_or_else(|| test_error("validator should reject cross-database reference"))?;
    assert!(matches!(
        cross_database_error,
        XtdbError::SqlValidation { .. }
    ));

    let other_database = organization_database_name(Uuid::now_v7());
    let cross_organization_error = client
        .query(&format!("SELECT * FROM {other_database}.projects"), &[])
        .await
        .err()
        .ok_or_else(|| test_error("validator should reject cross-organization reference"))?;
    assert!(matches!(
        cross_organization_error,
        XtdbError::SqlValidation { .. }
    ));

    let lifecycle_error = client
        .batch_execute("ATTACH DATABASE other_database")
        .await
        .err()
        .ok_or_else(|| test_error("validator should reject ATTACH DATABASE"))?;
    assert!(matches!(lifecycle_error, XtdbError::SqlValidation { .. }));

    let mut tasks = Vec::new();
    for value in 0_i64..12 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let value_text = value.to_string();
            let rows = client
                .query("SELECT $1::BIGINT AS value", &[&value_text])
                .await
                .map_err(|error| format!("concurrent SELECT failed: {error}"))?;
            let row = rows.first().ok_or_else(|| "no row returned".to_string())?;
            row.try_get::<_, i64>("value")
                .map_err(|error| error.to_string())
        }));
    }
    for (index, task) in tasks.into_iter().enumerate() {
        let value = task.await??;
        assert_eq!(value, index as i64);
    }

    admin
        .batch_execute(&format!("DETACH DATABASE {database_name};"))
        .await?;
    let teardown = wait_for_detached(&admin, &database_name).await?;
    eprintln!(
        "types_time_travel_and_deadpool_roundtrip: teardown took {:?}",
        teardown
    );
    let _ = filer_delete_prefix(filer, &format!("{prefix}/")).await;
    Ok(())
}

#[tokio::test]
async fn attach_detach_isolation_and_prefix_cleanup() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let endpoint = stack.xtdb().config().pgwire_endpoint;
    let filer = stack.seaweedfs().data_filer_endpoint();
    let admin = connect(endpoint, "xtdb", "xtdb", None).await?;

    let organization_a = Uuid::now_v7();
    let organization_b = Uuid::now_v7();
    let database_a = organization_database_name(organization_a);
    let database_b = organization_database_name(organization_b);
    let prefix_a = organization_storage_prefix(organization_a);
    let prefix_b = organization_storage_prefix(organization_b);
    let config_a = kafka_secondary_config(stack.kafka_s3(), organization_a);
    let config_b = kafka_secondary_config(stack.kafka_s3(), organization_b);
    let attach_sql_a = config_a.attach_database_sql(&database_a);
    let attach_sql_b = config_b.attach_database_sql(&database_b);

    admin.batch_execute(&attach_sql_a).await?;
    admin.batch_execute(&attach_sql_b).await?;

    let client_a = connect(endpoint, "xtdb", &database_a, None).await?;
    let client_b = connect(endpoint, "xtdb", &database_b, None).await?;
    insert_project_rows(&client_a, organization_a, 5).await?;
    insert_project_rows(&client_b, organization_b, 5).await?;

    let blocks_a = wait_for_filer_entries(
        filer,
        &format!("{prefix_a}/v06/blocks"),
        Duration::from_secs(20),
    )
    .await?;
    let blocks_b = wait_for_filer_entries(
        filer,
        &format!("{prefix_b}/v06/blocks"),
        Duration::from_secs(20),
    )
    .await?;
    assert!(
        blocks_a
            .iter()
            .all(|path| path.contains(&organization_a.to_string()))
    );
    assert!(
        blocks_b
            .iter()
            .all(|path| path.contains(&organization_b.to_string()))
    );
    assert!(
        blocks_a
            .iter()
            .all(|path| !path.contains(&organization_b.to_string()))
    );
    assert!(
        blocks_b
            .iter()
            .all(|path| !path.contains(&organization_a.to_string()))
    );
    eprintln!(
        "prefix isolation: organization A has {} block objects, organization B has {} block objects",
        blocks_a.len(),
        blocks_b.len()
    );

    let duplicate_error = admin
        .batch_execute(&attach_sql_a)
        .await
        .err()
        .ok_or_else(|| test_error("repeated ATTACH should fail"))?;
    assert_eq!(
        error_code(&duplicate_error).as_deref(),
        Some("xtdb/db-exists")
    );

    let reattach_admin = connect(endpoint, "xtdb", "xtdb", None).await?;
    let detach_sql = format!("DETACH DATABASE {database_a};");
    let (reattach_result, detach_result) = tokio::join!(
        attach_concurrently_with_detach(&reattach_admin, &attach_sql_a),
        admin.batch_execute(&detach_sql),
    );
    detach_result?;
    let reattach = reattach_result?;
    eprintln!(
        "reattach after DETACH: {} attempts ({} db-exists, {} db-being-detached), {:?}",
        reattach.attempts,
        reattach.db_exists_responses,
        reattach.being_detached_responses,
        reattach.elapsed
    );
    assert!(
        reattach.being_detached_responses >= 1,
        "expected an ATTACH during detach to observe xtdb/db-being-detached"
    );
    assert!(
        reattach.attempts >= 2,
        "reattach must retry after a detaching response and succeed"
    );
    let preserved_rows = client_a.query("SELECT _id FROM projects", &[]).await?;
    assert_eq!(preserved_rows.len(), 5);

    admin
        .batch_execute(&format!("DETACH DATABASE {database_a};"))
        .await?;
    let hidden_connection = connect(endpoint, "xtdb", &database_a, None).await;
    assert!(hidden_connection.is_err());
    let teardown = wait_for_detached(&admin, &database_a).await?;
    eprintln!("Kafka-backed teardown completed after {teardown:?}");

    let blocks_after_detach = filer_entries(filer, &format!("{prefix_a}/v06/blocks")).await?;
    assert!(
        !blocks_after_detach.is_empty(),
        "DETACH must not delete object-store objects by itself"
    );

    filer_delete_prefix(filer, &prefix_a).await?;
    let blocks_after_delete = filer_entries(filer, &format!("{prefix_a}/v06/blocks")).await?;
    assert!(blocks_after_delete.is_empty());
    let blocks_b_still_present = filer_entries(filer, &format!("{prefix_b}/v06/blocks")).await?;
    assert!(!blocks_b_still_present.is_empty());
    let rows_b = client_b.query("SELECT _id FROM projects", &[]).await?;
    assert_eq!(rows_b.len(), 5);

    admin
        .batch_execute(&format!("DETACH DATABASE {database_b};"))
        .await?;
    let _ = wait_for_detached(&admin, &database_b).await?;
    let _ = filer_delete_prefix(filer, &prefix_b).await;
    Ok(())
}

#[tokio::test]
async fn local_attach_detach_roundtrip() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let local_node = stack
        .start_xtdb_with(bounded_extra_node_options(&stack, XtdbMode::Local))
        .await?;
    let endpoint = local_node.config().pgwire_endpoint;
    let admin = connect(endpoint, "xtdb", "xtdb", None).await?;
    let organization_id = Uuid::now_v7();
    let database_name = organization_database_name(organization_id);
    let config = local_secondary_config(organization_id);
    let attach_sql = config.attach_database_sql(&database_name);

    admin.batch_execute(&attach_sql).await?;
    let client = connect(endpoint, "xtdb", &database_name, None).await?;
    client
        .batch_execute("INSERT INTO t RECORDS { _id: 'local-1', v: 7::BIGINT };")
        .await?;

    let duplicate_error = admin
        .batch_execute(&attach_sql)
        .await
        .err()
        .ok_or_else(|| test_error("repeated ATTACH should fail for !Local"))?;
    assert_eq!(
        error_code(&duplicate_error).as_deref(),
        Some("xtdb/db-exists")
    );

    for cycle in 0..3 {
        admin
            .batch_execute(&format!("DETACH DATABASE {database_name};"))
            .await?;
        assert!(
            connect(endpoint, "xtdb", &database_name, None)
                .await
                .is_err()
        );
        let (attempts, elapsed) = attach_with_retry(&admin, &attach_sql).await?;
        eprintln!("!Local cycle {cycle}: reattach attempts={attempts}, elapsed={elapsed:?}");
        let rows = client.query("SELECT _id, v FROM t", &[]).await?;
        assert_eq!(rows.len(), 1);
        let value: i64 = rows[0].try_get("v")?;
        assert_eq!(value, 7);
    }

    admin
        .batch_execute(&format!("DETACH DATABASE {database_name};"))
        .await?;
    let teardown = wait_for_detached(&admin, &database_name).await?;
    eprintln!("!Local teardown completed after {teardown:?}");
    Ok(())
}

#[tokio::test]
async fn authz_model_and_pgwire_router_allowlist() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let authz_node = stack
        .start_xtdb_with(bounded_extra_node_options(&stack, XtdbMode::Authz))
        .await?;
    let endpoint = authz_node.config().pgwire_endpoint;

    let wrong_password = connect(endpoint, "alice", "xtdb", Some("wrong-password")).await;
    assert!(wrong_password.is_err());

    let superuser = connect(endpoint, "xtdb", "xtdb", Some(AUTHZ_XTDB_PASSWORD)).await?;
    let alice = connect(endpoint, "alice", "xtdb", Some(AUTHZ_ALICE_PASSWORD)).await?;

    let role_rows = alice
        .query(
            "SELECT usename, usesuper FROM pg_user ORDER BY usename",
            &[],
        )
        .await?;
    let mut users = Vec::new();
    for row in role_rows {
        let username: String = row.try_get(0)?;
        let is_superuser: bool = row.try_get(1)?;
        users.push((username, is_superuser));
    }
    assert!(users.contains(&("xtdb".to_string(), true)));
    assert!(users.contains(&("alice".to_string(), false)));

    let organization_a = Uuid::now_v7();
    let organization_b = Uuid::now_v7();
    let database_a = organization_database_name(organization_a);
    let database_b = organization_database_name(organization_b);

    alice
        .batch_execute(&format!("ATTACH DATABASE {database_a};"))
        .await?;
    alice
        .batch_execute(&format!("ATTACH DATABASE {database_b};"))
        .await?;

    let alice_a = connect(endpoint, "alice", &database_a, Some(AUTHZ_ALICE_PASSWORD)).await?;
    let alice_b = connect(endpoint, "alice", &database_b, Some(AUTHZ_ALICE_PASSWORD)).await?;
    alice_a
        .batch_execute("INSERT INTO t RECORDS { _id: 'a-1', v: 1::BIGINT };")
        .await?;
    alice_b
        .batch_execute("INSERT INTO t RECORDS { _id: 'b-1', v: 2::BIGINT };")
        .await?;

    let cross_database_rows = alice_a
        .query(&format!("SELECT _id FROM {database_b}.t"), &[])
        .await?;
    assert_eq!(
        cross_database_rows.len(),
        1,
        "XTDB 2.2.1 has no object privileges: a non-superuser can query another attached database"
    );

    let grant_error = alice
        .batch_execute("GRANT analyst TO alice;")
        .await
        .err()
        .ok_or_else(|| test_error("non-superuser GRANT should be rejected"))?;
    assert_eq!(
        error_code(&grant_error).as_deref(),
        Some("xtdb/not-authorized")
    );

    superuser.batch_execute("GRANT analyst TO alice;").await?;
    let membership_rows = superuser
        .query(
            "SELECT r.rolname AS role, u.rolname AS member FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member",
            &[],
        )
        .await?;
    assert!(membership_rows.iter().any(|row| {
        row.try_get::<_, String>("role").ok().as_deref() == Some("analyst")
            && row.try_get::<_, String>("member").ok().as_deref() == Some("alice")
    }));

    let superuser_a = connect(endpoint, "xtdb", &database_a, Some(AUTHZ_XTDB_PASSWORD)).await?;
    let secondary_grant_error = superuser_a
        .batch_execute("GRANT analyst TO alice;")
        .await
        .err()
        .ok_or_else(|| test_error("GRANT on a secondary database should be rejected"))?;
    assert_eq!(
        error_code(&secondary_grant_error).as_deref(),
        Some("xtdb/role-membership-non-primary")
    );

    let temporary_database = organization_database_name(Uuid::now_v7());
    alice
        .batch_execute(&format!("ATTACH DATABASE {temporary_database};"))
        .await?;
    alice
        .batch_execute(&format!("DETACH DATABASE {temporary_database};"))
        .await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let router_address = listener.local_addr()?;
    let mut allowlist = DatabaseAllowlist::new();
    allowlist.allow("alice", &database_a);
    let router = PgwireRouter::new(endpoint, allowlist);
    let router_task = tokio::spawn(router.serve(listener));

    let routed_alice = connect_config(base_config(
        router_address,
        "alice",
        &database_a,
        Some(AUTHZ_ALICE_PASSWORD),
    ))
    .await?;
    let routed_rows = routed_alice.query("SELECT 1::BIGINT AS value", &[]).await?;
    let routed_value: i64 = routed_rows
        .first()
        .ok_or_else(|| test_error("routed query returned no rows"))?
        .try_get("value")?;
    assert_eq!(routed_value, 1);

    let denied_database = connect_config(base_config(
        router_address,
        "alice",
        &database_b,
        Some(AUTHZ_ALICE_PASSWORD),
    ))
    .await;
    let denied_database = denied_database
        .err()
        .ok_or_else(|| test_error("router should reject a database outside the allowlist"))?;
    let denied_database_text = error_text(&denied_database);
    assert!(
        denied_database_text.contains("not allowed"),
        "unexpected router rejection: {denied_database_text}"
    );

    let denied_user = connect_config(base_config(
        router_address,
        "xtdb",
        &database_a,
        Some(AUTHZ_XTDB_PASSWORD),
    ))
    .await;
    let denied_user = denied_user
        .err()
        .ok_or_else(|| test_error("router should reject a user outside the allowlist"))?;
    let denied_user_text = error_text(&denied_user);
    assert!(
        denied_user_text.contains("not allowed"),
        "unexpected router rejection: {denied_user_text}"
    );

    router_task.abort();
    Ok(())
}

#[tokio::test]
async fn failed_attach_poisons_primary_source_log() -> TestResult {
    let stack = STACK.get_or_try_init(XtdbKafkaS3Stack::start).await?;
    let poison_node = stack
        .start_xtdb_with(bounded_extra_node_options(&stack, XtdbMode::Local))
        .await?;
    let endpoint = poison_node.config().pgwire_endpoint;
    let admin = connect(endpoint, "xtdb", "xtdb", None).await?;
    let organization_id = Uuid::now_v7();
    let database_name = organization_database_name(organization_id);

    let mut config = match kafka_secondary_config(stack.kafka_s3(), organization_id) {
        SecondaryDatabaseConfig::KafkaS3(config) => config,
        SecondaryDatabaseConfig::Local(_) => {
            return Err(test_error("expected Kafka/S3 configuration"));
        }
    };
    config.remote_alias = "missing-remote".to_string();
    let attach_sql = SecondaryDatabaseConfig::KafkaS3(config).attach_database_sql(&database_name);

    let attach_error = admin
        .batch_execute(&attach_sql)
        .await
        .err()
        .ok_or_else(|| test_error("ATTACH with an unknown remote should fail"))?;
    assert_eq!(
        error_code(&attach_error).as_deref(),
        Some("xtdb.error/unknown")
    );
    assert!(error_text(&attach_error).contains("Failed to open database"));

    let write_error = admin
        .batch_execute("INSERT INTO probe RECORDS { _id: 'poison-1', v: 1::BIGINT };")
        .await
        .err()
        .ok_or_else(|| test_error("primary ingestion should be stopped after the failed ATTACH"))?;
    assert_eq!(
        error_code(&write_error).as_deref(),
        Some("xtdb.error/unknown")
    );
    assert!(error_text(&write_error).contains("Ingestion stopped"));

    let second_attach_error = admin
        .batch_execute(&attach_sql)
        .await
        .err()
        .ok_or_else(|| test_error("a repeated ATTACH should still hit the stopped ingestion"))?;
    assert_eq!(
        error_code(&second_attach_error).as_deref(),
        Some("xtdb.error/unknown")
    );
    Ok(())
}

#[test]
fn validator_unit_checks_are_reachable_from_integration_tests() {
    let validator = SqlValidator::new("organization_a");
    assert!(validator.validate("SELECT * FROM projects").is_ok());
    assert!(
        validator
            .validate("SELECT * FROM organization_b.projects")
            .is_err()
    );
}
