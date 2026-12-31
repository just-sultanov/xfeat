//! XTDB concurrent `dag_versions` CAS throughput and acyclicity integration
//! test, isolated as its own target so parallel two-process runs keep the
//! performance thresholds stable without serialization flags.
//!
//! Run with `mise run test:integration -- -p xfeat-xtdb`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Barrier;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, NoTls, Statement};
use uuid::Uuid;

use xfeat_test_support::stacks::SharedStack;
use xfeat_test_support::xtdb::{XtdbFixture, XtdbLaunchOptions};
use xfeat_xtdb::{
    LocalConfig, SecondaryDatabaseConfig, organization_database_name, organization_local_log_path,
    organization_local_storage_path,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DAG_WRITERS: usize = 20;
const DAG_EDGES_PER_WRITER: usize = 10;
const DAG_SNAPSHOT_SQL: &str = concat!(
    "SELECT d.version, e.blocked_by_task_id, e.task_id ",
    "FROM (SELECT version FROM dag_versions WHERE _id = $1) d ",
    "LEFT JOIN task_dependencies e ON e.project_id = CAST($2 AS UUID)"
);
const DAG_ASSERT_SQL: &str = concat!(
    "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = $1 ",
    "AND version = CAST($2 AS BIGINT)), 'dag version conflict'"
);
const DAG_INSERT_SQL: &str = concat!(
    "INSERT INTO task_dependencies RECORDS { ",
    "_id: $1, organization_id: CAST($2 AS UUID), project_id: CAST($3 AS UUID), ",
    "task_id: CAST($4 AS UUID), blocked_by_task_id: CAST($5 AS UUID) }"
);
const DAG_UPDATE_SQL: &str = "UPDATE dag_versions SET version = version + 1 WHERE _id = $1";

static STACK: SharedStack<XtdbFixture> = SharedStack::new();

#[derive(Clone)]
struct WriterClient {
    client: Arc<Client>,
    snapshot_statement: Statement,
    assert_statement: Statement,
    insert_statement: Statement,
    update_statement: Statement,
}

// The DAG CAS benchmark only uses the `!Local` node. Keep its log/storage off
// container-filesystem fsync, bound JVM threads to a 4-CPU runner, and use
// C1 compilation so background C2 compiler threads do not starve the measured
// transactions on a constrained CI runner.
async fn start_local_xtdb() -> xfeat_test_support::TestResult<XtdbFixture> {
    XtdbFixture::start_with(XtdbLaunchOptions::local().with_tmpfs_data().with_env(
        "JDK_JAVA_OPTIONS",
        "-Xms1g -Xmx1g -XX:+UseParallelGC -XX:TieredStopAtLevel=1 -XX:ActiveProcessorCount=4",
    ))
    .await
}

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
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

fn local_secondary_config(organization_id: Uuid) -> SecondaryDatabaseConfig {
    SecondaryDatabaseConfig::Local(LocalConfig {
        log_path: organization_local_log_path("/var/lib/xtdb", organization_id),
        storage_path: organization_local_storage_path("/var/lib/xtdb", organization_id),
    })
}

async fn attach_local_organization_database(
    admin: &Client,
    endpoint: SocketAddr,
) -> Result<(Uuid, String, Client), TestError> {
    let organization_id = Uuid::now_v7();
    let database_name = organization_database_name(organization_id);
    let config = local_secondary_config(organization_id);
    admin
        .batch_execute(&config.attach_database_sql(&database_name))
        .await?;
    let client = connect(endpoint, &database_name).await?;
    Ok((organization_id, database_name, client))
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

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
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

fn percentile_ms(samples: &mut [f64], percentile: f64) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = ((percentile * samples.len() as f64).ceil() as usize).saturating_sub(1);
    samples[rank.min(samples.len() - 1)]
}

async fn cleanup_local_database(admin: &Client, database_name: &str) -> Result<(), TestError> {
    admin
        .batch_execute(&format!("DETACH DATABASE {database_name};"))
        .await?;
    let _ = wait_for_detached(admin, database_name).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XF-3.2: concurrent dag_versions CAS
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Edge {
    task_id: Uuid,
    blocked_by_task_id: Uuid,
}

impl Edge {
    fn id(&self) -> String {
        format!("{}:{}", self.task_id, self.blocked_by_task_id)
    }
}

enum EdgeError {
    Conflict,
    Unexpected(String),
}

fn has_reverse_path(edges: &[Edge], task_id: Uuid, blocked_by_task_id: Uuid) -> bool {
    let mut adjacency: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for edge in edges {
        adjacency
            .entry(edge.blocked_by_task_id)
            .or_default()
            .push(edge.task_id);
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([task_id]);
    while let Some(node) = queue.pop_front() {
        if node == blocked_by_task_id {
            return true;
        }
        if !visited.insert(node) {
            continue;
        }
        if let Some(next_nodes) = adjacency.get(&node) {
            queue.extend(next_nodes.iter().copied());
        }
    }
    false
}

fn count_cycles(vertex_count: usize, edges: &[Edge]) -> usize {
    let mut index: HashMap<Uuid, usize> = HashMap::new();
    let _ = vertex_count;
    for edge in edges {
        let next = index.len();
        index.entry(edge.task_id).or_insert(next);
        let next = index.len();
        index.entry(edge.blocked_by_task_id).or_insert(next);
    }
    let nodes = index.len();
    let mut adjacency = vec![Vec::new(); nodes];
    let mut indegree = vec![0_usize; nodes];
    for edge in edges {
        let from = index[&edge.blocked_by_task_id];
        let to = index[&edge.task_id];
        adjacency[from].push(to);
        indegree[to] += 1;
    }
    let mut queue: VecDeque<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(node, degree)| (*degree == 0).then_some(node))
        .collect();
    let mut visited = 0_usize;
    while let Some(node) = queue.pop_front() {
        visited += 1;
        for &next in &adjacency[node] {
            indegree[next] -= 1;
            if indegree[next] == 0 {
                queue.push_back(next);
            }
        }
    }
    nodes.saturating_sub(visited)
}

async fn read_dag_snapshot(
    writer: &WriterClient,
    scope_id: &str,
    project_id: Uuid,
) -> Result<(i64, Vec<Edge>), TestError> {
    // One prepared query = one XTDB snapshot containing both the version and
    // all edges, without re-parsing and re-planning the SQL on every attempt.
    let project_text = project_id.to_string();
    let rows = writer
        .client
        .query(&writer.snapshot_statement, &[&scope_id, &project_text])
        .await
        .map_err(|error| test_error(format!("snapshot query failed: {error:?}")))?;
    let first = rows
        .first()
        .ok_or_else(|| test_error(format!("dag_versions row {scope_id} not found")))?;
    let version: i64 = first.try_get("version")?;
    let mut edges = Vec::with_capacity(rows.len());
    for row in rows {
        let blocked_by: Option<Uuid> = row.try_get("blocked_by_task_id")?;
        let task_id: Option<Uuid> = row.try_get("task_id")?;
        if let (Some(blocked_by_task_id), Some(task_id)) = (blocked_by, task_id) {
            edges.push(Edge {
                task_id,
                blocked_by_task_id,
            });
        }
    }
    Ok((version, edges))
}

async fn commit_edge_with_cas(
    writer: &WriterClient,
    organization_id: Uuid,
    project_id: Uuid,
    scope_id: &str,
    edge: Edge,
    expected_version: i64,
) -> Result<(), EdgeError> {
    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    let begin_sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{request_id}', event_batch_id: '{batch_id}' }})"
    );
    if let Err(error) = writer.client.batch_execute(&begin_sql).await {
        return Err(EdgeError::Unexpected(error_text(&error)));
    }
    let expected_version_text = expected_version.to_string();
    if let Err(error) = writer
        .client
        .execute(
            &writer.assert_statement,
            &[&scope_id, &expected_version_text],
        )
        .await
    {
        return if is_assert_failed(&error) {
            Err(EdgeError::Conflict)
        } else {
            Err(EdgeError::Unexpected(error_text(&error)))
        };
    }
    let edge_id = edge.id();
    let organization_text = organization_id.to_string();
    let project_text = project_id.to_string();
    let task_text = edge.task_id.to_string();
    let blocked_by_text = edge.blocked_by_task_id.to_string();
    if let Err(error) = writer
        .client
        .execute(
            &writer.insert_statement,
            &[
                &edge_id,
                &organization_text,
                &project_text,
                &task_text,
                &blocked_by_text,
            ],
        )
        .await
    {
        return Err(EdgeError::Unexpected(error_text(&error)));
    }
    if let Err(error) = writer
        .client
        .execute(&writer.update_statement, &[&scope_id])
        .await
    {
        return Err(EdgeError::Unexpected(error_text(&error)));
    }
    match writer.client.batch_execute("COMMIT").await {
        Ok(()) => Ok(()),
        Err(error) if is_assert_failed(&error) => Err(EdgeError::Conflict),
        Err(error) => Err(EdgeError::Unexpected(error_text(&error))),
    }
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    value
}

fn jittered_backoff(seed: u64, retry: u32) -> Duration {
    // Capped exponential backoff with equal jitter: [cap/2, cap], where
    // cap = min(125 ms, 25 ms * 2^(retry - 1)). The jitter decorrelates 20
    // writers retrying the same dag_versions row after an ASSERT conflict.
    let cap_ms = 25_u64
        .saturating_mul(1_u64 << retry.min(5).saturating_sub(1))
        .min(125);
    let mut state = seed ^ (u64::from(retry) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if state == 0 {
        state = 0xDEAD_BEEF_CAFE_F00D;
    }
    let unit = (xorshift64(&mut state) >> 11) as f64 / (1_u64 << 53) as f64;
    let delay_ms = cap_ms as f64 * (0.5 + 0.5 * unit);
    Duration::from_secs_f64(delay_ms / 1000.0)
}

enum EdgeOutcome {
    Committed {
        attempts: u64,
        conflicts: u64,
        elapsed: Duration,
        attempt_latencies_ms: Vec<f64>,
    },
    CycleRejected {
        attempts: u64,
        conflicts: u64,
    },
    Unexpected(String),
}

async fn add_edge_with_retry(
    writer: &WriterClient,
    organization_id: Uuid,
    project_id: Uuid,
    scope_id: &str,
    edge: Edge,
    seed: u64,
) -> EdgeOutcome {
    let started = Instant::now();
    let mut attempts = 0_u64;
    let mut conflicts = 0_u64;
    let mut retries = 0_u32;
    let mut attempt_latencies_ms = Vec::new();
    loop {
        let (version, edges) = match read_dag_snapshot(writer, scope_id, project_id).await {
            Ok(snapshot) => snapshot,
            Err(error) => return EdgeOutcome::Unexpected(format!("snapshot read failed: {error}")),
        };
        if has_reverse_path(&edges, edge.task_id, edge.blocked_by_task_id) {
            return EdgeOutcome::CycleRejected {
                attempts,
                conflicts,
            };
        }
        attempts += 1;
        let attempt_started = Instant::now();
        match commit_edge_with_cas(writer, organization_id, project_id, scope_id, edge, version)
            .await
        {
            Ok(()) => {
                attempt_latencies_ms.push(attempt_started.elapsed().as_secs_f64() * 1000.0);
                return EdgeOutcome::Committed {
                    attempts,
                    conflicts,
                    elapsed: started.elapsed(),
                    attempt_latencies_ms,
                };
            }
            Err(EdgeError::Conflict) => {
                let attempt_elapsed = attempt_started.elapsed();
                attempt_latencies_ms.push(attempt_elapsed.as_secs_f64() * 1000.0);
                conflicts += 1;
                retries += 1;
                tokio::time::sleep(jittered_backoff(seed, retries)).await;
            }
            Err(EdgeError::Unexpected(text)) => return EdgeOutcome::Unexpected(text),
        }
    }
}

async fn create_dag_tables(client: &Client) -> Result<(), TestError> {
    client
        .batch_execute(
            "CREATE TABLE dag_versions (_id, organization_id, version); CREATE TABLE task_dependencies (_id, organization_id, project_id, task_id, blocked_by_task_id);",
        )
        .await?;
    Ok(())
}

async fn seed_schema_types(client: &Client, organization_id: Uuid) -> Result<(), TestError> {
    let project_id = Uuid::now_v7();
    let scope_id = format!("project:{project_id}");
    seed_dag_version(client, organization_id, &scope_id).await?;
    client
        .batch_execute(&format!(
            "INSERT INTO task_dependencies RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', project_id: UUID '{project_id}', task_id: UUID '{}', blocked_by_task_id: UUID '{}' }};",
            sql_literal(&format!("schema:{}", Uuid::now_v7())),
            Uuid::now_v7(),
            Uuid::now_v7(),
        ))
        .await?;
    Ok(())
}

async fn seed_dag_version(
    client: &Client,
    organization_id: Uuid,
    scope_id: &str,
) -> Result<(), TestError> {
    client
        .batch_execute(&format!(
            "INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', version: 0::BIGINT }};",
            sql_literal(scope_id),
        ))
        .await?;
    Ok(())
}

async fn warm_up_dag(
    clients: &[WriterClient],
    organization_id: Uuid,
) -> Result<Duration, TestError> {
    const WARMUP_EDGES_PER_WRITER: usize = 5;
    let project_id = Uuid::now_v7();
    let scope_id = format!("project:{project_id}");
    seed_dag_version(&clients[0].client, organization_id, &scope_id).await?;
    let barrier = Arc::new(Barrier::new(clients.len()));
    let started = Instant::now();
    let mut handles = Vec::with_capacity(clients.len());
    for (writer, client) in clients.iter().cloned().enumerate() {
        let barrier = barrier.clone();
        let scope_id = scope_id.clone();
        let nodes: Vec<Uuid> = (0..=WARMUP_EDGES_PER_WRITER)
            .map(|_| Uuid::now_v7())
            .collect();
        let plan: Vec<Edge> = (0..WARMUP_EDGES_PER_WRITER)
            .map(|index| Edge {
                task_id: nodes[index + 1],
                blocked_by_task_id: nodes[index],
            })
            .collect();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for (edge_index, edge) in plan.into_iter().enumerate() {
                let seed = (writer as u64 + 1) * 999_983 + edge_index as u64;
                match add_edge_with_retry(
                    &client,
                    organization_id,
                    project_id,
                    &scope_id,
                    edge,
                    seed,
                )
                .await
                {
                    EdgeOutcome::Committed { .. } => {}
                    EdgeOutcome::CycleRejected { .. } => {
                        return Err("warmup unexpectedly rejected a cycle".to_string());
                    }
                    EdgeOutcome::Unexpected(text) => return Err(text),
                }
            }
            Ok::<_, String>(())
        }));
    }
    for handle in handles {
        handle.await??;
    }
    Ok(started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_dag_versions_cas_meets_throughput_and_acyclicity() -> TestResult {
    let local_node = STACK.get_or_try_init(start_local_xtdb).await?;
    let endpoint = local_node.config().pgwire_endpoint;
    let admin = connect(endpoint, "xtdb").await?;
    let (organization_id, database_name, _seed_client) =
        attach_local_organization_database(&admin, endpoint).await?;

    let mut raw_clients = Vec::with_capacity(DAG_WRITERS);
    for _ in 0..DAG_WRITERS {
        raw_clients.push(Arc::new(connect(endpoint, &database_name).await?));
    }

    create_dag_tables(&raw_clients[0]).await?;
    seed_schema_types(&raw_clients[0], organization_id).await?;
    let mut clients = Vec::with_capacity(DAG_WRITERS);
    for client in raw_clients {
        let snapshot_statement = client
            .prepare_typed(DAG_SNAPSHOT_SQL, &[Type::TEXT, Type::TEXT])
            .await?;
        let assert_statement = client
            .prepare_typed(DAG_ASSERT_SQL, &[Type::TEXT, Type::TEXT])
            .await?;
        let insert_statement = client
            .prepare_typed(
                DAG_INSERT_SQL,
                &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
            )
            .await?;
        let update_statement = client.prepare_typed(DAG_UPDATE_SQL, &[Type::TEXT]).await?;
        clients.push(WriterClient {
            client,
            snapshot_statement,
            assert_statement,
            insert_statement,
            update_statement,
        });
    }

    // Warm up XTDB's JVM and the client connections with the same contended
    // CAS path on a throwaway scope before timing the measured phase.
    let warmup_elapsed = warm_up_dag(&clients, organization_id).await?;
    eprintln!("dag_versions warmup: 20 writers x 5 edges in {warmup_elapsed:?}");

    // Phase A: 20 writers, 200 acyclic edges on disjoint chains, one shared
    // dag_versions scope -> contention is exclusively on the CAS version.
    let project_id = Uuid::now_v7();
    let scope_id = format!("project:{project_id}");
    seed_dag_version(&clients[0].client, organization_id, &scope_id).await?;

    let mut writer_plans: Vec<Vec<Edge>> = Vec::new();
    let mut planned_edges: Vec<Edge> = Vec::new();
    for _ in 0..DAG_WRITERS {
        let nodes: Vec<Uuid> = (0..=DAG_EDGES_PER_WRITER).map(|_| Uuid::now_v7()).collect();
        let mut plan = Vec::with_capacity(DAG_EDGES_PER_WRITER);
        for edge_index in 0..DAG_EDGES_PER_WRITER {
            let edge = Edge {
                task_id: nodes[edge_index + 1],
                blocked_by_task_id: nodes[edge_index],
            };
            plan.push(edge);
            planned_edges.push(edge);
        }
        writer_plans.push(plan);
    }

    let barrier = Arc::new(Barrier::new(DAG_WRITERS));
    let mut handles = Vec::with_capacity(DAG_WRITERS);
    for (writer, (client, plan)) in clients.iter().cloned().zip(writer_plans).enumerate() {
        let barrier = barrier.clone();
        let organization_id_copy = organization_id;
        let project_id_copy = project_id;
        let scope_id_copy = scope_id.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let writer_started = Instant::now();
            let mut edge_latencies = Vec::with_capacity(plan.len());
            let mut attempt_latencies = Vec::new();
            let mut attempts = 0_u64;
            let mut conflicts = 0_u64;
            let mut committed = 0_usize;
            for (edge_index, edge) in plan.into_iter().enumerate() {
                let seed = (writer as u64 + 1) * 1_000_003 + edge_index as u64;
                match add_edge_with_retry(
                    &client,
                    organization_id_copy,
                    project_id_copy,
                    &scope_id_copy,
                    edge,
                    seed,
                )
                .await
                {
                    EdgeOutcome::Committed {
                        attempts: edge_attempts,
                        conflicts: edge_conflicts,
                        elapsed,
                        attempt_latencies_ms,
                    } => {
                        committed += 1;
                        attempts += edge_attempts;
                        conflicts += edge_conflicts;
                        edge_latencies.push(elapsed.as_secs_f64() * 1000.0);
                        attempt_latencies.extend(attempt_latencies_ms);
                    }
                    EdgeOutcome::CycleRejected { .. } => {
                        return Err(format!(
                            "writer {writer}: unexpected cycle rejection in DAG plan"
                        ));
                    }
                    EdgeOutcome::Unexpected(text) => {
                        return Err(format!("writer {writer}: {text}"));
                    }
                }
            }
            let writer_finished = Instant::now();
            Ok::<_, String>((
                attempts,
                conflicts,
                committed,
                edge_latencies,
                attempt_latencies,
                writer_started,
                writer_finished,
            ))
        }));
    }

    let mut all_attempts = 0_u64;
    let mut all_conflicts = 0_u64;
    let mut all_committed = 0_usize;
    let mut edge_latencies_ms = Vec::with_capacity(planned_edges.len());
    let mut attempt_latencies_ms = Vec::new();
    let mut wall_start: Option<Instant> = None;
    let mut wall_end: Option<Instant> = None;
    for handle in handles {
        let (attempts, conflicts, committed, latencies, attempts_latencies, started, finished) =
            handle.await??;
        all_attempts += attempts;
        all_conflicts += conflicts;
        all_committed += committed;
        edge_latencies_ms.extend(latencies);
        attempt_latencies_ms.extend(attempts_latencies);
        wall_start = Some(match wall_start {
            Some(existing) => existing.min(started),
            None => started,
        });
        wall_end = Some(match wall_end {
            Some(existing) => existing.max(finished),
            None => finished,
        });
    }
    let wall_elapsed = wall_end
        .ok_or_else(|| test_error("no DAG writer completed"))?
        .saturating_duration_since(wall_start.unwrap_or_else(Instant::now));
    assert_eq!(
        all_committed,
        DAG_WRITERS * DAG_EDGES_PER_WRITER,
        "all planned edges must commit"
    );
    let throughput = all_committed as f64 / wall_elapsed.as_secs_f64();
    let conflict_pct = 100.0 * all_conflicts as f64 / all_attempts.max(1) as f64;
    let edge_p50_ms = percentile_ms(&mut edge_latencies_ms.clone(), 0.50);
    let edge_p95_ms = percentile_ms(&mut edge_latencies_ms.clone(), 0.95);
    let edge_p99_ms = percentile_ms(&mut edge_latencies_ms.clone(), 0.99);
    let attempt_p50_ms = percentile_ms(&mut attempt_latencies_ms.clone(), 0.50);
    let attempt_p95_ms = percentile_ms(&mut attempt_latencies_ms.clone(), 0.95);
    let attempt_p99_ms = percentile_ms(&mut attempt_latencies_ms.clone(), 0.99);

    let (final_version, final_edges) =
        read_dag_snapshot(&clients[0], &scope_id, project_id).await?;
    assert_eq!(
        final_version,
        (DAG_WRITERS * DAG_EDGES_PER_WRITER) as i64,
        "dag_versions.version must equal the number of committed edges"
    );
    assert_eq!(final_edges.len(), planned_edges.len());
    let final_set: HashSet<Edge> = final_edges.iter().copied().collect();
    assert_eq!(final_set.len(), final_edges.len(), "duplicate edges found");
    for edge in &planned_edges {
        assert!(final_set.contains(edge), "planned edge {edge:?} is missing");
    }
    let cycles = count_cycles(final_edges.len(), &final_edges);
    eprintln!(
        "dag_versions CAS: committed={all_committed} attempts={all_attempts} assert_conflicts={all_conflicts} ({conflict_pct:.2}%) throughput={throughput:.2} tx/s wall={wall_elapsed:?} attempt_p50={attempt_p50_ms:.2}ms attempt_p95={attempt_p95_ms:.2}ms attempt_p99={attempt_p99_ms:.2}ms edge_p50={edge_p50_ms:.2}ms edge_p95={edge_p95_ms:.2}ms edge_p99={edge_p99_ms:.2}ms cycles={cycles} final_version={final_version}"
    );
    assert_eq!(cycles, 0, "final task DAG must be acyclic");
    assert!(
        throughput >= 50.0,
        "dag CAS throughput {throughput:.2} tx/s is below the 50 tx/s DoD threshold"
    );
    assert!(
        attempt_p95_ms <= 100.0,
        "dag CAS p95 attempt latency {attempt_p95_ms:.2} ms exceeds the 100 ms DoD threshold"
    );

    // Phase B: 20 writers on 10 node pairs, opposite directions race each
    // other. Exactly one edge per pair may commit after retries; the opposite
    // writers must observe the reverse path and reject the cycle.
    let race_project_id = Uuid::now_v7();
    let race_scope_id = format!("project:{race_project_id}");
    seed_dag_version(&clients[0].client, organization_id, &race_scope_id).await?;
    let pair_count = DAG_WRITERS / 2;
    let mut pair_writers: Vec<(Edge, u64)> = Vec::new();
    for pair in 0..pair_count {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        pair_writers.push((
            Edge {
                task_id: b,
                blocked_by_task_id: a,
            },
            (pair as u64 + 1) * 7919,
        ));
        pair_writers.push((
            Edge {
                task_id: a,
                blocked_by_task_id: b,
            },
            (pair as u64 + 1) * 7919 + 1,
        ));
    }
    let barrier = Arc::new(Barrier::new(DAG_WRITERS));
    let mut handles = Vec::with_capacity(DAG_WRITERS);
    for (writer, (client, (edge, seed))) in clients.iter().cloned().zip(pair_writers).enumerate() {
        let barrier = barrier.clone();
        let scope_id_copy = race_scope_id.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let outcome = add_edge_with_retry(
                &client,
                organization_id,
                race_project_id,
                &scope_id_copy,
                edge,
                seed,
            )
            .await;
            (writer, outcome)
        }));
    }
    let mut race_committed = 0_usize;
    let mut race_rejected = 0_usize;
    let mut race_conflicts = 0_u64;
    let mut race_attempts = 0_u64;
    let mut race_unexpected = Vec::new();
    for handle in handles {
        let (writer, outcome) = handle.await?;
        match outcome {
            EdgeOutcome::Committed {
                attempts,
                conflicts,
                ..
            } => {
                race_committed += 1;
                race_attempts += attempts;
                race_conflicts += conflicts;
            }
            EdgeOutcome::CycleRejected {
                attempts,
                conflicts,
                ..
            } => {
                race_rejected += 1;
                race_attempts += attempts;
                race_conflicts += conflicts;
            }
            EdgeOutcome::Unexpected(text) => race_unexpected.push(format!("{writer}: {text}")),
        }
    }
    assert!(
        race_unexpected.is_empty(),
        "cycle race unexpected outcomes: {race_unexpected:?}"
    );
    assert_eq!(race_committed, pair_count);
    assert_eq!(race_rejected, pair_count);
    let (race_version, race_edges) =
        read_dag_snapshot(&clients[0], &race_scope_id, race_project_id).await?;
    assert_eq!(race_version, pair_count as i64);
    assert_eq!(race_edges.len(), pair_count);
    assert_eq!(count_cycles(race_edges.len(), &race_edges), 0);
    eprintln!(
        "dag_versions cycle race: pairs={pair_count} committed={race_committed} cycle_rejected={race_rejected} attempts={race_attempts} assert_conflicts={race_conflicts} cycles=0"
    );

    cleanup_local_database(&admin, &database_name).await?;
    Ok(())
}
