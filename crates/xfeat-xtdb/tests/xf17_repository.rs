//! XF-17 integration tests for `XtdbTenantRouter`, idempotent `ATTACH`,
//! rollback, `run_transitions`, `dag_versions` CAS and `idempotency_records`.
//!
//! Run with `mise run test:integration -- -p xfeat-xtdb` against the pinned
//! XTDB 2.2.1, PostgreSQL 19 and SeaweedFS 4.59 images.

use std::collections::HashSet;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Barrier;
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;
use xfeat_test_support::postgres::PostgresConfig;
use xfeat_test_support::seaweedfs::SeaweedFsRole;
use xfeat_test_support::stacks::{PostgresXtdbKafkaS3Stack, SharedStack};
use xfeat_test_support::xtdb::{XtdbFixture, XtdbMode};
use xfeat_xtdb::{
    AuditEventInput, DomainEventInput, DomainMutationOutcome, DomainMutationRequest,
    IdempotencyRequest, IdempotentTaskDependencyOutcome, IdempotentTaskDependencyRemovalOutcome,
    KafkaClusterSettings, LocalClusterSettings, RunTransitionRequest, TaskDependencyOutcome,
    TaskDependencyRemovalOutcome, TaskDependencyRemovalRequest, TaskDependencyRequest,
    XtdbClusterConfig, XtdbClusterConnection, XtdbClusterRow, XtdbError, XtdbTenantRouter,
    add_task_dependency, add_task_dependency_idempotent, execute_domain_mutation,
    idempotency_record_id, organization_database_name, organization_storage_prefix,
    record_run_transition, remove_task_dependency, remove_task_dependency_idempotent,
    xtdb_error_code,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

static STACK: SharedStack<PostgresXtdbKafkaS3Stack> = SharedStack::new();

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

async fn pg_connect_owner(configuration: &PostgresConfig) -> TestResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&configuration.owner_url)
        .await?;
    xfeat_pg::MIGRATOR.run(&pool).await?;
    Ok(pool)
}

async fn xtdb_raw_admin(endpoint: SocketAddr) -> TestResult<Client> {
    let host = endpoint.ip().to_string();
    let mut config = tokio_postgres::Config::new();
    config
        .host(&host)
        .port(endpoint.port())
        .user("xtdb")
        .dbname("xtdb")
        .application_name("xfeat-xtdb-admin");
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn wait_for_detached(admin: &Client, database_name: &str) -> TestResult {
    let probe_sql = format!("ATTACH DATABASE {database_name} WITH $$ partitions: 2 $$;");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match admin.batch_execute(&probe_sql).await {
            Ok(()) => return Err(test_error("teardown probe unexpectedly attached database")),
            Err(error) => {
                let code = xtdb_error_code(&error);
                if code.as_deref() == Some("xtdb/multi-partition-not-yet-enabled") {
                    return Ok(());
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

async fn query_one_xtdb(
    client: &xfeat_xtdb::XtdbClient,
    sql: &str,
) -> TestResult<tokio_postgres::Row> {
    let rows = client.query(sql, &[]).await?;
    match rows.into_iter().next() {
        Some(row) => Ok(row),
        None => Err(test_error("query returned no rows")),
    }
}

async fn count_rows_xtdb(client: &xfeat_xtdb::XtdbClient, table: &str) -> TestResult<i64> {
    let sql = format!("SELECT count(*)::BIGINT AS count FROM {table}");
    let row = query_one_xtdb(client, &sql).await?;
    Ok(row.try_get::<_, i64>("count")?)
}

async fn insert_dag_version(
    client: &xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
    scope_id: &str,
) -> TestResult {
    client
        .batch_execute(&format!(
            "INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: UUID '{organization_id}', version: 0::BIGINT }};",
            sql_literal(scope_id),
        ))
        .await?;
    Ok(())
}

async fn dag_version_xtdb(client: &xfeat_xtdb::XtdbClient, scope_id: &str) -> TestResult<i64> {
    let row = query_one_xtdb(
        client,
        &format!(
            "SELECT CAST(version AS VARCHAR) AS version FROM dag_versions WHERE _id = {}",
            sql_literal(scope_id)
        ),
    )
    .await?;
    Ok(row.try_get::<_, String>("version")?.parse::<i64>()?)
}

async fn project_dependency_count(
    client: &xfeat_xtdb::XtdbClient,
    project_id: Uuid,
) -> TestResult<usize> {
    let rows = client
        .query(
            &format!(
                "SELECT CAST(task_id AS VARCHAR) AS task_id \
                 FROM task_dependencies WHERE project_id = UUID '{project_id}'"
            ),
            &[],
        )
        .await?;
    Ok(rows.len())
}

async fn read_cluster_rows(owner: &PgPool) -> TestResult<(XtdbClusterRow, XtdbClusterRow)> {
    let rows: Vec<(String, String, String, Option<i32>, bool)> = sqlx::query_as(
        "SELECT id, isolation_mode, log_backend, max_databases, is_active \
         FROM xtdb_clusters WHERE id IN ('xf17-shared', 'xf17-dedicated') ORDER BY id",
    )
    .fetch_all(owner)
    .await?;
    if rows.len() != 2 {
        return Err(test_error("expected the two XF-17 xtdb_clusters rows"));
    }
    let to_row = |row: &(String, String, String, Option<i32>, bool)| XtdbClusterRow {
        id: row.0.clone(),
        isolation_mode: row.1.clone(),
        log_backend: row.2.clone(),
        pgwire_dsn_secret_name: format!("xf17-{}-dsn", row.0),
        max_databases: row.3.and_then(|value| usize::try_from(value).ok()),
        is_active: row.4,
    };
    let shared = to_row(&rows[0]);
    let dedicated = to_row(&rows[1]);
    if shared.id != "xf17-dedicated" {
        // ORDER BY id: dedicated < shared; choose explicitly.
        Ok((shared, dedicated))
    } else {
        Ok((dedicated, shared))
    }
}

async fn seed_cluster_and_organization(
    owner: &PgPool,
    organization_id: Uuid,
    cluster_id: &str,
    isolation_mode: &str,
) -> TestResult {
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, xtdb_database_name, provisioning_status) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active')",
    )
    .bind(organization_id)
    .bind(format!("xf17-{organization_id}"))
    .bind(format!("XF-17 {organization_id}"))
    .bind(isolation_mode)
    .bind(cluster_id)
    .bind(organization_database_name(organization_id))
    .execute(owner)
    .await?;
    Ok(())
}

fn router_from_rows(
    stack: &PostgresXtdbKafkaS3Stack,
    local_node: &XtdbFixture,
    shared_row: &XtdbClusterRow,
    dedicated_row: &XtdbClusterRow,
) -> TestResult<XtdbTenantRouter> {
    let kafka_s3 = stack.kafka_s3();
    let data_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Data);
    let kafka_settings = KafkaClusterSettings {
        cluster_alias: "kafkaCluster".to_string(),
        remote_alias: "s3Remote".to_string(),
        bucket: kafka_s3.bucket.clone(),
        endpoint: kafka_s3.s3_endpoint.clone(),
        region: kafka_s3.region.clone(),
        path_style_access_enabled: true,
        auto_create_topic: true,
        preflight_s3_endpoint: Some(data_perimeter.s3_endpoint.clone()),
        preflight_kafka_bootstrap_servers: Some(stack.kafka().host_bootstrap_servers().to_string()),
    };
    let local_settings = LocalClusterSettings {
        root_path: "/var/lib/xtdb".to_string(),
    };
    let primary_endpoint = stack.xtdb().config().pgwire_endpoint;
    let local_endpoint = local_node.config().pgwire_endpoint;
    let shared = XtdbClusterConfig::from_cluster_row(
        shared_row,
        XtdbClusterConnection::new(
            primary_endpoint.ip().to_string(),
            primary_endpoint.port(),
            "xtdb",
        ),
        Some(kafka_settings.clone()),
        None,
    )?;
    let dedicated = XtdbClusterConfig::from_cluster_row(
        dedicated_row,
        XtdbClusterConnection::new(
            local_endpoint.ip().to_string(),
            local_endpoint.port(),
            "xtdb",
        ),
        None,
        Some(local_settings),
    )?;
    Ok(XtdbTenantRouter::new(vec![shared, dedicated])?)
}

#[tokio::test]
async fn router_provisioning_and_atomic_domain_operations() -> TestResult {
    let stack = STACK
        .get_or_try_init(PostgresXtdbKafkaS3Stack::start)
        .await?;
    let database = stack.create_isolated_database().await?;
    let owner = pg_connect_owner(database.config()).await?;
    let local_node = stack
        .start_xtdb_with(
            stack
                .xtdb_launch_options(XtdbMode::Local)
                .with_env("JDK_JAVA_OPTIONS", "-Xmx512m"),
        )
        .await?;
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES \
           ('xf17-shared', 'shared_cluster', 'kafka', 'xf17-shared-dsn', 10, true), \
           ('xf17-dedicated', 'dedicated_cluster', 'local', 'xf17-dedicated-dsn', 1, true) \
         ON CONFLICT (id) DO UPDATE SET isolation_mode = EXCLUDED.isolation_mode, \
           log_backend = EXCLUDED.log_backend, max_databases = EXCLUDED.max_databases, \
           is_active = true",
    )
    .execute(&owner)
    .await?;

    // Read the rows back so log_backend/isolation_mode selection exercises the
    // xtdb_clusters registry shape rather than hard-coded booleans.
    let (shared_row, dedicated_row) = read_cluster_rows(&owner).await?;
    let router = router_from_rows(&stack, &local_node, &shared_row, &dedicated_row)?;
    assert_eq!(shared_row.log_backend, "kafka");
    assert_eq!(dedicated_row.log_backend, "local");

    let organization_a = Uuid::now_v7();
    let organization_b = Uuid::now_v7();
    let organization_c = Uuid::now_v7();
    let organization_rollback = Uuid::now_v7();
    seed_cluster_and_organization(&owner, organization_a, &shared_row.id, "shared_cluster").await?;
    seed_cluster_and_organization(&owner, organization_b, &shared_row.id, "shared_cluster").await?;
    seed_cluster_and_organization(
        &owner,
        organization_c,
        &dedicated_row.id,
        "dedicated_cluster",
    )
    .await?;
    seed_cluster_and_organization(
        &owner,
        organization_rollback,
        &shared_row.id,
        "shared_cluster",
    )
    .await?;

    // Configuration keeps full UUIDs in S3 prefix / Kafka topic / local paths.
    let (_, shared_secondary) = router.database_config_for(organization_a, &shared_row.id)?;
    let shared_yaml = shared_secondary.to_yaml();
    assert!(shared_yaml.contains("log: !Kafka"));
    assert!(shared_yaml.contains(&format!(
        "prefix: '{}'",
        organization_storage_prefix(organization_a)
    )));
    assert!(shared_yaml.contains(&format!("topic: 'xtdb-organization-{organization_a}'")));
    assert!(shared_yaml.contains(&format!(
        "replicaTopic: 'xtdb-organization-{organization_a}-replica'"
    )));
    let (_, local_secondary) = router.database_config_for(organization_c, &dedicated_row.id)?;
    let local_yaml = local_secondary.to_yaml();
    assert!(local_yaml.contains("log: !Local"));
    assert!(local_yaml.contains(&format!("organizations/{organization_c}/log")));
    assert!(local_yaml.contains(&format!("organizations/{organization_c}/storage")));

    let shared_init = [
        "CREATE TABLE runs (_id, organization_id, status, fencing_token); \
         CREATE TABLE run_transitions (_id, organization_id, run_id, transition_id, \
           from_status, to_status, resulting_fencing_token, response); \
         CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, \
           event_type, actor_type, actor_id, payload, event_batch_id); \
         CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, action, \
           resource_type, resource_id, decision, client_ip_hmac, metadata); \
         CREATE TABLE tasks (_id, organization_id, status); \
         CREATE TABLE idempotency_records (_id, organization_id, principal_id, method, path, \
           request_hash, result_entity_type, result_entity_id, response_status, \
           response_body, expires_at); \
         CREATE TABLE dag_versions (_id, organization_id, version); \
         CREATE TABLE task_dependencies (_id, organization_id, project_id, task_id, \
           blocked_by_task_id); \
         CREATE TABLE probe_items (_id, organization_id, label);"
            .to_string(),
        format!(
            "INSERT INTO probe_items RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_a}', label: 'keep-me' }};",
            Uuid::now_v7()
        ),
    ];
    let provisioned_a = router
        .provision_organization_database(organization_a, &shared_row.id, &shared_init)
        .await?;
    assert!(provisioned_a.initialized);
    assert_eq!(
        provisioned_a.database_name,
        organization_database_name(organization_a)
    );

    let probe_sql = format!(
        "CREATE TABLE probe_items (_id, organization_id, label); \
         INSERT INTO probe_items RECORDS {{ _id: UUID '{}', organization_id: UUID '{organization_b}', label: 'organization-b' }};",
        Uuid::now_v7()
    );
    let provisioned_b = router
        .provision_organization_database(organization_b, &shared_row.id, &[probe_sql])
        .await?;
    assert!(provisioned_b.initialized);

    let local_init = [
        "CREATE TABLE dag_versions (_id, organization_id, version); \
         CREATE TABLE task_dependencies (_id, organization_id, project_id, task_id, \
           blocked_by_task_id); \
         CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, \
           event_type, actor_type, actor_id, payload, event_batch_id); \
         CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, action, \
           resource_type, resource_id, decision, client_ip_hmac, metadata); \
         CREATE TABLE idempotency_records (_id, organization_id, principal_id, method, path, \
           request_hash, result_entity_type, result_entity_id, response_status, \
           response_body, expires_at);"
            .to_string(),
    ];
    let provisioned_c = router
        .provision_organization_database(organization_c, &dedicated_row.id, &local_init)
        .await?;
    assert!(provisioned_c.initialized);

    // Repeating ATTACH for an existing database is an idempotent success and
    // does not touch stored rows.
    let repeated_a = router
        .provision_organization_database(organization_a, &shared_row.id, &shared_init)
        .await?;
    assert_eq!(
        repeated_a.attach,
        xfeat_xtdb::AttachOutcome::AlreadyAttached
    );
    assert!(!repeated_a.initialized);
    let client_a = router.client_for(organization_a).await?;
    assert_eq!(count_rows_xtdb(&client_a, "probe_items").await?, 1);

    // Cross-database qualified references are rejected by the tenant validator.
    let cross_db_sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id FROM {}.probe_items",
        organization_database_name(organization_b)
    );
    let cross_db = client_a.query(&cross_db_sql, &[]).await;
    assert!(matches!(cross_db, Err(XtdbError::SqlValidation { .. })));

    // Failed initialization compensates with DETACH, and the database is
    // actually torn down before an idempotent re-provision succeeds.
    let failed = router
        .provision_organization_database(
            organization_rollback,
            &shared_row.id,
            &["CREATE TABLE broken (_id".to_string()],
        )
        .await;
    match failed {
        Ok(_) => {
            return Err(test_error(
                "invalid initialization SQL unexpectedly succeeded",
            ));
        }
        Err(error) => {
            let text = error.to_string();
            assert!(
                text.contains("rollback DETACH succeeded"),
                "expected DETACH rollback, got: {text}"
            );
        }
    }
    let admin = xtdb_raw_admin(stack.xtdb().config().pgwire_endpoint).await?;
    wait_for_detached(&admin, &organization_database_name(organization_rollback)).await?;
    let recovered = router
        .provision_organization_database(
            organization_rollback,
            &shared_row.id,
            &["CREATE TABLE recovered (_id, organization_id);".to_string()],
        )
        .await?;
    assert!(recovered.initialized);

    // ---------------------------------------------------------------------
    // run_transitions: T1 -> T2 -> repeat T1 is idempotent and preserves T2.
    // ---------------------------------------------------------------------
    let actor_a = Uuid::now_v7();
    let run_id = Uuid::now_v7();
    let t1 = Uuid::now_v7();
    let t2 = Uuid::now_v7();
    client_a
        .batch_execute(&format!(
            "INSERT INTO runs RECORDS {{ _id: UUID '{run_id}', organization_id: UUID '{organization_a}', \
             status: 'leased', fencing_token: 1::BIGINT }};"
        ))
        .await?;
    let t1_response = "{\"status\":\"running\",\"fencing_token\":1}".to_string();
    let t1_request = RunTransitionRequest {
        organization_id: organization_a,
        actor_organization_member_id: actor_a,
        client_ip_hmac: "hmac-sha256:xf17-test".to_string(),
        run_id,
        transition_id: t1,
        expected_from_status: "leased".to_string(),
        to_status: "running".to_string(),
        worker_fencing_token: 1,
        resulting_fencing_token: 1,
        response: t1_response.clone(),
        domain_event_type: "run.started".to_string(),
        payload: t1_response.clone(),
        audit_action: "run.start".to_string(),
    };
    let first = record_run_transition(&client_a, &t1_request).await?;
    assert!(!first.replay);
    assert!(first.tx_id.is_some());
    assert_eq!(first.response, t1_response);

    let t2_response = "{\"status\":\"succeeded\",\"fencing_token\":2}".to_string();
    let t2_request = RunTransitionRequest {
        transition_id: t2,
        expected_from_status: "running".to_string(),
        to_status: "succeeded".to_string(),
        resulting_fencing_token: 2,
        response: t2_response.clone(),
        domain_event_type: "run.succeeded".to_string(),
        payload: t2_response.clone(),
        audit_action: "run.succeed".to_string(),
        ..t1_request.clone()
    };
    let second = record_run_transition(&client_a, &t2_request).await?;
    assert!(!second.replay);
    assert_eq!(count_rows_xtdb(&client_a, "run_transitions").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 2);

    let replay = record_run_transition(&client_a, &t1_request).await?;
    assert!(replay.replay);
    assert!(replay.tx_id.is_none());
    assert_eq!(replay.from_status, "leased");
    assert_eq!(replay.to_status, "running");
    assert_eq!(replay.resulting_fencing_token, 1);
    assert_eq!(replay.response, t1_response);
    assert_eq!(count_rows_xtdb(&client_a, "run_transitions").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 2);
    let run_row = query_one_xtdb(
        &client_a,
        &format!(
            "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS token \
             FROM runs WHERE _id = UUID '{run_id}'"
        ),
    )
    .await?;
    assert_eq!(run_row.try_get::<_, String>("status")?, "succeeded");
    assert_eq!(run_row.try_get::<_, i64>("token")?, 2);

    // Atomic domain mutation: mandatory events are validated.
    let empty_events = DomainMutationRequest {
        organization_id: organization_a,
        domain_sql: String::new(),
        domain_events: Vec::new(),
        audit_events: vec![AuditEventInput::allow(
            actor_a,
            "task.create",
            "task",
            Uuid::now_v7(),
            "hmac-sha256:xf17-test",
            "{}",
        )],
        idempotency: idempotency_request("missing-events", "sha256:missing", "{}", 201),
    };
    assert!(matches!(
        execute_domain_mutation(&client_a, &empty_events).await,
        Err(XtdbError::Validation(_))
    ));
    let empty_audit = DomainMutationRequest {
        organization_id: organization_a,
        domain_sql: String::new(),
        domain_events: vec![DomainEventInput::for_organization_member(
            "task",
            Uuid::now_v7(),
            "task.created",
            actor_a,
            "{}",
        )],
        audit_events: Vec::new(),
        idempotency: idempotency_request("missing-audit", "sha256:missing-audit", "{}", 201),
    };
    assert!(matches!(
        execute_domain_mutation(&client_a, &empty_audit).await,
        Err(XtdbError::Validation(_))
    ));

    // ---------------------------------------------------------------------
    // idempotency_records: commit, replay, 409 mismatch and expired overwrite.
    // ---------------------------------------------------------------------
    let task_one = Uuid::now_v7();
    let body_one = format!("{{\"id\":\"{task_one}\",\"name\":\"one\"}}");
    let mutation_one = DomainMutationRequest {
        organization_id: organization_a,
        domain_sql: format!(
            "INSERT INTO tasks RECORDS {{ _id: UUID '{task_one}', organization_id: UUID '{organization_a}', status: 'ready' }};"
        ),
        domain_events: vec![DomainEventInput::for_organization_member(
            "task",
            task_one,
            "task.created",
            actor_a,
            body_one.clone(),
        )],
        audit_events: vec![AuditEventInput::allow(
            actor_a,
            "task.create",
            "task",
            task_one,
            "hmac-sha256:xf17-test",
            format!("{{\"task_id\":\"{task_one}\"}}"),
        )],
        idempotency: idempotency_request("key-one", "sha256:hash-one", &body_one, 201),
    };
    let committed = execute_domain_mutation(&client_a, &mutation_one).await?;
    match committed {
        DomainMutationOutcome::Committed {
            response_status,
            response_body,
            tx_id,
        } => {
            assert_eq!(response_status, 201);
            assert_eq!(response_body, body_one);
            assert!(tx_id >= 0);
        }
        other => return Err(test_error(format!("expected commit, got {other:?}"))),
    }
    assert_eq!(count_rows_xtdb(&client_a, "tasks").await?, 1);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 3);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 3);

    let task_two = Uuid::now_v7();
    let body_two = format!("{{\"id\":\"{task_two}\",\"name\":\"two\"}}");
    let replay_request = DomainMutationRequest {
        domain_sql: format!(
            "INSERT INTO tasks RECORDS {{ _id: UUID '{task_two}', organization_id: UUID '{organization_a}', status: 'ready' }};"
        ),
        domain_events: vec![DomainEventInput::for_organization_member(
            "task",
            task_two,
            "task.created",
            actor_a,
            body_two.clone(),
        )],
        audit_events: vec![AuditEventInput::allow(
            actor_a,
            "task.create",
            "task",
            task_two,
            "hmac-sha256:xf17-test",
            "{}",
        )],
        idempotency: idempotency_request("key-one", "sha256:hash-one", &body_two, 201),
        ..mutation_one.clone()
    };
    match execute_domain_mutation(&client_a, &replay_request).await? {
        DomainMutationOutcome::Replayed {
            response_status,
            response_body,
        } => {
            assert_eq!(response_status, 201);
            assert_eq!(response_body, body_one);
        }
        other => return Err(test_error(format!("expected replay, got {other:?}"))),
    }
    assert_eq!(count_rows_xtdb(&client_a, "tasks").await?, 1);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 3);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 3);

    let conflict_request = DomainMutationRequest {
        idempotency: idempotency_request("key-one", "sha256:hash-conflict", &body_two, 201),
        ..replay_request
    };
    let conflict = execute_domain_mutation(&client_a, &conflict_request).await?;
    assert_eq!(conflict, DomainMutationOutcome::IdempotencyKeyMismatch);
    assert_eq!(count_rows_xtdb(&client_a, "tasks").await?, 1);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 3);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 3);

    // Expired idempotency record is overwritten by a new request.
    let principal = "member:xf17-principal".to_string();
    let expired_key = "key-expired";
    let expired_record_id =
        idempotency_record_id(organization_a, &principal, "POST", "/v1/tasks", expired_key);
    client_a
        .batch_execute(&format!(
            "INSERT INTO idempotency_records RECORDS {{ \
             _id: {}, organization_id: UUID '{organization_a}', principal_id: {}, method: 'POST', \
             path: '/v1/tasks', request_hash: 'sha256:expired-old', \
             result_entity_type: 'task', result_entity_id: UUID '{}', \
             response_status: 500::BIGINT, response_body: '{{\"expired\":true}}', \
             expires_at: TIMESTAMP '2020-01-01T00:00:00Z' }};",
            sql_literal(&expired_record_id),
            sql_literal(&principal),
            Uuid::now_v7(),
        ))
        .await?;
    let task_three = Uuid::now_v7();
    let body_three = format!("{{\"id\":\"{task_three}\",\"name\":\"three\"}}");
    let expired_rotation = DomainMutationRequest {
        organization_id: organization_a,
        domain_sql: format!(
            "INSERT INTO tasks RECORDS {{ _id: UUID '{task_three}', organization_id: UUID '{organization_a}', status: 'ready' }};"
        ),
        domain_events: vec![DomainEventInput::for_organization_member(
            "task",
            task_three,
            "task.created",
            actor_a,
            body_three.clone(),
        )],
        audit_events: vec![AuditEventInput::allow(
            actor_a,
            "task.create",
            "task",
            task_three,
            "hmac-sha256:xf17-test",
            "{}",
        )],
        idempotency: idempotency_request(expired_key, "sha256:hash-new", &body_three, 201),
    };
    match execute_domain_mutation(&client_a, &expired_rotation).await? {
        DomainMutationOutcome::Committed {
            response_status,
            response_body,
            ..
        } => {
            assert_eq!(response_status, 201);
            assert_eq!(response_body, body_three);
        }
        other => {
            return Err(test_error(format!(
                "expected expired overwrite, got {other:?}"
            )));
        }
    }
    let stored = query_one_xtdb(
        &client_a,
        &format!(
            "SELECT CAST(request_hash AS VARCHAR) AS request_hash, \
             CAST(response_status AS BIGINT) AS response_status \
             FROM idempotency_records WHERE _id = {}",
            sql_literal(&expired_record_id)
        ),
    )
    .await?;
    assert_eq!(
        stored.try_get::<_, String>("request_hash")?,
        "sha256:hash-new"
    );
    assert_eq!(stored.try_get::<_, i64>("response_status")?, 201);
    assert_eq!(count_rows_xtdb(&client_a, "tasks").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 4);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 4);

    // A mismatched corrupt idempotency row classifies as 409 before response
    // fields are decoded.
    let corrupt_key = "key-corrupt-mismatch";
    let corrupt_record_id =
        idempotency_record_id(organization_a, &principal, "POST", "/v1/tasks", corrupt_key);
    let corrupt_task = Uuid::now_v7();
    client_a
        .batch_execute(&format!(
            "INSERT INTO idempotency_records RECORDS {{ \
             _id: {}, organization_id: UUID '{organization_a}', principal_id: {}, method: 'POST', \
             path: '/v1/tasks', request_hash: 'sha256:hash-stored-mismatch', \
             result_entity_type: 'task', result_entity_id: UUID '{}', \
             expires_at: TIMESTAMP '2999-01-01T00:00:00Z' }};",
            sql_literal(&corrupt_record_id),
            sql_literal(&principal),
            Uuid::now_v7(),
        ))
        .await?;
    let corrupt_request = DomainMutationRequest {
        organization_id: organization_a,
        domain_sql: format!(
            "INSERT INTO tasks RECORDS {{ _id: UUID '{corrupt_task}', organization_id: UUID '{organization_a}', status: 'ready' }};"
        ),
        domain_events: vec![DomainEventInput::for_organization_member(
            "task",
            corrupt_task,
            "task.created",
            actor_a,
            "{}",
        )],
        audit_events: vec![AuditEventInput::allow(
            actor_a,
            "task.create",
            "task",
            corrupt_task,
            "hmac-sha256:xf17-test",
            "{}",
        )],
        idempotency: idempotency_request(
            corrupt_key,
            "sha256:hash-expected",
            "{\"expected\":true}",
            201,
        ),
    };
    let corrupt_outcome = execute_domain_mutation(&client_a, &corrupt_request).await?;
    assert_eq!(
        corrupt_outcome,
        DomainMutationOutcome::IdempotencyKeyMismatch
    );
    assert_eq!(count_rows_xtdb(&client_a, "tasks").await?, 2);
    assert_eq!(count_rows_xtdb(&client_a, "domain_events").await?, 4);
    assert_eq!(count_rows_xtdb(&client_a, "audit_events").await?, 4);

    // ---------------------------------------------------------------------
    // Concurrent dag_versions CAS on the dedicated !Local cluster.
    // ---------------------------------------------------------------------
    let client_c = router.client_for(organization_c).await?;
    let project_id = Uuid::now_v7();
    let scope_id = format!("project:{project_id}");
    client_c
        .batch_execute(&format!(
            "INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: UUID '{organization_c}', version: 0::BIGINT }};",
            sql_literal(&scope_id),
        ))
        .await?;
    let writers = 10_usize;
    let edges_per_writer = 2_usize;
    let barrier = Arc::new(Barrier::new(writers));
    let mut handles = Vec::with_capacity(writers);
    let mut planned: HashSet<(Uuid, Uuid)> = HashSet::new();
    for writer in 0..writers {
        let client = client_c.clone();
        let barrier = barrier.clone();
        let mut edges = Vec::with_capacity(edges_per_writer);
        for _ in 0..edges_per_writer {
            let task_id = Uuid::now_v7();
            let blocked_by = Uuid::now_v7();
            planned.insert((task_id, blocked_by));
            edges.push((task_id, blocked_by));
        }
        let actor = Uuid::now_v7();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut conflicts = 0_u32;
            for (task_id, blocked_by_task_id) in edges {
                let request = TaskDependencyRequest {
                    organization_id: organization_c,
                    actor_organization_member_id: actor,
                    client_ip_hmac: "hmac-sha256:xf17-cas".to_string(),
                    project_id,
                    task_id,
                    blocked_by_task_id,
                };
                match add_task_dependency(&client, &request).await {
                    Ok(TaskDependencyOutcome::Committed {
                        attempts,
                        conflicts: c,
                        ..
                    }) => {
                        conflicts += c;
                        let _ = attempts;
                    }
                    Ok(other) => {
                        return Err(format!("writer {writer} unexpected DAG outcome {other:?}"));
                    }
                    Err(error) => return Err(format!("writer {writer} DAG error: {error}")),
                }
            }
            Ok::<u32, String>(conflicts)
        }));
    }
    let mut total_conflicts = 0_u32;
    for handle in handles {
        match handle.await {
            Ok(Ok(conflicts)) => total_conflicts += conflicts,
            Ok(Err(message)) => return Err(test_error(message)),
            Err(error) => return Err(test_error(format!("DAG writer task failed: {error}"))),
        }
    }
    let committed_edges = writers * edges_per_writer;
    let version_row = query_one_xtdb(
        &client_c,
        &format!(
            "SELECT CAST(version AS VARCHAR) AS version FROM dag_versions WHERE _id = {}",
            sql_literal(&scope_id)
        ),
    )
    .await?;
    let final_version: i64 = version_row.try_get::<_, String>("version")?.parse()?;
    assert_eq!(final_version as usize, committed_edges);
    assert_eq!(
        count_rows_xtdb(&client_c, "task_dependencies").await? as usize,
        committed_edges
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await? as usize,
        committed_edges
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await? as usize,
        committed_edges
    );
    let edge_rows = client_c
        .query(
            &format!(
                "SELECT CAST(task_id AS VARCHAR) AS task_id, \
                 CAST(blocked_by_task_id AS VARCHAR) AS blocked_by_task_id \
                 FROM task_dependencies WHERE project_id = UUID '{project_id}'"
            ),
            &[],
        )
        .await?;
    let mut stored_edges = HashSet::new();
    for row in edge_rows {
        let task_id = Uuid::parse_str(&row.try_get::<_, String>("task_id")?)?;
        let blocked_by = Uuid::parse_str(&row.try_get::<_, String>("blocked_by_task_id")?)?;
        stored_edges.insert((task_id, blocked_by));
    }
    assert_eq!(stored_edges, planned);

    // Cycle rejection leaves the version untouched.
    let task_a = Uuid::now_v7();
    let task_b = Uuid::now_v7();
    let cycle_actor = Uuid::now_v7();
    let first_cycle_edge = TaskDependencyRequest {
        organization_id: organization_c,
        actor_organization_member_id: cycle_actor,
        client_ip_hmac: "hmac-sha256:xf17-cas".to_string(),
        project_id,
        task_id: task_a,
        blocked_by_task_id: task_b,
    };
    let committed_cycle_edge = add_task_dependency(&client_c, &first_cycle_edge).await?;
    assert!(matches!(
        committed_cycle_edge,
        TaskDependencyOutcome::Committed { .. }
    ));
    let reverse = TaskDependencyRequest {
        task_id: task_b,
        blocked_by_task_id: task_a,
        ..first_cycle_edge
    };
    assert!(matches!(
        add_task_dependency(&client_c, &reverse).await,
        Err(XtdbError::DagCycle)
    ));
    let version_after_cycle = query_one_xtdb(
        &client_c,
        &format!(
            "SELECT CAST(version AS VARCHAR) AS version FROM dag_versions WHERE _id = {}",
            sql_literal(&scope_id)
        ),
    )
    .await?;
    assert_eq!(
        version_after_cycle
            .try_get::<_, String>("version")?
            .parse::<i64>()?,
        final_version + 1
    );

    // ---------------------------------------------------------------------
    // DAG idempotent add, removal and replay behavior.
    // ---------------------------------------------------------------------
    let idempotent_add_project = Uuid::now_v7();
    let idempotent_add_scope = format!("project:{idempotent_add_project}");
    insert_dag_version(&client_c, organization_c, &idempotent_add_scope).await?;
    let idempotent_add_actor = Uuid::now_v7();
    let idempotent_add_task = Uuid::now_v7();
    let idempotent_add_blocked_by = Uuid::now_v7();
    let idempotent_add_request = task_dependency_request(
        organization_c,
        idempotent_add_project,
        idempotent_add_actor,
        idempotent_add_task,
        idempotent_add_blocked_by,
    );
    let add_response_body = "{\"dependency\":\"added\"}".to_string();
    let add_idempotency =
        idempotency_request("key-dag-add", "sha256:dag-add", &add_response_body, 201);
    let events_before_add = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_before_add = count_rows_xtdb(&client_c, "audit_events").await?;
    match add_task_dependency_idempotent(&client_c, &idempotent_add_request, &add_idempotency)
        .await?
    {
        IdempotentTaskDependencyOutcome::Committed {
            tx_id,
            resulting_version,
            attempts,
            conflicts,
        } => {
            assert!(tx_id >= 0);
            assert_eq!(resulting_version, 1);
            assert_eq!(attempts, 1);
            assert_eq!(conflicts, 0);
        }
        other => {
            return Err(test_error(format!(
                "expected idempotent DAG add commit, got {other:?}"
            )));
        }
    }
    let events_after_add_commit = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_after_add_commit = count_rows_xtdb(&client_c, "audit_events").await?;
    assert_eq!(events_after_add_commit, events_before_add + 1);
    assert_eq!(audits_after_add_commit, audits_before_add + 1);
    assert_eq!(dag_version_xtdb(&client_c, &idempotent_add_scope).await?, 1);
    assert_eq!(
        project_dependency_count(&client_c, idempotent_add_project).await?,
        1
    );

    match add_task_dependency_idempotent(&client_c, &idempotent_add_request, &add_idempotency)
        .await?
    {
        IdempotentTaskDependencyOutcome::Replayed {
            status,
            response_body,
        } => {
            assert_eq!(status, 201);
            assert_eq!(response_body, add_response_body);
        }
        other => {
            return Err(test_error(format!(
                "expected idempotent DAG add replay, got {other:?}"
            )));
        }
    }
    assert_eq!(dag_version_xtdb(&client_c, &idempotent_add_scope).await?, 1);
    assert_eq!(
        project_dependency_count(&client_c, idempotent_add_project).await?,
        1
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_add_commit
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_add_commit
    );

    let add_conflict_idempotency = idempotency_request(
        "key-dag-add",
        "sha256:dag-add-conflict",
        &add_response_body,
        201,
    );
    assert!(matches!(
        add_task_dependency_idempotent(
            &client_c,
            &idempotent_add_request,
            &add_conflict_idempotency,
        )
        .await,
        Ok(IdempotentTaskDependencyOutcome::IdempotencyKeyMismatch)
    ));
    assert_eq!(dag_version_xtdb(&client_c, &idempotent_add_scope).await?, 1);
    assert_eq!(
        project_dependency_count(&client_c, idempotent_add_project).await?,
        1
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_add_commit
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_add_commit
    );

    let add_existing_idempotency = idempotency_request(
        "key-dag-add-existing",
        "sha256:dag-add-existing",
        &add_response_body,
        201,
    );
    let idempotency_rows_before_add_existing =
        count_rows_xtdb(&client_c, "idempotency_records").await?;
    assert!(matches!(
        add_task_dependency_idempotent(
            &client_c,
            &idempotent_add_request,
            &add_existing_idempotency,
        )
        .await?,
        IdempotentTaskDependencyOutcome::AlreadyExists { version: 1 }
    ));
    assert_eq!(dag_version_xtdb(&client_c, &idempotent_add_scope).await?, 1);
    assert_eq!(
        project_dependency_count(&client_c, idempotent_add_project).await?,
        1
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_add_commit
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_add_commit
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "idempotency_records").await?,
        idempotency_rows_before_add_existing
    );

    let removal_project = Uuid::now_v7();
    let removal_scope = format!("project:{removal_project}");
    insert_dag_version(&client_c, organization_c, &removal_scope).await?;
    let removal_actor = Uuid::now_v7();
    let removal_task = Uuid::now_v7();
    let removal_blocked_by = Uuid::now_v7();
    let removal_seed_request = task_dependency_request(
        organization_c,
        removal_project,
        removal_actor,
        removal_task,
        removal_blocked_by,
    );
    assert!(matches!(
        add_task_dependency(&client_c, &removal_seed_request).await?,
        TaskDependencyOutcome::Committed {
            resulting_version: 1,
            ..
        }
    ));
    let removal_request = task_dependency_removal_request(
        organization_c,
        removal_project,
        removal_actor,
        removal_task,
        removal_blocked_by,
    );
    let events_before_remove = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_before_remove = count_rows_xtdb(&client_c, "audit_events").await?;
    match remove_task_dependency(&client_c, &removal_request).await? {
        TaskDependencyRemovalOutcome::Removed {
            tx_id,
            resulting_version,
        } => {
            assert!(tx_id >= 0);
            assert_eq!(resulting_version, 2);
        }
        other => {
            return Err(test_error(format!(
                "expected DAG removal success, got {other:?}"
            )));
        }
    }
    let events_after_remove = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_after_remove = count_rows_xtdb(&client_c, "audit_events").await?;
    assert_eq!(events_after_remove, events_before_remove + 1);
    assert_eq!(audits_after_remove, audits_before_remove + 1);
    assert_eq!(dag_version_xtdb(&client_c, &removal_scope).await?, 2);
    assert_eq!(
        project_dependency_count(&client_c, removal_project).await?,
        0
    );

    assert!(matches!(
        remove_task_dependency(&client_c, &removal_request).await?,
        TaskDependencyRemovalOutcome::NotFound
    ));
    assert_eq!(dag_version_xtdb(&client_c, &removal_scope).await?, 2);
    assert_eq!(
        project_dependency_count(&client_c, removal_project).await?,
        0
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_remove
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_remove
    );

    let idempotent_removal_project = Uuid::now_v7();
    let idempotent_removal_scope = format!("project:{idempotent_removal_project}");
    insert_dag_version(&client_c, organization_c, &idempotent_removal_scope).await?;
    let idempotent_removal_actor = Uuid::now_v7();
    let idempotent_removal_task = Uuid::now_v7();
    let idempotent_removal_blocked_by = Uuid::now_v7();
    let idempotent_removal_seed_request = task_dependency_request(
        organization_c,
        idempotent_removal_project,
        idempotent_removal_actor,
        idempotent_removal_task,
        idempotent_removal_blocked_by,
    );
    assert!(matches!(
        add_task_dependency(&client_c, &idempotent_removal_seed_request).await?,
        TaskDependencyOutcome::Committed {
            resulting_version: 1,
            ..
        }
    ));
    let idempotent_removal_request = task_dependency_removal_request(
        organization_c,
        idempotent_removal_project,
        idempotent_removal_actor,
        idempotent_removal_task,
        idempotent_removal_blocked_by,
    );
    let removal_response_body = "{\"dependency\":\"removed\"}".to_string();
    let removal_idempotency = idempotency_request(
        "key-dag-remove",
        "sha256:dag-remove",
        &removal_response_body,
        200,
    );
    let events_before_idempotent_remove = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_before_idempotent_remove = count_rows_xtdb(&client_c, "audit_events").await?;
    match remove_task_dependency_idempotent(
        &client_c,
        &idempotent_removal_request,
        &removal_idempotency,
    )
    .await?
    {
        IdempotentTaskDependencyRemovalOutcome::Removed {
            tx_id,
            resulting_version,
        } => {
            assert!(tx_id >= 0);
            assert_eq!(resulting_version, 2);
        }
        other => {
            return Err(test_error(format!(
                "expected idempotent DAG removal commit, got {other:?}"
            )));
        }
    }
    let events_after_idempotent_remove = count_rows_xtdb(&client_c, "domain_events").await?;
    let audits_after_idempotent_remove = count_rows_xtdb(&client_c, "audit_events").await?;
    assert_eq!(
        events_after_idempotent_remove,
        events_before_idempotent_remove + 1
    );
    assert_eq!(
        audits_after_idempotent_remove,
        audits_before_idempotent_remove + 1
    );
    assert_eq!(
        dag_version_xtdb(&client_c, &idempotent_removal_scope).await?,
        2
    );
    assert_eq!(
        project_dependency_count(&client_c, idempotent_removal_project).await?,
        0
    );

    match remove_task_dependency_idempotent(
        &client_c,
        &idempotent_removal_request,
        &removal_idempotency,
    )
    .await?
    {
        IdempotentTaskDependencyRemovalOutcome::Replayed {
            status,
            response_body,
        } => {
            assert_eq!(status, 200);
            assert_eq!(response_body, removal_response_body);
        }
        other => {
            return Err(test_error(format!(
                "expected idempotent DAG removal replay, got {other:?}"
            )));
        }
    }
    assert_eq!(
        dag_version_xtdb(&client_c, &idempotent_removal_scope).await?,
        2
    );
    assert_eq!(
        project_dependency_count(&client_c, idempotent_removal_project).await?,
        0
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_idempotent_remove
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_idempotent_remove
    );

    let removal_conflict_idempotency = idempotency_request(
        "key-dag-remove",
        "sha256:dag-remove-conflict",
        &removal_response_body,
        200,
    );
    assert!(matches!(
        remove_task_dependency_idempotent(
            &client_c,
            &idempotent_removal_request,
            &removal_conflict_idempotency,
        )
        .await,
        Ok(IdempotentTaskDependencyRemovalOutcome::IdempotencyKeyMismatch)
    ));
    assert_eq!(
        dag_version_xtdb(&client_c, &idempotent_removal_scope).await?,
        2
    );
    assert_eq!(
        project_dependency_count(&client_c, idempotent_removal_project).await?,
        0
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_idempotent_remove
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_idempotent_remove
    );

    let removal_missing_idempotency = idempotency_request(
        "key-dag-remove-missing",
        "sha256:dag-remove-missing",
        &removal_response_body,
        200,
    );
    let idempotency_rows_before_remove_missing =
        count_rows_xtdb(&client_c, "idempotency_records").await?;
    assert!(matches!(
        remove_task_dependency_idempotent(
            &client_c,
            &idempotent_removal_request,
            &removal_missing_idempotency,
        )
        .await?,
        IdempotentTaskDependencyRemovalOutcome::NotFound
    ));
    assert_eq!(
        dag_version_xtdb(&client_c, &idempotent_removal_scope).await?,
        2
    );
    assert_eq!(
        project_dependency_count(&client_c, idempotent_removal_project).await?,
        0
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "domain_events").await?,
        events_after_idempotent_remove
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "audit_events").await?,
        audits_after_idempotent_remove
    );
    assert_eq!(
        count_rows_xtdb(&client_c, "idempotency_records").await?,
        idempotency_rows_before_remove_missing
    );
    eprintln!(
        "xf17 xtdb repository: shared_prefix={} dedicated_local_path=organizations/{organization_c}/log \
         idempotency409=true expired_overwrite=true replay_t1_after_t2=true \
         dag_edges={} dag_version={} dag_conflicts={}",
        organization_storage_prefix(organization_a),
        committed_edges + 1,
        final_version + 1,
        total_conflicts
    );
    Ok(())
}

fn task_dependency_request(
    organization_id: Uuid,
    project_id: Uuid,
    actor_organization_member_id: Uuid,
    task_id: Uuid,
    blocked_by_task_id: Uuid,
) -> TaskDependencyRequest {
    TaskDependencyRequest {
        organization_id,
        actor_organization_member_id,
        client_ip_hmac: "hmac-sha256:xf17-dag-idempotent".to_string(),
        project_id,
        task_id,
        blocked_by_task_id,
    }
}

fn task_dependency_removal_request(
    organization_id: Uuid,
    project_id: Uuid,
    actor_organization_member_id: Uuid,
    task_id: Uuid,
    blocked_by_task_id: Uuid,
) -> TaskDependencyRemovalRequest {
    TaskDependencyRemovalRequest {
        organization_id,
        actor_organization_member_id,
        client_ip_hmac: "hmac-sha256:xf17-dag-idempotent".to_string(),
        project_id,
        task_id,
        blocked_by_task_id,
    }
}

fn idempotency_request(
    key: &str,
    request_hash: &str,
    response_body: &str,
    response_status: i32,
) -> IdempotencyRequest {
    IdempotencyRequest {
        principal_id: "member:xf17-principal".to_string(),
        method: "POST".to_string(),
        path: "/v1/tasks".to_string(),
        idempotency_key: key.to_string(),
        request_hash: request_hash.to_string(),
        result_entity_type: "task".to_string(),
        result_entity_id: Uuid::now_v7(),
        response_status,
        response_body: response_body.to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
    }
}
