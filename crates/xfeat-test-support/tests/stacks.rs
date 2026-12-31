use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, mpsc};
use std::time::{Duration, Instant};

use reqwest::Client as HttpClient;
use tokio::sync::Mutex;
use tokio_postgres::{Client as PgClient, NoTls, SimpleQueryMessage};
use xfeat_test_support::kafka::{KafkaConfig, NETWORK_ALIAS as KAFKA_NETWORK_ALIAS};
use xfeat_test_support::postgres::PostgresRole;
use xfeat_test_support::seaweedfs::{
    DATA_NETWORK_ALIAS, SeaweedFsPerimeter, SeaweedFsRole, WORM_NETWORK_ALIAS,
};
use xfeat_test_support::stacks::{
    PostgresStack, PostgresXtdbKafkaS3Stack, PostgresXtdbLocalStack, STACK_NETWORK_NAME_PREFIX,
    SharedStack, XtdbKafkaS3Stack,
};
use xfeat_test_support::xtdb::{
    S3_BUCKET, S3_NETWORK_ENDPOINT, XtdbConfig, XtdbKafkaS3, XtdbLaunchOptions, XtdbMode,
    XtdbVolume,
};
use xfeat_test_support::{TestError, TestResult, test_error};

const CHILD_ROLE_ENV: &str = "XF148_CHILD_ROLE";
const CHILD_PANIC_ROLE: &str = "panic";
const CHILD_PARK_ROLE: &str = "park";
const CHILD_READY_PREFIX: &str = "XF148_CHILD_READY ";
const HELPER_TEST_NAME: &str = "stacks_cleanup_child_helper";
const POSTGRES_CONTAINER_PREFIX: &str = "xfeat-pg-";
const XTDB_CONTAINER_PREFIX: &str = "xfeat-xtdb-";
const KAFKA_CONTAINER_PREFIX: &str = "xfeat-kafka-";
const SEAWEEDFS_DATA_CONTAINER_PREFIX: &str = "xfeat-seaweedfs-data-";
const SEAWEEDFS_WORM_CONTAINER_PREFIX: &str = "xfeat-seaweedfs-worm-";
const POSTGRES_ROLES: [PostgresRole; 5] = [
    PostgresRole::Superuser,
    PostgresRole::Owner,
    PostgresRole::Application,
    PostgresRole::Projector,
    PostgresRole::Administrator,
];
const FORBIDDEN_DEBUG_MARKERS: [&str; 6] = [
    "ContainerAsync",
    "ContainerRequest",
    "GenericImage",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "KAFKA_BOOTSTRAP_SERVERS",
];

static HEAVY_STACK_LOCK: Mutex<()> = Mutex::const_new(());

static SHARED_DUMMY_STACK: SharedStack<DummyStack> = SharedStack::new();

struct DummyStack {
    drops: Arc<AtomicUsize>,
}

impl Drop for DummyStack {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn shared_stack_static_holder_pattern_drops_last_lease() -> TestResult<()> {
    let drops = Arc::new(AtomicUsize::new(0));
    let drops_for_factory = Arc::clone(&drops);
    let lease = SHARED_DUMMY_STACK
        .get_or_try_init(move || async move {
            Ok(DummyStack {
                drops: drops_for_factory,
            })
        })
        .await?;
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(lease);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_stack_lifecycle_isolation_and_cleanup() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let stack = PostgresStack::start().await?;
    let snapshot = inspect_container(stack.postgres().container_id())?;
    assert_container_identity(&snapshot, "postgres", POSTGRES_CONTAINER_PREFIX, None, None)?;
    assert_postgres_bridge(&snapshot)?;
    assert_eq!(stack.postgres().container_id(), snapshot.id.as_str());
    assert!(
        stack.postgres().config().superuser_url == stack.config().superuser_url,
        "config accessor must return the fixture superuser URL"
    );

    let debug_output = format!("{stack:?}");
    let secrets = postgres_secrets(stack.config())?;
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_safe_debug(&debug_output, &secret_refs)?;

    assert_eq!(
        stack
            .postgres()
            .psql(PostgresRole::Superuser, "xfeat", "SELECT 1")
            .await?,
        "1"
    );

    {
        let database = stack.create_isolated_database().await?;
        let isolated_name = database.name().to_owned();
        assert_isolated_database_name(&isolated_name)?;
        let scalar = query_postgres_url(
            &database.config().application_url,
            "SELECT current_database()::text",
        )
        .await?;
        assert_eq!(scalar, isolated_name);
        let current_user = query_postgres_url(
            &database.config().application_url,
            "SELECT current_user::text",
        )
        .await?;
        assert_eq!(current_user, PostgresRole::Application.username());
        database.cleanup().await?;
        let remaining = stack
            .postgres()
            .psql(
                PostgresRole::Superuser,
                "xfeat",
                &format!("SELECT count(*) FROM pg_database WHERE datname = '{isolated_name}'"),
            )
            .await?;
        assert_eq!(remaining, "0");
    }

    drop(stack);
    assert_cleanup(&[snapshot], None).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_xtdb_local_stack_lifecycle_membership_and_cleanup() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let http = HttpClient::builder().no_proxy().build()?;
    let stack = PostgresXtdbLocalStack::start().await?;
    let network_name = stack.network_name().to_owned();
    assert_stack_network_name(&network_name)?;

    let postgres_snapshot = inspect_container(stack.postgres().container_id())?;
    let xtdb_snapshot = inspect_container(stack.xtdb().container_id())?;
    assert_container_identity(
        &postgres_snapshot,
        "postgres",
        POSTGRES_CONTAINER_PREFIX,
        None,
        None,
    )?;
    assert_container_identity(
        &xtdb_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::Local.label()),
    )?;
    assert_postgres_bridge(&postgres_snapshot)?;
    assert_on_stack_network(&xtdb_snapshot, &network_name, &[])?;
    assert_eq!(stack.xtdb().network_name(), network_name.as_str());
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        1,
        "only XTDB attaches to the stack network; PostgreSQL stays on bridge"
    );

    let debug_output = format!("{stack:?}");
    let secrets = postgres_secrets(stack.postgres().config())?;
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_safe_debug(&debug_output, &secret_refs)?;

    let xtdb_config = stack.xtdb_config().clone();
    assert_loopback_xtdb_config(&xtdb_config)?;
    assert_eq!(query_xtdb_scalar(&xtdb_config, "SELECT 1").await?, "1");
    assert_health(&http, &xtdb_config).await?;

    {
        let database = stack.create_isolated_database().await?;
        assert_isolated_database_name(database.name())?;
        assert_eq!(
            stack
                .postgres()
                .psql(
                    PostgresRole::Superuser,
                    database.name(),
                    "SELECT current_database()"
                )
                .await?,
            database.name()
        );
        database.cleanup().await?;
    }

    let extra_options = XtdbLaunchOptions::local()
        .with_network("caller-network-must-not-be-used")
        .with_env("XTDB_LOGGING_LEVEL", "debug");
    let extra = stack.start_xtdb_node(extra_options).await?;
    let extra_snapshot = inspect_container(extra.container_id())?;
    assert_eq!(extra.network_name(), network_name.as_str());
    assert_container_identity(
        &extra_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::Local.label()),
    )?;
    assert_on_stack_network(&extra_snapshot, &network_name, &[])?;
    assert_eq!(
        extra_snapshot
            .environment
            .get("XTDB_LOGGING_LEVEL")
            .map(String::as_str),
        Some("debug")
    );
    assert_eq!(docker_network_attached_count(&network_name)?, 2);
    assert_eq!(query_xtdb_scalar(extra.config(), "SELECT 1").await?, "1");
    drop(extra);
    assert_cleanup(&[extra_snapshot], None).await?;
    assert_eq!(docker_network_attached_count(&network_name)?, 1);
    assert_eq!(query_xtdb_scalar(&xtdb_config, "SELECT 1").await?, "1");
    assert_health(&http, &xtdb_config).await?;

    drop(stack);
    assert_cleanup(&[xtdb_snapshot, postgres_snapshot], Some(&network_name)).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xtdb_kafka_s3_stack_lifecycle_aliases_nodes_and_cleanup() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let stack = XtdbKafkaS3Stack::start().await?;
    let network_name = stack.network_name().to_owned();
    assert_stack_network_name(&network_name)?;

    let xtdb_snapshot = inspect_container(stack.xtdb().container_id())?;
    let kafka_snapshot = inspect_container(stack.kafka().container_id())?;
    let data_snapshot = inspect_container(stack.seaweedfs().container_id(SeaweedFsRole::Data))?;
    let worm_snapshot = inspect_container(stack.seaweedfs().container_id(SeaweedFsRole::Worm))?;

    assert_container_identity(
        &xtdb_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::KafkaS3.label()),
    )?;
    assert_container_identity(&kafka_snapshot, "kafka", KAFKA_CONTAINER_PREFIX, None, None)?;
    assert_container_identity(
        &data_snapshot,
        "seaweedfs",
        SEAWEEDFS_DATA_CONTAINER_PREFIX,
        Some("data"),
        None,
    )?;
    assert_container_identity(
        &worm_snapshot,
        "seaweedfs",
        SEAWEEDFS_WORM_CONTAINER_PREFIX,
        Some("worm"),
        None,
    )?;

    assert_on_stack_network(&xtdb_snapshot, &network_name, &[])?;
    assert_on_stack_network(&kafka_snapshot, &network_name, &[KAFKA_NETWORK_ALIAS])?;
    assert_on_stack_network(&data_snapshot, &network_name, &[DATA_NETWORK_ALIAS])?;
    assert_on_stack_network(&worm_snapshot, &network_name, &[WORM_NETWORK_ALIAS])?;
    assert_eq!(stack.xtdb().network_name(), network_name.as_str());
    assert_eq!(stack.kafka().network_name(), network_name.as_str());
    assert_eq!(stack.seaweedfs().network_name(), network_name.as_str());
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        4,
        "XTDB, Kafka and both SeaweedFS perimeters must attach to the stack network"
    );

    assert_kafka_s3_mapping(
        stack.kafka_s3(),
        stack.kafka().config(),
        stack.seaweedfs().perimeter(SeaweedFsRole::Data),
    )?;
    let data_filer_endpoint = stack.seaweedfs().data_filer_endpoint();
    assert!(
        data_filer_endpoint.ip().is_loopback(),
        "stack data filer endpoint must use a loopback host"
    );
    assert_ne!(
        data_filer_endpoint.port(),
        0,
        "stack data filer port must be dynamically assigned"
    );
    let data_s3_endpoint = &stack.seaweedfs().perimeter(SeaweedFsRole::Data).s3_endpoint;
    let worm_s3_endpoint = &stack.seaweedfs().perimeter(SeaweedFsRole::Worm).s3_endpoint;
    assert!(
        !data_s3_endpoint.ends_with(&format!(":{}", data_filer_endpoint.port())),
        "stack data filer port must differ from the data S3 port"
    );
    assert!(
        !worm_s3_endpoint.ends_with(&format!(":{}", data_filer_endpoint.port())),
        "stack data filer port must differ from the worm S3 port"
    );

    let data_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Data);
    let worm_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Worm);
    let secrets = [
        data_perimeter.credentials.access_key_id.clone(),
        data_perimeter.credentials.secret_access_key.clone(),
        worm_perimeter.credentials.access_key_id.clone(),
        worm_perimeter.credentials.secret_access_key.clone(),
    ];
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_safe_debug(&format!("{stack:?}"), &secret_refs)?;

    let broker_metadata = stack.kafka().broker_api_versions().await?;
    assert!(
        broker_metadata.contains("Produce") && broker_metadata.contains("Fetch"),
        "Kafka broker must answer the broker API probe"
    );
    let data_buckets = stack
        .seaweedfs()
        .weed_shell(SeaweedFsRole::Data, "s3.bucket.list")
        .await?;
    assert!(data_buckets.contains("xfeat-blobs"));
    assert!(data_buckets.contains("xfeat-xtdb"));
    let worm_buckets = stack
        .seaweedfs()
        .weed_shell(SeaweedFsRole::Worm, "s3.bucket.list")
        .await?;
    assert!(worm_buckets.contains("xfeat-audit-worm"));

    assert_eq!(
        query_xtdb_scalar(stack.xtdb().config(), "SELECT 1").await?,
        "1"
    );

    let local_options = stack.xtdb_launch_options(XtdbMode::Local);
    assert_eq!(
        local_options.network_name.as_deref(),
        Some(network_name.as_str())
    );
    assert!(local_options.kafka_s3.is_none());
    let remote_options = stack.xtdb_launch_options(XtdbMode::KafkaS3Secondary);
    assert_eq!(
        remote_options.network_name.as_deref(),
        Some(network_name.as_str())
    );
    assert!(
        remote_options.kafka_s3.as_ref() == Some(stack.kafka_s3()),
        "remote launch options must carry the stack Kafka/S3 settings"
    );

    let extra = stack.start_xtdb(XtdbMode::Local).await?;
    let extra_snapshot = inspect_container(extra.container_id())?;
    assert_eq!(extra.network_name(), network_name.as_str());
    assert_container_identity(
        &extra_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::Local.label()),
    )?;
    assert_on_stack_network(&extra_snapshot, &network_name, &[])?;
    assert_eq!(docker_network_attached_count(&network_name)?, 5);
    assert_eq!(query_xtdb_scalar(extra.config(), "SELECT 1").await?, "1");
    drop(extra);
    assert_cleanup(&[extra_snapshot], None).await?;
    assert_eq!(docker_network_attached_count(&network_name)?, 4);
    assert_eq!(
        query_xtdb_scalar(stack.xtdb().config(), "SELECT 1").await?,
        "1"
    );

    let volume = XtdbVolume::create().await?;
    let volume_name = volume.name().to_owned();
    let options = XtdbLaunchOptions::local()
        .with_network("caller-network-must-not-be-used")
        .with_volume(volume.clone())
        .with_skip_databases("db_skip_one, db_skip_two")
        .with_env("XTDB_LOGGING_LEVEL", "debug");
    let volume_node = stack.start_xtdb_with(options).await?;
    let volume_snapshot = inspect_container(volume_node.container_id())?;
    assert_eq!(volume_node.network_name(), network_name.as_str());
    assert_eq!(volume_node.volume_name(), Some(volume_name.as_str()));
    assert_container_identity(
        &volume_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::Local.label()),
    )?;
    assert_on_stack_network(&volume_snapshot, &network_name, &[])?;
    assert_eq!(
        volume_snapshot
            .environment
            .get("XTDB_SKIP_DBS")
            .map(String::as_str),
        Some("db_skip_one, db_skip_two")
    );
    assert_eq!(
        volume_snapshot
            .environment
            .get("XTDB_LOGGING_LEVEL")
            .map(String::as_str),
        Some("debug")
    );
    let data_mounts: Vec<&MountSnapshot> = volume_snapshot
        .mounts
        .iter()
        .filter(|mount| mount.destination == "/var/lib/xtdb")
        .collect();
    assert_eq!(data_mounts.len(), 1);
    let Some(data_mount) = data_mounts.first() else {
        return Err(test_error("named volume mount must be present"));
    };
    assert_eq!(data_mount.mount_type, "volume");
    assert_eq!(data_mount.name, volume_name);
    assert_eq!(docker_network_attached_count(&network_name)?, 5);
    assert_eq!(
        query_xtdb_scalar(volume_node.config(), "SELECT 1").await?,
        "1"
    );
    drop(volume_node);
    wait_until_absent("volume node container", || {
        Ok(!docker_inspect_succeeds(&["inspect", &volume_snapshot.id])?)
    })
    .await?;
    assert_eq!(docker_network_attached_count(&network_name)?, 4);
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &volume_name])?,
        "named volume must remain while a caller handle is alive"
    );
    drop(volume);
    wait_until_absent("named xtdb volume", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &volume_name,
        ])?)
    })
    .await?;

    let remote = stack
        .start_xtdb_with(
            XtdbLaunchOptions::new(XtdbMode::KafkaS3Secondary)
                .with_network("caller-network-must-not-be-used"),
        )
        .await?;
    let remote_snapshot = inspect_container(remote.container_id())?;
    assert_eq!(remote.network_name(), network_name.as_str());
    assert_container_identity(
        &remote_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::KafkaS3Secondary.label()),
    )?;
    assert_on_stack_network(&remote_snapshot, &network_name, &[])?;
    assert_eq!(
        remote_snapshot
            .environment
            .get("KAFKA_BOOTSTRAP_SERVERS")
            .map(String::as_str),
        Some("kafka:9092")
    );
    assert_eq!(docker_network_attached_count(&network_name)?, 5);
    assert_eq!(query_xtdb_scalar(remote.config(), "SELECT 1").await?, "1");
    drop(remote);
    assert_cleanup(&[remote_snapshot], None).await?;
    assert_eq!(docker_network_attached_count(&network_name)?, 4);

    drop(stack);
    assert_cleanup(
        &[xtdb_snapshot, kafka_snapshot, data_snapshot, worm_snapshot],
        Some(&network_name),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_xtdb_kafka_s3_stack_lifecycle_and_cleanup() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let stack = PostgresXtdbKafkaS3Stack::start().await?;
    let network_name = stack.network_name().to_owned();
    assert_stack_network_name(&network_name)?;

    let postgres_snapshot = inspect_container(stack.postgres().container_id())?;
    let xtdb_snapshot = inspect_container(stack.xtdb().container_id())?;
    let kafka_snapshot = inspect_container(stack.kafka().container_id())?;
    let data_snapshot = inspect_container(stack.seaweedfs().container_id(SeaweedFsRole::Data))?;
    let worm_snapshot = inspect_container(stack.seaweedfs().container_id(SeaweedFsRole::Worm))?;

    assert_container_identity(
        &postgres_snapshot,
        "postgres",
        POSTGRES_CONTAINER_PREFIX,
        None,
        None,
    )?;
    assert_container_identity(
        &xtdb_snapshot,
        "xtdb",
        XTDB_CONTAINER_PREFIX,
        None,
        Some(XtdbMode::KafkaS3.label()),
    )?;
    assert_container_identity(&kafka_snapshot, "kafka", KAFKA_CONTAINER_PREFIX, None, None)?;
    assert_container_identity(
        &data_snapshot,
        "seaweedfs",
        SEAWEEDFS_DATA_CONTAINER_PREFIX,
        Some("data"),
        None,
    )?;
    assert_container_identity(
        &worm_snapshot,
        "seaweedfs",
        SEAWEEDFS_WORM_CONTAINER_PREFIX,
        Some("worm"),
        None,
    )?;

    assert_postgres_bridge(&postgres_snapshot)?;
    assert_on_stack_network(&xtdb_snapshot, &network_name, &[])?;
    assert_on_stack_network(&kafka_snapshot, &network_name, &[KAFKA_NETWORK_ALIAS])?;
    assert_on_stack_network(&data_snapshot, &network_name, &[DATA_NETWORK_ALIAS])?;
    assert_on_stack_network(&worm_snapshot, &network_name, &[WORM_NETWORK_ALIAS])?;
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        4,
        "PostgreSQL stays on bridge; four service containers attach to the stack network"
    );
    assert_eq!(stack.kafka().network_name(), network_name.as_str());
    assert_eq!(stack.seaweedfs().network_name(), network_name.as_str());
    assert_eq!(stack.xtdb().network_name(), network_name.as_str());

    assert_kafka_s3_mapping(
        stack.kafka_s3(),
        stack.kafka().config(),
        stack.seaweedfs().perimeter(SeaweedFsRole::Data),
    )?;
    let data_filer_endpoint = stack.seaweedfs().data_filer_endpoint();
    assert!(
        data_filer_endpoint.ip().is_loopback(),
        "postgres stack data filer endpoint must use a loopback host"
    );
    assert_ne!(
        data_filer_endpoint.port(),
        0,
        "postgres stack data filer port must be dynamically assigned"
    );
    assert!(
        !stack
            .seaweedfs()
            .perimeter(SeaweedFsRole::Data)
            .s3_endpoint
            .ends_with(&format!(":{}", data_filer_endpoint.port())),
        "postgres stack data filer port must differ from the data S3 port"
    );
    assert!(
        stack
            .xtdb_launch_options(XtdbMode::Local)
            .kafka_s3
            .is_none(),
        "local launch options must not carry Kafka/S3 settings"
    );

    let mut secrets = postgres_secrets(stack.postgres().config())?;
    let data_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Data);
    let worm_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Worm);
    secrets.extend([
        data_perimeter.credentials.access_key_id.clone(),
        data_perimeter.credentials.secret_access_key.clone(),
        worm_perimeter.credentials.access_key_id.clone(),
        worm_perimeter.credentials.secret_access_key.clone(),
    ]);
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_safe_debug(&format!("{stack:?}"), &secret_refs)?;

    assert_eq!(
        query_xtdb_scalar(stack.xtdb().config(), "SELECT 1").await?,
        "1"
    );
    assert_eq!(
        stack
            .postgres()
            .psql(PostgresRole::Superuser, "xfeat", "SELECT 1")
            .await?,
        "1"
    );
    {
        let database = stack.create_isolated_database().await?;
        assert_isolated_database_name(database.name())?;
        assert_eq!(
            query_postgres_url(
                &database.config().application_url,
                "SELECT current_database()::text",
            )
            .await?,
            database.name().to_owned()
        );
        database.cleanup().await?;
    }

    drop(stack);
    assert_cleanup(
        &[
            postgres_snapshot,
            xtdb_snapshot,
            kafka_snapshot,
            data_snapshot,
            worm_snapshot,
        ],
        Some(&network_name),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_stacks_run_concurrently_without_collision() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let http = HttpClient::builder().no_proxy().build()?;
    let (first, second) = tokio::try_join!(
        PostgresXtdbLocalStack::start(),
        PostgresXtdbLocalStack::start()
    )?;

    let first_network = first.network_name().to_owned();
    let second_network = second.network_name().to_owned();
    assert_stack_network_name(&first_network)?;
    assert_stack_network_name(&second_network)?;
    assert_ne!(first_network, second_network);

    let first_postgres = inspect_container(first.postgres().container_id())?;
    let first_xtdb = inspect_container(first.xtdb().container_id())?;
    let second_postgres = inspect_container(second.postgres().container_id())?;
    let second_xtdb = inspect_container(second.xtdb().container_id())?;

    let container_ids: BTreeSet<&str> = [
        first_postgres.id.as_str(),
        first_xtdb.id.as_str(),
        second_postgres.id.as_str(),
        second_xtdb.id.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        container_ids.len(),
        4,
        "container identifiers must be distinct"
    );
    let container_names: BTreeSet<&str> = [
        first_postgres.name.as_str(),
        first_xtdb.name.as_str(),
        second_postgres.name.as_str(),
        second_xtdb.name.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(container_names.len(), 4, "container names must be distinct");
    let instance_tokens: BTreeSet<&str> = [
        first_postgres.instance.as_str(),
        first_xtdb.instance.as_str(),
        second_postgres.instance.as_str(),
        second_xtdb.instance.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(instance_tokens.len(), 4, "instance tokens must be distinct");

    let first_config = first.postgres().config().clone();
    let second_config = second.postgres().config().clone();
    let first_superuser = parse_postgres_url(first_config.url(PostgresRole::Superuser))?;
    let second_superuser = parse_postgres_url(second_config.url(PostgresRole::Superuser))?;
    assert!(
        first_superuser.password != second_superuser.password,
        "concurrent stacks must generate distinct PostgreSQL credentials"
    );
    let first_xtdb_config = first.xtdb_config().clone();
    let second_xtdb_config = second.xtdb_config().clone();
    let ports: BTreeSet<u16> = [
        first_superuser.port,
        second_superuser.port,
        first_xtdb_config.pgwire_port(),
        first_xtdb_config.health_endpoint.port(),
        second_xtdb_config.pgwire_port(),
        second_xtdb_config.health_endpoint.port(),
    ]
    .into_iter()
    .collect();
    assert_eq!(ports.len(), 6, "all dynamic host ports must be distinct");

    assert_postgres_bridge(&first_postgres)?;
    assert_postgres_bridge(&second_postgres)?;
    assert_on_stack_network(&first_xtdb, &first_network, &[])?;
    assert_on_stack_network(&second_xtdb, &second_network, &[])?;

    for (label, stack, xtdb_config) in [
        ("first", &first, &first_xtdb_config),
        ("second", &second, &second_xtdb_config),
    ] {
        assert_eq!(
            query_xtdb_scalar(xtdb_config, "SELECT 1").await?,
            "1",
            "{label} XTDB node must answer pgwire"
        );
        assert_health(&http, xtdb_config).await?;
        let database = stack.create_isolated_database().await?;
        assert_isolated_database_name(database.name())?;
        assert_eq!(
            stack
                .postgres()
                .psql(
                    PostgresRole::Superuser,
                    database.name(),
                    "SELECT current_database()"
                )
                .await?,
            database.name()
        );
        database.cleanup().await?;
    }

    drop(first);
    assert_cleanup(&[first_xtdb, first_postgres], Some(&first_network)).await?;
    assert_eq!(docker_network_attached_count(&second_network)?, 1);
    assert_eq!(
        query_xtdb_scalar(&second_xtdb_config, "SELECT 1").await?,
        "1"
    );
    assert_health(&http, &second_xtdb_config).await?;

    drop(second);
    assert_cleanup(&[second_xtdb, second_postgres], Some(&second_network)).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stacks_cleanup_child_helper() -> TestResult<()> {
    let role = match std::env::var(CHILD_ROLE_ENV) {
        Ok(role) => role,
        Err(std::env::VarError::NotPresent) => return Ok(()),
        Err(error) => return Err(test_error(format!("invalid child role variable: {error}"))),
    };
    if role != CHILD_PANIC_ROLE && role != CHILD_PARK_ROLE {
        return Err(test_error(format!("unknown child role: {role}")));
    }

    let stack = PostgresXtdbLocalStack::start().await?;
    let volume = XtdbVolume::create().await?;
    let named_volume = volume.name().to_owned();
    let extra = stack
        .start_xtdb_node(XtdbLaunchOptions::local().with_volume(volume.clone()))
        .await?;

    let mut snapshots = [
        inspect_container(stack.postgres().container_id())?,
        inspect_container(stack.xtdb().container_id())?,
        inspect_container(extra.container_id())?,
    ];
    snapshots.sort_by(|left, right| left.name.cmp(&right.name));
    let containers = snapshots
        .iter()
        .map(|snapshot| format!("{}~{}~{}", snapshot.id, snapshot.name, snapshot.instance))
        .collect::<Vec<_>>()
        .join(",");
    let anonymous_volumes = snapshots
        .iter()
        .flat_map(|snapshot| snapshot.mounts.iter())
        .filter(|mount| mount.mount_type == "volume" && mount.name != named_volume)
        .map(|mount| mount.name.clone())
        .collect::<BTreeSet<_>>();
    let anonymous_volumes = anonymous_volumes.into_iter().collect::<Vec<_>>().join(",");
    let marker = format!(
        "{CHILD_READY_PREFIX}role={role} network={} containers={containers} anonymous={anonymous_volumes} named={named_volume}",
        stack.network_name()
    );
    println!("{marker}");
    std::io::stdout()
        .flush()
        .map_err(|error| test_error(format!("failed to flush child marker: {error}")))?;

    match role.as_str() {
        CHILD_PANIC_ROLE => {
            let _ = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)
            })
            .await;
            let panic_requested =
                std::env::var(CHILD_ROLE_ENV).ok().as_deref() == Some(CHILD_PANIC_ROLE);
            assert!(
                !panic_requested,
                "intentional child panic for cleanup contract"
            );
            Ok(())
        }
        _ => std::future::pending::<TestResult<()>>().await,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_child_process_removes_stack_resources() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let mut child = SpawnedChild::spawn(CHILD_PANIC_ROLE)?;
    let mut recorded_error: Option<TestError> = None;
    let marker = match child.wait_for_marker(CHILD_PANIC_ROLE) {
        Ok(marker) => Some(marker),
        Err(error) => {
            record_error(&mut recorded_error, error);
            child.close_stdin();
            None
        }
    };
    if let Some(marker) = &marker {
        if let Err(error) = assert_marker_resources_exist(marker) {
            record_error(&mut recorded_error, error);
        }
        if let Err(error) = child.acknowledge() {
            record_error(&mut recorded_error, error);
            child.close_stdin();
        }
    }
    let status = match child.wait(Duration::from_secs(120)).await {
        Ok(status) => Some(status),
        Err(error) => {
            record_error(&mut recorded_error, error);
            None
        }
    };
    if let Err(error) = child.finish_threads() {
        record_error(&mut recorded_error, error);
    }
    if let Some(status) = status {
        if status.success() {
            record_error(
                &mut recorded_error,
                test_error("panic child process must exit with a failure status"),
            );
        }
        let stderr = child.stderr_output();
        if !stderr.contains("intentional child panic for cleanup contract") {
            record_error(
                &mut recorded_error,
                test_error(format!(
                    "child must have panicked after printing its marker; stderr: {stderr}"
                )),
            );
        }
    }
    if let Some(marker) = &marker
        && let Err(error) = assert_marker_clean(marker).await
    {
        record_error(&mut recorded_error, error);
    }
    match recorded_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_watchdog_removes_containers_and_anonymous_volumes() -> TestResult<()> {
    let _guard = HEAVY_STACK_LOCK.lock().await;
    let mut child = SpawnedChild::spawn(CHILD_PARK_ROLE)?;
    let marker = child.wait_for_marker(CHILD_PARK_ROLE)?;
    assert_marker_resources_exist(&marker)?;
    child.signal("-TERM")?;
    let status = child.wait(Duration::from_secs(120)).await?;
    child.finish_threads()?;
    assert!(
        !status.success(),
        "parked child must terminate after SIGTERM watchdog cleanup"
    );

    wait_marker_containers_and_anonymous_absent(&marker, Duration::from_secs(30)).await?;
    assert!(
        docker_inspect_succeeds(&["network", "inspect", &marker.network_name])?,
        "watchdog leaves the testcontainers stack network behind (documented residual limitation)"
    );
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &marker.named_volume])?,
        "watchdog leaves a named XtdbVolume behind (documented residual limitation)"
    );

    docker_stdout(&["network", "rm", &marker.network_name])?;
    docker_stdout(&["volume", "rm", "-f", &marker.named_volume])?;
    assert_marker_clean(&marker).await?;
    Ok(())
}

fn record_error(slot: &mut Option<TestError>, error: TestError) {
    if slot.is_none() {
        *slot = Some(error);
    }
}

fn parse_postgres_url(url: &str) -> TestResult<PostgresUrl> {
    let remainder = url
        .strip_prefix("postgres://")
        .ok_or_else(|| test_error("postgres url must use the postgres scheme"))?;
    let (userinfo, location) = remainder
        .split_once('@')
        .ok_or_else(|| test_error("postgres url must contain credentials"))?;
    let (username, password) = userinfo
        .split_once(':')
        .ok_or_else(|| test_error("postgres url must contain a role password"))?;
    let (host_port, database_query) = location
        .split_once('/')
        .ok_or_else(|| test_error("postgres url must contain a database path"))?;
    let (database, _query) = database_query
        .split_once('?')
        .ok_or_else(|| test_error("postgres url must contain query parameters"))?;
    let (host, port_text) = if let Some(without_open) = host_port.strip_prefix('[') {
        let (host, tail) = without_open
            .split_once(']')
            .ok_or_else(|| test_error("ipv6 postgres url host must be bracketed"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| test_error("postgres url must contain a port"))?;
        (format!("[{host}]"), port)
    } else {
        let (host, port) = host_port
            .rsplit_once(':')
            .ok_or_else(|| test_error("postgres url must contain a host and port"))?;
        (host.to_owned(), port)
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|error| test_error(format!("postgres url port is invalid: {error}")))?;
    Ok(PostgresUrl {
        username: username.to_owned(),
        password: password.to_owned(),
        host,
        port,
        database: database.to_owned(),
    })
}

struct PostgresUrl {
    username: String,
    password: String,
    host: String,
    port: u16,
    database: String,
}

fn postgres_secrets(
    config: &xfeat_test_support::postgres::PostgresConfig,
) -> TestResult<Vec<String>> {
    let mut secrets = Vec::with_capacity(POSTGRES_ROLES.len());
    for role in POSTGRES_ROLES {
        let parsed = parse_postgres_url(config.url(role))?;
        assert_eq!(parsed.username, role.username());
        assert_eq!(parsed.database, "xfeat");
        assert!(!parsed.host.is_empty());
        assert_ne!(parsed.port, 0);
        secrets.push(parsed.password);
    }
    Ok(secrets)
}

fn assert_isolated_database_name(name: &str) -> TestResult<()> {
    let suffix = name
        .strip_prefix("xfeat_test_")
        .ok_or_else(|| test_error("isolated database must use the xfeat_test_ prefix"))?;
    assert_eq!(suffix.len(), 32);
    assert!(is_lowercase_hex(suffix));
    Ok(())
}

fn assert_stack_network_name(name: &str) -> TestResult<()> {
    let token = name
        .strip_prefix(STACK_NETWORK_NAME_PREFIX)
        .ok_or_else(|| test_error("stack network must use the xfeat-stack-net- prefix"))?;
    assert_eq!(token.len(), 32);
    assert!(is_lowercase_hex(token));
    Ok(())
}

fn assert_kafka_s3_mapping(
    settings: &XtdbKafkaS3,
    kafka_config: &KafkaConfig,
    data_perimeter: &SeaweedFsPerimeter,
) -> TestResult<()> {
    assert_eq!(
        settings.kafka_bootstrap_servers,
        kafka_config.network_bootstrap_servers
    );
    assert_eq!(settings.kafka_bootstrap_servers, "kafka:9092");
    assert_eq!(settings.s3_endpoint, S3_NETWORK_ENDPOINT);
    assert_eq!(settings.s3_endpoint, "http://seaweedfs:8333");
    assert_eq!(settings.bucket, S3_BUCKET);
    assert_eq!(settings.bucket, "xfeat-xtdb");
    assert_eq!(settings.region, data_perimeter.region);
    assert_eq!(settings.region, "us-east-1");
    assert_eq!(settings.log_topic, "xtdb-log");
    assert_eq!(settings.replica_log_topic, "xtdb-log-replica");
    assert!(
        settings.access_key_id == data_perimeter.credentials.access_key_id,
        "Kafka/S3 access key identifier must come from the data perimeter"
    );
    assert!(
        settings.secret_access_key == data_perimeter.credentials.secret_access_key,
        "Kafka/S3 secret access key must come from the data perimeter"
    );
    Ok(())
}

fn assert_loopback_xtdb_config(config: &XtdbConfig) -> TestResult<()> {
    assert!(config.pgwire_endpoint.ip().is_loopback());
    assert!(config.health_endpoint.ip().is_loopback());
    assert_ne!(config.pgwire_port(), 0);
    assert_ne!(config.health_endpoint.port(), 0);
    assert_ne!(config.pgwire_port(), config.health_endpoint.port());
    Ok(())
}

fn assert_safe_debug(output: &str, secrets: &[&str]) -> TestResult<()> {
    for secret in secrets {
        assert!(!secret.is_empty(), "test secret must not be empty");
        assert!(
            !output.contains(secret),
            "debug output must not contain generated credentials"
        );
    }
    for forbidden in FORBIDDEN_DEBUG_MARKERS {
        assert!(
            !output.contains(forbidden),
            "debug output must not contain container internals or environment names"
        );
    }
    Ok(())
}

struct MountSnapshot {
    mount_type: String,
    destination: String,
    name: String,
}

struct ContainerSnapshot {
    id: String,
    name: String,
    service: String,
    instance: String,
    role: String,
    mode: String,
    networks: Vec<(String, Vec<String>)>,
    mounts: Vec<MountSnapshot>,
    environment: BTreeMap<String, String>,
}

fn inspect_container(container_id: &str) -> TestResult<ContainerSnapshot> {
    let metadata = docker_stdout(&[
        "inspect",
        "--format",
        "{{.Name}}|{{index .Config.Labels \"xfeat.test.service\"}}|{{index .Config.Labels \"xfeat.test.instance\"}}|{{with index .Config.Labels \"xfeat.test.role\"}}{{.}}{{end}}|{{with index .Config.Labels \"xfeat.test.mode\"}}{{.}}{{end}}",
        container_id,
    ])?;
    let mut fields = metadata.trim().split('|');
    let name_field = fields
        .next()
        .ok_or_else(|| test_error("docker inspect did not return a container name"))?;
    let service = fields
        .next()
        .ok_or_else(|| test_error("docker inspect did not return a service label"))?
        .to_owned();
    let instance = fields
        .next()
        .ok_or_else(|| test_error("docker inspect did not return an instance label"))?
        .to_owned();
    let role = fields
        .next()
        .ok_or_else(|| test_error("docker inspect did not return role label data"))?
        .to_owned();
    let mode = fields
        .next()
        .ok_or_else(|| test_error("docker inspect did not return mode label data"))?
        .to_owned();
    let name = name_field
        .strip_prefix('/')
        .ok_or_else(|| test_error("docker inspect returned an unexpected container name"))?
        .to_owned();

    let environment_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range .Config.Env}}{{.}};{{end}}",
        container_id,
    ])?;
    let mut environment = BTreeMap::new();
    for entry in environment_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        if let Some((key, value)) = entry.split_once('=') {
            environment.insert(key.to_owned(), value.to_owned());
        }
    }

    let networks_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $name, $network := .NetworkSettings.Networks}}{{$name}}#{{range $i, $alias := $network.Aliases}}{{if $i}},{{end}}{{$alias}}{{end}};{{end}}",
        container_id,
    ])?;
    let mut networks = Vec::new();
    for entry in networks_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let (network_name, aliases_text) = entry
            .split_once('#')
            .ok_or_else(|| test_error("docker inspect returned malformed network data"))?;
        let aliases = aliases_text
            .split(',')
            .map(str::trim)
            .filter(|alias| !alias.is_empty())
            .map(str::to_owned)
            .collect();
        networks.push((network_name.to_owned(), aliases));
    }

    let mounts_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range .Mounts}}{{.Type}}~{{.Destination}}~{{.Name}};{{end}}",
        container_id,
    ])?;
    let mut mounts = Vec::new();
    for entry in mounts_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let mut parts = entry.split('~');
        let mount_type = parts
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount data"))?;
        let destination = parts
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount destination"))?;
        let volume_name = parts
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount name"))?;
        mounts.push(MountSnapshot {
            mount_type: mount_type.to_owned(),
            destination: destination.to_owned(),
            name: volume_name.to_owned(),
        });
    }

    Ok(ContainerSnapshot {
        id: container_id.to_owned(),
        name,
        service,
        instance,
        role,
        mode,
        networks,
        mounts,
        environment,
    })
}

fn assert_container_identity(
    snapshot: &ContainerSnapshot,
    expected_service: &str,
    expected_name_prefix: &str,
    expected_role: Option<&str>,
    expected_mode: Option<&str>,
) -> TestResult<()> {
    assert!(!snapshot.id.is_empty());
    assert_eq!(snapshot.service, expected_service);
    assert_eq!(snapshot.instance.len(), 32);
    assert!(is_lowercase_hex(&snapshot.instance));
    assert_eq!(
        snapshot.name,
        format!("{expected_name_prefix}{}", snapshot.instance)
    );
    match expected_role {
        Some(role) => assert_eq!(snapshot.role, role),
        None => assert!(snapshot.role.is_empty()),
    }
    match expected_mode {
        Some(mode) => assert_eq!(snapshot.mode, mode),
        None => assert!(snapshot.mode.is_empty()),
    }
    Ok(())
}

fn assert_postgres_bridge(snapshot: &ContainerSnapshot) -> TestResult<()> {
    assert_eq!(
        snapshot.networks.len(),
        1,
        "PostgreSQL must attach only to the default bridge network"
    );
    let Some((network_name, aliases)) = snapshot.networks.first() else {
        return Err(test_error("PostgreSQL network must be present"));
    };
    assert_eq!(network_name, "bridge");
    assert!(
        !aliases.iter().any(|alias| alias == "postgres"),
        "PostgreSQL must not have a postgres network alias"
    );
    Ok(())
}

fn assert_on_stack_network(
    snapshot: &ContainerSnapshot,
    network_name: &str,
    required_aliases: &[&str],
) -> TestResult<()> {
    assert_eq!(
        snapshot.networks.len(),
        1,
        "container must attach only to the stack network"
    );
    let Some((attached_network, aliases)) = snapshot.networks.first() else {
        return Err(test_error("container network must be present"));
    };
    assert_eq!(attached_network, network_name);
    for required in required_aliases {
        assert!(
            aliases.iter().any(|alias| alias == required),
            "container must expose required network alias {required}"
        );
    }
    if required_aliases.is_empty() {
        for forbidden in ["seaweedfs", "s3worm", "kafka", "postgres"] {
            assert!(
                !aliases.iter().any(|alias| alias == forbidden),
                "XTDB node must not expose shared-stack or postgres aliases"
            );
        }
    }
    Ok(())
}

async fn connect_pgwire(
    configuration: &XtdbConfig,
) -> TestResult<(PgClient, tokio::task::JoinHandle<()>)> {
    let mut pg_config = tokio_postgres::Config::new();
    pg_config
        .host(configuration.pgwire_host().to_string())
        .port(configuration.pgwire_port())
        .user("xtdb")
        .dbname("xtdb")
        .application_name("xfeat-test-support-stacks");
    let (client, connection) = pg_config.connect(NoTls).await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((client, connection_task))
}

async fn query_xtdb_scalar(configuration: &XtdbConfig, sql: &str) -> TestResult<String> {
    let (client, connection_task) = connect_pgwire(configuration).await?;
    let messages = client.simple_query(sql).await?;
    drop(client);
    connection_task.abort();
    for message in messages {
        if let SimpleQueryMessage::Row(row) = message
            && let Some(value) = row.get(0)
        {
            return Ok(value.to_owned());
        }
    }
    Err(test_error(format!("query returned no row value: {sql}")))
}

async fn query_postgres_url(url: &str, sql: &str) -> TestResult<String> {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let row = client.query_one(sql, &[]).await?;
    let value: String = row.try_get(0)?;
    drop(client);
    connection_task.abort();
    Ok(value)
}

async fn assert_health(http: &HttpClient, configuration: &XtdbConfig) -> TestResult<()> {
    let response = http.get(configuration.url("/healthz/alive")).send().await?;
    assert_eq!(
        response.status().as_u16(),
        200,
        "XTDB liveness endpoint must return HTTP 200"
    );
    Ok(())
}

async fn assert_cleanup(
    snapshots: &[ContainerSnapshot],
    network_name: Option<&str>,
) -> TestResult<()> {
    for snapshot in snapshots {
        wait_until_absent(&format!("container {}", snapshot.name), || {
            Ok(!docker_inspect_succeeds(&["inspect", &snapshot.id])?)
        })
        .await?;
        let remaining_by_name = docker_stdout(&[
            "ps",
            "-a",
            "--filter",
            &format!("name=^/{}$", snapshot.name),
            "--format",
            "{{.ID}}",
        ])?;
        assert!(
            remaining_by_name.trim().is_empty(),
            "container name must be absent after stack drop"
        );
        let remaining_by_instance = docker_stdout(&[
            "ps",
            "-a",
            "--filter",
            &format!("label=xfeat.test.instance={}", snapshot.instance),
            "--format",
            "{{.ID}}",
        ])?;
        assert!(
            remaining_by_instance.trim().is_empty(),
            "no container may remain for the fixture instance label"
        );
        for mount in &snapshot.mounts {
            if mount.mount_type == "volume" {
                wait_until_absent(&format!("volume {}", mount.name), || {
                    Ok(!docker_inspect_succeeds(&[
                        "volume",
                        "inspect",
                        &mount.name,
                    ])?)
                })
                .await?;
            }
        }
    }
    if let Some(network_name) = network_name {
        wait_until_absent(&format!("network {network_name}"), || {
            Ok(!docker_inspect_succeeds(&[
                "network",
                "inspect",
                network_name,
            ])?)
        })
        .await?;
    }
    Ok(())
}

async fn wait_until_absent(
    description: &str,
    mut is_absent: impl FnMut() -> TestResult<bool>,
) -> TestResult<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if is_absent()? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(test_error(format!(
                "{description} was not removed within 15s"
            )));
        }
        tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_millis(100)).await;
    }
}

struct MarkerContainer {
    id: String,
    name: String,
    instance: String,
}

struct ChildMarker {
    network_name: String,
    containers: Vec<MarkerContainer>,
    anonymous_volumes: Vec<String>,
    named_volume: String,
}

fn assert_marker_resources_exist(marker: &ChildMarker) -> TestResult<()> {
    assert!(!marker.containers.is_empty());
    for container in &marker.containers {
        assert!(
            docker_inspect_succeeds(&["inspect", &container.id])?,
            "child container must exist before the cleanup trigger"
        );
    }
    assert!(
        docker_inspect_succeeds(&["network", "inspect", &marker.network_name])?,
        "stack network must exist before the cleanup trigger"
    );
    for volume in &marker.anonymous_volumes {
        assert!(
            docker_inspect_succeeds(&["volume", "inspect", volume])?,
            "anonymous volume must exist before the cleanup trigger"
        );
    }
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &marker.named_volume])?,
        "named volume must exist before the cleanup trigger"
    );
    Ok(())
}

async fn wait_marker_containers_and_anonymous_absent(
    marker: &ChildMarker,
    timeout: Duration,
) -> TestResult<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut all_absent = true;
        for container in &marker.containers {
            if docker_inspect_succeeds(&["inspect", &container.id])? {
                all_absent = false;
            }
        }
        for volume in &marker.anonymous_volumes {
            if docker_inspect_succeeds(&["volume", "inspect", volume])? {
                all_absent = false;
            }
        }
        if all_absent {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(test_error(
                "watchdog did not remove containers and anonymous volumes in time",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn assert_marker_clean(marker: &ChildMarker) -> TestResult<()> {
    for container in &marker.containers {
        wait_until_absent(&format!("child container {}", container.name), || {
            Ok(!docker_inspect_succeeds(&["inspect", &container.id])?)
        })
        .await?;
        let remaining_by_instance = docker_stdout(&[
            "ps",
            "-a",
            "--filter",
            &format!("label=xfeat.test.instance={}", container.instance),
            "--format",
            "{{.ID}}",
        ])?;
        assert!(
            remaining_by_instance.trim().is_empty(),
            "no child container may remain for the fixture instance label"
        );
    }
    for volume in &marker.anonymous_volumes {
        wait_until_absent(&format!("child anonymous volume {volume}"), || {
            Ok(!docker_inspect_succeeds(&["volume", "inspect", volume])?)
        })
        .await?;
    }
    wait_until_absent("child named volume", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &marker.named_volume,
        ])?)
    })
    .await?;
    wait_until_absent("child stack network", || {
        Ok(!docker_inspect_succeeds(&[
            "network",
            "inspect",
            &marker.network_name,
        ])?)
    })
    .await?;
    Ok(())
}

struct SpawnedChild {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    stderr_output: Arc<StdMutex<String>>,
    stdout_handle: Option<std::thread::JoinHandle<()>>,
    stderr_handle: Option<std::thread::JoinHandle<()>>,
    exited: bool,
}

impl SpawnedChild {
    fn spawn(role: &str) -> TestResult<Self> {
        let current_exe = std::env::current_exe().map_err(|error| {
            test_error(format!("failed to locate current test binary: {error}"))
        })?;
        let mut child = Command::new(current_exe)
            .args(["--exact", HELPER_TEST_NAME, "--nocapture"])
            .env(CHILD_ROLE_ENV, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                test_error(format!("failed to spawn cleanup child helper: {error}"))
            })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| test_error("child stdin pipe must be available"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| test_error("child stdout pipe must be available"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| test_error("child stderr pipe must be available"))?;
        let (sender, lines) = mpsc::channel();
        let stdout_handle = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr_output = Arc::new(StdMutex::new(String::new()));
        let stderr_buffer = Arc::clone(&stderr_output);
        let stderr_handle = std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut buffer) = stderr_buffer.lock() {
                    buffer.push_str(&line);
                    buffer.push('\n');
                }
            }
        });
        Ok(Self {
            child,
            stdin: Some(stdin),
            lines,
            stderr_output,
            stdout_handle: Some(stdout_handle),
            stderr_handle: Some(stderr_handle),
            exited: false,
        })
    }

    fn acknowledge(&mut self) -> TestResult<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(test_error(
                "child stdin pipe is not available for acknowledgement",
            ));
        };
        stdin.write_all(b"ack\n").map_err(|error| {
            test_error(format!("failed to write child acknowledgement: {error}"))
        })?;
        stdin.flush().map_err(|error| {
            test_error(format!("failed to flush child acknowledgement: {error}"))
        })?;
        Ok(())
    }

    fn close_stdin(&mut self) {
        drop(self.stdin.take());
    }

    fn wait_for_marker(&mut self, expected_role: &str) -> TestResult<ChildMarker> {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.exited = true;
                return Err(test_error("cleanup child did not print marker within 180s"));
            }
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    if let Some(index) = line.find(CHILD_READY_PREFIX) {
                        let rest = &line[index + CHILD_READY_PREFIX.len()..];
                        return parse_marker(rest, expected_role);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    self.exited = true;
                    return Err(test_error("cleanup child did not print marker within 180s"));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(test_error(format!(
                        "cleanup child exited before printing marker; stderr: {}",
                        self.stderr_output()
                    )));
                }
            }
        }
    }

    async fn wait(&mut self, timeout: Duration) -> TestResult<ExitStatus> {
        if self.exited {
            return Err(test_error("cleanup child has already exited"));
        }
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self
                .child
                .try_wait()
                .map_err(|error| test_error(format!("failed to poll cleanup child: {error}")))?
            {
                self.exited = true;
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.exited = true;
                return Err(test_error(format!(
                    "cleanup child did not exit within {}s",
                    timeout.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn finish_threads(&mut self) -> TestResult<()> {
        if let Some(handle) = self.stdout_handle.take() {
            handle
                .join()
                .map_err(|_| test_error("cleanup child stdout reader panicked"))?;
        }
        if let Some(handle) = self.stderr_handle.take() {
            handle
                .join()
                .map_err(|_| test_error("cleanup child stderr reader panicked"))?;
        }
        Ok(())
    }

    fn stderr_output(&self) -> String {
        match self.stderr_output.lock() {
            Ok(buffer) => buffer.clone(),
            Err(_) => String::new(),
        }
    }

    #[cfg(unix)]
    fn signal(&self, signal: &str) -> TestResult<()> {
        let pid = self.child.id().to_string();
        let status = Command::new("kill")
            .args([signal, &pid])
            .status()
            .map_err(|error| {
                test_error(format!("failed to invoke kill {signal} {pid}: {error}"))
            })?;
        assert!(status.success(), "kill {signal} {pid} failed");
        Ok(())
    }
}

impl Drop for SpawnedChild {
    fn drop(&mut self) {
        if !self.exited && matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn parse_marker(rest: &str, expected_role: &str) -> TestResult<ChildMarker> {
    let mut fields = BTreeMap::new();
    for entry in rest.split_whitespace() {
        let (key, value) = entry
            .split_once('=')
            .ok_or_else(|| test_error("child marker entry must be key=value"))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    let role = fields
        .get("role")
        .ok_or_else(|| test_error("child marker must include role"))?;
    assert_eq!(role, expected_role);

    let network_name = fields
        .get("network")
        .ok_or_else(|| test_error("child marker must include network"))?
        .clone();
    assert_stack_network_name(&network_name)?;
    let containers_text = fields
        .get("containers")
        .ok_or_else(|| test_error("child marker must include containers"))?;
    let mut containers = Vec::new();
    for entry in containers_text.split(',').filter(|entry| !entry.is_empty()) {
        let mut parts = entry.split('~');
        let id = parts
            .next()
            .ok_or_else(|| test_error("child marker container must include id"))?;
        let name = parts
            .next()
            .ok_or_else(|| test_error("child marker container must include name"))?;
        let instance = parts
            .next()
            .ok_or_else(|| test_error("child marker container must include instance"))?;
        if parts.next().is_some() {
            return Err(test_error("child marker container has extra fields"));
        }
        containers.push(MarkerContainer {
            id: id.to_owned(),
            name: name.to_owned(),
            instance: instance.to_owned(),
        });
    }
    assert_eq!(
        containers.len(),
        3,
        "child marker must list three containers"
    );
    let anonymous_text = fields
        .get("anonymous")
        .ok_or_else(|| test_error("child marker must include anonymous volumes"))?;
    let anonymous_volumes = anonymous_text
        .split(',')
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(
        !anonymous_volumes.is_empty(),
        "child marker must list anonymous volumes"
    );
    let named_volume = fields
        .get("named")
        .ok_or_else(|| test_error("child marker must include named volume"))?
        .clone();
    Ok(ChildMarker {
        network_name,
        containers,
        anonymous_volumes,
        named_volume,
    })
}

fn docker_network_attached_count(network_name: &str) -> TestResult<usize> {
    let count = docker_stdout(&[
        "network",
        "inspect",
        "--format",
        "{{len .Containers}}",
        network_name,
    ])?;
    count
        .trim()
        .parse::<usize>()
        .map_err(|error| test_error(format!("invalid network container count: {error}")))
}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn docker_output(arguments: &[&str]) -> TestResult<Output> {
    Command::new("docker")
        .args(arguments)
        .output()
        .map_err(|error| test_error(format!("failed to run docker command: {error}")))
}

fn docker_stdout(arguments: &[&str]) -> TestResult<String> {
    let output = docker_output(arguments)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(test_error(format!(
            "docker command failed: {}",
            stderr.trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| test_error(format!("docker output was not valid utf-8: {error}")))
}

fn docker_inspect_succeeds(arguments: &[&str]) -> TestResult<bool> {
    Ok(docker_output(arguments)?.status.success())
}
