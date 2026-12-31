use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Output};
use std::time::Duration;

use reqwest::Client as HttpClient;
use tokio_postgres::{Client as PgClient, NoTls, SimpleQueryMessage};
use xfeat_test_support::xtdb::{
    CONFIG_PATH, HEALTH_PORT, KAFKA_LOG_TOPIC, KAFKA_REPLICA_LOG_TOPIC, PGWIRE_PORT, S3_BUCKET,
    S3_NETWORK_ENDPOINT, SERVICE_LABEL_VALUE, XtdbConfig, XtdbFixture, XtdbLaunchOptions, XtdbMode,
    XtdbVolume,
};
use xfeat_test_support::{TestResult, test_error};

const DATA_DIRECTORY_PATH: &str = "/var/lib/xtdb";
const DATA_TMPFS_OPTIONS: &str = "rw,size=512m,mode=1777";
const NAMED_VOLUME_PREFIX: &str = "xfeat-xtdb-data-";
const CONTAINER_PREFIX: &str = "xfeat-xtdb-";
const NETWORK_PREFIX: &str = "xfeat-xtdb-net-";
const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,seaweedfs,kafka,s3worm";
const FORBIDDEN_ALIASES: [&str; 4] = ["xtdb", "seaweedfs", "kafka", "s3worm"];
const LOCAL_FORBIDDEN_ENVIRONMENT_NAMES: [&str; 7] = [
    "KAFKA_BOOTSTRAP_SERVERS",
    "XTDB_LOG_TOPIC",
    "XTDB_S3_ENDPOINT",
    "XTDB_S3_BUCKET",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "XTDB_SKIP_DBS",
];

#[test]
fn port_binding_parser_ignores_unbound_exposed_ports() -> TestResult<()> {
    let parsed =
        parse_port_bindings("3000/tcp#;5432/tcp#127.0.0.1~49152;8080/tcp#127.0.0.1~49153;")?;
    assert!(!parsed.contains_key("3000/tcp"));
    assert_eq!(
        parsed,
        BTreeMap::from([
            (
                "5432/tcp".to_owned(),
                vec![("127.0.0.1".to_owned(), "49152".to_owned())],
            ),
            (
                "8080/tcp".to_owned(),
                vec![("127.0.0.1".to_owned(), "49153".to_owned())],
            ),
        ])
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn xtdb_named_volume_is_removed_when_dropped_on_current_thread_runtime() -> TestResult<()> {
    let volume = XtdbVolume::create().await?;
    let volume_name = volume.name().to_owned();
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &volume_name])?,
        "created named volume must exist before drop"
    );
    drop(volume);
    wait_until_absent("named xtdb volume after current-thread drop", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &volume_name,
        ])?)
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xtdb_named_volume_is_removed_when_dropped_without_runtime() -> TestResult<()> {
    let volume = XtdbVolume::create().await?;
    let volume_name = volume.name().to_owned();
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &volume_name])?,
        "created named volume must exist before drop"
    );
    std::thread::spawn(move || {
        drop(volume);
    })
    .join()
    .map_err(|_| test_error("xtdb volume drop thread failed"))?;
    wait_until_absent("named xtdb volume after runtime-free drop", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &volume_name,
        ])?)
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xtdb_volume_run_shell_writes_reads_removes_and_cleans_up_helpers() -> TestResult<()> {
    let volume = XtdbVolume::create().await?;
    let volume_name = volume.name().to_owned();
    let other_volume = XtdbVolume::create().await?;
    let other_volume_name = other_volume.name().to_owned();

    let output = volume
        .run_shell(
            "printf 'shell-write\\n' > /var/lib/xtdb/shell-marker && cat /var/lib/xtdb/shell-marker",
        )
        .await?;
    assert_eq!(
        output, "shell-write",
        "run_shell must return trimmed stdout from the mounted volume"
    );
    assert_eq!(output, output.trim(), "run_shell output must be trimmed");
    assert_no_volume_shell_helpers(&volume_name)?;

    let read_back = volume.run_shell("cat /var/lib/xtdb/shell-marker").await?;
    assert_eq!(
        read_back, "shell-write",
        "files written by run_shell must persist in the named volume"
    );
    assert_no_volume_shell_helpers(&volume_name)?;

    let missing_in_other = other_volume
        .run_shell("test ! -e /var/lib/xtdb/shell-marker")
        .await?;
    assert!(
        missing_in_other.is_empty(),
        "a different named volume must not see the marker"
    );
    assert_no_volume_shell_helpers(&other_volume_name)?;

    let combined = volume
        .run_shell("printf 'stdout-line'; printf 'stderr-line' >&2")
        .await?;
    assert!(
        combined.contains("stdout-line") && combined.contains("stderr-line"),
        "run_shell must capture combined stdout and stderr: {combined:?}"
    );
    assert_no_volume_shell_helpers(&volume_name)?;

    volume
        .run_shell("rm /var/lib/xtdb/shell-marker && test ! -e /var/lib/xtdb/shell-marker")
        .await?;
    assert_no_volume_shell_helpers(&volume_name)?;
    volume
        .run_shell("test ! -e /var/lib/xtdb/shell-marker")
        .await?;

    let failure = volume
        .run_shell("printf 'failure-output\\n' >&2; exit 7")
        .await
        .err()
        .ok_or_else(|| test_error("failing run_shell script must return an error"))?;
    let failure_message = failure.to_string();
    assert!(
        failure_message.contains("exit code 7"),
        "run_shell failure must report the exit code: {failure_message}"
    );
    assert!(
        failure_message.contains("failure-output"),
        "run_shell failure must include captured output: {failure_message}"
    );
    assert_no_volume_shell_helpers(&volume_name)?;

    drop(volume);
    drop(other_volume);
    wait_until_absent("shell test named xtdb volume", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &volume_name,
        ])?)
    })
    .await?;
    wait_until_absent("second shell test named xtdb volume", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &other_volume_name,
        ])?)
    })
    .await?;
    Ok(())
}

fn assert_no_volume_shell_helpers(volume_name: &str) -> TestResult<()> {
    let remaining = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("label=xfeat.test.volume={volume_name}"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining.trim().is_empty(),
        "volume shell helper containers for {volume_name} must be removed after run_shell: {remaining}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xtdb_fixture_local_lifecycle_persistence_and_cleanup() -> TestResult<()> {
    assert_eq!(PGWIRE_PORT, 5432);
    assert_eq!(HEALTH_PORT, 8080);
    assert_eq!(S3_BUCKET, "xfeat-xtdb");
    assert_eq!(S3_NETWORK_ENDPOINT, "http://seaweedfs:8333");
    assert_eq!(KAFKA_LOG_TOPIC, "xtdb-log");
    assert_eq!(KAFKA_REPLICA_LOG_TOPIC, "xtdb-log-replica");
    assert_eq!(SERVICE_LABEL_VALUE, "xtdb");
    assert_eq!(CONFIG_PATH, "/tmp/xtdb-config.yaml");

    let empty_network_error = XtdbFixture::start_on_network("")
        .await
        .err()
        .ok_or_else(|| test_error("empty network name must be rejected"))?;
    assert!(
        empty_network_error
            .to_string()
            .contains("network name must not be empty"),
        "empty network rejection must explain the invalid input"
    );
    let missing_settings_error = XtdbFixture::start_with(XtdbLaunchOptions::new(XtdbMode::KafkaS3))
        .await
        .err()
        .ok_or_else(|| test_error("remote mode without Kafka/S3 settings must be rejected"))?;
    assert!(
        missing_settings_error
            .to_string()
            .contains("requires Kafka/S3 settings"),
        "remote settings rejection must explain the missing input"
    );

    let http = HttpClient::builder().no_proxy().build()?;
    let mut all_validated = Vec::new();

    // Owned network and anonymous data volume.
    let owned = XtdbFixture::start().await?;
    let owned_validated = validate_fixture(
        &owned,
        XtdbMode::Local,
        ExpectedDataMount::AnonymousVolume,
        &http,
    )
    .await?;
    let owned_token = owned_validated.instance_token.clone();
    assert_eq!(
        owned_validated.network_name,
        format!("{NETWORK_PREFIX}{owned_token}")
    );
    let owned_for_cleanup = owned_validated.clone();
    drop(owned);
    verify_owned_cleanup(&owned_for_cleanup).await?;
    all_validated.push(owned_for_cleanup);

    // Caller-owned external network is preserved on drop and removed by caller.
    let external_network_name = format!("xfeat-xtdb-caller-{owned_token}");
    let mut caller_network = CallerNetwork::create(external_network_name.clone())?;
    let external = XtdbFixture::start_on_network(caller_network.name()?).await?;
    let external_validated = validate_fixture(
        &external,
        XtdbMode::Local,
        ExpectedDataMount::AnonymousVolume,
        &http,
    )
    .await?;
    assert_eq!(
        external_validated.network_name, external_network_name,
        "fixture must report the caller-provided network name"
    );
    assert!(
        external_validated.instance_token != owned_token,
        "external fixture must use a distinct instance token"
    );
    let external_for_cleanup = external_validated.clone();
    drop(external);
    verify_container_cleanup(&external_for_cleanup).await?;
    assert_eq!(
        docker_network_attached_count(&external_network_name)?,
        0,
        "caller-owned network must have no attached containers after fixture drop"
    );
    assert!(
        docker_inspect_succeeds(&["network", "inspect", &external_network_name])?,
        "caller-owned network must remain after fixture drop"
    );
    caller_network.remove()?;
    assert!(
        !docker_inspect_succeeds(&["network", "inspect", &external_network_name])?,
        "caller-removed network must be absent"
    );
    all_validated.push(external_for_cleanup);

    // Named volume persistence, Arc handle sharing and late removal after last handle.
    let volume = XtdbVolume::create().await?;
    let volume_name = volume.name().to_owned();
    assert!(
        volume_name.starts_with(NAMED_VOLUME_PREFIX),
        "named volume must use the fixture prefix"
    );
    let volume_token = volume_name
        .strip_prefix(NAMED_VOLUME_PREFIX)
        .ok_or_else(|| test_error("named volume must embed a token"))?;
    assert_eq!(volume_token.len(), 32);
    assert!(
        is_lowercase_hex(volume_token),
        "named volume token must be lowercase hexadecimal"
    );
    let volume_debug = format!("{volume:?}");
    assert!(volume_debug.contains(&volume_name));
    for forbidden in ["ContainerAsync", "ContainerRequest", "GenericImage"] {
        assert!(!volume_debug.contains(forbidden));
    }
    let volume_clone = volume.clone();
    assert_eq!(volume_clone.name(), volume_name);
    drop(volume_clone);
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &volume_name])?,
        "dropping one handle clone must keep the named volume"
    );

    let first =
        XtdbFixture::start_with(XtdbLaunchOptions::local().with_volume(volume.clone())).await?;
    let first_validated = validate_fixture(
        &first,
        XtdbMode::Local,
        ExpectedDataMount::NamedVolume(&volume_name),
        &http,
    )
    .await?;
    assert_eq!(first.volume_name(), Some(volume_name.as_str()));
    execute_simple(
        &first_validated.config,
        "INSERT INTO xf147_persistence (_id, marker) VALUES (1, 'persisted')",
    )
    .await?;
    assert_eq!(
        query_scalar(
            &first_validated.config,
            "SELECT marker FROM xf147_persistence WHERE _id = 1"
        )
        .await?,
        "persisted",
        "inserted row must be readable before restart"
    );
    let first_for_cleanup = first_validated.clone();
    drop(first);
    verify_container_cleanup(&first_for_cleanup).await?;
    assert!(
        docker_inspect_succeeds(&["volume", "inspect", &volume_name])?,
        "named volume must remain while a caller handle is alive"
    );

    let second = XtdbFixture::start_with(XtdbLaunchOptions::local().with_volume(volume)).await?;
    let second_validated = validate_fixture(
        &second,
        XtdbMode::Local,
        ExpectedDataMount::NamedVolume(&volume_name),
        &http,
    )
    .await?;
    assert_eq!(second.volume_name(), Some(volume_name.as_str()));
    assert!(
        second_validated.instance_token != first_validated.instance_token,
        "restarted fixture must use a distinct instance token"
    );
    assert_eq!(
        query_scalar(
            &second_validated.config,
            "SELECT marker FROM xf147_persistence WHERE _id = 1"
        )
        .await?,
        "persisted",
        "row must persist across fixture restart with the same named volume"
    );
    let second_for_cleanup = second_validated.clone();
    drop(second);
    verify_container_cleanup(&second_for_cleanup).await?;
    wait_until_absent("named xtdb volume", || {
        Ok(!docker_inspect_succeeds(&[
            "volume",
            "inspect",
            &volume_name,
        ])?)
    })
    .await?;
    verify_owned_network_removed(&first_for_cleanup).await?;
    verify_owned_network_removed(&second_for_cleanup).await?;
    all_validated.push(first_for_cleanup);
    all_validated.push(second_for_cleanup);

    // Concurrent pair: distinct instances, networks, ports and volumes.
    let (concurrent_first, concurrent_second) =
        tokio::try_join!(XtdbFixture::start(), XtdbFixture::start())?;
    let first_validated = validate_fixture(
        &concurrent_first,
        XtdbMode::Local,
        ExpectedDataMount::AnonymousVolume,
        &http,
    )
    .await?;
    let second_validated = validate_fixture(
        &concurrent_second,
        XtdbMode::Local,
        ExpectedDataMount::AnonymousVolume,
        &http,
    )
    .await?;
    assert_concurrent_instances(&first_validated, &second_validated)?;

    let first_for_cleanup = first_validated.clone();
    drop(concurrent_first);
    verify_owned_cleanup(&first_for_cleanup).await?;
    assert_eq!(
        docker_network_attached_count(&second_validated.network_name)?,
        1,
        "dropping the first fixture must not detach the second fixture"
    );
    assert_eq!(
        query_scalar(&second_validated.config, "SELECT 1").await?,
        "1",
        "second fixture must remain queryable after the first drops"
    );
    assert_health(&http, &second_validated.config).await?;
    let second_for_cleanup = second_validated.clone();
    drop(concurrent_second);
    verify_owned_cleanup(&second_for_cleanup).await?;
    all_validated.push(first_for_cleanup);
    all_validated.push(second_for_cleanup);

    verify_no_leftovers(&all_validated)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xtdb_fixture_tmpfs_data_replaces_volume_and_cleans_up() -> TestResult<()> {
    let http = HttpClient::builder().no_proxy().build()?;
    let fixture = XtdbFixture::start_with(XtdbLaunchOptions::local().with_tmpfs_data()).await?;
    let validated =
        validate_fixture(&fixture, XtdbMode::Local, ExpectedDataMount::Tmpfs, &http).await?;
    assert!(
        validated.anonymous_volume_names.is_empty(),
        "tmpfs data directory must not create an anonymous volume"
    );
    execute_simple(
        &validated.config,
        "INSERT INTO xf147_tmpfs (_id, marker) VALUES (1, 'tmpfs')",
    )
    .await?;
    assert_eq!(
        query_scalar(
            &validated.config,
            "SELECT marker FROM xf147_tmpfs WHERE _id = 1"
        )
        .await?,
        "tmpfs",
        "tmpfs-backed node must accept and return data"
    );
    let for_cleanup = validated.clone();
    drop(fixture);
    verify_owned_cleanup(&for_cleanup).await?;
    verify_no_leftovers(std::slice::from_ref(&for_cleanup))?;
    Ok(())
}

#[derive(Clone, Copy)]
enum ExpectedDataMount<'a> {
    AnonymousVolume,
    NamedVolume(&'a str),
    Tmpfs,
}

#[derive(Clone)]
struct ValidatedFixture {
    container_id: String,
    container_name: String,
    instance_token: String,
    network_name: String,
    config: XtdbConfig,
    anonymous_volume_names: Vec<String>,
}

async fn validate_fixture(
    fixture: &XtdbFixture,
    expected_mode: XtdbMode,
    expected_mount: ExpectedDataMount<'_>,
    http: &HttpClient,
) -> TestResult<ValidatedFixture> {
    let container_id = fixture.container_id().to_owned();
    assert!(!container_id.is_empty(), "container id must be available");
    let network_name = fixture.network_name().to_owned();
    assert!(!network_name.is_empty(), "network name must be available");
    assert_eq!(fixture.mode(), expected_mode);

    let configuration = fixture.config().clone();
    let pgwire_endpoint = configuration.pgwire_endpoint;
    let health_endpoint = configuration.health_endpoint;
    assert!(
        pgwire_endpoint.ip().is_loopback(),
        "pgwire endpoint must use loopback"
    );
    assert!(
        health_endpoint.ip().is_loopback(),
        "health endpoint must use loopback"
    );
    assert_eq!(pgwire_endpoint.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(health_endpoint.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(
        pgwire_endpoint.port() != 0,
        "pgwire host port must be dynamically assigned"
    );
    assert!(
        health_endpoint.port() != 0,
        "health host port must be dynamically assigned"
    );
    assert!(
        pgwire_endpoint.port() != health_endpoint.port(),
        "pgwire and health host ports must be distinct"
    );
    assert_eq!(configuration.pgwire_port(), pgwire_endpoint.port());
    assert_eq!(configuration.pgwire_host(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        configuration.health_url(),
        format!("http://127.0.0.1:{}", health_endpoint.port())
    );
    assert_eq!(
        configuration.url("/healthz/alive"),
        format!("http://127.0.0.1:{}/healthz/alive", health_endpoint.port())
    );
    assert_eq!(
        configuration.metrics_url(),
        format!("http://127.0.0.1:{}/metrics", health_endpoint.port())
    );

    match expected_mount {
        ExpectedDataMount::NamedVolume(name) => assert_eq!(fixture.volume_name(), Some(name)),
        ExpectedDataMount::AnonymousVolume | ExpectedDataMount::Tmpfs => {
            assert_eq!(fixture.volume_name(), None);
        }
    }

    let fixture_debug = format!("{fixture:?}");
    let config_debug = format!("{configuration:?}");
    assert!(fixture_debug.contains(&container_id));
    assert!(fixture_debug.contains(&network_name));
    assert!(config_debug.contains(&pgwire_endpoint.to_string()));
    assert!(config_debug.contains(&health_endpoint.to_string()));
    for output in [&fixture_debug, &config_debug] {
        for forbidden in [
            "ContainerAsync",
            "ContainerRequest",
            "GenericImage",
            "KAFKA_BOOTSTRAP_SERVERS",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !output.contains(forbidden),
                "debug output must not contain container internals or environment names"
            );
        }
    }

    let inspection = inspect_container(&container_id)?;
    assert_eq!(inspection.service_label, "xtdb");
    assert_eq!(inspection.instance_label.len(), 32);
    assert!(
        is_lowercase_hex(&inspection.instance_label),
        "instance token must be lowercase hexadecimal"
    );
    let instance_token = inspection.instance_label.clone();
    assert_eq!(
        inspection.name,
        format!("{CONTAINER_PREFIX}{instance_token}"),
        "container name must embed the instance token"
    );
    assert_eq!(inspection.mode_label, expected_mode.label());
    verify_environment(&inspection, expected_mode)?;

    assert_eq!(
        inspection.networks.len(),
        1,
        "container must attach only to the configured network"
    );
    let Some((attached_network, aliases)) = inspection.networks.first() else {
        return Err(test_error("container network must be present"));
    };
    assert_eq!(attached_network, &network_name);
    for alias in aliases {
        assert!(
            !FORBIDDEN_ALIASES.contains(&alias.as_str()),
            "container must not add shared-stack or xtdb network aliases"
        );
    }
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        1,
        "fixture network must have exactly one attached container"
    );

    verify_ports(&inspection, &configuration)?;
    let anonymous_volume_names = verify_mounts(&inspection, expected_mount)?;

    let logs = fixture.logs().await?;
    assert_eq!(logs, logs.trim(), "fixture logs must be trimmed");
    assert!(
        logs.contains("Node started"),
        "combined fixture logs must contain the node startup message"
    );
    assert_eq!(
        query_scalar(&configuration, "SELECT 1").await?,
        "1",
        "pgwire simple query must return 1"
    );
    assert_health(http, &configuration).await?;

    Ok(ValidatedFixture {
        container_id,
        container_name: inspection.name,
        instance_token,
        network_name,
        config: configuration,
        anonymous_volume_names,
    })
}

fn verify_environment(inspection: &ContainerInspection, expected_mode: XtdbMode) -> TestResult<()> {
    let mut environment = BTreeMap::new();
    for entry in &inspection.environment {
        if let Some((name, value)) = entry.split_once('=') {
            environment.insert(name.to_owned(), value.to_owned());
        }
    }
    assert_eq!(
        environment.get("NO_PROXY").map(String::as_str),
        Some(NO_PROXY_VALUE)
    );
    assert_eq!(
        environment.get("no_proxy").map(String::as_str),
        Some(NO_PROXY_VALUE)
    );
    if expected_mode == XtdbMode::Local {
        for forbidden in LOCAL_FORBIDDEN_ENVIRONMENT_NAMES {
            assert!(
                !environment.contains_key(forbidden),
                "local mode must not receive remote or skip environment entries"
            );
        }
    }
    Ok(())
}

fn verify_ports(inspection: &ContainerInspection, configuration: &XtdbConfig) -> TestResult<()> {
    let exposed_ports: BTreeSet<&str> = inspection
        .exposed_ports
        .iter()
        .map(String::as_str)
        .collect();
    assert!(
        exposed_ports.contains("5432/tcp") && exposed_ports.contains("8080/tcp"),
        "pgwire and health ports must be exposed"
    );
    assert_eq!(
        inspection.port_bindings.len(),
        2,
        "only pgwire and health ports may be published"
    );
    let keys: BTreeSet<&str> = inspection
        .port_bindings
        .keys()
        .map(String::as_str)
        .collect();
    let expected_keys: BTreeSet<&str> = BTreeSet::from(["5432/tcp", "8080/tcp"]);
    assert_eq!(keys, expected_keys, "published port keys must match");
    assert!(
        !inspection.port_bindings.contains_key("3000/tcp"),
        "Flight SQL port must not have host bindings"
    );
    assert!(
        inspection
            .port_bindings
            .values()
            .all(|bindings| !bindings.is_empty()),
        "published ports must have at least one host binding"
    );

    for (port_key, expected_host_port) in [
        ("5432/tcp", configuration.pgwire_endpoint.port()),
        ("8080/tcp", configuration.health_endpoint.port()),
    ] {
        let bindings = inspection
            .port_bindings
            .get(port_key)
            .ok_or_else(|| test_error(format!("missing port binding {port_key}")))?;
        assert_eq!(bindings.len(), 1, "port must have one host binding");
        let Some((host_ip, host_port)) = bindings.first() else {
            return Err(test_error("port binding entry must exist"));
        };
        assert_eq!(
            host_ip, "127.0.0.1",
            "published port must bind to the loopback address"
        );
        let parsed_ip = host_ip.parse::<IpAddr>().map_err(|error| {
            test_error(format!(
                "docker inspect returned an invalid host ip: {error}"
            ))
        })?;
        assert!(
            parsed_ip.is_loopback(),
            "published port must bind to loopback"
        );
        let mapped_port = host_port.parse::<u16>().map_err(|error| {
            test_error(format!(
                "docker inspect returned an invalid host port: {error}"
            ))
        })?;
        assert_ne!(mapped_port, 0, "host port must be dynamically assigned");
        assert_eq!(
            mapped_port, expected_host_port,
            "published host port must match the typed config endpoint"
        );
    }
    Ok(())
}

fn verify_mounts(
    inspection: &ContainerInspection,
    expected_mount: ExpectedDataMount<'_>,
) -> TestResult<Vec<String>> {
    let data_mounts: Vec<&MountInfo> = inspection
        .mounts
        .iter()
        .filter(|mount| mount.destination == DATA_DIRECTORY_PATH)
        .collect();
    if matches!(expected_mount, ExpectedDataMount::Tmpfs) {
        assert!(
            data_mounts.is_empty(),
            "tmpfs data directory must not add a volume mount"
        );
        assert_eq!(
            inspection.tmpfs.len(),
            1,
            "tmpfs data directory must be the only tmpfs configuration"
        );
        assert_eq!(
            inspection
                .tmpfs
                .get(DATA_DIRECTORY_PATH)
                .map(String::as_str),
            Some(DATA_TMPFS_OPTIONS),
            "tmpfs data directory must use the bounded writable options"
        );
        return Ok(Vec::new());
    }
    let expected_named_volume = match expected_mount {
        ExpectedDataMount::NamedVolume(name) => Some(name),
        ExpectedDataMount::AnonymousVolume => None,
        ExpectedDataMount::Tmpfs => {
            return Err(test_error(
                "tmpfs data directory must not use a volume mount",
            ));
        }
    };
    assert_eq!(
        data_mounts.len(),
        1,
        "container must have exactly one /var/lib/xtdb mount"
    );
    let Some(mount) = data_mounts.first() else {
        return Err(test_error("data directory mount must be present"));
    };
    assert_eq!(mount.mount_type, "volume");
    assert!(
        !inspection.tmpfs.contains_key(DATA_DIRECTORY_PATH),
        "volume-backed data directory must not configure tmpfs"
    );
    match expected_named_volume {
        Some(expected_name) => {
            assert_eq!(
                mount.name, expected_name,
                "named volume must be mounted at the data directory"
            );
            Ok(Vec::new())
        }
        None => {
            assert!(
                is_lowercase_hex(&mount.name),
                "anonymous data volume must use a generated hexadecimal name"
            );
            Ok(vec![mount.name.clone()])
        }
    }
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

async fn connect_pgwire(
    configuration: &XtdbConfig,
) -> TestResult<(PgClient, tokio::task::JoinHandle<()>)> {
    let mut pg_config = tokio_postgres::Config::new();
    pg_config
        .host(configuration.pgwire_host().to_string())
        .port(configuration.pgwire_port())
        .user("xtdb")
        .dbname("xtdb")
        .application_name("xfeat-test-support-xtdb");
    let (client, connection) = pg_config.connect(NoTls).await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((client, connection_task))
}

async fn query_scalar(configuration: &XtdbConfig, sql: &str) -> TestResult<String> {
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

async fn execute_simple(configuration: &XtdbConfig, sql: &str) -> TestResult<()> {
    let (client, connection_task) = connect_pgwire(configuration).await?;
    client.simple_query(sql).await?;
    drop(client);
    connection_task.abort();
    Ok(())
}

async fn verify_owned_cleanup(validated: &ValidatedFixture) -> TestResult<()> {
    verify_container_cleanup(validated).await?;
    verify_owned_network_removed(validated).await
}

async fn verify_owned_network_removed(validated: &ValidatedFixture) -> TestResult<()> {
    wait_until_absent("owned xtdb network", || {
        Ok(!docker_inspect_succeeds(&[
            "network",
            "inspect",
            &validated.network_name,
        ])?)
    })
    .await
}

async fn verify_container_cleanup(validated: &ValidatedFixture) -> TestResult<()> {
    wait_until_absent("xtdb container", || {
        Ok(!docker_inspect_succeeds(&[
            "inspect",
            &validated.container_id,
        ])?)
    })
    .await?;
    let remaining_by_id = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("id={}", validated.container_id),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_id.trim().is_empty(),
        "container id must be absent after fixture drop"
    );
    let remaining_by_name = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("name=^/{}$", validated.container_name),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_name.trim().is_empty(),
        "container name must be absent after fixture drop"
    );
    let remaining_by_instance = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("label=xfeat.test.instance={}", validated.instance_token),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_instance.trim().is_empty(),
        "no container may remain for the fixture instance label"
    );
    let service_containers = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        "label=xfeat.test.service=xtdb",
        "--format",
        "{{.ID}}|{{.Names}}",
    ])?;
    for line in collect_lines(&service_containers) {
        assert!(
            !line.contains(&validated.container_id)
                && !line.contains(&validated.container_name)
                && !line.contains(&validated.instance_token),
            "fixture container must not remain in service label results"
        );
    }
    for volume_name in &validated.anonymous_volume_names {
        wait_until_absent("anonymous xtdb volume", || {
            Ok(!docker_inspect_succeeds(&[
                "volume",
                "inspect",
                volume_name,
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if is_absent()? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(test_error(format!(
                "{description} was not removed within 10s"
            )));
        }
        tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_millis(100)).await;
    }
}

fn assert_concurrent_instances(
    first: &ValidatedFixture,
    second: &ValidatedFixture,
) -> TestResult<()> {
    assert_ne!(
        first.container_id, second.container_id,
        "concurrent container ids must be distinct"
    );
    assert_ne!(
        first.container_name, second.container_name,
        "concurrent container names must be distinct"
    );
    assert_ne!(
        first.instance_token, second.instance_token,
        "concurrent fixture instance tokens must be distinct"
    );
    assert_ne!(
        first.network_name, second.network_name,
        "concurrent fixture networks must be distinct"
    );
    assert_eq!(
        first.network_name,
        format!("{NETWORK_PREFIX}{}", first.instance_token)
    );
    assert_eq!(
        second.network_name,
        format!("{NETWORK_PREFIX}{}", second.instance_token)
    );
    let ports = [
        first.config.pgwire_endpoint.port(),
        first.config.health_endpoint.port(),
        second.config.pgwire_endpoint.port(),
        second.config.health_endpoint.port(),
    ];
    let distinct: BTreeSet<u16> = ports.into_iter().collect();
    assert_eq!(
        distinct.len(),
        4,
        "concurrent fixtures must receive four distinct host ports"
    );
    for first_volume in &first.anonymous_volume_names {
        assert!(
            !second.anonymous_volume_names.contains(first_volume),
            "concurrent fixtures must not share anonymous volumes"
        );
    }
    Ok(())
}

fn verify_no_leftovers(validated_fixtures: &[ValidatedFixture]) -> TestResult<()> {
    for validated in validated_fixtures {
        let remaining_by_instance = docker_stdout(&[
            "ps",
            "-a",
            "--filter",
            &format!("label=xfeat.test.instance={}", validated.instance_token),
            "--format",
            "{{.ID}}",
        ])?;
        assert!(
            remaining_by_instance.trim().is_empty(),
            "final instance label filter must be empty"
        );
        assert!(
            !docker_inspect_succeeds(&["network", "inspect", &validated.network_name,])?,
            "final owned network must be absent"
        );
        for volume_name in &validated.anonymous_volume_names {
            assert!(
                !docker_inspect_succeeds(&["volume", "inspect", volume_name])?,
                "final anonymous volume must be absent"
            );
        }
    }
    let service_containers = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        "label=xfeat.test.service=xtdb",
        "--format",
        "{{.ID}}|{{.Names}}",
    ])?;
    for line in collect_lines(&service_containers) {
        for validated in validated_fixtures {
            assert!(
                !line.contains(&validated.container_id)
                    && !line.contains(&validated.container_name)
                    && !line.contains(&validated.instance_token),
                "final service label filter must not contain fixture resources"
            );
        }
    }
    Ok(())
}

struct CallerNetwork {
    name: Option<String>,
}

impl CallerNetwork {
    fn create(name: String) -> TestResult<Self> {
        docker_stdout(&["network", "create", &name])?;
        Ok(Self { name: Some(name) })
    }

    fn name(&self) -> TestResult<&str> {
        self.name
            .as_deref()
            .ok_or_else(|| test_error("caller network is already removed"))
    }

    fn remove(&mut self) -> TestResult<()> {
        let Some(name) = self.name.take() else {
            return Ok(());
        };
        docker_stdout(&["network", "rm", &name])?;
        Ok(())
    }
}

impl Drop for CallerNetwork {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = Command::new("docker")
                .args(["network", "rm", &name])
                .output();
        }
    }
}

struct MountInfo {
    mount_type: String,
    destination: String,
    name: String,
}

struct ContainerInspection {
    name: String,
    service_label: String,
    instance_label: String,
    mode_label: String,
    environment: Vec<String>,
    networks: Vec<(String, Vec<String>)>,
    port_bindings: BTreeMap<String, Vec<(String, String)>>,
    exposed_ports: Vec<String>,
    mounts: Vec<MountInfo>,
    tmpfs: BTreeMap<String, String>,
}

fn parse_port_bindings(
    port_bindings_text: &str,
) -> TestResult<BTreeMap<String, Vec<(String, String)>>> {
    let mut port_bindings = BTreeMap::new();
    for entry in port_bindings_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let (port_key, bindings_text) = entry
            .split_once('#')
            .ok_or_else(|| test_error("docker inspect returned malformed port data"))?;
        let mut bindings = Vec::new();
        for binding_text in bindings_text
            .split(',')
            .map(str::trim)
            .filter(|binding| !binding.is_empty())
        {
            let (host_ip, host_port) = binding_text
                .split_once('~')
                .ok_or_else(|| test_error("docker inspect returned malformed port binding"))?;
            bindings.push((host_ip.to_owned(), host_port.to_owned()));
        }
        if !bindings.is_empty() {
            port_bindings.insert(port_key.to_owned(), bindings);
        }
    }
    Ok(port_bindings)
}

fn inspect_container(container_id: &str) -> TestResult<ContainerInspection> {
    let metadata = docker_stdout(&[
        "inspect",
        "--format",
        "{{.Name}}|{{index .Config.Labels \"xfeat.test.service\"}}|{{index .Config.Labels \"xfeat.test.instance\"}}|{{index .Config.Labels \"xfeat.test.mode\"}}",
        container_id,
    ])?;
    let metadata = metadata.trim();
    let (name_field, remainder) = metadata
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container metadata"))?;
    let (service_label, remainder) = remainder
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container service label"))?;
    let (instance_label, mode_label) = remainder
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container instance label"))?;
    let name = name_field
        .strip_prefix('/')
        .ok_or_else(|| test_error("docker inspect returned an unexpected container name"))?
        .to_owned();

    let environment = docker_stdout(&[
        "inspect",
        "--format",
        "{{range .Config.Env}}{{.}};{{end}}",
        container_id,
    ])?
    .trim()
    .split(';')
    .filter(|entry| !entry.is_empty())
    .map(str::to_owned)
    .collect();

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

    let port_bindings_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $port, $bindings := .NetworkSettings.Ports}}{{$port}}#{{range $i, $binding := $bindings}}{{if $i}},{{end}}{{$binding.HostIp}}~{{$binding.HostPort}}{{end}};{{end}}",
        container_id,
    ])?;
    let port_bindings = parse_port_bindings(&port_bindings_text)?;

    let exposed_ports = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $port, $_ := .Config.ExposedPorts}}{{$port}};{{end}}",
        container_id,
    ])?
    .trim()
    .split(';')
    .filter(|entry| !entry.is_empty())
    .map(str::to_owned)
    .collect();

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
        let mut fields = entry.split('~');
        let mount_type = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount data"))?;
        let destination = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount destination"))?;
        let name = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount name"))?;
        mounts.push(MountInfo {
            mount_type: mount_type.to_owned(),
            destination: destination.to_owned(),
            name: name.to_owned(),
        });
    }

    let tmpfs_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $path, $options := .HostConfig.Tmpfs}}{{$path}}~{{$options}};{{end}}",
        container_id,
    ])?;
    let mut tmpfs = BTreeMap::new();
    for entry in tmpfs_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let (path, options) = entry
            .split_once('~')
            .ok_or_else(|| test_error("docker inspect returned malformed tmpfs data"))?;
        tmpfs.insert(path.to_owned(), options.to_owned());
    }

    Ok(ContainerInspection {
        name,
        service_label: service_label.to_owned(),
        instance_label: instance_label.to_owned(),
        mode_label: mode_label.to_owned(),
        environment,
        networks,
        port_bindings,
        exposed_ports,
        mounts,
        tmpfs,
    })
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

fn collect_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
