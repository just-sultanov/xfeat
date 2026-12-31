use std::net::IpAddr;
use std::process::{Command, Output};

use xfeat_test_support::kafka::{
    KAFKA_PORT, KafkaFixture, NETWORK_ALIAS, NETWORK_BOOTSTRAP_SERVERS,
};
use xfeat_test_support::{TestResult, test_error};

const EXPECTED_KRAFT_ENVIRONMENT: [(&str, &str); 13] = [
    ("KAFKA_NODE_ID", "1"),
    ("KAFKA_PROCESS_ROLES", "broker,controller"),
    ("KAFKA_LISTENERS", "PLAINTEXT://:9092,CONTROLLER://:9093"),
    ("KAFKA_ADVERTISED_LISTENERS", "PLAINTEXT://kafka:9092"),
    ("KAFKA_CONTROLLER_LISTENER_NAMES", "CONTROLLER"),
    (
        "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP",
        "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
    ),
    ("KAFKA_CONTROLLER_QUORUM_VOTERS", "1@kafka:9093"),
    ("KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR", "1"),
    ("KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR", "1"),
    ("KAFKA_TRANSACTION_STATE_LOG_MIN_ISR", "1"),
    ("KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS", "0"),
    ("KAFKA_NUM_PARTITIONS", "1"),
    ("KAFKA_LOG_DIRS", "/var/lib/kafka/data"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kafka_fixture_provides_broker_metadata_and_cleans_up() -> TestResult<()> {
    assert_eq!(NETWORK_ALIAS, "kafka");
    assert_eq!(KAFKA_PORT, 9092);
    assert_eq!(NETWORK_BOOTSTRAP_SERVERS, "kafka:9092");

    let empty_network_error = KafkaFixture::start_on_network("")
        .await
        .err()
        .ok_or_else(|| test_error("empty network name must be rejected"))?;
    assert!(
        empty_network_error
            .to_string()
            .contains("network name must not be empty"),
        "empty network rejection must explain the invalid input"
    );

    // Owned network: full fixture contract, alias reachability and cleanup.
    let owned = KafkaFixture::start().await?;
    let owned_validated = validate_fixture(&owned).await?;
    let owned_token = owned_validated.instance_token.clone();
    assert_eq!(
        owned_validated.network_name,
        format!("xfeat-kafka-net-{owned_token}"),
        "owned fixture network must embed the instance token"
    );
    drop(owned);
    verify_validated_cleanup(&owned_validated)?;

    // Caller-owned external network: preserved on drop, caller removes it.
    let external_network_name = format!("xfeat-kafka-caller-{owned_token}");
    let mut caller_network = CallerNetwork::create(external_network_name.clone())?;
    let external = KafkaFixture::start_on_network(caller_network.name()?).await?;
    let external_validated = validate_fixture(&external).await?;
    assert_eq!(
        external_validated.network_name, external_network_name,
        "fixture must report the caller-provided network name"
    );
    assert!(
        external_validated.instance_token != owned_token,
        "external fixture must use a distinct instance token"
    );
    drop(external);
    verify_container_cleanup(&external_validated)?;
    assert_eq!(
        docker_network_attached_count(&external_network_name)?,
        0,
        "caller-owned network must remain attached to no containers"
    );
    caller_network.remove()?;
    verify_network_absent(&external_network_name)?;

    // Concurrent fixtures: unique instances, ports, networks and volumes.
    let (first, second) = tokio::try_join!(KafkaFixture::start(), KafkaFixture::start())?;
    let first_validated = validate_fixture(&first).await?;
    let second_validated = validate_fixture(&second).await?;
    assert_concurrent_instances(&first_validated, &second_validated)?;

    drop(first);
    verify_validated_cleanup(&first_validated)?;
    assert_eq!(
        docker_network_attached_count(&second_validated.network_name)?,
        1,
        "dropping the first fixture must not detach the second fixture"
    );
    let second_metadata = second.broker_api_versions().await?;
    assert!(
        second_metadata.contains("Produce") && second_metadata.contains("Fetch"),
        "second concurrent fixture must keep serving broker metadata after the first drop"
    );
    drop(second);
    verify_validated_cleanup(&second_validated)?;

    Ok(())
}

struct ValidatedFixture {
    container_id: String,
    container_name: String,
    instance_token: String,
    network_name: String,
    host_bootstrap_servers: String,
    host_port: u16,
    volume_names: Vec<String>,
}

async fn validate_fixture(fixture: &KafkaFixture) -> TestResult<ValidatedFixture> {
    let container_id = fixture.container_id().to_owned();
    assert!(!container_id.is_empty(), "container id must be available");
    let network_name = fixture.network_name().to_owned();
    assert!(!network_name.is_empty(), "network name must be available");

    let configuration = fixture.config().clone();
    assert_eq!(
        fixture.config(),
        &configuration,
        "configuration must be retrievable"
    );
    assert_eq!(
        configuration.host_bootstrap_servers.as_str(),
        fixture.host_bootstrap_servers(),
        "host bootstrap accessor must match configuration"
    );
    assert_eq!(
        configuration.network_bootstrap_servers.as_str(),
        fixture.network_bootstrap_servers(),
        "network bootstrap accessor must match configuration"
    );
    assert_eq!(
        fixture.network_bootstrap_servers(),
        NETWORK_BOOTSTRAP_SERVERS,
        "network bootstrap must equal the canonical shared-network address"
    );

    let (host_address, host_port) = parse_host_bootstrap(fixture.host_bootstrap_servers())?;
    assert!(
        host_address.is_loopback(),
        "host bootstrap address must use a loopback host"
    );
    assert_eq!(
        host_address.to_string(),
        "127.0.0.1",
        "host bootstrap host must be the IPv4 loopback address"
    );
    assert!(
        host_port != 0,
        "host bootstrap port must be dynamically assigned"
    );

    verify_debug_output(fixture, &container_id, &network_name)?;

    let inspection = inspect_container(&container_id)?;
    assert_eq!(inspection.service_label, "kafka");
    assert_eq!(
        inspection.instance_label.len(),
        32,
        "instance token must be 32 lowercase hex characters"
    );
    assert!(
        is_lowercase_hex(&inspection.instance_label),
        "instance token must be lowercase hexadecimal"
    );
    let instance_token = inspection.instance_label.clone();
    assert_eq!(
        inspection.name,
        format!("xfeat-kafka-{instance_token}"),
        "container name must embed the instance token"
    );

    verify_environment(&inspection)?;

    assert_eq!(
        inspection.networks.len(),
        1,
        "container must attach only to the fixture network"
    );
    let Some((attached_network, aliases)) = inspection.networks.first() else {
        return Err(test_error("container network must be present"));
    };
    assert_eq!(
        attached_network, &network_name,
        "container must attach to the fixture network"
    );
    assert!(
        aliases.iter().any(|alias| alias == NETWORK_ALIAS),
        "container must expose the kafka network alias"
    );
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        1,
        "fixture network must have exactly one attached container"
    );

    assert_eq!(
        inspection.exposed_ports,
        vec!["9092/tcp".to_owned()],
        "only the broker port may be exposed"
    );
    assert_eq!(
        inspection.port_bindings.len(),
        1,
        "only the broker port may be published"
    );
    let Some((port_key, bindings)) = inspection.port_bindings.first() else {
        return Err(test_error("broker port binding must be present"));
    };
    assert_eq!(
        port_key, "9092/tcp",
        "published port must be the broker port"
    );
    assert_eq!(bindings.len(), 1, "broker port must have one host binding");
    let Some((host_ip, host_port_text)) = bindings.first() else {
        return Err(test_error("broker port binding entry must exist"));
    };
    assert_eq!(
        host_ip, "127.0.0.1",
        "broker port must bind to the loopback address"
    );
    let host_ip_parsed = host_ip.parse::<IpAddr>().map_err(|error| {
        test_error(format!(
            "docker inspect returned an invalid host ip: {error}"
        ))
    })?;
    assert!(
        host_ip_parsed.is_loopback(),
        "published broker port must bind to loopback"
    );
    let mapped_port = host_port_text.parse::<u16>().map_err(|error| {
        test_error(format!(
            "docker inspect returned an invalid host port: {error}"
        ))
    })?;
    assert_eq!(
        mapped_port, host_port,
        "published host port must match the host bootstrap port"
    );

    assert!(
        inspection.data_volume_present,
        "container must mount an anonymous /var/lib/kafka/data volume"
    );
    assert!(
        inspection.data_volume_anonymous,
        "the /var/lib/kafka/data volume must be anonymous"
    );
    assert!(
        !inspection.volume_names.is_empty(),
        "container must report its anonymous volume names"
    );

    verify_alias_reachability(&container_id)?;
    let metadata = fixture.broker_api_versions().await?;
    assert_eq!(
        metadata,
        metadata.trim(),
        "broker API versions output must be trimmed"
    );
    assert!(
        !metadata.is_empty(),
        "broker API versions output must not be empty"
    );
    assert!(
        metadata.contains("Produce") && metadata.contains("Fetch"),
        "broker API versions output must include broker API metadata"
    );
    assert!(
        metadata.contains("9092"),
        "broker API versions output must reference the broker listener"
    );

    Ok(ValidatedFixture {
        container_id,
        container_name: inspection.name,
        instance_token,
        network_name,
        host_bootstrap_servers: fixture.host_bootstrap_servers().to_owned(),
        host_port,
        volume_names: inspection.volume_names,
    })
}

fn verify_debug_output(
    fixture: &KafkaFixture,
    container_id: &str,
    network_name: &str,
) -> TestResult<()> {
    let fixture_debug = format!("{fixture:?}");
    let configuration_debug = format!("{:?}", fixture.config());
    assert!(
        fixture_debug.contains(container_id),
        "fixture debug output must include the container id"
    );
    assert!(
        fixture_debug.contains(network_name),
        "fixture debug output must include the network name"
    );
    assert!(
        fixture_debug.contains(fixture.host_bootstrap_servers()),
        "fixture debug output must include the host bootstrap address"
    );
    assert!(
        fixture_debug.contains(NETWORK_BOOTSTRAP_SERVERS),
        "fixture debug output must include the network bootstrap address"
    );
    for output in [&fixture_debug, &configuration_debug] {
        for forbidden in [
            "ContainerAsync",
            "ContainerRequest",
            "GenericImage",
            "KAFKA_NODE_ID",
            "KAFKA_PROCESS_ROLES",
            "KAFKA_LOG_DIRS",
        ] {
            assert!(
                !output.contains(forbidden),
                "debug output must not contain container internals or environment names"
            );
        }
    }
    Ok(())
}

fn verify_environment(inspection: &ContainerInspection) -> TestResult<()> {
    let mut kafka_entries = Vec::with_capacity(EXPECTED_KRAFT_ENVIRONMENT.len());
    for entry in &inspection.environment {
        if let Some((name, value)) = entry.split_once('=') {
            if name.starts_with("KAFKA_") {
                kafka_entries.push((name.to_owned(), value.to_owned()));
            }
        } else if entry.starts_with("KAFKA_") {
            return Err(test_error(format!(
                "malformed Kafka environment entry: {entry}"
            )));
        }
        for forbidden in ["SASL", "PASSWORD", "SECRET", "CLUSTER_ID"] {
            assert!(
                !entry.contains(forbidden),
                "container environment must not contain credentials or cluster overrides"
            );
        }
    }
    assert_eq!(
        kafka_entries.len(),
        EXPECTED_KRAFT_ENVIRONMENT.len(),
        "container must receive exactly the configured Kafka environment"
    );
    for (expected_name, expected_value) in EXPECTED_KRAFT_ENVIRONMENT {
        let expected_entry = (expected_name.to_owned(), expected_value.to_owned());
        assert!(
            kafka_entries.contains(&expected_entry),
            "container environment must include {expected_name}={expected_value}"
        );
    }
    Ok(())
}

fn verify_alias_reachability(container_id: &str) -> TestResult<()> {
    let output = docker_stdout(&[
        "exec",
        container_id,
        "/opt/kafka/bin/kafka-broker-api-versions.sh",
        "--bootstrap-server",
        "kafka:9092",
    ])?;
    assert!(
        output.contains("Produce"),
        "in-container broker probe through the kafka alias must return broker metadata"
    );
    Ok(())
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
        first.host_port, second.host_port,
        "concurrent fixture host ports must be distinct"
    );
    assert_ne!(
        first.host_bootstrap_servers, second.host_bootstrap_servers,
        "concurrent host bootstrap addresses must be distinct"
    );
    assert_ne!(
        first.network_name, second.network_name,
        "concurrent fixture networks must be distinct"
    );
    for validated in [first, second] {
        assert!(
            is_lowercase_hex(&validated.instance_token),
            "concurrent instance token must be lowercase hexadecimal"
        );
        assert_eq!(
            validated.instance_token.len(),
            32,
            "concurrent instance token must be 32 hex characters"
        );
        assert_eq!(
            validated.network_name,
            format!("xfeat-kafka-net-{}", validated.instance_token),
            "concurrent fixture network must embed its instance token"
        );
    }
    for volume_name in &first.volume_names {
        assert!(
            !second.volume_names.contains(volume_name),
            "concurrent fixtures must not share anonymous volumes"
        );
    }
    Ok(())
}

fn verify_container_cleanup(validated: &ValidatedFixture) -> TestResult<()> {
    verify_container_removed(&validated.container_id, &validated.container_name)?;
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
        "label=xfeat.test.service=kafka",
        "--format",
        "{{.ID}}|{{.Names}}",
    ])?;
    for line in collect_lines(&service_containers) {
        assert!(
            !line.contains(&validated.container_id) && !line.contains(&validated.container_name),
            "fixture container must not remain in service label results"
        );
    }
    for volume_name in &validated.volume_names {
        verify_volume_removed(volume_name)?;
    }
    Ok(())
}

fn verify_validated_cleanup(validated: &ValidatedFixture) -> TestResult<()> {
    verify_container_cleanup(validated)?;
    verify_network_absent(&validated.network_name)?;
    Ok(())
}

fn verify_container_removed(container_id: &str, container_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["inspect", container_id])?;
    assert!(
        !inspect.status.success(),
        "docker inspect must fail after fixture drop"
    );
    let remaining_by_id = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("id={container_id}"),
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
        &format!("name=^/{container_name}$"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_name.trim().is_empty(),
        "container name must be absent after fixture drop"
    );
    Ok(())
}

fn verify_volume_removed(volume_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["volume", "inspect", volume_name])?;
    assert!(
        !inspect.status.success(),
        "anonymous volume must be removed after fixture drop"
    );
    Ok(())
}

fn verify_network_absent(network_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["network", "inspect", network_name])?;
    assert!(
        !inspect.status.success(),
        "network must not exist at this point"
    );
    Ok(())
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

struct ContainerInspection {
    name: String,
    service_label: String,
    instance_label: String,
    environment: Vec<String>,
    networks: Vec<(String, Vec<String>)>,
    port_bindings: Vec<(String, Vec<(String, String)>)>,
    exposed_ports: Vec<String>,
    volume_names: Vec<String>,
    data_volume_present: bool,
    data_volume_anonymous: bool,
}

fn inspect_container(container_id: &str) -> TestResult<ContainerInspection> {
    let metadata = docker_stdout(&[
        "inspect",
        "--format",
        "{{.Name}}|{{index .Config.Labels \"xfeat.test.service\"}}|{{index .Config.Labels \"xfeat.test.instance\"}}",
        container_id,
    ])?;
    let metadata = metadata.trim();
    let (name_field, labels) = metadata
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container metadata"))?;
    let (service_label, instance_label) = labels
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container labels"))?;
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
    let mut port_bindings = Vec::new();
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
        port_bindings.push((port_key.to_owned(), bindings));
    }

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
    let mut volume_names = Vec::new();
    let mut data_volume_present = false;
    let mut data_volume_anonymous = false;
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
        let volume_name = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount name"))?;
        if mount_type == "volume" && !volume_name.is_empty() {
            if destination == "/var/lib/kafka/data" {
                data_volume_present = true;
                data_volume_anonymous = is_lowercase_hex(volume_name);
            }
            volume_names.push(volume_name.to_owned());
        }
    }

    Ok(ContainerInspection {
        name,
        service_label: service_label.to_owned(),
        instance_label: instance_label.to_owned(),
        environment,
        networks,
        port_bindings,
        exposed_ports,
        volume_names,
        data_volume_present,
        data_volume_anonymous,
    })
}

fn parse_host_bootstrap(address: &str) -> TestResult<(IpAddr, u16)> {
    let (host_text, port_text) = if let Some(without_open) = address.strip_prefix('[') {
        let (host, tail) = without_open
            .split_once(']')
            .ok_or_else(|| test_error("ipv6 host bootstrap address must be bracketed"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| test_error("host bootstrap address must contain a port"))?;
        (host, port)
    } else {
        address
            .rsplit_once(':')
            .ok_or_else(|| test_error("host bootstrap address must contain a host and port"))?
    };
    let host = host_text
        .parse::<IpAddr>()
        .map_err(|error| test_error(format!("host bootstrap host is invalid: {error}")))?;
    let port = port_text
        .parse::<u16>()
        .map_err(|error| test_error(format!("host bootstrap port is invalid: {error}")))?;
    Ok((host, port))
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

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn collect_lines(output: &str) -> Vec<&str> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}
