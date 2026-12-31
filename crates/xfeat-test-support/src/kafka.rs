//! Container-backed single-node Kafka KRaft test fixture.
//!
//! [`KafkaFixture`] starts one pinned Kafka broker/controller container through
//! the single image-pin source in [`crate::images`]. The broker runs in
//! plaintext KRaft mode with the thirteen environment variables shared with the
//! development stack and existing harnesses, advertising `kafka:9092` on the
//! shared Docker network. Each container receives a unique name
//! `xfeat-kafka-<token>` and labels `xfeat.test.service=kafka` and
//! `xfeat.test.instance=<token>`, where `<token>` is 32 lowercase hexadecimal
//! characters generated from 16 random bytes.
//!
//! Only the Kafka broker port `9092/tcp` is exposed, published on a dynamic
//! loopback-only host port. [`KafkaConfig::host_bootstrap_servers`] is the
//! loopback `127.0.0.1:<dynamic port>` address for preflight and diagnostics
//! only: the broker advertises `kafka:9092`, so clients consuming broker
//! metadata belong on the shared network and use
//! [`KafkaConfig::network_bootstrap_servers`] with network alias
//! [`NETWORK_ALIAS`].
//!
//! Readiness uses an explicit Rust probe executed in the container:
//! `/opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server
//! 127.0.0.1:9092`. The probe runs under a bounded startup timeout, checks the
//! container exit code early, drains stdout and stderr, and accepts only exit
//! code zero. Timeout and early-exit errors include container logs and the last
//! probe output. [`KafkaFixture::broker_api_versions`] exposes the same probe
//! output for contract tests.
//!
//! [`KafkaFixture::start`] creates a unique fixture-owned network
//! `xfeat-kafka-net-<token>` that is removed after the container is removed.
//! [`KafkaFixture::start_on_network`] rejects an empty network name, preserves
//! a caller-owned existing network, and creates and owns an absent network.
//! Dropping the fixture removes the container and its anonymous
//! `/var/lib/kafka/data` volume through testcontainers cleanup, including
//! partial-start failures. The fixture has no environment-variable contract and
//! no dependency on a running development stack or committed secrets.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use testcontainers::bollard::models::{HostConfig, PortBinding};
use testcontainers::core::{ExecCommand, IntoContainerPort, NetworkAttachment};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ContainerRequest, GenericImage, ImageExt};

use crate::{TestResult, test_error};

/// Network alias expected by shared XTDB fixture configuration.
pub const NETWORK_ALIAS: &str = "kafka";
/// Kafka broker port exposed inside the container and published on the host.
pub const KAFKA_PORT: u16 = 9092;
/// Bootstrap server address on the shared Docker network.
pub const NETWORK_BOOTSTRAP_SERVERS: &str = "kafka:9092";

const LOOPBACK_HOST: &str = "127.0.0.1";
const TOKEN_BYTES: usize = 16;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const CONTAINER_NAME_PREFIX: &str = "xfeat-kafka-";
const NETWORK_NAME_PREFIX: &str = "xfeat-kafka-net-";
const SERVICE_LABEL_KEY: &str = "xfeat.test.service";
const SERVICE_LABEL_VALUE: &str = "kafka";
const INSTANCE_LABEL_KEY: &str = "xfeat.test.instance";
const PROBE_SCRIPT: &str = "/opt/kafka/bin/kafka-broker-api-versions.sh";
const PROBE_BOOTSTRAP_SERVERS: &str = "127.0.0.1:9092";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

const KRAFT_ENVIRONMENT: [(&str, &str); 13] = [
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

/// Typed bootstrap-server configuration for a running Kafka fixture.
#[derive(Clone, PartialEq, Eq)]
pub struct KafkaConfig {
    /// Loopback `127.0.0.1:<dynamic port>` address for preflight and diagnostics only.
    pub host_bootstrap_servers: String,
    /// Shared-network bootstrap address advertised by the broker (`kafka:9092`).
    pub network_bootstrap_servers: String,
}

impl fmt::Debug for KafkaConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KafkaConfig")
            .field("host_bootstrap_servers", &self.host_bootstrap_servers)
            .field("network_bootstrap_servers", &self.network_bootstrap_servers)
            .finish()
    }
}

/// Running single-node Kafka broker/controller with typed bootstrap addresses.
///
/// Dropping the fixture removes the container, its anonymous
/// `/var/lib/kafka/data` volume and any fixture-owned network.
pub struct KafkaFixture {
    container: ContainerAsync<GenericImage>,
    configuration: KafkaConfig,
    network_name: String,
}

impl fmt::Debug for KafkaFixture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KafkaFixture")
            .field("container_id", &self.container.id())
            .field("network_name", &self.network_name)
            .field("config", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl KafkaFixture {
    /// Starts one Kafka broker/controller on a unique fixture-owned network.
    ///
    /// The container is started with the pinned image, dynamic loopback-only
    /// host port, unique name and labels, and prepared inside the container
    /// with the explicit broker API probe before this method returns.
    ///
    /// # Errors
    ///
    /// Returns an error when the pinned image cannot be parsed or started, the
    /// mapped endpoint cannot be resolved, random bytes cannot be generated, or
    /// the broker API probe does not succeed within the startup timeout. A
    /// container created before a failure is removed on drop together with its
    /// anonymous data volume and fixture-owned network.
    pub async fn start() -> TestResult<Self> {
        let instance_token = generate_hex_token()?;
        let network_name = format_network_name(&instance_token);
        start_fixture(instance_token, network_name).await
    }

    /// Starts one Kafka broker/controller on `network_name` with alias `kafka`.
    ///
    /// A caller-owned existing network is never removed by the fixture. If the
    /// network is absent, testcontainers creates it and it is removed on drop.
    ///
    /// # Errors
    ///
    /// Returns an error when `network_name` is empty, when the pinned image
    /// cannot be parsed or started, when the mapped endpoint cannot be resolved,
    /// when random bytes cannot be generated, or when the broker API probe does
    /// not succeed within the startup timeout. A container created before a
    /// failure is removed on drop together with its anonymous data volume and
    /// any network created for it.
    pub async fn start_on_network(network_name: &str) -> TestResult<Self> {
        validate_network_name(network_name)?;
        let instance_token = generate_hex_token()?;
        start_fixture(instance_token, network_name.to_owned()).await
    }

    /// Returns the typed bootstrap-server configuration.
    #[must_use]
    pub fn config(&self) -> &KafkaConfig {
        &self.configuration
    }

    /// Returns the loopback host bootstrap address for preflight and diagnostics.
    #[must_use]
    pub fn host_bootstrap_servers(&self) -> &str {
        &self.configuration.host_bootstrap_servers
    }

    /// Returns the shared-network bootstrap address (`kafka:9092`).
    #[must_use]
    pub fn network_bootstrap_servers(&self) -> &str {
        &self.configuration.network_bootstrap_servers
    }

    /// Returns the Docker network name the container is attached to.
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the Docker container identifier.
    #[must_use]
    pub fn container_id(&self) -> &str {
        self.container.id()
    }

    /// Runs the broker API versions probe inside the container and returns trimmed stdout.
    ///
    /// The probe runs `/opt/kafka/bin/kafka-broker-api-versions.sh
    /// --bootstrap-server 127.0.0.1:9092` under a bounded probe timeout and
    /// requires exit status code zero. Both exec streams are drained.
    ///
    /// # Errors
    ///
    /// Returns an error when the container exec fails, the probe times out, the
    /// command exits with a non-zero or missing status code, stdout is not valid
    /// UTF-8, or stdout is empty. Error messages include only the command's
    /// stdout and stderr output.
    pub async fn broker_api_versions(&self) -> TestResult<String> {
        let probe = match tokio::time::timeout(
            PROBE_TIMEOUT,
            run_broker_api_versions_probe(&self.container),
        )
        .await
        {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(test_error(format!(
                    "kafka broker API probe timed out after {}s",
                    PROBE_TIMEOUT.as_secs()
                )));
            }
        };

        let output_context = probe.context();
        match probe.exit_code {
            Some(0) => {}
            Some(exit_code) => {
                return Err(test_error(format!(
                    "kafka broker API probe failed with exit code {exit_code}: {output_context}"
                )));
            }
            None => {
                return Err(test_error(format!(
                    "kafka broker API probe exited without a status code: {output_context}"
                )));
            }
        }

        let stdout = String::from_utf8(probe.stdout).map_err(|error| {
            test_error(format!(
                "kafka broker API probe output was not valid utf-8: {error}"
            ))
        })?;
        let trimmed = stdout.trim().to_owned();
        if trimmed.is_empty() {
            return Err(test_error("kafka broker API probe returned empty output"));
        }
        Ok(trimmed)
    }
}

struct ProbeOutput {
    exit_code: Option<i64>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl ProbeOutput {
    fn context(&self) -> String {
        format!(
            "stdout: {}; stderr: {}",
            String::from_utf8_lossy(&self.stdout).trim(),
            String::from_utf8_lossy(&self.stderr).trim()
        )
    }
}

async fn start_fixture(instance_token: String, network_name: String) -> TestResult<KafkaFixture> {
    let image = crate::images::generic_image(crate::images::KAFKA)?;
    let request = build_container_request(image, &instance_token, &network_name);
    let container = request
        .start()
        .await
        .map_err(|error| test_error(format!("failed to start kafka container: {error}")))?;

    wait_until_broker_ready(&container).await?;

    let endpoint = container
        .get_endpoint(KAFKA_PORT.tcp())
        .await
        .map_err(|error| test_error(format!("failed to resolve kafka endpoint: {error}")))?;
    let configuration = KafkaConfig {
        host_bootstrap_servers: format_host_port(endpoint),
        network_bootstrap_servers: NETWORK_BOOTSTRAP_SERVERS.to_owned(),
    };

    Ok(KafkaFixture {
        container,
        configuration,
        network_name,
    })
}

fn build_container_request(
    image: GenericImage,
    instance_token: &str,
    network_name: &str,
) -> ContainerRequest<GenericImage> {
    let mut request = image
        .with_exposed_port(KAFKA_PORT.tcp())
        .with_host_config_modifier(restrict_kafka_port_to_loopback)
        .with_container_name(format_container_name(instance_token))
        .with_label(SERVICE_LABEL_KEY, SERVICE_LABEL_VALUE)
        .with_label(INSTANCE_LABEL_KEY, instance_token)
        .with_network(network_attachment(network_name))
        .with_startup_timeout(STARTUP_TIMEOUT);
    for (name, value) in KRAFT_ENVIRONMENT {
        request = request.with_env_var(name, value);
    }
    request
}

async fn wait_until_broker_ready(container: &ContainerAsync<GenericImage>) -> TestResult<()> {
    let last_probe = Mutex::new(None::<String>);
    let readiness = async {
        loop {
            match container.exit_code().await {
                Ok(Some(exit_code)) => {
                    let last_probe_output = last_probe_output(&last_probe);
                    return Err(readiness_error(
                        container,
                        format!(
                            "kafka container exited before readiness with exit code {exit_code}"
                        ),
                        last_probe_output.as_deref(),
                    )
                    .await);
                }
                Ok(None) => {}
                Err(error) => {
                    let last_probe_output = last_probe_output(&last_probe);
                    return Err(readiness_error(
                        container,
                        format!("failed to inspect kafka container exit code: {error}"),
                        last_probe_output.as_deref(),
                    )
                    .await);
                }
            }

            let probe =
                tokio::time::timeout(PROBE_TIMEOUT, run_broker_api_versions_probe(container)).await;
            match probe {
                Ok(Ok(output)) => {
                    let output_context = output.context();
                    if output.exit_code == Some(0) {
                        return Ok(());
                    }
                    record_last_probe(&last_probe, output_context);
                }
                Ok(Err(error)) => {
                    record_last_probe(&last_probe, format!("probe failed: {error}"));
                }
                Err(_) => {
                    record_last_probe(
                        &last_probe,
                        format!("probe timed out after {}s", PROBE_TIMEOUT.as_secs()),
                    );
                }
            }

            tokio::time::sleep_until(tokio::time::Instant::now() + PROBE_RETRY_INTERVAL).await;
        }
    };

    let outcome = tokio::time::timeout(STARTUP_TIMEOUT, readiness).await;
    match outcome {
        Ok(result) => result,
        Err(_) => {
            let last_probe_output = last_probe_output(&last_probe);
            Err(readiness_error(
                container,
                format!(
                    "kafka broker did not become ready within {}s",
                    STARTUP_TIMEOUT.as_secs()
                ),
                last_probe_output.as_deref(),
            )
            .await)
        }
    }
}

fn record_last_probe(last_probe: &Mutex<Option<String>>, output: String) {
    if let Ok(mut guard) = last_probe.lock() {
        *guard = Some(output);
    }
}

fn last_probe_output(last_probe: &Mutex<Option<String>>) -> Option<String> {
    last_probe.lock().ok().and_then(|guard| guard.clone())
}

async fn readiness_error(
    container: &ContainerAsync<GenericImage>,
    message: impl Into<String>,
    last_probe: Option<&str>,
) -> crate::TestError {
    let (stdout_logs, stderr_logs) = container_logs(container).await;
    let probe_output = last_probe.unwrap_or("none");
    test_error(format!(
        "{}; last probe output: {probe_output}; container stdout: {stdout_logs}; container stderr: {stderr_logs}",
        message.into()
    ))
}

async fn container_logs(container: &ContainerAsync<GenericImage>) -> (String, String) {
    let stdout = match container.stdout_to_vec().await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(error) => format!("unavailable: {error}"),
    };
    let stderr = match container.stderr_to_vec().await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(error) => format!("unavailable: {error}"),
    };
    (stdout, stderr)
}

async fn run_broker_api_versions_probe(
    container: &ContainerAsync<GenericImage>,
) -> TestResult<ProbeOutput> {
    // ExecCommand defaults to CmdWaitFor::Nothing, so exec returns immediately
    // without waiting for an output marker; both streams are drained below and
    // readiness is decided by the exit code.
    let command = ExecCommand::new(probe_arguments());
    let mut execution = container
        .exec(command)
        .await
        .map_err(|error| test_error(format!("failed to run kafka broker API probe: {error}")))?;

    // testcontainers drains both exec streams on background tasks into
    // unbounded channels, so reading stdout followed by stderr cannot deadlock.
    let stdout = execution.stdout_to_vec().await.map_err(|error| {
        test_error(format!(
            "failed to read kafka broker API probe stdout: {error}"
        ))
    })?;
    let stderr = execution.stderr_to_vec().await.map_err(|error| {
        test_error(format!(
            "failed to read kafka broker API probe stderr: {error}"
        ))
    })?;
    let exit_code = execution.exit_code().await.map_err(|error| {
        test_error(format!(
            "failed to inspect kafka broker API probe exit code: {error}"
        ))
    })?;

    Ok(ProbeOutput {
        exit_code,
        stdout,
        stderr,
    })
}

fn probe_arguments() -> Vec<String> {
    vec![
        PROBE_SCRIPT.to_owned(),
        "--bootstrap-server".to_owned(),
        PROBE_BOOTSTRAP_SERVERS.to_owned(),
    ]
}

fn restrict_kafka_port_to_loopback(host_config: &mut HostConfig) {
    host_config.publish_all_ports = Some(false);
    let bindings = host_config.port_bindings.get_or_insert_with(HashMap::new);
    bindings.insert(
        format!("{KAFKA_PORT}/tcp"),
        Some(vec![PortBinding {
            host_ip: Some(LOOPBACK_HOST.to_owned()),
            host_port: Some(String::new()),
        }]),
    );
}

fn format_container_name(instance_token: &str) -> String {
    format!("{CONTAINER_NAME_PREFIX}{instance_token}")
}

fn format_network_name(instance_token: &str) -> String {
    format!("{NETWORK_NAME_PREFIX}{instance_token}")
}

fn network_attachment(network_name: &str) -> NetworkAttachment {
    NetworkAttachment::new(network_name).with_alias(NETWORK_ALIAS)
}

fn validate_network_name(network_name: &str) -> TestResult<()> {
    if network_name.is_empty() {
        return Err(test_error("network name must not be empty"));
    }
    Ok(())
}

fn generate_hex_token() -> TestResult<String> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|error| test_error(format!("failed to generate random bytes: {error}")))?;
    let mut token = String::with_capacity(TOKEN_BYTES * 2);
    for byte in bytes {
        token.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        token.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    Ok(token)
}

fn format_host_port(endpoint: SocketAddr) -> String {
    match endpoint.ip() {
        IpAddr::V4(address) => format!("{address}:{}", endpoint.port()),
        IpAddr::V6(address) => format!("[{address}]:{}", endpoint.port()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn constants_match_canonical_values() {
        assert_eq!(NETWORK_ALIAS, "kafka");
        assert_eq!(KAFKA_PORT, 9092);
        assert_eq!(NETWORK_BOOTSTRAP_SERVERS, "kafka:9092");
    }

    #[test]
    fn kraft_environment_matches_exact_values() {
        let expected = [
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
        assert_eq!(KRAFT_ENVIRONMENT, expected);
    }

    #[test]
    fn host_config_modifier_publishes_only_dynamic_loopback_kafka_port() -> TestResult<()> {
        let mut host_config = HostConfig::default();
        restrict_kafka_port_to_loopback(&mut host_config);
        assert_eq!(host_config.publish_all_ports, Some(false));
        let bindings = host_config
            .port_bindings
            .as_ref()
            .ok_or_else(|| test_error("port bindings must be configured"))?;
        assert_eq!(bindings.len(), 1, "only the broker port must be bound");
        let entries = bindings
            .get("9092/tcp")
            .ok_or_else(|| test_error("broker port binding must be present"))?
            .as_ref()
            .ok_or_else(|| test_error("broker port binding list must be present"))?;
        assert_eq!(entries.len(), 1, "broker port must have one host binding");
        let binding = entries
            .first()
            .ok_or_else(|| test_error("broker port binding must exist"))?;
        assert_eq!(binding.host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(binding.host_port.as_deref(), Some(""));
        Ok(())
    }

    #[test]
    fn generated_network_and_container_names_use_unique_hex_tokens() -> TestResult<()> {
        let token = generate_hex_token()?;
        assert_eq!(token.len(), TOKEN_BYTES * 2);
        assert!(
            token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(
            format_container_name(&token),
            format!("xfeat-kafka-{token}")
        );
        assert_eq!(
            format_network_name(&token),
            format!("xfeat-kafka-net-{token}")
        );

        let attachment = network_attachment(&format_network_name(&token));
        assert_eq!(attachment.name(), format!("xfeat-kafka-net-{token}"));
        assert_eq!(attachment.aliases(), [NETWORK_ALIAS.to_owned()]);
        Ok(())
    }

    #[test]
    fn network_name_validation_rejects_only_empty_names() -> TestResult<()> {
        assert!(validate_network_name("").is_err());
        validate_network_name("xfeat-kafka-external")?;
        Ok(())
    }

    #[test]
    fn config_debug_contains_only_bootstrap_addresses() {
        let configuration = KafkaConfig {
            host_bootstrap_servers: "127.0.0.1:41234".to_owned(),
            network_bootstrap_servers: NETWORK_BOOTSTRAP_SERVERS.to_owned(),
        };
        assert_eq!(configuration.clone(), configuration);
        let output = format!("{configuration:?}");
        assert!(output.contains("127.0.0.1:41234"));
        assert!(output.contains("kafka:9092"));
        for forbidden in ["ContainerAsync", "ContainerRequest", "KAFKA_NODE_ID"] {
            assert!(
                !output.contains(forbidden),
                "configuration debug output must not contain container internals or environment names"
            );
        }
    }

    #[test]
    fn host_bootstrap_formatting_uses_brackets_for_ipv6() {
        let ipv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31234);
        assert_eq!(format_host_port(ipv4), "127.0.0.1:31234");
        let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 31234);
        assert_eq!(format_host_port(ipv6), "[::1]:31234");
    }
}
