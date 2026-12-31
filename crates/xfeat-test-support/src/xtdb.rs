//! Container-backed XTDB 2.2.1 test fixture.
//!
//! [`XtdbFixture`] starts one XTDB node through the single image-pin source in
//! [`crate::images`]. Every fixture receives a unique container name
//! `xfeat-xtdb-<token>` and labels `xfeat.test.service=xtdb`,
//! `xfeat.test.instance=<token>` and `xfeat.test.mode=<label>`, where `<token>`
//! is 32 lowercase hexadecimal characters generated from 16 random bytes.
//!
//! Six embedded YAML payloads live in `tests/fixtures/` and are copied into the
//! container at [`CONFIG_PATH`] with mode `0o644`; the image entrypoint is
//! preserved and receives `-f /tmp/xtdb-config.yaml`. [`XtdbMode`] maps the
//! variants to those payloads: `Local` (`xtdb-local.yaml`),
//! `LocalFastIndexer` (`xtdb-xf8.yaml`), `KafkaS3` (`xtdb-xf9.yaml`),
//! `KafkaS3Secondary` (`xtdb-kafka.yaml`), `Recovery` (`xtdb-recovery.yaml`)
//! and `Authz` (`xtdb-authz.yaml`). The fixture is payload-owning and does not
//! read files from other crates at runtime.
//!
//! Only the pgwire port (`5432/tcp`) and HTTP health/metrics port (`8080/tcp`)
//! are exposed and published on dynamic loopback-only host ports, with
//! `publish_all_ports` disabled. [`XtdbConfig`] exposes typed loopback
//! endpoints and IPv4/IPv6-safe HTTP URL helpers.
//!
//! Readiness is an explicit Rust loop under the startup timeout: it checks the
//! container exit code early, reads combined stdout and stderr logs for the
//! `Node started` message, then probes a TCP connection to the mapped pgwire
//! endpoint. It does not gate on the HTTP readiness route, because a Kafka/S3
//! primary can stall that route while the node and pgwire are healthy.
//!
//! The fixture always sets `NO_PROXY` and `no_proxy` to
//! `localhost,127.0.0.1,seaweedfs,kafka,s3worm`. Remote modes receive their
//! explicit Kafka/S3 environment variables from [`XtdbKafkaS3`]; local and
//! authz modes receive no Kafka/S3 credentials. `XTDB_SKIP_DBS` is set only
//! when [`XtdbLaunchOptions::skip_databases`] is set to a non-empty value.
//! There is no host environment-variable contract and no dependency on the
//! development stack or committed secrets.
//!
//! [`XtdbFixture::start`] and [`XtdbFixture::start_local`] create and own a
//! network `xfeat-xtdb-net-<token>`. [`XtdbFixture::start_on_network`] rejects
//! an empty network name, preserves a caller-owned existing network, and
//! creates and owns an absent network. Containers attach to the configured
//! network without default aliases; aliases `seaweedfs`, `kafka` and `s3worm`
//! belong to the SeaweedFS and Kafka fixtures that compose a shared stack on a
//! caller network. Dropping the fixture removes the container, its anonymous
//! `/var/lib/xtdb` volume and any fixture-owned network. [`XtdbVolume`] is an
//! Arc-backed named Docker volume `xfeat-xtdb-data-<token>` mounted at
//! `/var/lib/xtdb` when supplied; it is removed when its last handle drops
//! after the fixture has removed the container. [`XtdbLaunchOptions::with_tmpfs_data`]
//! mounts a bounded memory-backed tmpfs at `/var/lib/xtdb` instead of the
//! anonymous or named volume for fsync-sensitive benchmarks. [`XtdbVolume::run_shell`]
//! runs a one-off helper container from the pinned image with the same volume
//! and `/bin/sh -c <script>`, removes the helper before returning, and reports
//! the captured output and exit status.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use testcontainers::bollard::models::{HostConfig, PortBinding, VolumeCreateRequest};
use testcontainers::bollard::query_parameters::RemoveVolumeOptionsBuilder;
use testcontainers::core::client::docker_client_instance;
use testcontainers::core::{IntoContainerPort, Mount, NetworkAttachment};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ContainerRequest, CopyTargetOptions, GenericImage, ImageExt};

use crate::{TestResult, test_error};

/// Container and published host port for the XTDB pgwire listener.
pub const PGWIRE_PORT: u16 = 5432;
/// Container and published host port for the XTDB HTTP health and metrics listener.
pub const HEALTH_PORT: u16 = 8080;
/// S3 bucket shared with the SeaweedFS data perimeter.
pub const S3_BUCKET: &str = crate::seaweedfs::XTDB_BUCKET;
/// In-container S3 endpoint derived from the SeaweedFS data network alias and port.
pub const S3_NETWORK_ENDPOINT: &str = "http://seaweedfs:8333";
/// Primary XTDB Kafka log topic.
pub const KAFKA_LOG_TOPIC: &str = "xtdb-log";
/// Replica XTDB Kafka log topic.
pub const KAFKA_REPLICA_LOG_TOPIC: &str = "xtdb-log-replica";
/// Value of the `xfeat.test.service` label applied to XTDB resources.
pub const SERVICE_LABEL_VALUE: &str = "xtdb";
/// In-container path of the copied YAML configuration.
pub const CONFIG_PATH: &str = "/tmp/xtdb-config.yaml";

const LOOPBACK_HOST: &str = "127.0.0.1";
const REDACTED: &str = "<redacted>";
const TOKEN_BYTES: usize = 16;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const READINESS_RETRY_INTERVAL: Duration = Duration::from_millis(300);
const CONTAINER_NAME_PREFIX: &str = "xfeat-xtdb-";
const VOLUME_SHELL_CONTAINER_NAME_PREFIX: &str = "xfeat-xtdb-shell-";
const NETWORK_NAME_PREFIX: &str = "xfeat-xtdb-net-";
const VOLUME_NAME_PREFIX: &str = "xfeat-xtdb-data-";
const DATA_DIRECTORY_PATH: &str = "/var/lib/xtdb";
const DATA_TMPFS_OPTIONS: &str = "rw,size=512m,mode=1777";
const SERVICE_LABEL_KEY: &str = "xfeat.test.service";
const INSTANCE_LABEL_KEY: &str = "xfeat.test.instance";
const MODE_LABEL_KEY: &str = "xfeat.test.mode";
const ROLE_LABEL_KEY: &str = "xfeat.test.role";
const VOLUME_LABEL_KEY: &str = "xfeat.test.volume";
const VOLUME_SHELL_ROLE_LABEL_VALUE: &str = "volume-shell";
const VOLUME_SHELL_ENTRYPOINT: &str = "/bin/sh";
const VOLUME_SHELL_TIMEOUT: Duration = Duration::from_secs(120);
const VOLUME_SHELL_POLL_INTERVAL: Duration = Duration::from_millis(100);
const CONFIG_MODE: u32 = 0o644;
const NODE_STARTED_MESSAGE: &str = "Node started";
const NO_PROXY_ENV: &str = "NO_PROXY";
const LOWERCASE_NO_PROXY_ENV: &str = "no_proxy";
const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,seaweedfs,kafka,s3worm";
const KAFKA_BOOTSTRAP_SERVERS_ENV: &str = "KAFKA_BOOTSTRAP_SERVERS";
const KAFKA_LOG_TOPIC_ENV: &str = "XTDB_LOG_TOPIC";
const KAFKA_REPLICA_LOG_TOPIC_ENV: &str = "XTDB_REPLICA_LOG_TOPIC";
const S3_ENDPOINT_ENV: &str = "XTDB_S3_ENDPOINT";
const S3_BUCKET_ENV: &str = "XTDB_S3_BUCKET";
const AWS_REGION_ENV: &str = "AWS_REGION";
const AWS_ACCESS_KEY_ID_ENV: &str = "AWS_ACCESS_KEY_ID";
const AWS_SECRET_ACCESS_KEY_ENV: &str = "AWS_SECRET_ACCESS_KEY";
const SKIP_DATABASES_ENV: &str = "XTDB_SKIP_DBS";
const SENSITIVE_ENVIRONMENT_MARKERS: [&str; 5] =
    ["SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL"];
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

const _: () = assert!(crate::seaweedfs::S3_PORT == 8333);

/// Embedded XTDB configuration mode.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XtdbMode {
    /// Local log and storage with default indexer settings.
    Local,
    /// Local log and storage with fast indexer flush settings (`xtdb-xf8.yaml`).
    LocalFastIndexer,
    /// Kafka log and S3 remote storage (`xtdb-xf9.yaml`).
    KafkaS3,
    /// In-memory primary with Kafka/S3 remotes (`xtdb-kafka.yaml`).
    KafkaS3Secondary,
    /// Local primary with Kafka/S3 remotes for recovery (`xtdb-recovery.yaml`).
    Recovery,
    /// Local node with a throwaway test `!UserList` authentication payload.
    Authz,
}

impl XtdbMode {
    /// Returns the embedded YAML configuration bytes for this mode.
    #[must_use]
    pub const fn fixture_bytes(self) -> &'static [u8] {
        match self {
            Self::Local => include_bytes!("../tests/fixtures/xtdb-local.yaml"),
            Self::LocalFastIndexer => include_bytes!("../tests/fixtures/xtdb-xf8.yaml"),
            Self::KafkaS3 => include_bytes!("../tests/fixtures/xtdb-xf9.yaml"),
            Self::KafkaS3Secondary => include_bytes!("../tests/fixtures/xtdb-kafka.yaml"),
            Self::Recovery => include_bytes!("../tests/fixtures/xtdb-recovery.yaml"),
            Self::Authz => include_bytes!("../tests/fixtures/xtdb-authz.yaml"),
        }
    }

    /// Returns the stable lowercase label used for diagnostics and the mode label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::LocalFastIndexer => "local-fast-indexer",
            Self::KafkaS3 => "kafka-s3",
            Self::KafkaS3Secondary => "kafka-s3-secondary",
            Self::Recovery => "recovery",
            Self::Authz => "authz",
        }
    }

    /// Returns whether this mode requires Kafka/S3 connection settings.
    #[must_use]
    pub const fn requires_kafka_s3(self) -> bool {
        matches!(
            self,
            Self::KafkaS3 | Self::KafkaS3Secondary | Self::Recovery
        )
    }
}

/// Typed loopback endpoints exposed by a running XTDB fixture.
#[derive(Clone, PartialEq, Eq)]
pub struct XtdbConfig {
    /// Loopback pgwire endpoint on a dynamic host port.
    pub pgwire_endpoint: SocketAddr,
    /// Loopback HTTP health and metrics endpoint on a dynamic host port.
    pub health_endpoint: SocketAddr,
}

impl XtdbConfig {
    /// Returns the mapped pgwire host port.
    #[must_use]
    pub fn pgwire_port(&self) -> u16 {
        self.pgwire_endpoint.port()
    }

    /// Returns the pgwire host address.
    #[must_use]
    pub fn pgwire_host(&self) -> IpAddr {
        self.pgwire_endpoint.ip()
    }

    /// Returns the loopback HTTP base URL for the health endpoint.
    #[must_use]
    pub fn health_url(&self) -> String {
        format_http_url(self.health_endpoint)
    }

    /// Returns the health base URL followed by `path`.
    ///
    /// A leading slash is added when `path` does not already start with one.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        let base = self.health_url();
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    /// Returns the loopback Prometheus metrics URL.
    #[must_use]
    pub fn metrics_url(&self) -> String {
        self.url("/metrics")
    }
}

impl fmt::Debug for XtdbConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XtdbConfig")
            .field("pgwire_endpoint", &self.pgwire_endpoint)
            .field("health_endpoint", &self.health_endpoint)
            .finish()
    }
}

/// Typed Kafka/S3 network settings for remote XTDB modes.
#[derive(Clone, PartialEq, Eq)]
pub struct XtdbKafkaS3 {
    /// Shared-network Kafka bootstrap address (`kafka:9092`).
    pub kafka_bootstrap_servers: String,
    /// Shared-network S3 endpoint (`http://seaweedfs:8333`).
    pub s3_endpoint: String,
    /// S3 bucket for the XTDB object store.
    pub bucket: String,
    /// S3 region matching the SeaweedFS data perimeter.
    pub region: String,
    /// Generated data-perimeter S3 access key identifier.
    pub access_key_id: String,
    /// Generated data-perimeter S3 secret access key.
    pub secret_access_key: String,
    /// Primary Kafka log topic.
    pub log_topic: String,
    /// Replica Kafka log topic.
    pub replica_log_topic: String,
}

impl XtdbKafkaS3 {
    /// Builds network settings from Kafka and SeaweedFS data-perimeter fixtures.
    ///
    /// The loopback host bootstrap and loopback S3 endpoint of the fixtures are
    /// deliberately ignored: XTDB runs inside Docker and must use the shared
    /// network addresses `kafka:9092` and `http://seaweedfs:8333`.
    #[must_use]
    pub fn from_fixtures(
        kafka_configuration: &crate::kafka::KafkaConfig,
        seaweedfs_perimeter: &crate::seaweedfs::SeaweedFsPerimeter,
    ) -> Self {
        Self {
            kafka_bootstrap_servers: kafka_configuration.network_bootstrap_servers.clone(),
            s3_endpoint: S3_NETWORK_ENDPOINT.to_owned(),
            bucket: S3_BUCKET.to_owned(),
            region: seaweedfs_perimeter.region.clone(),
            access_key_id: seaweedfs_perimeter.credentials.access_key_id.clone(),
            secret_access_key: seaweedfs_perimeter.credentials.secret_access_key.clone(),
            log_topic: KAFKA_LOG_TOPIC.to_owned(),
            replica_log_topic: KAFKA_REPLICA_LOG_TOPIC.to_owned(),
        }
    }
}

impl fmt::Debug for XtdbKafkaS3 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XtdbKafkaS3")
            .field("kafka_bootstrap_servers", &self.kafka_bootstrap_servers)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &REDACTED)
            .field("secret_access_key", &REDACTED)
            .field("log_topic", &self.log_topic)
            .field("replica_log_topic", &self.replica_log_topic)
            .finish()
    }
}

impl fmt::Display for XtdbKafkaS3 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "XtdbKafkaS3 {{ kafka_bootstrap_servers: {}, s3_endpoint: {}, bucket: {}, region: {}, access_key_id: {REDACTED}, secret_access_key: {REDACTED}, log_topic: {}, replica_log_topic: {} }}",
            self.kafka_bootstrap_servers,
            self.s3_endpoint,
            self.bucket,
            self.region,
            self.log_topic,
            self.replica_log_topic
        )
    }
}

struct XtdbVolumeInner {
    name: String,
    remove_on_drop: bool,
}

impl fmt::Debug for XtdbVolumeInner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XtdbVolume")
            .field("name", &self.name)
            .finish()
    }
}

impl Drop for XtdbVolumeInner {
    fn drop(&mut self) {
        if self.remove_on_drop {
            remove_named_volume_after_drop(self.name.clone());
        }
    }
}

/// Arc-backed RAII handle to a named Docker volume for XTDB data.
///
/// Clones share ownership; the volume `xfeat-xtdb-data-<token>` is removed
/// after the last handle drops, so a fixture holding a clone must remove its
/// container before releasing that clone.
#[derive(Clone)]
pub struct XtdbVolume {
    inner: Arc<XtdbVolumeInner>,
}

impl fmt::Debug for XtdbVolume {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, formatter)
    }
}

impl XtdbVolume {
    /// Creates a named Docker volume `xfeat-xtdb-data-<token>` with service labels.
    ///
    /// # Errors
    ///
    /// Returns an error when random bytes cannot be generated, the Docker
    /// client cannot be initialized, or Docker rejects volume creation.
    pub async fn create() -> TestResult<Self> {
        let instance_token = generate_hex_token()?;
        let name = format_volume_name(&instance_token);
        let docker = docker_client_instance().await.map_err(|error| {
            test_error(format!(
                "failed to initialize docker client for xtdb volume: {error}"
            ))
        })?;
        let mut labels = HashMap::new();
        labels.insert(SERVICE_LABEL_KEY.to_owned(), SERVICE_LABEL_VALUE.to_owned());
        labels.insert(INSTANCE_LABEL_KEY.to_owned(), instance_token);
        let request = VolumeCreateRequest {
            name: Some(name.clone()),
            labels: Some(labels),
            ..VolumeCreateRequest::default()
        };
        docker
            .create_volume(request)
            .await
            .map_err(|error| test_error(format!("failed to create xtdb volume {name}: {error}")))?;
        Ok(Self {
            inner: Arc::new(XtdbVolumeInner {
                name,
                remove_on_drop: true,
            }),
        })
    }

    /// Returns the Docker volume name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Runs a one-off shell command with this volume mounted at `/var/lib/xtdb`.
    ///
    /// A temporary helper container starts from the pinned XTDB image with
    /// entrypoint `/bin/sh` and command `-c <script>`. The helper mounts the
    /// named volume at `/var/lib/xtdb`, captures combined stdout and stderr,
    /// requires a zero exit status, and is removed before this method returns
    /// on success and on failure.
    ///
    /// # Errors
    ///
    /// Returns an error when random bytes cannot be generated, the pinned image
    /// reference cannot be parsed, the helper container cannot start, logs
    /// cannot be read, the script does not exit with status zero within the
    /// helper timeout, or helper-container removal fails.
    pub async fn run_shell(&self, script: &str) -> TestResult<String> {
        let instance_token = generate_hex_token()?;
        let image = crate::images::generic_image(crate::images::XTDB).map_err(|error| {
            test_error(format!("failed to parse xtdb image reference: {error}"))
        })?;
        let request = build_volume_shell_request(image, &self.inner.name, &instance_token, script);
        let container = request.start().await.map_err(|error| {
            test_error(format!(
                "failed to start xtdb volume shell container: {error}"
            ))
        })?;
        let outcome = read_volume_shell_output(&container).await;
        let cleanup = container.rm().await;
        match (outcome, cleanup) {
            (Ok(output), Ok(())) => Ok(output),
            (Ok(_), Err(error)) => Err(test_error(format!(
                "failed to remove xtdb volume shell container: {error}"
            ))),
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(cleanup_error)) => Err(test_error(format!(
                "{error}; failed to remove xtdb volume shell container: {cleanup_error}"
            ))),
        }
    }
}

fn build_volume_shell_request(
    image: GenericImage,
    volume_name: &str,
    instance_token: &str,
    script: &str,
) -> ContainerRequest<GenericImage> {
    image
        .with_entrypoint(VOLUME_SHELL_ENTRYPOINT)
        .with_mount(Mount::volume_mount(volume_name, DATA_DIRECTORY_PATH))
        .with_container_name(format_volume_shell_container_name(instance_token))
        .with_host_config_modifier(|host_config| host_config.publish_all_ports = Some(false))
        .with_label(SERVICE_LABEL_KEY, SERVICE_LABEL_VALUE)
        .with_label(INSTANCE_LABEL_KEY, instance_token)
        .with_label(ROLE_LABEL_KEY, VOLUME_SHELL_ROLE_LABEL_VALUE)
        .with_label(VOLUME_LABEL_KEY, volume_name)
        .with_cmd(["-c", script])
}

async fn read_volume_shell_output(container: &ContainerAsync<GenericImage>) -> TestResult<String> {
    let exit_code = wait_for_volume_shell_exit(container).await?;
    let (stdout, stderr) = read_logs(container).await?;
    let output = combine_logs(&stdout, &stderr);
    match exit_code {
        Some(0) => Ok(output),
        exit_code => Err(volume_shell_failure_error(exit_code, &output)),
    }
}

async fn wait_for_volume_shell_exit(
    container: &ContainerAsync<GenericImage>,
) -> TestResult<Option<i64>> {
    let deadline = tokio::time::Instant::now() + VOLUME_SHELL_TIMEOUT;
    loop {
        match container.exit_code().await {
            Ok(Some(exit_code)) => return Ok(Some(exit_code)),
            Ok(None) => {}
            Err(error) => {
                return Err(test_error(format!(
                    "failed to inspect xtdb volume shell container exit code: {error}"
                )));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep_until(tokio::time::Instant::now() + VOLUME_SHELL_POLL_INTERVAL).await;
    }
}

fn volume_shell_failure_error(exit_code: Option<i64>, output: &str) -> crate::TestError {
    match exit_code {
        Some(code) => test_error(format!(
            "xtdb volume shell command failed with exit code {code}: {output}"
        )),
        None => test_error(format!(
            "xtdb volume shell command did not report a status code within {}s: {output}",
            VOLUME_SHELL_TIMEOUT.as_secs()
        )),
    }
}

async fn remove_named_volume(name: &str) -> TestResult<()> {
    let docker = docker_client_instance().await.map_err(|error| {
        test_error(format!(
            "failed to initialize docker client for xtdb volume removal: {error}"
        ))
    })?;
    let options = RemoveVolumeOptionsBuilder::new().force(true).build();
    docker
        .remove_volume(name, Some(options))
        .await
        .map_err(|error| test_error(format!("failed to remove xtdb volume {name}: {error}")))
}

fn report_volume_removal_error(result: TestResult<()>) {
    if let Err(error) = result {
        eprintln!("{error}");
    }
}

fn remove_named_volume_after_drop(name: String) {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                let result =
                    tokio::task::block_in_place(|| handle.block_on(remove_named_volume(&name)));
                report_volume_removal_error(result);
            }
            _ => remove_named_volume_in_dedicated_thread(name),
        },
        Err(_) => remove_named_volume_in_dedicated_thread(name),
    }
}

fn remove_named_volume_in_dedicated_thread(name: String) {
    let display_name = name.clone();
    let spawned = std::thread::Builder::new()
        .name("xtdb-volume-drop".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("failed to create xtdb volume removal runtime for {name}: {error}");
                    return;
                }
            };
            let result = runtime.block_on(remove_named_volume(&name));
            report_volume_removal_error(result);
        });
    match spawned {
        Ok(thread_handle) => {
            if thread_handle.join().is_err() {
                eprintln!("xtdb volume removal thread panicked for {display_name}");
            }
        }
        Err(error) => {
            eprintln!("failed to spawn xtdb volume removal thread for {display_name}: {error}");
        }
    }
}

/// Options controlling how [`XtdbFixture`] starts an XTDB container.
#[derive(Clone)]
pub struct XtdbLaunchOptions {
    /// Configuration mode and embedded fixture payload.
    pub mode: XtdbMode,
    /// Caller network to attach to; `None` creates an owned unique network.
    pub network_name: Option<String>,
    /// Required Kafka/S3 settings for remote modes.
    pub kafka_s3: Option<XtdbKafkaS3>,
    /// Optional named volume mounted at `/var/lib/xtdb`.
    pub volume: Option<XtdbVolume>,
    /// Whether to mount a memory-backed tmpfs at `/var/lib/xtdb`. Mutually
    /// exclusive with [`Self::volume`].
    pub tmpfs_data: bool,
    /// Optional non-empty database skip list for `XTDB_SKIP_DBS`.
    pub skip_databases: Option<String>,
    /// Additional container environment entries applied after fixed entries.
    pub extra_environment: Vec<(String, String)>,
}

impl XtdbLaunchOptions {
    /// Creates options for `mode` without a network, volume or remote settings.
    #[must_use]
    pub fn new(mode: XtdbMode) -> Self {
        Self {
            mode,
            network_name: None,
            kafka_s3: None,
            volume: None,
            tmpfs_data: false,
            skip_databases: None,
            extra_environment: Vec::new(),
        }
    }

    /// Creates options for the default local mode.
    #[must_use]
    pub fn local() -> Self {
        Self::new(XtdbMode::Local)
    }

    /// Creates options for `KafkaS3` mode with the provided network settings.
    #[must_use]
    pub fn kafka_s3(settings: XtdbKafkaS3) -> Self {
        Self::new(XtdbMode::KafkaS3).with_kafka_s3(settings)
    }

    /// Sets the configuration mode.
    #[must_use]
    pub fn with_mode(mut self, mode: XtdbMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the Kafka/S3 network settings.
    #[must_use]
    pub fn with_kafka_s3(mut self, settings: XtdbKafkaS3) -> Self {
        self.kafka_s3 = Some(settings);
        self
    }

    /// Sets the caller-provided Docker network name.
    #[must_use]
    pub fn with_network(mut self, network_name: impl Into<String>) -> Self {
        self.network_name = Some(network_name.into());
        self
    }

    /// Sets the named persistent volume.
    #[must_use]
    pub fn with_volume(mut self, volume: XtdbVolume) -> Self {
        self.volume = Some(volume);
        self
    }

    /// Uses a memory-backed tmpfs at `/var/lib/xtdb` instead of a volume.
    ///
    /// This avoids container-filesystem fsync latency for fsync-sensitive
    /// benchmarks. Data is discarded when the container is removed.
    #[must_use]
    pub fn with_tmpfs_data(mut self) -> Self {
        self.tmpfs_data = true;
        self
    }

    /// Sets the `XTDB_SKIP_DBS` value.
    #[must_use]
    pub fn with_skip_databases(mut self, databases: impl Into<String>) -> Self {
        self.skip_databases = Some(databases.into());
        self
    }

    /// Adds one extra container environment entry.
    #[must_use]
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_environment.push((name.into(), value.into()));
        self
    }

    /// Validates options before any Docker resource is allocated.
    ///
    /// # Errors
    ///
    /// Returns an error when a remote mode lacks Kafka/S3 settings or has
    /// empty or loopback network endpoints, when the network name is empty or
    /// a reserved Docker network mode, or when an extra environment name is
    /// empty.
    pub fn validate(&self) -> TestResult<()> {
        if let Some(network_name) = &self.network_name {
            validate_network_name(network_name)?;
        }
        if let Some(settings) = &self.kafka_s3 {
            validate_kafka_s3(&self.mode, settings)?;
        } else if self.mode.requires_kafka_s3() {
            return Err(test_error(format!(
                "XTDB mode {} requires Kafka/S3 settings",
                self.mode.label()
            )));
        }
        if self.tmpfs_data && self.volume.is_some() {
            return Err(test_error(
                "tmpfs data directory cannot be combined with a named volume",
            ));
        }
        if self
            .extra_environment
            .iter()
            .any(|(name, _)| name.trim().is_empty())
        {
            return Err(test_error(
                "extra environment variable name must not be empty",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for XtdbLaunchOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_names: Vec<&str> = self
            .extra_environment
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        formatter
            .debug_struct("XtdbLaunchOptions")
            .field("mode", &self.mode)
            .field("network_name", &self.network_name)
            .field("kafka_s3", &self.kafka_s3)
            .field("volume", &self.volume)
            .field("tmpfs_data", &self.tmpfs_data)
            .field("skip_databases", &self.skip_databases)
            .field("extra_environment_names", &extra_names)
            .finish()
    }
}

/// Running XTDB container with typed endpoints and metadata.
///
/// Dropping the fixture removes the container, its anonymous `/var/lib/xtdb`
/// volume (when neither a named volume nor tmpfs was supplied) and any
/// fixture-owned network. A named volume handle is released only after the
/// container is removed.
pub struct XtdbFixture {
    container: ContainerAsync<GenericImage>,
    configuration: XtdbConfig,
    mode: XtdbMode,
    network_name: String,
    volume: Option<XtdbVolume>,
    secrets: Vec<String>,
}

impl fmt::Debug for XtdbFixture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XtdbFixture")
            .field("container_id", &self.container.id())
            .field("network_name", &self.network_name)
            .field("mode", &self.mode)
            .field("volume_name", &self.volume_name())
            .field("config", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl XtdbFixture {
    /// Starts an XTDB node in `Local` mode on a unique owned network.
    ///
    /// # Errors
    ///
    /// Returns an error when the pinned image cannot be parsed or started, an
    /// endpoint cannot be resolved, readiness does not succeed within the
    /// startup timeout, or random bytes cannot be generated. Created resources
    /// are removed on drop.
    pub async fn start() -> TestResult<Self> {
        Self::start_with(XtdbLaunchOptions::local()).await
    }

    /// Starts an XTDB node in `Local` mode on a unique owned network.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`XtdbFixture::start`].
    pub async fn start_local() -> TestResult<Self> {
        Self::start().await
    }

    /// Starts an XTDB node in `Local` mode on `network_name`.
    ///
    /// A caller-owned existing network is preserved; an absent network is
    /// created and owned by the fixture.
    ///
    /// # Errors
    ///
    /// Returns an error when `network_name` is empty or startup fails.
    pub async fn start_on_network(network_name: &str) -> TestResult<Self> {
        Self::start_with(XtdbLaunchOptions::local().with_network(network_name)).await
    }

    /// Starts an XTDB node in `KafkaS3` mode on `network_name`.
    ///
    /// # Errors
    ///
    /// Returns an error when `network_name` or the settings are invalid or
    /// startup fails.
    pub async fn start_kafka_s3(network_name: &str, settings: XtdbKafkaS3) -> TestResult<Self> {
        Self::start_with(XtdbLaunchOptions::kafka_s3(settings).with_network(network_name)).await
    }

    /// Starts an XTDB node with explicit launch options.
    ///
    /// Options are validated before any Docker resource is allocated.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, the image cannot be parsed or
    /// started, an endpoint cannot be resolved, readiness fails within the
    /// startup timeout, or random bytes cannot be generated. Errors redact
    /// configured credentials; created resources are removed on drop.
    pub async fn start_with(options: XtdbLaunchOptions) -> TestResult<Self> {
        options.validate()?;
        let XtdbLaunchOptions {
            mode,
            network_name,
            kafka_s3,
            volume,
            tmpfs_data,
            skip_databases,
            extra_environment,
        } = options;
        let secrets = collect_secret_values(kafka_s3.as_ref(), &extra_environment);
        let instance_token = generate_hex_token()?;
        let network_name = match network_name {
            Some(name) => name,
            None => format_network_name(&instance_token),
        };
        let volume_name = volume.as_ref().map(|handle| handle.name().to_owned());
        let image = crate::images::generic_image(crate::images::XTDB).map_err(|error| {
            container_error("failed to parse xtdb image reference", error, &secrets)
        })?;
        let request = build_container_request(
            image,
            &ContainerRequestInput {
                instance_token: &instance_token,
                mode,
                network_name: &network_name,
                kafka_s3: kafka_s3.as_ref(),
                volume_name: volume_name.as_deref(),
                tmpfs_data,
                skip_databases: skip_databases.as_deref(),
                extra_environment: &extra_environment,
            },
        )
        .map_err(|error| {
            container_error("failed to build xtdb container request", error, &secrets)
        })?;
        let container = request
            .start()
            .await
            .map_err(|error| container_error("failed to start xtdb container", error, &secrets))?;
        let pgwire_endpoint = container
            .get_endpoint(PGWIRE_PORT.tcp())
            .await
            .map_err(|error| {
                container_error("failed to resolve xtdb pgwire endpoint", error, &secrets)
            })?;
        let health_endpoint = container
            .get_endpoint(HEALTH_PORT.tcp())
            .await
            .map_err(|error| {
                container_error("failed to resolve xtdb health endpoint", error, &secrets)
            })?;
        wait_until_ready(&container, pgwire_endpoint, &secrets).await?;
        let configuration = XtdbConfig {
            pgwire_endpoint,
            health_endpoint,
        };
        Ok(Self {
            container,
            configuration,
            mode,
            network_name,
            volume,
            secrets,
        })
    }

    /// Returns the typed loopback pgwire and health endpoints.
    #[must_use]
    pub fn config(&self) -> &XtdbConfig {
        &self.configuration
    }

    /// Returns the configuration mode used to start the node.
    #[must_use]
    pub fn mode(&self) -> XtdbMode {
        self.mode
    }

    /// Returns the Docker container identifier.
    #[must_use]
    pub fn container_id(&self) -> &str {
        self.container.id()
    }

    /// Returns the Docker network name the container is attached to.
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the named volume name when a persistent volume was supplied.
    #[must_use]
    pub fn volume_name(&self) -> Option<&str> {
        self.volume.as_ref().map(XtdbVolume::name)
    }

    /// Returns trimmed combined stdout and stderr logs from the container
    /// with configured credentials redacted.
    ///
    /// # Errors
    ///
    /// Returns an error when either log stream cannot be read.
    pub async fn logs(&self) -> TestResult<String> {
        let (stdout, stderr) = read_logs(&self.container).await?;
        Ok(redact_fixture_logs(&stdout, &stderr, &self.secrets))
    }
}

fn validate_network_name(network_name: &str) -> TestResult<()> {
    let trimmed = network_name.trim();
    if trimmed.is_empty() {
        return Err(test_error("network name must not be empty"));
    }
    if matches!(trimmed, "default" | "bridge" | "host" | "none") {
        return Err(test_error(format!(
            "network name must not be a reserved Docker network mode: {trimmed}"
        )));
    }
    if trimmed.starts_with("container:") {
        return Err(test_error(
            "network name must not use the container: network mode",
        ));
    }
    Ok(())
}

fn validate_kafka_s3(mode: &XtdbMode, settings: &XtdbKafkaS3) -> TestResult<()> {
    let required_fields = [
        ("Kafka bootstrap servers", &settings.kafka_bootstrap_servers),
        ("S3 region", &settings.region),
        ("S3 access key identifier", &settings.access_key_id),
        ("S3 secret access key", &settings.secret_access_key),
    ];
    for (label, value) in required_fields {
        if value.trim().is_empty() {
            return Err(test_error(format!("{label} must not be empty")));
        }
    }
    if *mode == XtdbMode::KafkaS3 {
        let kafka_s3_fields = [
            ("S3 endpoint", &settings.s3_endpoint),
            ("S3 bucket", &settings.bucket),
            ("Kafka log topic", &settings.log_topic),
            ("Kafka replica log topic", &settings.replica_log_topic),
        ];
        for (label, value) in kafka_s3_fields {
            if value.trim().is_empty() {
                return Err(test_error(format!("{label} must not be empty")));
            }
        }
    }
    for endpoint in settings.kafka_bootstrap_servers.split(',') {
        validate_network_endpoint("Kafka bootstrap servers", endpoint)?;
    }
    if !settings.s3_endpoint.trim().is_empty() {
        validate_network_endpoint("S3 endpoint", &settings.s3_endpoint)?;
    }
    Ok(())
}

fn validate_network_endpoint(label: &str, endpoint: &str) -> TestResult<()> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(test_error(format!("{label} must not be empty")));
    }
    let without_scheme = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint);
    let authority = match without_scheme.split('/').next() {
        Some(value) => value,
        None => without_scheme,
    };
    let host = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split(']').next() {
            Some(value) => value,
            None => rest,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((value, _)) => value,
            None => authority,
        }
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Err(test_error(format!(
            "{label} must use a shared-network host, not loopback"
        )));
    }
    if let Ok(address) = host.parse::<IpAddr>()
        && address.is_loopback()
    {
        return Err(test_error(format!(
            "{label} must use a shared-network host, not loopback"
        )));
    }
    Ok(())
}

fn ensure_kafka_s3(mode: XtdbMode, settings: Option<&XtdbKafkaS3>) -> TestResult<&XtdbKafkaS3> {
    match settings {
        Some(value) => Ok(value),
        None => Err(test_error(format!(
            "XTDB mode {} requires Kafka/S3 settings",
            mode.label()
        ))),
    }
}

fn environment_entries(
    mode: XtdbMode,
    kafka_s3: Option<&XtdbKafkaS3>,
    skip_databases: Option<&str>,
    extra_environment: &[(String, String)],
) -> TestResult<Vec<(String, String)>> {
    let mut entries = Vec::new();
    entries.push((NO_PROXY_ENV.to_owned(), NO_PROXY_VALUE.to_owned()));
    entries.push((LOWERCASE_NO_PROXY_ENV.to_owned(), NO_PROXY_VALUE.to_owned()));
    if mode.requires_kafka_s3() {
        let settings = ensure_kafka_s3(mode, kafka_s3)?;
        validate_kafka_s3(&mode, settings)?;
        entries.push((
            KAFKA_BOOTSTRAP_SERVERS_ENV.to_owned(),
            settings.kafka_bootstrap_servers.clone(),
        ));
        if mode == XtdbMode::KafkaS3 {
            entries.push((KAFKA_LOG_TOPIC_ENV.to_owned(), settings.log_topic.clone()));
            entries.push((
                KAFKA_REPLICA_LOG_TOPIC_ENV.to_owned(),
                settings.replica_log_topic.clone(),
            ));
            entries.push((S3_BUCKET_ENV.to_owned(), settings.bucket.clone()));
            entries.push((S3_ENDPOINT_ENV.to_owned(), settings.s3_endpoint.clone()));
        }
        entries.push((AWS_REGION_ENV.to_owned(), settings.region.clone()));
        entries.push((
            AWS_ACCESS_KEY_ID_ENV.to_owned(),
            settings.access_key_id.clone(),
        ));
        entries.push((
            AWS_SECRET_ACCESS_KEY_ENV.to_owned(),
            settings.secret_access_key.clone(),
        ));
    }
    if let Some(databases) = skip_databases
        && !databases.trim().is_empty()
    {
        entries.push((SKIP_DATABASES_ENV.to_owned(), databases.to_owned()));
    }
    for (name, value) in extra_environment {
        entries.push((name.clone(), value.clone()));
    }
    Ok(entries)
}

fn config_copy_target() -> CopyTargetOptions {
    CopyTargetOptions::new(CONFIG_PATH).with_mode(CONFIG_MODE)
}

struct ContainerRequestInput<'a> {
    instance_token: &'a str,
    mode: XtdbMode,
    network_name: &'a str,
    kafka_s3: Option<&'a XtdbKafkaS3>,
    volume_name: Option<&'a str>,
    tmpfs_data: bool,
    skip_databases: Option<&'a str>,
    extra_environment: &'a [(String, String)],
}

fn build_container_request(
    image: GenericImage,
    input: &ContainerRequestInput<'_>,
) -> TestResult<ContainerRequest<GenericImage>> {
    let environment = environment_entries(
        input.mode,
        input.kafka_s3,
        input.skip_databases,
        input.extra_environment,
    )?;
    let tmpfs_data = input.tmpfs_data;
    let mut request = image
        .with_exposed_port(PGWIRE_PORT.tcp())
        .with_exposed_port(HEALTH_PORT.tcp())
        .with_host_config_modifier(move |host_config| {
            restrict_ports_to_loopback(host_config);
            if tmpfs_data {
                configure_data_tmpfs(host_config);
            }
        })
        .with_container_name(format_container_name(input.instance_token))
        .with_label(SERVICE_LABEL_KEY, SERVICE_LABEL_VALUE)
        .with_label(INSTANCE_LABEL_KEY, input.instance_token)
        .with_label(MODE_LABEL_KEY, input.mode.label())
        .with_network(NetworkAttachment::new(input.network_name))
        .with_cmd(["-f", CONFIG_PATH])
        .with_startup_timeout(STARTUP_TIMEOUT)
        .with_copy_to(config_copy_target(), input.mode.fixture_bytes());
    if let Some(volume_name) = input.volume_name {
        request = request.with_mount(Mount::volume_mount(volume_name, DATA_DIRECTORY_PATH));
    }
    for (name, value) in environment {
        request = request.with_env_var(name, value);
    }
    Ok(request)
}

fn restrict_ports_to_loopback(host_config: &mut HostConfig) {
    host_config.publish_all_ports = Some(false);
    let bindings = host_config.port_bindings.get_or_insert_with(HashMap::new);
    for port in [PGWIRE_PORT, HEALTH_PORT] {
        bindings.insert(
            format!("{port}/tcp"),
            Some(vec![PortBinding {
                host_ip: Some(LOOPBACK_HOST.to_owned()),
                host_port: Some(String::new()),
            }]),
        );
    }
}

fn configure_data_tmpfs(host_config: &mut HostConfig) {
    let tmpfs = host_config.tmpfs.get_or_insert_with(HashMap::new);
    tmpfs.insert(
        DATA_DIRECTORY_PATH.to_owned(),
        DATA_TMPFS_OPTIONS.to_owned(),
    );
}

async fn wait_until_ready(
    container: &ContainerAsync<GenericImage>,
    pgwire_endpoint: SocketAddr,
    secrets: &[String],
) -> TestResult<()> {
    let last_probe = Arc::new(Mutex::new(String::from("not started")));
    let readiness = async {
        loop {
            match container.exit_code().await {
                Ok(Some(exit_code)) => {
                    let probe_status = last_probe_status(&last_probe);
                    return Err(readiness_error(
                        container,
                        &format!(
                            "xtdb container exited before readiness with exit code {exit_code}"
                        ),
                        &probe_status,
                        secrets,
                    )
                    .await);
                }
                Ok(None) => {}
                Err(error) => {
                    let probe_status = last_probe_status(&last_probe);
                    return Err(readiness_error(
                        container,
                        &format!("failed to inspect xtdb container exit code: {error}"),
                        &probe_status,
                        secrets,
                    )
                    .await);
                }
            }

            match read_logs(container).await {
                Ok((stdout, stderr)) => {
                    if logs_contain_node_started(&stdout, &stderr) {
                        let probe = tokio::time::timeout(
                            PROBE_TIMEOUT,
                            tokio::net::TcpStream::connect(pgwire_endpoint),
                        )
                        .await;
                        match probe {
                            Ok(Ok(_stream)) => return Ok(()),
                            Ok(Err(error)) => record_last_probe(
                                &last_probe,
                                format!("pgwire tcp connect failed: {error}"),
                            ),
                            Err(_) => record_last_probe(
                                &last_probe,
                                format!(
                                    "pgwire tcp connect timed out after {}ms",
                                    PROBE_TIMEOUT.as_millis()
                                ),
                            ),
                        }
                    } else {
                        record_last_probe(
                            &last_probe,
                            "waiting for Node started log message".to_owned(),
                        );
                    }
                }
                Err(error) => {
                    record_last_probe(
                        &last_probe,
                        format!("failed to read container logs: {error}"),
                    );
                }
            }

            tokio::time::sleep_until(tokio::time::Instant::now() + READINESS_RETRY_INTERVAL).await;
        }
    };

    match tokio::time::timeout(STARTUP_TIMEOUT, readiness).await {
        Ok(result) => result,
        Err(_) => {
            let probe_status = last_probe_status(&last_probe);
            Err(readiness_error(
                container,
                &format!(
                    "xtdb node did not become ready within {}s",
                    STARTUP_TIMEOUT.as_secs()
                ),
                &probe_status,
                secrets,
            )
            .await)
        }
    }
}

fn record_last_probe(last_probe: &Mutex<String>, status: String) {
    if let Ok(mut guard) = last_probe.lock() {
        *guard = status;
    }
}

fn last_probe_status(last_probe: &Mutex<String>) -> String {
    match last_probe.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => "probe status unavailable".to_owned(),
    }
}

async fn readiness_error(
    container: &ContainerAsync<GenericImage>,
    message: &str,
    last_probe: &str,
    secrets: &[String],
) -> crate::TestError {
    let container_logs = match read_logs(container).await {
        Ok((stdout, stderr)) => combine_logs(&stdout, &stderr),
        Err(error) => format!("unavailable: {error}"),
    };
    let message =
        format!("{message}; last pgwire probe: {last_probe}; container logs: {container_logs}");
    test_error(redact_secrets(&message, secrets))
}

async fn read_logs(container: &ContainerAsync<GenericImage>) -> TestResult<(String, String)> {
    let stdout = container
        .stdout_to_vec()
        .await
        .map_err(|error| test_error(format!("failed to read container stdout logs: {error}")))?;
    let stderr = container
        .stderr_to_vec()
        .await
        .map_err(|error| test_error(format!("failed to read container stderr logs: {error}")))?;
    Ok((
        String::from_utf8_lossy(&stdout).trim().to_owned(),
        String::from_utf8_lossy(&stderr).trim().to_owned(),
    ))
}

fn combine_logs(stdout: &str, stderr: &str) -> String {
    let stdout = stdout.trim();
    let stderr = stderr.trim();
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.to_owned(),
        (true, false) => stderr.to_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

fn logs_contain_node_started(stdout: &str, stderr: &str) -> bool {
    stdout.contains(NODE_STARTED_MESSAGE) || stderr.contains(NODE_STARTED_MESSAGE)
}

fn redact_fixture_logs(stdout: &str, stderr: &str, secrets: &[String]) -> String {
    let redacted_stdout = redact_secrets(stdout, secrets);
    let redacted_stderr = redact_secrets(stderr, secrets);
    combine_logs(&redacted_stdout, &redacted_stderr)
}

fn collect_secret_values(
    kafka_s3: Option<&XtdbKafkaS3>,
    extra_environment: &[(String, String)],
) -> Vec<String> {
    let mut values = Vec::new();
    if let Some(settings) = kafka_s3 {
        values.push(settings.access_key_id.clone());
        values.push(settings.secret_access_key.clone());
    }
    for (name, value) in extra_environment {
        let uppercase = name.to_ascii_uppercase();
        if !value.is_empty()
            && SENSITIVE_ENVIRONMENT_MARKERS
                .iter()
                .any(|marker| uppercase.contains(marker))
        {
            values.push(value.clone());
        }
    }
    values
}

fn redact_secrets(input: &str, secrets: &[String]) -> String {
    let mut redacted = input.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            redacted = redacted.replace(secret, REDACTED);
        }
    }
    redacted
}

fn container_error(
    context: &str,
    error: impl fmt::Display,
    secrets: &[String],
) -> crate::TestError {
    test_error(format!(
        "{context}: {}",
        redact_secrets(&error.to_string(), secrets)
    ))
}

fn format_http_url(endpoint: SocketAddr) -> String {
    let host = match endpoint.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    };
    format!("http://{host}:{}", endpoint.port())
}

fn format_container_name(instance_token: &str) -> String {
    format!("{CONTAINER_NAME_PREFIX}{instance_token}")
}

fn format_network_name(instance_token: &str) -> String {
    format!("{NETWORK_NAME_PREFIX}{instance_token}")
}

fn format_volume_name(instance_token: &str) -> String {
    format!("{VOLUME_NAME_PREFIX}{instance_token}")
}

fn format_volume_shell_container_name(instance_token: &str) -> String {
    format!("{VOLUME_SHELL_CONTAINER_NAME_PREFIX}{instance_token}")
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{Ipv4Addr, Ipv6Addr};

    use testcontainers::Image;
    use testcontainers::core::MountType;

    use super::*;
    use crate::kafka::KafkaConfig;
    use crate::seaweedfs::{SeaweedFsCredentials, SeaweedFsPerimeter};

    fn fake_kafka_s3(access_key_id: String, secret_access_key: String) -> XtdbKafkaS3 {
        XtdbKafkaS3 {
            kafka_bootstrap_servers: crate::kafka::NETWORK_BOOTSTRAP_SERVERS.to_owned(),
            s3_endpoint: S3_NETWORK_ENDPOINT.to_owned(),
            bucket: S3_BUCKET.to_owned(),
            region: crate::seaweedfs::S3_REGION.to_owned(),
            access_key_id,
            secret_access_key,
            log_topic: KAFKA_LOG_TOPIC.to_owned(),
            replica_log_topic: KAFKA_REPLICA_LOG_TOPIC.to_owned(),
        }
    }

    fn environment_map(entries: Vec<(String, String)>) -> TestResult<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for (name, value) in entries {
            if map.insert(name.clone(), value).is_some() {
                return Err(test_error(format!("duplicate environment entry: {name}")));
            }
        }
        Ok(map)
    }

    fn sample_image() -> TestResult<GenericImage> {
        crate::images::generic_image(crate::images::XTDB)
    }

    #[test]
    fn constants_match_canonical_values() -> TestResult<()> {
        assert_eq!(PGWIRE_PORT, 5432);
        assert_eq!(HEALTH_PORT, 8080);
        assert_eq!(S3_BUCKET, "xfeat-xtdb");
        assert_eq!(S3_BUCKET, crate::seaweedfs::XTDB_BUCKET);
        assert_eq!(S3_NETWORK_ENDPOINT, "http://seaweedfs:8333");
        assert_eq!(
            S3_NETWORK_ENDPOINT,
            format!(
                "http://{}:{}",
                crate::seaweedfs::DATA_NETWORK_ALIAS,
                crate::seaweedfs::S3_PORT
            )
        );
        assert_eq!(KAFKA_LOG_TOPIC, "xtdb-log");
        assert_eq!(KAFKA_REPLICA_LOG_TOPIC, "xtdb-log-replica");
        assert_eq!(SERVICE_LABEL_VALUE, "xtdb");
        assert_eq!(CONFIG_PATH, "/tmp/xtdb-config.yaml");
        Ok(())
    }

    #[test]
    fn modes_map_to_embedded_fixtures_labels_and_remote_flags() -> TestResult<()> {
        let modes = [
            XtdbMode::Local,
            XtdbMode::LocalFastIndexer,
            XtdbMode::KafkaS3,
            XtdbMode::KafkaS3Secondary,
            XtdbMode::Recovery,
            XtdbMode::Authz,
        ];
        let mut labels = BTreeSet::new();
        for mode in modes {
            assert!(labels.insert(mode.label()), "mode labels must be distinct");
            let bytes = mode.fixture_bytes();
            assert!(!bytes.is_empty(), "embedded fixture must not be empty");
            std::str::from_utf8(bytes)
                .map_err(|error| test_error(format!("fixture must be utf-8: {error}")))?;
        }
        assert_eq!(
            modes
                .iter()
                .filter(|mode| mode.requires_kafka_s3())
                .copied()
                .collect::<Vec<_>>(),
            vec![
                XtdbMode::KafkaS3,
                XtdbMode::KafkaS3Secondary,
                XtdbMode::Recovery
            ]
        );

        let local = std::str::from_utf8(XtdbMode::Local.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        assert!(local.contains("log: !Local"));
        assert!(local.contains("storage: !Local"));
        assert!(local.contains("port: 5432"));
        assert!(local.contains("port: 8080"));
        assert!(!local.contains("!Env"));

        let fast = std::str::from_utf8(XtdbMode::LocalFastIndexer.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        assert!(fast.contains("log: !Local"));
        assert!(fast.contains("storage: !Local"));
        assert!(fast.contains("rowsPerBlock: 2"));
        assert!(fast.contains("flushDuration: PT1S"));
        assert!(!fast.contains("!Env"));

        let kafka_s3 = std::str::from_utf8(XtdbMode::KafkaS3.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        for expected in [
            "flightSql",
            "!Kafka",
            "!Remote",
            "!S3",
            "KAFKA_BOOTSTRAP_SERVERS",
            "XTDB_LOG_TOPIC",
            "XTDB_REPLICA_LOG_TOPIC",
            "XTDB_S3_BUCKET",
            "XTDB_S3_ENDPOINT",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                kafka_s3.contains(expected),
                "KafkaS3 fixture must contain {expected}"
            );
        }

        let secondary = std::str::from_utf8(XtdbMode::KafkaS3Secondary.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        assert!(secondary.contains("!Kafka"));
        assert!(secondary.contains("!S3"));
        assert!(secondary.contains("KAFKA_BOOTSTRAP_SERVERS"));
        assert!(secondary.contains("AWS_ACCESS_KEY_ID"));
        assert!(secondary.contains("AWS_SECRET_ACCESS_KEY"));
        assert!(secondary.contains("rowsPerBlock: 2"));
        assert!(!secondary.contains("XTDB_LOG_TOPIC"));
        assert!(!secondary.contains("log: !Local"));
        assert!(!secondary.contains("storage: !Local"));

        let recovery = std::str::from_utf8(XtdbMode::Recovery.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        assert!(recovery.contains("/var/lib/xtdb/primary/log"));
        assert!(recovery.contains("!Kafka"));
        assert!(recovery.contains("!S3"));
        assert!(recovery.contains("KAFKA_BOOTSTRAP_SERVERS"));
        assert!(recovery.contains("AWS_ACCESS_KEY_ID"));
        assert!(recovery.contains("AWS_SECRET_ACCESS_KEY"));

        let authz = std::str::from_utf8(XtdbMode::Authz.fixture_bytes())
            .map_err(|error| test_error(error.to_string()))?;
        assert!(authz.contains("authn: !UserList"));
        assert!(authz.contains("argon2id"));
        assert!(!authz.contains("!Env"));
        Ok(())
    }

    #[test]
    fn config_accessors_and_urls_support_ipv4_and_ipv6() {
        let ipv4 = XtdbConfig {
            pgwire_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234),
            health_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41235),
        };
        assert_eq!(ipv4.pgwire_port(), 41234);
        assert_eq!(ipv4.pgwire_host(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(ipv4.health_url(), "http://127.0.0.1:41235");
        assert_eq!(
            ipv4.url("/healthz/alive"),
            "http://127.0.0.1:41235/healthz/alive"
        );
        assert_eq!(
            ipv4.url("healthz/started"),
            "http://127.0.0.1:41235/healthz/started"
        );
        assert_eq!(ipv4.metrics_url(), "http://127.0.0.1:41235/metrics");
        assert_eq!(ipv4.clone(), ipv4);
        let debug_output = format!("{ipv4:?}");
        assert!(debug_output.contains("127.0.0.1:41234"));
        assert!(debug_output.contains("127.0.0.1:41235"));

        let ipv6 = XtdbConfig {
            pgwire_endpoint: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51234),
            health_endpoint: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51235),
        };
        assert_eq!(ipv6.pgwire_port(), 51234);
        assert_eq!(ipv6.pgwire_host(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(ipv6.health_url(), "http://[::1]:51235");
        assert_eq!(
            ipv6.url("/healthz/alive"),
            "http://[::1]:51235/healthz/alive"
        );
        assert_eq!(ipv6.metrics_url(), "http://[::1]:51235/metrics");
    }

    #[test]
    fn host_config_modifier_publishes_only_dynamic_loopback_xtdb_ports() -> TestResult<()> {
        let mut host_config = HostConfig::default();
        restrict_ports_to_loopback(&mut host_config);
        assert_eq!(host_config.publish_all_ports, Some(false));
        let bindings = host_config
            .port_bindings
            .as_ref()
            .ok_or_else(|| test_error("port bindings must be configured"))?;
        assert_eq!(bindings.len(), 2, "only pgwire and health may be bound");
        for port in [PGWIRE_PORT, HEALTH_PORT] {
            let entries = bindings
                .get(&format!("{port}/tcp"))
                .ok_or_else(|| test_error(format!("port binding {port} must be present")))?
                .as_ref()
                .ok_or_else(|| test_error(format!("port binding {port} list must be present")))?;
            assert_eq!(entries.len(), 1, "port must have one host binding");
            let binding = entries
                .first()
                .ok_or_else(|| test_error("port binding must exist"))?;
            assert_eq!(binding.host_ip.as_deref(), Some("127.0.0.1"));
            assert_eq!(binding.host_port.as_deref(), Some(""));
        }
        Ok(())
    }

    #[test]
    fn container_request_sets_identity_network_config_copy_cmd_and_ports() -> TestResult<()> {
        let token = generate_hex_token()?;
        let network_name = format_network_name(&token);
        let image = sample_image()?;
        let request = build_container_request(
            image,
            &ContainerRequestInput {
                instance_token: &token,
                mode: XtdbMode::Local,
                network_name: &network_name,
                kafka_s3: None,
                volume_name: None,
                tmpfs_data: false,
                skip_databases: None,
                extra_environment: &[],
            },
        )?;

        assert_eq!(request.descriptor(), crate::images::XTDB);
        assert_eq!(
            request.container_name().as_deref(),
            Some(format_container_name(&token).as_str())
        );
        assert_eq!(
            request.labels().get(SERVICE_LABEL_KEY).map(String::as_str),
            Some(SERVICE_LABEL_VALUE)
        );
        assert_eq!(
            request.labels().get(INSTANCE_LABEL_KEY).map(String::as_str),
            Some(token.as_str())
        );
        assert_eq!(
            request.labels().get(MODE_LABEL_KEY).map(String::as_str),
            Some(XtdbMode::Local.label())
        );
        assert_eq!(request.networks().len(), 1);
        let attachment = request
            .networks()
            .first()
            .ok_or_else(|| test_error("network attachment must be present"))?;
        assert_eq!(attachment.name(), network_name);
        assert!(
            attachment.aliases().is_empty(),
            "default fixture container must not add network aliases"
        );
        assert_eq!(
            request
                .cmd()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
            vec!["-f".to_owned(), CONFIG_PATH.to_owned()]
        );
        assert_eq!(request.entrypoint(), request.image().entrypoint());
        assert_eq!(
            request.expose_ports(),
            &[PGWIRE_PORT.tcp(), HEALTH_PORT.tcp()]
        );
        assert_eq!(request.startup_timeout(), Some(STARTUP_TIMEOUT));
        assert_eq!(request.ready_conditions().len(), 0);
        assert_eq!(request.mounts().count(), 0);
        assert_eq!(request.copy_to_sources().count(), 1);
        let copy_target = config_copy_target();
        assert_eq!(copy_target.target(), CONFIG_PATH);
        assert_eq!(copy_target.mode(), Some(CONFIG_MODE));

        let host_config_modifier = request
            .host_config_modifier()
            .ok_or_else(|| test_error("host config modifier must be configured"))?;
        let mut host_config = HostConfig::default();
        host_config_modifier(&mut host_config);
        assert_eq!(host_config.publish_all_ports, Some(false));

        Ok(())
    }

    #[test]
    fn container_request_with_named_volume_mounts_data_directory() -> TestResult<()> {
        let token = generate_hex_token()?;
        let volume_name = format_volume_name(&token);
        let network_name = format_network_name(&token);
        let image = sample_image()?;
        let request = build_container_request(
            image,
            &ContainerRequestInput {
                instance_token: &token,
                mode: XtdbMode::Local,
                network_name: &network_name,
                kafka_s3: None,
                volume_name: Some(&volume_name),
                tmpfs_data: false,
                skip_databases: None,
                extra_environment: &[],
            },
        )?;
        let mounts: Vec<_> = request.mounts().collect();
        assert_eq!(mounts.len(), 1);
        let mount = mounts
            .first()
            .ok_or_else(|| test_error("named volume mount must be present"))?;
        assert_eq!(mount.mount_type(), MountType::Volume);
        assert_eq!(mount.source(), Some(volume_name.as_str()));
        assert_eq!(mount.target(), Some(DATA_DIRECTORY_PATH));
        Ok(())
    }

    #[test]
    fn container_request_with_tmpfs_data_configures_memory_backed_directory() -> TestResult<()> {
        let token = generate_hex_token()?;
        let network_name = format_network_name(&token);
        let image = sample_image()?;
        let request = build_container_request(
            image,
            &ContainerRequestInput {
                instance_token: &token,
                mode: XtdbMode::Local,
                network_name: &network_name,
                kafka_s3: None,
                volume_name: None,
                tmpfs_data: true,
                skip_databases: None,
                extra_environment: &[],
            },
        )?;
        assert_eq!(request.mounts().count(), 0);
        let host_config_modifier = request
            .host_config_modifier()
            .ok_or_else(|| test_error("host config modifier must be configured"))?;
        let mut host_config = HostConfig::default();
        host_config_modifier(&mut host_config);
        assert_eq!(host_config.publish_all_ports, Some(false));
        let tmpfs = host_config
            .tmpfs
            .as_ref()
            .ok_or_else(|| test_error("tmpfs configuration must be present"))?;
        assert_eq!(tmpfs.len(), 1);
        assert_eq!(
            tmpfs.get(DATA_DIRECTORY_PATH).map(String::as_str),
            Some(DATA_TMPFS_OPTIONS)
        );
        Ok(())
    }

    #[test]
    fn options_validation_accepts_tmpfs_data() {
        let options = XtdbLaunchOptions::new(XtdbMode::Local).with_tmpfs_data();
        assert!(options.validate().is_ok());
        let debug = format!("{options:?}");
        assert!(debug.contains("tmpfs_data: true"));
    }

    #[test]
    fn options_validation_rejects_tmpfs_data_with_named_volume() -> TestResult<()> {
        let test_volume = || XtdbVolume {
            inner: Arc::new(XtdbVolumeInner {
                name: "xfeat-xtdb-data-test-only".to_owned(),
                remove_on_drop: false,
            }),
        };
        XtdbLaunchOptions::new(XtdbMode::Local)
            .with_volume(test_volume())
            .validate()?;
        let conflicting = XtdbLaunchOptions::new(XtdbMode::Local)
            .with_tmpfs_data()
            .with_volume(test_volume());
        let error = conflicting
            .validate()
            .err()
            .ok_or_else(|| test_error("tmpfs with a named volume must be rejected"))?;
        assert_eq!(
            error.to_string(),
            "tmpfs data directory cannot be combined with a named volume"
        );
        Ok(())
    }

    #[test]
    fn kafka_s3_from_fixtures_uses_network_endpoints_and_data_credentials() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let kafka_configuration = KafkaConfig {
            host_bootstrap_servers: "127.0.0.1:41234".to_owned(),
            network_bootstrap_servers: crate::kafka::NETWORK_BOOTSTRAP_SERVERS.to_owned(),
        };
        let perimeter = SeaweedFsPerimeter {
            s3_endpoint: "http://127.0.0.1:43333".to_owned(),
            region: crate::seaweedfs::S3_REGION.to_owned(),
            credentials: SeaweedFsCredentials {
                access_key_id: access_key_id.clone(),
                secret_access_key: secret_access_key.clone(),
            },
        };
        let settings = XtdbKafkaS3::from_fixtures(&kafka_configuration, &perimeter);
        assert_eq!(
            settings.kafka_bootstrap_servers,
            crate::kafka::NETWORK_BOOTSTRAP_SERVERS
        );
        assert_eq!(settings.s3_endpoint, S3_NETWORK_ENDPOINT);
        assert_eq!(settings.bucket, S3_BUCKET);
        assert_eq!(settings.region, perimeter.region);
        assert!(
            settings.access_key_id == access_key_id,
            "access key identifier must come from the data perimeter"
        );
        assert!(
            settings.secret_access_key == secret_access_key,
            "secret access key must come from the data perimeter"
        );
        assert_eq!(settings.log_topic, KAFKA_LOG_TOPIC);
        assert_eq!(settings.replica_log_topic, KAFKA_REPLICA_LOG_TOPIC);
        assert!(!settings.kafka_bootstrap_servers.contains("127.0.0.1"));
        assert!(!settings.s3_endpoint.contains("127.0.0.1"));

        let other = fake_kafka_s3(generate_hex_token()?, generate_hex_token()?);
        assert!(
            settings.access_key_id != other.access_key_id,
            "generated access key identifiers must be distinct"
        );
        assert!(
            settings.secret_access_key != other.secret_access_key,
            "generated secret access keys must be distinct"
        );
        assert!(
            settings != other,
            "settings with different credentials must not compare equal"
        );
        Ok(())
    }

    #[test]
    fn kafka_s3_debug_and_display_redact_both_credentials() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let settings = fake_kafka_s3(access_key_id.clone(), secret_access_key.clone());
        for output in [format!("{settings:?}"), format!("{settings}")] {
            assert!(output.contains(REDACTED));
            assert!(!output.contains(&access_key_id));
            assert!(!output.contains(&secret_access_key));
            for forbidden in [
                "ContainerAsync",
                "ContainerRequest",
                "GenericImage",
                "KAFKA_BOOTSTRAP_SERVERS",
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "XTDB_S3_ENDPOINT",
            ] {
                assert!(
                    !output.contains(forbidden),
                    "debug output must not contain container internals or environment names"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn environment_entries_match_mode_contract() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let settings = fake_kafka_s3(access_key_id.clone(), secret_access_key.clone());

        for mode in [XtdbMode::Local, XtdbMode::LocalFastIndexer, XtdbMode::Authz] {
            let entries = environment_entries(mode, None, None, &[])?;
            let map = environment_map(entries)?;
            assert_eq!(map.len(), 2);
            assert_eq!(
                map.get(NO_PROXY_ENV).map(String::as_str),
                Some(NO_PROXY_VALUE)
            );
            assert_eq!(
                map.get(LOWERCASE_NO_PROXY_ENV).map(String::as_str),
                Some(NO_PROXY_VALUE)
            );
        }

        let kafka_entries = environment_entries(XtdbMode::KafkaS3, Some(&settings), None, &[])?;
        let kafka_map = environment_map(kafka_entries)?;
        assert_eq!(kafka_map.len(), 10);
        assert_eq!(
            kafka_map
                .get(KAFKA_BOOTSTRAP_SERVERS_ENV)
                .map(String::as_str),
            Some(crate::kafka::NETWORK_BOOTSTRAP_SERVERS)
        );
        assert_eq!(
            kafka_map.get(S3_ENDPOINT_ENV).map(String::as_str),
            Some(S3_NETWORK_ENDPOINT)
        );
        assert_eq!(
            kafka_map.get(S3_BUCKET_ENV).map(String::as_str),
            Some(S3_BUCKET)
        );
        assert_eq!(
            kafka_map.get(AWS_REGION_ENV).map(String::as_str),
            Some(crate::seaweedfs::S3_REGION)
        );
        assert!(
            kafka_map.get(AWS_ACCESS_KEY_ID_ENV).map(String::as_str)
                == Some(access_key_id.as_str()),
            "access key identifier environment entry must match the data perimeter"
        );
        assert!(
            kafka_map.get(AWS_SECRET_ACCESS_KEY_ENV).map(String::as_str)
                == Some(secret_access_key.as_str()),
            "secret access key environment entry must match the data perimeter"
        );
        assert_eq!(
            kafka_map.get(KAFKA_LOG_TOPIC_ENV).map(String::as_str),
            Some(KAFKA_LOG_TOPIC)
        );
        assert_eq!(
            kafka_map
                .get(KAFKA_REPLICA_LOG_TOPIC_ENV)
                .map(String::as_str),
            Some(KAFKA_REPLICA_LOG_TOPIC)
        );
        assert!(!kafka_map.contains_key(SKIP_DATABASES_ENV));

        for mode in [XtdbMode::KafkaS3Secondary, XtdbMode::Recovery] {
            let entries = environment_entries(mode, Some(&settings), None, &[])?;
            let map = environment_map(entries)?;
            assert_eq!(map.len(), 6);
            let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
            let expected: BTreeSet<&str> = [
                NO_PROXY_ENV,
                LOWERCASE_NO_PROXY_ENV,
                KAFKA_BOOTSTRAP_SERVERS_ENV,
                AWS_REGION_ENV,
                AWS_ACCESS_KEY_ID_ENV,
                AWS_SECRET_ACCESS_KEY_ENV,
            ]
            .into_iter()
            .collect();
            assert_eq!(keys, expected);
            assert!(!map.contains_key(S3_ENDPOINT_ENV));
            assert!(!map.contains_key(S3_BUCKET_ENV));
            assert!(!map.contains_key(KAFKA_LOG_TOPIC_ENV));
            assert!(!map.contains_key(KAFKA_REPLICA_LOG_TOPIC_ENV));
        }

        let skipped = environment_entries(
            XtdbMode::Recovery,
            Some(&settings),
            Some("db_one, db_two"),
            &[("XTDB_LOGGING_LEVEL".to_owned(), "debug".to_owned())],
        )?;
        let skipped_map = environment_map(skipped)?;
        assert_eq!(
            skipped_map.get(SKIP_DATABASES_ENV).map(String::as_str),
            Some("db_one, db_two")
        );
        assert_eq!(
            skipped_map.get("XTDB_LOGGING_LEVEL").map(String::as_str),
            Some("debug")
        );
        for empty in [None, Some(""), Some("   ")] {
            let entries = environment_entries(XtdbMode::Local, None, empty, &[])?;
            let map = environment_map(entries)?;
            assert!(!map.contains_key(SKIP_DATABASES_ENV));
        }
        Ok(())
    }

    #[test]
    fn options_validation_rejects_missing_remote_settings_and_empty_network() -> TestResult<()> {
        for mode in [
            XtdbMode::KafkaS3,
            XtdbMode::KafkaS3Secondary,
            XtdbMode::Recovery,
        ] {
            let options = XtdbLaunchOptions::new(mode);
            let error = options
                .validate()
                .err()
                .ok_or_else(|| test_error("remote mode without settings must be rejected"))?;
            assert!(error.to_string().contains("requires Kafka/S3 settings"));

            let with_bypass_attempt =
                XtdbLaunchOptions::new(mode).with_env(KAFKA_BOOTSTRAP_SERVERS_ENV, "kafka:9092");
            assert!(
                with_bypass_attempt.validate().is_err(),
                "extra environment must not bypass required remote settings"
            );
        }
        for mode in [XtdbMode::Local, XtdbMode::LocalFastIndexer, XtdbMode::Authz] {
            XtdbLaunchOptions::new(mode).validate()?;
        }
        let empty_network = XtdbLaunchOptions::local().with_network("");
        let error = empty_network
            .validate()
            .err()
            .ok_or_else(|| test_error("empty network name must be rejected"))?;
        assert!(error.to_string().contains("network name must not be empty"));
        for reserved in ["default", "bridge", "host", "none", "container:other"] {
            let options = XtdbLaunchOptions::local().with_network(reserved);
            let error = options.validate().err().ok_or_else(|| {
                test_error(format!(
                    "reserved network name must be rejected: {reserved}"
                ))
            })?;
            let message = error.to_string();
            assert!(
                message.contains("reserved Docker network mode")
                    || message.contains("container: network mode"),
                "reserved network rejection must explain the invalid input"
            );
        }
        XtdbLaunchOptions::local()
            .with_network("caller-net")
            .validate()?;

        let empty_env_name = XtdbLaunchOptions::local().with_env("", "value");
        assert!(empty_env_name.validate().is_err());
        Ok(())
    }

    #[test]
    fn options_validation_rejects_loopback_or_empty_remote_endpoints() -> TestResult<()> {
        let valid = fake_kafka_s3(generate_hex_token()?, generate_hex_token()?);
        for mode in [
            XtdbMode::KafkaS3,
            XtdbMode::KafkaS3Secondary,
            XtdbMode::Recovery,
        ] {
            XtdbLaunchOptions::new(mode)
                .with_kafka_s3(valid.clone())
                .validate()?;
        }

        let mut loopback_kafka = valid.clone();
        loopback_kafka.kafka_bootstrap_servers = "127.0.0.1:9092".to_owned();
        assert!(
            XtdbLaunchOptions::new(XtdbMode::KafkaS3)
                .with_kafka_s3(loopback_kafka)
                .validate()
                .is_err()
        );

        let mut localhost_kafka = valid.clone();
        localhost_kafka.kafka_bootstrap_servers = "localhost:9092".to_owned();
        assert!(
            XtdbLaunchOptions::new(XtdbMode::Recovery)
                .with_kafka_s3(localhost_kafka)
                .validate()
                .is_err()
        );

        let mut loopback_s3 = valid.clone();
        loopback_s3.s3_endpoint = "http://127.0.0.1:8333".to_owned();
        let error = XtdbLaunchOptions::new(XtdbMode::KafkaS3)
            .with_kafka_s3(loopback_s3)
            .validate()
            .err()
            .ok_or_else(|| test_error("loopback S3 endpoint must be rejected"))?;
        assert!(!error.to_string().contains(&valid.access_key_id));
        assert!(!error.to_string().contains(&valid.secret_access_key));

        let mut loopback_ipv6 = valid.clone();
        loopback_ipv6.kafka_bootstrap_servers = "[::1]:9092".to_owned();
        assert!(
            XtdbLaunchOptions::new(XtdbMode::KafkaS3)
                .with_kafka_s3(loopback_ipv6)
                .validate()
                .is_err()
        );

        let mut empty_bucket = valid.clone();
        empty_bucket.bucket = String::new();
        assert!(
            XtdbLaunchOptions::new(XtdbMode::KafkaS3)
                .with_kafka_s3(empty_bucket)
                .validate()
                .is_err()
        );

        let mut minimal_secondary = valid.clone();
        minimal_secondary.s3_endpoint = String::new();
        minimal_secondary.bucket = String::new();
        minimal_secondary.log_topic = String::new();
        minimal_secondary.replica_log_topic = String::new();
        for mode in [XtdbMode::KafkaS3Secondary, XtdbMode::Recovery] {
            XtdbLaunchOptions::new(mode)
                .with_kafka_s3(minimal_secondary.clone())
                .validate()?;
        }
        Ok(())
    }

    #[test]
    fn launch_options_debug_redacts_credentials_and_extra_environment_values() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let extra_secret = generate_hex_token()?;
        let options = XtdbLaunchOptions::new(XtdbMode::Recovery)
            .with_kafka_s3(fake_kafka_s3(
                access_key_id.clone(),
                secret_access_key.clone(),
            ))
            .with_network("caller-net")
            .with_skip_databases("db_one")
            .with_env("CUSTOM_TOKEN", extra_secret.clone());
        let output = format!("{options:?}");
        assert!(output.contains("Recovery"));
        assert!(output.contains("caller-net"));
        assert!(output.contains("CUSTOM_TOKEN"));
        for secret in [&access_key_id, &secret_access_key, &extra_secret] {
            assert!(!output.contains(secret));
        }
        let secrets = collect_secret_values(options.kafka_s3.as_ref(), &options.extra_environment);
        let message =
            format!("access={access_key_id} secret={secret_access_key} extra={extra_secret}");
        let redacted = redact_secrets(&message, &secrets);
        assert_eq!(redacted.matches(REDACTED).count(), 3);
        assert!(!redacted.contains(&access_key_id));
        assert!(!redacted.contains(&secret_access_key));
        assert!(!redacted.contains(&extra_secret));
        Ok(())
    }

    #[test]
    fn volume_and_instance_names_use_unique_lowercase_hex_tokens() -> TestResult<()> {
        let first = generate_hex_token()?;
        let second = generate_hex_token()?;
        assert_ne!(first, second);
        for token in [&first, &second] {
            assert_eq!(token.len(), TOKEN_BYTES * 2);
            assert!(
                token
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
        }
        let volume_name = format_volume_name(&first);
        assert_eq!(volume_name, format!("xfeat-xtdb-data-{first}"));
        assert_eq!(
            volume_name
                .strip_prefix(VOLUME_NAME_PREFIX)
                .map(|value| value.len()),
            Some(TOKEN_BYTES * 2)
        );
        assert_eq!(format_container_name(&first), format!("xfeat-xtdb-{first}"));
        assert_eq!(
            format_network_name(&first),
            format!("xfeat-xtdb-net-{first}")
        );
        Ok(())
    }

    #[test]
    fn node_started_log_detection_checks_stdout_and_stderr() {
        assert!(logs_contain_node_started("prefix Node started suffix", ""));
        assert!(logs_contain_node_started("", "prefix Node started suffix"));
        assert!(logs_contain_node_started(
            "Node started",
            "other output 2026 Node started"
        ));
        assert!(!logs_contain_node_started("starting", "not ready"));
        assert!(!logs_contain_node_started("node started", "NODE STARTED"));
    }

    #[test]
    fn combined_logs_trim_and_join_both_streams() {
        assert_eq!(combine_logs("", ""), "");
        assert_eq!(combine_logs("  out  ", ""), "out");
        assert_eq!(combine_logs("", "  err  "), "err");
        assert_eq!(combine_logs(" out ", " err "), "out\nerr");
    }

    #[test]
    fn fixture_logs_redact_credentials_in_both_streams() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let secrets = vec![access_key_id.clone(), secret_access_key.clone()];
        let stdout = format!("started with {access_key_id}");
        let stderr = format!("secret {secret_access_key}");
        let redacted = redact_fixture_logs(&stdout, &stderr, &secrets);
        assert!(
            redacted.matches(REDACTED).count() == 2,
            "both fixture log streams must be redacted"
        );
        assert!(!redacted.contains(&access_key_id));
        assert!(!redacted.contains(&secret_access_key));
        assert!(redacted.contains("started with"));
        assert!(redacted.contains("secret"));
        Ok(())
    }

    #[test]
    fn volume_shell_request_uses_pinned_image_mount_shell_and_labels() -> TestResult<()> {
        let token = generate_hex_token()?;
        let volume_name = format_volume_name(&token);
        let script = "printf 'ok' > /var/lib/xtdb/value; cat /var/lib/xtdb/value";
        let request = build_volume_shell_request(sample_image()?, &volume_name, &token, script);

        assert_eq!(request.descriptor(), crate::images::XTDB);
        assert_eq!(request.entrypoint(), Some(VOLUME_SHELL_ENTRYPOINT));
        assert_eq!(
            request
                .cmd()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
            vec!["-c".to_owned(), script.to_owned()]
        );
        let expected_name = format_volume_shell_container_name(&token);
        assert_eq!(
            request.container_name().as_deref(),
            Some(expected_name.as_str())
        );
        assert_eq!(expected_name, format!("xfeat-xtdb-shell-{token}"));
        assert_eq!(
            request.labels().get(SERVICE_LABEL_KEY).map(String::as_str),
            Some(SERVICE_LABEL_VALUE)
        );
        assert_eq!(
            request.labels().get(INSTANCE_LABEL_KEY).map(String::as_str),
            Some(token.as_str())
        );
        assert_eq!(
            request.labels().get(ROLE_LABEL_KEY).map(String::as_str),
            Some(VOLUME_SHELL_ROLE_LABEL_VALUE)
        );
        assert_eq!(
            request.labels().get(VOLUME_LABEL_KEY).map(String::as_str),
            Some(volume_name.as_str())
        );
        let host_config_modifier = request
            .host_config_modifier()
            .ok_or_else(|| test_error("host config modifier must be configured"))?;
        let mut host_config = HostConfig {
            publish_all_ports: Some(true),
            ..HostConfig::default()
        };
        host_config_modifier(&mut host_config);
        assert_eq!(host_config.publish_all_ports, Some(false));
        let mounts: Vec<_> = request.mounts().collect();
        assert_eq!(mounts.len(), 1, "helper must mount one named volume");
        let mount = mounts
            .first()
            .ok_or_else(|| test_error("named volume mount must be present"))?;
        assert_eq!(mount.mount_type(), MountType::Volume);
        assert_eq!(mount.source(), Some(volume_name.as_str()));
        assert_eq!(mount.target(), Some(DATA_DIRECTORY_PATH));
        assert!(request.expose_ports().is_empty());
        assert_eq!(request.ready_conditions().len(), 0);
        Ok(())
    }

    #[test]
    fn volume_shell_failure_error_contains_exit_code_and_combined_output() {
        let failure = volume_shell_failure_error(Some(7), "stdout line\nstderr line");
        let message = failure.to_string();
        assert!(message.contains("exit code 7"));
        assert!(message.contains("stdout line"));
        assert!(message.contains("stderr line"));

        let missing = volume_shell_failure_error(None, "partial output");
        let message = missing.to_string();
        assert!(message.contains("status code"));
        assert!(message.contains("120s"));
        assert!(message.contains("partial output"));
    }
}
