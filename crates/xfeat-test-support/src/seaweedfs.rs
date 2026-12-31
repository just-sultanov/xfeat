//! Container-backed SeaweedFS data and WORM test fixture.
//!
//! [`SeaweedFsFixture`] starts two pinned SeaweedFS containers through the
//! single image-pin source in [`crate::images`]: a data perimeter for the
//! `xfeat-blobs` and `xfeat-xtdb` buckets and an independent WORM perimeter
//! for the Object-Locked `xfeat-audit-worm` bucket. Each perimeter receives
//! freshly generated ephemeral S3 credentials (16 random bytes encoded as 32
//! lowercase hexadecimal characters) and a dynamic loopback-only S3 host port;
//! the data perimeter also exposes its filer HTTP port `8888/tcp` on a second
//! dynamic loopback-only host port, available through
//! [`SeaweedFsFixture::data_filer_endpoint`]. The WORM perimeter publishes only
//! its S3 port and remains S3-only in [`SeaweedFsPerimeter`].
//!
//! Readiness waits for the S3 gateway to answer `GET /` with HTTP status
//! `403` through `WaitFor::http` and an explicit startup timeout; there are no
//! log or sleep wait loops. Buckets are created only after both gateways are
//! ready, using `weed shell` inside the container with the bucket script
//! passed as one positional argument and Object Lock enabled at creation for
//! the WORM bucket.
//!
//! Both containers share one network: [`SeaweedFsFixture::start`] attaches
//! them to a unique fixture-owned network that is removed on drop, while
//! [`SeaweedFsFixture::start_on_network`] attaches them to a caller-provided
//! network with the stable `seaweedfs` and `s3worm` aliases without removing a
//! caller-owned network. Dropping the fixture removes both containers and
//! their anonymous `/data` volumes through testcontainers cleanup, including
//! partial-start failures.
//!
//! The fixture uses only generated ephemeral credentials and has no
//! environment-variable contract or dependency on a running dev stack.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use testcontainers::bollard::models::{HostConfig, PortBinding};
use testcontainers::core::wait::HttpWaitStrategy;
use testcontainers::core::{
    CmdWaitFor, ExecCommand, IntoContainerPort, NetworkAttachment, WaitFor,
};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ContainerRequest, GenericImage, ImageExt};

use crate::{TestResult, test_error};

/// Data perimeter bucket for BlobStore objects.
pub const BLOBS_BUCKET: &str = "xfeat-blobs";
/// Data perimeter bucket for XTDB object-store files.
pub const XTDB_BUCKET: &str = "xfeat-xtdb";
/// Independent WORM perimeter bucket with Object Lock enabled at creation.
pub const AUDIT_WORM_BUCKET: &str = "xfeat-audit-worm";
/// Network alias for the data perimeter.
pub const DATA_NETWORK_ALIAS: &str = "seaweedfs";
/// Network alias for the WORM perimeter.
pub const WORM_NETWORK_ALIAS: &str = "s3worm";
/// Container S3 gateway port published on a dynamic loopback host port.
pub const S3_PORT: u16 = 8333;
/// Container filer HTTP port published on a second dynamic loopback host port for the data perimeter.
pub const FILER_PORT: u16 = 8888;
/// S3 region configured for both perimeters.
pub const S3_REGION: &str = "us-east-1";

const LOOPBACK_HOST: &str = "127.0.0.1";
const REDACTED: &str = "<redacted>";
const TOKEN_BYTES: usize = 16;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const CONTAINER_NAME_PREFIX: &str = "xfeat-seaweedfs-";
const NETWORK_NAME_PREFIX: &str = "xfeat-seaweedfs-net-";
const SERVICE_LABEL_KEY: &str = "xfeat.test.service";
const SERVICE_LABEL_VALUE: &str = "seaweedfs";
const INSTANCE_LABEL_KEY: &str = "xfeat.test.instance";
const ROLE_LABEL_KEY: &str = "xfeat.test.role";
const AWS_ACCESS_KEY_ID_ENV: &str = "AWS_ACCESS_KEY_ID";
const AWS_SECRET_ACCESS_KEY_ENV: &str = "AWS_SECRET_ACCESS_KEY";
const S3_REGION_ENV: &str = "S3_REGION";
const WEED_SHELL_COMMAND: &str =
    r#"printf "%s\n" "$1" | /usr/bin/weed shell -master=127.0.0.1:9333"#;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// SeaweedFS perimeter role exposed by the fixture configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeaweedFsRole {
    /// Data perimeter serving the BlobStore and XTDB buckets.
    Data,
    /// Independent WORM perimeter serving the audit bucket.
    Worm,
}

impl SeaweedFsRole {
    /// Returns the stable network alias for this role.
    #[must_use]
    pub const fn network_alias(self) -> &'static str {
        match self {
            Self::Data => DATA_NETWORK_ALIAS,
            Self::Worm => WORM_NETWORK_ALIAS,
        }
    }

    /// Returns the `xfeat.test.role` label value for this role.
    #[must_use]
    pub const fn label_value(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Worm => "worm",
        }
    }
}

/// Ephemeral S3 credentials generated for one perimeter.
#[derive(Clone, PartialEq, Eq)]
pub struct SeaweedFsCredentials {
    /// Generated S3 access key identifier (32 lowercase hexadecimal characters).
    pub access_key_id: String,
    /// Generated S3 secret access key (32 lowercase hexadecimal characters).
    pub secret_access_key: String,
}

impl fmt::Debug for SeaweedFsCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeaweedFsCredentials")
            .field("access_key_id", &REDACTED)
            .field("secret_access_key", &REDACTED)
            .finish()
    }
}

impl fmt::Display for SeaweedFsCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SeaweedFsCredentials {{ access_key_id: {REDACTED}, secret_access_key: {REDACTED} }}"
        )
    }
}

/// S3-only connection data for one SeaweedFS perimeter.
#[derive(Clone)]
pub struct SeaweedFsPerimeter {
    /// Plain `http://host:port` endpoint published on a dynamic loopback port.
    pub s3_endpoint: String,
    /// S3 region matching the container `S3_REGION`.
    pub region: String,
    /// Generated credentials for this perimeter.
    pub credentials: SeaweedFsCredentials,
}

impl fmt::Debug for SeaweedFsPerimeter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeaweedFsPerimeter")
            .field("s3_endpoint", &self.s3_endpoint)
            .field("region", &self.region)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl fmt::Display for SeaweedFsPerimeter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SeaweedFsPerimeter {{ s3_endpoint: {}, region: {}, credentials: {} }}",
            self.s3_endpoint, self.region, self.credentials
        )
    }
}

/// Typed S3 perimeter configuration for the data and WORM instances.
#[derive(Clone)]
pub struct SeaweedFsConfig {
    /// Data perimeter configuration.
    pub data: SeaweedFsPerimeter,
    /// Independent WORM perimeter configuration.
    pub worm: SeaweedFsPerimeter,
}

impl SeaweedFsConfig {
    /// Returns the perimeter configuration for `role`.
    #[must_use]
    pub fn perimeter(&self, role: SeaweedFsRole) -> &SeaweedFsPerimeter {
        match role {
            SeaweedFsRole::Data => &self.data,
            SeaweedFsRole::Worm => &self.worm,
        }
    }

    fn secret_values(&self) -> [&str; 4] {
        [
            self.data.credentials.access_key_id.as_str(),
            self.data.credentials.secret_access_key.as_str(),
            self.worm.credentials.access_key_id.as_str(),
            self.worm.credentials.secret_access_key.as_str(),
        ]
    }
}

impl fmt::Debug for SeaweedFsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeaweedFsConfig")
            .field("data", &self.data)
            .field("worm", &self.worm)
            .finish()
    }
}

impl fmt::Display for SeaweedFsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SeaweedFsConfig {{ data: {}, worm: {} }}",
            self.data, self.worm
        )
    }
}

/// Running SeaweedFS data and WORM containers with typed S3 perimeters.
///
/// Dropping the fixture removes both containers and their anonymous volumes;
/// an owned network is removed after both containers detach.
pub struct SeaweedFsFixture {
    data: ContainerAsync<GenericImage>,
    worm: ContainerAsync<GenericImage>,
    configuration: SeaweedFsConfig,
    network_name: String,
    data_filer_endpoint: SocketAddr,
}

impl fmt::Debug for SeaweedFsFixture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeaweedFsFixture")
            .field("data_container_id", &self.data.id())
            .field("worm_container_id", &self.worm.id())
            .field("network_name", &self.network_name)
            .field("data_filer_endpoint", &self.data_filer_endpoint)
            .field("config", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for SeaweedFsFixture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SeaweedFsFixture {{ data_container_id: {}, worm_container_id: {}, network_name: {}, data_filer_endpoint: {}, config: {} }}",
            self.data.id(),
            self.worm.id(),
            self.network_name,
            self.data_filer_endpoint,
            self.configuration
        )
    }
}

impl SeaweedFsFixture {
    /// Starts both perimeters on a unique fixture-owned network and creates buckets.
    ///
    /// # Errors
    ///
    /// Returns an error when the pinned image cannot be parsed or started, the
    /// S3 gateway does not answer HTTP `403` within the startup timeout, an
    /// endpoint cannot be resolved, credential generation fails, or bucket
    /// creation fails. Containers and the owned network created before a
    /// failure are removed on drop. Error messages redact generated credentials.
    pub async fn start() -> TestResult<Self> {
        let identity = FixtureIdentity::generate()?;
        let network_name = format_network_name(&identity.instance_token);
        start_fixture(identity, network_name).await
    }

    /// Starts both perimeters on `network_name` with stable role aliases.
    ///
    /// A caller-owned existing network is never removed by the fixture. If the
    /// network is absent, testcontainers creates it and it is removed on drop.
    ///
    /// # Errors
    ///
    /// Returns an error when `network_name` is empty or when startup, endpoint
    /// resolution or bucket creation fails. Containers created before a failure
    /// are removed on drop. Error messages redact generated credentials.
    pub async fn start_on_network(network_name: &str) -> TestResult<Self> {
        if network_name.is_empty() {
            return Err(test_error("network name must not be empty"));
        }
        let identity = FixtureIdentity::generate()?;
        start_fixture(identity, network_name.to_owned()).await
    }

    /// Returns the typed S3 perimeter configuration for both roles.
    #[must_use]
    pub fn config(&self) -> &SeaweedFsConfig {
        &self.configuration
    }

    /// Returns the S3 perimeter configuration for `role`.
    #[must_use]
    pub fn perimeter(&self, role: SeaweedFsRole) -> &SeaweedFsPerimeter {
        self.configuration.perimeter(role)
    }

    /// Returns the shared Docker network name.
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the data perimeter's loopback HTTP filer endpoint on its dynamic host port.
    #[must_use]
    pub fn data_filer_endpoint(&self) -> SocketAddr {
        self.data_filer_endpoint
    }

    /// Returns the Docker container identifier for `role`.
    #[must_use]
    pub fn container_id(&self, role: SeaweedFsRole) -> &str {
        match role {
            SeaweedFsRole::Data => self.data.id(),
            SeaweedFsRole::Worm => self.worm.id(),
        }
    }

    /// Runs a `weed shell` script inside the container for `role` and returns trimmed stdout.
    ///
    /// The script is passed as one positional argument to `/bin/sh -c` and piped
    /// to `weed shell` on stdin without shell interpolation. The command must
    /// exit with status code zero.
    ///
    /// # Errors
    ///
    /// Returns an error when the container exec fails, the command exits with a
    /// non-zero or missing status code, or stdout is not valid UTF-8. Error
    /// messages redact all generated credentials.
    pub async fn weed_shell(&self, role: SeaweedFsRole, script: &str) -> TestResult<String> {
        let container = match role {
            SeaweedFsRole::Data => &self.data,
            SeaweedFsRole::Worm => &self.worm,
        };
        let secrets = self.configuration.secret_values();
        exec_weed_shell(container, script, &secrets).await
    }
}

struct FixtureIdentity {
    data: SeaweedFsCredentials,
    worm: SeaweedFsCredentials,
    instance_token: String,
}

impl FixtureIdentity {
    fn generate() -> TestResult<Self> {
        let mut generated_values = Vec::with_capacity(5);
        let data_access_key_id = generate_unique_hex_token(&generated_values)?;
        generated_values.push(data_access_key_id.clone());
        let data_secret_access_key = generate_unique_hex_token(&generated_values)?;
        generated_values.push(data_secret_access_key.clone());
        let worm_access_key_id = generate_unique_hex_token(&generated_values)?;
        generated_values.push(worm_access_key_id.clone());
        let worm_secret_access_key = generate_unique_hex_token(&generated_values)?;
        generated_values.push(worm_secret_access_key.clone());
        let instance_token = generate_unique_hex_token(&generated_values)?;

        Ok(Self {
            data: SeaweedFsCredentials {
                access_key_id: data_access_key_id,
                secret_access_key: data_secret_access_key,
            },
            worm: SeaweedFsCredentials {
                access_key_id: worm_access_key_id,
                secret_access_key: worm_secret_access_key,
            },
            instance_token,
        })
    }
}

async fn start_fixture(
    identity: FixtureIdentity,
    network_name: String,
) -> TestResult<SeaweedFsFixture> {
    let secrets = [
        identity.data.access_key_id.as_str(),
        identity.data.secret_access_key.as_str(),
        identity.worm.access_key_id.as_str(),
        identity.worm.secret_access_key.as_str(),
    ];

    let data = start_role_container(
        SeaweedFsRole::Data,
        &identity.data,
        &identity.instance_token,
        &network_name,
        &secrets,
    )
    .await?;
    let worm = start_role_container(
        SeaweedFsRole::Worm,
        &identity.worm,
        &identity.instance_token,
        &network_name,
        &secrets,
    )
    .await?;

    let data_endpoint = data.get_endpoint(S3_PORT.tcp()).await.map_err(|error| {
        container_error("failed to resolve seaweedfs data endpoint", error, &secrets)
    })?;
    let data_filer_endpoint = data.get_endpoint(FILER_PORT.tcp()).await.map_err(|error| {
        container_error(
            "failed to resolve seaweedfs data filer endpoint",
            error,
            &secrets,
        )
    })?;
    let worm_endpoint = worm.get_endpoint(S3_PORT.tcp()).await.map_err(|error| {
        container_error("failed to resolve seaweedfs worm endpoint", error, &secrets)
    })?;

    create_buckets(&data, &worm, &secrets).await?;

    let configuration = SeaweedFsConfig {
        data: SeaweedFsPerimeter {
            s3_endpoint: format_endpoint(data_endpoint),
            region: S3_REGION.to_owned(),
            credentials: identity.data.clone(),
        },
        worm: SeaweedFsPerimeter {
            s3_endpoint: format_endpoint(worm_endpoint),
            region: S3_REGION.to_owned(),
            credentials: identity.worm.clone(),
        },
    };

    Ok(SeaweedFsFixture {
        data,
        worm,
        configuration,
        network_name,
        data_filer_endpoint,
    })
}

async fn start_role_container(
    role: SeaweedFsRole,
    credentials: &SeaweedFsCredentials,
    instance_token: &str,
    network_name: &str,
    secrets: &[&str],
) -> TestResult<ContainerAsync<GenericImage>> {
    let image = crate::images::generic_image(crate::images::SEAWEEDFS).map_err(|error| {
        container_error("failed to parse seaweedfs image reference", error, secrets)
    })?;
    let request = build_role_request(image, role, credentials, instance_token, network_name);
    request.start().await.map_err(|error| {
        container_error(
            &format!("failed to start seaweedfs {} container", role.label_value()),
            error,
            secrets,
        )
    })
}

fn build_role_request(
    image: GenericImage,
    role: SeaweedFsRole,
    credentials: &SeaweedFsCredentials,
    instance_token: &str,
    network_name: &str,
) -> ContainerRequest<GenericImage> {
    let image = image.with_exposed_port(S3_PORT.tcp());
    let image = if role == SeaweedFsRole::Data {
        image.with_exposed_port(FILER_PORT.tcp())
    } else {
        image
    };
    image
        .with_host_config_modifier(move |host_config| {
            restrict_ports_to_loopback(role, host_config);
        })
        .with_ready_conditions(vec![WaitFor::http(
            HttpWaitStrategy::new("/")
                .with_port(S3_PORT.tcp())
                .with_expected_status_code(403_u16),
        )])
        .with_startup_timeout(STARTUP_TIMEOUT)
        .with_container_name(format_container_name(role, instance_token))
        .with_label(SERVICE_LABEL_KEY, SERVICE_LABEL_VALUE)
        .with_label(INSTANCE_LABEL_KEY, instance_token)
        .with_label(ROLE_LABEL_KEY, role.label_value())
        .with_env_var(AWS_ACCESS_KEY_ID_ENV, credentials.access_key_id.as_str())
        .with_env_var(
            AWS_SECRET_ACCESS_KEY_ENV,
            credentials.secret_access_key.as_str(),
        )
        .with_env_var(S3_REGION_ENV, S3_REGION)
        .with_network(network_attachment(role, network_name))
        .with_cmd(container_arguments(role))
}

async fn create_buckets(
    data: &ContainerAsync<GenericImage>,
    worm: &ContainerAsync<GenericImage>,
    secrets: &[&str],
) -> TestResult<()> {
    exec_weed_shell(data, &data_bucket_script(), secrets).await?;
    exec_weed_shell(worm, &worm_bucket_script(), secrets).await?;
    Ok(())
}

async fn exec_weed_shell(
    container: &ContainerAsync<GenericImage>,
    script: &str,
    secrets: &[&str],
) -> TestResult<String> {
    let command = ExecCommand::new(weed_shell_arguments(script))
        .with_cmd_ready_condition(CmdWaitFor::Nothing);
    let mut execution = container.exec(command).await.map_err(|error| {
        container_error("failed to run container weed shell command", error, secrets)
    })?;

    // testcontainers drains both exec streams on background tasks into
    // unbounded channels, so reading stdout followed by stderr cannot deadlock.
    let stdout_bytes = execution.stdout_to_vec().await.map_err(|error| {
        container_error("failed to read container weed shell stdout", error, secrets)
    })?;
    let stderr_bytes = execution.stderr_to_vec().await.map_err(|error| {
        container_error("failed to read container weed shell stderr", error, secrets)
    })?;
    let exit_code = execution.exit_code().await.map_err(|error| {
        container_error(
            "failed to inspect container weed shell exit code",
            error,
            secrets,
        )
    })?;

    let output_context = redact_secrets(
        &format!(
            "stdout: {}; stderr: {}",
            String::from_utf8_lossy(&stdout_bytes).trim(),
            String::from_utf8_lossy(&stderr_bytes).trim()
        ),
        secrets,
    );
    match exit_code {
        Some(0) => {}
        Some(code) => {
            return Err(test_error(format!(
                "weed shell command failed with exit code {code}: {output_context}"
            )));
        }
        None => {
            return Err(test_error(format!(
                "weed shell command exited without a status code: {output_context}"
            )));
        }
    }

    let stdout = String::from_utf8(stdout_bytes).map_err(|error| {
        test_error(format!(
            "weed shell output was not valid utf-8: {}",
            redact_secrets(&error.to_string(), secrets)
        ))
    })?;
    Ok(stdout.trim().to_owned())
}

fn generate_unique_hex_token(existing: &[String]) -> TestResult<String> {
    for _ in 0..8 {
        let token = generate_hex_token()?;
        if !existing.iter().any(|value| value == &token) {
            return Ok(token);
        }
    }
    Err(test_error(
        "failed to generate a unique random token after repeated attempts",
    ))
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

fn format_container_name(role: SeaweedFsRole, instance_token: &str) -> String {
    format!(
        "{CONTAINER_NAME_PREFIX}{}-{instance_token}",
        role.label_value()
    )
}

fn format_network_name(instance_token: &str) -> String {
    format!("{NETWORK_NAME_PREFIX}{instance_token}")
}

fn network_attachment(role: SeaweedFsRole, network_name: &str) -> NetworkAttachment {
    NetworkAttachment::new(network_name).with_alias(role.network_alias())
}

fn container_arguments(role: SeaweedFsRole) -> Vec<String> {
    vec![
        "server".to_owned(),
        format!("-ip={}", role.network_alias()),
        "-ip.bind=0.0.0.0".to_owned(),
        "-master.port=9333".to_owned(),
        "-master.telemetry=false".to_owned(),
        "-volume.max=100".to_owned(),
        "-volume.port=8080".to_owned(),
        "-filer".to_owned(),
        "-filer.port=8888".to_owned(),
        "-s3".to_owned(),
        format!("-s3.port={S3_PORT}"),
        "-s3.ip.bind=0.0.0.0".to_owned(),
    ]
}

fn weed_shell_arguments(script: &str) -> Vec<String> {
    vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        WEED_SHELL_COMMAND.to_owned(),
        "sh".to_owned(),
        script.to_owned(),
    ]
}

fn data_bucket_script() -> String {
    format!("s3.bucket.create -name {BLOBS_BUCKET}\ns3.bucket.create -name {XTDB_BUCKET}")
}

fn worm_bucket_script() -> String {
    format!("s3.bucket.create -name {AUDIT_WORM_BUCKET} -withLock")
}

fn restrict_ports_to_loopback(role: SeaweedFsRole, host_config: &mut HostConfig) {
    host_config.publish_all_ports = Some(false);
    let bindings = host_config.port_bindings.get_or_insert_with(HashMap::new);
    let ports: &[u16] = match role {
        SeaweedFsRole::Data => &[S3_PORT, FILER_PORT],
        SeaweedFsRole::Worm => &[S3_PORT],
    };
    for port in ports {
        bindings.insert(
            format!("{port}/tcp"),
            Some(vec![PortBinding {
                host_ip: Some(LOOPBACK_HOST.to_owned()),
                host_port: Some(String::new()),
            }]),
        );
    }
}

fn format_endpoint(endpoint: SocketAddr) -> String {
    let host = match endpoint.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    };
    format!("http://{host}:{}", endpoint.port())
}

fn container_error(context: &str, error: impl fmt::Display, secrets: &[&str]) -> crate::TestError {
    test_error(format!(
        "{context}: {}",
        redact_secrets(&error.to_string(), secrets)
    ))
}

fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut redacted = input.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            redacted = redacted.replace(secret, REDACTED);
        }
    }
    redacted
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn constants_match_canonical_values() {
        assert_eq!(BLOBS_BUCKET, "xfeat-blobs");
        assert_eq!(XTDB_BUCKET, "xfeat-xtdb");
        assert_eq!(AUDIT_WORM_BUCKET, "xfeat-audit-worm");
        assert_eq!(DATA_NETWORK_ALIAS, "seaweedfs");
        assert_eq!(WORM_NETWORK_ALIAS, "s3worm");
        assert_eq!(S3_PORT, 8333);
        assert_eq!(FILER_PORT, 8888);
        assert_eq!(S3_REGION, "us-east-1");
    }

    #[test]
    fn role_maps_to_network_alias_and_label() {
        assert_eq!(SeaweedFsRole::Data.network_alias(), DATA_NETWORK_ALIAS);
        assert_eq!(SeaweedFsRole::Data.label_value(), "data");
        assert_eq!(SeaweedFsRole::Worm.network_alias(), WORM_NETWORK_ALIAS);
        assert_eq!(SeaweedFsRole::Worm.label_value(), "worm");
    }

    #[test]
    fn generated_credentials_are_distinct_lowercase_hex() -> TestResult<()> {
        let first = FixtureIdentity::generate()?;
        let second = FixtureIdentity::generate()?;
        let values = [
            first.data.access_key_id.as_str(),
            first.data.secret_access_key.as_str(),
            first.worm.access_key_id.as_str(),
            first.worm.secret_access_key.as_str(),
            first.instance_token.as_str(),
        ];
        for value in values {
            assert_eq!(
                value.len(),
                TOKEN_BYTES * 2,
                "generated credential must be 32 hex characters"
            );
            assert!(
                value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "generated credential must be lowercase hexadecimal"
            );
        }
        for (index, value) in values.iter().enumerate() {
            for other in &values[index + 1..] {
                assert!(
                    value != other,
                    "generated credentials and instance token must be distinct"
                );
            }
        }
        assert!(
            first.instance_token != second.instance_token,
            "separate fixtures must receive distinct instance tokens"
        );
        Ok(())
    }

    #[test]
    fn debug_and_display_redact_credentials() -> TestResult<()> {
        let access_key_id = generate_hex_token()?;
        let secret_access_key = generate_hex_token()?;
        let credentials = SeaweedFsCredentials {
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
        };
        let perimeter = SeaweedFsPerimeter {
            s3_endpoint: "http://seaweedfs.invalid".to_owned(),
            region: S3_REGION.to_owned(),
            credentials: credentials.clone(),
        };
        let configuration = SeaweedFsConfig {
            data: perimeter.clone(),
            worm: perimeter,
        };
        let outputs = [
            format!("{credentials:?}"),
            format!("{credentials}"),
            format!("{:?}", configuration.data),
            format!("{}", configuration.data),
            format!("{configuration:?}"),
            format!("{configuration}"),
        ];
        for output in &outputs {
            assert!(
                output.contains(REDACTED),
                "redacted output must include the redaction marker"
            );
            assert!(
                !output.contains(&access_key_id),
                "redacted output must not contain the access key id"
            );
            assert!(
                !output.contains(&secret_access_key),
                "redacted output must not contain the secret access key"
            );
        }
        Ok(())
    }

    #[test]
    fn host_config_modifier_publishes_only_dynamic_loopback_ports_per_role() -> TestResult<()> {
        let mut data_host_config = HostConfig::default();
        restrict_ports_to_loopback(SeaweedFsRole::Data, &mut data_host_config);
        assert_eq!(data_host_config.publish_all_ports, Some(false));
        let bindings = data_host_config
            .port_bindings
            .as_ref()
            .ok_or_else(|| test_error("data port bindings must be configured"))?;
        assert_eq!(
            bindings.len(),
            2,
            "data perimeter must bind S3 and filer ports"
        );
        for port in [S3_PORT, FILER_PORT] {
            let key = format!("{port}/tcp");
            let entries = bindings
                .get(&key)
                .ok_or_else(|| test_error(format!("port binding {key} must be present")))?
                .as_ref()
                .ok_or_else(|| test_error(format!("port binding {key} list must be present")))?;
            assert_eq!(entries.len(), 1, "port must have one host binding");
            let binding = entries
                .first()
                .ok_or_else(|| test_error("port binding must exist"))?;
            assert_eq!(binding.host_ip.as_deref(), Some(LOOPBACK_HOST));
            assert_eq!(binding.host_port.as_deref(), Some(""));
        }

        let mut worm_host_config = HostConfig::default();
        restrict_ports_to_loopback(SeaweedFsRole::Worm, &mut worm_host_config);
        assert_eq!(worm_host_config.publish_all_ports, Some(false));
        let bindings = worm_host_config
            .port_bindings
            .as_ref()
            .ok_or_else(|| test_error("worm port bindings must be configured"))?;
        assert_eq!(bindings.len(), 1, "only the WORM S3 port must be bound");
        let entries = bindings
            .get("8333/tcp")
            .ok_or_else(|| test_error("WORM S3 port binding must be present"))?
            .as_ref()
            .ok_or_else(|| test_error("WORM S3 port binding list must be present"))?;
        assert_eq!(entries.len(), 1, "WORM S3 port must have one host binding");
        let binding = entries
            .first()
            .ok_or_else(|| test_error("WORM S3 port binding must exist"))?;
        assert_eq!(binding.host_ip.as_deref(), Some(LOOPBACK_HOST));
        assert_eq!(binding.host_port.as_deref(), Some(""));
        Ok(())
    }

    #[test]
    fn container_arguments_match_pinned_invocation() {
        let expected_data = vec![
            "server".to_owned(),
            "-ip=seaweedfs".to_owned(),
            "-ip.bind=0.0.0.0".to_owned(),
            "-master.port=9333".to_owned(),
            "-master.telemetry=false".to_owned(),
            "-volume.max=100".to_owned(),
            "-volume.port=8080".to_owned(),
            "-filer".to_owned(),
            "-filer.port=8888".to_owned(),
            "-s3".to_owned(),
            "-s3.port=8333".to_owned(),
            "-s3.ip.bind=0.0.0.0".to_owned(),
        ];
        assert_eq!(container_arguments(SeaweedFsRole::Data), expected_data);
        let expected_worm = vec![
            "server".to_owned(),
            "-ip=s3worm".to_owned(),
            "-ip.bind=0.0.0.0".to_owned(),
            "-master.port=9333".to_owned(),
            "-master.telemetry=false".to_owned(),
            "-volume.max=100".to_owned(),
            "-volume.port=8080".to_owned(),
            "-filer".to_owned(),
            "-filer.port=8888".to_owned(),
            "-s3".to_owned(),
            "-s3.port=8333".to_owned(),
            "-s3.ip.bind=0.0.0.0".to_owned(),
        ];
        assert_eq!(container_arguments(SeaweedFsRole::Worm), expected_worm);
    }

    #[test]
    fn weed_shell_arguments_pass_script_as_single_positional_argument() {
        let script = "s3.bucket.list\n# $1 \"quoted\" 'single'";
        let arguments = weed_shell_arguments(script);
        assert_eq!(
            arguments,
            vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                WEED_SHELL_COMMAND.to_owned(),
                "sh".to_owned(),
                script.to_owned(),
            ]
        );
        assert_eq!(
            arguments.last().map(String::as_str),
            Some(script),
            "script must be passed verbatim as one argument"
        );
    }

    #[test]
    fn bucket_scripts_preserve_bucket_names_and_object_lock() {
        assert_eq!(
            data_bucket_script(),
            "s3.bucket.create -name xfeat-blobs\ns3.bucket.create -name xfeat-xtdb"
        );
        assert_eq!(
            worm_bucket_script(),
            "s3.bucket.create -name xfeat-audit-worm -withLock"
        );
    }

    #[test]
    fn network_attachment_uses_role_alias_and_generated_names() -> TestResult<()> {
        let token = generate_hex_token()?;
        let network_name = format_network_name(&token);
        assert_eq!(network_name, format!("xfeat-seaweedfs-net-{token}"));
        assert_eq!(
            format_container_name(SeaweedFsRole::Data, &token),
            format!("xfeat-seaweedfs-data-{token}")
        );
        assert_eq!(
            format_container_name(SeaweedFsRole::Worm, &token),
            format!("xfeat-seaweedfs-worm-{token}")
        );

        let data = network_attachment(SeaweedFsRole::Data, &network_name);
        assert_eq!(data.name(), network_name);
        assert_eq!(data.aliases(), [DATA_NETWORK_ALIAS.to_owned()]);
        let worm = network_attachment(SeaweedFsRole::Worm, &network_name);
        assert_eq!(worm.name(), network_name);
        assert_eq!(worm.aliases(), [WORM_NETWORK_ALIAS.to_owned()]);
        Ok(())
    }

    #[test]
    fn endpoint_formatting_uses_host_from_endpoint_and_brackets_ipv6() {
        let port = 41234;
        let ipv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        assert_eq!(format_endpoint(ipv4), format!("http://127.0.0.1:{port}"));
        let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        assert_eq!(format_endpoint(ipv6), format!("http://[::1]:{port}"));
    }

    #[test]
    fn redaction_replaces_every_secret_and_ignores_empty_values() -> TestResult<()> {
        let first = generate_hex_token()?;
        let second = generate_hex_token()?;
        let message = format!("first={first} second={second}");
        let redacted = redact_secrets(&message, &[first.as_str(), "", second.as_str()]);
        assert_eq!(redacted, "first=<redacted> second=<redacted>");
        Ok(())
    }
}
