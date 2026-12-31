//! Container-backed PostgreSQL test fixture.
//!
//! [`PostgresFixture`] starts the pinned PostgreSQL image through the single
//! image-pin source in [`crate::images`], waits for a TCP `SELECT 1`
//! healthcheck, applies the embedded `crates/xfeat-pg/bootstrap.sql` with
//! randomly generated credentials, and exposes typed URLs for the superuser,
//! owner, application, projector and administrator roles.
//!
//! Every test receives a fresh database named `xfeat_test_<32 lowercase hex>`
//! from [`PostgresFixture::create_isolated_database`]. The bootstrap script is
//! reapplied to the new database so its schemas, extensions, owners and
//! search path match the base database. Isolation uses a fresh database rather
//! than a schema because migrations and extensions target the `public` and
//! `extensions` schemas directly.
//!
//! Explicit cleanup drops the isolated database with `DROP DATABASE IF EXISTS
//! ... WITH (FORCE)`. If cleanup is skipped or fails, the database remains
//! inside the container until [`PostgresFixture`] is dropped; dropping the
//! fixture removes the container and its anonymous data volumes. The fixture
//! uses only generated ephemeral credentials and has no environment-variable
//! contract.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use testcontainers::bollard::models::{HostConfig, PortBinding};
use testcontainers::core::{CmdWaitFor, ExecCommand, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, Healthcheck, ImageExt};

use crate::{TestResult, test_error};

const POSTGRES_INTERNAL_PORT: u16 = 5432;
const LOOPBACK_HOST: &str = "127.0.0.1";
const BASE_DATABASE: &str = "xfeat";
const BOOTSTRAP_SQL: &[u8] = include_bytes!("../../xfeat-pg/bootstrap.sql");
const BOOTSTRAP_PRELUDE: &[u8] = b"\\getenv xfeat_owner_password PG_OWNER_PASSWORD\n\\getenv xfeat_app_login_password PG_APP_LOGIN_PASSWORD\n\\getenv xfeat_projector_login_password PG_PROJECTOR_LOGIN_PASSWORD\n\\getenv xfeat_admin_login_password PG_ADMIN_LOGIN_PASSWORD\n";
const PGPASSWORD_ENV: &str = "PGPASSWORD";
const OWNER_PASSWORD_ENV: &str = "PG_OWNER_PASSWORD";
const APP_LOGIN_PASSWORD_ENV: &str = "PG_APP_LOGIN_PASSWORD";
const PROJECTOR_LOGIN_PASSWORD_ENV: &str = "PG_PROJECTOR_LOGIN_PASSWORD";
const ADMIN_LOGIN_PASSWORD_ENV: &str = "PG_ADMIN_LOGIN_PASSWORD";
const BOOTSTRAP_CONTAINER_PATH: &str = "/tmp/xfeat-bootstrap.sql";
const CONTAINER_NAME_PREFIX: &str = "xfeat-pg-";
const ISOLATED_DATABASE_PREFIX: &str = "xfeat_test_";
const ISOLATED_DATABASE_TOKEN_BYTES: usize = 16;
const PASSWORD_BYTES: usize = 16;
const INSTANCE_TOKEN_BYTES: usize = 16;
const SERVICE_LABEL_KEY: &str = "xfeat.test.service";
const SERVICE_LABEL_VALUE: &str = "postgres";
const INSTANCE_LABEL_KEY: &str = "xfeat.test.instance";
const HEALTHCHECK_COMMAND: &str = "PGPASSWORD=\"$POSTGRES_PASSWORD\" psql -h 127.0.0.1 -p 5432 -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" -X -q -t -A -v ON_ERROR_STOP=1 -c 'SELECT 1'";
const HEALTHCHECK_INTERVAL: Duration = Duration::from_secs(2);
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTHCHECK_RETRIES: u32 = 30;
const HEALTHCHECK_START_PERIOD: Duration = Duration::from_secs(15);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// PostgreSQL role exposed by the fixture configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgresRole {
    /// Cluster superuser (`xfeat`).
    Superuser,
    /// Schema and migration owner (`xfeat_owner`).
    Owner,
    /// Application login role (`xfeat_app_login`).
    Application,
    /// Projector login role (`xfeat_projector_login`).
    Projector,
    /// Administrator login role (`xfeat_admin_login`).
    Administrator,
}

impl PostgresRole {
    /// Returns the bootstrap role username for this role.
    #[must_use]
    pub const fn username(self) -> &'static str {
        match self {
            Self::Superuser => "xfeat",
            Self::Owner => "xfeat_owner",
            Self::Application => "xfeat_app_login",
            Self::Projector => "xfeat_projector_login",
            Self::Administrator => "xfeat_admin_login",
        }
    }
}

/// Typed PostgreSQL connection URLs for all bootstrap roles.
#[derive(Clone)]
pub struct PostgresConfig {
    /// Superuser connection URL.
    pub superuser_url: String,
    /// Owner connection URL.
    pub owner_url: String,
    /// Application login connection URL.
    pub application_url: String,
    /// Projector login connection URL.
    pub projector_url: String,
    /// Administrator login connection URL.
    pub administrator_url: String,
}

impl PostgresConfig {
    /// Returns the connection URL for `role`.
    #[must_use]
    pub fn url(&self, role: PostgresRole) -> &str {
        match role {
            PostgresRole::Superuser => &self.superuser_url,
            PostgresRole::Owner => &self.owner_url,
            PostgresRole::Application => &self.application_url,
            PostgresRole::Projector => &self.projector_url,
            PostgresRole::Administrator => &self.administrator_url,
        }
    }
}

impl fmt::Debug for PostgresConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresConfig")
            .field("superuser_url", &redacted_url(&self.superuser_url))
            .field("owner_url", &redacted_url(&self.owner_url))
            .field("application_url", &redacted_url(&self.application_url))
            .field("projector_url", &redacted_url(&self.projector_url))
            .field("administrator_url", &redacted_url(&self.administrator_url))
            .finish()
    }
}

/// Running PostgreSQL container with bootstrapped roles and typed URLs.
///
/// Dropping the fixture removes the container and its anonymous volumes.
pub struct PostgresFixture {
    container: ContainerAsync<GenericImage>,
    configuration: PostgresConfig,
    passwords: Passwords,
    endpoint: SocketAddr,
}

impl fmt::Debug for PostgresFixture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresFixture")
            .field("container_id", &self.container.id())
            .field("config", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl PostgresFixture {
    /// Starts PostgreSQL, waits for readiness and applies the bootstrap script.
    ///
    /// # Errors
    ///
    /// Returns an error when the pinned image cannot be parsed or started, the
    /// TCP healthcheck does not become healthy within the startup timeout,
    /// the container endpoint cannot be resolved, credential generation fails,
    /// or bootstrap application fails. Containers created before a failure are
    /// removed by testcontainers cleanup.
    pub async fn start() -> TestResult<Self> {
        let image = crate::images::generic_image(crate::images::POSTGRES)?;
        let (passwords, instance_token) = generate_credentials()?;

        let container_name = format!("{CONTAINER_NAME_PREFIX}{instance_token}");
        let healthcheck = Healthcheck::cmd_shell(HEALTHCHECK_COMMAND)
            .with_interval(HEALTHCHECK_INTERVAL)
            .with_timeout(HEALTHCHECK_TIMEOUT)
            .with_retries(HEALTHCHECK_RETRIES)
            .with_start_period(HEALTHCHECK_START_PERIOD);

        let container = image
            .with_exposed_port(POSTGRES_INTERNAL_PORT.tcp())
            .with_host_config_modifier(restrict_postgres_port_to_loopback)
            .with_ready_conditions(vec![WaitFor::healthcheck()])
            .with_container_name(container_name)
            .with_label(SERVICE_LABEL_KEY, SERVICE_LABEL_VALUE)
            .with_label(INSTANCE_LABEL_KEY, instance_token)
            .with_env_var("POSTGRES_USER", PostgresRole::Superuser.username())
            .with_env_var("POSTGRES_PASSWORD", passwords.superuser.as_str())
            .with_env_var("POSTGRES_DB", BASE_DATABASE)
            .with_copy_to(
                CopyTargetOptions::new(BOOTSTRAP_CONTAINER_PATH).with_mode(0o600),
                bootstrap_script(),
            )
            .with_health_check(healthcheck)
            .with_startup_timeout(STARTUP_TIMEOUT)
            .start()
            .await
            .map_err(|error| {
                container_error("failed to start postgres container", error, &passwords)
            })?;

        let endpoint = container
            .get_endpoint(POSTGRES_INTERNAL_PORT.tcp())
            .await
            .map_err(|error| {
                container_error("failed to resolve postgres endpoint", error, &passwords)
            })?;

        apply_bootstrap(&container, &passwords, BASE_DATABASE).await?;
        let configuration = build_configuration(endpoint, BASE_DATABASE, &passwords);

        Ok(Self {
            container,
            configuration,
            passwords,
            endpoint,
        })
    }

    /// Returns the connection URLs for the base `xfeat` database.
    #[must_use]
    pub fn config(&self) -> &PostgresConfig {
        &self.configuration
    }

    /// Returns the Docker container identifier.
    #[must_use]
    pub fn container_id(&self) -> &str {
        self.container.id()
    }

    /// Runs a `psql` query inside the container over TCP and returns trimmed stdout.
    ///
    /// The role password is passed through `PGPASSWORD` in the exec environment
    /// rather than through shell interpolation or command arguments.
    ///
    /// # Errors
    ///
    /// Returns an error when the container exec fails, the command exits with a
    /// non-zero or missing status code, or stdout is not valid UTF-8. Error
    /// messages redact generated credentials.
    pub async fn psql(&self, role: PostgresRole, database: &str, sql: &str) -> TestResult<String> {
        let arguments = vec![
            "psql".to_owned(),
            "-X".to_owned(),
            "-q".to_owned(),
            "-t".to_owned(),
            "-A".to_owned(),
            "-v".to_owned(),
            "ON_ERROR_STOP=1".to_owned(),
            "-h".to_owned(),
            "127.0.0.1".to_owned(),
            "-p".to_owned(),
            POSTGRES_INTERNAL_PORT.to_string(),
            "-U".to_owned(),
            role.username().to_owned(),
            "-d".to_owned(),
            database.to_owned(),
            "-c".to_owned(),
            sql.to_owned(),
        ];
        let output = exec_psql(
            &self.container,
            arguments,
            self.passwords.role_password(role),
            &self.passwords,
        )
        .await?;
        let secrets = self.passwords.all();
        let stderr = redact_secrets(&String::from_utf8_lossy(&output.stderr), &secrets);

        let Some(exit_code) = output.exit_code else {
            return Err(test_error(format!(
                "psql command exited without a status code: {}",
                stderr.trim()
            )));
        };
        if exit_code != 0 {
            return Err(test_error(format!(
                "psql command failed with exit code {exit_code}: {}",
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| test_error(format!("psql output was not valid utf-8: {error}")))?;
        Ok(stdout.trim().to_owned())
    }

    /// Creates a fresh isolated database and applies the bootstrap script to it.
    ///
    /// The database is named `xfeat_test_<32 lowercase hex>` and owned by
    /// `xfeat_owner`. The returned handle borrows this fixture, so the fixture
    /// must outlive it.
    ///
    /// # Errors
    ///
    /// Returns an error when random name generation fails, database creation
    /// fails, or bootstrap application to the new database fails. A database
    /// created before a bootstrap failure is dropped before returning the error.
    pub async fn create_isolated_database(&self) -> TestResult<IsolatedDatabase<'_>> {
        let suffix = generate_hex_token(ISOLATED_DATABASE_TOKEN_BYTES)?;
        let name = format!("{ISOLATED_DATABASE_PREFIX}{suffix}");
        validate_isolated_database_name(&name)?;

        let create_statement = format!("CREATE DATABASE \"{name}\" OWNER xfeat_owner");
        self.psql(PostgresRole::Superuser, BASE_DATABASE, &create_statement)
            .await?;

        if let Err(error) = apply_bootstrap(&self.container, &self.passwords, &name).await {
            return match self.drop_database(&name).await {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(test_error(format!(
                    "{error}; dropping isolated database after bootstrap failure also failed: {cleanup_error}"
                ))),
            };
        }

        let configuration = build_configuration(self.endpoint, &name, &self.passwords);
        Ok(IsolatedDatabase {
            fixture: self,
            name,
            configuration,
        })
    }

    /// Drops an isolated database with `DROP DATABASE IF EXISTS ... WITH (FORCE)`.
    ///
    /// Only names matching `xfeat_test_<32 lowercase hex>` are accepted; the base
    /// `xfeat` database and arbitrary identifiers are rejected. Dropping an
    /// already absent isolated database succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is not a valid isolated database name or the
    /// drop command fails.
    pub async fn drop_database(&self, name: &str) -> TestResult<()> {
        validate_isolated_database_name(name)?;
        let statement = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
        self.psql(PostgresRole::Superuser, BASE_DATABASE, &statement)
            .await?;
        Ok(())
    }
}

/// Isolated database created by [`PostgresFixture::create_isolated_database`].
///
/// The handle borrows the fixture and exposes connection URLs pointing at the
/// isolated database with the fixture's generated credentials.
pub struct IsolatedDatabase<'a> {
    fixture: &'a PostgresFixture,
    name: String,
    configuration: PostgresConfig,
}

impl fmt::Debug for IsolatedDatabase<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IsolatedDatabase")
            .field("name", &self.name)
            .field("config", &self.configuration)
            .finish()
    }
}

impl IsolatedDatabase<'_> {
    /// Returns the isolated database name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns connection URLs pointing at the isolated database.
    #[must_use]
    pub fn config(&self) -> &PostgresConfig {
        &self.configuration
    }

    /// Drops the isolated database through the parent fixture.
    ///
    /// # Errors
    ///
    /// Returns an error when the drop command fails.
    pub async fn cleanup(&self) -> TestResult<()> {
        self.fixture.drop_database(&self.name).await
    }
}

struct Passwords {
    superuser: String,
    owner: String,
    application: String,
    projector: String,
    administrator: String,
}

impl Passwords {
    fn role_password(&self, role: PostgresRole) -> &str {
        match role {
            PostgresRole::Superuser => &self.superuser,
            PostgresRole::Owner => &self.owner,
            PostgresRole::Application => &self.application,
            PostgresRole::Projector => &self.projector,
            PostgresRole::Administrator => &self.administrator,
        }
    }

    fn all(&self) -> [&str; 5] {
        [
            self.superuser.as_str(),
            self.owner.as_str(),
            self.application.as_str(),
            self.projector.as_str(),
            self.administrator.as_str(),
        ]
    }
}

struct ExecOutput {
    exit_code: Option<i64>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn generate_credentials() -> TestResult<(Passwords, String)> {
    let mut generated_values = Vec::with_capacity(6);
    let superuser = generate_unique_hex_token(PASSWORD_BYTES, &generated_values)?;
    generated_values.push(superuser.clone());
    let owner = generate_unique_hex_token(PASSWORD_BYTES, &generated_values)?;
    generated_values.push(owner.clone());
    let application = generate_unique_hex_token(PASSWORD_BYTES, &generated_values)?;
    generated_values.push(application.clone());
    let projector = generate_unique_hex_token(PASSWORD_BYTES, &generated_values)?;
    generated_values.push(projector.clone());
    let administrator = generate_unique_hex_token(PASSWORD_BYTES, &generated_values)?;
    generated_values.push(administrator.clone());
    let instance_token = generate_unique_hex_token(INSTANCE_TOKEN_BYTES, &generated_values)?;

    Ok((
        Passwords {
            superuser,
            owner,
            application,
            projector,
            administrator,
        },
        instance_token,
    ))
}

fn generate_unique_hex_token(byte_length: usize, existing: &[String]) -> TestResult<String> {
    for _ in 0..8 {
        let token = generate_hex_token(byte_length)?;
        if !existing.iter().any(|value| value == &token) {
            return Ok(token);
        }
    }
    Err(test_error(
        "failed to generate a unique random token after repeated attempts",
    ))
}

fn generate_hex_token(byte_length: usize) -> TestResult<String> {
    let mut bytes = vec![0_u8; byte_length];
    getrandom::fill(&mut bytes)
        .map_err(|error| test_error(format!("failed to generate random bytes: {error}")))?;
    let mut token = String::with_capacity(byte_length * 2);
    for byte in bytes {
        token.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        token.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    Ok(token)
}

fn bootstrap_script() -> Vec<u8> {
    let mut script = Vec::with_capacity(BOOTSTRAP_PRELUDE.len() + BOOTSTRAP_SQL.len());
    script.extend_from_slice(BOOTSTRAP_PRELUDE);
    script.extend_from_slice(BOOTSTRAP_SQL);
    script
}

fn restrict_postgres_port_to_loopback(host_config: &mut HostConfig) {
    host_config.publish_all_ports = Some(false);
    let bindings = host_config.port_bindings.get_or_insert_with(HashMap::new);
    bindings.insert(
        format!("{POSTGRES_INTERNAL_PORT}/tcp"),
        Some(vec![PortBinding {
            host_ip: Some(LOOPBACK_HOST.to_owned()),
            host_port: Some(String::new()),
        }]),
    );
}

fn build_configuration(
    endpoint: SocketAddr,
    database: &str,
    passwords: &Passwords,
) -> PostgresConfig {
    PostgresConfig {
        superuser_url: build_url(
            PostgresRole::Superuser,
            passwords.role_password(PostgresRole::Superuser),
            endpoint,
            database,
        ),
        owner_url: build_url(
            PostgresRole::Owner,
            passwords.role_password(PostgresRole::Owner),
            endpoint,
            database,
        ),
        application_url: build_url(
            PostgresRole::Application,
            passwords.role_password(PostgresRole::Application),
            endpoint,
            database,
        ),
        projector_url: build_url(
            PostgresRole::Projector,
            passwords.role_password(PostgresRole::Projector),
            endpoint,
            database,
        ),
        administrator_url: build_url(
            PostgresRole::Administrator,
            passwords.role_password(PostgresRole::Administrator),
            endpoint,
            database,
        ),
    }
}

fn build_url(role: PostgresRole, password: &str, endpoint: SocketAddr, database: &str) -> String {
    let host = match endpoint.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    };
    format!(
        "postgres://{}:{}@{}:{}/{}?sslmode=disable",
        role.username(),
        password,
        host,
        endpoint.port(),
        database
    )
}

fn validate_isolated_database_name(name: &str) -> TestResult<()> {
    let Some(suffix) = name.strip_prefix(ISOLATED_DATABASE_PREFIX) else {
        return Err(test_error(format!(
            "database name must start with {ISOLATED_DATABASE_PREFIX}: {name}"
        )));
    };
    let valid_length = suffix.len() == ISOLATED_DATABASE_TOKEN_BYTES * 2;
    let valid_characters = suffix
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid_length || !valid_characters {
        return Err(test_error(format!(
            "database name must be {ISOLATED_DATABASE_PREFIX} followed by {} lowercase hex characters: {name}",
            ISOLATED_DATABASE_TOKEN_BYTES * 2
        )));
    }
    Ok(())
}

async fn apply_bootstrap(
    container: &ContainerAsync<GenericImage>,
    passwords: &Passwords,
    database: &str,
) -> TestResult<()> {
    let arguments = vec![
        "psql".to_owned(),
        "-X".to_owned(),
        "-q".to_owned(),
        "-h".to_owned(),
        LOOPBACK_HOST.to_owned(),
        "-p".to_owned(),
        POSTGRES_INTERNAL_PORT.to_string(),
        "-U".to_owned(),
        PostgresRole::Superuser.username().to_owned(),
        "-d".to_owned(),
        database.to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
        "-f".to_owned(),
        BOOTSTRAP_CONTAINER_PATH.to_owned(),
    ];
    let environment = [
        (PGPASSWORD_ENV.to_owned(), passwords.superuser.clone()),
        (OWNER_PASSWORD_ENV.to_owned(), passwords.owner.clone()),
        (
            APP_LOGIN_PASSWORD_ENV.to_owned(),
            passwords.application.clone(),
        ),
        (
            PROJECTOR_LOGIN_PASSWORD_ENV.to_owned(),
            passwords.projector.clone(),
        ),
        (
            ADMIN_LOGIN_PASSWORD_ENV.to_owned(),
            passwords.administrator.clone(),
        ),
    ];
    let output = exec_command(container, arguments, &environment, passwords).await?;
    let secrets = passwords.all();
    let stderr = redact_secrets(&String::from_utf8_lossy(&output.stderr), &secrets);

    match output.exit_code {
        Some(0) => Ok(()),
        Some(exit_code) => Err(test_error(format!(
            "postgres bootstrap failed for database {database} with exit code {exit_code}: {}",
            stderr.trim()
        ))),
        None => Err(test_error(format!(
            "postgres bootstrap exited without a status code for database {database}: {}",
            stderr.trim()
        ))),
    }
}

async fn exec_psql(
    container: &ContainerAsync<GenericImage>,
    arguments: Vec<String>,
    password: &str,
    passwords: &Passwords,
) -> TestResult<ExecOutput> {
    let environment = [(PGPASSWORD_ENV.to_owned(), password.to_owned())];
    exec_command(container, arguments, &environment, passwords).await
}

async fn exec_command(
    container: &ContainerAsync<GenericImage>,
    arguments: Vec<String>,
    environment: &[(String, String)],
    passwords: &Passwords,
) -> TestResult<ExecOutput> {
    let command = ExecCommand::new(arguments)
        .with_env_vars(environment.iter().cloned())
        .with_cmd_ready_condition(CmdWaitFor::Nothing);
    let mut execution = container.exec(command).await.map_err(|error| {
        container_error("failed to run container psql command", error, passwords)
    })?;

    // testcontainers splits the exec output stream and drains both streams on
    // a background task into unbounded channels, so reading stdout followed by
    // stderr cannot deadlock on a full stderr pipe.
    let stdout = execution.stdout_to_vec().await.map_err(|error| {
        container_error("failed to read container psql stdout", error, passwords)
    })?;
    let stderr = execution.stderr_to_vec().await.map_err(|error| {
        container_error("failed to read container psql stderr", error, passwords)
    })?;
    let exit_code = execution.exit_code().await.map_err(|error| {
        container_error(
            "failed to inspect container psql exit code",
            error,
            passwords,
        )
    })?;

    Ok(ExecOutput {
        exit_code,
        stdout,
        stderr,
    })
}

fn container_error(
    context: &str,
    error: impl fmt::Display,
    passwords: &Passwords,
) -> crate::TestError {
    let secrets = passwords.all();
    test_error(format!(
        "{context}: {}",
        redact_secrets(&error.to_string(), &secrets)
    ))
}

fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut redacted = input.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            redacted = redacted.replace(secret, "<redacted>");
        }
    }
    redacted
}

fn redacted_url(url: &str) -> String {
    let Some(remainder) = url.strip_prefix("postgres://") else {
        return "<redacted>".to_owned();
    };
    let Some((userinfo, rest)) = remainder.split_once('@') else {
        return "<redacted>".to_owned();
    };
    let Some((username, _password)) = userinfo.split_once(':') else {
        return "<redacted>".to_owned();
    };
    format!("postgres://{username}:<redacted>@{rest}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_usernames_match_bootstrap_roles() {
        assert_eq!(PostgresRole::Superuser.username(), "xfeat");
        assert_eq!(PostgresRole::Owner.username(), "xfeat_owner");
        assert_eq!(PostgresRole::Application.username(), "xfeat_app_login");
        assert_eq!(PostgresRole::Projector.username(), "xfeat_projector_login");
        assert_eq!(PostgresRole::Administrator.username(), "xfeat_admin_login");
    }

    #[test]
    fn config_url_lookup_and_debug_redact_credentials() -> TestResult<()> {
        let password = generate_hex_token(PASSWORD_BYTES)?;
        let make_url = |role: PostgresRole| {
            format!(
                "postgres://{}:{}@example.invalid:5432/xfeat?sslmode=disable",
                role.username(),
                password
            )
        };
        let configuration = PostgresConfig {
            superuser_url: make_url(PostgresRole::Superuser),
            owner_url: make_url(PostgresRole::Owner),
            application_url: make_url(PostgresRole::Application),
            projector_url: make_url(PostgresRole::Projector),
            administrator_url: make_url(PostgresRole::Administrator),
        };

        assert!(
            configuration.url(PostgresRole::Superuser) == configuration.superuser_url,
            "superuser role url lookup mismatch"
        );
        assert!(
            configuration.url(PostgresRole::Owner) == configuration.owner_url,
            "owner role url lookup mismatch"
        );
        assert!(
            configuration.url(PostgresRole::Application) == configuration.application_url,
            "application role url lookup mismatch"
        );
        assert!(
            configuration.url(PostgresRole::Projector) == configuration.projector_url,
            "projector role url lookup mismatch"
        );
        assert!(
            configuration.url(PostgresRole::Administrator) == configuration.administrator_url,
            "administrator role url lookup mismatch"
        );

        let debug_output = format!("{configuration:?}");
        assert!(debug_output.contains("<redacted>"));
        assert!(!debug_output.contains(&password));
        assert!(debug_output.contains("postgres://xfeat:<redacted>@example.invalid:5432"));
        assert_eq!(redacted_url("not-a-url"), "<redacted>");
        Ok(())
    }

    #[test]
    fn isolated_database_name_validation_accepts_only_generated_shape() -> TestResult<()> {
        let suffix = generate_hex_token(ISOLATED_DATABASE_TOKEN_BYTES)?;
        let valid_name = format!("{ISOLATED_DATABASE_PREFIX}{suffix}");
        validate_isolated_database_name(&valid_name)?;

        assert!(validate_isolated_database_name("xfeat").is_err());
        assert!(validate_isolated_database_name("xfeat_test_short").is_err());
        assert!(
            validate_isolated_database_name("xfeat_test_0123456789abcdef0123456789ABCDEF").is_err()
        );
        assert!(
            validate_isolated_database_name("xfeat_test_0123456789abcdef0123456789abcde").is_err()
        );
        Ok(())
    }

    #[test]
    fn redaction_replaces_every_secret() {
        let secrets = Passwords {
            superuser: "superuser-secret-value".to_owned(),
            owner: "owner-secret-value".to_owned(),
            application: "application-secret-value".to_owned(),
            projector: "projector-secret-value".to_owned(),
            administrator: "administrator-secret-value".to_owned(),
        };
        let all = secrets.all();
        let message = format!(
            "values {} {} {} {} {}",
            secrets.superuser,
            secrets.owner,
            secrets.application,
            secrets.projector,
            secrets.administrator
        );
        let redacted = redact_secrets(&message, &all);
        assert!(!redacted.contains("secret-value"));
        assert_eq!(redacted.matches("<redacted>").count(), 5);
    }
}
