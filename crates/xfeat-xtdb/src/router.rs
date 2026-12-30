//! Tenant router and idempotent organization database provisioning.
//!
//! The router routes every organization request to its registered XTDB cluster
//! and organization database. `shared_cluster` shares one pgwire endpoint and
//! relies on the per-organization database name plus `SqlValidator`; a
//! `dedicated_cluster` has its own endpoint and therefore physical isolation.
//! Provisioning builds the secondary database configuration from the
//! `xtdb_clusters.log_backend` setting (`!Kafka` + S3 or `!Local` with per-organization
//! paths containing the full UUID), treats `xtdb/db-exists` as an idempotent
//! success, retries transient `xtdb/db-being-detached` with a bounded deadline,
//! confirms asynchronous `DETACH` teardown with the non-destructive
//! `partitions: 2` probe, and compensates with `DETACH DATABASE` only when
//! initialization fails after a fresh attach.
//!
//! `ATTACH` must never target unreachable storage/log backends: on XTDB 2.2.1
//! a failed open poisons the primary source log (XF-2 finding) with
//! `xtdb.error/unknown` and is a fatal source-log incident, never a candidate
//! for compensating `DETACH` or in-place retry. `provision_organization_database`
//! therefore enforces `preflight_provisioning` (canonical storage prefix,
//! reachable primary pgwire, S3/Kafka endpoints or local canonical paths)
//! before issuing any `ATTACH`.

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio_postgres::NoTls;
use uuid::Uuid;

use crate::attach::{
    KafkaS3Config, LocalConfig, SecondaryDatabaseConfig, organization_database_name,
    organization_kafka_replica_topic, organization_kafka_topic, organization_local_log_path,
    organization_local_storage_path, organization_storage_prefix,
};
use crate::client::{XtdbClient, XtdbError, xtdb_error_code, xtdb_error_message};

const DEFAULT_APPLICATION_NAME: &str = "xfeat-server";
const CLIENT_POOL_SIZE: usize = 16;
const ATTACH_RETRY_DEADLINE: Duration = Duration::from_secs(30);
const ATTACH_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const TEARDOWN_PROBE_DEADLINE: Duration = Duration::from_secs(30);
const TEARDOWN_PROBE_INTERVAL: Duration = Duration::from_millis(10);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);
const PREFLIGHT_REACHABILITY_PREFIX: &str = "preflight reachability check failed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TeardownProbeCode {
    Pending,
    Complete,
    Unexpected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationMode {
    SharedCluster,
    DedicatedCluster,
}

impl IsolationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SharedCluster => "shared_cluster",
            Self::DedicatedCluster => "dedicated_cluster",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "shared_cluster" => Some(Self::SharedCluster),
            "dedicated_cluster" => Some(Self::DedicatedCluster),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogBackend {
    Kafka,
    Local,
}

impl LogBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kafka => "kafka",
            Self::Local => "local",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "kafka" => Some(Self::Kafka),
            "local" => Some(Self::Local),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct XtdbClusterConnection {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub primary_database: String,
}

impl fmt::Debug for XtdbClusterConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XtdbClusterConnection")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("primary_database", &self.primary_database)
            .finish()
    }
}

impl XtdbClusterConnection {
    pub fn new(host: impl Into<String>, port: u16, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            user: user.into(),
            password: None,
            primary_database: "xtdb".to_string(),
        }
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn pg_config(&self, database: &str) -> tokio_postgres::Config {
        let mut config = tokio_postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .user(&self.user)
            .dbname(database)
            .application_name(DEFAULT_APPLICATION_NAME);
        if let Some(password) = &self.password {
            config.password(password);
        }
        config
    }

    fn primary_pg_config(&self) -> tokio_postgres::Config {
        self.pg_config(&self.primary_database)
    }
}

#[derive(Debug, Clone)]
pub struct KafkaClusterSettings {
    pub cluster_alias: String,
    pub remote_alias: String,
    pub bucket: String,
    /// S3 endpoint written into the `ATTACH` YAML (visible from the XTDB node).
    pub endpoint: String,
    pub region: String,
    pub path_style_access_enabled: bool,
    pub auto_create_topic: bool,
    /// S3 endpoint reachable from the server for preflight. Defaults to
    /// `endpoint` when unset; set this when the ATTACH endpoint is node-internal.
    pub preflight_s3_endpoint: Option<String>,
    /// Kafka bootstrap servers reachable from the server for preflight, as
    /// `host:port[,host:port...]`. Required for Kafka-backed clusters.
    pub preflight_kafka_bootstrap_servers: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LocalClusterSettings {
    /// Root path visible inside the XTDB node; per-organization paths add
    /// `organizations/<organization_id>/{log,storage}`.
    pub root_path: String,
}

#[derive(Debug, Clone)]
pub struct XtdbClusterConfig {
    pub cluster_id: String,
    pub isolation_mode: IsolationMode,
    pub log_backend: LogBackend,
    pub connection: XtdbClusterConnection,
    pub kafka: Option<KafkaClusterSettings>,
    pub local: Option<LocalClusterSettings>,
    pub max_databases: Option<usize>,
}

impl XtdbClusterConfig {
    pub fn shared_kafka(
        cluster_id: impl Into<String>,
        connection: XtdbClusterConnection,
        kafka: KafkaClusterSettings,
        max_databases: usize,
    ) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            isolation_mode: IsolationMode::SharedCluster,
            log_backend: LogBackend::Kafka,
            connection,
            kafka: Some(kafka),
            local: None,
            max_databases: Some(max_databases),
        }
    }

    pub fn dedicated_local(
        cluster_id: impl Into<String>,
        connection: XtdbClusterConnection,
        local: LocalClusterSettings,
    ) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            isolation_mode: IsolationMode::DedicatedCluster,
            log_backend: LogBackend::Local,
            connection,
            kafka: None,
            local: Some(local),
            max_databases: Some(1),
        }
    }

    fn database_limit(&self) -> usize {
        match self.isolation_mode {
            IsolationMode::SharedCluster => self.max_databases.unwrap_or(usize::MAX),
            IsolationMode::DedicatedCluster => 1,
        }
    }

    fn kafka_settings(&self, cluster_id: &str) -> Result<&KafkaClusterSettings, XtdbError> {
        self.kafka.as_ref().ok_or_else(|| {
            XtdbError::Config(format!("cluster '{cluster_id}' has no Kafka/S3 settings"))
        })
    }

    fn local_settings(&self, cluster_id: &str) -> Result<&LocalClusterSettings, XtdbError> {
        self.local.as_ref().ok_or_else(|| {
            XtdbError::Config(format!("cluster '{cluster_id}' has no local root settings"))
        })
    }
}

/// Row shape of the global PostgreSQL `xtdb_clusters` registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XtdbClusterRow {
    pub id: String,
    pub isolation_mode: String,
    pub log_backend: String,
    pub pgwire_dsn_secret_name: String,
    pub max_databases: Option<usize>,
    pub is_active: bool,
}

impl XtdbClusterConfig {
    /// Builds a router cluster configuration from an `xtdb_clusters` row:
    /// `isolation_mode` selects `shared_cluster`/`dedicated_cluster` and
    /// `log_backend` selects `!Kafka` + S3 or `!Local`.
    pub fn from_cluster_row(
        row: &XtdbClusterRow,
        connection: XtdbClusterConnection,
        kafka: Option<KafkaClusterSettings>,
        local: Option<LocalClusterSettings>,
    ) -> Result<Self, XtdbError> {
        if !row.is_active {
            return Err(XtdbError::Config(format!(
                "xtdb cluster '{}' is inactive",
                row.id
            )));
        }
        let isolation_mode = IsolationMode::parse(&row.isolation_mode).ok_or_else(|| {
            XtdbError::Config(format!(
                "xtdb cluster '{}' has unknown isolation_mode '{}'",
                row.id, row.isolation_mode
            ))
        })?;
        let log_backend = LogBackend::parse(&row.log_backend).ok_or_else(|| {
            XtdbError::Config(format!(
                "xtdb cluster '{}' has unknown log_backend '{}'",
                row.id, row.log_backend
            ))
        })?;
        Ok(Self {
            cluster_id: row.id.clone(),
            isolation_mode,
            log_backend,
            connection,
            kafka,
            local,
            max_databases: row.max_databases,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationPlacement {
    pub organization_id: Uuid,
    pub cluster_id: String,
    pub database_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachOutcome {
    /// The database was attached by this call.
    Attached,
    /// The database already existed; repeating ATTACH is an idempotent success.
    AlreadyAttached,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionOutcome {
    pub attach: AttachOutcome,
    pub database_name: String,
    pub initialized: bool,
}

#[derive(Debug)]
pub enum RollbackOutcome {
    NotNeeded,
    Detached,
    Failed(String),
}

impl std::fmt::Display for RollbackOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotNeeded => write!(formatter, "rollback not needed"),
            Self::Detached => write!(formatter, "rollback DETACH succeeded"),
            Self::Failed(reason) => write!(formatter, "rollback DETACH failed: {reason}"),
        }
    }
}

struct ClusterRuntime {
    config: XtdbClusterConfig,
}

pub struct XtdbTenantRouter {
    clusters: HashMap<String, ClusterRuntime>,
    placements: RwLock<HashMap<Uuid, OrganizationPlacement>>,
    clients: RwLock<HashMap<Uuid, XtdbClient>>,
}

fn lock_poisoned(lock_name: &str) -> XtdbError {
    XtdbError::Config(format!("xtdb {lock_name} lock poisoned"))
}

fn validate_cluster_config(config: &XtdbClusterConfig) -> Result<(), XtdbError> {
    if config.cluster_id.is_empty() {
        return Err(XtdbError::Config(
            "xtdb cluster id must not be empty".to_string(),
        ));
    }
    match config.log_backend {
        LogBackend::Kafka => {
            if config.kafka.is_none() {
                return Err(XtdbError::Config(format!(
                    "cluster '{}' uses kafka log backend without Kafka/S3 settings",
                    config.cluster_id
                )));
            }
        }
        LogBackend::Local => {
            if config.local.is_none() {
                return Err(XtdbError::Config(format!(
                    "cluster '{}' uses local log backend without local root settings",
                    config.cluster_id
                )));
            }
        }
    }
    if config.isolation_mode == IsolationMode::DedicatedCluster
        && config.max_databases.is_some_and(|limit| limit != 1)
    {
        return Err(XtdbError::Config(format!(
            "dedicated cluster '{}' must allow exactly one database",
            config.cluster_id
        )));
    }
    Ok(())
}

fn cluster_database_usage(
    placements: &HashMap<Uuid, OrganizationPlacement>,
    cluster_id: &str,
) -> usize {
    placements
        .values()
        .filter(|placement| placement.cluster_id == cluster_id)
        .count()
}

fn ensure_cluster_capacity(
    cluster: &XtdbClusterConfig,
    cluster_id: &str,
    placements: &HashMap<Uuid, OrganizationPlacement>,
) -> Result<(), XtdbError> {
    let limit = cluster.database_limit();
    if cluster_database_usage(placements, cluster_id) >= limit {
        return Err(XtdbError::Config(format!(
            "xtdb cluster '{cluster_id}' is at its database limit ({limit})"
        )));
    }
    Ok(())
}

impl XtdbTenantRouter {
    pub fn new(clusters: Vec<XtdbClusterConfig>) -> Result<Self, XtdbError> {
        let mut map = HashMap::new();
        for config in clusters {
            validate_cluster_config(&config)?;
            if map
                .insert(config.cluster_id.clone(), ClusterRuntime { config })
                .is_some()
            {
                return Err(XtdbError::Config(
                    "duplicate xtdb cluster id registered".to_string(),
                ));
            }
        }
        Ok(Self {
            clusters: map,
            placements: RwLock::new(HashMap::new()),
            clients: RwLock::new(HashMap::new()),
        })
    }

    pub fn cluster(&self, cluster_id: &str) -> Result<&XtdbClusterConfig, XtdbError> {
        self.clusters
            .get(cluster_id)
            .map(|runtime| &runtime.config)
            .ok_or_else(|| XtdbError::Config(format!("unknown xtdb cluster '{cluster_id}'")))
    }

    pub fn register_organization(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
        database_name: &str,
    ) -> Result<OrganizationPlacement, XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        let expected_name = organization_database_name(organization_id);
        if database_name != expected_name {
            return Err(XtdbError::Config(format!(
                "organization {organization_id} must use database name {expected_name}, got {database_name}"
            )));
        }
        let mut placements = self
            .placements
            .write()
            .map_err(|_| lock_poisoned("placement"))?;
        if let Some(existing) = placements.get(&organization_id) {
            if existing.cluster_id == cluster_id && existing.database_name == database_name {
                return Ok(existing.clone());
            }
            return Err(XtdbError::Config(format!(
                "organization {organization_id} is already placed on cluster '{}'",
                existing.cluster_id
            )));
        }
        ensure_cluster_capacity(cluster, cluster_id, &placements)?;
        let placement = OrganizationPlacement {
            organization_id,
            cluster_id: cluster_id.to_string(),
            database_name: database_name.to_string(),
        };
        placements.insert(organization_id, placement.clone());
        Ok(placement)
    }

    pub fn placement(&self, organization_id: Uuid) -> Result<OrganizationPlacement, XtdbError> {
        self.placements
            .read()
            .map_err(|_| lock_poisoned("placement"))?
            .get(&organization_id)
            .cloned()
            .ok_or_else(|| {
                XtdbError::Config(format!(
                    "organization {organization_id} has no xtdb placement"
                ))
            })
    }

    pub fn database_config_for(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
    ) -> Result<(String, SecondaryDatabaseConfig), XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        let database_name = organization_database_name(organization_id);
        let config = match cluster.log_backend {
            LogBackend::Kafka => {
                let kafka = cluster.kafka_settings(cluster_id)?;
                SecondaryDatabaseConfig::KafkaS3(KafkaS3Config {
                    cluster_alias: kafka.cluster_alias.clone(),
                    topic: organization_kafka_topic(organization_id),
                    replica_topic: organization_kafka_replica_topic(organization_id),
                    auto_create_topic: kafka.auto_create_topic,
                    bucket: kafka.bucket.clone(),
                    prefix: organization_storage_prefix(organization_id),
                    remote_alias: kafka.remote_alias.clone(),
                    endpoint: kafka.endpoint.clone(),
                    region: kafka.region.clone(),
                    path_style_access_enabled: kafka.path_style_access_enabled,
                })
            }
            LogBackend::Local => {
                let local = cluster.local_settings(cluster_id)?;
                SecondaryDatabaseConfig::Local(LocalConfig {
                    log_path: organization_local_log_path(&local.root_path, organization_id),
                    storage_path: organization_local_storage_path(
                        &local.root_path,
                        organization_id,
                    ),
                })
            }
        };
        Ok((database_name, config))
    }

    /// Returns a validator-guarded client for the organization's database.
    pub async fn client_for(&self, organization_id: Uuid) -> Result<XtdbClient, XtdbError> {
        if let Some(client) = self
            .clients
            .read()
            .map_err(|_| lock_poisoned("client cache"))?
            .get(&organization_id)
        {
            return Ok(client.clone());
        }
        let placement = self.placement(organization_id)?;
        let cluster = self.cluster(&placement.cluster_id)?;
        let client = XtdbClient::new(
            cluster.connection.pg_config(&placement.database_name),
            &placement.database_name,
            CLIENT_POOL_SIZE,
        )?;
        let mut clients = self
            .clients
            .write()
            .map_err(|_| lock_poisoned("client cache"))?;
        Ok(clients.entry(organization_id).or_insert(client).clone())
    }

    /// Preflight helper: verifies the cluster allows another organization
    /// database without attaching anything.
    pub fn preflight_capacity(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
    ) -> Result<(), XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        let placements = self
            .placements
            .read()
            .map_err(|_| lock_poisoned("placement"))?;
        if placements.contains_key(&organization_id) {
            return Ok(());
        }
        ensure_cluster_capacity(cluster, cluster_id, &placements)
    }

    /// Verifies the canonical organization database name, S3 prefix, Kafka
    /// topics and local paths against `attach.rs` without touching XTDB.
    pub fn verify_organization_storage_prefix(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
    ) -> Result<(), XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        let (database_name, secondary) = self.database_config_for(organization_id, cluster_id)?;
        let local_root_path = cluster.local.as_ref().map(|local| local.root_path.as_str());
        validate_organization_storage_config(
            organization_id,
            &database_name,
            &secondary,
            local_root_path,
        )
        .map_err(|reason| {
            XtdbError::Config(format!(
                "organization storage prefix verification failed for cluster '{cluster_id}': {reason}"
            ))
        })
    }

    /// Preflight run before any `ATTACH`: enforces capacity, canonical storage
    /// identity, reachable server-side S3/Kafka endpoints for Kafka/S3 clusters
    /// (or canonical local paths for local clusters), and a read-only `SELECT 1`
    /// against the primary XTDB pgwire database.
    ///
    /// Bad configuration is reported as `XtdbError::Config` (terminal);
    /// reachability failures are reported as `XtdbError::Provisioning` with the
    /// `preflight reachability check failed` prefix (retryable).
    pub async fn preflight_provisioning(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
    ) -> Result<(), XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        self.preflight_capacity(organization_id, cluster_id)?;
        self.verify_organization_storage_prefix(organization_id, cluster_id)?;
        match cluster.log_backend {
            LogBackend::Kafka => {
                let kafka = cluster.kafka_settings(cluster_id)?;
                let (s3_endpoint, kafka_servers) =
                    validate_kafka_preflight_settings(cluster_id, kafka)?;
                check_endpoint_reachable("S3", &s3_endpoint).await?;
                for server in &kafka_servers {
                    check_endpoint_reachable("Kafka", server).await?;
                }
            }
            LogBackend::Local => {
                let local = cluster.local_settings(cluster_id)?;
                validate_local_root(&local.root_path).map_err(|reason| {
                    XtdbError::Config(format!("cluster '{cluster_id}': {reason}"))
                })?;
            }
        }
        check_primary_pgwire_reachable(&cluster.connection).await
    }

    /// Attaches the organization database idempotently and runs the supplied
    /// initialization statements on first attach.
    ///
    /// Runs `preflight_provisioning` before any `ATTACH`. Transient
    /// `xtdb/db-being-detached` errors are retried with a bounded deadline.
    /// Repeating an already attached database (`xtdb/db-exists`) is treated as
    /// success without re-running initialization. A failed attach open
    /// (`Failed to open database`) is a fatal primary source-log incident, and
    /// failed `ATTACH` calls are never compensated with `DETACH`. Only
    /// initialization failures after a fresh attach are compensated with
    /// `DETACH DATABASE` and confirmed teardown before the error is returned.
    pub async fn provision_organization_database(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
        initialization_sql: &[String],
    ) -> Result<ProvisionOutcome, XtdbError> {
        self.preflight_provisioning(organization_id, cluster_id)
            .await?;
        let cluster = self.cluster(cluster_id)?;
        let (database_name, secondary) = self.database_config_for(organization_id, cluster_id)?;
        let attach_sql = secondary.attach_database_sql(&database_name);
        let admin_config = cluster.connection.primary_pg_config();
        let admin = connect_raw(&admin_config).await?;

        let attach = match attach_database_with_retry(&admin, &attach_sql).await {
            Ok(()) => AttachOutcome::Attached,
            Err(error) if xtdb_error_code(&error).as_deref() == Some("xtdb/db-exists") => {
                AttachOutcome::AlreadyAttached
            }
            Err(error) if is_failed_attach_open(&error) => {
                return Err(XtdbError::Provisioning(format!(
                    "ATTACH DATABASE {database_name} failed to open the database: {error}; \
                     this is a fatal primary source-log incident: the failed attach is recorded \
                     in the primary source log and primary writes fail with Ingestion stopped; \
                     do not retry in place or issue a compensating DETACH; manual recovery is required"
                )));
            }
            Err(error) => {
                return Err(XtdbError::Provisioning(format!(
                    "ATTACH DATABASE {database_name} failed without a compensating DETACH: {error}"
                )));
            }
        };

        if attach == AttachOutcome::AlreadyAttached {
            drop(admin);
            let placement =
                self.register_organization(organization_id, cluster_id, &database_name)?;
            let _ = placement;
            return Ok(ProvisionOutcome {
                attach,
                database_name,
                initialized: false,
            });
        }

        if let Err(reason) = initialize_organization_database(
            &cluster.connection,
            &database_name,
            initialization_sql,
        )
        .await
        {
            let rollback = rollback_detach(&admin, &database_name).await;
            return Err(XtdbError::Provisioning(format!("{reason}; {rollback}")));
        }
        drop(admin);
        self.register_organization(organization_id, cluster_id, &database_name)?;
        Ok(ProvisionOutcome {
            attach,
            database_name,
            initialized: true,
        })
    }

    /// Issues `DETACH DATABASE`, waits for confirmed asynchronous teardown, and
    /// only then removes the organization placement and cached client.
    pub async fn detach_organization_database(
        &self,
        organization_id: Uuid,
    ) -> Result<(), XtdbError> {
        let placement = self.placement(organization_id)?;
        let cluster = self.cluster(&placement.cluster_id)?;
        let admin_config = cluster.connection.primary_pg_config();
        let admin = connect_raw(&admin_config).await?;
        detach_and_confirm(&admin, &placement.database_name).await?;
        self.placements
            .write()
            .map_err(|_| lock_poisoned("placement"))?
            .remove(&organization_id);
        self.clients
            .write()
            .map_err(|_| lock_poisoned("client cache"))?
            .remove(&organization_id);
        Ok(())
    }
}

async fn attach_database_with_retry(
    admin: &tokio_postgres::Client,
    attach_sql: &str,
) -> Result<(), tokio_postgres::Error> {
    let deadline = Instant::now() + ATTACH_RETRY_DEADLINE;
    loop {
        match admin.batch_execute(attach_sql).await {
            Ok(()) => return Ok(()),
            Err(error) if xtdb_error_code(&error).as_deref() == Some("xtdb/db-being-detached") => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        tokio::time::sleep(ATTACH_RETRY_INTERVAL).await;
    }
}

fn is_failed_attach_open(error: &tokio_postgres::Error) -> bool {
    let Some(database_error) = error.as_db_error() else {
        return false;
    };
    let code = xtdb_error_code(error);
    is_fatal_failed_open_code(code.as_deref(), database_error.message())
}

fn is_fatal_failed_open_code(code: Option<&str>, message: &str) -> bool {
    code == Some("xtdb.error/unknown") && message.contains("Failed to open database")
}

fn classify_teardown_probe_code(code: Option<&str>) -> TeardownProbeCode {
    match code {
        Some("xtdb/db-being-detached") => TeardownProbeCode::Pending,
        Some("xtdb/multi-partition-not-yet-enabled") => TeardownProbeCode::Complete,
        _ => TeardownProbeCode::Unexpected,
    }
}

async fn detach_and_confirm(
    admin: &tokio_postgres::Client,
    database_name: &str,
) -> Result<(), XtdbError> {
    let detach_sql = format!("DETACH DATABASE {database_name};");
    match admin.batch_execute(&detach_sql).await {
        Ok(()) => {}
        Err(error) if xtdb_error_code(&error).as_deref() == Some("xtdb/db-being-detached") => {}
        Err(error) => {
            return Err(XtdbError::Provisioning(format!(
                "DETACH DATABASE {database_name} failed: {error}"
            )));
        }
    }
    confirm_teardown(admin, database_name).await
}

async fn confirm_teardown(
    admin: &tokio_postgres::Client,
    database_name: &str,
) -> Result<(), XtdbError> {
    // 2.2.1 has no teardown-complete API; the `partitions: 2` ATTACH probe is
    // non-destructive and only reports `xtdb/multi-partition-not-yet-enabled`
    // after teardown completes (XF-2/XF-9; re-verify on XTDB upgrades).
    let probe_sql = format!("ATTACH DATABASE {database_name} WITH $$ partitions: 2 $$;");
    let deadline = Instant::now() + TEARDOWN_PROBE_DEADLINE;
    loop {
        match admin.batch_execute(&probe_sql).await {
            Ok(()) => {
                return Err(XtdbError::Provisioning(format!(
                    "teardown probe for {database_name} unexpectedly attached the database"
                )));
            }
            Err(error) => match classify_teardown_probe_code(xtdb_error_code(&error).as_deref()) {
                TeardownProbeCode::Complete => return Ok(()),
                TeardownProbeCode::Pending => {}
                TeardownProbeCode::Unexpected => {
                    return Err(XtdbError::Provisioning(format!(
                        "teardown probe for {database_name} failed: {error}"
                    )));
                }
            },
        }
        if Instant::now() >= deadline {
            return Err(XtdbError::Provisioning(format!(
                "timed out waiting for {database_name} teardown confirmation"
            )));
        }
        tokio::time::sleep(TEARDOWN_PROBE_INTERVAL).await;
    }
}

async fn rollback_detach(admin: &tokio_postgres::Client, database_name: &str) -> RollbackOutcome {
    match detach_and_confirm(admin, database_name).await {
        Ok(()) => RollbackOutcome::Detached,
        Err(error) => RollbackOutcome::Failed(error.to_string()),
    }
}

async fn connect_raw(config: &tokio_postgres::Config) -> Result<tokio_postgres::Client, XtdbError> {
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn initialize_organization_database(
    connection: &XtdbClusterConnection,
    database_name: &str,
    initialization_sql: &[String],
) -> Result<(), String> {
    if initialization_sql.is_empty() {
        return Ok(());
    }
    let organization_config = connection.pg_config(database_name);
    let organization_admin = connect_raw(&organization_config).await.map_err(|error| {
        format!("connecting to {database_name} for initialization failed: {error}")
    })?;
    for statement in initialization_sql {
        if let Err(error) = organization_admin.batch_execute(statement).await {
            drop(organization_admin);
            return Err(format!("initialization of {database_name} failed: {error}"));
        }
    }
    drop(organization_admin);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPort {
    host: String,
    port: u16,
}

impl HostPort {
    fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn validate_organization_storage_config(
    organization_id: Uuid,
    database_name: &str,
    secondary: &SecondaryDatabaseConfig,
    local_root_path: Option<&str>,
) -> Result<(), String> {
    let expected_database_name = organization_database_name(organization_id);
    if database_name != expected_database_name {
        return Err(format!(
            "database name '{database_name}' does not match canonical '{expected_database_name}'"
        ));
    }
    match secondary {
        SecondaryDatabaseConfig::KafkaS3(config) => {
            let expected_prefix = organization_storage_prefix(organization_id);
            let literal_prefix = format!("organizations/{organization_id}");
            if config.prefix != expected_prefix || config.prefix != literal_prefix {
                return Err(format!(
                    "S3 prefix '{}' does not match canonical '{literal_prefix}'",
                    config.prefix
                ));
            }
            let expected_topic = organization_kafka_topic(organization_id);
            if config.topic != expected_topic {
                return Err(format!(
                    "Kafka topic '{}' does not match canonical '{expected_topic}'",
                    config.topic
                ));
            }
            let expected_replica_topic = organization_kafka_replica_topic(organization_id);
            if config.replica_topic != expected_replica_topic {
                return Err(format!(
                    "Kafka replica topic '{}' does not match canonical '{expected_replica_topic}'",
                    config.replica_topic
                ));
            }
            for (field, value) in [
                ("cluster_alias", config.cluster_alias.as_str()),
                ("remote_alias", config.remote_alias.as_str()),
                ("bucket", config.bucket.as_str()),
                ("endpoint", config.endpoint.as_str()),
                ("region", config.region.as_str()),
            ] {
                if value.trim().is_empty() {
                    return Err(format!("Kafka/S3 config field '{field}' must not be empty"));
                }
            }
            Ok(())
        }
        SecondaryDatabaseConfig::Local(config) => {
            let root_path = local_root_path.ok_or_else(|| {
                "local secondary database configuration requires a local root path".to_string()
            })?;
            validate_local_root(root_path)?;
            let expected_log_path = organization_local_log_path(root_path, organization_id);
            if config.log_path != expected_log_path {
                return Err(format!(
                    "local log path '{}' does not match canonical '{expected_log_path}'",
                    config.log_path
                ));
            }
            let expected_storage_path = organization_local_storage_path(root_path, organization_id);
            if config.storage_path != expected_storage_path {
                return Err(format!(
                    "local storage path '{}' does not match canonical '{expected_storage_path}'",
                    config.storage_path
                ));
            }
            Ok(())
        }
    }
}

fn validate_local_root(root_path: &str) -> Result<(), String> {
    if root_path.trim().is_empty() {
        return Err("local root path must not be empty".to_string());
    }
    if !root_path.starts_with('/') {
        return Err(format!("local root path '{root_path}' must be absolute"));
    }
    if root_path.split('/').any(|component| component == "..") {
        return Err(format!(
            "local root path '{root_path}' must not contain '..'"
        ));
    }
    Ok(())
}

fn validate_kafka_preflight_settings(
    cluster_id: &str,
    kafka: &KafkaClusterSettings,
) -> Result<(HostPort, Vec<HostPort>), XtdbError> {
    let s3_preflight_endpoint = kafka
        .preflight_s3_endpoint
        .as_deref()
        .unwrap_or(&kafka.endpoint);
    let s3_endpoint = parse_s3_endpoint(s3_preflight_endpoint).map_err(|reason| {
        XtdbError::Config(format!(
            "cluster '{cluster_id}' has invalid server-side S3 preflight endpoint '{s3_preflight_endpoint}': {reason}"
        ))
    })?;
    let kafka_bootstrap_servers = kafka
        .preflight_kafka_bootstrap_servers
        .as_deref()
        .ok_or_else(|| {
            XtdbError::Config(format!(
                "cluster '{cluster_id}' has no server-side Kafka preflight bootstrap servers"
            ))
        })?;
    let kafka_servers =
        parse_kafka_bootstrap_servers(kafka_bootstrap_servers).map_err(|reason| {
            XtdbError::Config(format!(
                "cluster '{cluster_id}' has invalid server-side Kafka preflight bootstrap servers \
             '{kafka_bootstrap_servers}': {reason}"
            ))
        })?;
    Ok((s3_endpoint, kafka_servers))
}

fn parse_s3_endpoint(endpoint: &str) -> Result<HostPort, String> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err("S3 endpoint must not be empty".to_string());
    }
    let (authority, default_port) = match endpoint.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "http" => (rest, 80),
            "https" => (rest, 443),
            other => {
                return Err(format!(
                    "unsupported S3 endpoint scheme '{other}'; expected http or https"
                ));
            }
        },
        None => (endpoint, 80),
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("S3 endpoint must not contain userinfo".to_string());
    }
    parse_host_port(authority, default_port)
}

fn parse_kafka_bootstrap_servers(servers: &str) -> Result<Vec<HostPort>, String> {
    if servers.trim().is_empty() {
        return Err("Kafka bootstrap servers must not be empty".to_string());
    }
    let mut parsed = Vec::new();
    for entry in servers.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err("Kafka bootstrap server entry must not be empty".to_string());
        }
        if entry.contains("://") {
            return Err(format!(
                "Kafka bootstrap server '{entry}' must be host:port without a URL scheme"
            ));
        }
        parsed.push(
            parse_host_port(entry, 9092)
                .map_err(|reason| format!("Kafka bootstrap server '{entry}': {reason}"))?,
        );
    }
    Ok(parsed)
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<HostPort, String> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err("unclosed IPv6 host bracket".to_string());
        };
        if host.is_empty() {
            return Err("IPv6 host must not be empty".to_string());
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_text) = tail.strip_prefix(':') {
            parse_port(port_text)?
        } else {
            return Err(format!("unexpected text after IPv6 host: '{tail}'"));
        };
        return Ok(HostPort {
            host: host.to_string(),
            port,
        });
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) => {
            if host.contains(':') {
                return Err("IPv6 hosts must be enclosed in brackets".to_string());
            }
            (host, parse_port(port_text)?)
        }
        None => (authority, default_port),
    };
    if host.is_empty() {
        return Err("host must not be empty".to_string());
    }
    Ok(HostPort {
        host: host.to_string(),
        port,
    })
}

fn parse_port(port_text: &str) -> Result<u16, String> {
    if port_text.is_empty() {
        return Err("port must not be empty".to_string());
    }
    let port = port_text
        .parse::<u16>()
        .map_err(|_| format!("invalid port '{port_text}'"))?;
    if port == 0 {
        return Err("port must be greater than zero".to_string());
    }
    Ok(port)
}

fn preflight_reachability_error(detail: String) -> XtdbError {
    XtdbError::Provisioning(format!("{PREFLIGHT_REACHABILITY_PREFIX}: {detail}"))
}

async fn check_endpoint_reachable(kind: &str, endpoint: &HostPort) -> Result<(), XtdbError> {
    match tokio::time::timeout(
        PREFLIGHT_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(())
        }
        Ok(Err(error)) => Err(preflight_reachability_error(format!(
            "{kind} endpoint {} is unreachable: {error}",
            endpoint.display()
        ))),
        Err(_) => Err(preflight_reachability_error(format!(
            "{kind} endpoint {} timed out after {}s",
            endpoint.display(),
            PREFLIGHT_TIMEOUT.as_secs()
        ))),
    }
}

async fn check_primary_pgwire_reachable(
    connection: &XtdbClusterConnection,
) -> Result<(), XtdbError> {
    let config = connection.primary_pg_config();
    let label = format!(
        "primary XTDB pgwire {}:{} database '{}'",
        connection.host, connection.port, connection.primary_database
    );
    let (client, connection_task) =
        match tokio::time::timeout(PREFLIGHT_TIMEOUT, config.connect(NoTls)).await {
            Ok(Ok(established)) => established,
            Ok(Err(error)) => {
                return Err(preflight_reachability_error(format!(
                    "{label} connection failed: {}",
                    xtdb_error_message(&error)
                )));
            }
            Err(_) => {
                return Err(preflight_reachability_error(format!(
                    "{label} connection timed out after {}s",
                    PREFLIGHT_TIMEOUT.as_secs()
                )));
            }
        };
    tokio::spawn(async move {
        let _ = connection_task.await;
    });
    match tokio::time::timeout(PREFLIGHT_TIMEOUT, client.simple_query("SELECT 1")).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(preflight_reachability_error(format!(
            "{label} SELECT 1 failed: {}",
            xtdb_error_message(&error)
        ))),
        Err(_) => Err(preflight_reachability_error(format!(
            "{label} SELECT 1 timed out after {}s",
            PREFLIGHT_TIMEOUT.as_secs()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn kafka_cluster_config(cluster_id: &str) -> XtdbClusterConfig {
        XtdbClusterConfig::shared_kafka(
            cluster_id,
            XtdbClusterConnection::new("127.0.0.1", 5432, "xtdb"),
            KafkaClusterSettings {
                cluster_alias: "kafkaCluster".to_string(),
                remote_alias: "s3Remote".to_string(),
                bucket: "xfeat-xtdb".to_string(),
                endpoint: "http://seaweedfs:8333".to_string(),
                region: "us-east-1".to_string(),
                path_style_access_enabled: true,
                auto_create_topic: true,
                preflight_s3_endpoint: None,
                preflight_kafka_bootstrap_servers: None,
            },
            10,
        )
    }

    fn pg_error_response(sqlstate: &str, message: &str, detail: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        for (field, value) in [
            (b'S', "ERROR"),
            (b'V', "ERROR"),
            (b'C', sqlstate),
            (b'M', message),
            (b'D', detail),
        ] {
            payload.push(field);
            payload.extend_from_slice(value.as_bytes());
            payload.push(0);
        }
        payload.push(0);
        let Ok(length) = u32::try_from(payload.len() + 4) else {
            panic!("postgres error payload must fit in u32");
        };
        let mut response = Vec::with_capacity(5 + payload.len());
        response.push(b'E');
        response.extend_from_slice(&length.to_be_bytes());
        response.extend_from_slice(&payload);
        response
    }

    async fn database_error_from_mock_server(
        sqlstate: &str,
        message: &str,
        detail: &str,
    ) -> std::io::Result<tokio_postgres::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let response = pg_error_response(sqlstate, message, detail);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut length_bytes = [0_u8; 4];
            stream.read_exact(&mut length_bytes).await?;
            let Ok(startup_length) = usize::try_from(u32::from_be_bytes(length_bytes)) else {
                return Err(std::io::Error::other(
                    "startup message length must fit in usize",
                ));
            };
            let Some(startup_payload_length) = startup_length.checked_sub(4) else {
                return Err(std::io::Error::other(
                    "startup message length must include its header",
                ));
            };
            let mut startup_payload = vec![0_u8; startup_payload_length];
            stream.read_exact(&mut startup_payload).await?;
            stream.write_all(&response).await?;
            stream.shutdown().await
        });
        let mut config = tokio_postgres::Config::new();
        config
            .host("127.0.0.1")
            .port(address.port())
            .user("xtdb")
            .dbname("xtdb");
        let error = match config.connect(NoTls).await {
            Ok(_) => {
                let _ = server.await;
                return Err(std::io::Error::other(
                    "mock server must reject startup with a db error",
                ));
            }
            Err(error) => error,
        };
        match server.await {
            Ok(result) => result?,
            Err(error) => {
                return Err(std::io::Error::other(format!(
                    "mock server task failed: {error}"
                )));
            }
        }
        if error.as_db_error().is_none() {
            return Err(std::io::Error::other("mock server must produce a db error"));
        }
        Ok(error)
    }

    #[test]
    fn cluster_connection_debug_redacts_password() {
        let secret = "super-secret-xtdb-password";
        let connection =
            XtdbClusterConnection::new("db.internal", 5432, "xtdb").with_password(secret);
        let debug = format!("{connection:?}");
        assert!(
            !debug.contains(secret),
            "debug output leaked password: {debug}"
        );
        assert!(
            debug.contains("password: Some(\"<redacted>\")"),
            "debug output must redact password: {debug}"
        );
        assert!(debug.contains("host: \"db.internal\""), "{debug}");
        assert!(debug.contains("port: 5432"), "{debug}");
        assert!(debug.contains("user: \"xtdb\""), "{debug}");
        assert!(debug.contains("primary_database: \"xtdb\""), "{debug}");

        let without_password = XtdbClusterConnection::new("db.internal", 5432, "xtdb");
        let debug_without_password = format!("{without_password:?}");
        assert!(
            debug_without_password.contains("password: None"),
            "{debug_without_password}"
        );
        assert!(!debug_without_password.contains("redacted"));
    }

    #[test]
    fn cluster_config_debug_redacts_connection_password() {
        let secret = "super-secret-xtdb-password";
        let connection =
            XtdbClusterConnection::new("127.0.0.1", 5432, "xtdb").with_password(secret);
        let config = XtdbClusterConfig::dedicated_local(
            "local-a",
            connection,
            LocalClusterSettings {
                root_path: "/var/lib/xtdb".to_string(),
            },
        );
        let debug = format!("{config:?}");
        assert!(
            !debug.contains(secret),
            "cluster config debug output leaked password: {debug}"
        );
        assert!(
            debug.contains("password: Some(\"<redacted>\")"),
            "cluster config debug output must redact password: {debug}"
        );
        assert!(debug.contains("cluster_id: \"local-a\""), "{debug}");
    }

    #[test]
    fn failed_attach_open_is_a_fatal_source_log_incident() {
        assert!(is_fatal_failed_open_code(
            Some("xtdb.error/unknown"),
            "Failed to open database organization_x"
        ));
        assert!(!is_fatal_failed_open_code(
            Some("xtdb/db-exists"),
            "Failed to open database organization_x"
        ));
        assert!(!is_fatal_failed_open_code(
            Some("xtdb.error/unknown"),
            "some other unknown error"
        ));
        assert!(!is_fatal_failed_open_code(
            None,
            "Failed to open database organization_x"
        ));
    }

    #[test]
    fn teardown_probe_classifies_async_detach_states() {
        assert_eq!(
            classify_teardown_probe_code(Some("xtdb/db-being-detached")),
            TeardownProbeCode::Pending
        );
        assert_eq!(
            classify_teardown_probe_code(Some("xtdb/multi-partition-not-yet-enabled")),
            TeardownProbeCode::Complete
        );
        assert_eq!(
            classify_teardown_probe_code(Some("xtdb/db-exists")),
            TeardownProbeCode::Unexpected
        );
        assert_eq!(
            classify_teardown_probe_code(None),
            TeardownProbeCode::Unexpected
        );
    }

    #[test]
    fn endpoint_parsing_supports_hosts_ports_and_bracketed_ipv6() {
        assert_eq!(
            parse_s3_endpoint("http://seaweedfs:8333"),
            Ok(HostPort {
                host: "seaweedfs".to_string(),
                port: 8333,
            })
        );
        assert_eq!(
            parse_s3_endpoint("https://s3.example.com/prefix?x=1"),
            Ok(HostPort {
                host: "s3.example.com".to_string(),
                port: 443,
            })
        );
        assert_eq!(
            parse_s3_endpoint("http://127.0.0.1"),
            Ok(HostPort {
                host: "127.0.0.1".to_string(),
                port: 80,
            })
        );
        assert!(parse_s3_endpoint("ftp://seaweedfs:8333").is_err());
        assert!(parse_s3_endpoint("http://").is_err());
        assert!(parse_s3_endpoint("http://seaweedfs:not-a-port").is_err());
        assert!(parse_s3_endpoint("http://seaweedfs:0").is_err());

        assert_eq!(
            parse_kafka_bootstrap_servers("127.0.0.1:39092, kafka:9093"),
            Ok(vec![
                HostPort {
                    host: "127.0.0.1".to_string(),
                    port: 39092,
                },
                HostPort {
                    host: "kafka".to_string(),
                    port: 9093,
                },
            ])
        );
        assert_eq!(
            parse_kafka_bootstrap_servers("kafka"),
            Ok(vec![HostPort {
                host: "kafka".to_string(),
                port: 9092,
            }])
        );
        assert_eq!(
            parse_kafka_bootstrap_servers("[::1]:9092"),
            Ok(vec![HostPort {
                host: "::1".to_string(),
                port: 9092,
            }])
        );
        assert!(parse_kafka_bootstrap_servers(" PLAINTEXT://kafka:9092").is_err());
        assert!(parse_kafka_bootstrap_servers("kafka:9092,").is_err());
        assert!(parse_kafka_bootstrap_servers("").is_err());
    }

    #[test]
    fn canonical_storage_prefix_validation_rejects_drift() {
        let Ok(organization_id) = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000001") else {
            panic!("test uuid must parse");
        };
        let database_name = organization_database_name(organization_id);
        let kafka_secondary = SecondaryDatabaseConfig::KafkaS3(KafkaS3Config {
            cluster_alias: "kafkaCluster".to_string(),
            topic: organization_kafka_topic(organization_id),
            replica_topic: organization_kafka_replica_topic(organization_id),
            auto_create_topic: true,
            bucket: "xfeat-xtdb".to_string(),
            prefix: organization_storage_prefix(organization_id),
            remote_alias: "s3Remote".to_string(),
            endpoint: "http://seaweedfs:8333".to_string(),
            region: "us-east-1".to_string(),
            path_style_access_enabled: true,
        });
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &kafka_secondary,
                None
            )
            .is_ok()
        );
        assert!(
            validate_organization_storage_config(
                organization_id,
                "organization_wrong",
                &kafka_secondary,
                None
            )
            .is_err()
        );
        let SecondaryDatabaseConfig::KafkaS3(mut wrong_prefix) = kafka_secondary.clone() else {
            unreachable!("constructed KafkaS3 config");
        };
        wrong_prefix.prefix = format!("organizations/{organization_id}-other");
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &SecondaryDatabaseConfig::KafkaS3(wrong_prefix),
                None
            )
            .is_err()
        );
        let SecondaryDatabaseConfig::KafkaS3(mut wrong_topic) = kafka_secondary.clone() else {
            unreachable!("constructed KafkaS3 config");
        };
        wrong_topic.topic = "xtdb-organization-short".to_string();
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &SecondaryDatabaseConfig::KafkaS3(wrong_topic),
                None
            )
            .is_err()
        );
        let SecondaryDatabaseConfig::KafkaS3(mut wrong_replica) = kafka_secondary else {
            unreachable!("constructed KafkaS3 config");
        };
        wrong_replica.replica_topic = format!("xtdb-organization-{organization_id}");
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &SecondaryDatabaseConfig::KafkaS3(wrong_replica),
                None
            )
            .is_err()
        );

        let root = "/var/lib/xtdb";
        let local_secondary = SecondaryDatabaseConfig::Local(LocalConfig {
            log_path: organization_local_log_path(root, organization_id),
            storage_path: organization_local_storage_path(root, organization_id),
        });
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &local_secondary,
                Some(root)
            )
            .is_ok()
        );
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &local_secondary,
                Some("relative/root")
            )
            .is_err()
        );
        let SecondaryDatabaseConfig::Local(mut wrong_local) = local_secondary else {
            unreachable!("constructed Local config");
        };
        wrong_local.log_path = format!("{root}/organizations/{organization_id}/log-old");
        assert!(
            validate_organization_storage_config(
                organization_id,
                &database_name,
                &SecondaryDatabaseConfig::Local(wrong_local),
                Some(root)
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn preflight_distinguishes_bad_config_from_unreachable_endpoints() {
        let Ok(organization_id) = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000002") else {
            panic!("test uuid must parse");
        };
        let base_kafka = KafkaClusterSettings {
            cluster_alias: "kafkaCluster".to_string(),
            remote_alias: "s3Remote".to_string(),
            bucket: "xfeat-xtdb".to_string(),
            endpoint: "http://seaweedfs:8333".to_string(),
            region: "us-east-1".to_string(),
            path_style_access_enabled: true,
            auto_create_topic: true,
            preflight_s3_endpoint: Some("http://127.0.0.1:1".to_string()),
            preflight_kafka_bootstrap_servers: Some("127.0.0.1:1".to_string()),
        };
        let Ok(router) = XtdbTenantRouter::new(vec![XtdbClusterConfig::shared_kafka(
            "kafka-cluster",
            XtdbClusterConnection::new("127.0.0.1", 1, "xtdb"),
            base_kafka.clone(),
            10,
        )]) else {
            panic!("router config must be valid");
        };
        let Err(error) = router
            .preflight_provisioning(organization_id, "kafka-cluster")
            .await
        else {
            panic!("unreachable endpoints must fail preflight");
        };
        let XtdbError::Provisioning(message) = error else {
            panic!("expected retryable Provisioning error");
        };
        assert!(message.starts_with(PREFLIGHT_REACHABILITY_PREFIX));

        let mut missing_kafka = base_kafka;
        missing_kafka.preflight_kafka_bootstrap_servers = None;
        let Ok(router) = XtdbTenantRouter::new(vec![XtdbClusterConfig::shared_kafka(
            "kafka-cluster",
            XtdbClusterConnection::new("127.0.0.1", 1, "xtdb"),
            missing_kafka,
            10,
        )]) else {
            panic!("router config must be valid");
        };
        let Err(error) = router
            .preflight_provisioning(organization_id, "kafka-cluster")
            .await
        else {
            panic!("missing Kafka preflight endpoint must fail preflight");
        };
        assert!(matches!(error, XtdbError::Config(_)));
    }

    #[test]
    fn capacity_limits_and_existing_placements_are_preserved() {
        let Ok(organization_a) = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000101") else {
            panic!("test uuid must parse");
        };
        let Ok(organization_b) = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000102") else {
            panic!("test uuid must parse");
        };
        let database_a = organization_database_name(organization_a);
        let database_b = organization_database_name(organization_b);
        let mut shared = kafka_cluster_config("shared-capacity");
        shared.max_databases = Some(1);
        assert_eq!(shared.database_limit(), 1);
        shared.max_databases = None;
        assert_eq!(shared.database_limit(), usize::MAX);
        shared.max_databases = Some(1);
        let dedicated = XtdbClusterConfig::dedicated_local(
            "dedicated-capacity",
            XtdbClusterConnection::new("127.0.0.1", 5432, "xtdb"),
            LocalClusterSettings {
                root_path: "/var/lib/xtdb".to_string(),
            },
        );
        assert_eq!(dedicated.database_limit(), 1);

        let Ok(router) = XtdbTenantRouter::new(vec![shared, dedicated]) else {
            panic!("router config must be valid");
        };
        let Ok(placement) =
            router.register_organization(organization_a, "shared-capacity", &database_a)
        else {
            panic!("first placement must fit capacity");
        };
        let Ok(repeated) =
            router.register_organization(organization_a, "shared-capacity", &database_a)
        else {
            panic!("existing placement must remain idempotent at capacity");
        };
        assert_eq!(repeated, placement);
        assert!(
            router
                .preflight_capacity(organization_a, "shared-capacity")
                .is_ok()
        );

        let Err(error) =
            router.register_organization(organization_b, "shared-capacity", &database_b)
        else {
            panic!("second organization must exceed shared capacity");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            "xtdb cluster 'shared-capacity' is at its database limit (1)"
        );

        let Err(preflight_error) = router.preflight_capacity(organization_b, "shared-capacity")
        else {
            panic!("preflight must reject over-capacity placement");
        };
        let XtdbError::Config(preflight_reason) = preflight_error else {
            panic!("expected Config error");
        };
        assert_eq!(preflight_reason, reason);

        assert!(
            router
                .register_organization(organization_b, "dedicated-capacity", &database_b)
                .is_ok()
        );
        assert!(
            router
                .preflight_capacity(organization_a, "dedicated-capacity")
                .is_ok()
        );
        let Err(error) =
            router.register_organization(organization_a, "dedicated-capacity", &database_a)
        else {
            panic!("existing placement on another cluster must be rejected");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            format!("organization {organization_a} is already placed on cluster 'shared-capacity'")
        );
    }

    #[test]
    fn lock_poison_errors_preserve_messages() {
        let XtdbError::Config(placement_message) = lock_poisoned("placement") else {
            panic!("expected Config error");
        };
        assert_eq!(placement_message, "xtdb placement lock poisoned");

        let XtdbError::Config(client_cache_message) = lock_poisoned("client cache") else {
            panic!("expected Config error");
        };
        assert_eq!(client_cache_message, "xtdb client cache lock poisoned");
    }

    #[tokio::test]
    async fn poisoned_router_locks_surface_call_site_errors() {
        let Ok(organization_id) = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000103") else {
            panic!("test uuid must parse");
        };
        let Ok(router) = XtdbTenantRouter::new(vec![kafka_cluster_config("shared-poison")]) else {
            panic!("router config must be valid");
        };

        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Ok(_placement_guard) = router.placements.write() else {
                panic!("placements lock must be writable before poisoning");
            };
            panic!("poison placements lock");
        }));
        assert!(poison_result.is_err());

        let Err(error) = router.placement(organization_id) else {
            panic!("poisoned placement lock must reject placement lookup");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb placement lock poisoned");

        let Err(error) = router.detach_organization_database(organization_id).await else {
            panic!("poisoned placement lock must reject detach");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb placement lock poisoned");

        let Err(error) = router.register_organization(
            organization_id,
            "shared-poison",
            &organization_database_name(organization_id),
        ) else {
            panic!("poisoned placement lock must reject registration");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb placement lock poisoned");

        let Err(error) = router.preflight_capacity(organization_id, "shared-poison") else {
            panic!("poisoned placement lock must reject capacity preflight");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb placement lock poisoned");

        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Ok(_client_guard) = router.clients.write() else {
                panic!("clients lock must be writable before poisoning");
            };
            panic!("poison clients lock");
        }));
        assert!(poison_result.is_err());

        let Err(error) = router.client_for(organization_id).await else {
            panic!("poisoned client cache lock must reject client lookup");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb client cache lock poisoned");
    }

    #[test]
    fn validate_cluster_config_preserves_check_order() {
        let mut empty_id = kafka_cluster_config("");
        empty_id.kafka = None;
        let Err(error) = validate_cluster_config(&empty_id) else {
            panic!("empty cluster id must fail validation");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "xtdb cluster id must not be empty");

        let mut missing_kafka = kafka_cluster_config("missing-kafka");
        missing_kafka.kafka = None;
        missing_kafka.isolation_mode = IsolationMode::DedicatedCluster;
        missing_kafka.max_databases = Some(2);
        let Err(error) = validate_cluster_config(&missing_kafka) else {
            panic!("missing Kafka settings must fail validation");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            "cluster 'missing-kafka' uses kafka log backend without Kafka/S3 settings"
        );

        let mut missing_local = XtdbClusterConfig::dedicated_local(
            "missing-local",
            XtdbClusterConnection::new("127.0.0.1", 5432, "xtdb"),
            LocalClusterSettings {
                root_path: "/var/lib/xtdb".to_string(),
            },
        );
        missing_local.local = None;
        missing_local.max_databases = Some(2);
        let Err(error) = validate_cluster_config(&missing_local) else {
            panic!("missing local settings must fail validation");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            "cluster 'missing-local' uses local log backend without local root settings"
        );

        let mut bad_dedicated_limit = XtdbClusterConfig::dedicated_local(
            "dedicated-two",
            XtdbClusterConnection::new("127.0.0.1", 5432, "xtdb"),
            LocalClusterSettings {
                root_path: "/var/lib/xtdb".to_string(),
            },
        );
        bad_dedicated_limit.max_databases = Some(2);
        let Err(error) = validate_cluster_config(&bad_dedicated_limit) else {
            panic!("dedicated cluster with two databases must fail validation");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            "dedicated cluster 'dedicated-two' must allow exactly one database"
        );

        let valid = kafka_cluster_config("valid-kafka");
        assert!(validate_cluster_config(&valid).is_ok());
    }

    #[test]
    fn router_new_validates_each_config_before_duplicate_insert() {
        let first = kafka_cluster_config("duplicate");
        let mut second_invalid_duplicate = kafka_cluster_config("duplicate");
        second_invalid_duplicate.kafka = None;
        let Err(error) = XtdbTenantRouter::new(vec![first, second_invalid_duplicate]) else {
            panic!("duplicate cluster with invalid settings must fail");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(
            reason,
            "cluster 'duplicate' uses kafka log backend without Kafka/S3 settings"
        );

        let first = kafka_cluster_config("duplicate");
        let second_valid_duplicate = kafka_cluster_config("duplicate");
        let mut later_invalid = kafka_cluster_config("later");
        later_invalid.kafka = None;
        let Err(error) = XtdbTenantRouter::new(vec![first, second_valid_duplicate, later_invalid])
        else {
            panic!("duplicate valid cluster ids must fail before later configs validate");
        };
        let XtdbError::Config(reason) = error else {
            panic!("expected Config error");
        };
        assert_eq!(reason, "duplicate xtdb cluster id registered");
    }

    #[tokio::test]
    async fn failed_attach_open_rejects_non_unknown_error_code() {
        let Ok(error) = database_error_from_mock_server(
            "XX000",
            "Failed to open database organization_x",
            r#"{"code":"xtdb/db-exists"}"#,
        )
        .await
        else {
            panic!("mock server must produce a db error");
        };
        assert!(!is_failed_attach_open(&error));

        let Ok(error) = database_error_from_mock_server(
            "XX000",
            "Failed to open database organization_x",
            r#"{"code":"xtdb.error/unknown"}"#,
        )
        .await
        else {
            panic!("mock server must produce a db error");
        };
        assert!(is_failed_attach_open(&error));
    }

    #[tokio::test]
    async fn failed_attach_open_rejects_non_database_errors() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("closed-port listener must bind");
        };
        let Ok(address) = listener.local_addr() else {
            panic!("listener must have a local address");
        };
        let server = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return Err(std::io::Error::other("listener must accept one connection"));
            };
            drop(stream);
            Ok(())
        });
        let mut config = tokio_postgres::Config::new();
        config
            .host("127.0.0.1")
            .port(address.port())
            .user("xtdb")
            .dbname("xtdb");
        let Err(error) = config.connect(NoTls).await else {
            panic!("closed local port must fail to connect");
        };
        assert!(error.as_db_error().is_none());
        assert!(!is_failed_attach_open(&error));
        match server.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("mock listener must finish cleanly: {error}"),
            Err(error) => panic!("mock listener task failed: {error}"),
        }
    }
}
