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
//! NOTE: `ATTACH` itself must not target unreachable storage/log backends:
//! on XTDB 2.2.1 a failed open poisons the primary source log (XF-2 finding)
//! with `xtdb.error/unknown` and is a fatal source-log incident, never a
//! candidate for compensating `DETACH` or in-place retry. Callers must
//! preflight the backend before invoking provisioning.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use tokio_postgres::NoTls;
use uuid::Uuid;

use crate::attach::{
    KafkaS3Config, LocalConfig, SecondaryDatabaseConfig, organization_database_name,
    organization_kafka_replica_topic, organization_kafka_topic, organization_local_log_path,
    organization_local_storage_path, organization_storage_prefix,
};
use crate::client::{XtdbClient, XtdbError, xtdb_error_code};

const DEFAULT_APPLICATION_NAME: &str = "xfeat-server";
const CLIENT_POOL_SIZE: usize = 16;
const ATTACH_RETRY_DEADLINE: Duration = Duration::from_secs(30);
const ATTACH_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const TEARDOWN_PROBE_DEADLINE: Duration = Duration::from_secs(30);
const TEARDOWN_PROBE_INTERVAL: Duration = Duration::from_millis(10);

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

#[derive(Debug, Clone)]
pub struct XtdbClusterConnection {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub primary_database: String,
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
}

#[derive(Debug, Clone)]
pub struct KafkaClusterSettings {
    pub cluster_alias: String,
    pub remote_alias: String,
    pub bucket: String,
    pub endpoint: String,
    pub region: String,
    pub path_style_access_enabled: bool,
    pub auto_create_topic: bool,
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

impl XtdbTenantRouter {
    pub fn new(clusters: Vec<XtdbClusterConfig>) -> Result<Self, XtdbError> {
        let mut map = HashMap::new();
        for config in clusters {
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
            .map_err(|_| XtdbError::Config("xtdb placement lock poisoned".to_string()))?;
        if let Some(existing) = placements.get(&organization_id) {
            if existing.cluster_id == cluster_id && existing.database_name == database_name {
                return Ok(existing.clone());
            }
            return Err(XtdbError::Config(format!(
                "organization {organization_id} is already placed on cluster '{}'",
                existing.cluster_id
            )));
        }
        let limit = match cluster.isolation_mode {
            IsolationMode::SharedCluster => cluster.max_databases.unwrap_or(usize::MAX),
            IsolationMode::DedicatedCluster => 1,
        };
        let used = placements
            .values()
            .filter(|placement| placement.cluster_id == cluster_id)
            .count();
        if used >= limit {
            return Err(XtdbError::Config(format!(
                "xtdb cluster '{cluster_id}' is at its database limit ({limit})"
            )));
        }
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
            .map_err(|_| XtdbError::Config("xtdb placement lock poisoned".to_string()))?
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
                let kafka = cluster.kafka.as_ref().ok_or_else(|| {
                    XtdbError::Config(format!("cluster '{cluster_id}' has no Kafka/S3 settings"))
                })?;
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
                let local = cluster.local.as_ref().ok_or_else(|| {
                    XtdbError::Config(format!("cluster '{cluster_id}' has no local root settings"))
                })?;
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
            .map_err(|_| XtdbError::Config("xtdb client cache lock poisoned".to_string()))?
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
            .map_err(|_| XtdbError::Config("xtdb client cache lock poisoned".to_string()))?;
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
            .map_err(|_| XtdbError::Config("xtdb placement lock poisoned".to_string()))?;
        if placements.contains_key(&organization_id) {
            return Ok(());
        }
        let limit = match cluster.isolation_mode {
            IsolationMode::SharedCluster => cluster.max_databases.unwrap_or(usize::MAX),
            IsolationMode::DedicatedCluster => 1,
        };
        let used = placements
            .values()
            .filter(|placement| placement.cluster_id == cluster_id)
            .count();
        if used >= limit {
            return Err(XtdbError::Config(format!(
                "xtdb cluster '{cluster_id}' is at its database limit ({limit})"
            )));
        }
        Ok(())
    }

    /// Attaches the organization database idempotently and runs the supplied
    /// initialization statements on first attach.
    ///
    /// Transient `xtdb/db-being-detached` errors are retried with a bounded
    /// deadline. Repeating an already attached database (`xtdb/db-exists`) is
    /// treated as success without re-running initialization. A failed attach
    /// open (`Failed to open database`) is a fatal primary source-log
    /// incident, and failed `ATTACH` calls are never compensated with `DETACH`.
    /// Only initialization failures after a fresh attach are compensated with
    /// `DETACH DATABASE` and confirmed teardown before the error is returned.
    pub async fn provision_organization_database(
        &self,
        organization_id: Uuid,
        cluster_id: &str,
        initialization_sql: &[String],
    ) -> Result<ProvisionOutcome, XtdbError> {
        let cluster = self.cluster(cluster_id)?;
        self.preflight_capacity(organization_id, cluster_id)?;
        let (database_name, secondary) = self.database_config_for(organization_id, cluster_id)?;
        let attach_sql = secondary.attach_database_sql(&database_name);
        let admin_config = cluster
            .connection
            .pg_config(&cluster.connection.primary_database);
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

        if !initialization_sql.is_empty() {
            let organization_config = cluster.connection.pg_config(&database_name);
            let organization_admin = match connect_raw(&organization_config).await {
                Ok(client) => client,
                Err(error) => {
                    let rollback = rollback_detach(&admin, &database_name).await;
                    return Err(XtdbError::Provisioning(format!(
                        "connecting to {database_name} for initialization failed: {error}; {rollback}"
                    )));
                }
            };
            for statement in initialization_sql {
                if let Err(error) = organization_admin.batch_execute(statement).await {
                    drop(organization_admin);
                    let rollback = rollback_detach(&admin, &database_name).await;
                    return Err(XtdbError::Provisioning(format!(
                        "initialization of {database_name} failed: {error}; {rollback}"
                    )));
                }
            }
            drop(organization_admin);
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
        let admin_config = cluster
            .connection
            .pg_config(&cluster.connection.primary_database);
        let admin = connect_raw(&admin_config).await?;
        detach_and_confirm(&admin, &placement.database_name).await?;
        self.placements
            .write()
            .map_err(|_| XtdbError::Config("xtdb placement lock poisoned".to_string()))?
            .remove(&organization_id);
        self.clients
            .write()
            .map_err(|_| XtdbError::Config("xtdb client cache lock poisoned".to_string()))?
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
    let message = error
        .as_db_error()
        .map(|db_error| db_error.message().to_string())
        .unwrap_or_else(|| error.to_string());
    is_fatal_failed_open_code(xtdb_error_code(error).as_deref(), &message)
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
