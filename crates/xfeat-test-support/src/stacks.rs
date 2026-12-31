//! Stack composition helpers for common integration-test topologies.
//!
//! The helpers compose the PostgreSQL, SeaweedFS, Kafka and XTDB fixtures on
//! caller-owned stack networks with unique names
//! `xfeat-stack-net-<32 lowercase hex>`. They keep all host ports dynamic,
//! generate ephemeral credentials and provide per-test isolated databases.
//!
//! [`SharedStack`] stores a [`Weak`] reference to a fixture stack under a
//! [`tokio::sync::Mutex`]. It is intended for one
//! `static STACK: SharedStack<...> = SharedStack::new();` per test binary. Each
//! test obtains an [`Arc`] lease via
//! [`SharedStack::get_or_try_init`]; concurrent callers share one factory call
//! and one stack. When the last lease drops, the stack drops and runs its
//! fixture cleanup, so a long-lived static holder does not leak containers,
//! networks or volumes. A factory error leaves the slot empty so a later caller
//! can retry.
//!
//! PostgreSQL containers stay on Docker's default bridge in every helper and
//! are reachable through their dynamic loopback host port; no `postgres`
//! network alias is created. XTDB, Kafka and SeaweedFS containers attach to the
//! stack network with the shared `seaweedfs`, `s3worm` and `kafka` aliases, so
//! XTDB `Local` and `KafkaS3` configurations resolve their peers by name.
//!
//! The helpers use only generated ephemeral credentials and have no
//! environment-variable contract, no dependency on `fnox` or a running
//! development stack and no fixed host ports or container names.

use std::future::Future;
use std::sync::{Arc, Weak};

use tokio::sync::Mutex;

use crate::kafka::KafkaFixture;
use crate::postgres::{IsolatedDatabase, PostgresConfig, PostgresFixture};
use crate::seaweedfs::{SeaweedFsFixture, SeaweedFsRole};
use crate::xtdb::{XtdbConfig, XtdbFixture, XtdbKafkaS3, XtdbLaunchOptions, XtdbMode};
use crate::{TestResult, test_error};

/// Prefix of every stack-owned Docker network name.
///
/// The full name is `xfeat-stack-net-` followed by 32 lowercase hexadecimal
/// characters generated from 16 random bytes.
pub const STACK_NETWORK_NAME_PREFIX: &str = "xfeat-stack-net-";

const TOKEN_BYTES: usize = 16;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lazily initialized, shared test stack with lease-based ownership.
///
/// Declare one static holder per test binary:
///
/// ```ignore
/// static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();
///
/// let stack = STACK
///     .get_or_try_init(PostgresXtdbLocalStack::start)
///     .await?;
/// ```
///
/// The holder only keeps a [`Weak`] reference. Every caller receives an [`Arc`]
/// lease to the same stack while any lease is alive; the last lease drop drops
/// the stack and runs fixture cleanup. Reusing a stack avoids paying container
/// startup cost per test, while the lease pattern avoids leaking resources from
/// a static until process exit.
pub struct SharedStack<T> {
    inner: Mutex<Option<Weak<T>>>,
}

impl<T> SharedStack<T> {
    /// Creates an empty shared stack holder that can be stored in a `static`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::const_new(None),
        }
    }

    /// Returns a shared lease to the initialized stack, running `factory` once when needed.
    ///
    /// The mutex guard is held across the factory await so concurrent callers
    /// wait for one factory invocation and receive leases to the same stack.
    /// If the factory returns an error, the slot stays empty and a later call
    /// retries. Dropping the future during factory initialization also releases
    /// the guard without caching a partial stack. If every previous lease has
    /// dropped, the next call runs the factory again.
    ///
    /// # Errors
    ///
    /// Returns the factory error when initialization fails.
    pub async fn get_or_try_init<F, Fut>(&self, factory: F) -> TestResult<Arc<T>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = TestResult<T>>,
    {
        let mut slot = self.inner.lock().await;
        if let Some(existing) = slot.as_ref().and_then(|weak| weak.upgrade()) {
            return Ok(existing);
        }
        *slot = None;
        let value = factory().await?;
        let lease = Arc::new(value);
        *slot = Some(Arc::downgrade(&lease));
        Ok(lease)
    }
}

impl<T> Default for SharedStack<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// PostgreSQL-only stack with generated credentials and isolated databases.
///
/// PostgreSQL runs on Docker's default bridge network and is reachable through
/// its dynamic loopback host port. Dropping the stack removes the container and
/// its anonymous data volume.
pub struct PostgresStack {
    postgres: PostgresFixture,
}

impl std::fmt::Debug for PostgresStack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresStack")
            .field("postgres", &self.postgres)
            .finish()
    }
}

impl PostgresStack {
    /// Starts PostgreSQL, waits for readiness and applies the bootstrap script.
    ///
    /// # Errors
    ///
    /// Returns an error when the PostgreSQL fixture cannot start. Containers
    /// created before a failure are removed on drop.
    pub async fn start() -> TestResult<Self> {
        let postgres = PostgresFixture::start().await?;
        Ok(Self { postgres })
    }

    /// Returns the running PostgreSQL fixture.
    #[must_use]
    pub fn postgres(&self) -> &PostgresFixture {
        &self.postgres
    }

    /// Returns the typed connection URLs for the base `xfeat` database.
    #[must_use]
    pub fn config(&self) -> &PostgresConfig {
        self.postgres.config()
    }

    /// Creates a fresh isolated database and applies the bootstrap script to it.
    ///
    /// # Errors
    ///
    /// Returns an error when random name generation, database creation or
    /// bootstrap application fails.
    pub async fn create_isolated_database(&self) -> TestResult<IsolatedDatabase<'_>> {
        self.postgres.create_isolated_database().await
    }
}

/// PostgreSQL plus one XTDB `Local` node on a shared stack network.
///
/// PostgreSQL runs on Docker's default bridge network without a `postgres`
/// alias. The XTDB node attaches to the stack network
/// `xfeat-stack-net-<32 lowercase hex>`. Field order drops the XTDB node before
/// the network is removed and drops PostgreSQL last.
pub struct PostgresXtdbLocalStack {
    xtdb: XtdbFixture,
    postgres: PostgresFixture,
    network_name: String,
}

impl std::fmt::Debug for PostgresXtdbLocalStack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresXtdbLocalStack")
            .field("xtdb", &self.xtdb)
            .field("postgres", &self.postgres)
            .field("network_name", &self.network_name)
            .finish()
    }
}

impl PostgresXtdbLocalStack {
    /// Starts PostgreSQL and an XTDB `Local` node on a new stack network.
    ///
    /// PostgreSQL starts first, then XTDB attaches to the generated stack
    /// network. Dropping the stack removes both containers, their anonymous
    /// volumes and the stack network.
    ///
    /// # Errors
    ///
    /// Returns an error when random network name generation, PostgreSQL startup
    /// or XTDB startup fails. Resources created before a failure are removed on
    /// drop.
    pub async fn start() -> TestResult<Self> {
        let network_name = generate_stack_network_name()?;
        let postgres = PostgresFixture::start().await?;
        let xtdb =
            XtdbFixture::start_with(XtdbLaunchOptions::local().with_network(network_name.clone()))
                .await?;
        Ok(Self {
            xtdb,
            postgres,
            network_name,
        })
    }

    /// Returns the running PostgreSQL fixture.
    #[must_use]
    pub fn postgres(&self) -> &PostgresFixture {
        &self.postgres
    }

    /// Returns the running XTDB node fixture.
    #[must_use]
    pub fn xtdb(&self) -> &XtdbFixture {
        &self.xtdb
    }

    /// Returns the shared Docker network name.
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the typed loopback endpoints of the stack's XTDB node.
    #[must_use]
    pub fn xtdb_config(&self) -> &XtdbConfig {
        self.xtdb.config()
    }

    /// Creates a fresh isolated PostgreSQL database and applies the bootstrap script.
    ///
    /// # Errors
    ///
    /// Returns an error when random name generation, database creation or
    /// bootstrap application fails.
    pub async fn create_isolated_database(&self) -> TestResult<IsolatedDatabase<'_>> {
        self.postgres.create_isolated_database().await
    }

    /// Starts an additional XTDB node on the stack network with explicit options.
    ///
    /// Any caller-supplied `network_name` is replaced with the stack network so
    /// the extra node cannot escape the stack. The caller's mode, volume,
    /// `skip_databases` and extra environment entries are preserved. This
    /// stack has no Kafka/S3 services; a caller that selects a mode requiring
    /// Kafka/S3 settings must provide them explicitly.
    ///
    /// # Errors
    ///
    /// Returns an error when option validation or XTDB startup fails. The
    /// caller-supplied volume handle remains with the caller.
    pub async fn start_xtdb_node(&self, options: XtdbLaunchOptions) -> TestResult<XtdbFixture> {
        let options = forced_xtdb_launch_options(options, &self.network_name, None);
        XtdbFixture::start_with(options).await
    }
}

/// XTDB `KafkaS3`, Kafka and both SeaweedFS perimeters on a shared stack network.
///
/// The stack network attaches SeaweedFS data and WORM instances with aliases
/// `seaweedfs` and `s3worm`, Kafka with alias `kafka` and the primary XTDB
/// `KafkaS3` node. Field order drops XTDB first, then Kafka, then SeaweedFS so
/// all containers detach before the shared network owner drops.
pub struct XtdbKafkaS3Stack {
    xtdb: XtdbFixture,
    kafka: KafkaFixture,
    seaweedfs: SeaweedFsFixture,
    network_name: String,
    kafka_s3: XtdbKafkaS3,
}

impl std::fmt::Debug for XtdbKafkaS3Stack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XtdbKafkaS3Stack")
            .field("xtdb", &self.xtdb)
            .field("kafka", &self.kafka)
            .field("seaweedfs", &self.seaweedfs)
            .field("network_name", &self.network_name)
            .field("kafka_s3", &self.kafka_s3)
            .finish()
    }
}

impl XtdbKafkaS3Stack {
    /// Starts SeaweedFS, Kafka and an XTDB `KafkaS3` primary node on a new stack network.
    ///
    /// SeaweedFS starts first on the generated network, creates the
    /// `xfeat-blobs`, `xfeat-xtdb` and Object-Locked `xfeat-audit-worm` buckets
    /// and owns the network. Kafka then attaches with alias `kafka`, and XTDB
    /// attaches with the network settings built from the Kafka and SeaweedFS
    /// data-perimeter fixtures. Dropping the stack removes all containers, their
    /// anonymous volumes and the stack network.
    ///
    /// # Errors
    ///
    /// Returns an error when random network name generation, SeaweedFS startup,
    /// Kafka startup or XTDB startup fails. Resources created before a failure
    /// are removed on drop.
    pub async fn start() -> TestResult<Self> {
        let network_name = generate_stack_network_name()?;
        let seaweedfs = SeaweedFsFixture::start_on_network(&network_name).await?;
        let kafka = KafkaFixture::start_on_network(&network_name).await?;
        let kafka_s3 =
            XtdbKafkaS3::from_fixtures(kafka.config(), seaweedfs.perimeter(SeaweedFsRole::Data));
        let xtdb = XtdbFixture::start_kafka_s3(&network_name, kafka_s3.clone()).await?;
        Ok(Self {
            xtdb,
            kafka,
            seaweedfs,
            network_name,
            kafka_s3,
        })
    }

    /// Returns the running primary XTDB node fixture.
    #[must_use]
    pub fn xtdb(&self) -> &XtdbFixture {
        &self.xtdb
    }

    /// Returns the running Kafka fixture.
    #[must_use]
    pub fn kafka(&self) -> &KafkaFixture {
        &self.kafka
    }

    /// Returns the running SeaweedFS fixture with both perimeters.
    #[must_use]
    pub fn seaweedfs(&self) -> &SeaweedFsFixture {
        &self.seaweedfs
    }

    /// Returns the shared Docker network name.
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the typed Kafka/S3 settings used by XTDB on the stack network.
    #[must_use]
    pub fn kafka_s3(&self) -> &XtdbKafkaS3 {
        &self.kafka_s3
    }

    /// Builds XTDB launch options bound to the stack network and Kafka/S3 settings.
    ///
    /// Modes that require Kafka/S3 settings receive a clone of the stack's
    /// `kafka_s3` settings. Callers can add a volume, `skip_databases` or extra
    /// environment entries to the returned options.
    ///
    /// Do not start a second `KafkaS3` primary on the same stack: it shares the
    /// stack's Kafka log topics and S3 prefix with the existing primary. Use
    /// replica or recovery modes for additional nodes.
    #[must_use]
    pub fn xtdb_launch_options(&self, mode: XtdbMode) -> XtdbLaunchOptions {
        stack_xtdb_launch_options(&self.network_name, Some(&self.kafka_s3), mode)
    }

    /// Starts an additional XTDB node in `mode` on the stack network.
    ///
    /// Modes requiring Kafka/S3 settings receive the stack's settings. Do not
    /// start a second `KafkaS3` primary on the same stack; use replica or
    /// recovery modes for additional nodes.
    ///
    /// # Errors
    ///
    /// Returns an error when option validation or XTDB startup fails.
    pub async fn start_xtdb(&self, mode: XtdbMode) -> TestResult<XtdbFixture> {
        self.start_xtdb_with(self.xtdb_launch_options(mode)).await
    }

    /// Starts an additional XTDB node with explicit options on the stack network.
    ///
    /// Any caller-supplied `network_name` is replaced with the stack network so
    /// the extra node cannot escape the stack. For modes that require Kafka/S3,
    /// missing `kafka_s3` settings are filled from the stack while
    /// caller-provided settings, volume, `skip_databases` and extra environment
    /// entries are preserved. Do not start a second `KafkaS3` primary on the
    /// same stack; it shares the stack's Kafka log topics and S3 prefix.
    ///
    /// # Errors
    ///
    /// Returns an error when option validation or XTDB startup fails. The
    /// caller-supplied volume handle remains with the caller.
    pub async fn start_xtdb_with(&self, options: XtdbLaunchOptions) -> TestResult<XtdbFixture> {
        let options = forced_xtdb_launch_options(options, &self.network_name, Some(&self.kafka_s3));
        XtdbFixture::start_with(options).await
    }
}

/// Full stack with PostgreSQL plus XTDB `KafkaS3`, Kafka and both SeaweedFS perimeters.
///
/// PostgreSQL runs on Docker's default bridge network without a `postgres`
/// alias. The remaining services run on one stack network with their shared
/// aliases. Field order drops the XTDB/Kafka/SeaweedFS services and the shared
/// network before PostgreSQL drops.
pub struct PostgresXtdbKafkaS3Stack {
    services: XtdbKafkaS3Stack,
    postgres: PostgresFixture,
}

impl std::fmt::Debug for PostgresXtdbKafkaS3Stack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresXtdbKafkaS3Stack")
            .field("services", &self.services)
            .field("postgres", &self.postgres)
            .finish()
    }
}

impl PostgresXtdbKafkaS3Stack {
    /// Starts PostgreSQL first, then the XTDB `KafkaS3`, Kafka and SeaweedFS stack.
    ///
    /// Dropping the stack removes all containers, their anonymous volumes and
    /// the stack network.
    ///
    /// # Errors
    ///
    /// Returns an error when PostgreSQL startup or any service in the
    /// XTDB/Kafka/SeaweedFS stack fails to start. Resources created before a
    /// failure are removed on drop.
    pub async fn start() -> TestResult<Self> {
        let postgres = PostgresFixture::start().await?;
        let services = XtdbKafkaS3Stack::start().await?;
        Ok(Self { services, postgres })
    }

    /// Returns the running PostgreSQL fixture.
    #[must_use]
    pub fn postgres(&self) -> &PostgresFixture {
        &self.postgres
    }

    /// Returns the running SeaweedFS fixture with both perimeters.
    #[must_use]
    pub fn seaweedfs(&self) -> &SeaweedFsFixture {
        self.services.seaweedfs()
    }

    /// Returns the running Kafka fixture.
    #[must_use]
    pub fn kafka(&self) -> &KafkaFixture {
        self.services.kafka()
    }

    /// Returns the running primary XTDB node fixture.
    #[must_use]
    pub fn xtdb(&self) -> &XtdbFixture {
        self.services.xtdb()
    }

    /// Returns the shared Docker network name.
    #[must_use]
    pub fn network_name(&self) -> &str {
        self.services.network_name()
    }

    /// Returns the typed Kafka/S3 settings used by XTDB on the stack network.
    #[must_use]
    pub fn kafka_s3(&self) -> &XtdbKafkaS3 {
        self.services.kafka_s3()
    }

    /// Builds XTDB launch options bound to the stack network and Kafka/S3 settings.
    ///
    /// Do not start a second `KafkaS3` primary on the same stack; use replica or
    /// recovery modes for additional nodes.
    #[must_use]
    pub fn xtdb_launch_options(&self, mode: XtdbMode) -> XtdbLaunchOptions {
        self.services.xtdb_launch_options(mode)
    }

    /// Starts an additional XTDB node in `mode` on the stack network.
    ///
    /// Modes requiring Kafka/S3 settings receive the stack's settings. Do not
    /// start a second `KafkaS3` primary on the same stack.
    ///
    /// # Errors
    ///
    /// Returns an error when option validation or XTDB startup fails.
    pub async fn start_xtdb(&self, mode: XtdbMode) -> TestResult<XtdbFixture> {
        self.services.start_xtdb(mode).await
    }

    /// Starts an additional XTDB node with explicit options on the stack network.
    ///
    /// Missing Kafka/S3 settings for remote modes are filled from the stack;
    /// caller-provided settings, volume, `skip_databases` and extra environment
    /// entries are preserved and any caller network is replaced by the stack
    /// network. Do not start a second `KafkaS3` primary on the same stack.
    ///
    /// # Errors
    ///
    /// Returns an error when option validation or XTDB startup fails. The
    /// caller-supplied volume handle remains with the caller.
    pub async fn start_xtdb_with(&self, options: XtdbLaunchOptions) -> TestResult<XtdbFixture> {
        self.services.start_xtdb_with(options).await
    }

    /// Creates a fresh isolated PostgreSQL database and applies the bootstrap script.
    ///
    /// # Errors
    ///
    /// Returns an error when random name generation, database creation or
    /// bootstrap application fails.
    pub async fn create_isolated_database(&self) -> TestResult<IsolatedDatabase<'_>> {
        self.postgres.create_isolated_database().await
    }
}

fn stack_xtdb_launch_options(
    network_name: &str,
    kafka_s3: Option<&XtdbKafkaS3>,
    mode: XtdbMode,
) -> XtdbLaunchOptions {
    forced_xtdb_launch_options(XtdbLaunchOptions::new(mode), network_name, kafka_s3)
}

fn forced_xtdb_launch_options(
    mut options: XtdbLaunchOptions,
    network_name: &str,
    kafka_s3: Option<&XtdbKafkaS3>,
) -> XtdbLaunchOptions {
    options.network_name = Some(network_name.to_owned());
    if options.mode.requires_kafka_s3()
        && options.kafka_s3.is_none()
        && let Some(settings) = kafka_s3
    {
        options.kafka_s3 = Some(settings.clone());
    }
    options
}

fn generate_stack_network_name() -> TestResult<String> {
    let token = generate_hex_token()?;
    Ok(format!("{STACK_NETWORK_NAME_PREFIX}{token}"))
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    struct DummyStack {
        identifier: usize,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for DummyStack {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn sample_kafka_s3(access_key_id: String, secret_access_key: String) -> XtdbKafkaS3 {
        XtdbKafkaS3 {
            kafka_bootstrap_servers: crate::kafka::NETWORK_BOOTSTRAP_SERVERS.to_owned(),
            s3_endpoint: crate::xtdb::S3_NETWORK_ENDPOINT.to_owned(),
            bucket: crate::xtdb::S3_BUCKET.to_owned(),
            region: crate::seaweedfs::S3_REGION.to_owned(),
            access_key_id,
            secret_access_key,
            log_topic: crate::xtdb::KAFKA_LOG_TOPIC.to_owned(),
            replica_log_topic: crate::xtdb::KAFKA_REPLICA_LOG_TOPIC.to_owned(),
        }
    }

    #[test]
    fn stack_network_names_use_prefix_and_unique_lowercase_hex_tokens() -> TestResult<()> {
        let first = generate_stack_network_name()?;
        let second = generate_stack_network_name()?;
        assert_ne!(first, second);
        for name in [&first, &second] {
            let token = name
                .strip_prefix(STACK_NETWORK_NAME_PREFIX)
                .ok_or_else(|| test_error("stack network name must use the stack prefix"))?;
            assert_eq!(token.len(), TOKEN_BYTES * 2);
            assert!(
                token
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn shared_stack_returns_same_arc_while_leases_are_alive() -> TestResult<()> {
        let shared = SharedStack::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let factories = Arc::new(AtomicUsize::new(0));

        let first = {
            let drops = Arc::clone(&drops);
            let factories = Arc::clone(&factories);
            shared
                .get_or_try_init(|| async move {
                    factories.fetch_add(1, Ordering::SeqCst);
                    Ok(DummyStack {
                        identifier: 7,
                        drops,
                    })
                })
                .await?
        };
        let second = {
            let drops = Arc::clone(&drops);
            let factories = Arc::clone(&factories);
            shared
                .get_or_try_init(|| async move {
                    factories.fetch_add(1, Ordering::SeqCst);
                    Ok(DummyStack {
                        identifier: 8,
                        drops,
                    })
                })
                .await?
        };

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.identifier, 7);
        assert_eq!(factories.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&first), 2);
        Ok(())
    }

    #[tokio::test]
    async fn shared_stack_drops_value_after_last_lease_and_recreates() -> TestResult<()> {
        let shared = SharedStack::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let factories = Arc::new(AtomicUsize::new(0));

        let lease = {
            let drops = Arc::clone(&drops);
            let factories = Arc::clone(&factories);
            shared
                .get_or_try_init(|| async move {
                    factories.fetch_add(1, Ordering::SeqCst);
                    Ok(DummyStack {
                        identifier: 1,
                        drops,
                    })
                })
                .await?
        };
        let clone = Arc::clone(&lease);
        drop(lease);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&clone), 1);
        drop(clone);
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        let recreated = {
            let drops = Arc::clone(&drops);
            let factories = Arc::clone(&factories);
            shared
                .get_or_try_init(|| async move {
                    factories.fetch_add(1, Ordering::SeqCst);
                    Ok(DummyStack {
                        identifier: 2,
                        drops,
                    })
                })
                .await?
        };
        assert_eq!(recreated.identifier, 2);
        assert_eq!(factories.load(Ordering::SeqCst), 2);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn shared_stack_factory_error_leaves_empty_and_retry_succeeds() -> TestResult<()> {
        let shared = SharedStack::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let error = shared
            .get_or_try_init(|| async { Err(test_error("synthetic factory failure")) })
            .await
            .err()
            .ok_or_else(|| test_error("factory error must be returned"))?;
        assert!(error.to_string().contains("synthetic factory failure"));

        let drops_for_factory = Arc::clone(&drops);
        let lease = shared
            .get_or_try_init(move || async move {
                Ok(DummyStack {
                    identifier: 3,
                    drops: drops_for_factory,
                })
            })
            .await?;
        assert_eq!(lease.identifier, 3);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn shared_stack_concurrent_callers_run_factory_once() -> TestResult<()> {
        let shared = Arc::new(SharedStack::new());
        let drops = Arc::new(AtomicUsize::new(0));
        let factories = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for identifier in 0..4 {
            let shared = Arc::clone(&shared);
            let drops = Arc::clone(&drops);
            let factories = Arc::clone(&factories);
            tasks.push(tokio::spawn(async move {
                shared
                    .get_or_try_init(|| async move {
                        factories.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        Ok(DummyStack { identifier, drops })
                    })
                    .await
            }));
        }

        let mut leases = Vec::new();
        for task in tasks {
            let lease = task
                .await
                .map_err(|error| test_error(format!("shared stack task failed: {error}")))??;
            leases.push(lease);
        }
        assert_eq!(factories.load(Ordering::SeqCst), 1);
        for lease in &leases[1..] {
            assert!(Arc::ptr_eq(&leases[0], lease));
        }
        drop(leases);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn forced_launch_options_replace_network_and_fill_missing_kafka_s3() -> TestResult<()> {
        let first = generate_hex_token()?;
        let second = generate_hex_token()?;
        let stack_settings = sample_kafka_s3(first.clone(), second.clone());
        let network = "xfeat-stack-net-test";

        let local = forced_xtdb_launch_options(
            XtdbLaunchOptions::local().with_network("caller-network"),
            network,
            Some(&stack_settings),
        );
        assert_eq!(local.network_name.as_deref(), Some(network));
        assert!(local.kafka_s3.is_none());
        assert_eq!(local.mode, XtdbMode::Local);

        let remote = forced_xtdb_launch_options(
            XtdbLaunchOptions::new(XtdbMode::KafkaS3Secondary).with_network("caller-network"),
            network,
            Some(&stack_settings),
        );
        assert_eq!(remote.network_name.as_deref(), Some(network));
        let filled = remote
            .kafka_s3
            .as_ref()
            .ok_or_else(|| test_error("remote mode must receive stack settings"))?;
        assert_eq!(filled, &stack_settings);

        let caller_access = generate_hex_token()?;
        let caller_secret = generate_hex_token()?;
        let caller_settings = sample_kafka_s3(caller_access, caller_secret);
        let custom = forced_xtdb_launch_options(
            XtdbLaunchOptions::new(XtdbMode::Recovery)
                .with_kafka_s3(caller_settings.clone())
                .with_network("caller-network"),
            network,
            Some(&stack_settings),
        );
        assert_eq!(custom.network_name.as_deref(), Some(network));
        assert_eq!(custom.kafka_s3.as_ref(), Some(&caller_settings));
        Ok(())
    }

    #[test]
    fn forced_launch_options_preserve_volume_and_environment_fields() -> TestResult<()> {
        let first = generate_hex_token()?;
        let second = generate_hex_token()?;
        let stack_settings = sample_kafka_s3(first, second);
        let network = "xfeat-stack-net-test";
        let options = XtdbLaunchOptions::new(XtdbMode::Recovery)
            .with_network("caller-network")
            .with_skip_databases("db_one, db_two")
            .with_env("XTDB_LOGGING_LEVEL", "debug");
        let forced = forced_xtdb_launch_options(options, network, Some(&stack_settings));
        assert_eq!(forced.network_name.as_deref(), Some(network));
        assert_eq!(forced.skip_databases.as_deref(), Some("db_one, db_two"));
        assert_eq!(
            forced.extra_environment,
            vec![("XTDB_LOGGING_LEVEL".to_owned(), "debug".to_owned())]
        );
        let settings = forced
            .kafka_s3
            .as_ref()
            .ok_or_else(|| test_error("remote mode must receive stack settings"))?;
        assert_eq!(settings, &stack_settings);
        Ok(())
    }

    #[test]
    fn stack_launch_options_bind_network_and_remote_settings() -> TestResult<()> {
        let first = generate_hex_token()?;
        let second = generate_hex_token()?;
        let settings = sample_kafka_s3(first, second);
        let network = "xfeat-stack-net-test";
        let local = stack_xtdb_launch_options(network, Some(&settings), XtdbMode::Local);
        assert_eq!(local.network_name.as_deref(), Some(network));
        assert!(local.kafka_s3.is_none());

        let remote =
            stack_xtdb_launch_options(network, Some(&settings), XtdbMode::KafkaS3Secondary);
        assert_eq!(remote.network_name.as_deref(), Some(network));
        assert_eq!(remote.kafka_s3.as_ref(), Some(&settings));
        Ok(())
    }
}
