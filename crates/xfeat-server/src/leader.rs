//! Unified Control Plane leadership controller on PostgreSQL `leader_leases`.
//!
//! The active replica renews its lease every heartbeat interval (3 s) with a
//! 15 s TTL. Expiry and promotion use PostgreSQL `now()`, never node clocks.
//! A standby acquires only when `lease_expires_at < now()`, incrementing
//! `epoch`. Every writing transaction holds a `SELECT ... FOR SHARE` epoch
//! fence so stale leaders cannot write after promotion.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use tokio::sync::watch;

use xfeat_core::{LEADER_LEASE_HEARTBEAT_SECONDS, LEADER_LEASE_TTL_SECONDS};

use crate::metrics::Metrics;

pub const LEADER_LEASE_NAME: &str = "control_plane_primary";
pub const LEADER_LEASE_TTL: Duration = Duration::from_secs(LEADER_LEASE_TTL_SECONDS);
pub const LEADER_LEASE_HEARTBEAT_INTERVAL: Duration =
    Duration::from_secs(LEADER_LEASE_HEARTBEAT_SECONDS);

#[derive(Debug)]
pub enum LeaderError {
    Database(sqlx::Error),
    Fenced(String),
    Config(String),
}

impl fmt::Display for LeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "leader lease PostgreSQL error: {error}"),
            Self::Fenced(reason) => {
                write!(formatter, "leader epoch fencing rejected write: {reason}")
            }
            Self::Config(reason) => write!(formatter, "leader lease configuration error: {reason}"),
        }
    }
}

impl Error for LeaderError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Fenced(_) | Self::Config(_) => None,
        }
    }
}

impl From<sqlx::Error> for LeaderError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Snapshot of this replica's active leader lease.
#[derive(Clone, Debug)]
pub struct LeaderLease {
    pub lease_name: String,
    pub holder_id: String,
    pub epoch: i64,
    pub lease_expires_at: DateTime<Utc>,
    confirmed_at: Instant,
    valid_for: Duration,
}

impl LeaderLease {
    /// Remaining validity measured from the PostgreSQL-confirmed validity window
    /// minus monotonic local elapsed time, avoiding node-clock skew.
    fn is_locally_valid(&self) -> bool {
        self.confirmed_at.elapsed() < self.valid_for
    }

    pub fn fence(&self) -> LeaderFence {
        LeaderFence {
            lease_name: self.lease_name.clone(),
            holder_id: self.holder_id.clone(),
            epoch: self.epoch,
        }
    }
}

/// Epoch fence carried by background loops and writing transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderFence {
    pub lease_name: String,
    pub holder_id: String,
    pub epoch: i64,
}

fn same_leadership(current: Option<&LeaderLease>, next: Option<&LeaderLease>) -> bool {
    match (current, next) {
        (None, None) => true,
        (Some(current), Some(next)) => {
            current.holder_id == next.holder_id
                && current.epoch == next.epoch
                && current.lease_expires_at == next.lease_expires_at
        }
        _ => false,
    }
}

fn ttl_seconds(ttl: Duration) -> i64 {
    i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX)
}

/// Verifies that `fence` is still the active, unexpired leader row using
/// PostgreSQL time. The `FOR SHARE` row lock serializes with promotion.
pub async fn verify_leader_epoch(
    connection: &mut PgConnection,
    fence: &LeaderFence,
) -> Result<(), LeaderError> {
    let row: Option<(String, i64, bool)> = sqlx::query_as(
        "SELECT holder_id, epoch, lease_expires_at > now() AS active \
         FROM leader_leases WHERE lease_name = $1 FOR SHARE",
    )
    .bind(&fence.lease_name)
    .fetch_optional(&mut *connection)
    .await
    .map_err(LeaderError::Database)?;
    match row {
        Some((holder_id, epoch, active))
            if holder_id == fence.holder_id && epoch == fence.epoch && active =>
        {
            Ok(())
        }
        Some((holder_id, epoch, active)) => Err(LeaderError::Fenced(format!(
            "expected holder {} epoch {} active, found holder {holder_id} epoch {epoch} active {active}",
            fence.holder_id, fence.epoch
        ))),
        None => Err(LeaderError::Fenced(format!(
            "leader lease '{}' row is missing",
            fence.lease_name
        ))),
    }
}

/// Leader lease controller for one `xfeat-server` replica.
pub struct LeaderLeaseController {
    pool: PgPool,
    lease_name: String,
    holder_id: String,
    ttl: Duration,
    heartbeat_interval: Duration,
    state_tx: watch::Sender<Option<LeaderLease>>,
    metrics: Arc<Metrics>,
}

impl fmt::Debug for LeaderLeaseController {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeaderLeaseController")
            .field("lease_name", &self.lease_name)
            .field("holder_id", &self.holder_id)
            .field("ttl", &self.ttl)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .finish_non_exhaustive()
    }
}

impl LeaderLeaseController {
    pub fn new(pool: PgPool, holder_id: impl Into<String>, metrics: Arc<Metrics>) -> Self {
        let (state_tx, _) = watch::channel(None);
        Self {
            pool,
            lease_name: LEADER_LEASE_NAME.to_string(),
            holder_id: holder_id.into(),
            ttl: LEADER_LEASE_TTL,
            heartbeat_interval: LEADER_LEASE_HEARTBEAT_INTERVAL,
            state_tx,
            metrics,
        }
    }

    pub fn with_lease_name(mut self, lease_name: impl Into<String>) -> Self {
        self.lease_name = lease_name.into();
        self
    }

    pub fn lease_name(&self) -> &str {
        &self.lease_name
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<LeaderLease>> {
        self.state_tx.subscribe()
    }

    /// Returns the current lease only when it is locally still within the
    /// PostgreSQL-confirmed validity window.
    pub fn lease(&self) -> Option<LeaderLease> {
        self.state_tx
            .borrow()
            .clone()
            .filter(LeaderLease::is_locally_valid)
    }

    pub fn is_leader(&self) -> bool {
        self.lease().is_some()
    }

    pub fn fence(&self) -> Option<LeaderFence> {
        self.lease().map(|lease| lease.fence())
    }

    fn set_state(&self, lease: Option<LeaderLease>) {
        let (is_leader, epoch) = match &lease {
            Some(lease) => (true, Some(lease.epoch)),
            None => (false, None),
        };
        self.metrics.set_leader_state(is_leader, epoch);
        let _ = self.state_tx.send_if_modified(|current| {
            if same_leadership(current.as_ref(), lease.as_ref()) {
                return false;
            }
            *current = lease;
            true
        });
    }

    async fn begin_lease_tx(&self) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, LeaderError> {
        let mut tx = self.pool.begin().await.map_err(LeaderError::Database)?;
        sqlx::query("SET LOCAL lock_timeout = '2000ms'")
            .execute(&mut *tx)
            .await
            .map_err(LeaderError::Database)?;
        sqlx::query("SET LOCAL statement_timeout = '5000ms'")
            .execute(&mut *tx)
            .await
            .map_err(LeaderError::Database)?;
        Ok(tx)
    }

    async fn renew(&self, lease: &LeaderLease) -> Result<Option<LeaderLease>, LeaderError> {
        let mut tx = self.begin_lease_tx().await?;
        let ttl_seconds = ttl_seconds(self.ttl);
        let row: Option<(i64, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
            "UPDATE leader_leases \
             SET lease_expires_at = now() + ($4::BIGINT * interval '1 second'), \
                 updated_at = now() \
             WHERE lease_name = $1 AND holder_id = $2 AND epoch = $3::BIGINT \
               AND lease_expires_at > now() \
             RETURNING epoch, lease_expires_at, now()",
        )
        .bind(&self.lease_name)
        .bind(&self.holder_id)
        .bind(lease.epoch)
        .bind(ttl_seconds)
        .fetch_optional(&mut *tx)
        .await
        .map_err(LeaderError::Database)?;
        tx.commit().await.map_err(LeaderError::Database)?;
        Ok(row.map(|(epoch, lease_expires_at, database_now)| {
            self.build_lease(epoch, lease_expires_at, database_now)
        }))
    }

    async fn acquire(&self) -> Result<Option<LeaderLease>, LeaderError> {
        let mut tx = self.begin_lease_tx().await?;
        let ttl_seconds = ttl_seconds(self.ttl);
        let row: Option<(String, i64, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
            "INSERT INTO leader_leases (lease_name, holder_id, epoch, lease_expires_at, updated_at) \
             VALUES ($1, $2, 1, now() + ($3::BIGINT * interval '1 second'), now()) \
             ON CONFLICT (lease_name) DO UPDATE \
             SET holder_id = EXCLUDED.holder_id, \
                 epoch = leader_leases.epoch + 1, \
                 lease_expires_at = EXCLUDED.lease_expires_at, \
                 updated_at = now() \
             WHERE leader_leases.lease_expires_at < now() \
             RETURNING holder_id, epoch, lease_expires_at, now()",
        )
        .bind(&self.lease_name)
        .bind(&self.holder_id)
        .bind(ttl_seconds)
        .fetch_optional(&mut *tx)
        .await
        .map_err(LeaderError::Database)?;
        tx.commit().await.map_err(LeaderError::Database)?;
        Ok(row.map(|(_, epoch, lease_expires_at, database_now)| {
            self.build_lease(epoch, lease_expires_at, database_now)
        }))
    }

    fn build_lease(
        &self,
        epoch: i64,
        lease_expires_at: DateTime<Utc>,
        database_now: DateTime<Utc>,
    ) -> LeaderLease {
        let remaining = lease_expires_at.signed_duration_since(database_now);
        let valid_for = if remaining.num_milliseconds() > 0 {
            Duration::from_millis(u64::try_from(remaining.num_milliseconds()).unwrap_or(0))
        } else {
            Duration::ZERO
        };
        LeaderLease {
            lease_name: self.lease_name.clone(),
            holder_id: self.holder_id.clone(),
            epoch,
            lease_expires_at,
            confirmed_at: Instant::now(),
            valid_for,
        }
    }

    /// One heartbeat step: renew the current lease or try to acquire an
    /// expired/absent lease. Any database error clears leadership immediately
    /// (fail-closed readiness).
    pub async fn tick(&self) -> Result<Option<LeaderLease>, LeaderError> {
        let current = self.state_tx.borrow().clone();
        if let Some(lease) = current {
            match self.renew(&lease).await {
                Ok(Some(renewed)) => {
                    self.metrics.inc_leader_renew();
                    self.set_state(Some(renewed.clone()));
                    return Ok(Some(renewed));
                }
                Ok(None) => {
                    self.set_state(None);
                }
                Err(error) => {
                    self.set_state(None);
                    return Err(error);
                }
            }
        }
        match self.acquire().await {
            Ok(Some(acquired)) => {
                self.metrics.inc_leader_acquire();
                self.set_state(Some(acquired.clone()));
                Ok(Some(acquired))
            }
            Ok(None) => {
                self.set_state(None);
                Ok(None)
            }
            Err(error) => {
                self.set_state(None);
                Err(error)
            }
        }
    }

    /// Runs the heartbeat loop until `shutdown` becomes true.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let _ = self.tick().await;
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(self.heartbeat_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        self.set_state(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_constants_match_revision_7_controls() {
        assert_eq!(LEADER_LEASE_TTL, Duration::from_secs(15));
        assert_eq!(LEADER_LEASE_HEARTBEAT_INTERVAL, Duration::from_secs(3));
        assert_eq!(
            xfeat_core::RUN_LEASE_TTL_SECONDS,
            25,
            "run lease TTL must stay distinct from leader lease TTL"
        );
        assert_eq!(
            xfeat_core::CLAIM_TTL_SECONDS,
            15,
            "claim TTL is a separate constant with its own name"
        );
        assert!(LEADER_LEASE_HEARTBEAT_INTERVAL < LEADER_LEASE_TTL);
    }

    fn test_lease(holder_id: &str, epoch: i64, expires_at_second: i64) -> LeaderLease {
        let Some(lease_expires_at) = DateTime::<Utc>::from_timestamp(expires_at_second, 0) else {
            panic!("test lease expiry timestamp must be valid");
        };
        LeaderLease {
            lease_name: LEADER_LEASE_NAME.to_string(),
            holder_id: holder_id.to_string(),
            epoch,
            lease_expires_at,
            confirmed_at: Instant::now(),
            valid_for: LEADER_LEASE_TTL,
        }
    }

    #[test]
    fn same_leadership_compares_holder_epoch_and_expiry() {
        let current = test_lease("replica-a", 1, 100);
        let same = test_lease("replica-a", 1, 100);
        assert!(same_leadership(None, None));
        assert!(!same_leadership(Some(&current), None));
        assert!(!same_leadership(None, Some(&current)));
        assert!(same_leadership(Some(&current), Some(&same)));
        assert!(!same_leadership(
            Some(&current),
            Some(&test_lease("replica-b", 1, 100))
        ));
        assert!(!same_leadership(
            Some(&current),
            Some(&test_lease("replica-a", 2, 100))
        ));
        assert!(!same_leadership(
            Some(&current),
            Some(&test_lease("replica-a", 1, 101))
        ));
    }

    #[test]
    fn ttl_seconds_converts_and_saturates() {
        assert_eq!(ttl_seconds(LEADER_LEASE_TTL), 15);
        assert_eq!(ttl_seconds(Duration::from_secs(u64::MAX)), i64::MAX);
    }
}
