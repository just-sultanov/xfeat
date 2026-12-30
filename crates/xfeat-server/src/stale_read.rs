//! `X-Min-Tx-Id` read barrier over `sync_watermarks.last_applied_tx_id`.
//!
//! Only `last_applied_tx_id` satisfies read-your-own-writes and the ERASE
//! barrier; a blocked/degraded organization yields stale-read semantics until
//! a successful replay or audited repair.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use xfeat_core::OrganizationId;
use xfeat_pg::{TenantPrincipal, TenantSigner, TenantTx};

use crate::projector::ProjectorError;

pub const DEFAULT_STALE_READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_STALE_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const STALE_READ_TIMEOUT_HTTP_STATUS: u16 = 504;
pub const STALE_READ_RETRY_AFTER_SECONDS: &str = "1";

const WATERMARK_TX_ID_HEADER: &str = "X-Watermark-Tx-Id";
const STALE_READ_HEADER: &str = "X-Stale-Read";
const RETRY_AFTER_HEADER: &str = "Retry-After";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleReadOutcome {
    /// Projection applied at least `X-Min-Tx-Id` and no poison blocks the organization.
    Fresh { watermark_tx_id: i64 },
    /// `X-Allow-Stale-Read: true` returned current data with `X-Stale-Read: true`.
    StaleAllowed { watermark_tx_id: i64 },
    /// Default timeout path: `504` + `Retry-After` + current watermark.
    StaleTimeout { watermark_tx_id: i64 },
}

impl StaleReadOutcome {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Fresh { .. } | Self::StaleAllowed { .. } => 200,
            Self::StaleTimeout { .. } => STALE_READ_TIMEOUT_HTTP_STATUS,
        }
    }

    pub fn watermark_tx_id(&self) -> i64 {
        match self {
            Self::Fresh { watermark_tx_id }
            | Self::StaleAllowed { watermark_tx_id }
            | Self::StaleTimeout { watermark_tx_id } => *watermark_tx_id,
        }
    }

    pub fn is_stale_read_header_set(&self) -> bool {
        matches!(self, Self::StaleAllowed { .. })
    }

    pub fn headers(&self) -> Vec<(String, String)> {
        let watermark = self.watermark_tx_id().to_string();
        match self {
            Self::Fresh { .. } => {
                let mut headers = Vec::with_capacity(1);
                headers.extend([(WATERMARK_TX_ID_HEADER.to_string(), watermark)]);
                headers
            }
            Self::StaleAllowed { .. } => {
                let mut headers = Vec::with_capacity(2);
                headers.extend([
                    (STALE_READ_HEADER.to_string(), "true".to_string()),
                    (WATERMARK_TX_ID_HEADER.to_string(), watermark),
                ]);
                headers
            }
            Self::StaleTimeout { .. } => {
                let mut headers = Vec::with_capacity(2);
                headers.extend([
                    (
                        RETRY_AFTER_HEADER.to_string(),
                        STALE_READ_RETRY_AFTER_SECONDS.to_string(),
                    ),
                    (WATERMARK_TX_ID_HEADER.to_string(), watermark),
                ]);
                headers
            }
        }
    }
}

#[derive(Debug)]
pub enum StaleReadError {
    Projector(ProjectorError),
}

impl fmt::Display for StaleReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Projector(error) => write!(formatter, "stale-read gate error: {error}"),
        }
    }
}

impl Error for StaleReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Projector(error) => Some(error),
        }
    }
}

impl From<ProjectorError> for StaleReadError {
    fn from(error: ProjectorError) -> Self {
        Self::Projector(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatermarkSnapshot {
    last_applied_tx_id: i64,
    blocked_at_tx_id: Option<i64>,
}

impl WatermarkSnapshot {
    fn from_row(row: Option<(i64, Option<i64>)>) -> Self {
        match row {
            Some((last_applied_tx_id, blocked_at_tx_id)) => Self {
                last_applied_tx_id,
                blocked_at_tx_id,
            },
            None => Self {
                last_applied_tx_id: -1,
                blocked_at_tx_id: None,
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadDecision {
    Fresh { watermark_tx_id: i64 },
    StaleAllowed { watermark_tx_id: i64 },
    StaleTimeout { watermark_tx_id: i64 },
    Poll { sleep: Duration },
}

fn effective_timeout(timeout: Duration) -> Duration {
    timeout.min(MAX_STALE_READ_TIMEOUT)
}

fn evaluate_read(
    snapshot: WatermarkSnapshot,
    min_tx_id: i64,
    allow_stale_read: bool,
    now: Instant,
    deadline: Instant,
    poll_interval: Duration,
) -> ReadDecision {
    if snapshot.blocked_at_tx_id.is_none() && snapshot.last_applied_tx_id >= min_tx_id {
        return ReadDecision::Fresh {
            watermark_tx_id: snapshot.last_applied_tx_id,
        };
    }
    if now >= deadline {
        if allow_stale_read {
            return ReadDecision::StaleAllowed {
                watermark_tx_id: snapshot.last_applied_tx_id,
            };
        }
        return ReadDecision::StaleTimeout {
            watermark_tx_id: snapshot.last_applied_tx_id,
        };
    }
    let remaining = deadline.saturating_duration_since(now);
    ReadDecision::Poll {
        sleep: poll_interval.min(remaining),
    }
}

/// Evaluates `X-Min-Tx-Id` read barriers using a signed `TenantTx` context.
pub struct WatermarkGate {
    pool: PgPool,
    signer: Arc<TenantSigner>,
    poll_interval: Duration,
}

impl fmt::Debug for WatermarkGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WatermarkGate")
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl WatermarkGate {
    pub fn new(pool: PgPool, signer: Arc<TenantSigner>) -> Self {
        Self {
            pool,
            signer,
            poll_interval: Duration::from_millis(50),
        }
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    async fn read_watermark(
        &self,
        organization_id: OrganizationId,
        principal: TenantPrincipal,
    ) -> Result<WatermarkSnapshot, ProjectorError> {
        let mut tx = TenantTx::begin(&self.pool, organization_id, principal, &self.signer).await?;
        let row: Option<(i64, Option<i64>)> = sqlx::query_as(
            "SELECT last_applied_tx_id, blocked_at_tx_id FROM sync_watermarks \
             WHERE organization_id = $1",
        )
        .bind(organization_id.as_uuid())
        .fetch_optional(&mut *tx.connection())
        .await?;
        tx.rollback().await?;
        Ok(WatermarkSnapshot::from_row(row))
    }

    /// Waits until the projection reaches `min_tx_id` (default timeout 2 s,
    /// capped at 10 s). A blocked organization yields stale-read semantics.
    pub async fn check_read(
        &self,
        organization_id: OrganizationId,
        principal: TenantPrincipal,
        min_tx_id: i64,
        allow_stale_read: bool,
        timeout: Duration,
    ) -> Result<StaleReadOutcome, StaleReadError> {
        let deadline = Instant::now() + effective_timeout(timeout);
        loop {
            let snapshot = self.read_watermark(organization_id, principal).await?;
            match evaluate_read(
                snapshot,
                min_tx_id,
                allow_stale_read,
                Instant::now(),
                deadline,
                self.poll_interval,
            ) {
                ReadDecision::Fresh { watermark_tx_id } => {
                    return Ok(StaleReadOutcome::Fresh { watermark_tx_id });
                }
                ReadDecision::StaleAllowed { watermark_tx_id } => {
                    return Ok(StaleReadOutcome::StaleAllowed { watermark_tx_id });
                }
                ReadDecision::StaleTimeout { watermark_tx_id } => {
                    return Ok(StaleReadOutcome::StaleTimeout { watermark_tx_id });
                }
                ReadDecision::Poll { sleep } => {
                    tokio::time::sleep(sleep).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_read_headers_follow_documented_contract() {
        let fresh = StaleReadOutcome::Fresh { watermark_tx_id: 7 };
        assert_eq!(fresh.http_status(), 200);
        assert!(!fresh.is_stale_read_header_set());

        let stale = StaleReadOutcome::StaleAllowed { watermark_tx_id: 7 };
        assert_eq!(stale.http_status(), 200);
        assert!(stale.is_stale_read_header_set());
        let headers = stale.headers();
        assert!(headers.contains(&("X-Stale-Read".to_string(), "true".to_string())));
        assert!(headers.contains(&("X-Watermark-Tx-Id".to_string(), "7".to_string())));

        let timeout = StaleReadOutcome::StaleTimeout { watermark_tx_id: 7 };
        assert_eq!(timeout.http_status(), 504);
        let headers = timeout.headers();
        assert!(headers.contains(&("Retry-After".to_string(), "1".to_string())));
    }

    #[test]
    fn stale_read_headers_preserve_exact_names_values_and_order() {
        let fresh = StaleReadOutcome::Fresh { watermark_tx_id: 7 };
        assert_eq!(
            fresh.headers(),
            vec![("X-Watermark-Tx-Id".to_string(), "7".to_string())]
        );

        let stale = StaleReadOutcome::StaleAllowed { watermark_tx_id: 7 };
        assert_eq!(
            stale.headers(),
            vec![
                ("X-Stale-Read".to_string(), "true".to_string()),
                ("X-Watermark-Tx-Id".to_string(), "7".to_string()),
            ]
        );

        let timeout = StaleReadOutcome::StaleTimeout { watermark_tx_id: 7 };
        assert_eq!(
            timeout.headers(),
            vec![
                ("Retry-After".to_string(), "1".to_string()),
                ("X-Watermark-Tx-Id".to_string(), "7".to_string()),
            ]
        );
    }

    #[test]
    fn watermark_snapshot_maps_missing_row_to_sentinel() {
        let missing = WatermarkSnapshot::from_row(None);
        assert_eq!(
            missing,
            WatermarkSnapshot {
                last_applied_tx_id: -1,
                blocked_at_tx_id: None,
            }
        );
        let present = WatermarkSnapshot::from_row(Some((9, Some(4))));
        assert_eq!(
            present,
            WatermarkSnapshot {
                last_applied_tx_id: 9,
                blocked_at_tx_id: Some(4),
            }
        );
    }

    #[test]
    fn evaluate_read_prefers_fresh_before_deadline() {
        let now = Instant::now();
        let deadline = now;
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 9,
            blocked_at_tx_id: None,
        };
        assert_eq!(
            evaluate_read(snapshot, 9, false, now, deadline, Duration::from_millis(50)),
            ReadDecision::Fresh { watermark_tx_id: 9 }
        );
    }

    #[test]
    fn evaluate_read_blocks_fresh_when_watermark_is_blocked() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(2);
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 9,
            blocked_at_tx_id: Some(9),
        };
        assert_eq!(
            evaluate_read(snapshot, 9, false, now, deadline, Duration::from_millis(50)),
            ReadDecision::Poll {
                sleep: Duration::from_millis(50)
            }
        );
    }

    #[test]
    fn evaluate_read_blocked_watermark_times_out_with_stale_semantics() {
        let now = Instant::now();
        let deadline = now;
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 9,
            blocked_at_tx_id: Some(9),
        };
        assert_eq!(
            evaluate_read(snapshot, 9, true, now, deadline, Duration::from_millis(50)),
            ReadDecision::StaleAllowed { watermark_tx_id: 9 }
        );
        assert_eq!(
            evaluate_read(snapshot, 9, false, now, deadline, Duration::from_millis(50)),
            ReadDecision::StaleTimeout { watermark_tx_id: 9 }
        );
    }

    #[test]
    fn evaluate_read_polls_until_deadline() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(2);
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 3,
            blocked_at_tx_id: None,
        };
        assert_eq!(
            evaluate_read(snapshot, 9, true, now, deadline, Duration::from_millis(50)),
            ReadDecision::Poll {
                sleep: Duration::from_millis(50)
            }
        );
    }

    #[test]
    fn evaluate_read_shortens_sleep_to_remaining_time() {
        let now = Instant::now();
        let deadline = now + Duration::from_millis(10);
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 3,
            blocked_at_tx_id: None,
        };
        assert_eq!(
            evaluate_read(snapshot, 9, false, now, deadline, Duration::from_millis(50)),
            ReadDecision::Poll {
                sleep: Duration::from_millis(10)
            }
        );
    }

    #[test]
    fn evaluate_read_timeout_respects_allow_stale_flag() {
        let now = Instant::now();
        let deadline = now;
        let snapshot = WatermarkSnapshot {
            last_applied_tx_id: 3,
            blocked_at_tx_id: None,
        };
        assert_eq!(
            evaluate_read(snapshot, 9, true, now, deadline, Duration::from_millis(50)),
            ReadDecision::StaleAllowed { watermark_tx_id: 3 }
        );
        assert_eq!(
            evaluate_read(snapshot, 9, false, now, deadline, Duration::from_millis(50)),
            ReadDecision::StaleTimeout { watermark_tx_id: 3 }
        );
    }

    #[test]
    fn effective_timeout_clamps_to_maximum() {
        assert_eq!(
            effective_timeout(Duration::from_secs(1)),
            Duration::from_secs(1)
        );
        assert_eq!(
            effective_timeout(Duration::from_secs(20)),
            MAX_STALE_READ_TIMEOUT
        );
    }
}
