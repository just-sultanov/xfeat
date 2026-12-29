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
            Self::Fresh { .. } => vec![("X-Watermark-Tx-Id".to_string(), watermark)],
            Self::StaleAllowed { .. } => vec![
                ("X-Stale-Read".to_string(), "true".to_string()),
                ("X-Watermark-Tx-Id".to_string(), watermark),
            ],
            Self::StaleTimeout { .. } => vec![
                (
                    "Retry-After".to_string(),
                    STALE_READ_RETRY_AFTER_SECONDS.to_string(),
                ),
                ("X-Watermark-Tx-Id".to_string(), watermark),
            ],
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
    ) -> Result<(i64, Option<i64>), ProjectorError> {
        let mut tx = TenantTx::begin(&self.pool, organization_id, principal, &self.signer).await?;
        let row: Option<(i64, Option<i64>)> = sqlx::query_as(
            "SELECT last_applied_tx_id, blocked_at_tx_id FROM sync_watermarks \
             WHERE organization_id = $1",
        )
        .bind(organization_id.as_uuid())
        .fetch_optional(&mut *tx.connection())
        .await?;
        tx.rollback().await?;
        Ok(row.unwrap_or((-1, None)))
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
        let timeout = timeout.min(MAX_STALE_READ_TIMEOUT);
        let deadline = Instant::now() + timeout;
        loop {
            let (last_applied, blocked_at) =
                self.read_watermark(organization_id, principal).await?;
            if blocked_at.is_none() && last_applied >= min_tx_id {
                return Ok(StaleReadOutcome::Fresh {
                    watermark_tx_id: last_applied,
                });
            }
            let now = Instant::now();
            if now >= deadline {
                if allow_stale_read {
                    return Ok(StaleReadOutcome::StaleAllowed {
                        watermark_tx_id: last_applied,
                    });
                }
                return Ok(StaleReadOutcome::StaleTimeout {
                    watermark_tx_id: last_applied,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(self.poll_interval.min(remaining)).await;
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
}
