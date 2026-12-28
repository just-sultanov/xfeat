//! Base low-cardinality metrics exposed on `GET /metrics`.
//!
//! The exposition format is Prometheus text. Labels are intentionally avoided
//! for tenant identifiers: signer/tenant UUIDs are potentially pseudonymous
//! personal data and must not be exported as metric labels.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug, Default)]
struct MetricsInner {
    leader_acquires_total: AtomicU64,
    leader_renews_total: AtomicU64,
    leader_is_leader: AtomicU64,
    leader_lease_epoch: AtomicI64,
    projector_events_applied_total: AtomicU64,
    projector_transactions_applied_total: AtomicU64,
    projector_batches_applied_total: AtomicU64,
    projector_erased_skip_total: AtomicU64,
    projector_dead_letter_total: AtomicU64,
    projector_serialization_retries_total: AtomicU64,
    projector_blocked_total: AtomicU64,
    reconciler_passes_total: AtomicU64,
    reconciler_dead_letter_replays_total: AtomicU64,
    reconciler_mismatches_total: AtomicU64,
}

/// Shared atomic counters for the leader, Projector and Reconciler loops.
#[derive(Clone, Debug, Default)]
pub struct Metrics {
    inner: Arc<MetricsInner>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_leader_acquire(&self) {
        self.inner
            .leader_acquires_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_leader_renew(&self) {
        self.inner
            .leader_renews_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_leader_state(&self, is_leader: bool, epoch: Option<i64>) {
        self.inner
            .leader_is_leader
            .store(u64::from(is_leader), Ordering::Relaxed);
        if let Some(epoch) = epoch {
            self.inner
                .leader_lease_epoch
                .store(epoch, Ordering::Relaxed);
        }
    }

    pub fn add_events_applied(&self, count: u64) {
        self.inner
            .projector_events_applied_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn add_transactions_applied(&self, count: u64) {
        self.inner
            .projector_transactions_applied_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_batches_applied(&self) {
        self.inner
            .projector_batches_applied_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_erased_skip(&self, count: u64) {
        self.inner
            .projector_erased_skip_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn add_dead_letter(&self, count: u64) {
        self.inner
            .projector_dead_letter_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_serialization_retry(&self) {
        self.inner
            .projector_serialization_retries_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_blocked(&self) {
        self.inner
            .projector_blocked_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_reconciler_pass(&self) {
        self.inner
            .reconciler_passes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_reconciler_replay(&self) {
        self.inner
            .reconciler_dead_letter_replays_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_reconciler_mismatches(&self, count: u64) {
        self.inner
            .reconciler_mismatches_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn erased_skip_total(&self) -> u64 {
        self.inner
            .projector_erased_skip_total
            .load(Ordering::Relaxed)
    }

    pub fn dead_letter_total(&self) -> u64 {
        self.inner
            .projector_dead_letter_total
            .load(Ordering::Relaxed)
    }

    pub fn serialization_retries_total(&self) -> u64 {
        self.inner
            .projector_serialization_retries_total
            .load(Ordering::Relaxed)
    }

    pub fn render(&self) -> String {
        let mut output = String::new();
        macro_rules! counter {
            ($name:literal, $help:literal, $field:ident) => {
                let _ = writeln!(output, "# HELP {} {}", $name, $help);
                let _ = writeln!(output, "# TYPE {} counter", $name);
                let _ = writeln!(
                    output,
                    "{} {}",
                    $name,
                    self.inner.$field.load(Ordering::Relaxed)
                );
            };
        }
        macro_rules! gauge {
            ($name:literal, $help:literal, $field:ident) => {
                let _ = writeln!(output, "# HELP {} {}", $name, $help);
                let _ = writeln!(output, "# TYPE {} gauge", $name);
                let _ = writeln!(
                    output,
                    "{} {}",
                    $name,
                    self.inner.$field.load(Ordering::Relaxed)
                );
            };
        }
        counter!(
            "xfeat_leader_acquires_total",
            "Successful Control Plane leader lease acquisitions.",
            leader_acquires_total
        );
        counter!(
            "xfeat_leader_renews_total",
            "Successful Control Plane leader lease renewals.",
            leader_renews_total
        );
        gauge!(
            "xfeat_leader_is_leader",
            "1 when this replica currently holds a valid leader lease.",
            leader_is_leader
        );
        gauge!(
            "xfeat_leader_lease_epoch",
            "Last observed leader_leases epoch.",
            leader_lease_epoch
        );
        counter!(
            "xfeat_projector_events_applied_total",
            "Domain events applied to PostgreSQL projections.",
            projector_events_applied_total
        );
        counter!(
            "xfeat_projector_transactions_applied_total",
            "XTDB transactions applied to PostgreSQL projections.",
            projector_transactions_applied_total
        );
        counter!(
            "xfeat_projector_batches_applied_total",
            "Projector PG transactions committed.",
            projector_batches_applied_total
        );
        counter!(
            "xfeat_projector_erased_skip_total",
            "Projector events safely skipped because the entity was erased.",
            projector_erased_skip_total
        );
        counter!(
            "xfeat_projector_dead_letter_total",
            "Projector poison events quarantined in projector_dead_letter.",
            projector_dead_letter_total
        );
        counter!(
            "xfeat_projector_serialization_retries_total",
            "Projector whole-transaction retries on 40001/40P01.",
            projector_serialization_retries_total
        );
        counter!(
            "xfeat_projector_blocked_total",
            "Projector passes that found or recorded a blocked transaction.",
            projector_blocked_total
        );
        counter!(
            "xfeat_reconciler_passes_total",
            "Reconciler passes executed.",
            reconciler_passes_total
        );
        counter!(
            "xfeat_reconciler_dead_letter_replays_total",
            "Successful dead-letter replays driven by the Reconciler.",
            reconciler_dead_letter_replays_total
        );
        counter!(
            "xfeat_reconciler_mismatches_total",
            "Projection mismatches detected by the Reconciler.",
            reconciler_mismatches_total
        );
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_exposes_required_projector_metric_names() {
        let metrics = Metrics::new();
        metrics.add_erased_skip(2);
        metrics.set_leader_state(true, Some(4));
        let rendered = metrics.render();
        assert!(rendered.contains("xfeat_projector_erased_skip_total 2"));
        assert!(rendered.contains("xfeat_leader_is_leader 1"));
        assert!(rendered.contains("xfeat_leader_lease_epoch 4"));
        assert!(rendered.contains("# TYPE xfeat_projector_dead_letter_total counter"));
    }
}
