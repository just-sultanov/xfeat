//! Base low-cardinality metrics exposed on `GET /metrics`.
//!
//! The exposition format is Prometheus text. Labels are intentionally avoided
//! for tenant identifiers: signer/tenant UUIDs are potentially pseudonymous
//! personal data and must not be exported as metric labels.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug, Default)]
struct AtomicCounter(AtomicU64);

impl AtomicCounter {
    fn add(&self, count: u64) {
        self.0.fetch_add(count, Ordering::Relaxed);
    }

    fn inc(&self) {
        self.add(1);
    }

    fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct AtomicGauge(AtomicU64);

impl AtomicGauge {
    fn set_bool(&self, value: bool) {
        self.0.store(u64::from(value), Ordering::Relaxed);
    }

    fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct AtomicSignedGauge(AtomicI64);

impl AtomicSignedGauge {
    fn set(&self, value: i64) {
        self.0.store(value, Ordering::Relaxed);
    }

    fn load(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    leader_acquires_total: AtomicCounter,
    leader_renews_total: AtomicCounter,
    leader_is_leader: AtomicGauge,
    leader_lease_epoch: AtomicSignedGauge,
    projector_events_applied_total: AtomicCounter,
    projector_transactions_applied_total: AtomicCounter,
    projector_batches_applied_total: AtomicCounter,
    projector_erased_skip_total: AtomicCounter,
    projector_dead_letter_total: AtomicCounter,
    projector_serialization_retries_total: AtomicCounter,
    projector_blocked_total: AtomicCounter,
    reconciler_passes_total: AtomicCounter,
    reconciler_dead_letter_replays_total: AtomicCounter,
    reconciler_mismatches_total: AtomicCounter,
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
        self.inner.leader_acquires_total.inc();
    }

    pub fn inc_leader_renew(&self) {
        self.inner.leader_renews_total.inc();
    }

    pub fn set_leader_state(&self, is_leader: bool, epoch: Option<i64>) {
        self.inner.leader_is_leader.set_bool(is_leader);
        if let Some(epoch) = epoch {
            self.inner.leader_lease_epoch.set(epoch);
        }
    }

    pub fn add_events_applied(&self, count: u64) {
        self.inner.projector_events_applied_total.add(count);
    }

    pub fn add_transactions_applied(&self, count: u64) {
        self.inner.projector_transactions_applied_total.add(count);
    }

    pub fn inc_batches_applied(&self) {
        self.inner.projector_batches_applied_total.inc();
    }

    pub fn add_erased_skip(&self, count: u64) {
        self.inner.projector_erased_skip_total.add(count);
    }

    pub fn add_dead_letter(&self, count: u64) {
        self.inner.projector_dead_letter_total.add(count);
    }

    pub fn inc_serialization_retry(&self) {
        self.inner.projector_serialization_retries_total.inc();
    }

    pub fn inc_blocked(&self) {
        self.inner.projector_blocked_total.inc();
    }

    pub fn inc_reconciler_pass(&self) {
        self.inner.reconciler_passes_total.inc();
    }

    pub fn inc_reconciler_replay(&self) {
        self.inner.reconciler_dead_letter_replays_total.inc();
    }

    pub fn add_reconciler_mismatches(&self, count: u64) {
        self.inner.reconciler_mismatches_total.add(count);
    }

    pub fn erased_skip_total(&self) -> u64 {
        self.inner.projector_erased_skip_total.load()
    }

    pub fn dead_letter_total(&self) -> u64 {
        self.inner.projector_dead_letter_total.load()
    }

    pub fn serialization_retries_total(&self) -> u64 {
        self.inner.projector_serialization_retries_total.load()
    }

    pub fn render(&self) -> String {
        let mut output = String::new();
        write_sample(
            &mut output,
            "xfeat_leader_acquires_total",
            "Successful Control Plane leader lease acquisitions.",
            SampleKind::Counter,
            self.inner.leader_acquires_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_leader_renews_total",
            "Successful Control Plane leader lease renewals.",
            SampleKind::Counter,
            self.inner.leader_renews_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_leader_is_leader",
            "1 when this replica currently holds a valid leader lease.",
            SampleKind::Gauge,
            self.inner.leader_is_leader.load(),
        );
        write_sample(
            &mut output,
            "xfeat_leader_lease_epoch",
            "Last observed leader_leases epoch.",
            SampleKind::Gauge,
            self.inner.leader_lease_epoch.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_events_applied_total",
            "Domain events applied to PostgreSQL projections.",
            SampleKind::Counter,
            self.inner.projector_events_applied_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_transactions_applied_total",
            "XTDB transactions applied to PostgreSQL projections.",
            SampleKind::Counter,
            self.inner.projector_transactions_applied_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_batches_applied_total",
            "Projector PG transactions committed.",
            SampleKind::Counter,
            self.inner.projector_batches_applied_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_erased_skip_total",
            "Projector events safely skipped because the entity was erased.",
            SampleKind::Counter,
            self.inner.projector_erased_skip_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_dead_letter_total",
            "Projector poison events quarantined in projector_dead_letter.",
            SampleKind::Counter,
            self.inner.projector_dead_letter_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_serialization_retries_total",
            "Projector whole-transaction retries on 40001/40P01.",
            SampleKind::Counter,
            self.inner.projector_serialization_retries_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_projector_blocked_total",
            "Projector passes that found or recorded a blocked transaction.",
            SampleKind::Counter,
            self.inner.projector_blocked_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_reconciler_passes_total",
            "Reconciler passes executed.",
            SampleKind::Counter,
            self.inner.reconciler_passes_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_reconciler_dead_letter_replays_total",
            "Successful dead-letter replays driven by the Reconciler.",
            SampleKind::Counter,
            self.inner.reconciler_dead_letter_replays_total.load(),
        );
        write_sample(
            &mut output,
            "xfeat_reconciler_mismatches_total",
            "Projection mismatches detected by the Reconciler.",
            SampleKind::Counter,
            self.inner.reconciler_mismatches_total.load(),
        );
        output
    }
}

enum SampleKind {
    Counter,
    Gauge,
}

impl SampleKind {
    fn label(&self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

fn write_sample(
    output: &mut String,
    name: &str,
    help: &str,
    kind: SampleKind,
    value: impl std::fmt::Display,
) {
    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} {}", kind.label());
    let _ = writeln!(output, "{name} {value}");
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

    #[test]
    fn render_matches_exact_fresh_metrics_sequence() {
        let metrics = Metrics::new();
        let expected = concat!(
            "# HELP xfeat_leader_acquires_total Successful Control Plane leader lease acquisitions.\n",
            "# TYPE xfeat_leader_acquires_total counter\n",
            "xfeat_leader_acquires_total 0\n",
            "# HELP xfeat_leader_renews_total Successful Control Plane leader lease renewals.\n",
            "# TYPE xfeat_leader_renews_total counter\n",
            "xfeat_leader_renews_total 0\n",
            "# HELP xfeat_leader_is_leader 1 when this replica currently holds a valid leader lease.\n",
            "# TYPE xfeat_leader_is_leader gauge\n",
            "xfeat_leader_is_leader 0\n",
            "# HELP xfeat_leader_lease_epoch Last observed leader_leases epoch.\n",
            "# TYPE xfeat_leader_lease_epoch gauge\n",
            "xfeat_leader_lease_epoch 0\n",
            "# HELP xfeat_projector_events_applied_total Domain events applied to PostgreSQL projections.\n",
            "# TYPE xfeat_projector_events_applied_total counter\n",
            "xfeat_projector_events_applied_total 0\n",
            "# HELP xfeat_projector_transactions_applied_total XTDB transactions applied to PostgreSQL projections.\n",
            "# TYPE xfeat_projector_transactions_applied_total counter\n",
            "xfeat_projector_transactions_applied_total 0\n",
            "# HELP xfeat_projector_batches_applied_total Projector PG transactions committed.\n",
            "# TYPE xfeat_projector_batches_applied_total counter\n",
            "xfeat_projector_batches_applied_total 0\n",
            "# HELP xfeat_projector_erased_skip_total Projector events safely skipped because the entity was erased.\n",
            "# TYPE xfeat_projector_erased_skip_total counter\n",
            "xfeat_projector_erased_skip_total 0\n",
            "# HELP xfeat_projector_dead_letter_total Projector poison events quarantined in projector_dead_letter.\n",
            "# TYPE xfeat_projector_dead_letter_total counter\n",
            "xfeat_projector_dead_letter_total 0\n",
            "# HELP xfeat_projector_serialization_retries_total Projector whole-transaction retries on 40001/40P01.\n",
            "# TYPE xfeat_projector_serialization_retries_total counter\n",
            "xfeat_projector_serialization_retries_total 0\n",
            "# HELP xfeat_projector_blocked_total Projector passes that found or recorded a blocked transaction.\n",
            "# TYPE xfeat_projector_blocked_total counter\n",
            "xfeat_projector_blocked_total 0\n",
            "# HELP xfeat_reconciler_passes_total Reconciler passes executed.\n",
            "# TYPE xfeat_reconciler_passes_total counter\n",
            "xfeat_reconciler_passes_total 0\n",
            "# HELP xfeat_reconciler_dead_letter_replays_total Successful dead-letter replays driven by the Reconciler.\n",
            "# TYPE xfeat_reconciler_dead_letter_replays_total counter\n",
            "xfeat_reconciler_dead_letter_replays_total 0\n",
            "# HELP xfeat_reconciler_mismatches_total Projection mismatches detected by the Reconciler.\n",
            "# TYPE xfeat_reconciler_mismatches_total counter\n",
            "xfeat_reconciler_mismatches_total 0\n",
        );
        assert_eq!(metrics.render(), expected);
    }

    #[test]
    fn counter_and_gauge_wrappers_accumulate_and_store() {
        let counter = AtomicCounter::default();
        counter.add(2);
        counter.inc();
        assert_eq!(counter.load(), 3);

        let gauge = AtomicGauge::default();
        gauge.set_bool(true);
        assert_eq!(gauge.load(), 1);
        gauge.set_bool(false);
        assert_eq!(gauge.load(), 0);

        let signed_gauge = AtomicSignedGauge::default();
        signed_gauge.set(-7);
        assert_eq!(signed_gauge.load(), -7);
    }

    #[test]
    fn set_leader_state_preserves_epoch_when_epoch_is_none() {
        let metrics = Metrics::new();
        metrics.set_leader_state(true, Some(9));
        metrics.set_leader_state(false, None);
        let rendered = metrics.render();
        assert!(rendered.contains("xfeat_leader_is_leader 0\n"));
        assert!(rendered.contains("xfeat_leader_lease_epoch 9\n"));
        metrics.set_leader_state(true, Some(12));
        let rendered = metrics.render();
        assert!(rendered.contains("xfeat_leader_is_leader 1\n"));
        assert!(rendered.contains("xfeat_leader_lease_epoch 12\n"));
    }

    #[test]
    fn render_formats_negative_leader_lease_epoch() {
        let metrics = Metrics::new();
        metrics.set_leader_state(true, Some(-3));
        let rendered = metrics.render();
        assert!(rendered.contains("xfeat_leader_lease_epoch -3\n"));
    }
}
