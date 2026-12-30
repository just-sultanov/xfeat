//! Leader-gated background loops: Projector, Reconciler, WormAuditExporter and
//! the `/readyz` + `/metrics` HTTP listener.

use std::error::Error;
use std::fmt;
use std::future::{Future, pending};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::http::{HttpError, HttpServerHandle, spawn_http_server};
use crate::leader::{LeaderFence, LeaderLease, LeaderLeaseController};
use crate::metrics::Metrics;
use crate::projector::Projector;
use crate::reaper::{LEASE_REAPER_INTERVAL, LeaseReaper};
use crate::reconciler::Reconciler;
use crate::worm_audit::WormAuditExporter;

#[derive(Debug)]
pub enum BackgroundError {
    Http(HttpError),
}

impl fmt::Display for BackgroundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(formatter, "background loop HTTP error: {error}"),
        }
    }
}

impl Error for BackgroundError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Http(error) => Some(error),
        }
    }
}

impl From<HttpError> for BackgroundError {
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

/// Runtime wiring for the processes that run only under an active leader
/// lease (plus `/readyz`, which is always served and reflects leadership).
pub struct BackgroundRuntime {
    pub leader: Arc<LeaderLeaseController>,
    pub projector: Arc<Projector>,
    pub reconciler: Arc<Reconciler>,
    pub worm_exporter: Option<Arc<WormAuditExporter>>,
    pub metrics: Arc<Metrics>,
    pub http_bind: Option<String>,
}

pub struct BackgroundRuntimeHandle {
    leader: Arc<LeaderLeaseController>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    http: Option<HttpServerHandle>,
}

impl BackgroundRuntimeHandle {
    pub fn leader(&self) -> &Arc<LeaderLeaseController> {
        &self.leader
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(http) = self.http {
            http.shutdown().await;
        }
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

async fn wait_for_state_change(
    leader_rx: &mut watch::Receiver<Option<LeaderLease>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        changed = leader_rx.changed() => changed.is_err(),
        changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
    }
}

async fn wait_for_leader_fence(
    leader: &LeaderLeaseController,
    leader_rx: &mut watch::Receiver<Option<LeaderLease>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<LeaderFence> {
    loop {
        if *shutdown_rx.borrow() {
            return None;
        }
        if let Some(fence) = leader.fence() {
            return Some(fence);
        }
        if wait_for_state_change(leader_rx, shutdown_rx).await {
            return None;
        }
    }
}

async fn wait_for_next_pass<W: Future<Output = ()>>(
    leader_rx: &mut watch::Receiver<Option<LeaderLease>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    interval: Duration,
    wakeup_future: W,
) -> bool {
    tokio::select! {
        _ = wakeup_future => false,
        _ = tokio::time::sleep(interval) => false,
        changed = leader_rx.changed() => changed.is_err(),
        changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
    }
}

impl BackgroundRuntime {
    pub async fn start(self) -> Result<BackgroundRuntimeHandle, BackgroundError> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::clone(&self.metrics);
        let leader = self.leader;
        let projector = self.projector;
        let reconciler = self.reconciler;
        let worm_exporter = self.worm_exporter;

        let leader_task = {
            let leader_clone = Arc::clone(&leader);
            let rx = shutdown_rx.clone();
            tokio::spawn(async move {
                leader_clone.run(rx).await;
            })
        };

        let projector_task = {
            let projector = Arc::clone(&projector);
            let leader_loop = Arc::clone(&leader);
            let mut shutdown_rx = shutdown_rx.clone();
            let mut leader_rx = leader.subscribe();
            tokio::spawn(async move {
                let poll_interval = projector.config().poll_interval;
                loop {
                    let Some(fence) =
                        wait_for_leader_fence(&leader_loop, &mut leader_rx, &mut shutdown_rx).await
                    else {
                        break;
                    };
                    let _ = projector.process_cycle(&fence).await;
                    if wait_for_next_pass(
                        &mut leader_rx,
                        &mut shutdown_rx,
                        poll_interval,
                        projector.wakeup_notified(),
                    )
                    .await
                    {
                        break;
                    }
                }
            })
        };

        let reconciler_task = {
            let reconciler = Arc::clone(&reconciler);
            let leader_loop = Arc::clone(&leader);
            let mut shutdown_rx = shutdown_rx.clone();
            let mut leader_rx = leader.subscribe();
            tokio::spawn(async move {
                let interval = reconciler.config().interval;
                let daily_interval = reconciler.config().daily_interval;
                let mut last_daily: Option<Instant> = None;
                loop {
                    let Some(fence) =
                        wait_for_leader_fence(&leader_loop, &mut leader_rx, &mut shutdown_rx).await
                    else {
                        break;
                    };
                    let _ = reconciler.reconcile_once(&fence).await;
                    let run_daily =
                        last_daily.is_none_or(|previous| previous.elapsed() >= daily_interval);
                    if run_daily {
                        let _ = reconciler.run_daily_pass().await;
                        last_daily = Some(Instant::now());
                    }
                    if wait_for_next_pass(
                        &mut leader_rx,
                        &mut shutdown_rx,
                        interval,
                        pending::<()>(),
                    )
                    .await
                    {
                        break;
                    }
                }
            })
        };

        let reaper = Arc::new(LeaseReaper::new(
            projector.router(),
            projector.projector_pg(),
            projector.signer(),
            Arc::clone(&metrics),
        ));
        let reaper_task = {
            let reaper = Arc::clone(&reaper);
            let leader_loop = Arc::clone(&leader);
            let mut shutdown_rx = shutdown_rx.clone();
            let mut leader_rx = leader.subscribe();
            tokio::spawn(async move {
                loop {
                    let Some(fence) =
                        wait_for_leader_fence(&leader_loop, &mut leader_rx, &mut shutdown_rx).await
                    else {
                        break;
                    };
                    let _ = reaper.reap_once(&fence).await;
                    if wait_for_next_pass(
                        &mut leader_rx,
                        &mut shutdown_rx,
                        LEASE_REAPER_INTERVAL,
                        pending::<()>(),
                    )
                    .await
                    {
                        break;
                    }
                }
            })
        };

        let worm_task = worm_exporter.map(|exporter| {
            let leader_loop = Arc::clone(&leader);
            let mut shutdown_rx = shutdown_rx.clone();
            let mut leader_rx = leader.subscribe();
            tokio::spawn(async move {
                let interval = exporter.export_interval();
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if leader_loop.fence().is_some() {
                        let _ = exporter.run_pass().await;
                    }
                    if wait_for_next_pass(
                        &mut leader_rx,
                        &mut shutdown_rx,
                        interval,
                        pending::<()>(),
                    )
                    .await
                    {
                        break;
                    }
                }
            })
        });

        let http = match &self.http_bind {
            Some(bind) => Some(spawn_http_server(bind, Arc::clone(&leader), metrics).await?),
            None => None,
        };

        let mut tasks = vec![leader_task, projector_task, reconciler_task, reaper_task];
        if let Some(task) = worm_task {
            tasks.push(task);
        }
        Ok(BackgroundRuntimeHandle {
            leader,
            shutdown_tx,
            tasks,
            http,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_leader_controller() -> LeaderLeaseController {
        let Ok(pool) =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/xfeat_test")
        else {
            panic!("lazy test pool configuration must parse");
        };
        LeaderLeaseController::new(pool, "test-replica", Arc::new(Metrics::new()))
    }

    #[tokio::test]
    async fn wait_for_state_change_stops_on_shutdown_true_or_close() {
        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = shutdown_tx.send(true);
        assert!(wait_for_state_change(&mut leader_rx, &mut shutdown_rx).await);

        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        assert!(wait_for_state_change(&mut leader_rx, &mut shutdown_rx).await);
    }

    #[tokio::test]
    async fn wait_for_state_change_continues_on_leader_or_false_shutdown_change() {
        let (leader_tx, mut leader_rx) = watch::channel(None);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = leader_tx.send(None);
        assert!(!wait_for_state_change(&mut leader_rx, &mut shutdown_rx).await);

        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = shutdown_tx.send(false);
        assert!(!wait_for_state_change(&mut leader_rx, &mut shutdown_rx).await);
    }

    #[tokio::test]
    async fn wait_for_leader_fence_returns_none_when_shutdown_already_true() {
        let leader = test_leader_controller();
        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = shutdown_tx.send(true);
        assert!(
            wait_for_leader_fence(&leader, &mut leader_rx, &mut shutdown_rx)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn wait_for_leader_fence_returns_none_when_shutdown_sender_closes() {
        let leader = test_leader_controller();
        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        assert!(
            wait_for_leader_fence(&leader, &mut leader_rx, &mut shutdown_rx)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn wait_for_leader_fence_keeps_waiting_until_later_shutdown() {
        let leader = test_leader_controller();
        let (leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let shutdown_signal = tokio::spawn(async move {
            tokio::task::yield_now().await;
            let _ = leader_tx.send(None);
            tokio::task::yield_now().await;
            let _ = shutdown_tx.send(true);
        });
        assert!(
            wait_for_leader_fence(&leader, &mut leader_rx, &mut shutdown_rx)
                .await
                .is_none()
        );
        let _ = shutdown_signal.await;
    }

    #[tokio::test]
    async fn wait_for_next_pass_continues_on_wakeup_or_interval() {
        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        assert!(
            !wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_secs(60),
                std::future::ready(()),
            )
            .await
        );

        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        assert!(
            !wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_millis(10),
                pending::<()>(),
            )
            .await
        );
    }

    #[tokio::test]
    async fn wait_for_next_pass_continues_on_routine_leader_change() {
        let (leader_tx, mut leader_rx) = watch::channel(None);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = leader_tx.send(None);
        assert!(
            !wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_millis(10),
                pending::<()>(),
            )
            .await
        );
    }

    #[tokio::test]
    async fn wait_for_next_pass_stops_on_shutdown_true_close_or_leader_close() {
        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _ = shutdown_tx.send(true);
        assert!(
            wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_secs(60),
                pending::<()>(),
            )
            .await
        );

        let (_leader_tx, mut leader_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        assert!(
            wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_secs(60),
                pending::<()>(),
            )
            .await
        );

        let (leader_tx, mut leader_rx) = watch::channel(None);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(leader_tx);
        assert!(
            wait_for_next_pass(
                &mut leader_rx,
                &mut shutdown_rx,
                Duration::from_secs(60),
                pending::<()>(),
            )
            .await
        );
    }
}
