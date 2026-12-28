//! Leader-gated background loops: Projector, Reconciler, WormAuditExporter and
//! the `/readyz` + `/metrics` HTTP listener.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::http::{HttpError, HttpServerHandle, spawn_http_server};
use crate::leader::LeaderLeaseController;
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
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(fence) = leader_loop.fence() else {
                        tokio::select! {
                            changed = leader_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                        continue;
                    };
                    let _ = projector.process_cycle(&fence).await;
                    tokio::select! {
                        _ = projector.wakeup_notified() => {}
                        _ = tokio::time::sleep(poll_interval) => {}
                        changed = leader_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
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
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(fence) = leader_loop.fence() else {
                        tokio::select! {
                            changed = leader_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                        continue;
                    };
                    let _ = reconciler.reconcile_once(&fence).await;
                    let run_daily =
                        last_daily.is_none_or(|previous| previous.elapsed() >= daily_interval);
                    if run_daily {
                        let _ = reconciler.run_daily_pass().await;
                        last_daily = Some(Instant::now());
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {}
                        changed = leader_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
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
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(fence) = leader_loop.fence() else {
                        tokio::select! {
                            changed = leader_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                        continue;
                    };
                    let _ = reaper.reap_once(&fence).await;
                    tokio::select! {
                        _ = tokio::time::sleep(LEASE_REAPER_INTERVAL) => {}
                        changed = leader_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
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
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {}
                        changed = leader_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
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
