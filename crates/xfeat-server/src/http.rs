//! Minimal HTTP endpoints for `GET /readyz` and `GET /metrics`.
//!
//! The upstream API crate will replace this with the full axum router; this
//! base skeleton lets the load balancer and tests consume readiness and base
//! metrics without adding a new HTTP dependency to the workspace.

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::leader::LeaderLeaseController;
use crate::metrics::Metrics;

#[derive(Debug)]
pub enum HttpError {
    Io(std::io::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "control-plane HTTP error: {error}"),
        }
    }
}

impl Error for HttpError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

impl From<std::io::Error> for HttpError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct HttpServerHandle {
    address: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl HttpServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

pub async fn spawn_http_server(
    bind: &str,
    leader: Arc<LeaderLeaseController>,
    metrics: Arc<Metrics>,
) -> Result<HttpServerHandle, HttpError> {
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut shutdown_rx = shutdown_rx;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let leader = Arc::clone(&leader);
                            let metrics = Arc::clone(&metrics);
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, leader, metrics).await;
                            });
                        }
                        Err(_) => continue,
                    }
                }
            }
        }
    });
    Ok(HttpServerHandle {
        address,
        shutdown_tx,
        task,
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    leader: Arc<LeaderLeaseController>,
    metrics: Arc<Metrics>,
) -> Result<(), std::io::Error> {
    let mut buffer = [0_u8; 2048];
    let read = stream.read(&mut buffer).await?;
    if read == 0 {
        return Ok(());
    }
    let request = String::from_utf8_lossy(&buffer[..read]);
    let first_line = request.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or(target);

    let (status, reason, body) = if method != "GET" {
        (
            405,
            "Method Not Allowed",
            "method not allowed\n".to_string(),
        )
    } else {
        match path {
            "/readyz" => {
                if leader.is_leader() {
                    (200, "OK", "ready\n".to_string())
                } else {
                    (503, "Service Unavailable", "not leader\n".to_string())
                }
            }
            "/metrics" => (200, "OK", metrics.render()),
            _ => (404, "Not Found", "not found\n".to_string()),
        }
    };

    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}
