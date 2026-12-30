//! Minimal HTTP endpoints for `GET /readyz` and `GET /metrics`.
//!
//! The upstream API crate will replace this with the full axum router; this
//! base skeleton lets the load balancer and tests consume readiness and base
//! metrics without adding a new HTTP dependency to the workspace.

use std::borrow::Cow;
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
        // INTENTIONAL: the server task may already have stopped, so a failed
        // shutdown notification has no remaining receiver to act on it.
        let _ = self.shutdown_tx.send(true);
        // INTENTIONAL: a panicked server task is already gone and there is no
        // recovery action available while shutting down the handle.
        let _ = self.task.await;
    }
}

async fn serve(
    listener: TcpListener,
    leader: Arc<LeaderLeaseController>,
    metrics: Arc<Metrics>,
    shutdown_rx: watch::Receiver<bool>,
) {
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
                            // INTENTIONAL: the peer may disconnect mid-response; the
                            // connection is already closing, so per-request I/O errors
                            // need no further handling.
                            let _ = handle_connection(stream, leader, metrics).await;
                        });
                    }
                    // INTENTIONAL: accept failures are transient listener errors such
                    // as resource exhaustion; keep serving subsequent connections.
                    Err(_) => continue,
                }
            }
        }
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
    let task = tokio::spawn(serve(listener, leader, metrics, shutdown_rx));
    Ok(HttpServerHandle {
        address,
        shutdown_tx,
        task,
    })
}

fn parse_request_target(request: &str) -> (&str, &str) {
    let first_line = request.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or(target);
    (method, path)
}

struct HttpResponse<'a> {
    status: u16,
    reason: &'static str,
    body: Cow<'a, str>,
}

fn route_request(
    method: &str,
    path: &str,
    leader: &LeaderLeaseController,
    metrics: &Metrics,
) -> HttpResponse<'static> {
    route_request_for_leadership(method, path, leader.is_leader(), metrics)
}

fn route_request_for_leadership(
    method: &str,
    path: &str,
    is_leader: bool,
    metrics: &Metrics,
) -> HttpResponse<'static> {
    if method != "GET" {
        return HttpResponse {
            status: 405,
            reason: "Method Not Allowed",
            body: Cow::Borrowed("method not allowed\n"),
        };
    }
    match path {
        "/readyz" => {
            if is_leader {
                HttpResponse {
                    status: 200,
                    reason: "OK",
                    body: Cow::Borrowed("ready\n"),
                }
            } else {
                HttpResponse {
                    status: 503,
                    reason: "Service Unavailable",
                    body: Cow::Borrowed("not leader\n"),
                }
            }
        }
        "/metrics" => HttpResponse {
            status: 200,
            reason: "OK",
            body: Cow::Owned(metrics.render()),
        },
        _ => HttpResponse {
            status: 404,
            reason: "Not Found",
            body: Cow::Borrowed("not found\n"),
        },
    }
}

fn encode_response(response: &HttpResponse<'_>) -> String {
    format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n{}",
        response.status,
        response.reason,
        response.body.len(),
        response.body
    )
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
    let (method, path) = parse_request_target(&request);
    let response = encode_response(&route_request(method, path, &leader, &metrics));
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_leader_controller() -> LeaderLeaseController {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            panic!("test Tokio runtime must build");
        };
        runtime.block_on(async {
            let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/xfeat_test")
            else {
                panic!("lazy test pool configuration must parse");
            };
            LeaderLeaseController::new(pool, "test-replica", Arc::new(Metrics::new()))
        })
    }

    #[test]
    fn parse_request_target_strips_query_and_uses_target_path() {
        let request = "GET /metrics?tenant=ignored HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(parse_request_target(request), ("GET", "/metrics"));
    }

    #[test]
    fn parse_request_target_defaults_malformed_targets_to_empty_strings() {
        assert_eq!(parse_request_target(""), ("", ""));
        assert_eq!(parse_request_target("   \r\n"), ("", ""));
        assert_eq!(parse_request_target("GET"), ("GET", ""));
        assert_eq!(
            parse_request_target("GET   /readyz?x=1"),
            ("GET", "/readyz")
        );
    }

    #[test]
    fn route_request_rejects_non_get_methods_before_path_routing() {
        let leader = test_leader_controller();
        let metrics = Metrics::new();
        let response = route_request("POST", "/readyz", &leader, &metrics);
        assert_eq!(response.status, 405);
        assert_eq!(response.reason, "Method Not Allowed");
        assert_eq!(response.body, "method not allowed\n");
    }

    #[test]
    fn route_request_reports_not_leader_readiness_as_unavailable() {
        let leader = test_leader_controller();
        let metrics = Metrics::new();
        let response = route_request("GET", "/readyz", &leader, &metrics);
        assert_eq!(response.status, 503);
        assert_eq!(response.reason, "Service Unavailable");
        assert_eq!(response.body, "not leader\n");
    }

    #[test]
    fn route_request_reports_leader_readiness_as_ready() {
        let metrics = Metrics::new();
        let response = route_request_for_leadership("GET", "/readyz", true, &metrics);
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "OK");
        assert_eq!(response.body, "ready\n");
    }

    #[test]
    fn route_request_renders_metrics_for_get_metrics() {
        let leader = test_leader_controller();
        let metrics = Metrics::new();
        metrics.add_events_applied(3);
        let expected = metrics.render();
        let response = route_request("GET", "/metrics", &leader, &metrics);
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "OK");
        assert_eq!(response.body, expected);
    }

    #[test]
    fn route_request_returns_not_found_for_unknown_paths() {
        let leader = test_leader_controller();
        let metrics = Metrics::new();
        let response = route_request("GET", "/missing", &leader, &metrics);
        assert_eq!(response.status, 404);
        assert_eq!(response.reason, "Not Found");
        assert_eq!(response.body, "not found\n");
    }

    #[test]
    fn encode_response_matches_exact_http_bytes() {
        let response = HttpResponse {
            status: 503,
            reason: "Service Unavailable",
            body: Cow::Borrowed("not leader\n"),
        };
        let encoded = encode_response(&response);
        assert_eq!(
            encoded,
            "HTTP/1.1 503 Service Unavailable\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Length: 11\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n\
             \r\n\
             not leader\n"
        );
    }
}
