//! gRPC `WorkerService` implementation, unified mTLS node interceptor and
//! server lifecycle (`XF-22`).

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::Row as _;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tonic::codegen::http::{
    HeaderValue, Request as HttpRequest, Response as HttpResponse, StatusCode,
};
use tonic::codegen::tokio_stream::Stream;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tower::{Layer, Service};
use uuid::Uuid;
use xfeat_core::egress::allowed_hosts_allows;
use xfeat_core::leases::{CLAIM_TTL_SECONDS, RUN_LEASE_TTL_SECONDS};
use xfeat_core::{
    AgentRuntimeKind, IsolationTier, OrganizationId, OrganizationMemberId, RunId, RunStatus,
    SandboxAttestationStatus, SandboxPolicy, SandboxRuntime, WorkerNodeScope,
};
use xfeat_pg::{TenantPrincipal, TenantTx};
use xfeat_proto::worker_v1::{
    self, ClaimRunRequest, ClaimRunResponse, ClaimedRun, CommitUsageRequest, CommitUsageResponse,
    EnrollNodeRequest, EnrollNodeResponse, ExtendLeaseRequest, ExtendLeaseResponse,
    HeartbeatNodeRequest, HeartbeatNodeResponse, PrepareRunContextRequest,
    PrepareRunContextResponse, RegisterWorkspaceBaseBundleRequest,
    RegisterWorkspaceBaseBundleResponse, RenewNodeCertRequest, RenewNodeCertResponse,
    ReportRunTransitionRequest, ReportRunTransitionResponse, RunInputManifest, StreamRunIoRequest,
    StreamRunIoResponse,
    worker_service_server::{WorkerService, WorkerServiceServer},
};
use xfeat_secrets::{EncryptedSecret, SecretAad, SecretBackend, key_version_from_i32};
use xfeat_store::{BlobStoreContext, S3BlobStore, organization_blob_key};
use xfeat_xtdb::{
    AuditEventInput, DomainEventInput, RunTransitionRequest, XtdbClient, XtdbError,
    execute_domain_operation, format_xtdb_timestamp, record_run_transition, sql_literal,
    uuid_literal as uuid_sql_literal,
};
use zeroize::Zeroizing;

use super::ca::{
    IssuedServerCertificate, NodeCertAuthority, certificate_is_current, parse_node_certificate,
};
use crate::domain::http::secret_proxy_validation::{
    binding_mode_proto, parse_internal_egress_allowlist_policy_value,
};
use crate::iam::IamService;
use crate::run_jwt::{RunScopedJwtClaims, RunScopedJwtKeyRing, intersect_permissions};
use crate::xtdb_placement::XtdbPlacementError;

const DEFAULT_RUN_TIMEOUT_SECONDS: u64 = 1800;
const DEFAULT_ENROLL_LIMIT: usize = 10;
const DEFAULT_ENROLL_WINDOW_SECONDS: u64 = 60;
const WORKER_NODE_ACTOR: &str = "worker_node";
const GRPC_CLIENT_IP_HMAC: &str = "grpc-worker-node";

const FULL_RUN_SCOPES: [&str; 10] = [
    "memory.search",
    "memory.propose",
    "task.create_subtask",
    "task.delegate_to_team_agent",
    "agent.catalog_search",
    "ui.render_surface",
    "repository.catalog_search",
    "repository.request_access",
    "repository.read_file",
    "repository.grep",
];

const READ_ONLY_RUN_SCOPES: [&str; 5] = [
    "memory.search",
    "agent.catalog_search",
    "repository.catalog_search",
    "repository.read_file",
    "repository.grep",
];

#[derive(Clone)]
pub struct NodeIdentity {
    pub organization_id: Uuid,
    pub node_id: Uuid,
    pub scope: String,
    pub project_id: Option<Uuid>,
    pub owner_user_id: Option<Uuid>,
    pub attestation_status: String,
    pub cert_fingerprint: String,
    pub cert_expires_at: DateTime<Utc>,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NodeIdentity")
            .field("organization_id", &self.organization_id)
            .field("node_id", &self.node_id)
            .field("scope", &self.scope)
            .field("project_id", &self.project_id)
            .field("owner_user_id", &self.owner_user_id)
            .field("attestation_status", &self.attestation_status)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .field("cert_expires_at", &self.cert_expires_at)
            .finish()
    }
}

/// In-memory IP rate limiter for `EnrollNode` (single UNAUTHENTICATED error).
pub struct EnrollRateLimiter {
    max_attempts: usize,
    window: Duration,
    attempts: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl fmt::Debug for EnrollRateLimiter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnrollRateLimiter")
            .field("max_attempts", &self.max_attempts)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl Default for EnrollRateLimiter {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_ENROLL_LIMIT,
            window: Duration::from_secs(DEFAULT_ENROLL_WINDOW_SECONDS),
            attempts: Mutex::new(HashMap::new()),
        }
    }
}

impl EnrollRateLimiter {
    pub fn with_limits(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.attempts.lock() else {
            return false;
        };
        let entries = guard.entry(ip).or_default();
        entries.retain(|instant| now.duration_since(*instant) <= self.window);
        if entries.len() >= self.max_attempts {
            return false;
        }
        entries.push(now);
        true
    }
}

#[derive(Clone, Debug)]
pub struct ArtifactUploadRecord {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub upload_id: String,
    pub artifact_kind: String,
    pub content_length: u64,
    pub expected_sha256: String,
    pub staging_object_key: String,
    pub issued_at: DateTime<Utc>,
    pub buffer: Vec<u8>,
}

#[derive(Clone)]
pub struct WorkerGrpcService {
    pub iam: IamService,
    pub ca: NodeCertAuthority,
    pub jwt_keyring: Arc<RunScopedJwtKeyRing>,
    pub blob_store: Option<Arc<S3BlobStore>>,
    pub enroll_limiter: Arc<EnrollRateLimiter>,
    pub artifact_uploads: Arc<Mutex<HashMap<(Uuid, String), ArtifactUploadRecord>>>,
    pub secret_backend: Option<Arc<dyn SecretBackend>>,
}

impl fmt::Debug for WorkerGrpcService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkerGrpcService")
            .field("ca", &self.ca)
            .field("jwt_keyring", &self.jwt_keyring)
            .field("blob_store", &self.blob_store)
            .field("enroll_limiter", &self.enroll_limiter)
            .field("secret_backend", &self.secret_backend)
            .finish_non_exhaustive()
    }
}

impl WorkerGrpcService {
    pub fn new(
        iam: IamService,
        ca: NodeCertAuthority,
        jwt_keyring: Arc<RunScopedJwtKeyRing>,
    ) -> Self {
        let secret_backend = iam.secret_backend.clone();
        Self {
            iam,
            ca,
            jwt_keyring,
            blob_store: None,
            enroll_limiter: Arc::new(EnrollRateLimiter::default()),
            artifact_uploads: Arc::new(Mutex::new(HashMap::new())),
            secret_backend,
        }
    }

    pub fn with_blob_store(mut self, blob_store: Arc<S3BlobStore>) -> Self {
        self.blob_store = Some(blob_store);
        self
    }

    pub fn with_secret_backend(mut self, backend: Arc<dyn SecretBackend>) -> Self {
        self.secret_backend = Some(backend);
        self
    }

    pub fn with_enroll_rate_limiter(mut self, limiter: Arc<EnrollRateLimiter>) -> Self {
        self.enroll_limiter = limiter;
        self
    }

    async fn begin_run_worker_tx(
        &self,
        organization_id: OrganizationId,
    ) -> Result<TenantTx, Status> {
        self.iam
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::RunWorker,
                &self.iam.signer,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))
    }
}

#[derive(Debug)]
pub enum WorkerGrpcServerError {
    Io(std::io::Error),
    Tonic(tonic::transport::Error),
    InvalidTls(String),
}

impl fmt::Display for WorkerGrpcServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "worker gRPC listener error: {error}"),
            Self::Tonic(error) => write!(formatter, "worker gRPC server error: {error}"),
            Self::InvalidTls(reason) => write!(formatter, "worker gRPC TLS error: {reason}"),
        }
    }
}

impl Error for WorkerGrpcServerError {}

impl From<std::io::Error> for WorkerGrpcServerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<tonic::transport::Error> for WorkerGrpcServerError {
    fn from(error: tonic::transport::Error) -> Self {
        Self::Tonic(error)
    }
}

pub struct WorkerGrpcServerHandle {
    address: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl WorkerGrpcServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns the mTLS `WorkerService` server with optional client certificates
/// (unauthenticated `EnrollNode` still connects over TLS and authenticates with
/// a one-time join token).
pub async fn spawn_worker_grpc_server(
    bind: &str,
    service: WorkerGrpcService,
    server_certificate: &IssuedServerCertificate,
) -> Result<WorkerGrpcServerHandle, WorkerGrpcServerError> {
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let identity = Identity::from_pem(
        server_certificate.certificate_pem.as_bytes(),
        server_certificate.private_key_pem.as_bytes(),
    );
    let ca = Certificate::from_pem(server_certificate.ca_certificate_pem.as_bytes());
    let tls = ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(ca)
        .client_auth_optional(true);
    let auth_layer = NodeAuthLayer {
        service: service.clone(),
    };
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let server = match Server::builder()
            .tls_config(tls)
            .map(|builder| builder.layer(auth_layer))
        {
            Ok(mut builder) => builder.add_service(WorkerServiceServer::new(service)),
            Err(_) => return,
        };
        let _ = server
            .serve_with_incoming_shutdown(incoming, async move {
                loop {
                    if shutdown_rx.changed().await.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            })
            .await;
    });
    Ok(WorkerGrpcServerHandle {
        address,
        shutdown_tx,
        task,
    })
}

#[derive(Clone)]
struct NodeAuthLayer {
    service: WorkerGrpcService,
}

impl<S> Layer<S> for NodeAuthLayer
where
    S: Service<
            HttpRequest<tonic::body::Body>,
            Response = HttpResponse<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Service = NodeAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        NodeAuthService {
            inner,
            service: self.service.clone(),
        }
    }
}

#[derive(Clone)]
struct NodeAuthService<S> {
    inner: S,
    service: WorkerGrpcService,
}

impl<S> Service<HttpRequest<tonic::body::Body>> for NodeAuthService<S>
where
    S: Service<
            HttpRequest<tonic::body::Body>,
            Response = HttpResponse<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse<tonic::body::Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: HttpRequest<tonic::body::Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        let service = self.service.clone();
        Box::pin(async move {
            let peer_cert = request
                .extensions()
                .get::<TlsConnectInfo<TcpConnectInfo>>()
                .and_then(|info| info.peer_certs())
                .and_then(|certs| certs.first().cloned());
            if let Some(der) = peer_cert {
                match authenticate_peer_certificate(&service, der.as_ref()).await {
                    Ok(identity) => {
                        request.extensions_mut().insert(identity);
                    }
                    Err(status) => {
                        return Ok(grpc_status_response(status));
                    }
                }
            }
            inner.call(request).await
        })
    }
}

fn percent_encode_grpc_message(message: &str) -> String {
    let mut output = String::new();
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn grpc_status_response(status: Status) -> HttpResponse<tonic::body::Body> {
    let mut builder = HttpResponse::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", status.code() as i32);
    if !status.message().is_empty()
        && let Ok(value) = HeaderValue::from_str(&percent_encode_grpc_message(status.message()))
    {
        builder = builder.header("grpc-message", value);
    }
    builder
        .body(tonic::body::Body::empty())
        .unwrap_or_else(|_| HttpResponse::new(tonic::body::Body::empty()))
}

type NodeJoinTokenRow = (
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

type NodeAuthRow = (
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    String,
    String,
    String,
);

async fn authenticate_peer_certificate(
    service: &WorkerGrpcService,
    der: &[u8],
) -> Result<NodeIdentity, Status> {
    let parsed = parse_node_certificate(der)
        .map_err(|_| Status::unauthenticated("invalid node certificate"))?;
    if !certificate_is_current(&parsed, Utc::now()) {
        return Err(Status::unauthenticated(
            "node certificate is expired or not yet valid",
        ));
    }
    let organization_id = OrganizationId::from_uuid(parsed.organization_id)
        .map_err(|_| Status::unauthenticated("invalid organization id in certificate"))?;
    let mut tx = service.begin_run_worker_tx(organization_id).await?;
    let row: Option<NodeAuthRow> = sqlx::query_as(
        "SELECT id, scope, project_id, owner_user_id, attestation_status, status, cert_fingerprint \
             FROM worker_nodes WHERE id = $1",
    )
    .bind(parsed.node_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| Status::unavailable(error.to_string()))?;
    let _ = tx.rollback().await;
    let Some((node_id, scope, project_id, owner_user_id, attestation_status, status, fingerprint)) =
        row
    else {
        return Err(Status::unauthenticated(
            "node certificate is not registered",
        ));
    };
    if status == "revoked" {
        return Err(Status::unauthenticated(
            "worker node certificate is revoked",
        ));
    }
    if fingerprint != parsed.fingerprint || scope != parsed.scope {
        return Err(Status::unauthenticated(
            "node certificate fingerprint no longer matches the registry",
        ));
    }
    Ok(NodeIdentity {
        organization_id: parsed.organization_id,
        node_id,
        scope,
        project_id,
        owner_user_id,
        attestation_status,
        cert_fingerprint: fingerprint,
        cert_expires_at: parsed.not_after,
    })
}

fn require_node<T>(request: &Request<T>) -> Result<NodeIdentity, Status> {
    request
        .extensions()
        .get::<NodeIdentity>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("node mTLS certificate is required"))
}

fn grpc_error_from_xtdb(error: XtdbError) -> Status {
    match error {
        XtdbError::AssertConflict(_) => Status::failed_precondition(error.to_string()),
        XtdbError::Validation(_) | XtdbError::DagCycle => {
            Status::invalid_argument(error.to_string())
        }
        _ => Status::unavailable(error.to_string()),
    }
}

fn proto_timestamp(value: DateTime<Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: value.timestamp(),
        nanos: value.timestamp_subsec_nanos() as i32,
    }
}

fn parse_xtdb_timestamp(text: &str) -> Result<DateTime<Utc>, Status> {
    let normalized = if let Some(position) = text.rfind('[') {
        &text[..position]
    } else {
        text
    };
    if let Ok(parsed) = DateTime::parse_from_rfc3339(normalized) {
        return Ok(parsed.with_timezone(&Utc));
    }
    let spaced = normalized.replace(' ', "T");
    DateTime::parse_from_rfc3339(&spaced)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| Status::internal(format!("invalid XTDB timestamp '{text}': {error}")))
}

fn scope_from_proto(value: i32) -> Result<WorkerNodeScope, Status> {
    worker_v1::WorkerNodeScope::try_from(value)
        .map_err(|_| Status::unauthenticated("invalid node enrollment request"))
        .and_then(|scope| match scope {
            worker_v1::WorkerNodeScope::Unspecified => {
                Err(Status::unauthenticated("invalid node enrollment request"))
            }
            worker_v1::WorkerNodeScope::SharedOrganization => {
                Ok(WorkerNodeScope::SharedOrganization)
            }
            worker_v1::WorkerNodeScope::ProjectDedicated => Ok(WorkerNodeScope::ProjectDedicated),
            worker_v1::WorkerNodeScope::PersonalLocal => Ok(WorkerNodeScope::PersonalLocal),
        })
}

fn sandbox_runtime_from_proto(value: i32) -> Result<SandboxRuntime, Status> {
    match worker_v1::SandboxRuntime::try_from(value)
        .map_err(|_| Status::unauthenticated("invalid node enrollment request"))?
    {
        worker_v1::SandboxRuntime::Unspecified => {
            Err(Status::unauthenticated("invalid node enrollment request"))
        }
        worker_v1::SandboxRuntime::Kata => Ok(SandboxRuntime::Kata),
        worker_v1::SandboxRuntime::Gvisor => Ok(SandboxRuntime::Gvisor),
        worker_v1::SandboxRuntime::Libkrun => Ok(SandboxRuntime::Libkrun),
        worker_v1::SandboxRuntime::DockerSandbox => Ok(SandboxRuntime::DockerSandbox),
        worker_v1::SandboxRuntime::PodmanMicrovm => Ok(SandboxRuntime::PodmanMicrovm),
        worker_v1::SandboxRuntime::WindowsWhp => Ok(SandboxRuntime::WindowsWhp),
    }
}

fn agent_runtime_from_proto(value: i32) -> Result<AgentRuntimeKind, Status> {
    match worker_v1::AgentRuntimeKind::try_from(value)
        .map_err(|_| Status::unauthenticated("invalid node enrollment request"))?
    {
        worker_v1::AgentRuntimeKind::Unspecified => {
            Err(Status::unauthenticated("invalid node enrollment request"))
        }
        worker_v1::AgentRuntimeKind::ClaudeCodeCli => Ok(AgentRuntimeKind::ClaudeCodeCli),
        worker_v1::AgentRuntimeKind::CodexCli => Ok(AgentRuntimeKind::CodexCli),
        worker_v1::AgentRuntimeKind::OpencodeCli => Ok(AgentRuntimeKind::OpenCodeCli),
        worker_v1::AgentRuntimeKind::PiCli => Ok(AgentRuntimeKind::PiCli),
        worker_v1::AgentRuntimeKind::AntigravityCli => Ok(AgentRuntimeKind::AntigravityCli),
        worker_v1::AgentRuntimeKind::AcpGeneric => Ok(AgentRuntimeKind::AcpGeneric),
        worker_v1::AgentRuntimeKind::MockDeterministic => Ok(AgentRuntimeKind::MockDeterministic),
    }
}

fn isolation_tier_from_str(value: &str) -> Result<worker_v1::IsolationTier, Status> {
    match IsolationTier::parse(value)
        .map_err(|_| Status::internal(format!("unknown isolation tier '{value}'")))?
    {
        IsolationTier::UserspaceKernel => Ok(worker_v1::IsolationTier::UserspaceKernel),
        IsolationTier::Microvm => Ok(worker_v1::IsolationTier::Microvm),
    }
}

fn sandbox_runtime_to_proto(value: &str) -> Result<worker_v1::SandboxRuntime, Status> {
    match SandboxRuntime::parse(value)
        .map_err(|_| Status::internal(format!("unknown sandbox runtime '{value}'")))?
    {
        SandboxRuntime::Kata => Ok(worker_v1::SandboxRuntime::Kata),
        SandboxRuntime::Gvisor => Ok(worker_v1::SandboxRuntime::Gvisor),
        SandboxRuntime::Libkrun => Ok(worker_v1::SandboxRuntime::Libkrun),
        SandboxRuntime::DockerSandbox => Ok(worker_v1::SandboxRuntime::DockerSandbox),
        SandboxRuntime::PodmanMicrovm => Ok(worker_v1::SandboxRuntime::PodmanMicrovm),
        SandboxRuntime::WindowsWhp => Ok(worker_v1::SandboxRuntime::WindowsWhp),
    }
}

fn agent_runtime_to_proto(value: &str) -> Result<worker_v1::AgentRuntimeKind, Status> {
    match AgentRuntimeKind::parse(value)
        .map_err(|_| Status::internal(format!("unknown agent runtime '{value}'")))?
    {
        AgentRuntimeKind::ClaudeCodeCli => Ok(worker_v1::AgentRuntimeKind::ClaudeCodeCli),
        AgentRuntimeKind::CodexCli => Ok(worker_v1::AgentRuntimeKind::CodexCli),
        AgentRuntimeKind::OpenCodeCli => Ok(worker_v1::AgentRuntimeKind::OpencodeCli),
        AgentRuntimeKind::PiCli => Ok(worker_v1::AgentRuntimeKind::PiCli),
        AgentRuntimeKind::AntigravityCli => Ok(worker_v1::AgentRuntimeKind::AntigravityCli),
        AgentRuntimeKind::AcpGeneric => Ok(worker_v1::AgentRuntimeKind::AcpGeneric),
        AgentRuntimeKind::MockDeterministic => Ok(worker_v1::AgentRuntimeKind::MockDeterministic),
    }
}

fn attestation_to_proto(value: &str) -> Result<worker_v1::SandboxAttestationStatus, Status> {
    match SandboxAttestationStatus::parse(value)
        .map_err(|_| Status::internal(format!("unknown attestation status '{value}'")))?
    {
        SandboxAttestationStatus::OperatorManaged => {
            Ok(worker_v1::SandboxAttestationStatus::OperatorManaged)
        }
        SandboxAttestationStatus::Attested => Ok(worker_v1::SandboxAttestationStatus::Attested),
        SandboxAttestationStatus::Unattested => Ok(worker_v1::SandboxAttestationStatus::Unattested),
    }
}

fn run_status_from_proto(value: i32, field: &str) -> Result<RunStatus, Status> {
    match worker_v1::RunStatus::try_from(value)
        .map_err(|_| Status::invalid_argument(format!("invalid {field}")))?
    {
        worker_v1::RunStatus::Unspecified => {
            Err(Status::invalid_argument(format!("{field} is required")))
        }
        worker_v1::RunStatus::Queued => Ok(RunStatus::Queued),
        worker_v1::RunStatus::Leased => Ok(RunStatus::Leased),
        worker_v1::RunStatus::Running => Ok(RunStatus::Running),
        worker_v1::RunStatus::WaitingHuman => Ok(RunStatus::WaitingHuman),
        worker_v1::RunStatus::Succeeded => Ok(RunStatus::Succeeded),
        worker_v1::RunStatus::Failed => Ok(RunStatus::Failed),
        worker_v1::RunStatus::Cancelled => Ok(RunStatus::Cancelled),
        worker_v1::RunStatus::TimedOut => Ok(RunStatus::TimedOut),
    }
}

fn run_status_to_proto(value: &str) -> Result<worker_v1::RunStatus, Status> {
    match RunStatus::parse(value)
        .map_err(|_| Status::internal(format!("unknown run status '{value}'")))?
    {
        RunStatus::Queued => Ok(worker_v1::RunStatus::Queued),
        RunStatus::Leased => Ok(worker_v1::RunStatus::Leased),
        RunStatus::Running => Ok(worker_v1::RunStatus::Running),
        RunStatus::WaitingHuman => Ok(worker_v1::RunStatus::WaitingHuman),
        RunStatus::Succeeded => Ok(worker_v1::RunStatus::Succeeded),
        RunStatus::Failed => Ok(worker_v1::RunStatus::Failed),
        RunStatus::Cancelled => Ok(worker_v1::RunStatus::Cancelled),
        RunStatus::TimedOut => Ok(worker_v1::RunStatus::TimedOut),
    }
}

fn map_xtdb_placement_error(error: XtdbPlacementError) -> Status {
    match error {
        XtdbPlacementError::RouterNotConfigured => {
            Status::unavailable("XTDB tenant router is not configured")
        }
        XtdbPlacementError::OrganizationNotFound => Status::not_found("organization not found"),
        XtdbPlacementError::Lookup(error) => Status::unavailable(error.to_string()),
        XtdbPlacementError::Register(error)
        | XtdbPlacementError::Retry(error)
        | XtdbPlacementError::Client(error) => grpc_error_from_xtdb(error),
    }
}

async fn xtdb_client_for(
    service: &WorkerGrpcService,
    organization_id: Uuid,
) -> Result<XtdbClient, Status> {
    crate::xtdb_placement::xtdb_client_for(
        service.iam.xtdb.as_deref(),
        service.iam.pools.admin(),
        organization_id,
    )
    .await
    .map_err(map_xtdb_placement_error)
}

#[derive(sqlx::FromRow)]
struct RunSecretRow {
    id: Uuid,
    project_id: Option<Uuid>,
    shareable_with_project_ids: Vec<Uuid>,
    delivery_mode: String,
    allowed_hosts: Vec<String>,
    dek_encrypted: Vec<u8>,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_version: i32,
}

impl fmt::Debug for RunSecretRow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunSecretRow")
            .field("id", &self.id)
            .field("project_id", &self.project_id)
            .field(
                "shareable_with_project_ids",
                &self.shareable_with_project_ids,
            )
            .field("delivery_mode", &self.delivery_mode)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("dek_encrypted", &"<redacted>")
            .field("ciphertext", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

struct StagedRunSecret {
    secret_id: Uuid,
    delivery_mode: worker_v1::SecretDeliveryMode,
    plaintext: Zeroizing<Vec<u8>>,
    allowed_hosts: Vec<String>,
    bindings: Vec<worker_v1::RunSecretBinding>,
    key_version: u32,
}

#[derive(Clone, Debug)]
struct AuthorizedRun {
    run_id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    agent_id: Uuid,
    triggered_by_organization_member_id: Uuid,
    status: String,
    fencing_token: i64,
    assigned_node_id: Option<Uuid>,
    selected_sandbox_runtime: Option<String>,
    context_manifest_id: Option<Uuid>,
    effective_node_selector: String,
    attempt: i32,
    resume_count: i32,
    max_attempts: i32,
}

async fn authorize_active_run(
    service: &WorkerGrpcService,
    node: &NodeIdentity,
    run_id: Uuid,
    fencing_token: u64,
) -> Result<AuthorizedRun, Status> {
    let client = xtdb_client_for(service, node.organization_id).await?;
    let rows = client
        .query(
            "SELECT CAST(project_id AS VARCHAR) AS project_id, \
             CAST(task_id AS VARCHAR) AS task_id, CAST(agent_id AS VARCHAR) AS agent_id, \
             CAST(triggered_by_organization_member_id AS VARCHAR) AS triggered_by_organization_member_id, \
             CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token, \
             CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
             CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
             CAST(context_manifest_id AS VARCHAR) AS context_manifest_id, \
             CAST(effective_node_selector AS VARCHAR) AS effective_node_selector \
             FROM runs WHERE _id = $1::UUID",
            &[&run_id.to_string()],
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
    let Some(row) = rows.first() else {
        return Err(Status::not_found("run not found"));
    };
    let text = |column: &str| -> Result<String, Status> {
        row.try_get::<_, String>(column)
            .map_err(|error| Status::internal(format!("reading XTDB column {column}: {error}")))
    };
    let optional_text = |column: &str| -> Result<Option<String>, Status> {
        row.try_get::<_, Option<String>>(column)
            .map_err(|error| Status::internal(format!("reading XTDB column {column}: {error}")))
    };
    let status = text("status")?;
    let authoritative_token: i64 = row
        .try_get("fencing_token")
        .map_err(|error| Status::internal(format!("reading fencing_token: {error}")))?;
    let presented = i64::try_from(fencing_token)
        .map_err(|_| Status::invalid_argument("fencing_token overflow"))?;
    if authoritative_token != presented {
        return Err(Status::failed_precondition(
            "stale fencing_token: does not match authoritative runs.fencing_token",
        ));
    }
    let organization_id = OrganizationId::from_uuid(node.organization_id)
        .map_err(|_| Status::internal("invalid node organization id"))?;
    let mut tx = service.begin_run_worker_tx(organization_id).await?;
    let lease: Option<(i32, i32, i32)> = sqlx::query_as(
        "SELECT q.attempt, q.resume_count, q.max_attempts \
         FROM run_leases lease \
         JOIN run_queue q ON q.organization_id = lease.organization_id AND q.run_id = lease.run_id \
         WHERE lease.organization_id = $1 AND lease.run_id = $2 AND lease.node_id = $3 \
           AND lease.lease_expires_at > now()",
    )
    .bind(node.organization_id)
    .bind(run_id)
    .bind(node.node_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| Status::unavailable(error.to_string()))?;
    let _ = tx.rollback().await;
    let Some((attempt, resume_count, max_attempts)) = lease else {
        return Err(Status::failed_precondition(
            "active run_leases row for this run/node is required",
        ));
    };
    Ok(AuthorizedRun {
        run_id,
        project_id: Uuid::parse_str(&text("project_id")?)
            .map_err(|_| Status::internal("invalid run project_id"))?,
        task_id: Uuid::parse_str(&text("task_id")?)
            .map_err(|_| Status::internal("invalid run task_id"))?,
        agent_id: Uuid::parse_str(&text("agent_id")?)
            .map_err(|_| Status::internal("invalid run agent_id"))?,
        triggered_by_organization_member_id: Uuid::parse_str(&text(
            "triggered_by_organization_member_id",
        )?)
        .map_err(|_| Status::internal("invalid triggered_by_organization_member_id"))?,
        status,
        fencing_token: authoritative_token,
        assigned_node_id: optional_text("assigned_node_id")?
            .map(|value| Uuid::parse_str(&value))
            .transpose()
            .map_err(|_| Status::internal("invalid assigned_node_id"))?,
        selected_sandbox_runtime: optional_text("selected_sandbox_runtime")?,
        context_manifest_id: optional_text("context_manifest_id")?
            .map(|value| Uuid::parse_str(&value))
            .transpose()
            .map_err(|_| Status::internal("invalid context_manifest_id"))?,
        effective_node_selector: optional_text("effective_node_selector")?
            .unwrap_or_else(|| "{}".to_string()),
        attempt,
        resume_count,
        max_attempts,
    })
}

fn protocol_error(message: impl Into<String>) -> Status {
    Status::invalid_argument(message)
}

fn node_organization_id(node: &NodeIdentity) -> Result<OrganizationId, Status> {
    OrganizationId::from_uuid(node.organization_id)
        .map_err(|_| Status::unauthenticated("invalid node organization id"))
}

fn parse_run_id(value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value).map_err(|_| protocol_error("run_id must be a UUID"))
}

fn parse_transition_id(value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value).map_err(|_| protocol_error("transition_id must be a UUID"))
}

fn fencing_token_from_i64(value: i64) -> Result<u64, Status> {
    u64::try_from(value).map_err(|_| Status::internal("negative fencing_token"))
}

async fn authorize_run_request(
    service: &WorkerGrpcService,
    node: &NodeIdentity,
    run_id: &str,
    fencing_token: u64,
) -> Result<(Uuid, AuthorizedRun), Status> {
    let run_id = parse_run_id(run_id)?;
    let active = authorize_active_run(service, node, run_id, fencing_token).await?;
    Ok((run_id, active))
}

fn row_value<T>(row: &tokio_postgres::Row, column: &str) -> Result<T, Status>
where
    T: for<'a> tokio_postgres::types::FromSql<'a>,
{
    row.try_get(column)
        .map_err(|error| Status::internal(error.to_string()))
}

fn optional_row_value<T>(row: &tokio_postgres::Row, column: &str) -> Result<Option<T>, Status>
where
    T: for<'a> tokio_postgres::types::FromSql<'a>,
{
    row.try_get::<_, Option<T>>(column)
        .map_err(|error| Status::internal(error.to_string()))
}

fn pg_row_value<T>(row: &sqlx::postgres::PgRow, column: &str) -> Result<T, Status>
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(column)
        .map_err(|error| Status::internal(error.to_string()))
}

struct ApplyPausePgTransaction<'a> {
    organization_id: Uuid,
    run_id: Uuid,
    queue_status: &'a str,
    new_fencing_token: i64,
    xtdb_tx_id: i64,
    resume_increment: i32,
    human_wait_timeout_sec: i64,
}

#[derive(Default)]
struct RunTimeoutContext {
    parent_policy_floor: Value,
    policy: Value,
}

// Worker-path decision (XF-26): this organization policy read stays on the
// admin pool keyed by the mTLS-bound node organization_id because the
// RunWorker tenant principal has no interactive user membership required by
// get_organization_summary(); secret rows and fetch checks use the signed
// run-worker tenant transaction (`begin_run_worker_tx`). Recorded in
// docs/architecture/security.md and impl-report-r3.md.
async fn load_organization_policy(
    service: &WorkerGrpcService,
    organization_id: Uuid,
) -> Result<RunTimeoutContext, Status> {
    let row: Option<(Value, Value)> =
        sqlx::query_as("SELECT parent_policy_floor, policy FROM organizations WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(service.iam.pools.admin())
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
    let Some((parent_policy_floor, policy)) = row else {
        return Err(Status::not_found("organization not found"));
    };
    Ok(RunTimeoutContext {
        parent_policy_floor,
        policy,
    })
}

fn parse_stored_policy_layer(value: &Value, field: &str) -> Result<SandboxPolicy, Status> {
    SandboxPolicy::from_json_value_structure(value.clone()).map_err(|error| {
        Status::invalid_argument(format!("invalid stored {field}: {}", error.message()))
    })
}

fn organization_policy_from_value(value: &Value) -> Result<SandboxPolicy, Status> {
    if !value.is_object() {
        return Err(Status::invalid_argument(
            "invalid stored organizations.policy: expected a JSON object",
        ));
    }
    match value.get("sandbox_policy") {
        None | Some(Value::Null) => Ok(SandboxPolicy::default()),
        Some(policy) => parse_stored_policy_layer(policy, "organizations.policy.sandbox_policy"),
    }
}

async fn load_policy_layers(
    service: &WorkerGrpcService,
    client: &XtdbClient,
    organization_id: Uuid,
    project_id: Uuid,
    agent_id: Uuid,
) -> Result<(Vec<SandboxPolicy>, Value, Value, Value), Status> {
    let organization = load_organization_policy(service, organization_id).await?;
    let parent_floor =
        parse_stored_policy_layer(&organization.parent_policy_floor, "parent_policy_floor")?;
    let organization_policy = organization_policy_from_value(&organization.policy)?;

    let project_rows = client
        .query(
            "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy, \
             CAST(require_attested_sandbox AS VARCHAR) AS require_attested_sandbox \
             FROM projects WHERE _id = $1::UUID",
            &[&project_id.to_string()],
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
    let project_row = project_rows
        .first()
        .ok_or_else(|| Status::not_found("project not found"))?;
    let project_policy_text: String = row_value(project_row, "sandbox_policy")?;
    let project_policy_document: Value = xfeat_core::parse_strict_json_value(&project_policy_text)
        .map_err(|error| {
            Status::internal(format!("invalid project policy JSON: {}", error.message()))
        })?;
    let mut project_policy =
        parse_stored_policy_layer(&project_policy_document, "project sandbox_policy")?;
    let project_required_attested: String = row_value(project_row, "require_attested_sandbox")?;
    if project_required_attested == "true" {
        project_policy.require_attested_sandbox = Some(true);
    }

    let agent_rows = client
        .query(
            "SELECT CAST(sandbox_policy AS VARCHAR) AS sandbox_policy, \
             CAST(profile_version AS BIGINT) AS profile_version, \
             CAST(agent_runtime_kind AS VARCHAR) AS agent_runtime_kind, \
             CAST(model_id AS VARCHAR) AS model_id, \
             CAST(sandbox_image AS VARCHAR) AS sandbox_image, \
             CAST(skill_references AS VARCHAR) AS skill_references, \
             CAST(skills_lock_sha256 AS VARCHAR) AS skills_lock_sha256, \
             CAST(default_repositories AS VARCHAR) AS default_repositories, \
             CAST(capabilities AS VARCHAR) AS capabilities, \
             CAST(system_prompt_sha256 AS VARCHAR) AS system_prompt_sha256 \
             FROM agents WHERE _id = $1::UUID",
            &[&agent_id.to_string()],
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
    let agent_row = agent_rows
        .first()
        .ok_or_else(|| Status::not_found("agent not found"))?;
    let agent_policy_text: String = row_value(agent_row, "sandbox_policy")?;
    let agent_policy_document: Value = xfeat_core::parse_strict_json_value(&agent_policy_text)
        .map_err(|error| {
            Status::internal(format!("invalid agent policy JSON: {}", error.message()))
        })?;
    let agent_policy = parse_stored_policy_layer(&agent_policy_document, "agent sandbox_policy")?;

    let agent_snapshot = json!({
        "agent_id": agent_id,
        "profile_version": agent_row.try_get::<_, i64>("profile_version").ok(),
        "agent_runtime_kind": agent_row.try_get::<_, Option<String>>("agent_runtime_kind").ok().flatten(),
        "model_id": agent_row.try_get::<_, Option<String>>("model_id").ok().flatten(),
        "sandbox_image": agent_row.try_get::<_, Option<String>>("sandbox_image").ok().flatten(),
        "skill_references": serde_json::from_str::<Value>(&agent_row.try_get::<_, String>("skill_references").unwrap_or_else(|_| "[]".to_string())).unwrap_or_else(|_| json!([])),
        "skills_lock_sha256": agent_row.try_get::<_, Option<String>>("skills_lock_sha256").ok().flatten(),
        "default_repositories": serde_json::from_str::<Value>(&agent_row.try_get::<_, String>("default_repositories").unwrap_or_else(|_| "[]".to_string())).unwrap_or_else(|_| json!([])),
        "capabilities": serde_json::from_str::<Value>(&agent_row.try_get::<_, String>("capabilities").unwrap_or_else(|_| "{}".to_string())).unwrap_or_else(|_| json!({})),
        "system_prompt_sha256": agent_row.try_get::<_, Option<String>>("system_prompt_sha256").ok().flatten(),
        "sandbox_policy": agent_policy_document,
    });
    Ok((
        vec![
            parent_floor,
            organization_policy,
            project_policy,
            agent_policy,
        ],
        agent_snapshot,
        project_policy_document,
        agent_policy_document,
    ))
}

fn effective_policy(layers: &[SandboxPolicy]) -> Result<SandboxPolicy, Status> {
    SandboxPolicy::merge_floor_layers(layers)
        .map_err(|error| Status::invalid_argument(error.message().to_string()))
}

fn run_timeout_from_policy(policy: &SandboxPolicy) -> u64 {
    policy
        .resources
        .as_ref()
        .and_then(|resources| resources.timeout_sec)
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_RUN_TIMEOUT_SECONDS)
}

async fn compute_run_jwt_inputs(
    service: &WorkerGrpcService,
    organization_id: Uuid,
    project_id: Uuid,
    agent_id: Uuid,
    triggered_by_organization_member_id: Uuid,
) -> Result<(u64, Vec<String>), Status> {
    let client = xtdb_client_for(service, organization_id).await?;
    let (layers, _agent_snapshot, _project_policy, _agent_policy) =
        load_policy_layers(service, &client, organization_id, project_id, agent_id).await?;
    let policy = effective_policy(&layers)?;
    let timeout_sec = run_timeout_from_policy(&policy);

    let organization_core_id = OrganizationId::from_uuid(organization_id)
        .map_err(|_| Status::internal("organization id is not UUIDv7"))?;
    let mut tx = service.begin_run_worker_tx(organization_core_id).await?;
    let row: Option<(String, Option<String>, Uuid)> = sqlx::query_as(
        "SELECT m.role, mp.project_role, p.user_id \
         FROM organization_user_profiles p \
         JOIN organization_memberships m \
           ON m.organization_id = p.organization_id AND m.user_id = p.user_id \
         LEFT JOIN organization_membership_projects mp \
           ON mp.organization_id = p.organization_id AND mp.user_id = p.user_id \
          AND mp.project_id = $3 \
         WHERE p.organization_id = $1 AND p.organization_member_id = $2 AND NOT p.is_erased",
    )
    .bind(organization_id)
    .bind(triggered_by_organization_member_id)
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| Status::unavailable(error.to_string()))?;
    let Some((organization_role, project_role, _user_id)) = row else {
        let _ = tx.rollback().await;
        return Err(Status::failed_precondition(
            "run triggerer has no active organization profile",
        ));
    };
    let user_scopes: Vec<String> = match (organization_role.as_str(), project_role.as_deref()) {
        ("organization_owner" | "organization_admin", _) => {
            FULL_RUN_SCOPES.iter().map(|s| (*s).to_string()).collect()
        }
        ("organization_member", Some("project_admin" | "project_member")) => {
            FULL_RUN_SCOPES.iter().map(|s| (*s).to_string()).collect()
        }
        _ => READ_ONLY_RUN_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let grant_rows: Vec<Vec<String>> = sqlx::query_scalar(
        "SELECT allowed_scopes FROM agent_grants \
         WHERE organization_id = $1 AND agent_id = $2 \
           AND revoked_at IS NULL \
           AND (expires_at IS NULL OR expires_at > now()) \
           AND $3::UUID = ANY(project_ids)",
    )
    .bind(organization_id)
    .bind(agent_id)
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|error| Status::unavailable(error.to_string()))?;
    let _ = tx.rollback().await;
    let allowed_scopes: Vec<String> = grant_rows.into_iter().flatten().collect();
    let permissions = intersect_permissions(&user_scopes, &allowed_scopes);
    Ok((timeout_sec, permissions))
}

fn build_run_scoped_jwt(
    service: &WorkerGrpcService,
    organization_id: Uuid,
    organization_member_id: Uuid,
    run_id: Uuid,
    fencing_token: i64,
    timeout_sec: u64,
    permissions: Vec<String>,
) -> Result<String, Status> {
    let organization_core_id = OrganizationId::from_uuid(organization_id)
        .map_err(|_| Status::internal("organization id is not UUIDv7"))?;
    let member_id = OrganizationMemberId::from_uuid(organization_member_id)
        .map_err(|_| Status::internal("organization_member_id is not UUIDv7"))?;
    let run_core_id =
        RunId::from_uuid(run_id).map_err(|_| Status::internal("run id is not UUIDv7"))?;
    let token = fencing_token_from_i64(fencing_token)?;
    let claims = RunScopedJwtClaims::new_bound(
        run_core_id,
        organization_core_id,
        member_id,
        token,
        permissions,
        Duration::from_secs(timeout_sec),
        Utc::now(),
    )
    .map_err(|error| Status::internal(error.to_string()))?;
    service
        .jwt_keyring
        .sign(&claims)
        .map_err(|error| Status::internal(error.to_string()))
}
impl WorkerGrpcService {
    async fn enroll_node_impl(
        &self,
        request: Request<EnrollNodeRequest>,
    ) -> Result<Response<EnrollNodeResponse>, Status> {
        let client_ip = request
            .remote_addr()
            .map(|address| address.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        if !self.enroll_limiter.allow(client_ip) {
            return Err(Status::unauthenticated("invalid node enrollment request"));
        }
        let enroll = request.into_inner();
        let error = || Status::unauthenticated("invalid node enrollment request");
        if enroll.join_token.trim().is_empty()
            || enroll.name.trim().is_empty()
            || enroll.name.chars().count() > 200
            || enroll.certificate_request_pem.trim().is_empty()
        {
            return Err(error());
        }
        let os = match enroll.os.as_str() {
            "linux" | "macos" | "windows" => enroll.os.clone(),
            _ => return Err(error()),
        };
        let arch = match enroll.arch.as_str() {
            "x86_64" | "aarch64" => enroll.arch.clone(),
            _ => return Err(error()),
        };
        if enroll.max_concurrency == 0 || enroll.max_concurrency > 1024 {
            return Err(error());
        }
        let requested_scope = scope_from_proto(enroll.scope).map_err(|_| error())?;
        let requested_project_id = match enroll.project_id.as_deref() {
            Some(text) if !text.is_empty() => Some(Uuid::parse_str(text).map_err(|_| error())?),
            _ => None,
        };
        if requested_scope != WorkerNodeScope::ProjectDedicated && requested_project_id.is_some() {
            return Err(error());
        }
        if requested_scope == WorkerNodeScope::ProjectDedicated && requested_project_id.is_none() {
            return Err(error());
        }
        let mut sandbox_runtimes = Vec::new();
        for value in &enroll.sandbox_runtimes {
            let runtime = sandbox_runtime_from_proto(*value).map_err(|_| error())?;
            if !sandbox_runtimes.contains(&runtime.as_str().to_string()) {
                sandbox_runtimes.push(runtime.as_str().to_string());
            }
        }
        if sandbox_runtimes.is_empty() {
            return Err(error());
        }
        sandbox_runtimes.sort();
        let mut installed_agent_runtimes = Vec::new();
        for value in &enroll.installed_agent_runtimes {
            let runtime = agent_runtime_from_proto(*value).map_err(|_| error())?;
            if !installed_agent_runtimes.contains(&runtime.as_str().to_string()) {
                installed_agent_runtimes.push(runtime.as_str().to_string());
            }
        }
        installed_agent_runtimes.sort();
        let mut tiers = Vec::new();
        for runtime in &sandbox_runtimes {
            let parsed = SandboxRuntime::parse(runtime).map_err(|_| error())?;
            let tier = parsed.isolation_tier().as_str().to_string();
            if !tiers.contains(&tier) {
                tiers.push(tier);
            }
        }
        let mut tier_ranks = Vec::with_capacity(tiers.len());
        for tier in &tiers {
            let rank = isolation_tier_rank(tier)
                .map_err(|rank_error| Status::internal(rank_error.message().to_string()))?;
            tier_ranks.push((rank, tier.clone()));
        }
        tier_ranks.sort_by_key(|left| std::cmp::Reverse(left.0));
        let tiers: Vec<String> = tier_ranks.into_iter().map(|(_, tier)| tier).collect();
        if tiers.is_empty() {
            return Err(error());
        }
        let labels: Value = serde_json::to_value(&enroll.labels).map_err(|_| error())?;
        let requested_attestation = match enroll.attestation_status {
            Some(value) => {
                let status =
                    worker_v1::SandboxAttestationStatus::try_from(value).map_err(|_| error())?;
                match status {
                    worker_v1::SandboxAttestationStatus::Unspecified => {
                        return Err(error());
                    }
                    worker_v1::SandboxAttestationStatus::OperatorManaged => {
                        Some(SandboxAttestationStatus::OperatorManaged)
                    }
                    worker_v1::SandboxAttestationStatus::Attested => {
                        Some(SandboxAttestationStatus::Attested)
                    }
                    worker_v1::SandboxAttestationStatus::Unattested => {
                        Some(SandboxAttestationStatus::Unattested)
                    }
                }
            }
            None => None,
        };
        let attestation = match (requested_scope, requested_attestation) {
            (WorkerNodeScope::PersonalLocal, None | Some(SandboxAttestationStatus::Unattested)) => {
                SandboxAttestationStatus::Unattested
            }
            (WorkerNodeScope::PersonalLocal, Some(SandboxAttestationStatus::Attested)) => {
                SandboxAttestationStatus::Attested
            }
            (
                WorkerNodeScope::SharedOrganization | WorkerNodeScope::ProjectDedicated,
                None | Some(SandboxAttestationStatus::OperatorManaged),
            ) => SandboxAttestationStatus::OperatorManaged,
            (
                WorkerNodeScope::SharedOrganization | WorkerNodeScope::ProjectDedicated,
                Some(SandboxAttestationStatus::Attested),
            ) => SandboxAttestationStatus::Attested,
            _ => return Err(error()),
        };
        let token_sha256 = super::ca::sha256_hex(enroll.join_token.trim().as_bytes());
        let organization_uuid: Option<Uuid> =
            sqlx::query_scalar("SELECT resolve_join_token_organization($1::TEXT)")
                .bind(&token_sha256)
                .fetch_one(self.iam.pools.app())
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some(organization_uuid) = organization_uuid else {
            return Err(error());
        };
        let organization_id = OrganizationId::from_uuid(organization_uuid).map_err(|_| error())?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let token_row: Option<NodeJoinTokenRow> = sqlx::query_as(
            "SELECT id, scope, project_id, owner_user_id, expires_at, consumed_at \
                 FROM node_join_tokens WHERE token_sha256 = $1 FOR UPDATE",
        )
        .bind(&token_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some((
            token_id,
            token_scope,
            token_project_id,
            token_owner_user_id,
            expires_at,
            consumed_at,
        )) = token_row
        else {
            let _ = tx.rollback().await;
            return Err(error());
        };
        if consumed_at.is_some()
            || expires_at <= Utc::now()
            || token_scope != requested_scope.as_str()
            || token_project_id != requested_project_id
        {
            let _ = tx.rollback().await;
            return Err(error());
        }
        if requested_scope == WorkerNodeScope::PersonalLocal {
            let Some(owner_user_id) = token_owner_user_id else {
                let _ = tx.rollback().await;
                return Err(error());
            };
            let owner_active: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                   SELECT 1 FROM organization_user_profiles p \
                   JOIN organization_memberships m \
                     ON m.organization_id = p.organization_id AND m.user_id = p.user_id \
                   WHERE p.organization_id = $1 AND p.user_id = $2 \
                     AND NOT p.is_erased AND m.role <> 'organization_auditor')",
            )
            .bind(organization_uuid)
            .bind(owner_user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
            if !owner_active {
                let _ = tx.rollback().await;
                return Err(error());
            }
        }
        let node_id = Uuid::now_v7();
        let issued = self
            .ca
            .issue_node_certificate(
                &enroll.certificate_request_pem,
                organization_uuid,
                node_id,
                requested_scope.as_str(),
            )
            .map_err(|_| error())?;
        let consumed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE node_join_tokens SET consumed_at = now() \
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now() RETURNING id",
        )
        .bind(token_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        if consumed.is_none() {
            let _ = tx.rollback().await;
            return Err(error());
        }
        sqlx::query(
            "INSERT INTO worker_nodes \
             (id, organization_id, name, scope, project_id, owner_user_id, attestation_status, \
              status, os, arch, supported_isolation_tiers, sandbox_runtimes, \
              installed_agent_runtimes, labels, max_concurrency, cert_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'online', $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(node_id)
        .bind(organization_uuid)
        .bind(enroll.name.trim())
        .bind(requested_scope.as_str())
        .bind(requested_project_id)
        .bind(token_owner_user_id)
        .bind(attestation.as_str())
        .bind(&os)
        .bind(&arch)
        .bind(&tiers)
        .bind(&sandbox_runtimes)
        .bind(&installed_agent_runtimes)
        .bind(sqlx::types::Json(&labels))
        .bind(i32::try_from(enroll.max_concurrency).map_err(|_| error())?)
        .bind(&issued.cert_fingerprint)
        .execute(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;

        let tier_values = tiers
            .iter()
            .map(|tier| isolation_tier_from_str(tier).map(|value| value as i32))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Response::new(EnrollNodeResponse {
            organization_id: organization_uuid.to_string(),
            node_id: node_id.to_string(),
            certificate_pem: issued.certificate_pem,
            ca_chain_pem: issued.ca_chain_pem,
            expires_at: Some(proto_timestamp(issued.expires_at)),
            cert_fingerprint: issued.cert_fingerprint,
            supported_isolation_tiers: tier_values,
        }))
    }

    async fn renew_node_cert_impl(
        &self,
        node: &NodeIdentity,
        request: RenewNodeCertRequest,
    ) -> Result<RenewNodeCertResponse, Status> {
        let issued = self
            .ca
            .issue_node_certificate(
                &request.certificate_request_pem,
                node.organization_id,
                node.node_id,
                &node.scope,
            )
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE worker_nodes SET cert_fingerprint = $1 \
             WHERE id = $2 AND status <> 'revoked' RETURNING id",
        )
        .bind(&issued.cert_fingerprint)
        .bind(node.node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        if updated.is_none() {
            let _ = tx.rollback().await;
            return Err(Status::unauthenticated("worker node is revoked or missing"));
        }
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        Ok(RenewNodeCertResponse {
            certificate_pem: issued.certificate_pem,
            ca_chain_pem: issued.ca_chain_pem,
            expires_at: Some(proto_timestamp(issued.expires_at)),
            cert_fingerprint: issued.cert_fingerprint,
        })
    }

    async fn heartbeat_node_impl(
        &self,
        node: &NodeIdentity,
    ) -> Result<HeartbeatNodeResponse, Status> {
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE worker_nodes \
             SET last_heartbeat_at = now(), \
                 status = CASE WHEN status = 'revoked' THEN status ELSE 'online' END \
             WHERE id = $1 RETURNING id",
        )
        .bind(node.node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        if updated.is_none() {
            let _ = tx.rollback().await;
            return Err(Status::unauthenticated("worker node not found"));
        }
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let leader_epoch: i64 = sqlx::query_scalar(
            "SELECT COALESCE(epoch, 0) FROM leader_leases \
             WHERE lease_name = 'control_plane_primary' AND lease_expires_at > now()",
        )
        .fetch_optional(self.iam.pools.app())
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?
        .unwrap_or(0);
        Ok(HeartbeatNodeResponse {
            server_time: Some(proto_timestamp(Utc::now())),
            leader_epoch,
        })
    }
}

struct ClaimCandidate {
    run_id: Uuid,
    organization_id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    agent_id: Uuid,
    triggered_by_organization_member_id: Uuid,
    attempt: i32,
    prev_fencing_token: i64,
    next_fencing_token: i64,
    selected_sandbox_runtime: String,
    required_isolation_tier: String,
    require_attested_sandbox: bool,
    allowed_sandbox_runtimes: Vec<String>,
    agent_runtime_kind: String,
    required_labels: Value,
    priority: i32,
    claim_id: Uuid,
}

fn select_sandbox_runtime(
    node_runtimes: &[String],
    node_tiers: &[String],
    required_tier: &str,
    allowed: &[String],
) -> Result<Option<String>, Status> {
    let required = IsolationTier::parse(required_tier)
        .map_err(|error| Status::internal(error.message().to_string()))?;
    let mut candidates = Vec::new();
    for runtime in node_runtimes {
        let parsed = SandboxRuntime::parse(runtime)
            .map_err(|error| Status::internal(error.message().to_string()))?;
        let tier = parsed.isolation_tier();
        if tier.rank() < required.rank() {
            continue;
        }
        if !node_tiers.iter().any(|value| value == tier.as_str()) {
            continue;
        }
        if !allowed.is_empty() && !allowed.iter().any(|value| value == runtime) {
            continue;
        }
        candidates.push((tier.rank(), runtime.clone()));
    }
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    Ok(candidates.into_iter().next().map(|(_, runtime)| runtime))
}

fn json_string_map(value: &Value) -> Result<HashMap<String, String>, Status> {
    let Some(object) = value.as_object() else {
        return Ok(HashMap::new());
    };
    let mut map = HashMap::new();
    for (key, item) in object {
        if let Some(text) = item.as_str() {
            map.insert(key.clone(), text.to_string());
        }
    }
    Ok(map)
}

impl WorkerGrpcService {
    async fn claim_run_impl(&self, node: &NodeIdentity) -> Result<Option<ClaimedRun>, Status> {
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let node_row: Option<(Vec<String>, Vec<String>, i32)> = sqlx::query_as(
            "SELECT sandbox_runtimes, supported_isolation_tiers, max_concurrency \
             FROM worker_nodes WHERE id = $1 AND status = 'online' FOR UPDATE",
        )
        .bind(node.node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some((node_runtimes, node_tiers, _max_concurrency)) = node_row else {
            let _ = tx.rollback().await;
            return Ok(None);
        };
        let claim_id = Uuid::now_v7();
        let claim_sql = format!(
            "WITH active_cnt AS ( \
                 SELECT ( \
                     (SELECT count(*)::int FROM run_leases \
                      WHERE organization_id = $1 AND node_id = $2) \
                     + \
                     (SELECT count(*)::int FROM run_queue \
                      WHERE organization_id = $1 AND claiming_node_id = $2 AND status = 'claiming') \
                 ) AS cnt \
             ), \
             next_run AS ( \
                 SELECT q.run_id, q.organization_id, q.fencing_token, q.project_id, q.task_id, \
                        q.agent_id, q.triggered_by_organization_member_id, q.attempt, \
                        q.resume_count, q.required_isolation_tier, q.require_attested_sandbox, \
                        q.allowed_sandbox_runtimes, q.agent_runtime_kind, q.required_labels, \
                        q.priority \
                 FROM run_queue q \
                 CROSS JOIN active_cnt a \
                 JOIN worker_nodes n ON n.id = $2 AND n.organization_id = q.organization_id \
                 WHERE a.cnt < n.max_concurrency \
                   AND q.organization_id = $1 \
                   AND q.status = 'ready' \
                   AND q.visible_at <= now() \
                   AND q.required_scope = n.scope \
                   AND (n.scope <> 'project_dedicated' OR q.project_id = n.project_id) \
                   AND ( \
                       n.scope <> 'personal_local' \
                       OR EXISTS ( \
                           SELECT 1 FROM organization_user_profiles p \
                           JOIN organization_memberships m \
                             ON m.organization_id = p.organization_id AND m.user_id = p.user_id \
                           LEFT JOIN organization_membership_projects mp \
                             ON mp.organization_id = p.organization_id \
                            AND mp.user_id = p.user_id AND mp.project_id = q.project_id \
                           WHERE p.organization_id = n.organization_id \
                             AND p.user_id = n.owner_user_id \
                             AND p.organization_member_id = q.triggered_by_organization_member_id \
                             AND NOT p.is_erased \
                             AND (m.role IN ('organization_owner', 'organization_admin') \
                                  OR (m.role = 'organization_member' \
                                      AND mp.project_role IN ('project_admin', 'project_member'))) \
                       ) \
                   ) \
                   AND (NOT q.require_attested_sandbox \
                        OR n.attestation_status IN ('operator_managed', 'attested')) \
                   AND (q.target_node_id IS NULL OR q.target_node_id = n.id) \
                   AND q.agent_runtime_kind = ANY(n.installed_agent_runtimes) \
                   AND EXISTS ( \
                       SELECT 1 FROM unnest(n.sandbox_runtimes) AS r \
                       WHERE isolation_tier_rank(runtime_isolation_tier(r)) \
                               >= isolation_tier_rank(q.required_isolation_tier) \
                         AND runtime_isolation_tier(r) = ANY(n.supported_isolation_tiers) \
                         AND (cardinality(q.allowed_sandbox_runtimes) = 0 \
                              OR r = ANY(q.allowed_sandbox_runtimes)) \
                   ) \
                   AND n.labels @> q.required_labels \
                 ORDER BY q.priority DESC, q.created_at ASC \
                 FOR UPDATE OF q SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE run_queue q \
             SET status = 'claiming', claiming_node_id = $2, claim_id = $3, \
                 claim_expires_at = now() + interval '{CLAIM_TTL_SECONDS} seconds' \
             FROM next_run nr \
             WHERE q.run_id = nr.run_id AND q.organization_id = nr.organization_id \
             RETURNING q.run_id, q.organization_id, q.project_id, q.task_id, q.agent_id, \
                       q.triggered_by_organization_member_id, q.attempt, \
                       q.fencing_token, q.required_isolation_tier, q.require_attested_sandbox, \
                       q.allowed_sandbox_runtimes, q.agent_runtime_kind, q.required_labels, \
                       q.priority",
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(claim_sql))
            .bind(node.organization_id)
            .bind(node.node_id)
            .bind(claim_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some(row) = row else {
            let _ = tx.rollback().await;
            return Ok(None);
        };
        let run_id: Uuid = pg_row_value(&row, "run_id")?;
        let candidate_organization_id: Uuid = pg_row_value(&row, "organization_id")?;
        let project_id: Uuid = pg_row_value(&row, "project_id")?;
        let task_id: Uuid = pg_row_value(&row, "task_id")?;
        let agent_id: Uuid = pg_row_value(&row, "agent_id")?;
        let triggered_by_organization_member_id: Uuid =
            pg_row_value(&row, "triggered_by_organization_member_id")?;
        let attempt: i32 = pg_row_value(&row, "attempt")?;
        let prev_fencing_token: i64 = pg_row_value(&row, "fencing_token")?;
        let required_isolation_tier: String = pg_row_value(&row, "required_isolation_tier")?;
        let require_attested_sandbox: bool = pg_row_value(&row, "require_attested_sandbox")?;
        let allowed_sandbox_runtimes: Vec<String> = pg_row_value(&row, "allowed_sandbox_runtimes")?;
        let agent_runtime_kind: String = pg_row_value(&row, "agent_runtime_kind")?;
        let required_labels: Value = pg_row_value(&row, "required_labels")?;
        let priority: i32 = pg_row_value(&row, "priority")?;
        let Some(selected_sandbox_runtime) = select_sandbox_runtime(
            &node_runtimes,
            &node_tiers,
            &required_isolation_tier,
            &allowed_sandbox_runtimes,
        )?
        else {
            let _ = tx.rollback().await;
            return Ok(None);
        };
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let next_fencing_token = prev_fencing_token
            .checked_add(1)
            .ok_or_else(|| Status::internal("fencing_token overflow"))?;
        let candidate = ClaimCandidate {
            run_id,
            organization_id: candidate_organization_id,
            project_id,
            task_id,
            agent_id,
            triggered_by_organization_member_id,
            attempt,
            prev_fencing_token,
            next_fencing_token,
            selected_sandbox_runtime,
            required_isolation_tier,
            require_attested_sandbox,
            allowed_sandbox_runtimes,
            agent_runtime_kind,
            required_labels,
            priority,
            claim_id,
        };

        let client = xtdb_client_for(self, node.organization_id).await?;
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'queued' AND fencing_token = {}::BIGINT), 'claim fencing mismatch'; \
             UPDATE runs SET status = 'leased', assigned_node_id = {}, selected_sandbox_runtime = {}, fencing_token = {}::BIGINT WHERE _id = {};",
            uuid_sql_literal(candidate.run_id),
            candidate.prev_fencing_token,
            uuid_sql_literal(node.node_id),
            sql_literal(&candidate.selected_sandbox_runtime),
            candidate.next_fencing_token,
            uuid_sql_literal(candidate.run_id),
        );
        let payload = json!({
            "run_id": candidate.run_id,
            "organization_id": candidate.organization_id,
            "node_id": node.node_id,
            "fencing_token": candidate.next_fencing_token,
            "selected_sandbox_runtime": candidate.selected_sandbox_runtime,
            "attempt": candidate.attempt,
        })
        .to_string();
        let domain_events = vec![DomainEventInput {
            entity_type: "run".to_string(),
            entity_id: candidate.run_id,
            event_type: "run.leased".to_string(),
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            payload: payload.clone(),
        }];
        let audit_events = vec![AuditEventInput {
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            action: "run.claim".to_string(),
            resource_type: "run".to_string(),
            resource_id: Some(candidate.run_id),
            decision: "allow".to_string(),
            client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
            metadata: payload,
        }];
        let xtdb_tx_id = match execute_domain_operation(
            &client,
            candidate.organization_id,
            &domain_sql,
            &domain_events,
            &audit_events,
        )
        .await
        {
            Ok(tx_id) => tx_id,
            Err(XtdbError::AssertConflict(_)) => {
                let rows = client
                    .query(
                        "SELECT CAST(status AS VARCHAR) AS status FROM runs WHERE _id = $1::UUID",
                        &[&candidate.run_id.to_string()],
                    )
                    .await
                    .map_err(grpc_error_from_xtdb)?;
                if let Some(row) = rows.first() {
                    let status: String = row_value(row, "status")?;
                    if let Some(queue_status) = claim_cleanup_queue_status(&status) {
                        let mut cleanup = self.begin_run_worker_tx(organization_id).await?;
                        sqlx::query(
                            "UPDATE run_queue SET status = $3, claiming_node_id = NULL, \
                             claim_id = NULL, claim_expires_at = NULL, human_wait_expires_at = NULL \
                             WHERE organization_id = $1 AND run_id = $2 AND status = 'claiming' \
                               AND claim_id = $4",
                        )
                        .bind(node.organization_id)
                        .bind(candidate.run_id)
                        .bind(queue_status)
                        .bind(candidate.claim_id)
                        .execute(&mut *cleanup)
                        .await
                        .map_err(|error| Status::unavailable(error.to_string()))?;
                        let _ = cleanup.commit().await;
                    }
                }
                return Ok(None);
            }
            Err(error) => return Err(grpc_error_from_xtdb(error)),
        };

        let mut lease_tx = self.begin_run_worker_tx(organization_id).await?;
        let run_lease_sql = format!(
            "WITH finalized AS ( \
                 UPDATE run_queue \
                 SET status = 'leased', fencing_token = $5, \
                     queue_version_tx_id = GREATEST(queue_version_tx_id, $6), \
                     claiming_node_id = NULL, claim_id = NULL, claim_expires_at = NULL \
                 WHERE organization_id = $1 AND run_id = $2 AND status = 'claiming' \
                   AND claim_id = $3 AND claim_expires_at > now() \
                 RETURNING run_id, organization_id, fencing_token \
             ) \
             INSERT INTO run_leases \
             (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, \
              lease_expires_at, cancel_requested, heartbeat_at) \
             SELECT f.run_id, f.organization_id, $4, $7, f.fencing_token, \
                    now() + interval '{RUN_LEASE_TTL_SECONDS} seconds', false, now() \
             FROM finalized f \
             ON CONFLICT (run_id) DO UPDATE \
             SET node_id = EXCLUDED.node_id, \
                 selected_sandbox_runtime = EXCLUDED.selected_sandbox_runtime, \
                 fencing_token = EXCLUDED.fencing_token, \
                 lease_expires_at = EXCLUDED.lease_expires_at, \
                 cancel_requested = false, \
                 heartbeat_at = now() \
             RETURNING lease_expires_at",
        );
        let lease_row: Option<(DateTime<Utc>,)> =
            sqlx::query_as(sqlx::AssertSqlSafe(run_lease_sql))
                .bind(node.organization_id)
                .bind(candidate.run_id)
                .bind(candidate.claim_id)
                .bind(node.node_id)
                .bind(candidate.next_fencing_token)
                .bind(xtdb_tx_id)
                .bind(&candidate.selected_sandbox_runtime)
                .fetch_optional(&mut *lease_tx)
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some((lease_expires_at,)) = lease_row else {
            let _ = lease_tx.rollback().await;
            return Ok(None);
        };
        lease_tx
            .commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;

        let (timeout_sec, permissions) = compute_run_jwt_inputs(
            self,
            candidate.organization_id,
            candidate.project_id,
            candidate.agent_id,
            candidate.triggered_by_organization_member_id,
        )
        .await?;
        let run_scoped_jwt = build_run_scoped_jwt(
            self,
            candidate.organization_id,
            candidate.triggered_by_organization_member_id,
            candidate.run_id,
            candidate.next_fencing_token,
            timeout_sec,
            permissions,
        )?;
        let run = ClaimedRun {
            run_id: candidate.run_id.to_string(),
            organization_id: candidate.organization_id.to_string(),
            project_id: candidate.project_id.to_string(),
            task_id: candidate.task_id.to_string(),
            agent_id: candidate.agent_id.to_string(),
            triggered_by_organization_member_id: candidate
                .triggered_by_organization_member_id
                .to_string(),
            attempt: u32::try_from(candidate.attempt)
                .map_err(|_| Status::internal("run attempt overflow"))?,
            fencing_token: fencing_token_from_i64(candidate.next_fencing_token)?,
            selected_sandbox_runtime: sandbox_runtime_to_proto(&candidate.selected_sandbox_runtime)?
                as i32,
            required_isolation_tier: isolation_tier_from_str(&candidate.required_isolation_tier)?
                as i32,
            require_attested_sandbox: candidate.require_attested_sandbox,
            allowed_sandbox_runtimes: candidate
                .allowed_sandbox_runtimes
                .iter()
                .map(|runtime| sandbox_runtime_to_proto(runtime).map(|value| value as i32))
                .collect::<Result<Vec<_>, _>>()?,
            agent_runtime_kind: agent_runtime_to_proto(&candidate.agent_runtime_kind)? as i32,
            required_labels: json_string_map(&candidate.required_labels)?,
            priority: candidate.priority,
            lease_expires_at: Some(proto_timestamp(lease_expires_at)),
            run_scoped_jwt,
            timeout_sec,
        };
        Ok(Some(run))
    }
}

#[derive(Clone, Debug)]
struct ManifestRecord {
    organization_id: Uuid,
    run_id: Uuid,
    assigned_node_id: Option<Uuid>,
    snapshot_system_time: DateTime<Utc>,
    snapshot_tx_id: i64,
    snapshot_valid_time: DateTime<Utc>,
    task_version: i64,
    agent_profile_version: i64,
    skill_bundles_pinned: Value,
    skills_lock_sha256: String,
    agent_config_snapshot_s3_key: String,
    agent_config_sha256: String,
    required_isolation_tier: String,
    selected_sandbox_runtime: String,
    sandbox_attestation_status: String,
    effective_sandbox_policy_s3_key: String,
    sandbox_policy_sha256: String,
    workspace_repositories: Value,
    sandbox_image_digest: String,
    memory_references: Value,
    secret_ids_bound: Value,
    secret_names_bound: Vec<String>,
    prompt_bundle_s3_key: String,
    prompt_bundle_sha256: String,
    prompt_bundle_size_bytes: i64,
}

fn manifest_column(row: &tokio_postgres::Row, column: &str) -> Result<String, Status> {
    row.try_get::<_, String>(column)
        .map_err(|error| Status::internal(format!("reading manifest column {column}: {error}")))
}

fn manifest_optional_column(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Option<String>, Status> {
    row.try_get::<_, Option<String>>(column)
        .map_err(|error| Status::internal(format!("reading manifest column {column}: {error}")))
}

fn manifest_optional_string_array(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Vec<String>, Status> {
    row.try_get::<_, Option<Vec<String>>>(column)
        .map(Option::unwrap_or_default)
        .map_err(|error| Status::internal(format!("reading manifest column {column}: {error}")))
}

fn parse_json_value(text: Option<String>, fallback: Value) -> Value {
    match text {
        Some(text) if !text.is_empty() && text != "null" => {
            serde_json::from_str(&text).unwrap_or(fallback)
        }
        _ => fallback,
    }
}

async fn read_manifest(
    client: &XtdbClient,
    run_id: Uuid,
) -> Result<Option<ManifestRecord>, Status> {
    let rows = client
        .query(
            "SELECT CAST(organization_id AS VARCHAR) AS organization_id, \
             CAST(run_id AS VARCHAR) AS run_id, \
             CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
             CAST(snapshot_system_time AS VARCHAR) AS snapshot_system_time, \
             CAST(snapshot_tx_id AS BIGINT) AS snapshot_tx_id, \
             CAST(snapshot_valid_time AS VARCHAR) AS snapshot_valid_time, \
             CAST(task_version AS BIGINT) AS task_version, \
             CAST(agent_profile_version AS BIGINT) AS agent_profile_version, \
             CAST(skill_bundles_pinned AS VARCHAR) AS skill_bundles_pinned, \
             CAST(skills_lock_sha256 AS VARCHAR) AS skills_lock_sha256, \
             CAST(agent_config_snapshot_s3_key AS VARCHAR) AS agent_config_snapshot_s3_key, \
             CAST(agent_config_sha256 AS VARCHAR) AS agent_config_sha256, \
             CAST(required_isolation_tier AS VARCHAR) AS required_isolation_tier, \
             CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
             CAST(sandbox_attestation_status AS VARCHAR) AS sandbox_attestation_status, \
             CAST(effective_sandbox_policy_s3_key AS VARCHAR) AS effective_sandbox_policy_s3_key, \
             CAST(sandbox_policy_sha256 AS VARCHAR) AS sandbox_policy_sha256, \
             CAST(workspace_repositories AS VARCHAR) AS workspace_repositories, \
             CAST(sandbox_image_digest AS VARCHAR) AS sandbox_image_digest, \
             CAST(memory_references AS VARCHAR) AS memory_references, \
             CAST(secret_ids_bound AS VARCHAR) AS secret_ids_bound, \
             secret_names_bound, \
             CAST(prompt_bundle_s3_key AS VARCHAR) AS prompt_bundle_s3_key, \
             CAST(prompt_bundle_sha256 AS VARCHAR) AS prompt_bundle_sha256, \
             CAST(prompt_bundle_size_bytes AS BIGINT) AS prompt_bundle_size_bytes \
             FROM context_manifests WHERE _id = $1::UUID",
            &[&run_id.to_string()],
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let parse_uuid = |column: &str| -> Result<Uuid, Status> {
        Uuid::parse_str(&manifest_column(row, column)?)
            .map_err(|_| Status::internal(format!("invalid manifest {column}")))
    };
    Ok(Some(ManifestRecord {
        organization_id: parse_uuid("organization_id")?,
        run_id: parse_uuid("run_id")?,
        assigned_node_id: manifest_optional_column(row, "assigned_node_id")?
            .map(|value| Uuid::parse_str(&value))
            .transpose()
            .map_err(|_| Status::internal("invalid manifest assigned_node_id"))?,
        snapshot_system_time: parse_xtdb_timestamp(&manifest_column(row, "snapshot_system_time")?)?,
        snapshot_tx_id: row
            .try_get("snapshot_tx_id")
            .map_err(|error| Status::internal(error.to_string()))?,
        snapshot_valid_time: parse_xtdb_timestamp(&manifest_column(row, "snapshot_valid_time")?)?,
        task_version: row
            .try_get("task_version")
            .map_err(|error| Status::internal(error.to_string()))?,
        agent_profile_version: row
            .try_get("agent_profile_version")
            .map_err(|error| Status::internal(error.to_string()))?,
        skill_bundles_pinned: parse_json_value(
            manifest_optional_column(row, "skill_bundles_pinned")?,
            json!([]),
        ),
        skills_lock_sha256: manifest_column(row, "skills_lock_sha256")?,
        agent_config_snapshot_s3_key: manifest_column(row, "agent_config_snapshot_s3_key")?,
        agent_config_sha256: manifest_column(row, "agent_config_sha256")?,
        required_isolation_tier: manifest_column(row, "required_isolation_tier")?,
        selected_sandbox_runtime: manifest_column(row, "selected_sandbox_runtime")?,
        sandbox_attestation_status: manifest_column(row, "sandbox_attestation_status")?,
        effective_sandbox_policy_s3_key: manifest_column(row, "effective_sandbox_policy_s3_key")?,
        sandbox_policy_sha256: manifest_column(row, "sandbox_policy_sha256")?,
        workspace_repositories: parse_json_value(
            manifest_optional_column(row, "workspace_repositories")?,
            json!([]),
        ),
        sandbox_image_digest: manifest_column(row, "sandbox_image_digest")?,
        memory_references: parse_json_value(
            manifest_optional_column(row, "memory_references")?,
            json!([]),
        ),
        secret_ids_bound: parse_json_value(
            manifest_optional_column(row, "secret_ids_bound")?,
            json!([]),
        ),
        secret_names_bound: manifest_optional_string_array(row, "secret_names_bound")?,
        prompt_bundle_s3_key: manifest_column(row, "prompt_bundle_s3_key")?,
        prompt_bundle_sha256: manifest_column(row, "prompt_bundle_sha256")?,
        prompt_bundle_size_bytes: row
            .try_get("prompt_bundle_size_bytes")
            .map_err(|error| Status::internal(error.to_string()))?,
    }))
}

fn manifest_strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn manifest_skill_bundles(value: &Value) -> Vec<worker_v1::SkillBundlePin> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let object = item.as_object()?;
            Some(worker_v1::SkillBundlePin {
                skill_bundle_id: object
                    .get("skill_bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                slug: object
                    .get("slug")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                version: object
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                bundle_s3_key: object
                    .get("bundle_s3_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                bundle_sha256: object
                    .get("bundle_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

fn manifest_workspace_repositories(value: &Value) -> Vec<worker_v1::WorkspaceRepository> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let object = item.as_object()?;
            let repository_id = object
                .get("repository_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let slug = object
                .get("slug")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mode = match object.get("mode").and_then(Value::as_str) {
                Some("rw") => worker_v1::WorkspaceRepositoryMode::Rw as i32,
                Some("ro") => worker_v1::WorkspaceRepositoryMode::Ro as i32,
                _ => worker_v1::WorkspaceRepositoryMode::Unspecified as i32,
            };
            Some(worker_v1::WorkspaceRepository {
                repository_id,
                slug,
                mode,
                base_commit_sha: object
                    .get("base_commit_sha")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                branch_repository_token: object
                    .get("branch_repository_token")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

fn manifest_branches(
    manifest: &ManifestRecord,
    task_id: Uuid,
    attempt: i32,
) -> Vec<worker_v1::WorkspaceBranch> {
    let Some(items) = manifest.workspace_repositories.as_array() else {
        return Vec::new();
    };
    let mut branches = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        let mode = object
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if mode != "rw" {
            continue;
        }
        let token = object
            .get("branch_repository_token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if token.is_empty() {
            continue;
        }
        branches.push(worker_v1::WorkspaceBranch {
            repository_id: object
                .get("repository_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            slug: object
                .get("slug")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            mode: worker_v1::WorkspaceRepositoryMode::Rw as i32,
            branch_name: format!("agent/{task_id}/{}/{}/{}", manifest.run_id, attempt, token),
        });
    }
    branches
}

fn manifest_to_proto(
    manifest: &ManifestRecord,
    attempt: i32,
    resume_count: i32,
) -> Result<RunInputManifest, Status> {
    Ok(RunInputManifest {
        run_id: manifest.run_id.to_string(),
        organization_id: manifest.organization_id.to_string(),
        assigned_node_id: manifest
            .assigned_node_id
            .map(|value| value.to_string())
            .unwrap_or_default(),
        snapshot_system_time: Some(proto_timestamp(manifest.snapshot_system_time)),
        snapshot_tx_id: manifest.snapshot_tx_id,
        snapshot_valid_time: Some(proto_timestamp(manifest.snapshot_valid_time)),
        task_version: u32::try_from(manifest.task_version)
            .map_err(|_| Status::internal("manifest task_version overflow"))?,
        agent_profile_version: u32::try_from(manifest.agent_profile_version)
            .map_err(|_| Status::internal("manifest agent_profile_version overflow"))?,
        skill_bundles_pinned: manifest_skill_bundles(&manifest.skill_bundles_pinned),
        skills_lock_sha256: manifest.skills_lock_sha256.clone(),
        agent_config_snapshot_s3_key: manifest.agent_config_snapshot_s3_key.clone(),
        agent_config_sha256: manifest.agent_config_sha256.clone(),
        required_isolation_tier: isolation_tier_from_str(&manifest.required_isolation_tier)? as i32,
        selected_sandbox_runtime: sandbox_runtime_to_proto(&manifest.selected_sandbox_runtime)?
            as i32,
        sandbox_attestation_status: attestation_to_proto(&manifest.sandbox_attestation_status)?
            as i32,
        effective_sandbox_policy_s3_key: manifest.effective_sandbox_policy_s3_key.clone(),
        sandbox_policy_sha256: manifest.sandbox_policy_sha256.clone(),
        workspace_repositories: manifest_workspace_repositories(&manifest.workspace_repositories),
        sandbox_image_digest: manifest.sandbox_image_digest.clone(),
        memory_references: serde_json::to_string(&manifest.memory_references)
            .map_err(|error| Status::internal(error.to_string()))?,
        secret_ids_bound: manifest_strings(&manifest.secret_ids_bound),
        secret_names_bound: manifest.secret_names_bound.clone(),
        prompt_bundle_s3_key: manifest.prompt_bundle_s3_key.clone(),
        prompt_bundle_sha256: manifest.prompt_bundle_sha256.clone(),
        prompt_bundle_size_bytes: u64::try_from(manifest.prompt_bundle_size_bytes)
            .map_err(|_| Status::internal("negative prompt_bundle_size_bytes"))?,
        attempt: u32::try_from(attempt).map_err(|_| Status::internal("attempt overflow"))?,
        resume_count: u32::try_from(resume_count)
            .map_err(|_| Status::internal("resume_count overflow"))?,
    })
}

impl WorkerGrpcService {
    async fn append_reassignment_event(
        &self,
        organization_id: Uuid,
        node: &NodeIdentity,
        run: &AuthorizedRun,
    ) -> Result<(), Status> {
        let client = xtdb_client_for(self, organization_id).await?;
        let event_id = Uuid::now_v7();
        let payload = json!({
            "previous_node_id": run.assigned_node_id,
            "node_id": node.node_id,
            "previous_selected_sandbox_runtime": run.selected_sandbox_runtime,
            "selected_sandbox_runtime": run.selected_sandbox_runtime,
        })
        .to_string();
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'leased' AND fencing_token = {}::BIGINT), 'run_node_reassigned fencing mismatch'; \
             INSERT INTO context_manifest_events RECORDS {{ _id: {}, organization_id: {}, run_id: {}, context_manifest_id: {}, event_kind: 'run_node_reassigned', payload: {} }};",
            uuid_sql_literal(run.run_id),
            run.fencing_token,
            uuid_sql_literal(event_id),
            uuid_sql_literal(organization_id),
            uuid_sql_literal(run.run_id),
            uuid_sql_literal(run.context_manifest_id.unwrap_or(run.run_id)),
            sql_literal(&payload),
        );
        let domain_events = vec![DomainEventInput {
            entity_type: "context_manifest_event".to_string(),
            entity_id: event_id,
            event_type: "context_manifest.run_node_reassigned".to_string(),
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            payload: payload.clone(),
        }];
        let audit_events = vec![AuditEventInput {
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            action: "context_manifest.run_node_reassigned".to_string(),
            resource_type: "run".to_string(),
            resource_id: Some(run.run_id),
            decision: "allow".to_string(),
            client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
            metadata: payload,
        }];
        execute_domain_operation(
            &client,
            organization_id,
            &domain_sql,
            &domain_events,
            &audit_events,
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
        Ok(())
    }

    async fn pin_manifest_references(&self, organization_id: Uuid, run_id: Uuid, keys: &[String]) {
        let Ok(Some((retention_days,))) =
            sqlx::query_as::<_, (i32,)>("SELECT retention_days FROM organizations WHERE id = $1")
                .bind(organization_id)
                .fetch_optional(self.iam.pools.admin())
                .await
        else {
            return;
        };
        let Ok(organization_core_id) = OrganizationId::from_uuid(organization_id) else {
            return;
        };
        let Ok(mut pin_tx) = self.begin_run_worker_tx(organization_core_id).await else {
            return;
        };
        let _ = sqlx::query(
            "UPDATE s3_blob_references \
             SET state = 'pinned', \
                 pinned_until = COALESCE(pinned_until, now() + ($2::BIGINT * interval '1 day')), \
                 pending_expires_at = NULL \
             WHERE organization_id = $1 AND entity_type = 'context_manifest' \
               AND entity_id = $3 AND s3_key = ANY($4) AND state = 'pending'",
        )
        .bind(organization_id)
        .bind(i64::from(retention_days))
        .bind(run_id)
        .bind(keys)
        .execute(&mut *pin_tx)
        .await;
        let _ = pin_tx.commit().await;
    }

    async fn prepare_run_context_impl(
        &self,
        node: &NodeIdentity,
        request: PrepareRunContextRequest,
    ) -> Result<PrepareRunContextResponse, Status> {
        let (run_id, active) =
            authorize_run_request(self, node, &request.run_id, request.fencing_token).await?;
        if active.status != "leased" {
            return Err(Status::failed_precondition(
                "PrepareRunContext requires runs.status = 'leased'",
            ));
        }
        let client = xtdb_client_for(self, node.organization_id).await?;
        let (timeout_sec, permissions) = compute_run_jwt_inputs(
            self,
            node.organization_id,
            active.project_id,
            active.agent_id,
            active.triggered_by_organization_member_id,
        )
        .await?;
        let run_scoped_jwt = build_run_scoped_jwt(
            self,
            node.organization_id,
            active.triggered_by_organization_member_id,
            active.run_id,
            active.fencing_token,
            timeout_sec,
            permissions,
        )?;

        if active.context_manifest_id.is_some() {
            let manifest = read_manifest(&client, run_id).await?.ok_or_else(|| {
                Status::internal("runs.context_manifest_id points to a missing manifest")
            })?;
            let selected_runtime = active
                .selected_sandbox_runtime
                .clone()
                .unwrap_or_else(|| manifest.selected_sandbox_runtime.clone());
            if manifest.assigned_node_id != Some(node.node_id)
                || manifest.selected_sandbox_runtime != selected_runtime
            {
                self.append_reassignment_event(node.organization_id, node, &active)
                    .await?;
            }
            let response_manifest =
                manifest_to_proto(&manifest, active.attempt, active.resume_count)?;
            let branches = manifest_branches(&manifest, active.task_id, active.attempt);
            return Ok(PrepareRunContextResponse {
                manifest: Some(response_manifest),
                attempt: u32::try_from(active.attempt)
                    .map_err(|_| Status::internal("attempt overflow"))?,
                resume_count: u32::try_from(active.resume_count)
                    .map_err(|_| Status::internal("resume_count overflow"))?,
                branches,
                selected_sandbox_runtime: sandbox_runtime_to_proto(&selected_runtime)? as i32,
                run_scoped_jwt,
            });
        }

        // Read the current XTDB clock and the latest xt.txs id in one query so
        // both values share the same query snapshot and clock (XTDB fixes the
        // basis at query start).
        let snapshot_rows = client
            .query(
                "SELECT CAST(CURRENT_TIMESTAMP AS VARCHAR) AS xtdb_now, \
                 latest_tx.tx_id AS tx_id \
                 FROM (SELECT COALESCE(MAX(CAST(_id AS BIGINT)), -1) AS tx_id FROM xt.txs) AS latest_tx",
                &[],
            )
            .await
            .map_err(grpc_error_from_xtdb)?;
        let snapshot_row = snapshot_rows
            .first()
            .ok_or_else(|| Status::internal("XTDB snapshot basis query returned no rows"))?;
        let snapshot_now_text: String = row_value(snapshot_row, "xtdb_now")?;
        let snapshot_now = parse_xtdb_timestamp(&snapshot_now_text)?;
        let snapshot_tx_id: i64 = row_value(snapshot_row, "tx_id")?;
        let organization_id = node_organization_id(node)?;
        let barrier = self
            .iam
            .watermark_gate
            .check_read(
                organization_id,
                TenantPrincipal::RunWorker,
                snapshot_tx_id,
                false,
                self.iam.stale_read_timeout,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        if !matches!(barrier, crate::stale_read::StaleReadOutcome::Fresh { .. }) {
            return Err(Status::unavailable(
                "sync_watermarks barrier has not reached snapshot_tx_id",
            ));
        }

        let blob_store = self.blob_store.as_ref().ok_or_else(|| {
            Status::unavailable("blob store is not configured for PrepareRunContext")
        })?;
        let (layers, agent_snapshot, _project_policy_document, _agent_policy_document) =
            load_policy_layers(
                self,
                &client,
                node.organization_id,
                active.project_id,
                active.agent_id,
            )
            .await?;
        let policy = effective_policy(&layers)?;
        let task_rows = client
            .query(
                "SELECT CAST(title AS VARCHAR) AS title, \
                 CAST(description AS VARCHAR) AS description, \
                 CAST(version AS BIGINT) AS version \
                 FROM tasks WHERE _id = $1::UUID",
                &[&active.task_id.to_string()],
            )
            .await
            .map_err(grpc_error_from_xtdb)?;
        let task_row = task_rows
            .first()
            .ok_or_else(|| Status::not_found("task not found"))?;
        let task_title: String = row_value(task_row, "title")?;
        let task_description: Option<String> = optional_row_value(task_row, "description")?;
        let task_version: i64 = row_value(task_row, "version")?;
        let agent_profile_version = agent_snapshot
            .get("profile_version")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let skills_lock = agent_snapshot
            .get("skills_lock_sha256")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| super::ca::sha256_hex(b"[]"));
        let system_prompt_sha = agent_snapshot
            .get("system_prompt_sha256")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let skill_references = agent_snapshot
            .get("skill_references")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let workspace_repositories = agent_snapshot
            .get("default_repositories")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let sandbox_image_digest = agent_snapshot
            .get("sandbox_image")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| "sha256:unresolved".to_string());
        let selector: xfeat_core::NodeSelector =
            serde_json::from_str(&active.effective_node_selector).map_err(|error| {
                Status::invalid_argument(format!("invalid stored effective_node_selector: {error}"))
            })?;
        let required_isolation_tier = selector
            .required_isolation_tier
            .or_else(|| {
                policy
                    .isolation
                    .as_ref()
                    .and_then(|isolation| isolation.required_isolation_tier)
            })
            .unwrap_or(IsolationTier::Microvm);
        let selected_sandbox_runtime = active
            .selected_sandbox_runtime
            .clone()
            .ok_or_else(|| Status::failed_precondition("run has no selected_sandbox_runtime"))?;
        SandboxRuntime::parse(&selected_sandbox_runtime)
            .map_err(|error| Status::invalid_argument(error.message().to_string()))?;
        let prompt_bundle = json!({
            "run_id": run_id,
            "organization_id": node.organization_id,
            "task": {
                "task_id": active.task_id,
                "title": task_title,
                "description": task_description,
                "version": task_version,
            },
            "system_prompt_sha256": system_prompt_sha,
            "skills_lock_sha256": skills_lock,
            "skill_references": skill_references,
        });
        let prompt_bytes = serde_json::to_vec(&prompt_bundle)
            .map_err(|error| Status::internal(error.to_string()))?;
        let agent_config_bytes = serde_json::to_vec(&agent_snapshot)
            .map_err(|error| Status::internal(error.to_string()))?;
        let policy_bytes = policy
            .canonical_bytes()
            .map_err(|error| Status::invalid_argument(error.message().to_string()))?;
        let canonical_policy_sha256 = policy
            .canonical_sha256_hex()
            .map_err(|error| Status::invalid_argument(error.message().to_string()))?;
        let blob_context = BlobStoreContext {
            organization_id,
            principal: TenantPrincipal::RunWorker,
        };
        let prompt_blob = blob_store
            .put_pending(
                blob_context,
                "context_manifest",
                run_id,
                &format!("manifests/{run_id}/prompt_bundle.json"),
                &prompt_bytes,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let agent_blob = blob_store
            .put_pending(
                blob_context,
                "context_manifest",
                run_id,
                &format!("manifests/{run_id}/agent_config.json"),
                &agent_config_bytes,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let policy_blob = blob_store
            .put_pending(
                blob_context,
                "context_manifest",
                run_id,
                &format!("manifests/{run_id}/effective_sandbox_policy.json"),
                &policy_bytes,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        if policy_blob.sha256_hex != canonical_policy_sha256 {
            return Err(Status::internal(
                "canonical sandbox policy hash does not match uploaded policy blob hash",
            ));
        }
        let pinned_keys = vec![
            prompt_blob.s3_key.clone(),
            agent_blob.s3_key.clone(),
            policy_blob.s3_key.clone(),
        ];
        let sandbox_attestation = SandboxAttestationStatus::parse(&node.attestation_status)
            .map_err(|error| Status::internal(error.message().to_string()))?;
        let workspace_repositories_text = serde_json::to_string(&workspace_repositories)
            .map_err(|error| Status::internal(error.to_string()))?;
        let skill_references_text = serde_json::to_string(&skill_references)
            .map_err(|error| Status::internal(error.to_string()))?;
        let required_tier = required_isolation_tier.as_str();
        let snapshot_system_text = format_xtdb_timestamp(snapshot_now);
        let snapshot_valid_text = format_xtdb_timestamp(snapshot_now);
        // XTDB reports an untyped empty list `[]` over pgwire as JSON; use a typed
        // empty VARCHAR array so empty manifests stay native `_text[]`.
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'leased' AND fencing_token = {}::BIGINT AND context_manifest_id IS NULL), 'prepare_run_context fencing mismatch'; \
             ASSERT NOT EXISTS (SELECT 1 FROM context_manifests WHERE _id = {}), 'context_manifest already exists'; \
             INSERT INTO context_manifests RECORDS {{ \
               _id: {}, organization_id: {}, run_id: {}, assigned_node_id: {}, \
               snapshot_system_time: TIMESTAMP {}, snapshot_tx_id: {}::BIGINT, \
               snapshot_valid_time: TIMESTAMP {}, task_version: {}::BIGINT, \
               agent_profile_version: {}::BIGINT, skill_bundles_pinned: {}, \
               skills_lock_sha256: {}, agent_config_snapshot_s3_key: {}, \
               agent_config_sha256: {}, required_isolation_tier: {}, \
               selected_sandbox_runtime: {}, sandbox_attestation_status: {}, \
               effective_sandbox_policy_s3_key: {}, sandbox_policy_sha256: {}, \
               workspace_repositories: {}, sandbox_image_digest: {}, \
               memory_references: '[]', secret_ids_bound: '[]', secret_names_bound: CAST('{{}}' AS VARCHAR ARRAY), \
               prompt_bundle_s3_key: {}, prompt_bundle_sha256: {}, \
               prompt_bundle_size_bytes: {}::BIGINT }}; \
             UPDATE runs SET context_manifest_id = {}, snapshot_system_time = TIMESTAMP {}, \
               snapshot_valid_time = TIMESTAMP {}, snapshot_tx_id = {}::BIGINT WHERE _id = {};",
            uuid_sql_literal(run_id),
            active.fencing_token,
            uuid_sql_literal(run_id),
            uuid_sql_literal(run_id),
            uuid_sql_literal(node.organization_id),
            uuid_sql_literal(run_id),
            uuid_sql_literal(node.node_id),
            sql_literal(&snapshot_system_text),
            snapshot_tx_id,
            sql_literal(&snapshot_valid_text),
            task_version,
            agent_profile_version,
            sql_literal(&skill_references_text),
            sql_literal(&skills_lock),
            sql_literal(&agent_blob.s3_key),
            sql_literal(&agent_blob.sha256_hex),
            sql_literal(required_tier),
            sql_literal(&selected_sandbox_runtime),
            sql_literal(sandbox_attestation.as_str()),
            sql_literal(&policy_blob.s3_key),
            sql_literal(&canonical_policy_sha256),
            sql_literal(&workspace_repositories_text),
            sql_literal(&sandbox_image_digest),
            sql_literal(&prompt_blob.s3_key),
            sql_literal(&prompt_blob.sha256_hex),
            prompt_blob.size_bytes,
            uuid_sql_literal(run_id),
            sql_literal(&snapshot_system_text),
            sql_literal(&snapshot_valid_text),
            snapshot_tx_id,
            uuid_sql_literal(run_id),
        );
        let payload = json!({
            "run_id": run_id,
            "snapshot_system_time": snapshot_system_text,
            "snapshot_valid_time": snapshot_valid_text,
            "snapshot_tx_id": snapshot_tx_id,
            "s3_keys": pinned_keys,
            "selected_sandbox_runtime": selected_sandbox_runtime,
        })
        .to_string();
        let domain_events = vec![DomainEventInput {
            entity_type: "context_manifest".to_string(),
            entity_id: run_id,
            event_type: "context_manifest.created".to_string(),
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            payload: payload.clone(),
        }];
        let audit_events = vec![AuditEventInput {
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            action: "context_manifest.create".to_string(),
            resource_type: "context_manifest".to_string(),
            resource_id: Some(run_id),
            decision: "allow".to_string(),
            client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
            metadata: payload,
        }];
        match execute_domain_operation(
            &client,
            node.organization_id,
            &domain_sql,
            &domain_events,
            &audit_events,
        )
        .await
        {
            Ok(_) => {}
            Err(XtdbError::AssertConflict(_)) => {
                let rows = client
                    .query(
                        "SELECT CAST(context_manifest_id AS VARCHAR) AS context_manifest_id FROM runs WHERE _id = $1::UUID",
                        &[&run_id.to_string()],
                    )
                    .await
                    .map_err(grpc_error_from_xtdb)?;
                let manifest_id = rows.first().and_then(|row| {
                    row.try_get::<_, Option<String>>("context_manifest_id")
                        .ok()
                        .flatten()
                });
                if manifest_id.is_none() {
                    return Err(Status::failed_precondition(
                        "PrepareRunContext conflict: run is no longer leased with this fencing_token",
                    ));
                }
                let manifest = read_manifest(&client, run_id)
                    .await?
                    .ok_or_else(|| Status::internal("context_manifest missing after conflict"))?;
                let selected_runtime = active
                    .selected_sandbox_runtime
                    .clone()
                    .unwrap_or_else(|| manifest.selected_sandbox_runtime.clone());
                let response_manifest =
                    manifest_to_proto(&manifest, active.attempt, active.resume_count)?;
                let branches = manifest_branches(&manifest, active.task_id, active.attempt);
                return Ok(PrepareRunContextResponse {
                    manifest: Some(response_manifest),
                    attempt: u32::try_from(active.attempt)
                        .map_err(|_| Status::internal("attempt overflow"))?,
                    resume_count: u32::try_from(active.resume_count)
                        .map_err(|_| Status::internal("resume_count overflow"))?,
                    branches,
                    selected_sandbox_runtime: sandbox_runtime_to_proto(&selected_runtime)? as i32,
                    run_scoped_jwt,
                });
            }
            Err(error) => return Err(grpc_error_from_xtdb(error)),
        }

        // Fast-path two-phase pin; the Projector completes it on PG failure.
        self.pin_manifest_references(node.organization_id, run_id, &pinned_keys)
            .await;

        let manifest = ManifestRecord {
            organization_id: node.organization_id,
            run_id,
            assigned_node_id: Some(node.node_id),
            snapshot_system_time: snapshot_now,
            snapshot_tx_id,
            snapshot_valid_time: snapshot_now,
            task_version,
            agent_profile_version,
            skill_bundles_pinned: skill_references.clone(),
            skills_lock_sha256: skills_lock,
            agent_config_snapshot_s3_key: agent_blob.s3_key,
            agent_config_sha256: agent_blob.sha256_hex,
            required_isolation_tier: required_tier.to_string(),
            selected_sandbox_runtime: selected_sandbox_runtime.clone(),
            sandbox_attestation_status: sandbox_attestation.as_str().to_string(),
            effective_sandbox_policy_s3_key: policy_blob.s3_key,
            sandbox_policy_sha256: canonical_policy_sha256,
            workspace_repositories,
            sandbox_image_digest,
            memory_references: json!([]),
            secret_ids_bound: json!([]),
            secret_names_bound: Vec::new(),
            prompt_bundle_s3_key: prompt_blob.s3_key,
            prompt_bundle_sha256: prompt_blob.sha256_hex,
            prompt_bundle_size_bytes: prompt_blob.size_bytes,
        };
        let response_manifest = manifest_to_proto(&manifest, active.attempt, active.resume_count)?;
        let branches = manifest_branches(&manifest, active.task_id, active.attempt);
        Ok(PrepareRunContextResponse {
            manifest: Some(response_manifest),
            attempt: u32::try_from(active.attempt)
                .map_err(|_| Status::internal("attempt overflow"))?,
            resume_count: u32::try_from(active.resume_count)
                .map_err(|_| Status::internal("resume_count overflow"))?,
            branches,
            selected_sandbox_runtime: sandbox_runtime_to_proto(&selected_sandbox_runtime)? as i32,
            run_scoped_jwt,
        })
    }
}

impl WorkerGrpcService {
    async fn pin_workspace_snapshot_reference(&self, organization_id: Uuid, s3_key: &str) {
        if s3_key.is_empty() {
            return;
        }
        let Ok(Some((retention_days,))) =
            sqlx::query_as::<_, (i32,)>("SELECT retention_days FROM organizations WHERE id = $1")
                .bind(organization_id)
                .fetch_optional(self.iam.pools.admin())
                .await
        else {
            return;
        };
        let Ok(organization_core_id) = OrganizationId::from_uuid(organization_id) else {
            return;
        };
        let Ok(mut pin_tx) = self.begin_run_worker_tx(organization_core_id).await else {
            return;
        };
        let _ = sqlx::query(
            "UPDATE s3_blob_references \
             SET state = 'pinned', \
                 pinned_until = COALESCE(pinned_until, now() + ($2::BIGINT * interval '1 day')), \
                 pending_expires_at = NULL \
             WHERE organization_id = $1 AND s3_key = $3 AND state = 'pending'",
        )
        .bind(organization_id)
        .bind(i64::from(retention_days))
        .bind(s3_key)
        .execute(&mut *pin_tx)
        .await;
        let _ = pin_tx.commit().await;
    }

    async fn apply_pause_pg_transaction(
        &self,
        params: ApplyPausePgTransaction<'_>,
    ) -> Result<(), Status> {
        let ApplyPausePgTransaction {
            organization_id,
            run_id,
            queue_status,
            new_fencing_token,
            xtdb_tx_id,
            resume_increment,
            human_wait_timeout_sec,
        } = params;
        let organization_core_id = OrganizationId::from_uuid(organization_id)
            .map_err(|_| Status::internal("invalid node organization id"))?;
        let mut tx = self.begin_run_worker_tx(organization_core_id).await?;
        sqlx::query(
            "UPDATE run_queue SET status = $3, fencing_token = $4, \
             queue_version_tx_id = GREATEST(queue_version_tx_id, $5), \
             resume_count = resume_count + $6, \
             human_wait_expires_at = CASE WHEN $3 = 'paused_waiting_human' \
                 THEN now() + make_interval(secs => $7::DOUBLE PRECISION) ELSE NULL END, \
             claiming_node_id = NULL, claim_id = NULL, claim_expires_at = NULL \
             WHERE organization_id = $1 AND run_id = $2 AND fencing_token <= $4",
        )
        .bind(organization_id)
        .bind(run_id)
        .bind(queue_status)
        .bind(new_fencing_token)
        .bind(xtdb_tx_id)
        .bind(resume_increment)
        .bind(human_wait_timeout_sec as f64)
        .execute(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
            .bind(organization_id)
            .bind(run_id)
            .execute(&mut *tx)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))
    }

    async fn pause_run_for_human_impl(
        &self,
        node: &NodeIdentity,
        request: worker_v1::PauseRunForHumanRequest,
    ) -> Result<worker_v1::PauseRunForHumanResponse, Status> {
        let run_id = parse_run_id(&request.run_id)?;
        let transition_id = parse_transition_id(&request.transition_id)?;
        let expected_from =
            run_status_from_proto(request.expected_from_status, "expected_from_status")?;
        if expected_from != RunStatus::Running {
            return Err(Status::failed_precondition(
                "PauseRunForHuman requires expected_from_status = running",
            ));
        }
        if request.workspace_snapshot_s3_key.trim().is_empty() {
            return Err(protocol_error(
                "workspace_snapshot_s3_key must not be empty",
            ));
        }
        if request.workspace_snapshot_sha256.trim().is_empty() {
            return Err(protocol_error(
                "workspace_snapshot_sha256 must not be empty",
            ));
        }
        let client = xtdb_client_for(self, node.organization_id).await?;
        let journal_id = format!("{run_id}:{transition_id}");
        let journal_rows = client
            .query(
                "SELECT CAST(to_status AS VARCHAR) AS to_status, \
                 CAST(resulting_fencing_token AS BIGINT) AS resulting_fencing_token \
                 FROM run_transitions WHERE _id = $1::VARCHAR",
                &[&journal_id],
            )
            .await
            .map_err(grpc_error_from_xtdb)?;
        if let Some(row) = journal_rows.first() {
            let to_status: String = row_value(row, "to_status")?;
            let token: i64 = row_value(row, "resulting_fencing_token")?;
            return Ok(worker_v1::PauseRunForHumanResponse {
                run_id: run_id.to_string(),
                transition_id: transition_id.to_string(),
                status: run_status_to_proto(&to_status)? as i32,
                fencing_token: fencing_token_from_i64(token)?,
            });
        }
        let active = authorize_active_run(self, node, run_id, request.fencing_token).await?;
        if active.status != RunStatus::Running.as_str() {
            return Err(Status::failed_precondition(format!(
                "runs.status is '{}', expected 'running'",
                active.status
            )));
        }
        let approval_rows = client
            .query(
                "SELECT CAST(_id AS VARCHAR) AS id, CAST(status AS VARCHAR) AS status \
                 FROM approvals WHERE run_id = $1::UUID",
                &[&run_id.to_string()],
            )
            .await
            .map_err(grpc_error_from_xtdb)?;
        let mut pending_ids = Vec::new();
        let mut has_rejected = false;
        for row in &approval_rows {
            let status: String = row_value(row, "status")?;
            if status == "pending" {
                let id: String = row_value(row, "id")?;
                pending_ids.push(
                    Uuid::parse_str(&id)
                        .map_err(|_| Status::internal("invalid approval id in XTDB"))?,
                );
            } else if status == "rejected" {
                has_rejected = true;
            }
        }
        let outcome = if !pending_ids.is_empty() {
            "waiting_human"
        } else if has_rejected {
            "failed"
        } else {
            "queued"
        };
        let (layers, _agent_snapshot, _project_policy, _agent_policy) = load_policy_layers(
            self,
            &client,
            node.organization_id,
            active.project_id,
            active.agent_id,
        )
        .await?;
        let policy = effective_policy(&layers)?;
        let human_wait_timeout_sec = policy
            .resources
            .as_ref()
            .and_then(|resources| resources.human_wait_timeout_sec)
            .unwrap_or(86_400);
        let new_fencing_token = active
            .fencing_token
            .checked_add(1)
            .ok_or_else(|| Status::internal("fencing_token overflow"))?;
        let response = json!({
            "status": outcome,
            "outcome": outcome,
            "fencing_token": new_fencing_token,
        })
        .to_string();
        let event_payload = json!({
            "transition_id": transition_id,
            "outcome": outcome,
            "from_status": "running",
            "to_status": outcome,
            "fencing_token": new_fencing_token,
            "workspace_snapshot_s3_key": request.workspace_snapshot_s3_key,
            "s3_key": request.workspace_snapshot_s3_key,
            "human_wait_timeout_sec": human_wait_timeout_sec,
            "resume_count_incremented": outcome == "queued",
            "cause": match outcome {
                "queued" => "pause_lost_wakeup",
                "failed" => "pause_rejected_approval",
                _ => "pause_waiting_human",
            },
        })
        .to_string();
        let mut domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'running' AND fencing_token = {}::BIGINT), 'run fencing mismatch'; ",
            uuid_sql_literal(run_id),
            active.fencing_token,
        );
        match outcome {
            "waiting_human" => {
                domain_sql.push_str(&format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending'), 'lost wakeup: expected pending approval'; ",
                    uuid_sql_literal(run_id),
                ));
            }
            "queued" => {
                domain_sql.push_str(&format!(
                    "ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending'), 'lost wakeup: approval still pending'; \
                     ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'rejected'), 'pause cannot queue rejected approvals'; ",
                    uuid_sql_literal(run_id),
                    uuid_sql_literal(run_id),
                ));
            }
            _ => {
                domain_sql.push_str(&format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'rejected'), 'expected rejected approval'; ",
                    uuid_sql_literal(run_id),
                ));
            }
        }
        domain_sql.push_str(&format!(
            "UPDATE runs SET status = {}, fencing_token = {}::BIGINT, \
             workspace_snapshot_s3_key = {}, workspace_snapshot_sha256 = {}, \
             workspace_snapshot_size_bytes = {}::BIGINT WHERE _id = {}; ",
            sql_literal(outcome),
            new_fencing_token,
            sql_literal(&request.workspace_snapshot_s3_key),
            sql_literal(&request.workspace_snapshot_sha256),
            request.workspace_snapshot_size_bytes,
            uuid_sql_literal(run_id),
        ));
        if outcome == "failed" {
            domain_sql.push_str(&format!(
                "UPDATE tasks SET status = 'failed' WHERE _id = {}; \
                 UPDATE approvals SET status = 'expired' WHERE run_id = {} AND status = 'pending'; ",
                uuid_sql_literal(active.task_id),
                uuid_sql_literal(run_id),
            ));
        }
        if outcome == "waiting_human" {
            let deadline = Utc::now()
                + chrono::Duration::seconds(
                    i64::try_from(human_wait_timeout_sec).unwrap_or(i64::MAX),
                );
            let deadline_text = format_xtdb_timestamp(deadline);
            domain_sql.push_str(&format!(
                "UPDATE approvals SET expires_at = TIMESTAMP {} \
                 WHERE run_id = {} AND status = 'pending'; ",
                sql_literal(&deadline_text),
                uuid_sql_literal(run_id),
            ));
        }
        domain_sql.push_str(&format!(
            "INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, \
             transition_id: {}, from_status: 'running', to_status: {}, \
             resulting_fencing_token: {}::BIGINT, response: {} }};",
            sql_literal(&journal_id),
            uuid_sql_literal(node.organization_id),
            uuid_sql_literal(run_id),
            uuid_sql_literal(transition_id),
            sql_literal(outcome),
            new_fencing_token,
            sql_literal(&response),
        ));
        let event_type = match outcome {
            "waiting_human" => "run.paused",
            "queued" => "run.resumed",
            _ => "run.failed",
        };
        let audit_action = match outcome {
            "waiting_human" => "run.pause",
            "queued" => "run.resume_lost_wakeup",
            _ => "run.pause_failed",
        };
        let mut domain_events = vec![DomainEventInput {
            entity_type: "run".to_string(),
            entity_id: run_id,
            event_type: event_type.to_string(),
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            payload: event_payload.clone(),
        }];
        if outcome == "failed" {
            domain_events.push(DomainEventInput {
                entity_type: "task".to_string(),
                entity_id: active.task_id,
                event_type: "task.failed".to_string(),
                actor_type: WORKER_NODE_ACTOR.to_string(),
                actor_id: Some(node.node_id),
                payload: event_payload.clone(),
            });
            for pending_id in &pending_ids {
                domain_events.push(DomainEventInput {
                    entity_type: "approval".to_string(),
                    entity_id: *pending_id,
                    event_type: "approval.expired".to_string(),
                    actor_type: WORKER_NODE_ACTOR.to_string(),
                    actor_id: Some(node.node_id),
                    payload: event_payload.clone(),
                });
            }
        }
        let audit_events = vec![AuditEventInput {
            actor_type: WORKER_NODE_ACTOR.to_string(),
            actor_id: Some(node.node_id),
            action: audit_action.to_string(),
            resource_type: "run".to_string(),
            resource_id: Some(run_id),
            decision: "allow".to_string(),
            client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
            metadata: event_payload,
        }];
        let xtdb_tx_id = execute_domain_operation(
            &client,
            node.organization_id,
            &domain_sql,
            &domain_events,
            &audit_events,
        )
        .await
        .map_err(grpc_error_from_xtdb)?;
        // Step 5b: move the pause snapshot from pending to pinned. Fast path;
        // the Projector `s3_key` handler is the fallback on PG failure.
        self.pin_workspace_snapshot_reference(
            node.organization_id,
            &request.workspace_snapshot_s3_key,
        )
        .await;
        let queue_status = pause_queue_status(outcome);
        let resume_increment = i32::from(outcome == "queued");
        self.apply_pause_pg_transaction(ApplyPausePgTransaction {
            organization_id: node.organization_id,
            run_id,
            queue_status,
            new_fencing_token,
            xtdb_tx_id,
            resume_increment,
            human_wait_timeout_sec: i64::try_from(human_wait_timeout_sec).unwrap_or(i64::MAX),
        })
        .await?;
        let status =
            run_status_from_proto(run_status_to_proto(outcome)? as i32, "pause outcome status")?;
        Ok(worker_v1::PauseRunForHumanResponse {
            run_id: run_id.to_string(),
            transition_id: transition_id.to_string(),
            status: run_status_to_proto(status.as_str())? as i32,
            fencing_token: fencing_token_from_i64(new_fencing_token)?,
        })
    }

    async fn report_run_transition_impl(
        &self,
        node: &NodeIdentity,
        request: ReportRunTransitionRequest,
    ) -> Result<ReportRunTransitionResponse, Status> {
        let run_id = parse_run_id(&request.run_id)?;
        let transition_id = parse_transition_id(&request.transition_id)?;
        let expected_from =
            run_status_from_proto(request.expected_from_status, "expected_from_status")?;
        let to_status = run_status_from_proto(request.to_status, "to_status")?;
        expected_from
            .transition_to(to_status)
            .map_err(|error| Status::failed_precondition(error.message().to_string()))?;
        let client = xtdb_client_for(self, node.organization_id).await?;
        let journal_id = format!("{run_id}:{transition_id}");
        let journal_rows = client
            .query(
                "SELECT CAST(from_status AS VARCHAR) AS from_status, \
                 CAST(to_status AS VARCHAR) AS to_status, \
                 CAST(resulting_fencing_token AS BIGINT) AS resulting_fencing_token \
                 FROM run_transitions WHERE _id = $1::VARCHAR",
                &[&journal_id],
            )
            .await
            .map_err(grpc_error_from_xtdb)?;
        if let Some(row) = journal_rows.first() {
            let stored_to: String = row_value(row, "to_status")?;
            let resulting_fencing_token: i64 = row_value(row, "resulting_fencing_token")?;
            return Ok(ReportRunTransitionResponse {
                run_id: run_id.to_string(),
                transition_id: transition_id.to_string(),
                status: run_status_to_proto(&stored_to)? as i32,
                fencing_token: fencing_token_from_i64(resulting_fencing_token)?,
                replayed: true,
            });
        }
        let active = authorize_active_run(self, node, run_id, request.fencing_token).await?;
        if active.status != expected_from.as_str() {
            return Err(Status::failed_precondition(format!(
                "runs.status is '{}', expected '{expected_from}'",
                active.status
            )));
        }
        let mut effective_to = to_status;
        let mut task_failed = false;
        let mut attempt_update: Option<i32> = None;
        let mut backoff_seconds: Option<u64> = None;
        let mut retry_scheduled = false;
        let mut retry_on_agent_error = false;
        if to_status == RunStatus::Failed && expected_from == RunStatus::Running {
            let task_rows = client
                .query(
                    "SELECT CAST(retry_on_agent_error AS VARCHAR) AS retry_on_agent_error \
                     FROM tasks WHERE _id = $1::UUID",
                    &[&active.task_id.to_string()],
                )
                .await
                .map_err(grpc_error_from_xtdb)?;
            let retry = task_rows
                .first()
                .and_then(|row| {
                    row.try_get::<_, String>("retry_on_agent_error")
                        .ok()
                        .map(|value| value == "true")
                })
                .unwrap_or(false);
            retry_on_agent_error = retry;
            let attempt =
                u32::try_from(active.attempt).map_err(|_| Status::internal("negative attempt"))?;
            let max_attempts = u32::try_from(active.max_attempts)
                .map_err(|_| Status::internal("negative max_attempts"))?;
            let disposition = xfeat_core::classify_failure(
                xfeat_core::FailureKind::Agent,
                retry,
                attempt,
                max_attempts,
            )
            .map_err(|error| Status::invalid_argument(error.message().to_string()))?;
            effective_to = disposition.run_status;
            task_failed = disposition.task_status == xfeat_core::TaskStatus::Failed;
            if disposition.next_attempt != attempt {
                attempt_update = Some(
                    i32::try_from(disposition.next_attempt)
                        .map_err(|_| Status::internal("attempt overflow"))?,
                );
            }
            backoff_seconds = disposition.backoff_seconds;
            retry_scheduled = disposition.retry_scheduled;
        }
        if effective_to == RunStatus::TimedOut {
            task_failed = true;
        }
        let releasing = matches!(
            effective_to,
            RunStatus::WaitingHuman
                | RunStatus::Queued
                | RunStatus::Succeeded
                | RunStatus::Failed
                | RunStatus::Cancelled
                | RunStatus::TimedOut
        );
        let resulting_fencing_token = if releasing {
            active
                .fencing_token
                .checked_add(1)
                .ok_or_else(|| Status::internal("fencing_token overflow"))?
        } else {
            active.fencing_token
        };
        let response = json!({
            "run_id": run_id,
            "transition_id": transition_id,
            "status": effective_to.as_str(),
            "fencing_token": resulting_fencing_token,
        })
        .to_string();
        let payload = json!({
            "run_id": run_id,
            "transition_id": transition_id,
            "from_status": expected_from.as_str(),
            "to_status": effective_to.as_str(),
            "requested_to_status": to_status.as_str(),
            "fencing_token": resulting_fencing_token,
            "exit_code": request.exit_code,
            "error_summary": request.error_summary,
            "retry_on_agent_error": retry_on_agent_error,
            "retry_scheduled": retry_scheduled,
            "attempt_incremented": attempt_update.is_some(),
            "attempt": attempt_update.unwrap_or(active.attempt),
            "backoff_seconds": backoff_seconds,
        })
        .to_string();
        let needs_task_update =
            task_failed || effective_to != to_status || attempt_update.is_some();
        let (outcome_status, outcome_token, outcome_tx_id, replayed) = if needs_task_update {
            let mut domain_sql = format!(
                "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = {} AND fencing_token = {}::BIGINT), 'run transition fencing mismatch'; \
                 UPDATE runs SET status = {}, fencing_token = {}::BIGINT{} WHERE _id = {}; ",
                uuid_sql_literal(run_id),
                sql_literal(expected_from.as_str()),
                active.fencing_token,
                sql_literal(effective_to.as_str()),
                resulting_fencing_token,
                if effective_to == RunStatus::Queued || effective_to == RunStatus::TimedOut {
                    ", assigned_node_id = NULL, selected_sandbox_runtime = NULL"
                } else {
                    ""
                },
                uuid_sql_literal(run_id),
            );
            if task_failed {
                domain_sql.push_str(&format!(
                    "UPDATE tasks SET status = 'failed' WHERE _id = {}; ",
                    uuid_sql_literal(active.task_id),
                ));
            }
            domain_sql.push_str(&format!(
                "INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, \
                 transition_id: {}, from_status: {}, to_status: {}, resulting_fencing_token: {}::BIGINT, \
                 response: {} }};",
                sql_literal(&journal_id),
                uuid_sql_literal(node.organization_id),
                uuid_sql_literal(run_id),
                uuid_sql_literal(transition_id),
                sql_literal(expected_from.as_str()),
                sql_literal(effective_to.as_str()),
                resulting_fencing_token,
                sql_literal(&response),
            ));
            let event_type = if retry_scheduled {
                "run.requeued".to_string()
            } else {
                format!("run.{}", effective_to.as_str())
            };
            let mut domain_events = vec![DomainEventInput {
                entity_type: "run".to_string(),
                entity_id: run_id,
                event_type,
                actor_type: WORKER_NODE_ACTOR.to_string(),
                actor_id: Some(node.node_id),
                payload: payload.clone(),
            }];
            if task_failed {
                domain_events.push(DomainEventInput {
                    entity_type: "task".to_string(),
                    entity_id: active.task_id,
                    event_type: "task.failed".to_string(),
                    actor_type: WORKER_NODE_ACTOR.to_string(),
                    actor_id: Some(node.node_id),
                    payload: payload.clone(),
                });
            }
            let audit_events = vec![AuditEventInput {
                actor_type: WORKER_NODE_ACTOR.to_string(),
                actor_id: Some(node.node_id),
                action: format!("run.transition.{}", effective_to.as_str()),
                resource_type: "run".to_string(),
                resource_id: Some(run_id),
                decision: "allow".to_string(),
                client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
                metadata: payload,
            }];
            match execute_domain_operation(
                &client,
                node.organization_id,
                &domain_sql,
                &domain_events,
                &audit_events,
            )
            .await
            {
                Ok(tx_id) => (
                    effective_to.as_str().to_string(),
                    resulting_fencing_token,
                    tx_id,
                    false,
                ),
                Err(XtdbError::AssertConflict(_)) => {
                    let rows = client
                        .query(
                            "SELECT CAST(to_status AS VARCHAR) AS to_status, \
                             CAST(resulting_fencing_token AS BIGINT) AS resulting_fencing_token \
                             FROM run_transitions WHERE _id = $1::VARCHAR",
                            &[&journal_id],
                        )
                        .await
                        .map_err(grpc_error_from_xtdb)?;
                    if let Some(row) = rows.first() {
                        let stored_to: String = row_value(row, "to_status")?;
                        let token: i64 = row_value(row, "resulting_fencing_token")?;
                        return Ok(ReportRunTransitionResponse {
                            run_id: run_id.to_string(),
                            transition_id: transition_id.to_string(),
                            status: run_status_to_proto(&stored_to)? as i32,
                            fencing_token: fencing_token_from_i64(token)?,
                            replayed: true,
                        });
                    }
                    return Err(Status::failed_precondition(
                        "run transition fencing mismatch",
                    ));
                }
                Err(error) => return Err(grpc_error_from_xtdb(error)),
            }
        } else {
            let transition_request = RunTransitionRequest {
                organization_id: node.organization_id,
                actor_organization_member_id: active.triggered_by_organization_member_id,
                client_ip_hmac: GRPC_CLIENT_IP_HMAC.to_string(),
                run_id,
                transition_id,
                expected_from_status: expected_from.as_str().to_string(),
                to_status: effective_to.as_str().to_string(),
                worker_fencing_token: active.fencing_token,
                resulting_fencing_token,
                response,
                domain_event_type: format!("run.{}", effective_to.as_str()),
                payload,
                audit_action: format!("run.transition.{}", effective_to.as_str()),
            };
            let outcome = record_run_transition(&client, &transition_request)
                .await
                .map_err(grpc_error_from_xtdb)?;
            (
                outcome.to_status,
                outcome.resulting_fencing_token,
                outcome.tx_id.unwrap_or(0),
                outcome.replay,
            )
        };
        if !replayed {
            let organization_id = node_organization_id(node)?;
            let mut tx = self.begin_run_worker_tx(organization_id).await?;
            let max_attempts_exhausted =
                attempt_update.unwrap_or(active.attempt) >= active.max_attempts;
            let queue_status = transition_queue_status(&outcome_status, max_attempts_exhausted);
            sqlx::query(
                "UPDATE run_queue SET status = $3, fencing_token = $4, \
                 queue_version_tx_id = GREATEST(queue_version_tx_id, $5), \
                 attempt = COALESCE($6, attempt), \
                 visible_at = CASE WHEN $7::DOUBLE PRECISION IS NOT NULL \
                     THEN now() + make_interval(secs => $7::DOUBLE PRECISION) ELSE visible_at END, \
                 human_wait_expires_at = CASE WHEN $3 = 'paused_waiting_human' \
                     THEN human_wait_expires_at ELSE NULL END, \
                 claiming_node_id = CASE WHEN $3 IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter') \
                     THEN NULL ELSE claiming_node_id END, \
                 claim_id = CASE WHEN $3 IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter') \
                     THEN NULL ELSE claim_id END, \
                 claim_expires_at = CASE WHEN $3 IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter') \
                     THEN NULL ELSE claim_expires_at END \
                 WHERE organization_id = $1 AND run_id = $2 AND fencing_token <= $4",
            )
            .bind(node.organization_id)
            .bind(run_id)
            .bind(queue_status)
            .bind(outcome_token)
            .bind(outcome_tx_id)
            .bind(attempt_update)
            .bind(backoff_seconds.map(|value| value as f64))
            .execute(&mut *tx)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
            if releasing {
                sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
                    .bind(node.organization_id)
                    .bind(run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| Status::unavailable(error.to_string()))?;
            }
            tx.commit()
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
        }
        let status_proto = run_status_to_proto(&outcome_status)?;
        Ok(ReportRunTransitionResponse {
            run_id: run_id.to_string(),
            transition_id: transition_id.to_string(),
            status: status_proto as i32,
            fencing_token: fencing_token_from_i64(outcome_token)?,
            replayed,
        })
    }

    async fn extend_lease_impl(
        &self,
        node: &NodeIdentity,
        request: ExtendLeaseRequest,
    ) -> Result<ExtendLeaseResponse, Status> {
        let (run_id, _active) =
            authorize_run_request(self, node, &request.run_id, request.fencing_token).await?;
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let heartbeat_sql = format!(
            "UPDATE run_leases \
             SET lease_expires_at = now() + interval '{RUN_LEASE_TTL_SECONDS} seconds', heartbeat_at = now() \
             WHERE organization_id = $1 AND run_id = $2 AND node_id = $3 \
               AND lease_expires_at > now() \
             RETURNING lease_expires_at, cancel_requested"
        );
        let row: Option<(DateTime<Utc>, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(heartbeat_sql))
            .bind(node.organization_id)
            .bind(run_id)
            .bind(node.node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some((lease_expires_at, cancel_requested)) = row else {
            let _ = tx.rollback().await;
            return Err(Status::failed_precondition(
                "active run_leases row for this run/node is required",
            ));
        };
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        Ok(ExtendLeaseResponse {
            lease_expires_at: Some(proto_timestamp(lease_expires_at)),
            cancel_requested,
        })
    }

    async fn commit_usage_impl(
        &self,
        node: &NodeIdentity,
        request: CommitUsageRequest,
    ) -> Result<CommitUsageResponse, Status> {
        let run_id = parse_run_id(&request.run_id)?;
        if request.request_id.trim().is_empty() {
            return Err(protocol_error("attempt and request_id are required"));
        }
        let attempt =
            i32::try_from(request.attempt).map_err(|_| protocol_error("attempt overflow"))?;
        let actual_usd = request.actual_usd.trim().to_string();
        if actual_usd.is_empty()
            || !actual_usd
                .chars()
                .all(|character| character.is_ascii_digit() || character == '.')
        {
            return Err(protocol_error("actual_usd must be a non-negative decimal"));
        }
        let presented_fencing = i64::try_from(request.fencing_token)
            .map_err(|_| protocol_error("fencing_token overflow"))?;
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let row = sqlx::query(
            "SELECT id, CAST(fencing_token AS BIGINT) AS fencing_token, \
             CAST(status AS VARCHAR) AS status, CAST(actual_usd AS VARCHAR) AS actual_usd, \
             CAST(reserved_usd AS VARCHAR) AS reserved_usd, reserved_budget_ids \
             FROM usage_events \
             WHERE organization_id = $1 AND run_id = $2 AND attempt = $3 AND request_id = $4 \
             FOR UPDATE",
        )
        .bind(node.organization_id)
        .bind(run_id)
        .bind(attempt)
        .bind(&request.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        let Some(row) = row else {
            let _ = tx.rollback().await;
            return Err(Status::not_found("usage reservation not found"));
        };
        let usage_event_id: Uuid = pg_row_value(&row, "id")?;
        let stored_fencing: i64 = pg_row_value(&row, "fencing_token")?;
        let stored_status: String = pg_row_value(&row, "status")?;
        let stored_actual_usd: String = pg_row_value(&row, "actual_usd")?;
        let reserved_usd: String = pg_row_value(&row, "reserved_usd")?;
        let reserved_budget_ids: Vec<Uuid> = pg_row_value(&row, "reserved_budget_ids")?;
        if stored_fencing != presented_fencing {
            let _ = tx.rollback().await;
            return Err(Status::failed_precondition(
                "fencing_token does not match the stored usage reservation",
            ));
        }
        let (status_value, response_actual, proto_status) = match stored_status.as_str() {
            "committed" => (
                "committed",
                stored_actual_usd.clone(),
                worker_v1::UsageEventStatus::Committed,
            ),
            "committed_late" => (
                "committed_late",
                stored_actual_usd.clone(),
                worker_v1::UsageEventStatus::CommittedLate,
            ),
            "reserved" | "released" => {
                let late = stored_status == "released";
                let new_status = if late { "committed_late" } else { "committed" };
                let proto = if late {
                    worker_v1::UsageEventStatus::CommittedLate
                } else {
                    worker_v1::UsageEventStatus::Committed
                };
                sqlx::query(
                    "UPDATE usage_events \
                     SET status = $2, actual_usd = $3::NUMERIC, input_tokens = $4, \
                         output_tokens = $5, turns = $6 \
                     WHERE id = $1",
                )
                .bind(usage_event_id)
                .bind(new_status)
                .bind(&actual_usd)
                .bind(
                    i64::try_from(request.input_tokens)
                        .map_err(|_| protocol_error("input_tokens overflow"))?,
                )
                .bind(
                    i64::try_from(request.output_tokens)
                        .map_err(|_| protocol_error("output_tokens overflow"))?,
                )
                .bind(i64::from(request.turns))
                .execute(&mut *tx)
                .await
                .map_err(|error| {
                    if error
                        .as_database_error()
                        .and_then(|database_error| database_error.code())
                        .as_deref()
                        == Some("22P02")
                    {
                        Status::invalid_argument("actual_usd is not a valid numeric value")
                    } else {
                        Status::unavailable(error.to_string())
                    }
                })?;
                if late {
                    sqlx::query(
                        "UPDATE budgets \
                         SET spent_usd = spent_usd + $2::NUMERIC, \
                             spent_tokens = spent_tokens + $3, \
                             spent_turns = spent_turns + $4, \
                             updated_at = now() \
                         WHERE organization_id = $1 AND id = ANY($5)",
                    )
                    .bind(node.organization_id)
                    .bind(&actual_usd)
                    .bind(
                        i64::try_from(request.input_tokens).unwrap_or(0)
                            + i64::try_from(request.output_tokens).unwrap_or(0),
                    )
                    .bind(i64::from(request.turns))
                    .bind(&reserved_budget_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| Status::unavailable(error.to_string()))?;
                } else {
                    sqlx::query(
                        "UPDATE budgets \
                         SET reserved_usd = GREATEST(reserved_usd - $2::NUMERIC, 0), \
                             spent_usd = spent_usd + $3::NUMERIC, \
                             spent_tokens = spent_tokens + $4, \
                             spent_turns = spent_turns + $5, \
                             updated_at = now() \
                         WHERE organization_id = $1 AND id = ANY($6)",
                    )
                    .bind(node.organization_id)
                    .bind(&reserved_usd)
                    .bind(&actual_usd)
                    .bind(
                        i64::try_from(request.input_tokens).unwrap_or(0)
                            + i64::try_from(request.output_tokens).unwrap_or(0),
                    )
                    .bind(i64::from(request.turns))
                    .bind(&reserved_budget_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| Status::unavailable(error.to_string()))?;
                }
                (new_status, actual_usd.clone(), proto)
            }
            other => {
                let _ = tx.rollback().await;
                return Err(Status::failed_precondition(format!(
                    "usage event cannot be committed from status '{other}'"
                )));
            }
        };
        let _ = status_value;
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        Ok(CommitUsageResponse {
            usage_event_id: usage_event_id.to_string(),
            status: proto_status as i32,
            actual_usd: response_actual,
            fencing_token: fencing_token_from_i64(stored_fencing)?,
        })
    }

    async fn get_artifact_upload_url_impl(
        &self,
        node: &NodeIdentity,
        request: worker_v1::GetArtifactUploadUrlRequest,
    ) -> Result<worker_v1::GetArtifactUploadUrlResponse, Status> {
        let (run_id, _active) =
            authorize_run_request(self, node, &request.run_id, request.fencing_token).await?;
        let upload_id = request.upload_id.trim().to_string();
        if upload_id.is_empty()
            || upload_id.len() > 128
            || upload_id.chars().any(|character| {
                !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
            })
        {
            return Err(protocol_error(
                "upload_id must be 1..=128 ASCII letters, digits, '-' or '_'",
            ));
        }
        if request.artifact_kind.trim().is_empty() {
            return Err(protocol_error("artifact_kind must not be empty"));
        }
        if request.content_length == 0 {
            return Err(protocol_error("content_length must be greater than zero"));
        }
        let expected_sha256 = request.sha256.trim().to_ascii_lowercase();
        if expected_sha256.is_empty()
            || !expected_sha256.len().is_multiple_of(2)
            || !expected_sha256
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(protocol_error("sha256 must be a hexadecimal digest"));
        }
        let blob_store = self
            .blob_store
            .as_ref()
            .ok_or_else(|| Status::unavailable("blob store is not configured"))?;
        let staging_suffix = format!("staging/{run_id}/{upload_id}");
        let staging_object_key = organization_blob_key(node.organization_id, &staging_suffix)
            .map_err(|error| Status::internal(format!("invalid staging object key: {error}")))?;
        {
            let uploads = self
                .artifact_uploads
                .lock()
                .map_err(|_| Status::internal("artifact upload registry lock poisoned"))?;
            if uploads.contains_key(&(node.organization_id, upload_id.clone())) {
                return Err(Status::already_exists(
                    "upload_id was already issued for this organization",
                ));
            }
        }
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let inserted: Option<i32> = sqlx::query_scalar(
            "INSERT INTO s3_blob_references \
             (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
             VALUES ($1, $2, 'artifact_upload', $3, 'pending', now() + interval '24 hours') \
             ON CONFLICT (organization_id, s3_key, entity_type, entity_id) DO NOTHING \
             RETURNING 1",
        )
        .bind(node.organization_id)
        .bind(&staging_object_key)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        if inserted.is_none() {
            let _ = tx.rollback().await;
            return Err(Status::already_exists(
                "staging upload key already exists or was issued",
            ));
        }
        tx.commit()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let expires_in = Duration::from_secs(900);
        let content_length_text = request.content_length.to_string();
        let upload_url = blob_store
            .s3()
            .presigned_put_url(
                &staging_object_key,
                expires_in,
                &[("content-length", content_length_text.as_str())],
            )
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let issued_at = Utc::now();
        let response = worker_v1::GetArtifactUploadUrlResponse {
            upload_id: upload_id.clone(),
            s3_key: staging_object_key.clone(),
            upload_url,
            required_headers: HashMap::from([("Content-Length".to_string(), content_length_text)]),
            expires_at: Some(proto_timestamp(issued_at + chrono::Duration::seconds(900))),
        };
        let mut uploads = self
            .artifact_uploads
            .lock()
            .map_err(|_| Status::internal("artifact upload registry lock poisoned"))?;
        uploads.insert(
            (node.organization_id, upload_id.clone()),
            ArtifactUploadRecord {
                organization_id: node.organization_id,
                run_id,
                upload_id,
                artifact_kind: request.artifact_kind,
                content_length: request.content_length,
                expected_sha256,
                staging_object_key,
                issued_at,
                buffer: Vec::new(),
            },
        );
        Ok(response)
    }

    async fn upload_artifact_chunk_impl(
        &self,
        node: &NodeIdentity,
        request: worker_v1::UploadArtifactChunkRequest,
    ) -> Result<worker_v1::UploadArtifactChunkResponse, Status> {
        let (run_id, _active) =
            authorize_run_request(self, node, &request.run_id, request.fencing_token).await?;
        let upload_id = request.upload_id.trim().to_string();
        if upload_id.is_empty() {
            return Err(protocol_error("upload_id must not be empty"));
        }
        let mut completed_upload: Option<ArtifactUploadRecord> = None;
        let uploaded_bytes;
        {
            let mut uploads = self
                .artifact_uploads
                .lock()
                .map_err(|_| Status::internal("artifact upload registry lock poisoned"))?;
            let Some(record) = uploads.get_mut(&(node.organization_id, upload_id.clone())) else {
                return Err(Status::not_found("artifact upload was not issued"));
            };
            if record.run_id != run_id {
                return Err(Status::failed_precondition("upload belongs to another run"));
            }
            if request.offset != record.buffer.len() as u64 {
                return Err(Status::invalid_argument(
                    "chunk offset does not match uploaded bytes",
                ));
            }
            if record.buffer.len() as u64 + request.data.len() as u64 > record.content_length {
                return Err(Status::invalid_argument(
                    "chunk exceeds declared content_length",
                ));
            }
            record.buffer.extend_from_slice(&request.data);
            uploaded_bytes = record.buffer.len() as u64;
            if request.final_chunk {
                let actual_sha256 = super::ca::sha256_hex(&record.buffer);
                if uploaded_bytes != record.content_length {
                    return Err(Status::failed_precondition(
                        "final chunk does not match declared content_length",
                    ));
                }
                let expected_sha = request
                    .sha256
                    .as_deref()
                    .map(|value| value.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| record.expected_sha256.clone());
                if actual_sha256 != expected_sha || actual_sha256 != record.expected_sha256 {
                    return Err(Status::failed_precondition(
                        "server-side sha256 verification failed",
                    ));
                }
                completed_upload = uploads.remove(&(node.organization_id, upload_id.clone()));
            }
        }
        let Some(record) = completed_upload else {
            return Ok(worker_v1::UploadArtifactChunkResponse {
                upload_id,
                uploaded_bytes,
                completed: false,
                s3_key: None,
            });
        };
        let blob_store = self
            .blob_store
            .as_ref()
            .ok_or_else(|| Status::unavailable("blob store is not configured"))?;
        let organization_id = node_organization_id(node)?;
        let stored = blob_store
            .put_pending(
                BlobStoreContext {
                    organization_id,
                    principal: TenantPrincipal::RunWorker,
                },
                "artifact",
                run_id,
                &format!("artifacts/{run_id}/{}", record.upload_id),
                &record.buffer,
            )
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        Ok(worker_v1::UploadArtifactChunkResponse {
            upload_id: record.upload_id,
            uploaded_bytes,
            completed: true,
            s3_key: Some(stored.s3_key),
        })
    }

    async fn fetch_run_secrets_impl(
        &self,
        node: &NodeIdentity,
        request: worker_v1::FetchRunSecretsRequest,
    ) -> Result<worker_v1::FetchRunSecretsResponse, Status> {
        const SECRET_ACCESS_DENIED_MESSAGE: &str = "requested secret is not available for this run";
        let secret_denied = || Status::permission_denied(SECRET_ACCESS_DENIED_MESSAGE);
        let run_id = parse_run_id(&request.run_id)?;
        let active = authorize_active_run(self, node, run_id, request.fencing_token).await?;
        if node.scope == "personal_local" {
            return Err(Status::permission_denied(
                "corporate secrets are not available on personal_local nodes",
            ));
        }
        if active.status != "leased" && active.status != "running" {
            return Err(Status::failed_precondition(
                "FetchRunSecrets requires an active leased or running run",
            ));
        }
        let backend = self
            .secret_backend
            .clone()
            .or_else(|| self.iam.secret_backend.clone())
            .ok_or_else(|| Status::unavailable("secret backend is not configured"))?;
        let organization_policy = load_organization_policy(self, node.organization_id).await?;
        let internal_egress_allowlist = parse_internal_egress_allowlist_policy_value(
            &organization_policy.policy,
        )
        .map_err(|_| Status::failed_precondition("stored internal egress allowlist is invalid"))?;
        let platform_egress_policy = worker_v1::PlatformEgressPolicySnapshot {
            denylist_cidrs: self.iam.platform_egress_policy.effective_denylist_cidrs(),
            allowlist_cidrs: self.iam.platform_egress_policy.operator_allowlist_cidrs(),
        };
        let internal_egress_allowlist_proto: Vec<worker_v1::InternalEgressAllowlistEntry> =
            internal_egress_allowlist
                .iter()
                .map(|entry| worker_v1::InternalEgressAllowlistEntry {
                    hostname: entry.hostname.clone(),
                    pinned_ip_cidr: entry.pinned_ip_cidr.clone(),
                    port: u32::from(entry.port),
                })
                .collect();
        if request.secret_ids.is_empty() {
            return Ok(worker_v1::FetchRunSecretsResponse {
                secrets: Vec::new(),
                platform_egress_policy: Some(platform_egress_policy),
                internal_egress_allowlist: internal_egress_allowlist_proto,
            });
        }
        let mut requested_ids: Vec<Uuid> = Vec::with_capacity(request.secret_ids.len());
        for text in &request.secret_ids {
            let secret_id = Uuid::parse_str(text).map_err(|_| secret_denied())?;
            if !requested_ids.contains(&secret_id) {
                requested_ids.push(secret_id);
            }
        }
        let organization_id = node_organization_id(node)?;
        let mut tx = self.begin_run_worker_tx(organization_id).await?;
        let rows: Vec<RunSecretRow> = sqlx::query_as(
            "SELECT id, project_id, shareable_with_project_ids, delivery_mode, \
             allowed_hosts, dek_encrypted, ciphertext, nonce, key_version \
             FROM secrets WHERE id = ANY($1::UUID[])",
        )
        .bind(&requested_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        let grant_rows: Vec<Vec<Uuid>> = sqlx::query_scalar(
            "SELECT allowed_secret_ids FROM agent_grants \
             WHERE organization_id = $1::UUID AND agent_id = $2::UUID \
               AND $3::UUID = ANY(project_ids) \
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(organization_id.as_uuid())
        .bind(active.agent_id)
        .bind(active.project_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
        tx.rollback()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        if rows.len() != requested_ids.len() {
            return Err(secret_denied());
        }
        let mut by_id: HashMap<Uuid, RunSecretRow> = HashMap::with_capacity(rows.len());
        for row in rows {
            by_id.insert(row.id, row);
        }
        let mut grant_union: BTreeSet<Uuid> = BTreeSet::new();
        for allowed in grant_rows {
            grant_union.extend(allowed);
        }
        for secret_id in &requested_ids {
            let Some(row) = by_id.get(secret_id) else {
                return Err(secret_denied());
            };
            if row.delivery_mode == "webhook_signing" {
                return Err(secret_denied());
            }
            if !matches!(
                row.delivery_mode.as_str(),
                "egress_proxy" | "git_gateway" | "ssh_signing_proxy"
            ) {
                return Err(secret_denied());
            }
            let project_allowed = row.project_id == Some(active.project_id)
                || (row.project_id.is_none()
                    && row.shareable_with_project_ids.contains(&active.project_id));
            if !project_allowed {
                return Err(secret_denied());
            }
            if !grant_union.is_empty() && !grant_union.contains(secret_id) {
                return Err(secret_denied());
            }
        }
        let client = xtdb_client_for(self, node.organization_id).await?;
        let (layers, _agent_snapshot, _project_policy, _agent_policy) = load_policy_layers(
            self,
            &client,
            node.organization_id,
            active.project_id,
            active.agent_id,
        )
        .await?;
        let policy = effective_policy(&layers)?;
        let mut bindings_by_secret: HashMap<Uuid, Vec<worker_v1::RunSecretBinding>> =
            HashMap::new();
        if let Some(network) = policy.network.as_ref()
            && let Some(secret_bindings) = network.secret_proxy_bindings.as_ref()
        {
            for binding in secret_bindings {
                let upstream = binding.parsed_upstream().map_err(|_| {
                    Status::failed_precondition("stored secret proxy binding is invalid")
                })?;
                let Some(row) = by_id.get(&binding.secret_id.as_uuid()) else {
                    continue;
                };
                if !allowed_hosts_allows(
                    &row.allowed_hosts,
                    &upstream.scheme,
                    &upstream.host,
                    upstream.port,
                ) {
                    return Err(Status::failed_precondition(
                        "secret proxy binding target is not allowed by secret allowed_hosts",
                    ));
                }
                bindings_by_secret
                    .entry(binding.secret_id.as_uuid())
                    .or_default()
                    .push(worker_v1::RunSecretBinding {
                        binding_id: binding.local_upstream_env.clone(),
                        mode: binding_mode_proto(binding.mode) as i32,
                        local_upstream_env: binding.local_upstream_env.clone(),
                        upstream_url: binding.upstream_url.clone(),
                        inject_header: binding.inject_header.clone(),
                    });
            }
        }
        let mut staged: Vec<StagedRunSecret> = Vec::with_capacity(requested_ids.len());
        for secret_id in requested_ids {
            let row = by_id.get(&secret_id).ok_or_else(secret_denied)?;
            let key_version = key_version_from_i32(row.key_version)
                .map_err(|_| Status::failed_precondition("stored secret key_version is invalid"))?;
            let aad = SecretAad::Secrets {
                organization_id: node.organization_id,
                project_id: row.project_id,
                secret_id,
                key_version,
            };
            let encrypted = EncryptedSecret::new(
                row.ciphertext.clone(),
                row.nonce.clone(),
                row.dek_encrypted.clone(),
                key_version,
            );
            let plaintext = backend.decrypt_secret(&aad, &encrypted).map_err(|_| {
                Status::failed_precondition("requested secret could not be decrypted")
            })?;
            let delivery_mode = match row.delivery_mode.as_str() {
                "egress_proxy" => worker_v1::SecretDeliveryMode::EgressProxy,
                "git_gateway" => worker_v1::SecretDeliveryMode::GitGateway,
                "ssh_signing_proxy" => worker_v1::SecretDeliveryMode::SshSigningProxy,
                _ => return Err(secret_denied()),
            };
            let run_bindings = bindings_by_secret.remove(&secret_id).unwrap_or_default();
            staged.push(StagedRunSecret {
                secret_id,
                delivery_mode,
                // Zeroizing buffer zeroizes every earlier decryption on any
                // later error before the response is built.
                plaintext: plaintext.into_zeroizing(),
                allowed_hosts: row.allowed_hosts.clone(),
                bindings: run_bindings,
                key_version,
            });
        }
        let mut secrets = Vec::with_capacity(staged.len());
        for mut entry in staged {
            // Move the buffer into the successful proto response without an
            // extra copy; tonic/prost serialization copies are the documented
            // residual response-memory boundary.
            let secret_value = std::mem::take(&mut *entry.plaintext);
            let first_binding = entry.bindings.first();
            secrets.push(worker_v1::RunSecret {
                secret_id: entry.secret_id.to_string(),
                delivery_mode: entry.delivery_mode as i32,
                secret_value,
                allowed_hosts: entry.allowed_hosts,
                local_upstream_env: first_binding.map(|binding| binding.local_upstream_env.clone()),
                upstream_url: first_binding.map(|binding| binding.upstream_url.clone()),
                inject_header: first_binding.map(|binding| binding.inject_header.clone()),
                expires_at: None,
                key_version: entry.key_version,
                secret_proxy_bindings: entry.bindings,
            });
        }
        Ok(worker_v1::FetchRunSecretsResponse {
            secrets,
            platform_egress_policy: Some(platform_egress_policy),
            internal_egress_allowlist: internal_egress_allowlist_proto,
        })
    }

    async fn require_active_skeleton(
        &self,
        node: &NodeIdentity,
        run_id: &str,
        fencing_token: u64,
        rpc: &str,
    ) -> Result<(), Status> {
        let run_id = parse_run_id(run_id)?;
        let _ = authorize_active_run(self, node, run_id, fencing_token).await?;
        Err(Status::unimplemented(format!(
            "{rpc} is a v0.1 skeleton after active-run fencing check"
        )))
    }
}

fn isolation_tier_rank(value: &str) -> Result<u8, xfeat_core::AppError> {
    IsolationTier::parse(value).map(IsolationTier::rank)
}

fn claim_cleanup_queue_status(status: &str) -> Option<&'static str> {
    let run_status = RunStatus::parse(status).ok()?;
    if run_status == RunStatus::WaitingHuman || run_status.is_terminal() {
        Some(run_status.to_run_queue_status(false).as_str())
    } else {
        None
    }
}

fn pause_queue_status(outcome: &str) -> &'static str {
    RunStatus::parse(outcome)
        .map(|status| status.to_run_queue_status(false).as_str())
        .unwrap_or("completed")
}

fn transition_queue_status(outcome_status: &str, max_attempts_exhausted: bool) -> &'static str {
    RunStatus::parse(outcome_status)
        .map(|status| status.to_run_queue_status(max_attempts_exhausted).as_str())
        .unwrap_or("completed")
}

type BoxStream = Pin<Box<dyn Stream<Item = Result<StreamRunIoResponse, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl WorkerService for WorkerGrpcService {
    async fn enroll_node(
        &self,
        request: Request<EnrollNodeRequest>,
    ) -> Result<Response<EnrollNodeResponse>, Status> {
        self.enroll_node_impl(request).await
    }

    async fn renew_node_cert(
        &self,
        request: Request<RenewNodeCertRequest>,
    ) -> Result<Response<RenewNodeCertResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(self.renew_node_cert_impl(&node, body).await?))
    }

    async fn heartbeat_node(
        &self,
        request: Request<HeartbeatNodeRequest>,
    ) -> Result<Response<HeartbeatNodeResponse>, Status> {
        let node = require_node(&request)?;
        let _ = request.into_inner();
        Ok(Response::new(self.heartbeat_node_impl(&node).await?))
    }

    async fn claim_run(
        &self,
        request: Request<ClaimRunRequest>,
    ) -> Result<Response<ClaimRunResponse>, Status> {
        let node = require_node(&request)?;
        let _ = request.into_inner();
        let run = self.claim_run_impl(&node).await?;
        Ok(Response::new(ClaimRunResponse { run }))
    }

    async fn prepare_run_context(
        &self,
        request: Request<PrepareRunContextRequest>,
    ) -> Result<Response<PrepareRunContextResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.prepare_run_context_impl(&node, body).await?,
        ))
    }

    async fn register_workspace_base_bundle(
        &self,
        request: Request<RegisterWorkspaceBaseBundleRequest>,
    ) -> Result<Response<RegisterWorkspaceBaseBundleResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        self.require_active_skeleton(
            &node,
            &body.run_id,
            body.fencing_token,
            "RegisterWorkspaceBaseBundle",
        )
        .await?;
        Err(Status::unimplemented("RegisterWorkspaceBaseBundle"))
    }

    async fn extend_lease(
        &self,
        request: Request<ExtendLeaseRequest>,
    ) -> Result<Response<ExtendLeaseResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(self.extend_lease_impl(&node, body).await?))
    }

    async fn pause_run_for_human(
        &self,
        request: Request<worker_v1::PauseRunForHumanRequest>,
    ) -> Result<Response<worker_v1::PauseRunForHumanResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.pause_run_for_human_impl(&node, body).await?,
        ))
    }

    async fn report_run_transition(
        &self,
        request: Request<ReportRunTransitionRequest>,
    ) -> Result<Response<ReportRunTransitionResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.report_run_transition_impl(&node, body).await?,
        ))
    }

    async fn reserve_budget(
        &self,
        request: Request<worker_v1::ReserveBudgetRequest>,
    ) -> Result<Response<worker_v1::ReserveBudgetResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        self.require_active_skeleton(&node, &body.run_id, body.fencing_token, "ReserveBudget")
            .await?;
        Err(Status::unimplemented("ReserveBudget"))
    }

    async fn extend_budget_reservation(
        &self,
        request: Request<worker_v1::ExtendBudgetReservationRequest>,
    ) -> Result<Response<worker_v1::ExtendBudgetReservationResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        self.require_active_skeleton(
            &node,
            &body.run_id,
            body.fencing_token,
            "ExtendBudgetReservation",
        )
        .await?;
        Err(Status::unimplemented("ExtendBudgetReservation"))
    }

    async fn commit_usage(
        &self,
        request: Request<CommitUsageRequest>,
    ) -> Result<Response<CommitUsageResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(self.commit_usage_impl(&node, body).await?))
    }

    async fn fetch_run_secrets(
        &self,
        request: Request<worker_v1::FetchRunSecretsRequest>,
    ) -> Result<Response<worker_v1::FetchRunSecretsResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.fetch_run_secrets_impl(&node, body).await?,
        ))
    }

    async fn get_artifact_upload_url(
        &self,
        request: Request<worker_v1::GetArtifactUploadUrlRequest>,
    ) -> Result<Response<worker_v1::GetArtifactUploadUrlResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.get_artifact_upload_url_impl(&node, body).await?,
        ))
    }

    async fn upload_artifact_chunk(
        &self,
        request: Request<worker_v1::UploadArtifactChunkRequest>,
    ) -> Result<Response<worker_v1::UploadArtifactChunkResponse>, Status> {
        let node = require_node(&request)?;
        let body = request.into_inner();
        Ok(Response::new(
            self.upload_artifact_chunk_impl(&node, body).await?,
        ))
    }

    type StreamRunIOStream = BoxStream;

    async fn stream_run_io(
        &self,
        request: Request<tonic::Streaming<StreamRunIoRequest>>,
    ) -> Result<Response<Self::StreamRunIOStream>, Status> {
        let node = require_node(&request)?;
        let mut stream = request.into_inner();
        let Some(first) = stream.message().await? else {
            return Err(Status::invalid_argument(
                "StreamRunIO must begin with RunIoOpen",
            ));
        };
        let open = match first.body {
            Some(worker_v1::stream_run_io_request::Body::Open(open)) => open,
            _ => {
                return Err(Status::invalid_argument(
                    "StreamRunIO must begin with RunIoOpen",
                ));
            }
        };
        let (run_id, active) =
            authorize_run_request(self, &node, &open.run_id, open.fencing_token).await?;
        if !open.run_scoped_jwt.is_empty() {
            let run_core_id =
                RunId::from_uuid(run_id).map_err(|_| Status::internal("run_id is not UUIDv7"))?;
            self.jwt_keyring
                .verify_for_run(&open.run_scoped_jwt, run_core_id, open.fencing_token)
                .map_err(|error| Status::unauthenticated(error.to_string()))?;
        }
        let _ = active;
        let service = self.clone();
        let organization_id = node.organization_id;
        let node_id = node.node_id;
        let (sender, receiver) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok(organization_core_id) = OrganizationId::from_uuid(organization_id) {
                let Ok(mut tx) = service.begin_run_worker_tx(organization_core_id).await else {
                    break;
                };
                let lease: Option<(bool, bool)> = sqlx::query_as(
                    "SELECT cancel_requested, lease_expires_at > now() \
                     FROM run_leases \
                     WHERE organization_id = $1 AND run_id = $2 AND node_id = $3",
                )
                .bind(organization_id)
                .bind(run_id)
                .bind(node_id)
                .fetch_optional(&mut *tx)
                .await
                .ok()
                .flatten();
                let _ = tx.rollback().await;
                let Some((cancel_requested, lease_active)) = lease else {
                    break;
                };
                if cancel_requested {
                    let _ = sender
                        .send(Ok(StreamRunIoResponse {
                            body: Some(worker_v1::stream_run_io_response::Body::CancelRun(
                                worker_v1::CancelRun {
                                    reason: "cancel_requested".to_string(),
                                },
                            )),
                        }))
                        .await;
                    break;
                }
                if !lease_active {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    message = stream.message() => {
                        match message {
                            Ok(Some(_)) => {}
                            _ => break,
                        }
                    }
                }
            }
        });
        let output = tokio_stream::wrappers::ReceiverStream::new(receiver);
        Ok(Response::new(Box::pin(output) as BoxStream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_or_panic<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected Ok, got {error:?}"),
        }
    }

    fn status_error<T>(result: Result<T, Status>) -> Status {
        let Err(error) = result else {
            panic!("expected gRPC status error");
        };
        error
    }

    #[test]
    fn proto_conversion_helpers_map_wire_values_and_preserve_errors() {
        assert_eq!(
            value_or_panic(sandbox_runtime_from_proto(
                worker_v1::SandboxRuntime::Kata as i32
            )),
            SandboxRuntime::Kata
        );
        assert_eq!(
            value_or_panic(sandbox_runtime_from_proto(
                worker_v1::SandboxRuntime::WindowsWhp as i32
            )),
            SandboxRuntime::WindowsWhp
        );
        for invalid in [worker_v1::SandboxRuntime::Unspecified as i32, 99] {
            let error = status_error(sandbox_runtime_from_proto(invalid));
            assert_eq!(error.code(), tonic::Code::Unauthenticated);
            assert_eq!(error.message(), "invalid node enrollment request");
        }

        assert_eq!(
            value_or_panic(agent_runtime_from_proto(
                worker_v1::AgentRuntimeKind::OpencodeCli as i32
            )),
            AgentRuntimeKind::OpenCodeCli
        );
        for invalid in [worker_v1::AgentRuntimeKind::Unspecified as i32, 99] {
            let error = status_error(agent_runtime_from_proto(invalid));
            assert_eq!(error.code(), tonic::Code::Unauthenticated);
            assert_eq!(error.message(), "invalid node enrollment request");
        }

        assert_eq!(
            value_or_panic(isolation_tier_from_str("userspace_kernel")),
            worker_v1::IsolationTier::UserspaceKernel
        );
        assert_eq!(
            value_or_panic(isolation_tier_from_str("microvm")),
            worker_v1::IsolationTier::Microvm
        );
        let error = status_error(isolation_tier_from_str("host_direct"));
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "unknown isolation tier 'host_direct'");

        assert_eq!(
            value_or_panic(sandbox_runtime_to_proto("docker_sandbox")),
            worker_v1::SandboxRuntime::DockerSandbox
        );
        let error = status_error(sandbox_runtime_to_proto("Kata"));
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "unknown sandbox runtime 'Kata'");

        assert_eq!(
            value_or_panic(agent_runtime_to_proto("opencode_cli")),
            worker_v1::AgentRuntimeKind::OpencodeCli
        );
        let error = status_error(agent_runtime_to_proto("CODEX_CLI"));
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "unknown agent runtime 'CODEX_CLI'");

        assert_eq!(
            value_or_panic(attestation_to_proto("operator_managed")),
            worker_v1::SandboxAttestationStatus::OperatorManaged
        );
        let error = status_error(attestation_to_proto("Attested"));
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "unknown attestation status 'Attested'");

        assert_eq!(
            value_or_panic(run_status_from_proto(
                worker_v1::RunStatus::TimedOut as i32,
                "to_status"
            )),
            RunStatus::TimedOut
        );
        let unspecified = status_error(run_status_from_proto(0, "to_status"));
        assert_eq!(unspecified.code(), tonic::Code::InvalidArgument);
        assert_eq!(unspecified.message(), "to_status is required");
        let invalid = status_error(run_status_from_proto(99, "expected_from_status"));
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        assert_eq!(invalid.message(), "invalid expected_from_status");

        assert_eq!(
            value_or_panic(run_status_to_proto("timed_out")),
            worker_v1::RunStatus::TimedOut
        );
        let error = status_error(run_status_to_proto("RUNNING"));
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "unknown run status 'RUNNING'");

        assert_eq!(
            value_or_panic(scope_from_proto(
                worker_v1::WorkerNodeScope::PersonalLocal as i32
            )),
            WorkerNodeScope::PersonalLocal
        );
        let error = status_error(scope_from_proto(0));
        assert_eq!(error.code(), tonic::Code::Unauthenticated);
        assert_eq!(error.message(), "invalid node enrollment request");
    }

    #[test]
    fn queue_status_helpers_preserve_pause_claim_and_timed_out_mapping() {
        assert_eq!(
            claim_cleanup_queue_status("waiting_human"),
            Some("paused_waiting_human")
        );
        for terminal in ["succeeded", "failed", "cancelled", "timed_out"] {
            assert_eq!(claim_cleanup_queue_status(terminal), Some("completed"));
        }
        for skipped in ["queued", "leased", "running", "unknown"] {
            assert_eq!(claim_cleanup_queue_status(skipped), None);
        }

        assert_eq!(pause_queue_status("waiting_human"), "paused_waiting_human");
        assert_eq!(pause_queue_status("queued"), "ready");
        assert_eq!(pause_queue_status("failed"), "completed");
        assert_eq!(pause_queue_status("unknown"), "completed");

        assert_eq!(transition_queue_status("timed_out", true), "dead_letter");
        assert_eq!(transition_queue_status("timed_out", false), "completed");
        assert_eq!(transition_queue_status("queued", false), "ready");
        assert_eq!(transition_queue_status("leased", false), "leased");
        assert_eq!(transition_queue_status("running", false), "leased");
        assert_eq!(
            transition_queue_status("waiting_human", false),
            "paused_waiting_human"
        );
        assert_eq!(transition_queue_status("succeeded", false), "completed");
        assert_eq!(transition_queue_status("failed", false), "completed");
        assert_eq!(transition_queue_status("cancelled", false), "completed");
        assert_eq!(transition_queue_status("unknown", false), "completed");
    }

    #[test]
    fn xtdb_placement_error_mapping_preserves_grpc_statuses() {
        let not_configured = map_xtdb_placement_error(XtdbPlacementError::RouterNotConfigured);
        assert_eq!(not_configured.code(), tonic::Code::Unavailable);
        assert_eq!(
            not_configured.message(),
            "XTDB tenant router is not configured"
        );

        let not_found = map_xtdb_placement_error(XtdbPlacementError::OrganizationNotFound);
        assert_eq!(not_found.code(), tonic::Code::NotFound);
        assert_eq!(not_found.message(), "organization not found");

        let lookup = map_xtdb_placement_error(XtdbPlacementError::Lookup(sqlx::Error::RowNotFound));
        assert_eq!(lookup.code(), tonic::Code::Unavailable);
        assert_eq!(lookup.message(), sqlx::Error::RowNotFound.to_string());

        let register = map_xtdb_placement_error(XtdbPlacementError::Register(
            XtdbError::Validation("bad placement".to_string()),
        ));
        assert_eq!(register.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            register.message(),
            "XTDB mutation validation error: bad placement"
        );

        let retry = map_xtdb_placement_error(XtdbPlacementError::Retry(XtdbError::AssertConflict(
            "conflict".to_string(),
        )));
        assert_eq!(retry.code(), tonic::Code::FailedPrecondition);
        assert_eq!(retry.message(), "XTDB assertion conflict: conflict");

        let client = map_xtdb_placement_error(XtdbPlacementError::Client(XtdbError::Config(
            "client failed".to_string(),
        )));
        assert_eq!(client.code(), tonic::Code::Unavailable);
        assert_eq!(client.message(), "XTDB configuration error: client failed");
    }

    #[test]
    fn stored_policy_layers_parse_strictly_and_use_canonical_hash() {
        let invalid_tier = json!({"isolation": {"required_isolation_tier": "host_direct"}});
        let error = match parse_stored_policy_layer(&invalid_tier, "test policy") {
            Ok(_) => panic!("invalid tier must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("invalid stored test policy"));

        let unknown_field = json!({"surprise": true});
        assert!(parse_stored_policy_layer(&unknown_field, "test policy").is_err());
        let invalid_url = json!({
            "network": {
                "secret_proxy_bindings": [{
                    "mode": "base_url_rewrite",
                    "local_upstream_env": "API_URL",
                    "secret_id": "0193f1a0-7000-7000-8000-000000000002",
                    "upstream_url": "http://api.example.com/v1",
                    "inject_header": "x-api-key"
                }]
            }
        });
        assert!(parse_stored_policy_layer(&invalid_url, "test policy").is_err());

        let reordered = json!({
            "resources": { "timeout_sec": 77, "cpu_cores": 2 },
            "version": 1
        });
        let parsed = match parse_stored_policy_layer(&reordered, "test policy") {
            Ok(policy) => policy,
            Err(error) => panic!("valid policy rejected: {}", error.message()),
        };
        let canonical = match parsed.canonical_sha256_hex() {
            Ok(hash) => hash,
            Err(error) => panic!("canonical hash failed: {}", error.message()),
        };
        let expected = match xfeat_core::SandboxPolicy::from_json_str(
            r#"{"version":1,"resources":{"cpu_cores":2,"timeout_sec":77}}"#,
        ) {
            Ok(policy) => policy,
            Err(error) => panic!("expected policy parse failed: {}", error.message()),
        };
        let expected_hash = match expected.canonical_sha256_hex() {
            Ok(hash) => hash,
            Err(error) => panic!("expected hash failed: {}", error.message()),
        };
        assert_eq!(canonical, expected_hash);
        assert_eq!(canonical.len(), 64);
        assert!(
            canonical
                .chars()
                .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
        );
        let layers = resolve_policy_test_layers(&parsed);
        assert_eq!(layers, parsed);

        for invalid_wrapper in [json!([]), json!("string"), json!(42)] {
            let error = match organization_policy_from_value(&invalid_wrapper) {
                Ok(_) => panic!("non-object stored organizations.policy must fail"),
                Err(error) => error,
            };
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("organizations.policy"));
        }
    }

    #[test]
    fn run_secret_row_debug_redacts_envelope_fields() {
        let row = RunSecretRow {
            id: Uuid::now_v7(),
            project_id: None,
            shareable_with_project_ids: Vec::new(),
            delivery_mode: "egress_proxy".to_string(),
            allowed_hosts: vec!["api.example.test".to_string()],
            dek_encrypted: b"CANARY-DEK".to_vec(),
            ciphertext: b"CANARY-CIPHERTEXT".to_vec(),
            nonce: b"CANARY-NONCE".to_vec(),
            key_version: 1,
        };
        let rendered = format!("{row:?}");
        for canary in ["CANARY-DEK", "CANARY-CIPHERTEXT", "CANARY-NONCE"] {
            assert!(!rendered.contains(canary));
        }
        assert!(rendered.contains("<redacted>"));
    }

    fn resolve_policy_test_layers(policy: &SandboxPolicy) -> SandboxPolicy {
        match SandboxPolicy::merge_floor_layers(&[
            SandboxPolicy::default(),
            SandboxPolicy::default(),
            policy.clone(),
            SandboxPolicy::default(),
        ]) {
            Ok(merged) => merged,
            Err(error) => panic!("valid layers must merge: {}", error.message()),
        }
    }

    #[test]
    fn isolation_tier_rank_prefers_microvm_and_rejects_unknown_values() {
        assert_eq!(isolation_tier_rank("microvm"), Ok(2));
        assert_eq!(isolation_tier_rank("userspace_kernel"), Ok(1));
        let unknown = isolation_tier_rank("host_direct");
        assert!(unknown.is_err());
        if let Err(error) = unknown {
            assert_eq!(error.code(), "UNKNOWN_ISOLATION_TIER");
        }
        let mut ranked = Vec::new();
        for tier in ["userspace_kernel", "microvm"] {
            let rank = match isolation_tier_rank(tier) {
                Ok(rank) => rank,
                Err(error) => panic!("valid tier failed: {}", error.message()),
            };
            ranked.push((rank, tier.to_string()));
        }
        ranked.sort_by_key(|left| std::cmp::Reverse(left.0));
        let tiers: Vec<String> = ranked.into_iter().map(|(_, tier)| tier).collect();
        assert_eq!(
            tiers,
            vec!["microvm".to_string(), "userspace_kernel".to_string()]
        );
    }

    #[test]
    fn manifest_branches_derives_short_attempt_sensitive_placeholder_branches() {
        // Existing placeholder formula: real `run_queue.attempt` and
        // `workspace_repositories` wiring remains [REQUIRES VERIFICATION] for
        // XF-34/#32.
        let time = DateTime::from_timestamp(0, 0).unwrap_or_default();
        let task_id = Uuid::from_u128(3);
        let manifest = ManifestRecord {
            organization_id: Uuid::from_u128(1),
            run_id: Uuid::from_u128(4),
            assigned_node_id: None,
            snapshot_system_time: time,
            snapshot_tx_id: 0,
            snapshot_valid_time: time,
            task_version: 1,
            agent_profile_version: 1,
            skill_bundles_pinned: json!([]),
            skills_lock_sha256: String::new(),
            agent_config_snapshot_s3_key: String::new(),
            agent_config_sha256: String::new(),
            required_isolation_tier: "userspace_kernel".to_string(),
            selected_sandbox_runtime: "docker_sandbox".to_string(),
            sandbox_attestation_status: "operator_managed".to_string(),
            effective_sandbox_policy_s3_key: String::new(),
            sandbox_policy_sha256: String::new(),
            workspace_repositories: json!([
                {
                    "repository_id": "0190a000-0000-7000-8000-000000000002",
                    "slug": "repository",
                    "mode": "rw",
                    "base_commit_sha": "1111111111111111111111111111111111111111",
                    "branch_repository_token": "repository"
                },
                {
                    "repository_id": "0190a000-0000-7000-8000-00000000000a",
                    "slug": "read-only",
                    "mode": "ro",
                    "branch_repository_token": "read-only"
                },
                {
                    "repository_id": "0190a000-0000-7000-8000-00000000000b",
                    "slug": "empty-token",
                    "mode": "rw",
                    "branch_repository_token": ""
                },
                "malformed-entry",
                {"mode": "rw"},
                {"repository_id": "missing-mode-and-token"},
                {
                    "repository_id": "0190a000-0000-7000-8000-00000000000c",
                    "slug": "missing-mode",
                    "branch_repository_token": "missing-mode"
                },
                {
                    "repository_id": "0190a000-0000-7000-8000-00000000000d",
                    "slug": "non-string-mode",
                    "mode": 1,
                    "branch_repository_token": "non-string-mode"
                }
            ]),
            sandbox_image_digest: String::new(),
            memory_references: json!([]),
            secret_ids_bound: json!([]),
            secret_names_bound: Vec::new(),
            prompt_bundle_s3_key: String::new(),
            prompt_bundle_sha256: String::new(),
            prompt_bundle_size_bytes: 0,
        };

        let attempt_zero = manifest_branches(&manifest, task_id, 0);
        assert_eq!(attempt_zero.len(), 1);
        let branch = &attempt_zero[0];
        assert_eq!(branch.repository_id, "0190a000-0000-7000-8000-000000000002");
        assert_eq!(branch.slug, "repository");
        assert_eq!(branch.mode, worker_v1::WorkspaceRepositoryMode::Rw as i32);
        assert_eq!(
            branch.branch_name,
            format!("agent/{task_id}/{}/0/repository", manifest.run_id)
        );
        assert!(!branch.branch_name.starts_with("refs/heads/"));
        assert_ne!(
            branch.branch_name,
            format!("agent/{task_id}/{task_id}/0/repository")
        );

        let attempt_one = manifest_branches(&manifest, task_id, 1);
        let attempt_two = manifest_branches(&manifest, task_id, 2);
        assert_eq!(
            attempt_one[0].branch_name,
            format!("agent/{task_id}/{}/1/repository", manifest.run_id)
        );
        assert_eq!(
            attempt_two[0].branch_name,
            format!("agent/{task_id}/{}/2/repository", manifest.run_id)
        );
        assert_ne!(attempt_zero[0].branch_name, attempt_one[0].branch_name);
        assert_ne!(attempt_one[0].branch_name, attempt_two[0].branch_name);

        let non_array = ManifestRecord {
            workspace_repositories: json!({"not": "an array"}),
            ..manifest
        };
        assert!(manifest_branches(&non_array, task_id, 0).is_empty());
    }
}
