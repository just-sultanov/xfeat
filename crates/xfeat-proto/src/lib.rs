#![forbid(unsafe_code)]

//! Protocol contracts shared by `xfeat-server`, `xfeat-worker` and clients:
//! REST DTOs, WebSocket CBOR messages and the Protobuf `WorkerService` schema.

pub mod rest;
pub mod worker;
pub mod ws;

pub use worker::{
    WORKER_SERVICE_PROTO, WORKER_SERVICE_RPCS,
    v1::{
        self as worker_v1, AgentRuntimeKind as ProtoAgentRuntimeKind, ClaimRunRequest,
        ClaimRunResponse, ClaimedRun, CommitUsageRequest, CommitUsageResponse, EnrollNodeRequest,
        EnrollNodeResponse, ExtendLeaseRequest, ExtendLeaseResponse, HeartbeatNodeRequest,
        HeartbeatNodeResponse, PrepareRunContextRequest, PrepareRunContextResponse,
        RenewNodeCertRequest, RenewNodeCertResponse, ReportRunTransitionRequest,
        ReportRunTransitionResponse, RunInputManifest, RunStatus, SandboxRuntime,
        SecretDeliveryMode, StreamRunIoRequest, StreamRunIoResponse, UsageEventStatus,
        WorkerNodeScope,
        worker_service_client::WorkerServiceClient,
        worker_service_server::{WorkerService, WorkerServiceServer},
    },
};

pub use rest::{
    CSRF_TOKEN_HEADER, CreateRunRequest, CreateTaskRequest, DEFAULT_PAGE_SIZE,
    EffectivePolicyResponse, IDEMPOTENCY_KEY_HEADER, IDEMPOTENCY_REPLAYED_HEADER, MAX_PAGE_SIZE,
    MAX_REQUEST_BODY_BYTES, Page, PageParameters, REST_API_PREFIX, RunDto, TaskDto, WS_PATH,
    X_ALLOW_STALE_READ_HEADER, X_MIN_TX_ID_HEADER, X_STALE_READ_HEADER, X_TX_ID_HEADER,
    X_WATERMARK_TX_ID_HEADER,
};
pub use ws::{ClientMessage, ServerMessage};
pub use xfeat_core::AppError;
