#![forbid(unsafe_code)]

//! XFeat Control Plane library core.
//!
//! `XF-18` provides the unified `leader_leases` controller and epoch fencing,
//! the base two-step `Projector` with an extensible handler registry and
//! dead-letter quarantine, the base `Reconciler`, the `X-Min-Tx-Id` stale-read
//! gate, `/readyz` + `/metrics`, and leader-gated background loops including
//! `WormAuditExporter`.

pub mod auth;
pub mod auth_context;
pub mod background;
pub mod domain;
pub mod egress_config;
pub mod http;
pub(crate) mod http_response;
pub(crate) mod http_support;
pub mod iam;
pub mod idempotency;
pub mod leader;
pub mod metrics;
pub mod projector;
pub mod reaper;
pub mod reconciler;
pub mod run_jwt;
pub mod secret_config;
pub mod stale_read;
pub(crate) mod tenant_mutation;
pub mod worker;
pub mod worm_audit;
pub(crate) mod xtdb_placement;

pub use auth::{
    AuthError, AuthFuture, AuthMethod, AuthMode, AuthProvider, AuthRateLimiter, AuthServerHandle,
    AuthService, AuthServiceConfig, AuthenticatedIdentity, BffCallbackRequest, BffLoginStart,
    BffSessionRecord, DeviceTokenIssueRequest, IssuedDeviceTokenResponse, LocalAuthProvider,
    LogoutResponse, OidcAuthProvider, OidcClaims, OidcConfig, PasswordChangeResponse,
    ProviderRefresh, ProviderSession, RateLimitPolicy, RefreshResponse, SessionConfig,
    SessionIssued, SessionMaterial, SessionResponse, WsTicketResponse, auth_router,
    spawn_auth_server,
};
pub use auth_context::{
    AuthContext, OrganizationRole, ProjectRole, UserOrganizationEntry, list_user_organizations,
    resolve_project_organization, resolve_run_organization,
};
pub use domain::http::domain_router;
pub use egress_config::{
    EgressConfigError, PLATFORM_EGRESS_ALLOWLIST_ENV, PLATFORM_EGRESS_DENYLIST_ENV,
    parse_platform_egress_config, parse_platform_egress_environment,
    platform_egress_policy_from_env,
};
pub use iam::{
    ApiServerHandle, BootstrapPolicy, IamService, api_router, iam_router, spawn_api_server,
};
pub use idempotency::{
    BootstrapIdempotencyStart, DEFAULT_IDEMPOTENCY_TTL, HttpReply, IdempotentDomainOutcome,
    IdempotentOutcome, MAX_IDEMPOTENCY_KEY_LENGTH, PendingBootstrapIdempotency,
    PendingTenantIdempotency, TenantIdempotencyStart, begin_bootstrap_pg_idempotency,
    begin_tenant_pg_idempotency, build_domain_idempotency_request, execute_domain_idempotent,
    finish_bootstrap_pg_idempotency, finish_tenant_pg_idempotency, request_hash,
    validate_idempotency_key,
};

pub use background::{BackgroundError, BackgroundRuntime, BackgroundRuntimeHandle};
pub use http::{HttpError, HttpServerHandle, spawn_http_server};
pub use leader::{
    LEADER_LEASE_HEARTBEAT_INTERVAL, LEADER_LEASE_NAME, LEADER_LEASE_TTL, LeaderError, LeaderFence,
    LeaderLease, LeaderLeaseController, verify_leader_epoch,
};
pub use metrics::Metrics;
pub use projector::{
    DomainEventRecord, HandlerError, HandlerFuture, HandlerOutcome, HandlerRegistry,
    OrganizationProjectionReport, PROJECTOR_BATCH_MAX_RETRIES, PROJECTOR_EVENT_MAX_ATTEMPTS,
    PROJECTOR_ORGANIZATION_CONCURRENCY, PROJECTOR_POLL_INTERVAL, PROJECTOR_STATEMENT_TIMEOUT_MS,
    PROJECTOR_TX_BATCH_LIMIT, ProjectionHandler, Projector, ProjectorConfig, ProjectorCycleReport,
    ProjectorError, is_serialization_failure,
};
pub use reaper::{
    CLAIM_RECONCILE_BATCH_LIMIT, LEASE_REAPER_INTERVAL, LeaseReaper, ReaperError, ReaperReport,
};
pub use reconciler::{
    DailyOrganizationReconciliationReport, DailyReconciliationPassReport,
    RECONCILER_DAILY_INTERVAL, RECONCILER_DAILY_SECTION_TXS, RECONCILER_INTERVAL,
    RECONCILER_WINDOW, ReconcileMismatch, Reconciler, ReconcilerConfig, ReconcilerReport,
    WindowReconcileCheck,
};
pub use run_jwt::{
    RUN_SCOPED_JWT_ALGORITHM, RUN_SCOPED_JWT_AUDIENCE, RUN_SCOPED_JWT_ISSUER, RunJwtError,
    RunScopedJwtClaims, RunScopedJwtKeyRing, VerifiedRunScopedJwt, intersect_permissions,
};
pub use secret_config::{
    SECRET_KEK_ACTIVE_VERSION_ENV, SECRET_KEK_VERSION_PREFIX, SecretKekConfigError,
    parse_secret_kek_environment, secret_backend_from_env,
};
pub use stale_read::{
    DEFAULT_STALE_READ_TIMEOUT, MAX_STALE_READ_TIMEOUT, STALE_READ_RETRY_AFTER_SECONDS,
    STALE_READ_TIMEOUT_HTTP_STATUS, StaleReadError, StaleReadOutcome, WatermarkGate,
};
pub use worm_audit::{
    AUDIT_CHAIN_SCHEMA_VERSION, AUDIT_GENESIS_HASH, AUDIT_SEGMENT_MAX_EVENTS, AUDIT_WORM_BUCKET,
    AuditChainEvent, AuditChainRecord, AuditError, AuditExportPass, AuditExportReport,
    AuditKeyRing, AuditSegmentManifest, AuditSegmentManifestPayload, SegmentExport,
    VerifiedAuditChain, VerifiedAuditSegment, WORM_AUDIT_EXPORT_INTERVAL, WormAuditExporter,
    audit_manifest_key, audit_segment_key, verify_chain_segments, verify_exported_chain,
    verify_segment,
};
