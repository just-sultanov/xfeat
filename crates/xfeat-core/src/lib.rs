#![forbid(unsafe_code)]

//! XFeat domain core: canonical UUIDv7 identifiers, domain enums, task/run
//! finite state machines, the declarative `SandboxPolicy` floor merge,
//! effective node selector merge and the unified API error type.

pub mod egress;
pub mod error;
pub mod ids;
pub mod leases;
pub mod policy;
pub mod selector;
pub mod status;

pub use egress::{
    InternalEgressAllowlistEntry, MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS, PlatformEgressPolicy,
    SecretProxyUpstream, ValidatedInternalEgressEntry, allowed_hosts_allows,
    parse_secret_proxy_upstream_url, validate_internal_egress_allowlist,
};
pub use error::AppError;
pub use ids::{
    AgentId, ApprovalId, ChangeSetId, NodeId, OrganizationId, OrganizationMemberId, ProjectId,
    RepositoryId, RunId, SecretId, TaskId, TeamId, TransitionId, UserId,
};
pub use leases::{
    CLAIM_TTL_SECONDS, LEADER_LEASE_HEARTBEAT_SECONDS, LEADER_LEASE_TTL_SECONDS,
    RUN_LEASE_HEARTBEAT_SECONDS, RUN_LEASE_TTL_SECONDS,
};
pub use policy::{
    ApprovalsPolicy, CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, DEFAULT_LAUNCH_CPU_CORES,
    DEFAULT_LAUNCH_MEMORY_MB, DEFAULT_LAUNCH_PIDS_LIMIT, DEFAULT_LAUNCH_TIMEOUT_SEC,
    FilesystemPolicy, IsolationPolicy, MountMode, NetworkDefault, NetworkPolicy, ResourcesPolicy,
    SANDBOX_WORKSPACE_PATH, SandboxPolicy, SecretProxyBinding, SecretProxyMode, WorkspaceMount,
    canonical_policy_bytes, canonical_policy_sha256_hex, parse_strict_json_value,
    validate_read_only_mount_path,
};
pub use selector::{NodeSelector, merge_effective_node_selector};
pub use status::{
    A2uiTrustLevel, AgentRuntimeKind, ApprovalStatus, ExecutionMode, FailureDisposition,
    FailureKind, IsolationTier, RETRY_BASE_BACKOFF_SECONDS, ReplayMode, RunQueueStatus, RunStatus,
    SandboxAttestationStatus, SandboxRuntime, TaskStatus, WorkerNodeScope, classify_failure,
};
