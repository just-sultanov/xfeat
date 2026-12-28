#![forbid(unsafe_code)]

//! XFeat domain core: canonical UUIDv7 identifiers, domain enums, task/run
//! finite state machines, the declarative `SandboxPolicy` floor merge,
//! effective node selector merge and the unified API error type.

pub mod error;
pub mod ids;
pub mod leases;
pub mod policy;
pub mod selector;
pub mod status;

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
    ApprovalsPolicy, FilesystemPolicy, IsolationPolicy, MountMode, NetworkDefault, NetworkPolicy,
    ResourcesPolicy, SandboxPolicy, SecretProxyBinding, SecretProxyMode, WorkspaceMount,
};
pub use selector::{NodeSelector, merge_effective_node_selector};
pub use status::{
    A2uiTrustLevel, AgentRuntimeKind, ApprovalStatus, ExecutionMode, FailureDisposition,
    FailureKind, IsolationTier, RETRY_BASE_BACKOFF_SECONDS, ReplayMode, RunQueueStatus, RunStatus,
    SandboxAttestationStatus, SandboxRuntime, TaskStatus, WorkerNodeScope, classify_failure,
};
