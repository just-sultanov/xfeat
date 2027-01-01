#![forbid(unsafe_code)]

//! Worker-side pause/resume prototype for the XF-8 spike and the XF-26
//! host-side egress runtime adapter.
//!
//! `control_plane` is the Block-0 test harness for `PauseRunForHuman`,
//! `ApprovalService.decide`, `ClaimRun` and `PrepareRunContext`; production
//! implementations belong to `xfeat-server` (`XF-18`/`XF-23`). `pause` owns the
//! strict worker ordering (quiesce -> snapshot/upload -> pending reference ->
//! pause RPC -> pin -> lease release), and `gvisor` drives a real gVisor guest
//! agent session through a per-sandbox host Unix socket. `egress` converts
//! `FetchRunSecrets` responses into per-binding listener plans; the real gRPC
//! client, claim/launch loop and sandbox driver wiring remain `XF-30`/`XF-51`.

pub mod control_plane;
pub mod egress;
pub mod gvisor;
pub mod pause;

pub use egress::{
    DEFAULT_ALLOWED_METHODS, DEFAULT_ALLOWED_PATH_PREFIXES, EgressRuntimeError, PreparedRunBinding,
    RunBindingTransport, RunEgressDependencies, RunEgressRuntime,
};

pub use control_plane::{
    ApprovalDecisionRequest, ClaimRunRequest, ClaimedRun, ControlPlaneError, LeaseReleaseOutcome,
    PauseCommitted, PauseOutcome, PauseXtDbRequest, ProjectorPauseApplyRequest,
    ProjectorPauseResult, ResumeCommitted, RunContext, SnapshotPointer, TransitionCommitted,
    claim_run, decide_approval_approve, mark_snapshot_pinned, pause_run_for_human_xtdb,
    prepare_run_context, projector_apply_pause_fallback, release_lease_for_pause,
    verify_active_worker_lease,
};
pub use pause::{
    NoopObserver, PauseCoordinator, PauseError, PauseObserver, PauseRequest, PauseResult,
    PauseStep, PauseStepDetails, RestoreRequest, ResumeReport, ResumeResult, SandboxError,
    SandboxSession, WORKSPACE_SNAPSHOT_ENTITY_TYPE, sha256_hex, workspace_snapshot_aad,
};
