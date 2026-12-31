//! Domain enums and finite state machines for tasks, runs and retries.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::AppError;

macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident, $error_code:literal {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident => $wire:literal
            ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                #[serde(rename = $wire)]
                $variant
            ),+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }

            pub fn parse(value: &str) -> Result<Self, AppError> {
                match value {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(AppError::unprocessable(
                        $error_code,
                        concat!("unknown ", stringify!($name), " value"),
                    )),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = AppError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }
    };
}

wire_enum! {
    /// Single unified runtime dictionary used in `agents`, `worker_nodes`,
    /// `run_queue` and `node_selector`.
    pub enum AgentRuntimeKind, "UNKNOWN_AGENT_RUNTIME_KIND" {
        ClaudeCodeCli => "claude_code_cli",
        CodexCli => "codex_cli",
        OpenCodeCli => "opencode_cli",
        PiCli => "pi_cli",
        AntigravityCli => "antigravity_cli",
        AcpGeneric => "acp_generic",
        MockDeterministic => "mock_deterministic",
    }
}

wire_enum! {
    /// Sandbox attestation state of a worker node.
    pub enum SandboxAttestationStatus, "UNKNOWN_SANDBOX_ATTESTATION_STATUS" {
        OperatorManaged => "operator_managed",
        Attested => "attested",
        Unattested => "unattested",
    }
}

impl SandboxAttestationStatus {
    /// `require_attested_sandbox` accepts `operator_managed` and `attested`
    /// nodes, and never an `unattested` `personal_local` node.
    pub const fn satisfies_require_attested_sandbox(self) -> bool {
        matches!(self, Self::OperatorManaged | Self::Attested)
    }
}

wire_enum! {
    /// Kernel isolation tier; `host_direct` is intentionally not a variant.
    pub enum IsolationTier, "UNKNOWN_ISOLATION_TIER" {
        UserspaceKernel => "userspace_kernel",
        Microvm => "microvm",
    }
}

impl IsolationTier {
    /// Hard rank: `microvm = 2`, `userspace_kernel = 1`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::UserspaceKernel => 1,
            Self::Microvm => 2,
        }
    }

    /// Returns the stricter of the two tiers.
    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

wire_enum! {
    /// Sandbox runtimes from the fixed compatibility matrix.
    pub enum SandboxRuntime, "UNKNOWN_SANDBOX_RUNTIME" {
        Kata => "kata",
        Gvisor => "gvisor",
        Libkrun => "libkrun",
        DockerSandbox => "docker_sandbox",
        PodmanMicrovm => "podman_microvm",
        WindowsWhp => "windows_whp",
    }
}

impl SandboxRuntime {
    /// Hard matrix `runtime_isolation_tier(runtime)`.
    pub const fn isolation_tier(self) -> IsolationTier {
        match self {
            Self::Kata
            | Self::Libkrun
            | Self::DockerSandbox
            | Self::PodmanMicrovm
            | Self::WindowsWhp => IsolationTier::Microvm,
            Self::Gvisor => IsolationTier::UserspaceKernel,
        }
    }
}

wire_enum! {
    pub enum WorkerNodeScope, "UNKNOWN_WORKER_NODE_SCOPE" {
        SharedOrganization => "shared_organization",
        ProjectDedicated => "project_dedicated",
        PersonalLocal => "personal_local",
    }
}

wire_enum! {
    pub enum TaskStatus, "UNKNOWN_TASK_STATUS" {
        Draft => "draft",
        Ready => "ready",
        InProgress => "in_progress",
        Blocked => "blocked",
        InReview => "in_review",
        Failed => "failed",
        Done => "done",
        Cancelled => "cancelled",
    }
}

wire_enum! {
    pub enum RunStatus, "UNKNOWN_RUN_STATUS" {
        Queued => "queued",
        Leased => "leased",
        Running => "running",
        WaitingHuman => "waiting_human",
        Succeeded => "succeeded",
        Failed => "failed",
        Cancelled => "cancelled",
        TimedOut => "timed_out",
    }
}

wire_enum! {
    pub enum RunQueueStatus, "UNKNOWN_RUN_QUEUE_STATUS" {
        Ready => "ready",
        Claiming => "claiming",
        Leased => "leased",
        PausedWaitingHuman => "paused_waiting_human",
        Completed => "completed",
        DeadLetter => "dead_letter",
    }
}

wire_enum! {
    pub enum ExecutionMode, "UNKNOWN_EXECUTION_MODE" {
        RemoteTeam => "remote_team",
        HybridLocalNode => "hybrid_local_node",
        StandaloneLocal => "standalone_local",
    }
}

wire_enum! {
    pub enum ReplayMode, "UNKNOWN_REPLAY_MODE" {
        FrozenContext => "frozen_context",
        FreshContext => "fresh_context",
    }
}

wire_enum! {
    pub enum ApprovalStatus, "UNKNOWN_APPROVAL_STATUS" {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        Expired => "expired",
    }
}

wire_enum! {
    pub enum A2uiTrustLevel, "UNKNOWN_A2UI_TRUST_LEVEL" {
        ServerTrusted => "server_trusted",
        AgentUntrusted => "agent_untrusted",
    }
}

/// Failure classes for the retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Worker crash/exit, lease expiry, OOM or hypervisor/sandbox failure.
    Infrastructure,
    /// Non-zero CLI agent exit code, `SandboxPolicy` violation or rejected
    /// mandatory approval.
    Agent,
}

/// Deterministic result of the retry policy for a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureDisposition {
    pub run_status: RunStatus,
    pub run_queue_status: RunQueueStatus,
    pub task_status: TaskStatus,
    pub next_attempt: u32,
    pub retry_scheduled: bool,
    pub backoff_seconds: Option<u64>,
}

impl FailureDisposition {
    const fn terminal(
        run_status: RunStatus,
        run_queue_status: RunQueueStatus,
        task_status: TaskStatus,
        next_attempt: u32,
    ) -> Self {
        Self {
            run_status,
            run_queue_status,
            task_status,
            next_attempt,
            retry_scheduled: false,
            backoff_seconds: None,
        }
    }

    const fn retry(next_attempt: u32, backoff_seconds: u64) -> Self {
        Self {
            run_status: RunStatus::Queued,
            run_queue_status: RunQueueStatus::Ready,
            task_status: TaskStatus::InProgress,
            next_attempt,
            retry_scheduled: true,
            backoff_seconds: Some(backoff_seconds),
        }
    }
}

/// Base retry backoff (`5s * 2^(attempt-1)`).
pub const RETRY_BASE_BACKOFF_SECONDS: u64 = 5;

fn invalid_transition(resource: &str, from: &str, to: &str) -> AppError {
    AppError::conflict(
        "INVALID_STATE_TRANSITION",
        format!("invalid {resource} transition from {from} to {to}"),
    )
}

impl TaskStatus {
    /// Task lifecycle from `docs/domain-model.md` §6.1.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Ready)
                | (Self::Draft, Self::Blocked)
                | (Self::Draft, Self::Cancelled)
                | (Self::Blocked, Self::Ready)
                | (Self::Blocked, Self::Cancelled)
                | (Self::Ready, Self::InProgress)
                | (Self::Ready, Self::Cancelled)
                | (Self::InProgress, Self::InReview)
                | (Self::InProgress, Self::Done)
                | (Self::InProgress, Self::Blocked)
                | (Self::InProgress, Self::Failed)
                | (Self::InProgress, Self::Cancelled)
                | (Self::InReview, Self::Done)
                | (Self::InReview, Self::Ready)
                | (Self::InReview, Self::Cancelled)
                | (Self::Failed, Self::Ready)
                | (Self::Failed, Self::Cancelled)
        )
    }

    pub fn transition_to(self, next: Self) -> Result<Self, AppError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(invalid_transition("task", self.as_str(), next.as_str()))
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Cancelled)
    }
}

impl RunStatus {
    /// Run transition matrix combining the worker matrix and Control Plane
    /// transitions from orchestration §6.2.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Leased)
                | (Self::Queued, Self::Cancelled)
                | (Self::Leased, Self::Running)
                | (Self::Leased, Self::Failed)
                | (Self::Leased, Self::Cancelled)
                | (Self::Leased, Self::Queued)
                | (Self::Leased, Self::TimedOut)
                | (Self::Running, Self::WaitingHuman)
                | (Self::Running, Self::Queued)
                | (Self::Running, Self::Succeeded)
                | (Self::Running, Self::Failed)
                | (Self::Running, Self::Cancelled)
                | (Self::Running, Self::TimedOut)
                | (Self::WaitingHuman, Self::Queued)
                | (Self::WaitingHuman, Self::Failed)
                | (Self::WaitingHuman, Self::Cancelled)
                | (Self::WaitingHuman, Self::TimedOut)
        )
    }

    pub fn transition_to(self, next: Self) -> Result<Self, AppError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(invalid_transition("run", self.as_str(), next.as_str()))
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::TimedOut
        )
    }

    /// Glossary §5.1.4 mapping `runs.status` to `run_queue.status`.
    pub const fn to_run_queue_status(self, max_attempts_exhausted: bool) -> RunQueueStatus {
        match self {
            Self::Queued => RunQueueStatus::Ready,
            Self::Leased | Self::Running => RunQueueStatus::Leased,
            Self::WaitingHuman => RunQueueStatus::PausedWaitingHuman,
            Self::Succeeded | Self::Failed | Self::Cancelled => RunQueueStatus::Completed,
            Self::TimedOut => {
                if max_attempts_exhausted {
                    RunQueueStatus::DeadLetter
                } else {
                    RunQueueStatus::Completed
                }
            }
        }
    }
}

impl RunQueueStatus {
    pub const fn to_run_status(self) -> Option<RunStatus> {
        match self {
            Self::Ready => Some(RunStatus::Queued),
            Self::Claiming => Some(RunStatus::Queued),
            Self::Leased => Some(RunStatus::Leased),
            Self::PausedWaitingHuman => Some(RunStatus::WaitingHuman),
            Self::Completed => None,
            Self::DeadLetter => Some(RunStatus::TimedOut),
        }
    }
}

/// Computes the retry/terminal outcome of an infrastructure or agent failure.
///
/// - Infrastructure failure always enters the retry loop.
/// - Agent failure enters the retry loop only when `retry_on_agent_error` is
///   explicitly enabled; otherwise it fails the run/task immediately without
///   incrementing `attempt`.
/// - `attempt` is the current attempt number before this failure; the loop
///   increments it to `next_attempt` and schedules backoff
///   `5s * 2^(next_attempt - 1)` while `next_attempt < max_attempts`.
pub fn classify_failure(
    failure_kind: FailureKind,
    retry_on_agent_error: bool,
    attempt: u32,
    max_attempts: u32,
) -> Result<FailureDisposition, AppError> {
    if max_attempts == 0 {
        return Err(AppError::validation(
            "max_attempts must be greater than zero",
        ));
    }
    if failure_kind == FailureKind::Agent && !retry_on_agent_error {
        return Ok(FailureDisposition::terminal(
            RunStatus::Failed,
            RunQueueStatus::Completed,
            TaskStatus::Failed,
            attempt,
        ));
    }

    let next_attempt = attempt.saturating_add(1);
    if next_attempt < max_attempts {
        Ok(FailureDisposition::retry(
            next_attempt,
            retry_backoff_seconds(next_attempt),
        ))
    } else {
        Ok(FailureDisposition::terminal(
            RunStatus::TimedOut,
            RunQueueStatus::DeadLetter,
            TaskStatus::Failed,
            next_attempt,
        ))
    }
}

fn backoff_factor(exponent: u32) -> u64 {
    1u64.checked_shl(exponent).unwrap_or(u64::MAX)
}

fn retry_backoff_seconds(attempt_after_increment: u32) -> u64 {
    let exponent = attempt_after_increment.saturating_sub(1);
    RETRY_BASE_BACKOFF_SECONDS.saturating_mul(backoff_factor(exponent))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_wire_enum_round_trip<T>(values: &[T])
    where
        T: Copy
            + fmt::Debug
            + fmt::Display
            + PartialEq
            + FromStr
            + Serialize
            + serde::de::DeserializeOwned,
    {
        for value in values {
            let rendered = value.to_string();
            let json = serde_json::to_string(value);
            assert!(json.is_ok(), "serialize {rendered}");
            if let Ok(json) = json {
                assert_eq!(json, format!("\"{rendered}\""));
                let parsed: Result<T, _> = serde_json::from_str(&json);
                assert!(parsed.is_ok(), "deserialize {json}");
                if let Ok(parsed) = parsed {
                    assert_eq!(parsed, *value);
                }
            }
            let parsed = rendered.parse::<T>();
            assert!(parsed.is_ok(), "parse {rendered}");
            if let Ok(parsed) = parsed {
                assert_eq!(parsed, *value);
            }
        }
    }

    #[test]
    fn task_transition_matrix_is_exact() {
        use TaskStatus::*;
        let expected: &[(TaskStatus, &[TaskStatus])] = &[
            (Draft, &[Ready, Blocked, Cancelled]),
            (Blocked, &[Ready, Cancelled]),
            (Ready, &[InProgress, Cancelled]),
            (InProgress, &[InReview, Done, Blocked, Failed, Cancelled]),
            (InReview, &[Done, Ready, Cancelled]),
            (Failed, &[Ready, Cancelled]),
            (Done, &[]),
            (Cancelled, &[]),
        ];
        for status in TaskStatus::ALL {
            assert!(
                expected.iter().any(|(from, _)| from == status),
                "missing task transition row for {status}"
            );
        }
        for (from, allowed) in expected {
            for to in TaskStatus::ALL {
                assert_eq!(
                    from.can_transition_to(*to),
                    allowed.contains(to),
                    "task transition {from} -> {to}"
                );
            }
            for allowed_to in *allowed {
                assert!(from.transition_to(*allowed_to).is_ok());
            }
        }
        let rejected = Draft.transition_to(Done);
        assert!(rejected.is_err());
        if let Err(error) = rejected {
            assert_eq!(error.http_status(), 409);
            assert_eq!(error.code(), "INVALID_STATE_TRANSITION");
        }
    }

    #[test]
    fn run_transition_matrix_is_exact() {
        use RunStatus::*;
        let expected: &[(RunStatus, &[RunStatus])] = &[
            (Queued, &[Leased, Cancelled]),
            (Leased, &[Running, Failed, Cancelled, Queued, TimedOut]),
            (
                Running,
                &[WaitingHuman, Queued, Succeeded, Failed, Cancelled, TimedOut],
            ),
            (WaitingHuman, &[Queued, Failed, Cancelled, TimedOut]),
            (Succeeded, &[]),
            (Failed, &[]),
            (Cancelled, &[]),
            (TimedOut, &[]),
        ];
        for status in RunStatus::ALL {
            assert!(
                expected.iter().any(|(from, _)| from == status),
                "missing run transition row for {status}"
            );
        }
        for (from, allowed) in expected {
            for to in RunStatus::ALL {
                assert_eq!(
                    from.can_transition_to(*to),
                    allowed.contains(to),
                    "run transition {from} -> {to}"
                );
            }
            for allowed_to in *allowed {
                assert!(from.transition_to(*allowed_to).is_ok());
            }
        }
        let rejected = WaitingHuman.transition_to(Running);
        assert!(rejected.is_err());
    }

    #[test]
    fn enum_wire_values_and_unknown_errors_are_table_tested() {
        assert_eq!(AgentRuntimeKind::ALL.len(), 7);
        assert_eq!(
            AgentRuntimeKind::MockDeterministic.as_str(),
            "mock_deterministic"
        );
        assert_eq!(SandboxRuntime::ALL.len(), 6);
        assert_eq!(SandboxAttestationStatus::ALL.len(), 3);

        assert_wire_enum_round_trip(AgentRuntimeKind::ALL);

        let unknown = "host_direct".parse::<SandboxRuntime>();
        assert!(unknown.is_err());
        if let Err(error) = unknown {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "UNKNOWN_SANDBOX_RUNTIME");
        }
        let unknown = "host_direct".parse::<IsolationTier>();
        assert!(unknown.is_err());
    }

    #[test]
    fn wire_enums_round_trip_through_serde_display_and_from_str() {
        assert_wire_enum_round_trip(AgentRuntimeKind::ALL);
        assert_wire_enum_round_trip(SandboxAttestationStatus::ALL);
        assert_wire_enum_round_trip(IsolationTier::ALL);
        assert_wire_enum_round_trip(SandboxRuntime::ALL);
        assert_wire_enum_round_trip(WorkerNodeScope::ALL);
        assert_wire_enum_round_trip(TaskStatus::ALL);
        assert_wire_enum_round_trip(RunStatus::ALL);
        assert_wire_enum_round_trip(RunQueueStatus::ALL);
        assert_wire_enum_round_trip(ExecutionMode::ALL);
        assert_wire_enum_round_trip(ReplayMode::ALL);
        assert_wire_enum_round_trip(ApprovalStatus::ALL);
        assert_wire_enum_round_trip(A2uiTrustLevel::ALL);
    }

    #[test]
    fn retry_backoff_saturates_high_exponents() {
        assert_eq!(backoff_factor(0), 1);
        assert_eq!(backoff_factor(64), u64::MAX);
        assert_eq!(backoff_factor(65), u64::MAX);
        assert_eq!(backoff_factor(u32::MAX), u64::MAX);

        assert_eq!(retry_backoff_seconds(0), 5);
        assert_eq!(retry_backoff_seconds(1), 5);
        assert_eq!(retry_backoff_seconds(65), u64::MAX);
        assert_eq!(retry_backoff_seconds(66), u64::MAX);
        assert_eq!(retry_backoff_seconds(u32::MAX), u64::MAX);
    }

    #[test]
    fn sandbox_runtime_tier_matrix_is_complete() {
        let expected = [
            (SandboxRuntime::Kata, "kata", IsolationTier::Microvm),
            (
                SandboxRuntime::Gvisor,
                "gvisor",
                IsolationTier::UserspaceKernel,
            ),
            (SandboxRuntime::Libkrun, "libkrun", IsolationTier::Microvm),
            (
                SandboxRuntime::DockerSandbox,
                "docker_sandbox",
                IsolationTier::Microvm,
            ),
            (
                SandboxRuntime::PodmanMicrovm,
                "podman_microvm",
                IsolationTier::Microvm,
            ),
            (
                SandboxRuntime::WindowsWhp,
                "windows_whp",
                IsolationTier::Microvm,
            ),
        ];
        assert_eq!(SandboxRuntime::ALL.len(), expected.len());
        for (runtime, wire, tier) in expected {
            assert_eq!(runtime.as_str(), wire);
            assert_eq!(runtime.to_string(), wire);
            assert_eq!(runtime.isolation_tier(), tier);
            assert_eq!(SandboxRuntime::parse(wire), Ok(runtime));
            assert!(SandboxRuntime::ALL.contains(&runtime));
        }
        assert_eq!(IsolationTier::Microvm.rank(), 2);
        assert_eq!(IsolationTier::UserspaceKernel.rank(), 1);
        assert_eq!(
            IsolationTier::Microvm.stricter(IsolationTier::UserspaceKernel),
            IsolationTier::Microvm
        );
        assert_eq!(
            IsolationTier::UserspaceKernel.stricter(IsolationTier::Microvm),
            IsolationTier::Microvm
        );
        assert_eq!(IsolationTier::ALL.len(), 2);
        for unknown in [
            "host_direct",
            "runc",
            "KATA",
            "MicroVM",
            "docker",
            "",
            "arbitrary",
        ] {
            let runtime_error = SandboxRuntime::parse(unknown);
            assert!(runtime_error.is_err(), "runtime {unknown:?} must fail");
            if let Err(error) = runtime_error {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "UNKNOWN_SANDBOX_RUNTIME");
            }
            let tier_error = IsolationTier::parse(unknown);
            assert!(tier_error.is_err(), "tier {unknown:?} must fail");
            if let Err(error) = tier_error {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "UNKNOWN_ISOLATION_TIER");
            }
        }
    }

    #[test]
    fn attestation_requirement_never_accepts_unattested() {
        assert!(SandboxAttestationStatus::OperatorManaged.satisfies_require_attested_sandbox());
        assert!(SandboxAttestationStatus::Attested.satisfies_require_attested_sandbox());
        assert!(!SandboxAttestationStatus::Unattested.satisfies_require_attested_sandbox());
    }

    #[test]
    fn run_status_maps_to_run_queue_status() {
        assert_eq!(
            RunStatus::Queued.to_run_queue_status(false),
            RunQueueStatus::Ready
        );
        assert_eq!(
            RunStatus::Running.to_run_queue_status(false),
            RunQueueStatus::Leased
        );
        assert_eq!(
            RunStatus::WaitingHuman.to_run_queue_status(false),
            RunQueueStatus::PausedWaitingHuman
        );
        assert_eq!(
            RunStatus::Succeeded.to_run_queue_status(false),
            RunQueueStatus::Completed
        );
        assert_eq!(
            RunStatus::TimedOut.to_run_queue_status(true),
            RunQueueStatus::DeadLetter
        );
    }

    #[test]
    fn agent_failure_is_not_retried_by_default() {
        let outcome = classify_failure(FailureKind::Agent, false, 0, 3);
        assert!(outcome.is_ok());
        if let Ok(outcome) = outcome {
            assert_eq!(outcome.run_status, RunStatus::Failed);
            assert_eq!(outcome.run_queue_status, RunQueueStatus::Completed);
            assert_eq!(outcome.task_status, TaskStatus::Failed);
            assert_eq!(outcome.next_attempt, 0);
            assert!(!outcome.retry_scheduled);
            assert_eq!(outcome.backoff_seconds, None);
        }
    }

    #[test]
    fn infrastructure_and_retried_agent_failures_share_retry_loop() {
        for failure_kind in [FailureKind::Infrastructure, FailureKind::Agent] {
            let retry = true;
            let first = classify_failure(failure_kind, retry, 0, 3);
            assert!(first.is_ok());
            if let Ok(first) = first {
                assert_eq!(first.run_status, RunStatus::Queued);
                assert_eq!(first.run_queue_status, RunQueueStatus::Ready);
                assert_eq!(first.task_status, TaskStatus::InProgress);
                assert_eq!(first.next_attempt, 1);
                assert_eq!(first.backoff_seconds, Some(5));
            }
            let second = classify_failure(failure_kind, retry, 1, 3);
            assert!(second.is_ok());
            if let Ok(second) = second {
                assert_eq!(second.backoff_seconds, Some(10));
                assert_eq!(second.next_attempt, 2);
            }
            let exhausted = classify_failure(failure_kind, retry, 2, 3);
            assert!(exhausted.is_ok());
            if let Ok(exhausted) = exhausted {
                assert_eq!(exhausted.run_status, RunStatus::TimedOut);
                assert_eq!(exhausted.run_queue_status, RunQueueStatus::DeadLetter);
                assert_eq!(exhausted.task_status, TaskStatus::Failed);
                assert_eq!(exhausted.next_attempt, 3);
                assert!(!exhausted.retry_scheduled);
                assert_eq!(exhausted.backoff_seconds, None);
            }
        }
        assert!(classify_failure(FailureKind::Infrastructure, false, 0, 0).is_err());
    }
}
