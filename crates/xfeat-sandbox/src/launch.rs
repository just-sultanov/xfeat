//! Policy-aware sandbox launch plans, fallible execution and cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use xfeat_core::{
    AppError, CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, DEFAULT_LAUNCH_CPU_CORES,
    DEFAULT_LAUNCH_MEMORY_MB, DEFAULT_LAUNCH_PIDS_LIMIT, DEFAULT_LAUNCH_TIMEOUT_SEC, MountMode,
    SANDBOX_WORKSPACE_PATH, SandboxPolicy, canonical_policy_sha256_hex,
};

pub const DEFAULT_WORKSPACE_PATH: &str = SANDBOX_WORKSPACE_PATH;
const DEFAULT_WORKSPACE_SIZE_MB: u64 = 64;
const MAX_RUN_ID_LENGTH: usize = 64;
const MAX_CONTAINER_NAME_LENGTH: usize = 128;
/// Maximum captured bytes per output stream; further bytes are drained and discarded.
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 64 * 1024;
const OUTPUT_TRUNCATION_MARKER: &str = "\n[truncated]";
const OUTPUT_DRAIN_GRACE: Duration = Duration::from_millis(250);
const MANAGED_BY_LABEL: &str = "xfeat.managed_by";
const RUN_ID_LABEL: &str = "xfeat.run_id";
const FENCING_TOKEN_LABEL: &str = "xfeat.fencing_token";
const RUNTIME_LABEL: &str = "xfeat.runtime";
const ISOLATION_TIER_LABEL: &str = "xfeat.isolation_tier";
const POLICY_SHA256_LABEL: &str = "xfeat.policy_sha256";

/// Explicit sandbox errors; policy validation failures keep their `AppError` code.
#[derive(Debug)]
pub enum SandboxError {
    Policy(AppError),
    UnknownRuntime(String),
    UnknownTier(String),
    UnsupportedRuntime(String),
    IncompatibleIsolationTier {
        runtime: String,
        driver_tier: String,
        required_tier: String,
    },
    InvalidRequest(String),
    InvalidPlan(String),
    Spawn(String),
    Io(std::io::Error),
    Timeout {
        seconds: u64,
    },
    Process {
        exit_code: Option<i32>,
        stderr: String,
    },
    Cleanup(String),
}

impl SandboxError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &str {
        match self {
            Self::Policy(error) => error.code(),
            Self::UnknownRuntime(_) => "UNKNOWN_SANDBOX_RUNTIME",
            Self::UnknownTier(_) => "UNKNOWN_ISOLATION_TIER",
            Self::UnsupportedRuntime(_) => "UNSUPPORTED_SANDBOX_RUNTIME",
            Self::IncompatibleIsolationTier { .. } => "SANDBOX_DRIVER_TIER_INCOMPATIBLE",
            Self::InvalidRequest(_) => "INVALID_SANDBOX_LAUNCH_REQUEST",
            Self::InvalidPlan(_) => "INVALID_SANDBOX_LAUNCH_PLAN",
            Self::Spawn(_) => "SANDBOX_SPAWN_FAILED",
            Self::Io(_) => "SANDBOX_IO_ERROR",
            Self::Timeout { .. } => "SANDBOX_TIMEOUT",
            Self::Process { .. } => "SANDBOX_PROCESS_FAILED",
            Self::Cleanup(_) => "SANDBOX_CLEANUP_FAILED",
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(error) => write!(formatter, "{error}"),
            Self::UnknownRuntime(value) => write!(formatter, "unknown sandbox runtime '{value}'"),
            Self::UnknownTier(value) => write!(formatter, "unknown isolation tier '{value}'"),
            Self::UnsupportedRuntime(value) => {
                write!(formatter, "unsupported sandbox runtime '{value}'")
            }
            Self::IncompatibleIsolationTier {
                runtime,
                driver_tier,
                required_tier,
            } => write!(
                formatter,
                "runtime '{runtime}' provides isolation tier '{driver_tier}' which does not satisfy required tier '{required_tier}'"
            ),
            Self::InvalidRequest(message) => {
                write!(formatter, "invalid sandbox request: {message}")
            }
            Self::InvalidPlan(message) => {
                write!(formatter, "invalid sandbox launch plan: {message}")
            }
            Self::Spawn(message) => write!(formatter, "spawning sandbox process failed: {message}"),
            Self::Io(error) => write!(formatter, "sandbox I/O error: {error}"),
            Self::Timeout { seconds } => {
                write!(formatter, "sandbox exceeded timeout of {seconds} second(s)")
            }
            Self::Process { exit_code, stderr } => write!(
                formatter,
                "sandbox process failed with exit code {exit_code:?}: {stderr}"
            ),
            Self::Cleanup(message) => write!(formatter, "sandbox cleanup failed: {message}"),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<AppError> for SandboxError {
    fn from(error: AppError) -> Self {
        Self::Policy(error)
    }
}

impl From<std::io::Error> for SandboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validated policy fields resolved for a concrete sandbox launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandboxPolicy {
    pub policy_sha256: String,
    pub rootfs_read_only: bool,
    pub workspace_path: String,
    pub workspace_mode: MountMode,
    pub read_only_mounts: Vec<String>,
    pub requires_ca_bundle: bool,
    pub cpu_cores: u32,
    pub memory_mb: u64,
    pub pids_limit: u32,
    pub timeout_sec: u64,
    pub workspace_size_mb: u64,
}

impl ResolvedSandboxPolicy {
    /// Validates `policy` and resolves safe defaults for omitted resource limits.
    pub fn from_policy(policy: &SandboxPolicy) -> Result<Self, SandboxError> {
        policy.validate()?;
        let resources = policy.resources.as_ref();
        let cpu_cores = resources
            .and_then(|value| value.cpu_cores)
            .unwrap_or(DEFAULT_LAUNCH_CPU_CORES);
        let memory_mb = resources
            .and_then(|value| value.memory_mb)
            .unwrap_or(DEFAULT_LAUNCH_MEMORY_MB);
        let pids_limit = resources
            .and_then(|value| value.pids_limit)
            .unwrap_or(DEFAULT_LAUNCH_PIDS_LIMIT);
        let timeout_sec = resources
            .and_then(|value| value.timeout_sec)
            .unwrap_or(DEFAULT_LAUNCH_TIMEOUT_SEC);
        let workspace_size_mb = resources
            .and_then(|value| value.disk_mb)
            .map(|disk_mb| disk_mb.min(DEFAULT_WORKSPACE_SIZE_MB))
            .unwrap_or(DEFAULT_WORKSPACE_SIZE_MB);
        let workspace = policy
            .filesystem
            .as_ref()
            .and_then(|filesystem| filesystem.workspace_mount.as_ref());
        let workspace_path = workspace
            .map(|mount| mount.path.clone())
            .unwrap_or_else(|| DEFAULT_WORKSPACE_PATH.to_string());
        let workspace_mode = workspace.map(|mount| mount.mode).unwrap_or(MountMode::Rw);
        let rootfs_read_only = policy
            .filesystem
            .as_ref()
            .and_then(|filesystem| filesystem.rootfs_read_only)
            .unwrap_or(true);
        let read_only_mounts = policy
            .filesystem
            .as_ref()
            .and_then(|filesystem| filesystem.read_only_mounts.clone())
            .unwrap_or_default();
        Ok(Self {
            policy_sha256: canonical_policy_sha256_hex(policy)?,
            rootfs_read_only,
            workspace_path,
            workspace_mode,
            read_only_mounts,
            requires_ca_bundle: policy.requires_ephemeral_ca_bundle(),
            cpu_cores,
            memory_mb,
            pids_limit,
            timeout_sec,
            workspace_size_mb,
        })
    }
}

/// Per-run request handed to a policy-aware sandbox driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxLaunchRequest {
    /// Run identifier; also names the deterministic container/sandbox.
    pub run_id: String,
    /// Fencing token recorded in deterministic labels and the container name.
    pub fencing_token: String,
    /// OCI rootfs directory for the guest.
    pub rootfs: PathBuf,
    /// Dedicated per-run host work directory removed by cleanup.
    pub work_directory: PathBuf,
    /// Guest command and arguments.
    pub command: Vec<String>,
    /// Host UID for rootless user namespace mapping (gVisor).
    pub uid: u32,
    /// Host GID for rootless user namespace mapping (gVisor).
    pub gid: u32,
    /// Host path of the ephemeral CA bundle mounted read-only when required.
    pub ca_bundle_source: Option<PathBuf>,
    /// Host sources for declared read-only mounts keyed by guest destination.
    pub read_only_mount_sources: BTreeMap<String, PathBuf>,
    /// Optional explicit per-sandbox host Unix gateway directory inside the per-run work directory.
    pub host_gateway_directory: Option<PathBuf>,
}

/// Expected host source type for a bind mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSourceKind {
    RegularFile,
    Directory,
    FileOrDirectory,
}

/// Host source mounted read-only at a guest destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxHostMount {
    pub destination: String,
    pub source: PathBuf,
    pub kind: HostSourceKind,
}

/// A host file materialized before launching the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxFile {
    pub path: PathBuf,
    pub content: String,
}

/// A host command run during cleanup or inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCleanupCommand {
    pub program: PathBuf,
    pub arguments: Vec<String>,
}

/// Deterministic cleanup plan for one sandbox instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCleanupPlan {
    /// Deterministic container/sandbox identifier.
    pub container_name: String,
    /// Run-scoped labels used to discover stale resources without touching neighbors.
    pub labels: BTreeMap<String, String>,
    /// Optional command whose output must contain the container name and all labels before cleanup.
    pub ownership_check: Option<SandboxCleanupCommand>,
    /// Optional JSON file whose `annotations` must exactly match the run-scoped labels.
    pub ownership_file: Option<PathBuf>,
    /// Idempotent resource cleanup commands in execution order.
    pub commands: Vec<SandboxCleanupCommand>,
    /// Optional command listing resources; its output must not contain the container name when absent.
    pub absence_check: Option<SandboxCleanupCommand>,
    /// Dedicated per-run host directories/files removed after verified cleanup.
    pub remove_paths: Vec<PathBuf>,
}

impl SandboxCleanupPlan {
    /// Returns true only when every run-scoped label matches an observed resource.
    pub fn matches_labels(&self, observed: &BTreeMap<String, String>) -> bool {
        self.labels
            .iter()
            .all(|(key, value)| observed.get(key) == Some(value))
    }
}

/// Complete validated launch plan for one sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxLaunchPlan {
    /// Canonical runtime identifier (`kata` or `gvisor`).
    pub runtime: String,
    /// Isolation tier provided by the runtime.
    pub isolation_tier: String,
    /// Deterministic container/sandbox identifier.
    pub container_name: String,
    /// Deterministic run-scoped labels.
    pub labels: BTreeMap<String, String>,
    /// Executable path.
    pub program: PathBuf,
    /// Host command arguments (driver arguments, container name, then guest command for Kata).
    pub arguments: Vec<String>,
    /// Guest environment variables (including CA forwarding when required).
    pub environment: BTreeMap<String, String>,
    /// Host UID mapped to the guest root user (gVisor user namespace).
    pub uid: u32,
    /// Host GID mapped to the guest root group (gVisor user namespace).
    pub gid: u32,
    /// Dedicated per-run host work directory.
    pub work_directory: PathBuf,
    /// OCI rootfs directory for the guest.
    pub rootfs: PathBuf,
    /// Host read-only mount sources.
    pub host_mounts: Vec<SandboxHostMount>,
    /// Optional per-sandbox host Unix gateway directory under `work_directory`.
    pub host_gateway_directory: Option<PathBuf>,
    /// Directories created before spawn (for example the gVisor OCI bundle/state).
    pub directories: Vec<PathBuf>,
    /// Files that must exist before spawn (for example the gVisor OCI config).
    pub files: Vec<SandboxFile>,
    /// Canonical SHA-256 of the effective policy.
    pub policy_sha256: String,
    /// Whether rootfs is mounted read-only.
    pub read_only_rootfs: bool,
    /// Guest workspace mount path.
    pub workspace_path: String,
    /// Whether the ephemeral workspace is mounted read-only.
    pub workspace_read_only: bool,
    /// Guest read-only mounts, including the fixed CA bundle path when required.
    pub read_only_mounts: Vec<String>,
    /// Network posture (`deny`).
    pub network_default: String,
    /// Effective CPU cores limit.
    pub cpu_cores: u32,
    /// Effective memory limit in MiB.
    pub memory_mb: u64,
    /// Effective PIDs limit.
    pub pids_limit: u32,
    /// Effective wall-clock timeout in seconds.
    pub timeout_sec: u64,
    /// Whether the ephemeral CA mount and environment forwarding are required.
    pub requires_ca_bundle: bool,
    /// Deterministic cleanup plan.
    pub cleanup: SandboxCleanupPlan,
}

/// Validates that all CA forwarding environment variables point at the CA mount.
pub fn validate_ca_env_forwarding(
    environment: &BTreeMap<String, String>,
) -> Result<(), SandboxError> {
    for variable in CA_BUNDLE_ENV_VARS {
        if environment.get(variable).map(String::as_str) != Some(CA_BUNDLE_MOUNT_PATH) {
            return Err(SandboxError::Policy(AppError::unprocessable(
                "INVALID_SANDBOX_POLICY",
                format!("ephemeral_ca_mitm requires CA environment forwarding for {variable}"),
            )));
        }
    }
    Ok(())
}

/// Validates policy and returns the canonical bytes re-exported from `xfeat-core`.
pub fn policy_canonical_bytes(policy: &SandboxPolicy) -> Result<Vec<u8>, SandboxError> {
    Ok(policy.canonical_bytes()?)
}

/// Validates policy and returns the canonical SHA-256 hex digest from `xfeat-core`.
pub fn policy_canonical_sha256_hex(policy: &SandboxPolicy) -> Result<String, SandboxError> {
    Ok(policy.canonical_sha256_hex()?)
}

/// Parses strict JSON policy with explicit errors.
pub fn parse_sandbox_policy_json(input: &str) -> Result<SandboxPolicy, SandboxError> {
    Ok(SandboxPolicy::from_json_str(input)?)
}

/// Validates each layer structurally and returns the validated merged policy.
pub fn resolve_policy_layers(layers: &[SandboxPolicy]) -> Result<SandboxPolicy, SandboxError> {
    for layer in layers {
        layer.validate_structure()?;
    }
    Ok(SandboxPolicy::merge_floor_layers(layers)?)
}

fn validate_token(value: &str, field: &str) -> Result<(), SandboxError> {
    if value.is_empty()
        || value.len() > MAX_RUN_ID_LENGTH
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(SandboxError::InvalidRequest(format!(
            "{field} contains unsupported characters or length"
        )));
    }
    Ok(())
}

pub(crate) fn deterministic_name(
    run_id: &str,
    fencing_token: &str,
    policy_sha256: &str,
) -> Result<String, SandboxError> {
    validate_token(run_id, "run_id")?;
    validate_token(fencing_token, "fencing_token")?;
    if policy_sha256.len() < 8 {
        return Err(SandboxError::InvalidRequest(
            "policy_sha256 is too short for a deterministic container name".to_string(),
        ));
    }
    let name = format!(
        "xfeat-sandbox-{run_id}-{fencing_token}-{}",
        &policy_sha256[..8]
    );
    if name.len() > MAX_CONTAINER_NAME_LENGTH {
        return Err(SandboxError::InvalidRequest(
            "run_id, fencing_token and policy hash are too long for a deterministic container name"
                .to_string(),
        ));
    }
    Ok(name)
}

pub(crate) fn run_labels(
    run_id: &str,
    fencing_token: &str,
    runtime: &'static str,
    isolation_tier: &'static str,
    policy_sha256: &str,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (MANAGED_BY_LABEL.to_string(), "xfeat".to_string()),
        (RUN_ID_LABEL.to_string(), run_id.to_string()),
        (FENCING_TOKEN_LABEL.to_string(), fencing_token.to_string()),
        (RUNTIME_LABEL.to_string(), runtime.to_string()),
        (ISOLATION_TIER_LABEL.to_string(), isolation_tier.to_string()),
        (POLICY_SHA256_LABEL.to_string(), policy_sha256.to_string()),
    ])
}

pub(crate) fn guest_environment(resolved: &ResolvedSandboxPolicy) -> BTreeMap<String, String> {
    let mut environment = BTreeMap::new();
    if resolved.requires_ca_bundle {
        for variable in CA_BUNDLE_ENV_VARS {
            environment.insert(variable.to_string(), CA_BUNDLE_MOUNT_PATH.to_string());
        }
    }
    environment
}

fn validate_safe_host_path(field: &str, path: &Path) -> Result<(), SandboxError> {
    let Some(text) = path.to_str() else {
        return Err(SandboxError::InvalidRequest(format!(
            "{field} must be valid UTF-8"
        )));
    };
    let safe_characters = text.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '_' | '-')
    });
    let normalized = text.starts_with('/')
        && text.len() > 1
        && !text.ends_with('/')
        && !text.contains("//")
        && text
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !safe_characters || !normalized {
        return Err(SandboxError::InvalidRequest(format!(
            "{field} must be a normalized absolute host path using only ASCII letters, digits, '/', '.', '_' and '-'"
        )));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(SandboxError::InvalidRequest(
            format!("{field} must not be a symlink"),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::Io(error)),
    }
}

fn validate_host_source(
    field: &str,
    path: &Path,
    kind: HostSourceKind,
    require_exists: bool,
) -> Result<(), SandboxError> {
    validate_safe_host_path(field, path)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if require_exists {
                return Err(SandboxError::InvalidRequest(format!(
                    "{field} does not exist"
                )));
            }
            return Ok(());
        }
        Err(error) => return Err(SandboxError::Io(error)),
    };
    if metadata.file_type().is_symlink() {
        return Err(SandboxError::InvalidRequest(format!(
            "{field} must not be a symlink"
        )));
    }
    let matches_kind = match kind {
        HostSourceKind::RegularFile => metadata.is_file(),
        HostSourceKind::Directory => metadata.is_dir(),
        HostSourceKind::FileOrDirectory => metadata.is_file() || metadata.is_dir(),
    };
    if !matches_kind {
        return Err(SandboxError::InvalidRequest(format!(
            "{field} has the wrong host file type"
        )));
    }
    Ok(())
}

fn validate_non_overlapping(
    first_field: &str,
    first: &Path,
    second_field: &str,
    second: &Path,
) -> Result<(), SandboxError> {
    if first == second || first.starts_with(second) || second.starts_with(first) {
        return Err(SandboxError::InvalidRequest(format!(
            "{first_field} and {second_field} must not overlap"
        )));
    }
    Ok(())
}

fn validate_cleanup_paths(cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError> {
    if cleanup.remove_paths.is_empty() {
        return Err(SandboxError::InvalidPlan(
            "cleanup must declare the per-run work directory to remove".to_string(),
        ));
    }
    for path in &cleanup.remove_paths {
        validate_safe_host_path("cleanup.remove_paths", path)?;
    }
    Ok(())
}

pub(crate) fn validate_request(request: &SandboxLaunchRequest) -> Result<(), SandboxError> {
    validate_token(&request.run_id, "run_id")?;
    validate_token(&request.fencing_token, "fencing_token")?;
    validate_safe_host_path("rootfs", &request.rootfs)?;
    validate_safe_host_path("work_directory", &request.work_directory)?;
    validate_host_source("rootfs", &request.rootfs, HostSourceKind::Directory, true)?;
    if let Some(gateway) = &request.host_gateway_directory {
        validate_host_source(
            "host_gateway_directory",
            gateway,
            HostSourceKind::Directory,
            true,
        )?;
        if gateway == &request.work_directory || !gateway.starts_with(&request.work_directory) {
            return Err(SandboxError::InvalidRequest(
                "host_gateway_directory must be inside the dedicated per-run work_directory"
                    .to_string(),
            ));
        }
    }
    if request.command.is_empty() || request.command.first().is_none_or(String::is_empty) {
        return Err(SandboxError::InvalidRequest(
            "command must not be empty".to_string(),
        ));
    }
    validate_non_overlapping(
        "work_directory",
        &request.work_directory,
        "rootfs",
        &request.rootfs,
    )?;
    if let Some(source) = &request.ca_bundle_source {
        validate_host_source(
            "ca_bundle_source",
            source,
            HostSourceKind::RegularFile,
            true,
        )?;
        validate_non_overlapping(
            "work_directory",
            &request.work_directory,
            "ca_bundle_source",
            source,
        )?;
    }
    for (destination, source) in &request.read_only_mount_sources {
        let field = format!("read_only_mount_sources[{destination}]");
        let kind = if destination == CA_BUNDLE_MOUNT_PATH {
            HostSourceKind::RegularFile
        } else {
            HostSourceKind::FileOrDirectory
        };
        validate_host_source(&field, source, kind, true)?;
        validate_non_overlapping("work_directory", &request.work_directory, &field, source)?;
    }
    Ok(())
}

pub(crate) fn resolve_read_only_mount_sources(
    resolved: &ResolvedSandboxPolicy,
    request: &SandboxLaunchRequest,
) -> Result<Vec<SandboxHostMount>, SandboxError> {
    let mut mounts = Vec::new();
    for destination in &resolved.read_only_mounts {
        let source = if destination == CA_BUNDLE_MOUNT_PATH {
            request
                .ca_bundle_source
                .clone()
                .or_else(|| request.read_only_mount_sources.get(destination).cloned())
        } else {
            request.read_only_mount_sources.get(destination).cloned()
        };
        let Some(source) = source else {
            return Err(SandboxError::InvalidRequest(format!(
                "read-only mount {destination} has no host source"
            )));
        };
        let kind = if destination == CA_BUNDLE_MOUNT_PATH {
            HostSourceKind::RegularFile
        } else {
            HostSourceKind::FileOrDirectory
        };
        validate_host_source(
            &format!("read_only_mount_sources[{destination}]"),
            &source,
            kind,
            true,
        )?;
        validate_non_overlapping(
            "work_directory",
            &request.work_directory,
            "mount source",
            &source,
        )?;
        mounts.push(SandboxHostMount {
            destination: destination.clone(),
            source,
            kind,
        });
    }
    if resolved.requires_ca_bundle
        && !mounts
            .iter()
            .any(|mount| mount.destination == CA_BUNDLE_MOUNT_PATH)
    {
        return Err(SandboxError::InvalidRequest(format!(
            "ephemeral_ca_mitm requires a host source for {CA_BUNDLE_MOUNT_PATH}"
        )));
    }
    Ok(mounts)
}

fn output_mentions_name(output: &str, name: &str) -> bool {
    output
        .split(|character: char| {
            character.is_whitespace()
                || matches!(
                    character,
                    ',' | ';' | ':' | '"' | '\'' | '[' | ']' | '{' | '}'
                )
        })
        .any(|token| token == name)
}

fn validate_label_output(
    output: &str,
    container_name: &str,
    labels: &BTreeMap<String, String>,
) -> bool {
    if !output_mentions_name(output, container_name) {
        return false;
    }
    labels.iter().all(|(key, value)| {
        output.contains(&format!("{key}={value}"))
            || output.contains(&format!("\"{key}\": \"{value}\""))
            || output.contains(&format!("\"{key}\":\"{value}\""))
            || output.contains(&format!("{key}: {value}"))
            || output.contains(&format!("{key}:{value}"))
    })
}

fn parse_kata_mount(specification: &str) -> Result<BTreeMap<&str, &str>, SandboxError> {
    let mut fields = BTreeMap::new();
    for part in specification.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return Err(SandboxError::InvalidPlan(
                "Kata mount specification must use key=value fields".to_string(),
            ));
        };
        if fields.insert(key, value).is_some() {
            return Err(SandboxError::InvalidPlan(
                "Kata mount specification has duplicate fields".to_string(),
            ));
        }
    }
    if !fields.contains_key("dst") || !fields.contains_key("type") {
        return Err(SandboxError::InvalidPlan(
            "Kata mount specification requires type and dst".to_string(),
        ));
    }
    Ok(fields)
}

fn validate_kata_arguments(
    plan: &SandboxLaunchPlan,
    name_index: usize,
) -> Result<(), SandboxError> {
    let prefix = &plan.arguments[..name_index];
    let expected_memory_bytes = plan
        .memory_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| SandboxError::InvalidPlan("memory_mb overflows bytes".to_string()))?;
    for argument in prefix {
        if argument.starts_with("--privileged")
            || argument.starts_with("--net-host")
            || argument.starts_with("--network")
            || argument.starts_with("--ignore-cgroups")
            || argument == "host_direct"
            || argument == "runc"
            || argument.starts_with("--runtime=")
        {
            return Err(SandboxError::InvalidPlan(format!(
                "prohibited Kata launch argument '{argument}'"
            )));
        }
    }
    if prefix.len() < 5 || prefix[0] != "-a" || prefix[2] != "-n" || prefix[4] != "run" {
        return Err(SandboxError::InvalidPlan(
            "Kata plan must invoke ctr -a <socket> -n <namespace> run".to_string(),
        ));
    }
    let socket = prefix[1].as_str();
    let namespace = prefix[3].as_str();
    for (field, value) in [
        ("containerd socket", socket),
        ("containerd namespace", namespace),
    ] {
        if value.is_empty()
            || !value.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '_' | '-')
            })
        {
            return Err(SandboxError::InvalidPlan(format!(
                "Kata {field} contains unsafe characters"
            )));
        }
    }
    let mut seen_runtime = false;
    let mut seen_rootfs = false;
    let mut seen_read_only = false;
    let mut seen_memory = false;
    let mut seen_cpus = false;
    let mut seen_pids = false;
    let mut workspace_mount_seen = false;
    let mut labels = BTreeMap::new();
    let mut environment = BTreeMap::new();
    let mut expected_bind_mounts: BTreeMap<&str, &Path> = BTreeMap::new();
    for mount in &plan.host_mounts {
        expected_bind_mounts.insert(mount.destination.as_str(), mount.source.as_path());
    }
    let mut observed_bind_mounts: BTreeMap<String, String> = BTreeMap::new();
    let mut observed_mount_destinations = BTreeSet::new();
    let mut observed_tmpfs_mounts = 0_u32;
    let mut cgroup_mount_seen = false;
    let mut index = 0;
    while index < prefix.len() {
        let argument = &prefix[index];
        let next = || {
            prefix
                .get(index + 1)
                .ok_or_else(|| SandboxError::InvalidPlan(format!("missing value for {argument}")))
        };
        match argument.as_str() {
            "--runtime" => {
                if next()? != "io.containerd.kata.v2" {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan must select io.containerd.kata.v2".to_string(),
                    ));
                }
                seen_runtime = true;
                index += 2;
            }
            "--rootfs" => {
                if next()?.as_str() != plan.rootfs.to_string_lossy() {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan rootfs argument does not match plan rootfs".to_string(),
                    ));
                }
                seen_rootfs = true;
                index += 2;
            }
            "--read-only" => {
                seen_read_only = true;
                index += 1;
            }
            "--memory-limit" => {
                let value = next()?;
                if value != &expected_memory_bytes.to_string() {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan memory limit does not match policy".to_string(),
                    ));
                }
                seen_memory = true;
                index += 2;
            }
            "--cpus" => {
                let value = next()?;
                if value != &plan.cpu_cores.to_string() {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan CPU limit does not match policy".to_string(),
                    ));
                }
                seen_cpus = true;
                index += 2;
            }
            "--pids-limit" => {
                let value = next()?;
                if value != &plan.pids_limit.to_string() {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan PIDs limit does not match policy".to_string(),
                    ));
                }
                seen_pids = true;
                index += 2;
            }
            "--mount" => {
                let specification = next()?;
                let fields = parse_kata_mount(specification)?;
                let mount_type = *fields.get("type").unwrap_or(&"");
                let destination = *fields.get("dst").unwrap_or(&"");
                let options = *fields.get("options").unwrap_or(&"");
                if !observed_mount_destinations.insert(destination.to_string()) {
                    return Err(SandboxError::InvalidPlan(format!(
                        "Kata plan has duplicate mount destination '{destination}'"
                    )));
                }
                match mount_type {
                    "tmpfs" => {
                        if destination != plan.workspace_path {
                            return Err(SandboxError::InvalidPlan(format!(
                                "unexpected Kata tmpfs mount destination '{destination}'"
                            )));
                        }
                        let mode = if plan.workspace_read_only { "ro" } else { "rw" };
                        let option_values: Vec<&str> = options.split(':').collect();
                        if option_values.contains(&"rw") && option_values.contains(&"ro") {
                            return Err(SandboxError::InvalidPlan(
                                "Kata workspace mount has conflicting rw and ro options"
                                    .to_string(),
                            ));
                        }
                        if fields.get("src") != Some(&"tmpfs")
                            || !option_values.contains(&mode)
                            || !option_values.contains(&"nosuid")
                            || !option_values.contains(&"nodev")
                        {
                            return Err(SandboxError::InvalidPlan(
                                "Kata workspace tmpfs mount does not match policy".to_string(),
                            ));
                        }
                        workspace_mount_seen = true;
                        observed_tmpfs_mounts += 1;
                    }
                    "cgroup" => {
                        if destination != "/sys/fs/cgroup" || fields.get("src") != Some(&"cgroup") {
                            return Err(SandboxError::InvalidPlan(
                                "Kata cgroup mount must bind src=cgroup to /sys/fs/cgroup"
                                    .to_string(),
                            ));
                        }
                        let option_values: Vec<&str> = options.split(':').collect();
                        if !option_values.contains(&"ro") || option_values.contains(&"rw") {
                            return Err(SandboxError::InvalidPlan(
                                "Kata cgroup mount must be read-only".to_string(),
                            ));
                        }
                        cgroup_mount_seen = true;
                        observed_tmpfs_mounts += 1;
                    }
                    "bind" => {
                        let source = *fields.get("src").unwrap_or(&"");
                        let option_values: Vec<&str> = options.split(':').collect();
                        if !option_values.contains(&"ro")
                            || !option_values.contains(&"rbind")
                            || option_values.contains(&"rw")
                        {
                            return Err(SandboxError::InvalidPlan(
                                "Kata bind mounts must be read-only".to_string(),
                            ));
                        }
                        if observed_bind_mounts
                            .insert(destination.to_string(), source.to_string())
                            .is_some()
                        {
                            return Err(SandboxError::InvalidPlan(
                                "Kata plan has duplicate bind mount destinations".to_string(),
                            ));
                        }
                    }
                    other => {
                        return Err(SandboxError::InvalidPlan(format!(
                            "unsupported Kata mount type '{other}'"
                        )));
                    }
                }
                index += 2;
            }
            "--label" => {
                let value = next()?;
                let Some((key, label_value)) = value.split_once('=') else {
                    return Err(SandboxError::InvalidPlan(
                        "Kata label must use key=value".to_string(),
                    ));
                };
                if labels
                    .insert(key.to_string(), label_value.to_string())
                    .is_some()
                {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan has duplicate labels".to_string(),
                    ));
                }
                index += 2;
            }
            "--env" => {
                let value = next()?;
                let Some((key, env_value)) = value.split_once('=') else {
                    return Err(SandboxError::InvalidPlan(
                        "Kata env must use KEY=VALUE".to_string(),
                    ));
                };
                if environment
                    .insert(key.to_string(), env_value.to_string())
                    .is_some()
                {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan has duplicate environment variables".to_string(),
                    ));
                }
                index += 2;
            }
            "-a" | "-n" => {
                if index != 0 && index != 2 {
                    return Err(SandboxError::InvalidPlan(
                        "unexpected Kata ctr connection flag".to_string(),
                    ));
                }
                index += 2;
            }
            "run" | "--rm" => {
                index += 1;
            }
            other => {
                return Err(SandboxError::InvalidPlan(format!(
                    "unexpected Kata driver argument '{other}'"
                )));
            }
        }
    }
    if !seen_runtime
        || !seen_rootfs
        || !seen_read_only
        || !seen_memory
        || !seen_cpus
        || !seen_pids
        || !workspace_mount_seen
        || !cgroup_mount_seen
        || observed_tmpfs_mounts < 2
    {
        return Err(SandboxError::InvalidPlan(
            "Kata plan is missing required safety arguments".to_string(),
        ));
    }
    if labels != plan.labels {
        return Err(SandboxError::InvalidPlan(
            "Kata plan labels do not match plan labels".to_string(),
        ));
    }
    if environment != plan.environment {
        return Err(SandboxError::InvalidPlan(
            "Kata plan environment does not match plan environment".to_string(),
        ));
    }
    if observed_bind_mounts.len() != expected_bind_mounts.len() {
        return Err(SandboxError::InvalidPlan(
            "Kata plan bind mounts do not match host mounts".to_string(),
        ));
    }
    for (destination, source) in expected_bind_mounts {
        if observed_bind_mounts.get(destination).map(String::as_str)
            != Some(source.to_string_lossy().as_ref())
        {
            return Err(SandboxError::InvalidPlan(format!(
                "Kata plan bind mount {destination} does not match its host source"
            )));
        }
    }
    let base = vec![
        "-a".to_string(),
        socket.to_string(),
        "-n".to_string(),
        namespace.to_string(),
    ];
    let with_base = |tail: &[&str]| {
        let mut arguments = base.clone();
        arguments.extend(tail.iter().map(|value| (*value).to_string()));
        SandboxCleanupCommand {
            program: plan.program.clone(),
            arguments,
        }
    };
    let expected_ownership = with_base(&["containers", "info", &plan.container_name]);
    let expected_absence = with_base(&["containers", "ls"]);
    let expected_commands = vec![
        with_base(&["task", "kill", "-f", &plan.container_name]),
        with_base(&["task", "delete", "-f", &plan.container_name]),
        with_base(&["container", "delete", "-f", &plan.container_name]),
    ];
    if plan.cleanup.ownership_file.is_some() {
        return Err(SandboxError::InvalidPlan(
            "Kata cleanup must verify ownership with ctr containers info".to_string(),
        ));
    }
    if plan.cleanup.ownership_check.as_ref() != Some(&expected_ownership) {
        return Err(SandboxError::InvalidPlan(
            "Kata cleanup ownership check must use the same socket/namespace and container name"
                .to_string(),
        ));
    }
    if plan.cleanup.absence_check.as_ref() != Some(&expected_absence) {
        return Err(SandboxError::InvalidPlan(
            "Kata cleanup absence check must list containers with the same socket/namespace"
                .to_string(),
        ));
    }
    if plan.cleanup.commands != expected_commands {
        return Err(SandboxError::InvalidPlan(
            "Kata cleanup commands must exactly match task kill/delete and container delete"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_gvisor_config(plan: &SandboxLaunchPlan) -> Result<(), SandboxError> {
    let bundle_directory = plan.work_directory.join("bundle");
    let state_directory = plan.work_directory.join("state");
    let config_path = bundle_directory.join("config.json");
    if plan.files.len() != 1 || plan.files[0].path != config_path {
        return Err(SandboxError::InvalidPlan(
            "gVisor plan must materialize exactly the bundle config.json".to_string(),
        ));
    }
    let config: Value = serde_json::from_str(&plan.files[0].content).map_err(|error| {
        SandboxError::InvalidPlan(format!("invalid gVisor OCI config: {error}"))
    })?;
    if config["ociVersion"] != "1.0.0" {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI config must use ociVersion 1.0.0".to_string(),
        ));
    }
    if config["process"]["user"]["uid"] != 0 || config["process"]["user"]["gid"] != 0 {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI process user must be guest uid 0 and gid 0".to_string(),
        ));
    }
    let capability_object = config["process"]["capabilities"]
        .as_object()
        .ok_or_else(|| {
            SandboxError::InvalidPlan("gVisor OCI capabilities must be an object".to_string())
        })?;
    let expected_capability_keys: BTreeSet<&str> =
        BTreeSet::from(["bounding", "effective", "inheritable", "permitted"]);
    if capability_object
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != expected_capability_keys
    {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI capabilities must contain exactly bounding, effective, inheritable and permitted sets"
                .to_string(),
        ));
    }
    let allowed_capabilities: BTreeSet<&str> =
        BTreeSet::from(["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"]);
    for capability_set in ["bounding", "effective", "inheritable", "permitted"] {
        let values = config["process"]["capabilities"][capability_set]
            .as_array()
            .ok_or_else(|| {
                SandboxError::InvalidPlan(format!(
                    "gVisor OCI capability set {capability_set} is missing"
                ))
            })?;
        let observed: BTreeSet<&str> = values.iter().filter_map(Value::as_str).collect();
        if observed.len() != values.len() || observed != allowed_capabilities {
            return Err(SandboxError::InvalidPlan(format!(
                "gVisor OCI capability set {capability_set} is not restricted to the allowed capabilities"
            )));
        }
    }
    if config["root"]["path"] != plan.rootfs.to_string_lossy().as_ref()
        || config["root"]["readonly"] != plan.read_only_rootfs
        || config["root"]["readonly"] != true
    {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI root does not match the read-only plan rootfs".to_string(),
        ));
    }
    let expected_memory_bytes = plan
        .memory_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| SandboxError::InvalidPlan("memory_mb overflows bytes".to_string()))?;
    let expected_cpu_quota = plan
        .cpu_cores
        .checked_mul(100_000)
        .ok_or_else(|| SandboxError::InvalidPlan("cpu_cores overflows quota".to_string()))?;
    if config["linux"]["resources"]["memory"]["limit"] != expected_memory_bytes
        || config["linux"]["resources"]["cpu"]["quota"] != expected_cpu_quota
        || config["linux"]["resources"]["cpu"]["period"] != 100_000
        || config["linux"]["resources"]["pids"]["limit"] != plan.pids_limit
    {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI resources do not match plan limits".to_string(),
        ));
    }
    let namespaces = config["linux"]["namespaces"]
        .as_array()
        .ok_or_else(|| SandboxError::InvalidPlan("gVisor OCI namespaces missing".to_string()))?;
    let expected_namespaces: BTreeSet<&str> =
        BTreeSet::from(["user", "pid", "ipc", "uts", "mount", "network"]);
    let mut observed_namespaces = BTreeSet::new();
    for namespace in namespaces {
        if namespace.get("path").is_some_and(|path| !path.is_null()) {
            return Err(SandboxError::InvalidPlan(
                "gVisor OCI namespace entries must not specify a host namespace path".to_string(),
            ));
        }
        let Some(namespace_type) = namespace["type"].as_str() else {
            return Err(SandboxError::InvalidPlan(
                "gVisor OCI namespace entry is missing a type".to_string(),
            ));
        };
        if !observed_namespaces.insert(namespace_type) {
            return Err(SandboxError::InvalidPlan(format!(
                "gVisor OCI namespace '{namespace_type}' is duplicated"
            )));
        }
    }
    if observed_namespaces != expected_namespaces || namespaces.len() != expected_namespaces.len() {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI config must declare exactly the user, pid, ipc, uts, mount and network namespaces without host paths"
                .to_string(),
        ));
    }
    for (field, expected_host_id) in [("uidMappings", plan.uid), ("gidMappings", plan.gid)] {
        let mappings = config["linux"][field]
            .as_array()
            .ok_or_else(|| SandboxError::InvalidPlan(format!("gVisor OCI {field} missing")))?;
        if mappings.len() != 1
            || mappings[0]["containerID"] != 0
            || mappings[0]["hostID"] != expected_host_id
            || mappings[0]["size"] != 1
        {
            return Err(SandboxError::InvalidPlan(format!(
                "gVisor OCI {field} must map guest 0 to host id {expected_host_id} with size 1"
            )));
        }
    }
    let annotations = config["annotations"]
        .as_object()
        .ok_or_else(|| SandboxError::InvalidPlan("gVisor OCI annotations missing".to_string()))?;
    for (key, value) in &plan.labels {
        if annotations.get(key).and_then(Value::as_str) != Some(value.as_str()) {
            return Err(SandboxError::InvalidPlan(
                "gVisor OCI annotations do not match plan labels".to_string(),
            ));
        }
    }
    if annotations.len() != plan.labels.len() {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI annotations contain unexpected labels".to_string(),
        ));
    }
    let mounts = config["mounts"]
        .as_array()
        .ok_or_else(|| SandboxError::InvalidPlan("gVisor OCI mounts missing".to_string()))?;
    let mut workspace_seen = false;
    let mut seen_mount_destinations = BTreeSet::new();
    let mut bind_destinations = BTreeMap::new();
    for mount in mounts {
        let destination = mount["destination"].as_str().unwrap_or("");
        let mount_type = mount["type"].as_str().unwrap_or("");
        if !seen_mount_destinations.insert(destination.to_string()) {
            return Err(SandboxError::InvalidPlan(format!(
                "gVisor OCI mount destination '{destination}' is duplicated"
            )));
        }
        let options: Vec<&str> = mount["options"]
            .as_array()
            .map(|values| values.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        match destination {
            "/proc" if mount_type == "proc" => {}
            "/dev" if mount_type == "tmpfs" => {}
            "/sys" if mount_type == "sysfs" && options.contains(&"ro") => {}
            destination if destination == plan.workspace_path && mount_type == "tmpfs" => {
                let mode = if plan.workspace_read_only { "ro" } else { "rw" };
                if options.contains(&"rw") && options.contains(&"ro") {
                    return Err(SandboxError::InvalidPlan(
                        "gVisor workspace mount has conflicting rw and ro options".to_string(),
                    ));
                }
                if mount["source"] != "tmpfs"
                    || !options.contains(&mode)
                    || !options.contains(&"nosuid")
                    || !options.contains(&"nodev")
                {
                    return Err(SandboxError::InvalidPlan(
                        "gVisor workspace mount does not match policy".to_string(),
                    ));
                }
                workspace_seen = true;
            }
            destination if mount_type == "bind" => {
                if !options.contains(&"ro")
                    || !options.contains(&"rbind")
                    || options.contains(&"rw")
                {
                    return Err(SandboxError::InvalidPlan(
                        "gVisor bind mounts must be read-only".to_string(),
                    ));
                }
                if bind_destinations
                    .insert(
                        destination.to_string(),
                        mount["source"].as_str().unwrap_or("").to_string(),
                    )
                    .is_some()
                {
                    return Err(SandboxError::InvalidPlan(format!(
                        "gVisor OCI bind mount destination '{destination}' is duplicated"
                    )));
                }
            }
            other => {
                return Err(SandboxError::InvalidPlan(format!(
                    "unexpected gVisor OCI mount destination '{other}'"
                )));
            }
        }
    }
    if !workspace_seen {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI config is missing the ephemeral workspace mount".to_string(),
        ));
    }
    let mut expected_binds: BTreeMap<String, String> = plan
        .host_mounts
        .iter()
        .map(|mount| {
            (
                mount.destination.clone(),
                mount.source.to_string_lossy().into_owned(),
            )
        })
        .collect();
    if let Some(gateway) = &plan.host_gateway_directory {
        expected_binds.insert(
            crate::gvisor::GVISOR_HOST_GATEWAY_MOUNT_PATH.to_string(),
            gateway.to_string_lossy().into_owned(),
        );
    }
    if bind_destinations != expected_binds {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI bind mounts must exactly match the destination-to-source host mount map"
                .to_string(),
        ));
    }
    let process_environment = config["process"]["env"]
        .as_array()
        .ok_or_else(|| SandboxError::InvalidPlan("gVisor OCI process env missing".to_string()))?;
    for entry in process_environment {
        if entry.as_str().is_none() {
            return Err(SandboxError::InvalidPlan(
                "gVisor OCI process environment entries must be strings".to_string(),
            ));
        }
    }
    for variable in CA_BUNDLE_ENV_VARS {
        let expected = format!("{variable}={CA_BUNDLE_MOUNT_PATH}");
        let prefix = format!("{variable}=");
        let mut matches = 0_usize;
        for entry in process_environment {
            let Some(entry) = entry.as_str() else {
                continue;
            };
            if entry.starts_with(&prefix) {
                if entry != expected {
                    return Err(SandboxError::InvalidPlan(format!(
                        "gVisor OCI CA environment variable {variable} must equal {CA_BUNDLE_MOUNT_PATH}"
                    )));
                }
                matches += 1;
            }
        }
        let valid = if plan.requires_ca_bundle {
            matches == 1
        } else {
            matches == 0
        };
        if !valid {
            return Err(SandboxError::InvalidPlan(
                "gVisor OCI CA environment forwarding does not match policy".to_string(),
            ));
        }
    }
    let process_args = config["process"]["args"]
        .as_array()
        .ok_or_else(|| SandboxError::InvalidPlan("gVisor OCI process args missing".to_string()))?;
    if process_args.is_empty() {
        return Err(SandboxError::InvalidPlan(
            "gVisor OCI process args must not be empty".to_string(),
        ));
    }
    if plan.arguments.last().map(String::as_str) != Some(plan.container_name.as_str()) {
        return Err(SandboxError::InvalidPlan(
            "gVisor plan must end with the container name".to_string(),
        ));
    }
    let expected_root = format!("--root={}", state_directory.display());
    let expected_bundle = bundle_directory.to_string_lossy().into_owned();
    let expected_gateway_flag = plan.host_gateway_directory.is_some();
    let mut observed_gateway_flag = false;
    let mut network_none_seen = false;
    let mut root_seen = false;
    let mut run_seen = false;
    let mut bundle_flag_seen = false;
    let driver_arguments = &plan.arguments[..plan.arguments.len() - 1];
    let mut index = 0;
    while index < driver_arguments.len() {
        let argument = &driver_arguments[index];
        if argument.starts_with("--privileged")
            || argument.starts_with("--net-host")
            || argument.starts_with("--ignore-cgroups")
            || argument.starts_with("--network") && argument != "--network=none"
            || argument.starts_with("--host-uds")
        {
            if argument == "--host-uds=open" {
                observed_gateway_flag = true;
                index += 1;
                continue;
            }
            return Err(SandboxError::InvalidPlan(format!(
                "prohibited gVisor launch argument '{argument}'"
            )));
        }
        match argument.as_str() {
            "--network=none" => network_none_seen = true,
            value if value == expected_root => root_seen = true,
            "run" => run_seen = true,
            "-bundle" => {
                let Some(bundle_path) = driver_arguments.get(index + 1) else {
                    return Err(SandboxError::InvalidPlan(
                        "missing value for -bundle".to_string(),
                    ));
                };
                if bundle_path != &expected_bundle {
                    return Err(SandboxError::InvalidPlan(
                        "gVisor bundle argument does not match the plan work directory".to_string(),
                    ));
                }
                bundle_flag_seen = true;
                index += 1;
            }
            other => {
                return Err(SandboxError::InvalidPlan(format!(
                    "unexpected gVisor driver argument '{other}'"
                )));
            }
        }
        index += 1;
    }
    if !network_none_seen
        || !root_seen
        || !run_seen
        || !bundle_flag_seen
        || observed_gateway_flag != expected_gateway_flag
    {
        return Err(SandboxError::InvalidPlan(
            "gVisor plan is missing required isolation arguments".to_string(),
        ));
    }
    let expected_kill = SandboxCleanupCommand {
        program: plan.program.clone(),
        arguments: vec![
            expected_root.clone(),
            "kill".to_string(),
            plan.container_name.clone(),
        ],
    };
    let expected_delete = SandboxCleanupCommand {
        program: plan.program.clone(),
        arguments: vec![
            expected_root.clone(),
            "delete".to_string(),
            "-f".to_string(),
            plan.container_name.clone(),
        ],
    };
    let expected_absence = SandboxCleanupCommand {
        program: plan.program.clone(),
        arguments: vec![expected_root.clone(), "list".to_string()],
    };
    if plan.cleanup.ownership_check.is_some()
        || plan.cleanup.ownership_file.as_deref() != Some(config_path.as_path())
    {
        return Err(SandboxError::InvalidPlan(
            "gVisor cleanup must verify ownership with the bundle config annotations".to_string(),
        ));
    }
    if plan.cleanup.commands != vec![expected_kill, expected_delete] {
        return Err(SandboxError::InvalidPlan(
            "gVisor cleanup commands must exactly match kill and delete -f with the plan state root"
                .to_string(),
        ));
    }
    if plan.cleanup.absence_check.as_ref() != Some(&expected_absence) {
        return Err(SandboxError::InvalidPlan(
            "gVisor cleanup absence check must list containers with the plan state root"
                .to_string(),
        ));
    }
    Ok(())
}

impl SandboxLaunchPlan {
    /// Validates plan invariants that must hold before any process spawn.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.runtime != "kata" && self.runtime != "gvisor" {
            return Err(SandboxError::InvalidPlan(format!(
                "unsupported sandbox runtime '{}'",
                self.runtime
            )));
        }
        match (self.runtime.as_str(), self.isolation_tier.as_str()) {
            ("kata", "microvm") | ("gvisor", "userspace_kernel") => {}
            _ => {
                return Err(SandboxError::InvalidPlan(format!(
                    "runtime '{}' does not provide isolation tier '{}'",
                    self.runtime, self.isolation_tier
                )));
            }
        }
        if !self.read_only_rootfs {
            return Err(SandboxError::InvalidPlan(
                "rootfs must be read-only".to_string(),
            ));
        }
        if self.network_default != "deny" {
            return Err(SandboxError::InvalidPlan(
                "network must default to deny".to_string(),
            ));
        }
        if self.workspace_path != DEFAULT_WORKSPACE_PATH {
            return Err(SandboxError::InvalidPlan(format!(
                "workspace path must be {DEFAULT_WORKSPACE_PATH}"
            )));
        }
        if self.cpu_cores == 0
            || self.memory_mb == 0
            || self.pids_limit == 0
            || self.timeout_sec == 0
        {
            return Err(SandboxError::InvalidPlan(
                "resource limits must be positive".to_string(),
            ));
        }
        if self.policy_sha256.len() != 64
            || !self
                .policy_sha256
                .chars()
                .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
        {
            return Err(SandboxError::InvalidPlan(
                "policy_sha256 must be 64 lowercase hex characters".to_string(),
            ));
        }
        validate_safe_host_path("plan.work_directory", &self.work_directory)?;
        validate_safe_host_path("plan.rootfs", &self.rootfs)?;
        validate_host_source("plan.rootfs", &self.rootfs, HostSourceKind::Directory, true)?;
        if fs::symlink_metadata(&self.work_directory).is_ok() {
            validate_host_source(
                "plan.work_directory",
                &self.work_directory,
                HostSourceKind::Directory,
                true,
            )?;
        }
        validate_non_overlapping(
            "plan.work_directory",
            &self.work_directory,
            "plan.rootfs",
            &self.rootfs,
        )?;
        if let Some(gateway) = &self.host_gateway_directory {
            validate_host_source(
                "plan.host_gateway_directory",
                gateway,
                HostSourceKind::Directory,
                true,
            )?;
            if gateway == &self.work_directory || !gateway.starts_with(&self.work_directory) {
                return Err(SandboxError::InvalidPlan(
                    "host_gateway_directory must be inside work_directory".to_string(),
                ));
            }
            validate_non_overlapping(
                "plan.host_gateway_directory",
                gateway,
                "plan.rootfs",
                &self.rootfs,
            )?;
        }
        for directory in &self.directories {
            validate_safe_host_path("plan.directories", directory)?;
            if !directory.starts_with(&self.work_directory) {
                return Err(SandboxError::InvalidPlan(
                    "plan directories must be inside work_directory".to_string(),
                ));
            }
        }
        for file in &self.files {
            validate_safe_host_path("plan.files", &file.path)?;
            if !file.path.starts_with(&self.work_directory) {
                return Err(SandboxError::InvalidPlan(
                    "plan files must be inside work_directory".to_string(),
                ));
            }
        }
        validate_cleanup_paths(&self.cleanup)?;
        if self.cleanup.container_name != self.container_name {
            return Err(SandboxError::InvalidPlan(
                "cleanup container name does not match the launch plan".to_string(),
            ));
        }
        if self.cleanup.labels != self.labels {
            return Err(SandboxError::InvalidPlan(
                "cleanup labels do not match the launch plan".to_string(),
            ));
        }
        if self.cleanup.remove_paths != vec![self.work_directory.clone()] {
            return Err(SandboxError::InvalidPlan(
                "cleanup remove_paths must be exactly the dedicated work_directory".to_string(),
            ));
        }
        let Some(run_id) = self.labels.get(RUN_ID_LABEL) else {
            return Err(SandboxError::InvalidPlan(
                "plan labels are missing xfeat.run_id".to_string(),
            ));
        };
        let Some(fencing_token) = self.labels.get(FENCING_TOKEN_LABEL) else {
            return Err(SandboxError::InvalidPlan(
                "plan labels are missing xfeat.fencing_token".to_string(),
            ));
        };
        if self.labels.get(MANAGED_BY_LABEL).map(String::as_str) != Some("xfeat")
            || self.labels.get(RUNTIME_LABEL) != Some(&self.runtime)
            || self.labels.get(ISOLATION_TIER_LABEL) != Some(&self.isolation_tier)
            || self.labels.get(POLICY_SHA256_LABEL) != Some(&self.policy_sha256)
        {
            return Err(SandboxError::InvalidPlan(
                "plan labels do not match runtime, tier or policy hash".to_string(),
            ));
        }
        if self.container_name != deterministic_name(run_id, fencing_token, &self.policy_sha256)? {
            return Err(SandboxError::InvalidPlan(
                "container name does not bind run_id, fencing_token and policy_sha256".to_string(),
            ));
        }
        if self.cleanup.commands.is_empty() {
            return Err(SandboxError::InvalidPlan(
                "cleanup must include resource cleanup commands".to_string(),
            ));
        }
        if self.cleanup.ownership_check.is_none() && self.cleanup.ownership_file.is_none() {
            return Err(SandboxError::InvalidPlan(
                "cleanup must verify ownership by command or file before deleting resources"
                    .to_string(),
            ));
        }
        if self.cleanup.absence_check.is_none() {
            return Err(SandboxError::InvalidPlan(
                "cleanup must declare an absence check command".to_string(),
            ));
        }
        for command in &self.cleanup.commands {
            if command.program != self.program
                || command.arguments.is_empty()
                || !command
                    .arguments
                    .iter()
                    .any(|argument| argument == &self.container_name)
            {
                return Err(SandboxError::InvalidPlan(
                    "cleanup commands must target the exact container name with the plan program"
                        .to_string(),
                ));
            }
        }
        if let Some(check) = &self.cleanup.ownership_check
            && (check.program != self.program
                || !check
                    .arguments
                    .iter()
                    .any(|argument| argument == &self.container_name))
        {
            return Err(SandboxError::InvalidPlan(
                "cleanup ownership check must target the exact container name".to_string(),
            ));
        }
        if let Some(check) = &self.cleanup.absence_check
            && check.program != self.program
        {
            return Err(SandboxError::InvalidPlan(
                "cleanup absence check must use the plan program".to_string(),
            ));
        }
        if let Some(ownership_file) = &self.cleanup.ownership_file {
            validate_safe_host_path("cleanup.ownership_file", ownership_file)?;
            if !ownership_file.starts_with(&self.work_directory) {
                return Err(SandboxError::InvalidPlan(
                    "cleanup ownership file must be inside work_directory".to_string(),
                ));
            }
        }
        for mount in &self.host_mounts {
            if !self.read_only_mounts.contains(&mount.destination) {
                return Err(SandboxError::InvalidPlan(format!(
                    "host mount destination {} is not declared in read_only_mounts",
                    mount.destination
                )));
            }
            validate_host_source("plan.host_mounts", &mount.source, mount.kind, true)?;
            validate_non_overlapping(
                "plan.work_directory",
                &self.work_directory,
                "plan.host_mounts",
                &mount.source,
            )?;
            validate_non_overlapping(
                "plan.rootfs",
                &self.rootfs,
                "plan.host_mounts",
                &mount.source,
            )?;
        }
        let mut seen_destinations = BTreeMap::new();
        for mount in &self.host_mounts {
            if seen_destinations
                .insert(mount.destination.as_str(), mount.source.as_path())
                .is_some()
            {
                return Err(SandboxError::InvalidPlan(
                    "plan has duplicate host mount destinations".to_string(),
                ));
            }
        }
        if self.read_only_mounts.len() != self.host_mounts.len() {
            return Err(SandboxError::InvalidPlan(
                "host mount sources must match declared read-only mounts".to_string(),
            ));
        }
        if self.requires_ca_bundle {
            if !self
                .read_only_mounts
                .iter()
                .any(|mount| mount == CA_BUNDLE_MOUNT_PATH)
            {
                return Err(SandboxError::InvalidPlan(format!(
                    "ephemeral_ca_mitm requires read-only mount {CA_BUNDLE_MOUNT_PATH}"
                )));
            }
            validate_ca_env_forwarding(&self.environment)?;
        } else if self
            .environment
            .keys()
            .any(|key| CA_BUNDLE_ENV_VARS.iter().any(|variable| variable == key))
        {
            return Err(SandboxError::InvalidPlan(
                "CA environment forwarding is only valid with ephemeral_ca_mitm".to_string(),
            ));
        }
        let mut seen_read_only_mounts = BTreeSet::new();
        for destination in &self.read_only_mounts {
            if !seen_read_only_mounts.insert(destination.as_str()) {
                return Err(SandboxError::InvalidPlan(format!(
                    "read-only mount destination '{destination}' is duplicated"
                )));
            }
            xfeat_core::validate_read_only_mount_path(destination)
                .map_err(|error| SandboxError::InvalidPlan(error.message().to_string()))?;
            if destination == &self.workspace_path {
                return Err(SandboxError::InvalidPlan(
                    "read-only mount destination collides with the workspace".to_string(),
                ));
            }
        }
        let Some(name_index) = self
            .arguments
            .iter()
            .position(|argument| argument == &self.container_name)
        else {
            return Err(SandboxError::InvalidPlan(
                "plan arguments must contain the container name".to_string(),
            ));
        };
        match self.runtime.as_str() {
            "kata" => {
                if name_index + 1 >= self.arguments.len() {
                    return Err(SandboxError::InvalidPlan(
                        "Kata plan must include a guest command after the container name"
                            .to_string(),
                    ));
                }
                validate_kata_arguments(self, name_index)?;
            }
            "gvisor" => validate_gvisor_config(self)?,
            other => {
                return Err(SandboxError::InvalidPlan(format!(
                    "unsupported sandbox runtime '{other}'"
                )));
            }
        }
        Ok(())
    }

    /// Returns the host command line for diagnostics and tests.
    pub fn command_line(&self) -> Vec<String> {
        let mut command = Vec::with_capacity(self.arguments.len() + 1);
        command.push(self.program.to_string_lossy().into_owned());
        command.extend(self.arguments.iter().cloned());
        command
    }
}

/// Successful process execution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRunResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// A spawned sandbox process.
pub trait SandboxProcess {
    /// Waits for the process up to `timeout`, draining output pipes and killing it on expiry.
    fn wait(&mut self, timeout: Duration) -> Result<SandboxRunResult, SandboxError>;
    /// Best-effort termination; idempotent.
    fn terminate(&mut self) -> Result<(), SandboxError>;
}

/// Testable process/cleanup runner seam.
pub trait SandboxRunner {
    /// Spawns the plan after its validation.
    fn spawn(&self, plan: &SandboxLaunchPlan) -> Result<Box<dyn SandboxProcess>, SandboxError>;
    /// Runs the deterministic cleanup plan idempotently.
    fn cleanup(&self, cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError>;
}

/// Executes a validated plan, enforcing timeout and cleanup on every path.
pub fn execute_sandbox_plan(
    plan: &SandboxLaunchPlan,
    runner: &dyn SandboxRunner,
) -> Result<SandboxRunResult, SandboxError> {
    plan.validate()?;
    let mut process = match runner.spawn(plan) {
        Ok(process) => process,
        Err(spawn_error) => {
            return match runner.cleanup(&plan.cleanup) {
                Ok(()) => Err(spawn_error),
                Err(cleanup_error) => Err(SandboxError::Spawn(format!(
                    "{spawn_error}; cleanup also failed: {cleanup_error}"
                ))),
            };
        }
    };
    let wait_result = match process.wait(Duration::from_secs(plan.timeout_sec)) {
        Ok(result) if result.exit_code == Some(0) => Ok(result),
        Ok(result) => Err(SandboxError::Process {
            exit_code: result.exit_code,
            stderr: result.stderr,
        }),
        Err(error) => {
            let _ = process.terminate();
            Err(error)
        }
    };
    let cleanup_result = runner.cleanup(&plan.cleanup);
    match (wait_result, cleanup_result) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), Ok(())) => Err(error),
        (_, Err(cleanup_error)) => Err(cleanup_error),
    }
}

/// Production runner backed by `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessSandboxRunner;

impl ProcessSandboxRunner {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Clone, Default)]
struct CapturedStream {
    text: String,
    truncated: bool,
}

fn spawn_drain_thread<R: Read + Send + 'static>(mut reader: R) -> Receiver<CapturedStream> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut captured = Vec::with_capacity(MAX_CAPTURED_OUTPUT_BYTES.min(8192));
        let mut total = 0_usize;
        let mut buffer = [0_u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    total = total.saturating_add(count);
                    let remaining = MAX_CAPTURED_OUTPUT_BYTES.saturating_sub(captured.len());
                    if remaining > 0 {
                        captured.extend_from_slice(&buffer[..count.min(remaining)]);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let mut text = String::from_utf8_lossy(&captured).into_owned();
        let string_truncated = if text.len() > MAX_CAPTURED_OUTPUT_BYTES {
            let mut end = MAX_CAPTURED_OUTPUT_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            true
        } else {
            false
        };
        let _ = sender.send(CapturedStream {
            text,
            truncated: total > MAX_CAPTURED_OUTPUT_BYTES || string_truncated,
        });
    });
    receiver
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {}

fn kill_process_group(process_group_id: Option<u32>) {
    let Some(pid) = process_group_id else {
        return;
    };
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .arg("-KILL")
            .arg(format!("-{pid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn recv_captured(
    receiver: Option<Receiver<CapturedStream>>,
    deadline: Instant,
) -> (CapturedStream, bool) {
    let Some(receiver) = receiver else {
        return (CapturedStream::default(), false);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(remaining) {
        Ok(captured) => (captured, false),
        Err(_) => (CapturedStream::default(), true),
    }
}

struct ProcessSandboxProcess {
    child: Option<Child>,
    process_group_id: Option<u32>,
    stdout_reader: Option<Receiver<CapturedStream>>,
    stderr_reader: Option<Receiver<CapturedStream>>,
}

impl ProcessSandboxProcess {
    fn spawn(program: &Path, arguments: &[String]) -> Result<Self, SandboxError> {
        let mut command = Command::new(program);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_process_group(&mut command);
        let mut child = command.spawn().map_err(|error| {
            SandboxError::Spawn(format!("failed to spawn {}: {error}", program.display()))
        })?;
        let process_group_id = Some(child.id());
        let stdout_reader = child.stdout.take().map(spawn_drain_thread);
        let stderr_reader = child.stderr.take().map(spawn_drain_thread);
        Ok(Self {
            child: Some(child),
            process_group_id,
            stdout_reader,
            stderr_reader,
        })
    }

    fn collect_output(&mut self, grace: Duration) -> (CapturedStream, CapturedStream, bool) {
        let deadline = Instant::now() + grace;
        let (stdout, stdout_timed_out) = recv_captured(self.stdout_reader.take(), deadline);
        let (stderr, stderr_timed_out) = recv_captured(self.stderr_reader.take(), deadline);
        (stdout, stderr, stdout_timed_out || stderr_timed_out)
    }

    fn finish_status(
        &mut self,
        status: std::process::ExitStatus,
    ) -> Result<SandboxRunResult, SandboxError> {
        let (stdout, stderr, timed_out) = self.collect_output(OUTPUT_DRAIN_GRACE);
        if timed_out {
            kill_process_group(self.process_group_id);
        }
        let stdout_truncated = timed_out || stdout.truncated;
        let stderr_truncated = timed_out || stderr.truncated;
        if !status.success() {
            let stderr = if stderr_truncated {
                format!("{}{OUTPUT_TRUNCATION_MARKER}", stderr.text)
            } else {
                stderr.text
            };
            return Err(SandboxError::Process {
                exit_code: status.code(),
                stderr,
            });
        }
        Ok(SandboxRunResult {
            exit_code: status.code(),
            stdout: stdout.text,
            stderr: stderr.text,
            stdout_truncated,
            stderr_truncated,
        })
    }
}

impl SandboxProcess for ProcessSandboxProcess {
    fn wait(&mut self, timeout: Duration) -> Result<SandboxRunResult, SandboxError> {
        let deadline = Instant::now() + timeout;
        loop {
            let status = {
                let Some(child) = self.child.as_mut() else {
                    return Err(SandboxError::Spawn(
                        "sandbox process handle is missing".to_string(),
                    ));
                };
                child.try_wait()?
            };
            if let Some(status) = status {
                return self.finish_status(status);
            }
            if Instant::now() >= deadline {
                kill_process_group(self.process_group_id);
                if let Some(child) = self.child.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let _ = self.collect_output(OUTPUT_DRAIN_GRACE);
                return Err(SandboxError::Timeout {
                    seconds: timeout.as_secs(),
                });
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate(&mut self) -> Result<(), SandboxError> {
        kill_process_group(self.process_group_id);
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = self.collect_output(OUTPUT_DRAIN_GRACE);
        Ok(())
    }
}

fn run_cleanup_command(specification: &SandboxCleanupCommand) -> Result<Output, SandboxError> {
    if specification.program.as_os_str().is_empty()
        || specification
            .arguments
            .iter()
            .any(|argument| argument.contains('\0'))
    {
        return Err(SandboxError::Cleanup(
            "cleanup command is malformed".to_string(),
        ));
    }
    Command::new(&specification.program)
        .args(&specification.arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| {
            SandboxError::Cleanup(format!(
                "failed to run cleanup command {}: {error}",
                specification.program.display()
            ))
        })
}

fn combined_output(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn verify_cleanup_ownership(cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError> {
    if let Some(ownership_file) = &cleanup.ownership_file {
        validate_safe_host_path("cleanup.ownership_file", ownership_file)?;
        let metadata = fs::symlink_metadata(ownership_file).map_err(|error| {
            SandboxError::Cleanup(format!(
                "ownership file {} is unavailable: {error}",
                ownership_file.display()
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SandboxError::Cleanup(
                "ownership file must be a regular file".to_string(),
            ));
        }
        let text = fs::read_to_string(ownership_file).map_err(|error| {
            SandboxError::Cleanup(format!(
                "cannot read ownership file {}: {error}",
                ownership_file.display()
            ))
        })?;
        let value: Value = serde_json::from_str(&text).map_err(|error| {
            SandboxError::Cleanup(format!("invalid ownership file JSON: {error}"))
        })?;
        let annotations = value["annotations"].as_object().ok_or_else(|| {
            SandboxError::Cleanup("ownership file is missing annotations".to_string())
        })?;
        let mut observed = BTreeMap::new();
        for (key, value) in annotations {
            let Some(value) = value.as_str() else {
                return Err(SandboxError::Cleanup(
                    "ownership annotations must be strings".to_string(),
                ));
            };
            observed.insert(key.clone(), value.to_string());
        }
        if !cleanup.matches_labels(&observed) {
            return Err(SandboxError::Cleanup(
                "ownership labels do not match the cleanup plan; refusing to delete resources"
                    .to_string(),
            ));
        }
    }
    if let Some(ownership_check) = &cleanup.ownership_check {
        let output = run_cleanup_command(ownership_check)?;
        if !output.status.success() {
            return Err(SandboxError::Cleanup(format!(
                "ownership check failed: {}",
                combined_output(&output)
            )));
        }
        let text = combined_output(&output);
        if !validate_label_output(&text, &cleanup.container_name, &cleanup.labels) {
            return Err(SandboxError::Cleanup(
                "ownership check did not observe the expected container name and labels; refusing to delete resources"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn verify_absence(
    cleanup: &SandboxCleanupPlan,
    check: &SandboxCleanupCommand,
) -> Result<bool, SandboxError> {
    let output = run_cleanup_command(check)?;
    if !output.status.success() {
        return Err(SandboxError::Cleanup(format!(
            "absence check failed: {}",
            combined_output(&output)
        )));
    }
    let text = combined_output(&output);
    Ok(!output_mentions_name(&text, &cleanup.container_name))
}

fn remove_cleanup_paths(cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError> {
    for path in &cleanup.remove_paths {
        validate_safe_host_path("cleanup.remove_paths", path)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(SandboxError::Cleanup(format!(
                        "refusing to remove symlink {}",
                        path.display()
                    )));
                }
                if metadata.is_dir() {
                    fs::remove_dir_all(path).map_err(|error| {
                        SandboxError::Cleanup(format!(
                            "failed to remove {}: {error}",
                            path.display()
                        ))
                    })?;
                } else {
                    fs::remove_file(path).map_err(|error| {
                        SandboxError::Cleanup(format!(
                            "failed to remove {}: {error}",
                            path.display()
                        ))
                    })?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SandboxError::Cleanup(format!(
                    "failed to inspect {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

impl SandboxRunner for ProcessSandboxRunner {
    fn spawn(&self, plan: &SandboxLaunchPlan) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        plan.validate()?;
        validate_host_source("rootfs", &plan.rootfs, HostSourceKind::Directory, true)?;
        for mount in &plan.host_mounts {
            validate_host_source(
                &format!("read_only_mount_sources[{}]", mount.destination),
                &mount.source,
                mount.kind,
                true,
            )?;
        }
        if let Some(gateway) = &plan.host_gateway_directory {
            validate_host_source(
                "host_gateway_directory",
                gateway,
                HostSourceKind::Directory,
                true,
            )?;
        }
        for directory in &plan.directories {
            validate_safe_host_path("plan.directories", directory)?;
            match fs::symlink_metadata(directory) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(SandboxError::InvalidPlan(format!(
                            "directory {} is unsafe or not a directory",
                            directory.display()
                        )));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(directory)?;
                }
                Err(error) => return Err(SandboxError::Io(error)),
            }
        }
        for file in &plan.files {
            validate_safe_host_path("plan.files", &file.path)?;
            if let Some(parent) = file.path.parent() {
                fs::create_dir_all(parent)?;
            }
            match fs::symlink_metadata(&file.path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(SandboxError::InvalidPlan(format!(
                        "refusing to write symlink {}",
                        file.path.display()
                    )));
                }
                Ok(_) | Err(_) => {}
            }
            fs::write(&file.path, &file.content)?;
        }
        let process = ProcessSandboxProcess::spawn(&plan.program, &plan.arguments)?;
        Ok(Box::new(process))
    }

    fn cleanup(&self, cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError> {
        validate_cleanup_paths(cleanup)?;
        if cleanup.commands.is_empty() {
            return Err(SandboxError::Cleanup(
                "cleanup has no resource cleanup commands".to_string(),
            ));
        }
        if cleanup.ownership_check.is_none() && cleanup.ownership_file.is_none() {
            return Err(SandboxError::Cleanup(
                "cleanup has no ownership verification".to_string(),
            ));
        }
        if let Some(check) = &cleanup.absence_check
            && verify_absence(cleanup, check)?
        {
            remove_cleanup_paths(cleanup)?;
            return Ok(());
        }
        verify_cleanup_ownership(cleanup)?;
        let mut failures = Vec::new();
        for specification in &cleanup.commands {
            match run_cleanup_command(specification) {
                Ok(output) if output.status.success() => {}
                Ok(output) => failures.push(format!(
                    "{} exited with {}: {}",
                    specification.program.display(),
                    output.status,
                    combined_output(&output)
                )),
                Err(error) => failures.push(error.to_string()),
            }
        }
        if let Some(check) = &cleanup.absence_check {
            if !verify_absence(cleanup, check)? {
                return Err(SandboxError::Cleanup(format!(
                    "sandbox resource {} is still present after cleanup: {}",
                    cleanup.container_name,
                    failures.join("; ")
                )));
            }
        } else if !failures.is_empty() {
            return Err(SandboxError::Cleanup(failures.join("; ")));
        }
        remove_cleanup_paths(cleanup)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use super::{
        MAX_CAPTURED_OUTPUT_BYTES, ProcessSandboxProcess, SandboxError, SandboxLaunchPlan,
        SandboxLaunchRequest, SandboxProcess, SandboxRunner, execute_sandbox_plan,
    };
    use crate::factory::PolicyAwareSandboxDriver;
    use crate::kata::KataDriver;
    use xfeat_core::SandboxPolicy;

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, label: &str) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("{label}: {error:?}"),
        }
    }

    #[test]
    fn wait_drains_large_stdout_and_stderr_without_deadlock() {
        let script = "i=0; while [ $i -lt 8000 ]; do printf '0123456789abcdefghij'; printf '0123456789abcdefghij' >&2; i=$((i+1)); done";
        let arguments = vec!["-c".to_string(), script.to_string()];
        let mut process = ok(
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments),
            "spawn",
        );
        let result = ok(process.wait(Duration::from_secs(5)), "large output wait");
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.stdout.len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert_eq!(result.stderr.len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert!(result.stdout_truncated);
        assert!(result.stderr_truncated);
        assert!(result.stdout.starts_with("0123456789abcdefghij"));
        assert!(result.stderr.starts_with("0123456789abcdefghij"));
    }

    #[test]
    fn wait_maps_nonzero_exit_to_process_error_after_draining() {
        let script = "printf 'stdout-data'; printf 'boom' >&2; exit 7";
        let arguments = vec!["-c".to_string(), script.to_string()];
        let mut process = ok(
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments),
            "spawn",
        );
        let error = match process.wait(Duration::from_secs(5)) {
            Ok(result) => panic!("non-zero exit must fail, got {result:?}"),
            Err(error) => error,
        };
        match error {
            SandboxError::Process { exit_code, stderr } => {
                assert_eq!(exit_code, Some(7));
                assert_eq!(stderr, "boom");
            }
            other => panic!("expected process error, got {other}"),
        }
    }

    #[test]
    fn wait_bounds_drain_when_child_leaves_pipe_holder() {
        let arguments = vec!["-c".to_string(), "sleep 30 & exit 0".to_string()];
        let mut process = ok(
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments),
            "spawn",
        );
        let started = Instant::now();
        let result = ok(
            process.wait(Duration::from_secs(5)),
            "background pipe holder must not block wait",
        );
        assert_eq!(result.exit_code, Some(0));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "wait blocked on descendant pipe holder for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn wait_timeout_returns_without_waiting_for_descendant_pipe_holder() {
        let arguments = vec!["-c".to_string(), "sleep 30 & sleep 30".to_string()];
        let mut process = ok(
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments),
            "spawn",
        );
        let started = Instant::now();
        let error = match process.wait(Duration::from_millis(300)) {
            Ok(result) => panic!("timeout expected, got {result:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_TIMEOUT");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout blocked on descendant pipe holder for {:?}",
            started.elapsed()
        );
    }

    struct PipeHolderRunner {
        cleanup_calls: Rc<Cell<usize>>,
    }

    impl SandboxRunner for PipeHolderRunner {
        fn spawn(
            &self,
            _plan: &SandboxLaunchPlan,
        ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
            let arguments = vec!["-c".to_string(), "sleep 30 & sleep 30".to_string()];
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments)
                .map(|process| Box::new(process) as Box<dyn SandboxProcess>)
        }

        fn cleanup(
            &self,
            _cleanup: &crate::launch::SandboxCleanupPlan,
        ) -> Result<(), SandboxError> {
            self.cleanup_calls.set(self.cleanup_calls.get() + 1);
            Ok(())
        }
    }

    fn test_plan() -> SandboxLaunchPlan {
        let root =
            std::env::temp_dir().join(format!("xfeat-xf24-launch-tests-{}", std::process::id()));
        if let Err(error) = fs::create_dir_all(root.join("rootfs")) {
            panic!("cannot create launch test rootfs: {error}");
        }
        let ca_source = root.join("ca.pem");
        if let Err(error) = fs::write(&ca_source, b"XF24-CA\n") {
            panic!("cannot create launch test CA: {error}");
        }
        let rootfs = root.join("rootfs");
        let request = SandboxLaunchRequest {
            run_id: "launch-timeout".to_string(),
            fencing_token: "1".to_string(),
            rootfs,
            work_directory: root.join("work-launch-timeout"),
            command: vec!["/xf5-probe".to_string()],
            uid: 1000,
            gid: 1000,
            ca_bundle_source: Some(ca_source),
            read_only_mount_sources: std::collections::BTreeMap::new(),
            host_gateway_directory: None,
        };
        let driver = KataDriver::new("/run/containerd.sock", "xfeat");
        ok(
            driver.plan_launch(&SandboxPolicy::default(), &request),
            "launch test plan",
        )
    }

    #[test]
    fn execute_sandbox_plan_reaches_cleanup_with_pipe_holder() {
        let mut plan = test_plan();
        plan.timeout_sec = 1;
        assert!(plan.validate().is_ok());
        let cleanup_calls = Rc::new(Cell::new(0));
        let runner = PipeHolderRunner {
            cleanup_calls: Rc::clone(&cleanup_calls),
        };
        let started = Instant::now();
        let error = match execute_sandbox_plan(&plan, &runner) {
            Ok(result) => panic!("timeout expected, got {result:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_TIMEOUT");
        assert_eq!(cleanup_calls.get(), 1);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    #[test]
    fn invalid_utf8_output_is_capped_within_byte_limit_and_marked_truncated() {
        let arguments = vec![
            "-c".to_string(),
            "i=0; while [ $i -lt 30000 ]; do printf '\\377'; i=$((i+1)); done".to_string(),
        ];
        let mut process = ok(
            ProcessSandboxProcess::spawn(Path::new("/bin/sh"), &arguments),
            "spawn invalid utf8",
        );
        let result = ok(process.wait(Duration::from_secs(5)), "invalid utf8 wait");
        assert_eq!(result.exit_code, Some(0));
        assert!(
            result.stdout.len() <= MAX_CAPTURED_OUTPUT_BYTES,
            "lossy UTF-8 expansion exceeded byte cap: {}",
            result.stdout.len()
        );
        assert!(
            result.stdout_truncated,
            "lossy UTF-8 expansion beyond cap must mark truncation"
        );
        assert!(
            result
                .stdout
                .chars()
                .all(|character| character == '\u{FFFD}')
        );
    }
}
