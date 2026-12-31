//! Policy-aware Kata Containers driver (`ctr` + `io.containerd.kata.v2`).

use std::path::{Path, PathBuf};

use xfeat_core::{IsolationTier, MountMode, SandboxPolicy, SandboxRuntime};

use crate::factory::PolicyAwareSandboxDriver;
use crate::launch::{
    ResolvedSandboxPolicy, SandboxCleanupCommand, SandboxCleanupPlan, SandboxError,
    SandboxLaunchPlan, SandboxLaunchRequest, deterministic_name, guest_environment,
    resolve_read_only_mount_sources, run_labels, validate_ca_env_forwarding, validate_request,
};

pub const KATA_CONTAINERD_RUNTIME: &str = "io.containerd.kata.v2";

/// Kata Containers driver using `ctr` against containerd.
#[derive(Debug, Clone)]
pub struct KataDriver {
    ctr_binary: PathBuf,
    containerd_socket: PathBuf,
    namespace: String,
}

impl KataDriver {
    /// Creates a Kata driver for the containerd socket and namespace.
    pub fn new(containerd_socket: impl Into<PathBuf>, namespace: impl Into<String>) -> Self {
        Self {
            ctr_binary: PathBuf::from("ctr"),
            containerd_socket: containerd_socket.into(),
            namespace: namespace.into(),
        }
    }

    /// Overrides the `ctr` executable path.
    pub fn with_ctr_binary(mut self, ctr_binary: impl Into<PathBuf>) -> Self {
        self.ctr_binary = ctr_binary.into();
        self
    }

    /// Returns the configured `ctr` executable path.
    pub fn ctr_binary(&self) -> &Path {
        &self.ctr_binary
    }

    /// Returns the configured containerd namespace.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    fn validate_configuration(&self) -> Result<(), SandboxError> {
        if self.ctr_binary.as_os_str().is_empty() || self.containerd_socket.as_os_str().is_empty() {
            return Err(SandboxError::InvalidRequest(
                "Kata driver requires ctr binary and containerd socket paths".to_string(),
            ));
        }
        if self.namespace.is_empty()
            || !self.namespace.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
            })
        {
            return Err(SandboxError::InvalidRequest(
                "containerd namespace contains unsupported characters".to_string(),
            ));
        }
        Ok(())
    }

    fn build_plan(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        self.validate_configuration()?;
        validate_request(request)?;
        let resolved = ResolvedSandboxPolicy::from_policy(policy)?;
        if let Some(required) = policy
            .isolation
            .as_ref()
            .and_then(|isolation| isolation.required_isolation_tier)
            && IsolationTier::Microvm.rank() < required.rank()
        {
            return Err(SandboxError::IncompatibleIsolationTier {
                runtime: SandboxRuntime::Kata.as_str().to_string(),
                driver_tier: IsolationTier::Microvm.as_str().to_string(),
                required_tier: required.as_str().to_string(),
            });
        }
        let mounts = resolve_read_only_mount_sources(&resolved, request)?;
        let container_name = deterministic_name(
            &request.run_id,
            &request.fencing_token,
            &resolved.policy_sha256,
        )?;
        let labels = run_labels(
            &request.run_id,
            &request.fencing_token,
            Self::RUNTIME,
            Self::ISOLATION_TIER,
            &resolved.policy_sha256,
        );
        let environment = guest_environment(&resolved);
        if resolved.requires_ca_bundle {
            validate_ca_env_forwarding(&environment)?;
        }
        let memory_bytes = resolved
            .memory_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| SandboxError::InvalidPlan("memory_mb overflows bytes".to_string()))?;
        let workspace_options = format!(
            "{}:nosuid:nodev:size={}m",
            match resolved.workspace_mode {
                xfeat_core::MountMode::Rw => "rw",
                xfeat_core::MountMode::Ro => "ro",
            },
            resolved.workspace_size_mb
        );
        let mut arguments = vec![
            "-a".to_string(),
            self.containerd_socket.to_string_lossy().into_owned(),
            "-n".to_string(),
            self.namespace.clone(),
            "run".to_string(),
            "--rm".to_string(),
            "--runtime".to_string(),
            KATA_CONTAINERD_RUNTIME.to_string(),
            "--rootfs".to_string(),
            request.rootfs.to_string_lossy().into_owned(),
            "--read-only".to_string(),
            "--memory-limit".to_string(),
            memory_bytes.to_string(),
            "--cpus".to_string(),
            resolved.cpu_cores.to_string(),
            "--pids-limit".to_string(),
            resolved.pids_limit.to_string(),
            "--mount".to_string(),
            format!(
                "type=tmpfs,src=tmpfs,dst={},options={workspace_options}",
                resolved.workspace_path
            ),
            "--mount".to_string(),
            "type=cgroup,src=cgroup,dst=/sys/fs/cgroup,options=ro".to_string(),
        ];
        for (key, value) in &labels {
            arguments.push("--label".to_string());
            arguments.push(format!("{key}={value}"));
        }
        for (key, value) in &environment {
            arguments.push("--env".to_string());
            arguments.push(format!("{key}={value}"));
        }
        for mount in &mounts {
            arguments.push("--mount".to_string());
            arguments.push(format!(
                "type=bind,src={},dst={},options=rbind:ro",
                mount.source.to_string_lossy(),
                mount.destination
            ));
        }
        arguments.push(container_name.clone());
        arguments.extend(request.command.iter().cloned());

        let ctr_command = |arguments: Vec<String>| SandboxCleanupCommand {
            program: self.ctr_binary.clone(),
            arguments,
        };
        let ctr_base = vec![
            "-a".to_string(),
            self.containerd_socket.to_string_lossy().into_owned(),
            "-n".to_string(),
            self.namespace.clone(),
        ];
        let mut ownership_arguments = ctr_base.clone();
        ownership_arguments.extend([
            "containers".to_string(),
            "info".to_string(),
            container_name.clone(),
        ]);
        let mut absence_arguments = ctr_base.clone();
        absence_arguments.extend(["containers".to_string(), "ls".to_string()]);
        let mut kill_arguments = ctr_base.clone();
        kill_arguments.extend([
            "task".to_string(),
            "kill".to_string(),
            "-f".to_string(),
            container_name.clone(),
        ]);
        let mut task_delete_arguments = ctr_base.clone();
        task_delete_arguments.extend([
            "task".to_string(),
            "delete".to_string(),
            "-f".to_string(),
            container_name.clone(),
        ]);
        let mut container_delete_arguments = ctr_base;
        container_delete_arguments.extend([
            "container".to_string(),
            "delete".to_string(),
            "-f".to_string(),
            container_name.clone(),
        ]);
        let cleanup = SandboxCleanupPlan {
            container_name: container_name.clone(),
            labels: labels.clone(),
            ownership_check: Some(ctr_command(ownership_arguments)),
            ownership_file: None,
            commands: vec![
                ctr_command(kill_arguments),
                ctr_command(task_delete_arguments),
                ctr_command(container_delete_arguments),
            ],
            absence_check: Some(ctr_command(absence_arguments)),
            remove_paths: vec![request.work_directory.clone()],
        };

        let plan = SandboxLaunchPlan {
            runtime: Self::RUNTIME.to_string(),
            isolation_tier: Self::ISOLATION_TIER.to_string(),
            container_name,
            labels,
            program: self.ctr_binary.clone(),
            arguments,
            environment,
            uid: request.uid,
            gid: request.gid,
            work_directory: request.work_directory.clone(),
            rootfs: request.rootfs.clone(),
            host_mounts: mounts,
            host_gateway_directory: None,
            directories: Vec::new(),
            files: Vec::new(),
            policy_sha256: resolved.policy_sha256.clone(),
            read_only_rootfs: resolved.rootfs_read_only,
            workspace_path: resolved.workspace_path.clone(),
            workspace_read_only: resolved.workspace_mode == MountMode::Ro,
            read_only_mounts: resolved.read_only_mounts.clone(),
            network_default: "deny".to_string(),
            cpu_cores: resolved.cpu_cores,
            memory_mb: resolved.memory_mb,
            pids_limit: resolved.pids_limit,
            timeout_sec: resolved.timeout_sec,
            requires_ca_bundle: resolved.requires_ca_bundle,
            cleanup,
        };
        plan.validate()?;
        Ok(plan)
    }
}

impl PolicyAwareSandboxDriver for KataDriver {
    fn runtime(&self) -> &'static str {
        Self::RUNTIME
    }

    fn isolation_tier(&self) -> &'static str {
        Self::ISOLATION_TIER
    }

    fn runtime_kind(&self) -> SandboxRuntime {
        SandboxRuntime::Kata
    }

    fn isolation_tier_kind(&self) -> IsolationTier {
        IsolationTier::Microvm
    }

    fn plan_launch(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        self.build_plan(policy, request)
    }
}

impl KataDriver {
    pub const RUNTIME: &'static str = SandboxRuntime::Kata.as_str();
    pub const ISOLATION_TIER: &'static str = IsolationTier::Microvm.as_str();
}
