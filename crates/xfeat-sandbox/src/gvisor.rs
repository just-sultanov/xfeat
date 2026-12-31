//! Policy-aware gVisor driver (`runsc` OCI bundle, `--network=none`).

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use xfeat_core::{IsolationTier, MountMode, SandboxPolicy, SandboxRuntime};

use crate::factory::PolicyAwareSandboxDriver;
use crate::launch::{
    ResolvedSandboxPolicy, SandboxCleanupCommand, SandboxCleanupPlan, SandboxError, SandboxFile,
    SandboxLaunchPlan, SandboxLaunchRequest, deterministic_name, guest_environment,
    resolve_read_only_mount_sources, run_labels, validate_ca_env_forwarding, validate_request,
};

pub const GVISOR_HOST_GATEWAY_MOUNT_PATH: &str = "/run/xfeat-host";

/// gVisor driver using an explicit per-run OCI bundle and `runsc`.
#[derive(Debug, Clone)]
pub struct GvisorDriver {
    runsc_binary: PathBuf,
}

impl GvisorDriver {
    /// Creates a gVisor driver invoking `runsc_binary`.
    pub fn new(runsc_binary: impl Into<PathBuf>) -> Self {
        Self {
            runsc_binary: runsc_binary.into(),
        }
    }

    /// Returns the configured `runsc` executable path.
    pub fn runsc_binary(&self) -> &Path {
        &self.runsc_binary
    }

    fn validate_configuration(&self) -> Result<(), SandboxError> {
        if self.runsc_binary.as_os_str().is_empty() {
            return Err(SandboxError::InvalidRequest(
                "gVisor driver requires a runsc binary path".to_string(),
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
            && IsolationTier::UserspaceKernel.rank() < required.rank()
        {
            return Err(SandboxError::IncompatibleIsolationTier {
                runtime: SandboxRuntime::Gvisor.as_str().to_string(),
                driver_tier: IsolationTier::UserspaceKernel.as_str().to_string(),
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
        let cpu_quota = resolved
            .cpu_cores
            .checked_mul(100_000)
            .ok_or_else(|| SandboxError::InvalidPlan("cpu_cores overflows quota".to_string()))?;

        let bundle_directory = request.work_directory.join("bundle");
        let state_directory = request.work_directory.join("state");
        let config_path = bundle_directory.join("config.json");

        let mut mounts_json = vec![
            json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
            json!({ "destination": "/dev", "type": "tmpfs", "source": "tmpfs" }),
            json!({
                "destination": "/sys",
                "type": "sysfs",
                "source": "sysfs",
                "options": ["nosuid", "noexec", "nodev", "ro"]
            }),
            json!({
                "destination": resolved.workspace_path,
                "type": "tmpfs",
                "source": "tmpfs",
                "options": workspace_options(&resolved)
            }),
        ];
        for mount in &mounts {
            mounts_json.push(json!({
                "destination": mount.destination,
                "type": "bind",
                "source": mount.source.to_string_lossy(),
                "options": ["rbind", "ro"]
            }));
        }
        if let Some(host_directory) = &request.host_gateway_directory {
            if host_directory.as_os_str().is_empty() {
                return Err(SandboxError::InvalidRequest(
                    "host_gateway_directory must not be empty".to_string(),
                ));
            }
            mounts_json.push(json!({
                "destination": GVISOR_HOST_GATEWAY_MOUNT_PATH,
                "type": "bind",
                "source": host_directory.to_string_lossy(),
                "options": ["rbind", "ro"]
            }));
        }

        let mut process_environment = vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            "TERM=xterm".to_string(),
        ];
        for (key, value) in &environment {
            process_environment.push(format!("{key}={value}"));
        }
        let annotations: serde_json::Map<String, Value> = labels
            .iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect();
        let config = json!({
            "ociVersion": "1.0.0",
            "process": {
                "user": { "uid": 0, "gid": 0 },
                "args": request.command,
                "env": process_environment,
                "cwd": "/",
                "capabilities": {
                    "bounding": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "effective": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "inheritable": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "permitted": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"]
                },
                "rlimits": [{ "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 }],
                "terminal": false
            },
            "root": {
                "path": request.rootfs.to_string_lossy(),
                "readonly": resolved.rootfs_read_only
            },
            "hostname": "xfeat-gvisor",
            "annotations": annotations,
            "mounts": mounts_json,
            "linux": {
                "namespaces": [
                    { "type": "user" },
                    { "type": "pid" },
                    { "type": "ipc" },
                    { "type": "uts" },
                    { "type": "mount" },
                    { "type": "network" }
                ],
                "uidMappings": [{ "containerID": 0, "hostID": request.uid, "size": 1 }],
                "gidMappings": [{ "containerID": 0, "hostID": request.gid, "size": 1 }],
                "resources": {
                    "memory": { "limit": memory_bytes },
                    "cpu": { "quota": cpu_quota, "period": 100000 },
                    "pids": { "limit": resolved.pids_limit }
                }
            }
        });
        let config_text = serde_json::to_string_pretty(&config).map_err(|error| {
            SandboxError::InvalidPlan(format!("cannot serialize gVisor OCI config: {error}"))
        })?;

        let mut arguments = vec![
            format!("--root={}", state_directory.display()),
            "--network=none".to_string(),
        ];
        if request.host_gateway_directory.is_some() {
            arguments.push("--host-uds=open".to_string());
        }
        arguments.extend([
            "run".to_string(),
            "-bundle".to_string(),
            bundle_directory.to_string_lossy().into_owned(),
            container_name.clone(),
        ]);

        let cleanup = SandboxCleanupPlan {
            container_name: container_name.clone(),
            labels: labels.clone(),
            ownership_check: None,
            ownership_file: Some(config_path.clone()),
            commands: vec![
                SandboxCleanupCommand {
                    program: self.runsc_binary.clone(),
                    arguments: vec![
                        format!("--root={}", state_directory.display()),
                        "kill".to_string(),
                        container_name.clone(),
                    ],
                },
                SandboxCleanupCommand {
                    program: self.runsc_binary.clone(),
                    arguments: vec![
                        format!("--root={}", state_directory.display()),
                        "delete".to_string(),
                        "-f".to_string(),
                        container_name.clone(),
                    ],
                },
            ],
            absence_check: Some(SandboxCleanupCommand {
                program: self.runsc_binary.clone(),
                arguments: vec![
                    format!("--root={}", state_directory.display()),
                    "list".to_string(),
                ],
            }),
            remove_paths: vec![request.work_directory.clone()],
        };

        let plan = SandboxLaunchPlan {
            runtime: Self::RUNTIME.to_string(),
            isolation_tier: Self::ISOLATION_TIER.to_string(),
            container_name,
            labels,
            program: self.runsc_binary.clone(),
            arguments,
            environment,
            uid: request.uid,
            gid: request.gid,
            work_directory: request.work_directory.clone(),
            rootfs: request.rootfs.clone(),
            host_mounts: mounts,
            host_gateway_directory: request.host_gateway_directory.clone(),
            directories: vec![bundle_directory, state_directory],
            files: vec![SandboxFile {
                path: config_path,
                content: config_text,
            }],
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

fn workspace_options(resolved: &ResolvedSandboxPolicy) -> Vec<String> {
    let mode = match resolved.workspace_mode {
        MountMode::Rw => "rw",
        MountMode::Ro => "ro",
    };
    vec![
        mode.to_string(),
        "nosuid".to_string(),
        "nodev".to_string(),
        format!("size={}m", resolved.workspace_size_mb),
    ]
}

impl PolicyAwareSandboxDriver for GvisorDriver {
    fn runtime(&self) -> &'static str {
        Self::RUNTIME
    }

    fn isolation_tier(&self) -> &'static str {
        Self::ISOLATION_TIER
    }

    fn runtime_kind(&self) -> SandboxRuntime {
        SandboxRuntime::Gvisor
    }

    fn isolation_tier_kind(&self) -> IsolationTier {
        IsolationTier::UserspaceKernel
    }

    fn plan_launch(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        self.build_plan(policy, request)
    }
}

impl GvisorDriver {
    pub const RUNTIME: &'static str = SandboxRuntime::Gvisor.as_str();
    pub const ISOLATION_TIER: &'static str = IsolationTier::UserspaceKernel.as_str();
}
