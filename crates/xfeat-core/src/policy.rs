//! Declarative `SandboxPolicy` and its strengthening (floor) merge.
//!
//! The merge order is `parent_organization -> organization -> project -> agent`.
//! A child level may only tighten the parent's restrictions: a weaker value is
//! rejected with an explicit `422` `AppError` rather than silently ignored.

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::ids::SecretId;
use crate::status::IsolationTier;

pub const SANDBOX_POLICY_VERSION: u32 = 1;

fn default_policy_version() -> u32 {
    SANDBOX_POLICY_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPolicy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<FilesystemPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<ApprovalsPolicy>,
    /// When true, routing to unattested `personal_local` nodes is forbidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_attested_sandbox: Option<bool>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            version: SANDBOX_POLICY_VERSION,
            isolation: None,
            filesystem: None,
            network: None,
            resources: None,
            approvals: None,
            require_attested_sandbox: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_isolation_tier: Option<IsolationTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_nested_docker: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_mount: Option<WorkspaceMount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_mounts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_host_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMount {
    pub path: String,
    pub mode: MountMode,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    Rw,
    Ro,
}

impl MountMode {
    const fn strictness(self) -> u8 {
        match self {
            Self::Rw => 0,
            Self::Ro => 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<NetworkDefault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_allowlist: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_proxy_bindings: Option<Vec<SecretProxyBinding>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkDefault {
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretProxyBinding {
    pub mode: SecretProxyMode,
    pub local_upstream_env: String,
    pub secret_id: SecretId,
    pub upstream_url: String,
    pub inject_header: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretProxyMode {
    BaseUrlRewrite,
    EphemeralCaMitm,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_snapshot_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_wait_timeout_sec: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_human_for: Option<Vec<String>>,
}

fn weakening(field: &str) -> AppError {
    AppError::unprocessable(
        "SANDBOX_POLICY_WEAKENING",
        format!("child policy weakens parent restriction: {field}"),
    )
}

fn tighten_scalar<T: Copy + PartialOrd>(
    field: &str,
    parent: Option<T>,
    child: Option<T>,
) -> Result<Option<T>, AppError> {
    match (parent, child) {
        (Some(parent_value), Some(child_value)) if child_value > parent_value => {
            Err(weakening(field))
        }
        (Some(_), Some(child_value)) => Ok(Some(child_value)),
        (Some(parent_value), None) => Ok(Some(parent_value)),
        (None, Some(child_value)) => Ok(Some(child_value)),
        (None, None) => Ok(None),
    }
}

fn tighten_bool(
    field: &str,
    parent: Option<bool>,
    child: Option<bool>,
) -> Result<Option<bool>, AppError> {
    match (parent, child) {
        (Some(true), Some(false)) => Err(weakening(field)),
        (Some(parent_value), Some(child_value)) => Ok(Some(parent_value || child_value)),
        (Some(parent_value), None) => Ok(Some(parent_value)),
        (None, Some(child_value)) => Ok(Some(child_value)),
        (None, None) => Ok(None),
    }
}

fn merge_subset<T: Clone + PartialEq>(
    field: &str,
    parent: Option<&Vec<T>>,
    child: Option<&Vec<T>>,
) -> Result<Option<Vec<T>>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => {
            if child_value.iter().all(|item| parent_value.contains(item)) {
                Ok(Some(child_value.clone()))
            } else {
                Err(weakening(field))
            }
        }
    }
}

fn merge_union<T: Clone + PartialEq>(
    parent: Option<&Vec<T>>,
    child: Option<&Vec<T>>,
) -> Option<Vec<T>> {
    match (parent, child) {
        (None, None) => None,
        (None, Some(child_value)) => Some(child_value.clone()),
        (Some(parent_value), None) => Some(parent_value.clone()),
        (Some(parent_value), Some(child_value)) => {
            let mut merged = parent_value.clone();
            for item in child_value {
                if !merged.contains(item) {
                    merged.push(item.clone());
                }
            }
            Some(merged)
        }
    }
}

fn merge_isolation(
    parent: Option<&IsolationPolicy>,
    child: Option<&IsolationPolicy>,
) -> Result<Option<IsolationPolicy>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => {
            let required_isolation_tier = match (
                parent_value.required_isolation_tier,
                child_value.required_isolation_tier,
            ) {
                (Some(parent_tier), Some(child_tier)) if child_tier.rank() < parent_tier.rank() => {
                    return Err(weakening("isolation.required_isolation_tier"));
                }
                (Some(_), Some(child_tier)) => Some(child_tier),
                (Some(parent_tier), None) => Some(parent_tier),
                (None, Some(child_tier)) => Some(child_tier),
                (None, None) => None,
            };
            let allow_nested_docker = tighten_bool(
                "isolation.allow_nested_docker",
                parent_value.allow_nested_docker,
                child_value.allow_nested_docker,
            )?;
            Ok(Some(IsolationPolicy {
                required_isolation_tier,
                allow_nested_docker,
            }))
        }
    }
}

fn merge_workspace_mount(
    parent: Option<&WorkspaceMount>,
    child: Option<&WorkspaceMount>,
) -> Result<Option<WorkspaceMount>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => {
            if parent_value.path != child_value.path {
                return Err(weakening("filesystem.workspace_mount.path"));
            }
            if child_value.mode.strictness() < parent_value.mode.strictness() {
                return Err(weakening("filesystem.workspace_mount.mode"));
            }
            let ephemeral = tighten_bool(
                "filesystem.workspace_mount.ephemeral",
                Some(parent_value.ephemeral),
                Some(child_value.ephemeral),
            )?
            .unwrap_or(true);
            Ok(Some(WorkspaceMount {
                path: child_value.path.clone(),
                mode: child_value.mode,
                ephemeral,
            }))
        }
    }
}

fn merge_filesystem(
    parent: Option<&FilesystemPolicy>,
    child: Option<&FilesystemPolicy>,
) -> Result<Option<FilesystemPolicy>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => Ok(Some(FilesystemPolicy {
            rootfs_read_only: tighten_bool(
                "filesystem.rootfs_read_only",
                parent_value.rootfs_read_only,
                child_value.rootfs_read_only,
            )?,
            workspace_mount: merge_workspace_mount(
                parent_value.workspace_mount.as_ref(),
                child_value.workspace_mount.as_ref(),
            )?,
            read_only_mounts: merge_subset(
                "filesystem.read_only_mounts",
                parent_value.read_only_mounts.as_ref(),
                child_value.read_only_mounts.as_ref(),
            )?,
            denied_host_paths: merge_union(
                parent_value.denied_host_paths.as_ref(),
                child_value.denied_host_paths.as_ref(),
            ),
        })),
    }
}

fn merge_network(
    parent: Option<&NetworkPolicy>,
    child: Option<&NetworkPolicy>,
) -> Result<Option<NetworkPolicy>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => Ok(Some(NetworkPolicy {
            default: child_value.default.or(parent_value.default),
            egress_allowlist: merge_subset(
                "network.egress_allowlist",
                parent_value.egress_allowlist.as_ref(),
                child_value.egress_allowlist.as_ref(),
            )?,
            secret_proxy_bindings: merge_subset(
                "network.secret_proxy_bindings",
                parent_value.secret_proxy_bindings.as_ref(),
                child_value.secret_proxy_bindings.as_ref(),
            )?,
        })),
    }
}

fn merge_resources(
    parent: Option<&ResourcesPolicy>,
    child: Option<&ResourcesPolicy>,
) -> Result<Option<ResourcesPolicy>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => Ok(Some(ResourcesPolicy {
            cpu_cores: tighten_scalar(
                "resources.cpu_cores",
                parent_value.cpu_cores,
                child_value.cpu_cores,
            )?,
            memory_mb: tighten_scalar(
                "resources.memory_mb",
                parent_value.memory_mb,
                child_value.memory_mb,
            )?,
            disk_mb: tighten_scalar(
                "resources.disk_mb",
                parent_value.disk_mb,
                child_value.disk_mb,
            )?,
            max_snapshot_mb: tighten_scalar(
                "resources.max_snapshot_mb",
                parent_value.max_snapshot_mb,
                child_value.max_snapshot_mb,
            )?,
            pids_limit: tighten_scalar(
                "resources.pids_limit",
                parent_value.pids_limit,
                child_value.pids_limit,
            )?,
            timeout_sec: tighten_scalar(
                "resources.timeout_sec",
                parent_value.timeout_sec,
                child_value.timeout_sec,
            )?,
            human_wait_timeout_sec: tighten_scalar(
                "resources.human_wait_timeout_sec",
                parent_value.human_wait_timeout_sec,
                child_value.human_wait_timeout_sec,
            )?,
        })),
    }
}

fn merge_approvals(
    parent: Option<&ApprovalsPolicy>,
    child: Option<&ApprovalsPolicy>,
) -> Option<ApprovalsPolicy> {
    match (parent, child) {
        (None, None) => None,
        (None, Some(child_value)) => Some(child_value.clone()),
        (Some(parent_value), None) => Some(parent_value.clone()),
        (Some(parent_value), Some(child_value)) => Some(ApprovalsPolicy {
            require_human_for: merge_union(
                parent_value.require_human_for.as_ref(),
                child_value.require_human_for.as_ref(),
            ),
        }),
    }
}

impl SandboxPolicy {
    /// Merges `child` on top of `self` as a strengthening floor.
    pub fn merge_floor(&self, child: &Self) -> Result<Self, AppError> {
        if self.version != SANDBOX_POLICY_VERSION || child.version != SANDBOX_POLICY_VERSION {
            return Err(AppError::unprocessable(
                "UNSUPPORTED_SANDBOX_POLICY_VERSION",
                "only SandboxPolicy version 1 is supported",
            ));
        }
        Ok(Self {
            version: SANDBOX_POLICY_VERSION,
            isolation: merge_isolation(self.isolation.as_ref(), child.isolation.as_ref())?,
            filesystem: merge_filesystem(self.filesystem.as_ref(), child.filesystem.as_ref())?,
            network: merge_network(self.network.as_ref(), child.network.as_ref())?,
            resources: merge_resources(self.resources.as_ref(), child.resources.as_ref())?,
            approvals: merge_approvals(self.approvals.as_ref(), child.approvals.as_ref()),
            require_attested_sandbox: tighten_bool(
                "require_attested_sandbox",
                self.require_attested_sandbox,
                child.require_attested_sandbox,
            )?,
        })
    }

    /// Folds policy layers in order (`parent_organization`, `organization`,
    /// `project`, `agent`).
    pub fn merge_floor_layers(layers: &[Self]) -> Result<Self, AppError> {
        let mut merged = Self::default();
        for layer in layers {
            merged = merged.merge_floor(layer)?;
        }
        Ok(merged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_policy() -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::UserspaceKernel),
                allow_nested_docker: Some(false),
            }),
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: true,
                }),
                read_only_mounts: Some(vec!["/run/xfeat/ca-bundle.pem".to_string()]),
                denied_host_paths: Some(vec!["~/.ssh".to_string()]),
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec![
                    "api.anthropic.com:443".to_string(),
                    "api.openai.com:443".to_string(),
                ]),
                secret_proxy_bindings: None,
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(4),
                memory_mb: Some(8192),
                disk_mb: Some(10_240),
                max_snapshot_mb: Some(2_048),
                pids_limit: Some(256),
                timeout_sec: Some(1_800),
                human_wait_timeout_sec: Some(86_400),
            }),
            approvals: Some(ApprovalsPolicy {
                require_human_for: Some(vec!["git.push_protected".to_string()]),
            }),
            require_attested_sandbox: Some(true),
        }
    }

    #[test]
    fn child_can_strengthen_all_controls() {
        let parent = base_policy();
        let child = SandboxPolicy {
            version: 1,
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Ro,
                    ephemeral: true,
                }),
                read_only_mounts: None,
                denied_host_paths: Some(vec!["~/.aws".to_string()]),
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec!["api.openai.com:443".to_string()]),
                secret_proxy_bindings: None,
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(2),
                memory_mb: Some(4096),
                disk_mb: None,
                max_snapshot_mb: None,
                pids_limit: Some(128),
                timeout_sec: None,
                human_wait_timeout_sec: None,
            }),
            approvals: Some(ApprovalsPolicy {
                require_human_for: Some(vec!["deploy.*".to_string()]),
            }),
            require_attested_sandbox: Some(true),
        };
        let merged = parent.merge_floor(&child);
        assert!(merged.is_ok());
        if let Ok(merged) = merged {
            assert_eq!(
                merged
                    .isolation
                    .as_ref()
                    .and_then(|value| value.required_isolation_tier),
                Some(IsolationTier::Microvm)
            );
            assert_eq!(
                merged
                    .filesystem
                    .as_ref()
                    .and_then(|value| value.workspace_mount.as_ref())
                    .map(|value| value.mode),
                Some(MountMode::Ro)
            );
            assert_eq!(
                merged
                    .filesystem
                    .as_ref()
                    .and_then(|value| value.read_only_mounts.as_ref()),
                Some(&vec!["/run/xfeat/ca-bundle.pem".to_string()])
            );
            assert_eq!(
                merged
                    .filesystem
                    .as_ref()
                    .and_then(|value| value.denied_host_paths.as_ref()),
                Some(&vec!["~/.ssh".to_string(), "~/.aws".to_string()])
            );
            assert_eq!(
                merged
                    .network
                    .as_ref()
                    .and_then(|value| value.egress_allowlist.as_ref()),
                Some(&vec!["api.openai.com:443".to_string()])
            );
            assert_eq!(
                merged.resources.as_ref().and_then(|value| value.cpu_cores),
                Some(2)
            );
            assert_eq!(
                merged.resources.as_ref().and_then(|value| value.disk_mb),
                Some(10_240)
            );
            assert_eq!(
                merged
                    .approvals
                    .as_ref()
                    .and_then(|value| value.require_human_for.as_ref()),
                Some(&vec![
                    "git.push_protected".to_string(),
                    "deploy.*".to_string()
                ])
            );
        }
    }

    #[test]
    fn child_cannot_weaken_any_control() {
        let parent = base_policy();

        let weaker_tier = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::UserspaceKernel),
                allow_nested_docker: None,
            }),
            ..SandboxPolicy::default()
        };
        let parent_microvm = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            ..base_policy()
        };
        let merged = parent_microvm.merge_floor(&weaker_tier);
        assert!(merged.is_err());
        if let Err(error) = merged {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        }

        let weaker = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::UserspaceKernel),
                allow_nested_docker: Some(true),
            }),
            ..SandboxPolicy::default()
        };
        let merged = parent_microvm.merge_floor(&weaker);
        assert!(merged.is_err());
        if let Err(error) = merged {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        }

        let weaker_controls = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(false),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: false,
                }),
                read_only_mounts: Some(vec!["/extra".to_string()]),
                denied_host_paths: None,
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec!["evil.example:443".to_string()]),
                secret_proxy_bindings: None,
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(64),
                memory_mb: None,
                disk_mb: None,
                max_snapshot_mb: None,
                pids_limit: None,
                timeout_sec: None,
                human_wait_timeout_sec: None,
            }),
            require_attested_sandbox: Some(false),
            ..SandboxPolicy::default()
        };
        for bad_child in [
            weaker_controls.clone(),
            SandboxPolicy {
                filesystem: Some(FilesystemPolicy {
                    rootfs_read_only: Some(false),
                    ..FilesystemPolicy::default()
                }),
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                network: Some(NetworkPolicy {
                    egress_allowlist: Some(vec!["crates.io:443".to_string()]),
                    ..NetworkPolicy::default()
                }),
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                resources: Some(ResourcesPolicy {
                    cpu_cores: Some(64),
                    ..ResourcesPolicy::default()
                }),
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                require_attested_sandbox: Some(false),
                ..SandboxPolicy::default()
            },
        ] {
            let merged = parent.merge_floor(&bad_child);
            assert!(merged.is_err(), "weaker child policy must be rejected");
            if let Err(error) = merged {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
            }
        }
    }

    #[test]
    fn merges_four_layers_and_parses_reference_policy_json() {
        let parent = base_policy();
        let project_policy_text = r#"{
            "isolation":{"required_isolation_tier":"microvm","allow_nested_docker":false},
            "network":{"default":"deny","egress_allowlist":["api.anthropic.com:443"]},
            "resources":{"cpu_cores":4,"memory_mb":4096,"pids_limit":256}
        }"#;
        let parsed: Result<SandboxPolicy, _> = serde_json::from_str(project_policy_text);
        assert!(parsed.is_ok());
        if let Ok(project) = parsed {
            assert_eq!(project.version, 1);
            let agent = SandboxPolicy {
                resources: Some(ResourcesPolicy {
                    memory_mb: Some(2048),
                    ..ResourcesPolicy::default()
                }),
                ..SandboxPolicy::default()
            };
            let merged = SandboxPolicy::merge_floor_layers(&[parent, project, agent]);
            assert!(merged.is_ok());
            if let Ok(merged) = merged {
                assert_eq!(
                    merged
                        .isolation
                        .as_ref()
                        .and_then(|value| value.required_isolation_tier),
                    Some(IsolationTier::Microvm)
                );
                assert_eq!(
                    merged
                        .network
                        .as_ref()
                        .and_then(|value| value.egress_allowlist.as_ref()),
                    Some(&vec!["api.anthropic.com:443".to_string()])
                );
                assert_eq!(
                    merged.resources.as_ref().and_then(|value| value.memory_mb),
                    Some(2048)
                );
            }
        }
    }

    #[test]
    fn unknown_policy_field_is_rejected() {
        let parsed: Result<SandboxPolicy, _> =
            serde_json::from_str(r#"{"isolation":{"host_direct":true}}"#);
        assert!(parsed.is_err());
    }
}
