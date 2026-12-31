//! Declarative `SandboxPolicy` and its strengthening (floor) merge.
//!
//! The merge order is `parent_organization -> organization -> project -> agent`.
//! A child level may only tighten the parent's restrictions: a weaker value is
//! rejected with an explicit `422` `AppError` rather than silently ignored.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::de::{Error as DeError, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::AppError;
use crate::ids::SecretId;
use crate::status::IsolationTier;

pub const SANDBOX_POLICY_VERSION: u32 = 1;
/// Fixed ephemeral guest workspace path for every sandbox.
pub const SANDBOX_WORKSPACE_PATH: &str = "/workspace";
/// Fixed read-only mount path for the ephemeral CA bundle inside the sandbox.
pub const CA_BUNDLE_MOUNT_PATH: &str = "/run/xfeat/ca-bundle.pem";
/// Environment variables that guest clients use to trust the mounted CA bundle.
pub const CA_BUNDLE_ENV_VARS: [&str; 3] =
    ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"];
/// Safe defaults used by sandbox drivers only when a policy omits a resource.
pub const DEFAULT_LAUNCH_CPU_CORES: u32 = 1;
/// Safe default guest memory in MiB used when a policy omits `memory_mb`.
pub const DEFAULT_LAUNCH_MEMORY_MB: u64 = 512;
/// Safe default PIDs limit used when a policy omits `pids_limit`.
pub const DEFAULT_LAUNCH_PIDS_LIMIT: u32 = 64;
/// Safe default run timeout in seconds used when a policy omits `timeout_sec`.
pub const DEFAULT_LAUNCH_TIMEOUT_SEC: u64 = 300;

const MAX_CPU_CORES: u32 = 1_024;
const MAX_MEMORY_MB: u64 = 16_777_216;
const MAX_DISK_MB: u64 = 16_777_216;
const MAX_SNAPSHOT_MB: u64 = 16_777_216;
const MAX_PIDS_LIMIT: u32 = 4_194_304;
const MAX_TIMEOUT_SEC: u64 = 31_536_000;
const MAX_HUMAN_WAIT_TIMEOUT_SEC: u64 = 31_536_000;

fn invalid_policy(message: impl Into<String>) -> AppError {
    AppError::unprocessable("INVALID_SANDBOX_POLICY", message)
}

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

fn tighten_bool_value(field: &str, parent: bool, child: bool) -> Result<bool, AppError> {
    if parent && !child {
        return Err(weakening(field));
    }
    Ok(parent || child)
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

fn tighten_permission(
    field: &str,
    parent: Option<bool>,
    child: Option<bool>,
) -> Result<Option<bool>, AppError> {
    match (parent, child) {
        (Some(false), Some(true)) => Err(weakening(field)),
        (Some(parent_value), Some(child_value)) => Ok(Some(parent_value && child_value)),
        (Some(parent_value), None) => Ok(Some(parent_value)),
        (None, Some(child_value)) => Ok(Some(child_value)),
        (None, None) => Ok(None),
    }
}

fn tighten_required_tier(
    field: &str,
    parent: Option<IsolationTier>,
    child: Option<IsolationTier>,
) -> Result<Option<IsolationTier>, AppError> {
    match (parent, child) {
        (Some(parent_tier), Some(child_tier)) if child_tier.rank() < parent_tier.rank() => {
            Err(weakening(field))
        }
        (Some(_), Some(child_tier)) => Ok(Some(child_tier)),
        (Some(parent_tier), None) => Ok(Some(parent_tier)),
        (None, Some(child_tier)) => Ok(Some(child_tier)),
        (None, None) => Ok(None),
    }
}

fn merge_optional<T: Clone>(
    parent: Option<&T>,
    child: Option<&T>,
    merge: impl FnOnce(&T, &T) -> T,
) -> Option<T> {
    match (parent, child) {
        (None, None) => None,
        (None, Some(child_value)) => Some(child_value.clone()),
        (Some(parent_value), None) => Some(parent_value.clone()),
        (Some(parent_value), Some(child_value)) => Some(merge(parent_value, child_value)),
    }
}

fn merge_optional_result<T: Clone>(
    parent: Option<&T>,
    child: Option<&T>,
    merge: impl FnOnce(&T, &T) -> Result<T, AppError>,
) -> Result<Option<T>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.clone())),
        (Some(parent_value), None) => Ok(Some(parent_value.clone())),
        (Some(parent_value), Some(child_value)) => merge(parent_value, child_value).map(Some),
    }
}

fn merge_subset<T: Clone + PartialEq>(
    field: &str,
    parent: Option<&[T]>,
    child: Option<&[T]>,
) -> Result<Option<Vec<T>>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.to_vec())),
        (Some(parent_value), None) => Ok(Some(parent_value.to_vec())),
        (Some(parent_value), Some(child_value)) => {
            if child_value.iter().all(|item| parent_value.contains(item)) {
                Ok(Some(child_value.to_vec()))
            } else {
                Err(weakening(field))
            }
        }
    }
}

fn merge_union<T: Clone + PartialEq>(parent: Option<&[T]>, child: Option<&[T]>) -> Option<Vec<T>> {
    match (parent, child) {
        (None, None) => None,
        (None, Some(child_value)) => Some(child_value.to_vec()),
        (Some(parent_value), None) => Some(parent_value.to_vec()),
        (Some(parent_value), Some(child_value)) => {
            let mut merged = parent_value.to_vec();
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
    merge_optional_result(parent, child, |parent_value, child_value| {
        let required_isolation_tier = tighten_required_tier(
            "isolation.required_isolation_tier",
            parent_value.required_isolation_tier,
            child_value.required_isolation_tier,
        )?;
        let allow_nested_docker = tighten_permission(
            "isolation.allow_nested_docker",
            parent_value.allow_nested_docker,
            child_value.allow_nested_docker,
        )?;
        Ok(IsolationPolicy {
            required_isolation_tier,
            allow_nested_docker,
        })
    })
}

fn merge_workspace_mount(
    parent: Option<&WorkspaceMount>,
    child: Option<&WorkspaceMount>,
) -> Result<Option<WorkspaceMount>, AppError> {
    merge_optional_result(parent, child, |parent_value, child_value| {
        if parent_value.path != child_value.path {
            return Err(weakening("filesystem.workspace_mount.path"));
        }
        if child_value.mode.strictness() < parent_value.mode.strictness() {
            return Err(weakening("filesystem.workspace_mount.mode"));
        }
        let ephemeral = tighten_bool_value(
            "filesystem.workspace_mount.ephemeral",
            parent_value.ephemeral,
            child_value.ephemeral,
        )?;
        Ok(WorkspaceMount {
            path: child_value.path.clone(),
            mode: child_value.mode,
            ephemeral,
        })
    })
}

fn merge_read_only_mounts(
    parent: Option<&[String]>,
    child: Option<&[String]>,
) -> Result<Option<Vec<String>>, AppError> {
    match (parent, child) {
        (None, None) => Ok(None),
        (None, Some(child_value)) => Ok(Some(child_value.to_vec())),
        (Some(parent_value), None) => Ok(Some(parent_value.to_vec())),
        (Some(parent_value), Some(child_value)) => {
            if parent_value.iter().any(|item| !child_value.contains(item)) {
                return Err(weakening("filesystem.read_only_mounts"));
            }
            if child_value
                .iter()
                .any(|item| !parent_value.contains(item) && item != CA_BUNDLE_MOUNT_PATH)
            {
                return Err(weakening("filesystem.read_only_mounts"));
            }
            let mut merged = parent_value.to_vec();
            for item in child_value {
                if !merged.contains(item) {
                    merged.push(item.clone());
                }
            }
            Ok(Some(merged))
        }
    }
}

fn merge_filesystem(
    parent: Option<&FilesystemPolicy>,
    child: Option<&FilesystemPolicy>,
) -> Result<Option<FilesystemPolicy>, AppError> {
    merge_optional_result(parent, child, |parent_value, child_value| {
        Ok(FilesystemPolicy {
            rootfs_read_only: tighten_bool(
                "filesystem.rootfs_read_only",
                parent_value.rootfs_read_only,
                child_value.rootfs_read_only,
            )?,
            workspace_mount: merge_workspace_mount(
                parent_value.workspace_mount.as_ref(),
                child_value.workspace_mount.as_ref(),
            )?,
            read_only_mounts: merge_read_only_mounts(
                parent_value.read_only_mounts.as_deref(),
                child_value.read_only_mounts.as_deref(),
            )?,
            denied_host_paths: merge_union(
                parent_value.denied_host_paths.as_deref(),
                child_value.denied_host_paths.as_deref(),
            ),
        })
    })
}

fn merge_network(
    parent: Option<&NetworkPolicy>,
    child: Option<&NetworkPolicy>,
) -> Result<Option<NetworkPolicy>, AppError> {
    merge_optional_result(parent, child, |parent_value, child_value| {
        Ok(NetworkPolicy {
            default: child_value.default.or(parent_value.default),
            egress_allowlist: merge_subset(
                "network.egress_allowlist",
                parent_value.egress_allowlist.as_deref(),
                child_value.egress_allowlist.as_deref(),
            )?,
            secret_proxy_bindings: merge_subset(
                "network.secret_proxy_bindings",
                parent_value.secret_proxy_bindings.as_deref(),
                child_value.secret_proxy_bindings.as_deref(),
            )?,
        })
    })
}

fn merge_resources(
    parent: Option<&ResourcesPolicy>,
    child: Option<&ResourcesPolicy>,
) -> Result<Option<ResourcesPolicy>, AppError> {
    merge_optional_result(parent, child, |parent_value, child_value| {
        Ok(ResourcesPolicy {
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
        })
    })
}

fn merge_approvals(
    parent: Option<&ApprovalsPolicy>,
    child: Option<&ApprovalsPolicy>,
) -> Option<ApprovalsPolicy> {
    merge_optional(parent, child, |parent_value, child_value| ApprovalsPolicy {
        require_human_for: merge_union(
            parent_value.require_human_for.as_deref(),
            child_value.require_human_for.as_deref(),
        ),
    })
}

fn validate_policy_version(version: u32) -> Result<(), AppError> {
    if version != SANDBOX_POLICY_VERSION {
        return Err(AppError::unprocessable(
            "UNSUPPORTED_SANDBOX_POLICY_VERSION",
            format!("only SandboxPolicy version {SANDBOX_POLICY_VERSION} is supported"),
        ));
    }
    Ok(())
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictValueVisitor;

        impl<'de> Visitor<'de> for StrictValueVisitor {
            type Value = StrictValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(value))))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(value))))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                Number::from_f64(value)
                    .map(|number| StrictValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_string())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                StrictValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<StrictValue>()? {
                    values.push(value.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }

            fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = Map::new();
                while let Some(key) = map_access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(A::Error::custom(format!(
                            "duplicate JSON key `{key}` is not allowed"
                        )));
                    }
                    let value = map_access.next_value::<StrictValue>()?;
                    map.insert(key, value.0);
                }
                Ok(StrictValue(Value::Object(map)))
            }
        }

        deserializer
            .deserialize_any(StrictValueVisitor)
            .map(|value| StrictValue(value.0))
    }
}

fn parse_json_value_strict(input: &str, context: &str) -> Result<Value, AppError> {
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let value = StrictValue::deserialize(&mut deserializer)
        .map_err(|error| invalid_policy(format!("invalid {context}: {error}")))?;
    deserializer
        .end()
        .map_err(|error| invalid_policy(format!("invalid {context}: {error}")))?;
    Ok(value.0)
}

/// Parses JSON rejecting duplicate object keys and trailing content.
pub fn parse_strict_json_value(input: &str) -> Result<Value, AppError> {
    parse_json_value_strict(input, "JSON")
}

fn validate_required_positive_u32(
    field: &str,
    value: Option<u32>,
    max: u32,
) -> Result<(), AppError> {
    if let Some(value) = value
        && (value == 0 || value > max)
    {
        return Err(invalid_policy(format!(
            "{field} must be between 1 and {max}"
        )));
    }
    Ok(())
}

fn validate_required_positive_u64(
    field: &str,
    value: Option<u64>,
    max: u64,
) -> Result<(), AppError> {
    if let Some(value) = value
        && (value == 0 || value > max)
    {
        return Err(invalid_policy(format!(
            "{field} must be between 1 and {max}"
        )));
    }
    Ok(())
}

fn validate_absolute_path(field: &str, value: &str) -> Result<(), AppError> {
    let safe_characters = value.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '_' | '-')
    });
    let normalized = value.starts_with('/')
        && value.len() > 1
        && !value.ends_with('/')
        && !value.contains("//")
        && value
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !safe_characters || !normalized {
        return Err(invalid_policy(format!(
            "{field} must be a normalized absolute path using only ASCII letters, digits, '/', '.', '_' and '-'"
        )));
    }
    Ok(())
}

fn path_is_strict_ancestor(ancestor: &str, descendant: &str) -> bool {
    descendant.starts_with(ancestor) && descendant.as_bytes().get(ancestor.len()) == Some(&b'/')
}

fn validate_read_only_mount_destination(index: usize, mount: &str) -> Result<(), AppError> {
    let field = format!("filesystem.read_only_mounts[{index}]");
    validate_absolute_path(&field, mount)?;
    if mount == SANDBOX_WORKSPACE_PATH || mount.starts_with("/workspace/") {
        return Err(invalid_policy(format!(
            "{field} must not collide with the workspace path {SANDBOX_WORKSPACE_PATH}"
        )));
    }
    if mount != CA_BUNDLE_MOUNT_PATH && path_is_strict_ancestor(mount, CA_BUNDLE_MOUNT_PATH) {
        return Err(invalid_policy(format!(
            "{field} must not shadow the fixed CA bundle mount {CA_BUNDLE_MOUNT_PATH}"
        )));
    }
    for reserved in ["/proc", "/sys", "/dev", "/etc"] {
        if mount == reserved || mount.starts_with(&format!("{reserved}/")) {
            return Err(invalid_policy(format!(
                "{field} must not target reserved system path {reserved}"
            )));
        }
    }
    if mount.starts_with("/run/xfeat") && mount != CA_BUNDLE_MOUNT_PATH {
        return Err(invalid_policy(format!(
            "{field} may only use /run/xfeat for the fixed CA bundle mount {CA_BUNDLE_MOUNT_PATH}"
        )));
    }
    Ok(())
}

/// Reuses the policy read-only mount destination rules for launch plans.
pub fn validate_read_only_mount_path(mount: &str) -> Result<(), AppError> {
    validate_read_only_mount_destination(0, mount)
}

fn validate_upstream_url(field: &str, value: &str) -> Result<(), AppError> {
    if value.trim() != value || value.is_empty() {
        return Err(invalid_policy(format!(
            "{field} must be a non-empty https URL without surrounding whitespace"
        )));
    }
    let parsed = Url::parse(value).map_err(|_| {
        invalid_policy(format!(
            "{field} must be a valid https URL with a host and no path, query, fragment or userinfo"
        ))
    })?;
    if parsed.scheme() != "https" {
        return Err(invalid_policy(format!("{field} must use the https scheme")));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(invalid_policy(format!("{field} must include a host")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid_policy(format!("{field} must not include userinfo")));
    }
    if parsed.port().is_some_and(|port| port == 0) {
        return Err(invalid_policy(format!("{field} port must be valid")));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(invalid_policy(format!(
            "{field} must not include a query or fragment"
        )));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(invalid_policy(format!("{field} must not include a path")));
    }
    Ok(())
}

fn is_valid_env_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn validate_egress_allowlist(field: &str, entries: &[String]) -> Result<(), AppError> {
    for entry in entries {
        if entry.trim() != entry
            || entry.is_empty()
            || entry.contains("://")
            || entry.chars().any(char::is_whitespace)
            || entry.contains('/')
            || entry.contains('?')
            || entry.contains('#')
            || entry.contains('@')
        {
            return Err(invalid_policy(format!(
                "{field} entries must use host:port syntax"
            )));
        }
        let Some((host, port_text)) = entry.rsplit_once(':') else {
            return Err(invalid_policy(format!(
                "{field} entries must use host:port syntax"
            )));
        };
        let valid_host = !host.is_empty()
            && host.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | '*')
            });
        let valid_port = port_text.parse::<u16>().is_ok_and(|port| port > 0);
        if !valid_host || !valid_port {
            return Err(invalid_policy(format!(
                "{field} entries must use a valid host and port"
            )));
        }
    }
    Ok(())
}

fn validate_policy_structure(policy: &SandboxPolicy) -> Result<(), AppError> {
    validate_policy_version(policy.version)?;

    if let Some(filesystem) = &policy.filesystem {
        if filesystem.rootfs_read_only == Some(false) {
            return Err(invalid_policy(
                "filesystem.rootfs_read_only must be true when specified",
            ));
        }
        if let Some(workspace) = &filesystem.workspace_mount {
            validate_absolute_path("filesystem.workspace_mount.path", &workspace.path)?;
            if workspace.path != SANDBOX_WORKSPACE_PATH {
                return Err(invalid_policy(format!(
                    "filesystem.workspace_mount.path must be {SANDBOX_WORKSPACE_PATH}"
                )));
            }
            if !workspace.ephemeral {
                return Err(invalid_policy(
                    "filesystem.workspace_mount.ephemeral must be true",
                ));
            }
        }
        if let Some(mounts) = &filesystem.read_only_mounts {
            let mut seen = BTreeSet::new();
            for (index, mount) in mounts.iter().enumerate() {
                validate_read_only_mount_destination(index, mount)?;
                if !seen.insert(mount.as_str()) {
                    return Err(invalid_policy(format!(
                        "filesystem.read_only_mounts[{index}] duplicates another mount path"
                    )));
                }
            }
            for (index, mount) in mounts.iter().enumerate() {
                for other in mounts.iter().skip(index + 1) {
                    if path_is_strict_ancestor(mount, other)
                        || path_is_strict_ancestor(other, mount)
                    {
                        return Err(invalid_policy(format!(
                            "filesystem.read_only_mounts must not contain overlapping ancestor/descendant paths ({mount}, {other})"
                        )));
                    }
                }
            }
        }
        if let Some(paths) = &filesystem.denied_host_paths {
            for (index, path) in paths.iter().enumerate() {
                if path.trim().is_empty() {
                    return Err(invalid_policy(format!(
                        "filesystem.denied_host_paths[{index}] must not be empty"
                    )));
                }
            }
        }
    }

    if let Some(network) = &policy.network {
        if let Some(allowlist) = &network.egress_allowlist {
            validate_egress_allowlist("network.egress_allowlist", allowlist)?;
        }
        if let Some(bindings) = &network.secret_proxy_bindings {
            let mut seen_env = BTreeSet::new();
            for (index, binding) in bindings.iter().enumerate() {
                let field = format!("network.secret_proxy_bindings[{index}]");
                if !is_valid_env_name(&binding.local_upstream_env) {
                    return Err(invalid_policy(format!(
                        "{field}.local_upstream_env must be a valid environment variable name"
                    )));
                }
                if !seen_env.insert(binding.local_upstream_env.as_str()) {
                    return Err(invalid_policy(format!(
                        "{field}.local_upstream_env duplicates another secret proxy binding"
                    )));
                }
                if !is_valid_header_name(&binding.inject_header) {
                    return Err(invalid_policy(format!(
                        "{field}.inject_header must be a valid HTTP header name"
                    )));
                }
                validate_upstream_url(&format!("{field}.upstream_url"), &binding.upstream_url)?;
            }
        }
    }

    if let Some(resources) = &policy.resources {
        validate_required_positive_u32("resources.cpu_cores", resources.cpu_cores, MAX_CPU_CORES)?;
        validate_required_positive_u64("resources.memory_mb", resources.memory_mb, MAX_MEMORY_MB)?;
        validate_required_positive_u64("resources.disk_mb", resources.disk_mb, MAX_DISK_MB)?;
        validate_required_positive_u64(
            "resources.max_snapshot_mb",
            resources.max_snapshot_mb,
            MAX_SNAPSHOT_MB,
        )?;
        validate_required_positive_u32(
            "resources.pids_limit",
            resources.pids_limit,
            MAX_PIDS_LIMIT,
        )?;
        validate_required_positive_u64(
            "resources.timeout_sec",
            resources.timeout_sec,
            MAX_TIMEOUT_SEC,
        )?;
        validate_required_positive_u64(
            "resources.human_wait_timeout_sec",
            resources.human_wait_timeout_sec,
            MAX_HUMAN_WAIT_TIMEOUT_SEC,
        )?;
        if let (Some(snapshot), Some(disk)) = (resources.max_snapshot_mb, resources.disk_mb)
            && snapshot > disk
        {
            return Err(invalid_policy(
                "resources.max_snapshot_mb must not exceed resources.disk_mb",
            ));
        }
    }
    Ok(())
}

fn has_ephemeral_ca_binding(policy: &SandboxPolicy) -> bool {
    policy
        .network
        .as_ref()
        .and_then(|network| network.secret_proxy_bindings.as_ref())
        .is_some_and(|bindings| {
            bindings
                .iter()
                .any(|binding| binding.mode == SecretProxyMode::EphemeralCaMitm)
        })
}

fn validate_effective_requirements(policy: &SandboxPolicy) -> Result<(), AppError> {
    if !has_ephemeral_ca_binding(policy) {
        return Ok(());
    }
    let rootfs_read_only = policy
        .filesystem
        .as_ref()
        .and_then(|filesystem| filesystem.rootfs_read_only);
    if rootfs_read_only != Some(true) {
        return Err(invalid_policy(
            "ephemeral_ca_mitm requires filesystem.rootfs_read_only = true",
        ));
    }
    let has_ca_mount = policy
        .filesystem
        .as_ref()
        .and_then(|filesystem| filesystem.read_only_mounts.as_ref())
        .is_some_and(|mounts| mounts.iter().any(|mount| mount == CA_BUNDLE_MOUNT_PATH));
    if !has_ca_mount {
        return Err(invalid_policy(format!(
            "ephemeral_ca_mitm requires read-only mount {CA_BUNDLE_MOUNT_PATH}"
        )));
    }
    Ok(())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

fn require_object_if_present<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a Map<String, Value>>, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(value)) => Ok(Some(value)),
        Some(_) => Err(invalid_policy(format!(
            "invalid SandboxPolicy: {path} must be a JSON object"
        ))),
    }
}

fn validate_policy_shape(value: &Value) -> Result<(), AppError> {
    let Some(root) = value.as_object() else {
        return Err(invalid_policy(
            "invalid SandboxPolicy: root must be a JSON object",
        ));
    };
    let _ = require_object_if_present(root, "isolation", "isolation")?;
    if let Some(filesystem) = require_object_if_present(root, "filesystem", "filesystem")? {
        let _ =
            require_object_if_present(filesystem, "workspace_mount", "filesystem.workspace_mount")?;
    }
    if let Some(network) = require_object_if_present(root, "network", "network")?
        && let Some(bindings) = network.get("secret_proxy_bindings")
        && !bindings.is_null()
    {
        let Some(items) = bindings.as_array() else {
            return Err(invalid_policy(
                "invalid SandboxPolicy: network.secret_proxy_bindings must be a JSON array",
            ));
        };
        for (index, item) in items.iter().enumerate() {
            if !item.is_object() {
                return Err(invalid_policy(format!(
                    "invalid SandboxPolicy: network.secret_proxy_bindings[{index}] must be a JSON object"
                )));
            }
        }
    }
    let _ = require_object_if_present(root, "resources", "resources")?;
    let _ = require_object_if_present(root, "approvals", "approvals")?;
    Ok(())
}

impl SandboxPolicy {
    /// Parses strict JSON: unknown fields, duplicate JSON keys, unsupported
    /// versions, unknown runtime/tier enum values and malformed fields are
    /// explicit errors.
    pub fn from_json_str(input: &str) -> Result<Self, AppError> {
        let value = parse_json_value_strict(input, "SandboxPolicy JSON")?;
        Self::from_json_value(value)
    }

    /// Deserializes a strict policy layer from an already-parsed JSON value
    /// and validates structural fields only (cross-field effective checks run
    /// after floor merge).
    pub fn from_json_value_structure(value: Value) -> Result<Self, AppError> {
        validate_policy_shape(&value)?;
        let policy: Self = serde_json::from_value(value)
            .map_err(|error| invalid_policy(format!("invalid SandboxPolicy: {error}")))?;
        policy.validate_structure()?;
        Ok(policy)
    }

    /// Deserializes a strict policy from an already-parsed JSON value and
    /// validates both structural and effective requirements.
    pub fn from_json_value(value: Value) -> Result<Self, AppError> {
        let policy = Self::from_json_value_structure(value)?;
        validate_effective_requirements(&policy)?;
        Ok(policy)
    }

    /// Validates structural fields, resource bounds, URL/binding contracts and
    /// version support.
    pub fn validate_structure(&self) -> Result<(), AppError> {
        validate_policy_structure(self)
    }

    /// Validates structural fields plus effective policy requirements such as
    /// `ephemeral_ca_mitm` needing a read-only rootfs and CA mount.
    pub fn validate(&self) -> Result<(), AppError> {
        self.validate_structure()?;
        validate_effective_requirements(self)
    }

    /// Returns deterministic canonical JSON bytes of the effective policy.
    /// Object fields are emitted in the fixed declaration order with no
    /// whitespace; arrays preserve their policy order (for example allowlist
    /// and binding order is semantic and order-sensitive).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AppError> {
        self.validate()?;
        serde_json::to_vec(self)
            .map_err(|error| invalid_policy(format!("cannot serialize SandboxPolicy: {error}")))
    }

    /// Returns the lowercase 64-character SHA-256 hex digest of
    /// [`Self::canonical_bytes`].
    pub fn canonical_sha256_hex(&self) -> Result<String, AppError> {
        Ok(encode_hex_lower(&Sha256::digest(self.canonical_bytes()?)))
    }

    /// Returns whether the effective policy requires the ephemeral CA bundle
    /// mount and environment forwarding.
    pub fn requires_ephemeral_ca_bundle(&self) -> bool {
        has_ephemeral_ca_binding(self)
    }

    fn merge_floor_unvalidated(&self, child: &Self) -> Result<Self, AppError> {
        validate_policy_version(self.version)?;
        validate_policy_version(child.version)?;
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

    pub fn merge_floor(&self, child: &Self) -> Result<Self, AppError> {
        let merged = self.merge_floor_unvalidated(child)?;
        merged.validate()?;
        Ok(merged)
    }

    /// Folds policy layers in order (`parent_organization`, `organization`,
    /// `project`, `agent`) and validates the effective policy only after the
    /// final fold; weakening is still rejected at every merge step.
    pub fn merge_floor_layers(layers: &[Self]) -> Result<Self, AppError> {
        let mut merged = Self::default();
        for layer in layers {
            merged = merged.merge_floor_unvalidated(layer)?;
        }
        merged.validate()?;
        Ok(merged)
    }
}

/// Canonical bytes of a [`SandboxPolicy`]; see [`SandboxPolicy::canonical_bytes`].
pub fn canonical_policy_bytes(policy: &SandboxPolicy) -> Result<Vec<u8>, AppError> {
    policy.canonical_bytes()
}

/// Canonical lowercase SHA-256 hex digest of a [`SandboxPolicy`].
pub fn canonical_policy_sha256_hex(policy: &SandboxPolicy) -> Result<String, AppError> {
    policy.canonical_sha256_hex()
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
    fn unsupported_policy_version_is_rejected_for_parent_and_child() {
        for merged in [
            SandboxPolicy {
                version: 2,
                ..base_policy()
            }
            .merge_floor(&base_policy()),
            base_policy().merge_floor(&SandboxPolicy {
                version: 2,
                ..base_policy()
            }),
        ] {
            assert!(merged.is_err());
            if let Err(error) = merged {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "UNSUPPORTED_SANDBOX_POLICY_VERSION");
                assert_eq!(error.message(), "only SandboxPolicy version 1 is supported");
            }
        }
    }

    #[test]
    fn one_sided_merge_preserves_all_sections() {
        let default_policy = SandboxPolicy::default();
        let base = base_policy();

        let parent_default = default_policy.merge_floor(&base);
        assert!(parent_default.is_ok());
        if let Ok(merged) = parent_default {
            assert_eq!(merged, base);
        }

        let child_default = base.merge_floor(&default_policy);
        assert!(child_default.is_ok());
        if let Ok(merged) = child_default {
            assert_eq!(merged, base);
        }
    }

    #[test]
    fn unknown_policy_field_is_rejected() {
        let parsed: Result<SandboxPolicy, _> =
            serde_json::from_str(r#"{"isolation":{"host_direct":true}}"#);
        assert!(parsed.is_err());
    }

    fn full_golden_policy() -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: true,
                }),
                read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                denied_host_paths: Some(vec!["~/.ssh".to_string()]),
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec!["api.anthropic.com:443".to_string()]),
                secret_proxy_bindings: Some(vec![SecretProxyBinding {
                    mode: SecretProxyMode::BaseUrlRewrite,
                    local_upstream_env: "ANTHROPIC_BASE_URL".to_string(),
                    secret_id: match "0193f1a0-7000-7000-8000-000000000002".parse() {
                        Ok(value) => value,
                        Err(error) => panic!("golden secret id: {error}"),
                    },
                    upstream_url: "https://api.anthropic.com:443".to_string(),
                    inject_header: "x-api-key".to_string(),
                }]),
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(2),
                memory_mb: Some(4096),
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
    fn canonical_bytes_and_sha256_match_independent_golden_vectors() {
        let minimal = SandboxPolicy::default();
        assert_eq!(
            minimal.canonical_bytes().as_deref(),
            Ok(br#"{"version":1}"#.as_slice())
        );
        assert_eq!(
            minimal.canonical_sha256_hex().as_deref(),
            Ok("2430f1a2ad2982d0067885488a4c89e21ad1d7c83b115ba8f1b20acc88dfaea8")
        );

        let full = full_golden_policy();
        let expected_bytes = br#"{"version":1,"isolation":{"required_isolation_tier":"microvm","allow_nested_docker":false},"filesystem":{"rootfs_read_only":true,"workspace_mount":{"path":"/workspace","mode":"rw","ephemeral":true},"read_only_mounts":["/run/xfeat/ca-bundle.pem"],"denied_host_paths":["~/.ssh"]},"network":{"default":"deny","egress_allowlist":["api.anthropic.com:443"],"secret_proxy_bindings":[{"mode":"base_url_rewrite","local_upstream_env":"ANTHROPIC_BASE_URL","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"x-api-key"}]},"resources":{"cpu_cores":2,"memory_mb":4096,"disk_mb":10240,"max_snapshot_mb":2048,"pids_limit":256,"timeout_sec":1800,"human_wait_timeout_sec":86400},"approvals":{"require_human_for":["git.push_protected"]},"require_attested_sandbox":true}"#;
        assert_eq!(
            full.canonical_bytes().as_deref(),
            Ok(expected_bytes.as_slice())
        );
        assert_eq!(
            full.canonical_sha256_hex().as_deref(),
            Ok("3d37463ebe2e5ca609fd2c25053ea2fb7d8ed50da0c3813668161b147d43f24a")
        );
        assert_eq!(canonical_policy_bytes(&full), full.canonical_bytes());
        assert_eq!(
            canonical_policy_sha256_hex(&full),
            full.canonical_sha256_hex()
        );
    }

    #[test]
    fn canonical_hash_is_independent_of_key_order_whitespace_and_idempotent() {
        let reordered = r#"{ "require_attested_sandbox": true,
            "approvals": { "require_human_for": ["git.push_protected"] },
            "resources": { "human_wait_timeout_sec": 86400, "timeout_sec": 1800, "pids_limit": 256, "max_snapshot_mb": 2048, "disk_mb": 10240, "memory_mb": 4096, "cpu_cores": 2 },
            "network": { "secret_proxy_bindings": [ { "inject_header": "x-api-key", "upstream_url": "https://api.anthropic.com:443", "secret_id": "0193f1a0-7000-7000-8000-000000000002", "local_upstream_env": "ANTHROPIC_BASE_URL", "mode": "base_url_rewrite" } ], "egress_allowlist": ["api.anthropic.com:443"], "default": "deny" },
            "filesystem": { "denied_host_paths": ["~/.ssh"], "read_only_mounts": ["/run/xfeat/ca-bundle.pem"], "workspace_mount": { "ephemeral": true, "mode": "rw", "path": "/workspace" }, "rootfs_read_only": true },
            "isolation": { "allow_nested_docker": false, "required_isolation_tier": "microvm" },
            "version": 1 }"#;
        let parsed = SandboxPolicy::from_json_str(reordered);
        let Ok(parsed) = parsed else {
            panic!("reordered policy should parse: {parsed:?}");
        };
        let full = full_golden_policy();
        assert_eq!(
            parsed.canonical_bytes(),
            full.canonical_bytes(),
            "key order and whitespace must not change canonical bytes"
        );
        assert_eq!(parsed.canonical_sha256_hex(), full.canonical_sha256_hex());
        let first = parsed.canonical_sha256_hex();
        let second = parsed.canonical_sha256_hex();
        assert_eq!(first, second, "canonical hashing must be idempotent");
        assert_eq!(
            parsed.canonical_sha256_hex().map(|hash| hash.len()).ok(),
            Some(64)
        );
    }

    #[test]
    fn canonical_hash_preserves_semantic_array_order_and_omitted_version() {
        let omitted_version = SandboxPolicy::from_json_str("{}");
        let Ok(omitted_version) = omitted_version else {
            panic!("empty object must parse as version 1");
        };
        assert_eq!(omitted_version.version, 1);
        assert_eq!(
            omitted_version.canonical_bytes(),
            SandboxPolicy::default().canonical_bytes()
        );

        let first = SandboxPolicy::from_json_str(
            r#"{"network":{"egress_allowlist":["a.example:443","b.example:443"]}}"#,
        );
        let second = SandboxPolicy::from_json_str(
            r#"{"network":{"egress_allowlist":["b.example:443","a.example:443"]}}"#,
        );
        let (Ok(first), Ok(second)) = (first, second) else {
            panic!("allowlist policies should parse");
        };
        assert_ne!(
            first.canonical_sha256_hex(),
            second.canonical_sha256_hex(),
            "array order is semantic and asserted as order-sensitive"
        );
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_unknown_fields_and_bad_enums() {
        for (input, expected_fragment) in [
            (
                r#"{"network":{"secret_proxy_bindings":[{"mode":"base_url_rewrite","local_upstream_env":"A","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://a.example","upstream_url":"https://b.example","inject_header":"x-api-key"}]}}"#,
                "duplicate JSON key",
            ),
            (r#"{"version":1,"version":1}"#, "duplicate JSON key"),
            (r#"{"isolation":{"bogus":true}}"#, "unknown field"),
            (
                r#"{"isolation":{"required_isolation_tier":"host_direct"}}"#,
                "unknown variant",
            ),
            (
                r#"{"isolation":{"required_isolation_tier":"runc"}}"#,
                "unknown variant",
            ),
            (
                r#"{"isolation":{"required_isolation_tier":"KATA"}}"#,
                "unknown variant",
            ),
            (r#"{"version":2}"#, "version 1 is supported"),
            (r#"{"version":0}"#, "version 1 is supported"),
            (r#"{"version":999}"#, "version 1 is supported"),
            (r#"{"version":null}"#, "invalid SandboxPolicy"),
            (r#"[]"#, "invalid SandboxPolicy"),
            (r#"null"#, "invalid SandboxPolicy"),
            (r#"{"version":1} trailing"#, "invalid SandboxPolicy JSON"),
        ] {
            let parsed = SandboxPolicy::from_json_str(input);
            assert!(parsed.is_err(), "input should be rejected: {input}");
            if let Err(error) = parsed {
                assert_eq!(error.http_status(), 422);
                match expected_fragment {
                    "version 1 is supported" => {
                        assert_eq!(error.code(), "UNSUPPORTED_SANDBOX_POLICY_VERSION");
                        assert_eq!(error.message(), "only SandboxPolicy version 1 is supported");
                    }
                    _ => assert_eq!(error.code(), "INVALID_SANDBOX_POLICY"),
                }
                assert!(
                    error.message().contains(expected_fragment),
                    "expected {expected_fragment:?} in {:?}",
                    error.message()
                );
            }
        }
    }

    #[test]
    fn base_url_rewrite_requires_one_valid_https_upstream_without_path_userinfo() {
        let mut userinfo_url = String::from("https");
        userinfo_url.push_str("://");
        userinfo_url.push_str("fixture-login");
        userinfo_url.push(':');
        userinfo_url.push_str("fixture-secret");
        userinfo_url.push('@');
        userinfo_url.push_str("api.anthropic.com:443");
        for bad_url in [
            "",
            "   ",
            "/v1",
            "https://",
            "://host",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ssh://example.com",
            "ftp://example.com",
            "http://api.anthropic.com:443",
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com:443?x=1",
            "https://api.anthropic.com:443#frag",
            userinfo_url.as_str(),
            "https://api.anthropic.com:99999",
            "https://api.anthropic.com:0",
            " https://api.anthropic.com:443",
        ] {
            let policy = SandboxPolicy {
                network: Some(NetworkPolicy {
                    secret_proxy_bindings: Some(vec![SecretProxyBinding {
                        mode: SecretProxyMode::BaseUrlRewrite,
                        local_upstream_env: "ANTHROPIC_BASE_URL".to_string(),
                        secret_id: match "0193f1a0-7000-7000-8000-000000000002".parse() {
                            Ok(value) => value,
                            Err(error) => panic!("secret id: {error}"),
                        },
                        upstream_url: bad_url.to_string(),
                        inject_header: "x-api-key".to_string(),
                    }]),
                    ..NetworkPolicy::default()
                }),
                ..SandboxPolicy::default()
            };
            let validated = policy.validate();
            assert!(
                validated.is_err(),
                "bad upstream_url should be rejected: {bad_url}"
            );
            if let Err(error) = validated {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
                assert!(
                    !error.message().contains("fixture-login")
                        && !error.message().contains("fixture-secret"),
                    "error must not echo userinfo"
                );
            }
        }
        let valid = SandboxPolicy::from_json_str(
            r#"{"network":{"secret_proxy_bindings":[{"mode":"base_url_rewrite","local_upstream_env":"ANTHROPIC_BASE_URL","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"x-api-key"}]}}"#,
        );
        assert!(valid.is_ok(), "valid base_url_rewrite must pass: {valid:?}");

        let duplicate_env = SandboxPolicy::from_json_str(
            r#"{"network":{"secret_proxy_bindings":[{"mode":"base_url_rewrite","local_upstream_env":"API_URL","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://a.example","inject_header":"x-api-key"},{"mode":"base_url_rewrite","local_upstream_env":"API_URL","secret_id":"0193f1a0-7000-7000-8000-000000000003","upstream_url":"https://b.example","inject_header":"x-api-key"}]}}"#,
        );
        assert!(
            duplicate_env.is_err(),
            "duplicate local_upstream_env must be rejected"
        );

        for (env_name, header) in [
            ("", "x-api-key"),
            ("1BAD", "x-api-key"),
            ("API_URL", ""),
            ("API_URL", "bad header"),
        ] {
            let policy = SandboxPolicy::from_json_str(&format!(
                r#"{{"network":{{"secret_proxy_bindings":[{{"mode":"base_url_rewrite","local_upstream_env":"{env_name}","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"{header}"}}]}}}}"#
            ));
            assert!(policy.is_err(), "invalid env/header should be rejected");
        }
    }

    #[test]
    fn ephemeral_ca_mitm_requires_read_only_rootfs_and_fixed_ca_mount() {
        let binding = SecretProxyBinding {
            mode: SecretProxyMode::EphemeralCaMitm,
            local_upstream_env: "HTTPS_PROXY".to_string(),
            secret_id: match "0193f1a0-7000-7000-8000-000000000002".parse() {
                Ok(value) => value,
                Err(error) => panic!("secret id: {error}"),
            },
            upstream_url: "https://api.anthropic.com:443".to_string(),
            inject_header: "x-api-key".to_string(),
        };
        let valid = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: true,
                }),
                read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                denied_host_paths: None,
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: None,
                secret_proxy_bindings: Some(vec![binding.clone()]),
            }),
            ..SandboxPolicy::default()
        };
        assert!(valid.validate().is_ok());
        assert!(valid.requires_ephemeral_ca_bundle());

        for broken in [
            SandboxPolicy {
                filesystem: Some(FilesystemPolicy {
                    read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                    ..FilesystemPolicy::default()
                }),
                ..valid.clone()
            },
            SandboxPolicy {
                filesystem: Some(FilesystemPolicy {
                    rootfs_read_only: Some(true),
                    read_only_mounts: None,
                    ..FilesystemPolicy::default()
                }),
                ..valid.clone()
            },
            SandboxPolicy {
                filesystem: Some(FilesystemPolicy {
                    rootfs_read_only: Some(true),
                    read_only_mounts: Some(vec!["/run/xfeat/ca-bundle.pem.typo".to_string()]),
                    ..FilesystemPolicy::default()
                }),
                ..valid.clone()
            },
            SandboxPolicy {
                filesystem: Some(FilesystemPolicy {
                    rootfs_read_only: Some(false),
                    read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                    ..FilesystemPolicy::default()
                }),
                ..valid.clone()
            },
        ] {
            let error = broken.validate();
            assert!(
                error.is_err(),
                "broken ephemeral_ca policy must fail validation"
            );
        }
    }

    #[test]
    fn floor_merge_allows_only_fixed_ca_mount_addition_and_preserves_parent_mounts() {
        let parent = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: true,
                }),
                read_only_mounts: Some(vec!["/parent-mount".to_string()]),
                denied_host_paths: None,
            }),
            ..SandboxPolicy::default()
        };
        let child = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                read_only_mounts: Some(vec![
                    "/parent-mount".to_string(),
                    CA_BUNDLE_MOUNT_PATH.to_string(),
                ]),
                ..FilesystemPolicy::default()
            }),
            ..SandboxPolicy::default()
        };
        let merged = parent.merge_floor(&child);
        assert!(merged.is_ok(), "child may add fixed CA mount: {merged:?}");
        if let Ok(merged) = merged {
            assert_eq!(
                merged
                    .filesystem
                    .as_ref()
                    .and_then(|filesystem| filesystem.read_only_mounts.as_ref()),
                Some(&vec![
                    "/parent-mount".to_string(),
                    CA_BUNDLE_MOUNT_PATH.to_string()
                ])
            );
        }

        let child_adds_arbitrary = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                read_only_mounts: Some(vec![
                    "/parent-mount".to_string(),
                    "/etc/shadow".to_string(),
                ]),
                ..FilesystemPolicy::default()
            }),
            ..SandboxPolicy::default()
        };
        let rejected = parent.merge_floor(&child_adds_arbitrary);
        assert!(rejected.is_err());
        if let Err(error) = rejected {
            assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        }

        let child_removes_parent = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                ..FilesystemPolicy::default()
            }),
            ..SandboxPolicy::default()
        };
        let rejected = parent.merge_floor(&child_removes_parent);
        assert!(rejected.is_err());
        if let Err(error) = rejected {
            assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        }
    }

    #[test]
    fn resource_and_workspace_validation_rejects_zero_overflow_and_weakening() {
        for resources in [
            ResourcesPolicy {
                cpu_cores: Some(0),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                memory_mb: Some(0),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                pids_limit: Some(0),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                timeout_sec: Some(0),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                cpu_cores: Some(u32::MAX),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                memory_mb: Some(u64::MAX),
                ..ResourcesPolicy::default()
            },
            ResourcesPolicy {
                disk_mb: Some(10),
                max_snapshot_mb: Some(11),
                ..ResourcesPolicy::default()
            },
        ] {
            let policy = SandboxPolicy {
                resources: Some(resources),
                ..SandboxPolicy::default()
            };
            assert!(policy.validate().is_err(), "invalid resources must fail");
        }

        let relative_workspace = SandboxPolicy::from_json_str(
            r#"{"filesystem":{"workspace_mount":{"path":"workspace","mode":"rw","ephemeral":true}}}"#,
        );
        assert!(relative_workspace.is_err());
        let non_ephemeral = SandboxPolicy::from_json_str(
            r#"{"filesystem":{"workspace_mount":{"path":"/workspace","mode":"rw","ephemeral":false}}}"#,
        );
        assert!(non_ephemeral.is_err());
        let empty_path =
            SandboxPolicy::from_json_str(r#"{"filesystem":{"read_only_mounts":[""]}}"#);
        assert!(empty_path.is_err());
        let malformed_allowlist =
            SandboxPolicy::from_json_str(r#"{"network":{"egress_allowlist":["not-a-host"]}}"#);
        assert!(malformed_allowlist.is_err());
    }

    #[test]
    fn floor_merge_layers_four_levels_and_rejects_host_direct_and_runc() {
        let layers = [
            SandboxPolicy::from_json_str(
                r#"{"isolation":{"required_isolation_tier":"userspace_kernel"},"filesystem":{"rootfs_read_only":true,"workspace_mount":{"path":"/workspace","mode":"rw","ephemeral":true}},"network":{"default":"deny","egress_allowlist":["api.anthropic.com:443","api.openai.com:443"]},"resources":{"cpu_cores":4,"memory_mb":4096,"disk_mb":10240,"max_snapshot_mb":2048,"pids_limit":256,"timeout_sec":1800,"human_wait_timeout_sec":86400},"require_attested_sandbox":true}"#,
            ),
            SandboxPolicy::from_json_str(
                r#"{"isolation":{"required_isolation_tier":"microvm"},"network":{"egress_allowlist":["api.openai.com:443"]},"resources":{"cpu_cores":2}}"#,
            ),
            SandboxPolicy::from_json_str(
                r#"{"network":{"egress_allowlist":[]},"resources":{"memory_mb":2048}}"#,
            ),
            SandboxPolicy::from_json_str(r#"{"resources":{"pids_limit":64}}"#),
        ];
        let mut parsed = Vec::new();
        for layer in layers {
            let Ok(layer) = layer else {
                panic!("layer should parse: {layer:?}");
            };
            parsed.push(layer);
        }
        let merged = SandboxPolicy::merge_floor_layers(&parsed);
        let Ok(merged) = merged else {
            panic!("four layers should merge: {merged:?}");
        };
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
            Some(&Vec::new())
        );
        assert_eq!(
            merged.resources.as_ref().and_then(|value| value.cpu_cores),
            Some(2)
        );
        assert_eq!(
            merged.resources.as_ref().and_then(|value| value.memory_mb),
            Some(2048)
        );
        assert_eq!(
            merged.resources.as_ref().and_then(|value| value.pids_limit),
            Some(64)
        );

        for forbidden in [
            r#"{"isolation":{"required_isolation_tier":"host_direct"}}"#,
            r#"{"isolation":{"required_isolation_tier":"runc"}}"#,
            r#"{"isolation":{"sandbox_runtime":"runc"}}"#,
            r#"{"isolation":{"sandbox_runtime":"host_direct"}}"#,
        ] {
            assert!(
                SandboxPolicy::from_json_str(forbidden).is_err(),
                "forbidden policy must be rejected: {forbidden}"
            );
            assert!(
                serde_json::from_str::<SandboxPolicy>(forbidden).is_err(),
                "even non-strict serde must reject forbidden policy: {forbidden}"
            );
        }
        assert!(
            crate::SandboxRuntime::parse("runc").is_err()
                && crate::SandboxRuntime::parse("host_direct").is_err()
        );
    }
    #[test]
    fn allow_nested_docker_is_a_permission_and_cannot_be_enabled_by_child() {
        let parent = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            ..SandboxPolicy::default()
        };
        let child = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(true),
            }),
            ..SandboxPolicy::default()
        };
        let rejected = parent.merge_floor(&child);
        assert!(rejected.is_err(), "child must not enable nested docker");
        if let Err(error) = rejected {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
            assert_eq!(
                error.message(),
                "child policy weakens parent restriction: isolation.allow_nested_docker"
            );
        }

        let parent_allows = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(true),
            }),
            ..SandboxPolicy::default()
        };
        let child_forbids = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            ..SandboxPolicy::default()
        };
        let Ok(merged) = parent_allows.merge_floor(&child_forbids) else {
            panic!("child may prohibit nested docker");
        };
        assert_eq!(
            merged
                .isolation
                .as_ref()
                .and_then(|isolation| isolation.allow_nested_docker),
            Some(false)
        );
        let Ok(merged) = parent_allows.merge_floor(&parent_allows) else {
            panic!("matching permissions may merge");
        };
        assert_eq!(
            merged
                .isolation
                .as_ref()
                .and_then(|isolation| isolation.allow_nested_docker),
            Some(true)
        );
    }

    #[test]
    fn policy_paths_reject_injection_reserved_system_paths_and_workspace_collisions() {
        for bad_workspace in [
            "/",
            "/workspace/",
            "/proc",
            "/sys/workspace",
            "/dev/workspace",
            "/etc",
            "/run/xfeat/ca-bundle.pem",
            "/workspace,evil",
            "/workspace:evil",
            "/workspace with-space",
            "/workspace\ncontrol",
            "workspace",
            "/workspace/../etc",
        ] {
            let policy = sandbox_policy_from_json_format_workspace(bad_workspace);
            assert!(
                policy.is_err(),
                "workspace path {bad_workspace:?} must be rejected"
            );
        }
        let valid_workspace = SandboxPolicy::from_json_str(
            r#"{"filesystem":{"workspace_mount":{"path":"/workspace","mode":"rw","ephemeral":true}}}"#,
        );
        assert!(valid_workspace.is_ok());

        for bad_mount in [
            "/",
            "/proc",
            "/sys/fs",
            "/dev/null",
            "/etc/passwd",
            "/run/xfeat/other.pem",
            "/run/xfeat/ca-bundle.pem,ro",
            "/run/xfeat/ca-bundle.pem:ro",
            "/data with-space",
            "/data\ncontrol",
            "/workspace",
            "/workspace/sub",
            "/data/../etc",
            "data",
            "",
        ] {
            let policy = SandboxPolicy::from_json_str(&format!(
                r#"{{"filesystem":{{"read_only_mounts":["{bad_mount}"]}}}}"#
            ));
            assert!(
                policy.is_err(),
                "read-only mount {bad_mount:?} must be rejected"
            );
        }
        let valid_mounts = SandboxPolicy::from_json_str(
            r#"{"filesystem":{"read_only_mounts":["/data","/run/xfeat/ca-bundle.pem"]}}"#,
        );
        assert!(valid_mounts.is_ok());
        let duplicate_mounts = SandboxPolicy::from_json_str(
            r#"{"filesystem":{"read_only_mounts":["/data","/data"]}}"#,
        );
        assert!(duplicate_mounts.is_err());
    }

    fn sandbox_policy_from_json_format_workspace(path: &str) -> Result<SandboxPolicy, AppError> {
        let escaped = serde_json::to_string(path).unwrap_or_default();
        SandboxPolicy::from_json_str(&format!(
            r#"{{"filesystem":{{"workspace_mount":{{"path":{escaped},"mode":"rw","ephemeral":true}}}}}}"#
        ))
    }
    #[test]
    fn layer_effective_validation_runs_after_folding_in_both_ca_orders() {
        let binding = SecretProxyBinding {
            mode: SecretProxyMode::EphemeralCaMitm,
            local_upstream_env: "HTTPS_PROXY".to_string(),
            secret_id: match "0193f1a0-7000-7000-8000-000000000002".parse() {
                Ok(value) => value,
                Err(error) => panic!("secret id: {error}"),
            },
            upstream_url: "https://api.anthropic.com:443".to_string(),
            inject_header: "x-api-key".to_string(),
        };
        let parent_binding = SandboxPolicy {
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: None,
                secret_proxy_bindings: Some(vec![binding.clone()]),
            }),
            ..SandboxPolicy::default()
        };
        let child_ca = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                rootfs_read_only: Some(true),
                workspace_mount: Some(WorkspaceMount {
                    path: "/workspace".to_string(),
                    mode: MountMode::Rw,
                    ephemeral: true,
                }),
                read_only_mounts: Some(vec![CA_BUNDLE_MOUNT_PATH.to_string()]),
                denied_host_paths: None,
            }),
            ..SandboxPolicy::default()
        };
        assert!(parent_binding.validate().is_err());
        assert!(child_ca.validate().is_ok());
        assert!(
            SandboxPolicy::merge_floor_layers(&[parent_binding.clone(), child_ca.clone()]).is_ok(),
            "parent binding + child CA mount must validate the effective policy"
        );
        assert!(
            SandboxPolicy::merge_floor_layers(&[child_ca.clone(), parent_binding.clone()]).is_ok(),
            "parent CA mount + child binding must validate the effective policy"
        );
        if let Ok(merged) = SandboxPolicy::merge_floor_layers(&[parent_binding.clone(), child_ca]) {
            assert!(merged.requires_ephemeral_ca_bundle());
            assert_eq!(
                merged
                    .filesystem
                    .as_ref()
                    .and_then(|filesystem| filesystem.rootfs_read_only),
                Some(true)
            );
        }
        let invalid_effective =
            SandboxPolicy::merge_floor_layers(&[parent_binding, SandboxPolicy::default()]);
        assert!(invalid_effective.is_err());
        if let Err(error) = invalid_effective {
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
    }

    #[test]
    fn read_only_mounts_reject_ca_ancestor_and_overlapping_paths() {
        for mounts in [
            vec!["/run/xfeat/ca-bundle.pem", "/run"],
            vec!["/run", "/run/xfeat/ca-bundle.pem"],
            vec!["/data", "/data/sub"],
            vec!["/data/sub", "/data"],
        ] {
            let policy = SandboxPolicy::from_json_str(&format!(
                r#"{{"network":{{"secret_proxy_bindings":[{{"mode":"ephemeral_ca_mitm","local_upstream_env":"HTTPS_PROXY","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"x-api-key"}}]}},"filesystem":{{"rootfs_read_only":true,"read_only_mounts":[{}]}}}}"#,
                mounts
                    .iter()
                    .map(|mount| format!("\"{mount}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            assert!(policy.is_err(), "mounts {mounts:?} must be rejected");
            if let Err(error) = policy {
                assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
            }
        }
    }
}
