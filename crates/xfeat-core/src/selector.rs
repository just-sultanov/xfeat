//! Effective launch selector merge (`parent_organization -> organization ->
//! project -> agent -> task`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::ids::NodeId;
use crate::policy::SandboxPolicy;
use crate::status::{AgentRuntimeKind, IsolationTier, SandboxRuntime, WorkerNodeScope};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<WorkerNodeScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_isolation_tier: Option<IsolationTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_attested_sandbox: Option<bool>,
    /// Empty means "any runtime allowed" (same semantics as the `run_queue`
    /// predicate `cardinality(allowed_sandbox_runtimes) = 0 OR ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sandbox_runtimes: Vec<SandboxRuntime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_runtime_kind: Option<AgentRuntimeKind>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
}

fn selector_conflict(field: &str) -> AppError {
    AppError::unprocessable(
        "NODE_SELECTOR_CONFLICT",
        format!("conflicting node selector constraint: {field}"),
    )
}

impl NodeSelector {
    /// Derives the project selector layer from its `SandboxPolicy` and
    /// `require_attested_sandbox` flag.
    pub fn from_sandbox_policy(policy: &SandboxPolicy, require_attested_sandbox: bool) -> Self {
        let required_isolation_tier = policy
            .isolation
            .as_ref()
            .and_then(|isolation| isolation.required_isolation_tier);
        let require_attested =
            require_attested_sandbox || policy.require_attested_sandbox.unwrap_or(false);
        Self {
            required_isolation_tier,
            require_attested_sandbox: Some(require_attested),
            ..Self::default()
        }
    }

    /// Merges `child` on top of `self` in strict narrowing order.
    pub fn merge_floor(&self, child: &Self) -> Result<Self, AppError> {
        let required_scope = match (self.required_scope, child.required_scope) {
            (Some(parent), Some(child_value)) if parent != child_value => {
                return Err(selector_conflict("required_scope"));
            }
            (Some(parent), _) => Some(parent),
            (None, child_value) => child_value,
        };

        let required_isolation_tier =
            match (self.required_isolation_tier, child.required_isolation_tier) {
                (Some(parent), Some(child_value)) => Some(parent.stricter(child_value)),
                (Some(parent), None) => Some(parent),
                (None, child_value) => child_value,
            };

        let require_attested_sandbox = match (
            self.require_attested_sandbox,
            child.require_attested_sandbox,
        ) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) | (_, Some(false)) => Some(false),
            _ => None,
        };

        let allowed_sandbox_runtimes = if self.allowed_sandbox_runtimes.is_empty() {
            child.allowed_sandbox_runtimes.clone()
        } else if child.allowed_sandbox_runtimes.is_empty() {
            self.allowed_sandbox_runtimes.clone()
        } else {
            let mut intersection = Vec::new();
            for runtime in &self.allowed_sandbox_runtimes {
                if child.allowed_sandbox_runtimes.contains(runtime)
                    && !intersection.contains(runtime)
                {
                    intersection.push(*runtime);
                }
            }
            if intersection.is_empty() {
                return Err(AppError::unprocessable(
                    "NODE_SELECTOR_EMPTY_INTERSECTION",
                    "allowed_sandbox_runtimes intersection is empty",
                ));
            }
            intersection
        };

        let agent_runtime_kind = match (self.agent_runtime_kind, child.agent_runtime_kind) {
            (Some(parent), Some(child_value)) if parent != child_value => {
                return Err(selector_conflict("agent_runtime_kind"));
            }
            (Some(parent), _) => Some(parent),
            (None, child_value) => child_value,
        };

        let mut required_labels = self.required_labels.clone();
        for (key, value) in &child.required_labels {
            if let Some(existing) = required_labels.get(key) {
                if existing != value {
                    return Err(selector_conflict("required_labels"));
                }
            } else {
                required_labels.insert(key.clone(), value.clone());
            }
        }

        let target_node_id = match (self.target_node_id, child.target_node_id) {
            (Some(parent), Some(child_value)) if parent != child_value => {
                return Err(selector_conflict("target_node_id"));
            }
            (Some(parent), _) => Some(parent),
            (None, child_value) => child_value,
        };

        let priority = child.priority.or(self.priority);

        Ok(Self {
            required_scope,
            required_isolation_tier,
            require_attested_sandbox,
            allowed_sandbox_runtimes,
            agent_runtime_kind,
            required_labels,
            target_node_id,
            priority,
        })
    }
}

/// Folds selector layers in the normative order:
/// `parent_organization -> organization -> project -> agent -> task`.
pub fn merge_effective_node_selector(layers: &[NodeSelector]) -> Result<NodeSelector, AppError> {
    let mut merged = NodeSelector::default();
    for layer in layers {
        merged = merged.merge_floor(layer)?;
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::IsolationTier;

    #[test]
    fn merges_five_layers_strictly() {
        let parent = NodeSelector {
            required_scope: Some(WorkerNodeScope::SharedOrganization),
            required_isolation_tier: Some(IsolationTier::UserspaceKernel),
            require_attested_sandbox: Some(false),
            allowed_sandbox_runtimes: vec![SandboxRuntime::Kata, SandboxRuntime::Gvisor],
            required_labels: BTreeMap::from([("region".to_string(), "eu".to_string())]),
            ..NodeSelector::default()
        };
        let organization = NodeSelector {
            require_attested_sandbox: Some(false),
            allowed_sandbox_runtimes: vec![SandboxRuntime::Kata],
            ..NodeSelector::default()
        };
        let project_policy_text = r#"{
            "isolation":{"required_isolation_tier":"microvm"},
            "require_attested_sandbox":true
        }"#;
        let policy: Result<SandboxPolicy, _> = serde_json::from_str(project_policy_text);
        assert!(policy.is_ok());
        let project = if let Ok(policy) = policy {
            NodeSelector::from_sandbox_policy(&policy, true)
        } else {
            NodeSelector::default()
        };
        let agent = NodeSelector {
            agent_runtime_kind: Some(AgentRuntimeKind::CodexCli),
            allowed_sandbox_runtimes: vec![SandboxRuntime::Kata],
            required_labels: BTreeMap::from([("gpu".to_string(), "no".to_string())]),
            ..NodeSelector::default()
        };
        let task = NodeSelector {
            required_scope: None,
            priority: Some(20),
            required_labels: BTreeMap::from([("gpu".to_string(), "no".to_string())]),
            ..NodeSelector::default()
        };

        let merged = merge_effective_node_selector(&[parent, organization, project, agent, task]);
        assert!(merged.is_ok());
        if let Ok(merged) = merged {
            assert_eq!(
                merged.required_scope,
                Some(WorkerNodeScope::SharedOrganization)
            );
            assert_eq!(merged.required_isolation_tier, Some(IsolationTier::Microvm));
            assert_eq!(merged.require_attested_sandbox, Some(true));
            assert_eq!(merged.allowed_sandbox_runtimes, vec![SandboxRuntime::Kata]);
            assert_eq!(merged.agent_runtime_kind, Some(AgentRuntimeKind::CodexCli));
            assert_eq!(
                merged.required_labels,
                BTreeMap::from([
                    ("region".to_string(), "eu".to_string()),
                    ("gpu".to_string(), "no".to_string()),
                ])
            );
            assert_eq!(merged.priority, Some(20));
        }
    }

    #[test]
    fn empty_runtime_intersection_returns_422() {
        let parent = NodeSelector {
            allowed_sandbox_runtimes: vec![SandboxRuntime::Kata],
            ..NodeSelector::default()
        };
        let child = NodeSelector {
            allowed_sandbox_runtimes: vec![SandboxRuntime::Gvisor],
            ..NodeSelector::default()
        };
        let merged = merge_effective_node_selector(&[parent, child]);
        assert!(merged.is_err());
        if let Err(error) = merged {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "NODE_SELECTOR_EMPTY_INTERSECTION");
        }
    }

    #[test]
    fn contradictory_constraints_return_422() {
        let label_parent = NodeSelector {
            required_labels: BTreeMap::from([("gpu".to_string(), "yes".to_string())]),
            ..NodeSelector::default()
        };
        let label_child = NodeSelector {
            required_labels: BTreeMap::from([("gpu".to_string(), "no".to_string())]),
            ..NodeSelector::default()
        };
        let conflict = merge_effective_node_selector(&[label_parent, label_child]);
        assert!(conflict.is_err());
        if let Err(error) = conflict {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        }

        let kind_parent = NodeSelector {
            agent_runtime_kind: Some(AgentRuntimeKind::ClaudeCodeCli),
            ..NodeSelector::default()
        };
        let kind_child = NodeSelector {
            agent_runtime_kind: Some(AgentRuntimeKind::CodexCli),
            ..NodeSelector::default()
        };
        let conflict = merge_effective_node_selector(&[kind_parent, kind_child]);
        assert!(conflict.is_err());
        if let Err(error) = conflict {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        }
    }

    #[test]
    fn attested_requirement_is_logical_or_and_never_reset() {
        let parent = NodeSelector {
            require_attested_sandbox: Some(true),
            ..NodeSelector::default()
        };
        let child = NodeSelector {
            require_attested_sandbox: Some(false),
            ..NodeSelector::default()
        };
        let merged = merge_effective_node_selector(&[parent, child]);
        assert!(merged.is_ok());
        if let Ok(merged) = merged {
            assert_eq!(merged.require_attested_sandbox, Some(true));
        }
    }

    #[test]
    fn parses_reference_effective_selector_and_rejects_unknown_fields() {
        let reference = r#"{
            "required_scope":"shared_organization",
            "required_isolation_tier":"microvm",
            "require_attested_sandbox":true,
            "allowed_sandbox_runtimes":["kata"],
            "agent_runtime_kind":"claude_code_cli",
            "required_labels":{},
            "target_node_id":null,
            "priority":20
        }"#;
        let parsed: Result<NodeSelector, _> = serde_json::from_str(reference);
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            assert_eq!(
                parsed.required_scope,
                Some(WorkerNodeScope::SharedOrganization)
            );
            assert_eq!(parsed.required_isolation_tier, Some(IsolationTier::Microvm));
            assert_eq!(parsed.allowed_sandbox_runtimes, vec![SandboxRuntime::Kata]);
            assert_eq!(
                parsed.agent_runtime_kind,
                Some(AgentRuntimeKind::ClaudeCodeCli)
            );
            assert_eq!(parsed.priority, Some(20));
        }
        let unknown: Result<NodeSelector, _> =
            serde_json::from_str(r#"{"required_isolation_tier":"host_direct"}"#);
        assert!(unknown.is_err());
        let extra: Result<NodeSelector, _> = serde_json::from_str(r#"{"surprise":true}"#);
        assert!(extra.is_err());
    }
}
