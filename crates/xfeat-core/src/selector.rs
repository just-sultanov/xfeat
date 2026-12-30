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

fn merge_agreed<T: Copy + PartialEq>(
    field: &str,
    parent: Option<T>,
    child: Option<T>,
) -> Result<Option<T>, AppError> {
    match (parent, child) {
        (Some(parent_value), Some(child_value)) if parent_value != child_value => {
            Err(selector_conflict(field))
        }
        (Some(parent_value), _) => Ok(Some(parent_value)),
        (None, child_value) => Ok(child_value),
    }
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
        let required_scope =
            merge_agreed("required_scope", self.required_scope, child.required_scope)?;

        let required_isolation_tier =
            match (self.required_isolation_tier, child.required_isolation_tier) {
                (Some(parent), Some(child_value)) => Some(parent.stricter(child_value)),
                (Some(parent), None) => Some(parent),
                (None, child_value) => child_value,
            };

        let require_attested_sandbox = self
            .require_attested_sandbox
            .into_iter()
            .chain(child.require_attested_sandbox)
            .max();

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

        let agent_runtime_kind = merge_agreed(
            "agent_runtime_kind",
            self.agent_runtime_kind,
            child.agent_runtime_kind,
        )?;

        let mut required_labels = self.required_labels.clone();
        for (key, value) in &child.required_labels {
            if let Some(existing) = required_labels.get_mut(key) {
                if existing != value {
                    return Err(selector_conflict("required_labels"));
                }
            } else {
                required_labels.insert(key.clone(), value.clone());
            }
        }

        let target_node_id =
            merge_agreed("target_node_id", self.target_node_id, child.target_node_id)?;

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
    use uuid::Uuid;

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
        let Ok(policy) = policy else {
            panic!("project policy JSON should parse");
        };
        let project = NodeSelector::from_sandbox_policy(&policy, true);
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
        let Ok(merged) = merged else {
            panic!("compatible selector layers should merge");
        };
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
        let Err(error) = merged else {
            panic!("empty runtime intersection should be rejected");
        };
        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_EMPTY_INTERSECTION");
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
        let Err(error) = conflict else {
            panic!("conflicting required labels should be rejected");
        };
        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        assert_eq!(
            error.message(),
            "conflicting node selector constraint: required_labels"
        );

        let kind_parent = NodeSelector {
            agent_runtime_kind: Some(AgentRuntimeKind::ClaudeCodeCli),
            ..NodeSelector::default()
        };
        let kind_child = NodeSelector {
            agent_runtime_kind: Some(AgentRuntimeKind::CodexCli),
            ..NodeSelector::default()
        };
        let conflict = merge_effective_node_selector(&[kind_parent, kind_child]);
        let Err(error) = conflict else {
            panic!("conflicting agent runtime kinds should be rejected");
        };
        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        assert_eq!(
            error.message(),
            "conflicting node selector constraint: agent_runtime_kind"
        );

        let scope_parent = NodeSelector {
            required_scope: Some(WorkerNodeScope::SharedOrganization),
            ..NodeSelector::default()
        };
        let scope_child = NodeSelector {
            required_scope: Some(WorkerNodeScope::ProjectDedicated),
            ..NodeSelector::default()
        };
        let conflict = merge_effective_node_selector(&[scope_parent, scope_child]);
        let Err(error) = conflict else {
            panic!("conflicting required scopes should be rejected");
        };
        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        assert_eq!(
            error.message(),
            "conflicting node selector constraint: required_scope"
        );

        let parent_node =
            NodeId::from_uuid(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001));
        let Ok(parent_node) = parent_node else {
            panic!("parent target node id should be a valid UUIDv7");
        };
        let child_node =
            NodeId::from_uuid(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002));
        let Ok(child_node) = child_node else {
            panic!("child target node id should be a valid UUIDv7");
        };
        let node_parent = NodeSelector {
            target_node_id: Some(parent_node),
            ..NodeSelector::default()
        };
        let node_child = NodeSelector {
            target_node_id: Some(child_node),
            ..NodeSelector::default()
        };
        let conflict = merge_effective_node_selector(&[node_parent, node_child]);
        let Err(error) = conflict else {
            panic!("conflicting target node ids should be rejected");
        };
        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_CONFLICT");
        assert_eq!(
            error.message(),
            "conflicting node selector constraint: target_node_id"
        );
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
        let Ok(merged) = merged else {
            panic!("attested requirement merge should succeed");
        };
        assert_eq!(merged.require_attested_sandbox, Some(true));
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
        let Ok(parsed) = parsed else {
            panic!("reference selector JSON should parse");
        };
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
        let unknown: Result<NodeSelector, _> =
            serde_json::from_str(r#"{"required_isolation_tier":"host_direct"}"#);
        assert!(unknown.is_err());
        let extra: Result<NodeSelector, _> = serde_json::from_str(r#"{"surprise":true}"#);
        assert!(extra.is_err());
    }
}
