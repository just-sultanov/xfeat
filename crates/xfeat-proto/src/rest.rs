//! REST v1 DTOs, headers, pagination and explicit caps shared by server and
//! clients. Contract errors use the unified `xfeat_core::AppError` envelope.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use xfeat_core::{
    AgentId, AppError, ExecutionMode, NodeId, NodeSelector, OrganizationId, OrganizationMemberId,
    ProjectId, ReplayMode, RunId, RunStatus, SandboxPolicy, SandboxRuntime, TaskId, TaskStatus,
};

pub use xfeat_core::AppError as RestError;

pub const REST_API_PREFIX: &str = "/v1";
pub const WS_PATH: &str = "/v1/ws";

pub const IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";
pub const IDEMPOTENCY_REPLAYED_HEADER: &str = "Idempotency-Replayed";
pub const X_TX_ID_HEADER: &str = "X-Tx-Id";
pub const X_MIN_TX_ID_HEADER: &str = "X-Min-Tx-Id";
pub const X_STALE_READ_HEADER: &str = "X-Stale-Read";
pub const X_WATERMARK_TX_ID_HEADER: &str = "X-Watermark-Tx-Id";
pub const X_ALLOW_STALE_READ_HEADER: &str = "X-Allow-Stale-Read";
pub const CSRF_TOKEN_HEADER: &str = "X-CSRF-Token";

pub const DEFAULT_PAGE_SIZE: u16 = 50;
pub const MAX_PAGE_SIZE: u16 = 100;
pub const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

impl PageParameters {
    pub fn effective_limit(&self) -> Result<u16, AppError> {
        let limit = self.limit.unwrap_or(DEFAULT_PAGE_SIZE);
        if limit == 0 || limit > MAX_PAGE_SIZE {
            return Err(AppError::validation(format!(
                "limit must be between 1 and {MAX_PAGE_SIZE}"
            )));
        }
        Ok(limit)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTaskRequest {
    pub project_id: ProjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<TaskId>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_agent_id: Option<AgentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_selector: Option<NodeSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_on_agent_error: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDto {
    pub id: TaskId,
    pub organization_id: OrganizationId,
    pub project_id: ProjectId,
    pub parent_task_id: Option<TaskId>,
    pub title: String,
    pub description: String,
    pub status: TaskStatus,
    pub priority: i32,
    pub assigned_agent_id: Option<AgentId>,
    pub node_selector: NodeSelector,
    pub retry_on_agent_error: bool,
    pub created_by_organization_member_id: OrganizationMemberId,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRunRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_selector: Option<NodeSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<ExecutionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_of_run_id: Option<RunId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_mode: Option<ReplayMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDto {
    pub id: RunId,
    pub organization_id: OrganizationId,
    pub project_id: ProjectId,
    pub task_id: TaskId,
    pub agent_id: AgentId,
    pub triggered_by_organization_member_id: OrganizationMemberId,
    pub assigned_node_id: Option<NodeId>,
    pub selected_sandbox_runtime: Option<SandboxRuntime>,
    pub effective_node_selector: NodeSelector,
    pub execution_mode: ExecutionMode,
    pub replay_of_run_id: Option<RunId>,
    pub replay_mode: Option<ReplayMode>,
    pub source_erased: bool,
    pub status: RunStatus,
    pub fencing_token: u64,
    pub snapshot_system_time: Option<DateTime<Utc>>,
    pub snapshot_valid_time: Option<DateTime<Utc>>,
    pub context_manifest_id: Option<RunId>,
    pub pty_recording_s3_key: Option<String>,
    pub workspace_snapshot_s3_key: Option<String>,
    pub exit_code: Option<i32>,
    pub error_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicyResponse {
    pub project_id: ProjectId,
    pub sandbox_policy: SandboxPolicy,
    pub policy_sha256: String,
    pub require_attested_sandbox: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limits_are_explicitly_capped() {
        let parameters = PageParameters {
            cursor: None,
            limit: None,
        };
        assert_eq!(parameters.effective_limit(), Ok(DEFAULT_PAGE_SIZE));
        assert_eq!(
            PageParameters {
                cursor: None,
                limit: Some(MAX_PAGE_SIZE)
            }
            .effective_limit(),
            Ok(MAX_PAGE_SIZE)
        );
        assert!(
            PageParameters {
                cursor: None,
                limit: Some(MAX_PAGE_SIZE + 1)
            }
            .effective_limit()
            .is_err()
        );
        assert!(
            PageParameters {
                cursor: None,
                limit: Some(0)
            }
            .effective_limit()
            .is_err()
        );
    }

    #[test]
    fn request_dtos_reject_unknown_fields() {
        let network_selector = serde_json::json!({
            "codex_cli": true
        });
        let request = serde_json::json!({
            "project_id": "0193f1a0-2000-7000-8000-000000000001",
            "title": "demo",
            "unexpected": network_selector
        });
        let parsed: Result<CreateTaskRequest, _> = serde_json::from_value(request);
        assert!(parsed.is_err());
    }

    #[test]
    fn rest_wire_constants_match_contract() {
        assert_eq!(REST_API_PREFIX, "/v1");
        assert_eq!(WS_PATH, "/v1/ws");
        assert_eq!(IDEMPOTENCY_KEY_HEADER, "Idempotency-Key");
        assert_eq!(IDEMPOTENCY_REPLAYED_HEADER, "Idempotency-Replayed");
        assert_eq!(X_TX_ID_HEADER, "X-Tx-Id");
        assert_eq!(X_MIN_TX_ID_HEADER, "X-Min-Tx-Id");
        assert_eq!(X_STALE_READ_HEADER, "X-Stale-Read");
        assert_eq!(X_WATERMARK_TX_ID_HEADER, "X-Watermark-Tx-Id");
        assert_eq!(X_ALLOW_STALE_READ_HEADER, "X-Allow-Stale-Read");
        assert_eq!(CSRF_TOKEN_HEADER, "X-CSRF-Token");
        assert_eq!(MAX_REQUEST_BODY_BYTES, 1_048_576);
        assert_eq!(DEFAULT_PAGE_SIZE, 50);
        assert_eq!(MAX_PAGE_SIZE, 100);
    }

    #[test]
    fn error_dto_uses_unified_envelope() {
        let error = AppError::validation("bad request");
        let value = serde_json::to_value(&error);
        assert!(value.is_ok());
        if let Ok(value) = value {
            assert_eq!(value["error"]["code"], "VALIDATION_FAILED");
        }
    }
}
