//! Block-0 control-plane prototype for the XF-8 pause/resume spike.
//!
//! These functions implement the XTDB/PostgreSQL ordering of
//! `PauseRunForHuman`, `ApprovalService.decide`, `ClaimRun` and
//! `PrepareRunContext` on the reference schema. Production ownership of these
//! transitions stays with `xfeat-server` (`XF-18`/`XF-23`); the spike keeps
//! them here beside the worker prototype so the full sequence is executable.

use std::fmt;

use serde_json::json;
use tokio_postgres::{Client, Row};
use uuid::Uuid;
use xfeat_xtdb::XtdbClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseOutcome {
    WaitingHuman,
    QueuedLostWakeup,
    Failed,
}

impl PauseOutcome {
    pub fn wire(self) -> &'static str {
        match self {
            Self::WaitingHuman => "waiting_human",
            Self::QueuedLostWakeup => "queued",
            Self::Failed => "failed",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "waiting_human" => Some(Self::WaitingHuman),
            "queued" => Some(Self::QueuedLostWakeup),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    pub fn queue_status(self) -> &'static str {
        match self {
            Self::WaitingHuman => "paused_waiting_human",
            Self::QueuedLostWakeup => "ready",
            Self::Failed => "completed",
        }
    }

    pub fn domain_event_type(self) -> &'static str {
        match self {
            Self::WaitingHuman => "run.paused",
            Self::QueuedLostWakeup => "run.resumed",
            Self::Failed => "run.failed",
        }
    }

    pub fn audit_action(self) -> &'static str {
        match self {
            Self::WaitingHuman => "run.pause",
            Self::QueuedLostWakeup => "run.resume_lost_wakeup",
            Self::Failed => "run.pause_failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotPointer {
    pub s3_key: String,
    pub sha256_hex: String,
    pub size_bytes: i64,
}

#[derive(Debug)]
pub enum ControlPlaneError {
    Xtdb { committed: bool, message: String },
    Pg(tokio_postgres::Error),
    NotFound(String),
    InvalidState(String),
}

impl ControlPlaneError {
    pub fn xtdb_committed(&self) -> bool {
        matches!(
            self,
            Self::Xtdb {
                committed: true,
                ..
            }
        )
    }
}

impl fmt::Display for ControlPlaneError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xtdb { committed, message } => write!(
                formatter,
                "XTDB transition failed (committed={committed}): {message}"
            ),
            Self::Pg(error) => write!(formatter, "PostgreSQL error: {error}"),
            Self::NotFound(reason) => write!(formatter, "not found: {reason}"),
            Self::InvalidState(reason) => write!(formatter, "invalid state: {reason}"),
        }
    }
}

impl std::error::Error for ControlPlaneError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pg(error) => Some(error),
            _ => None,
        }
    }
}

impl From<tokio_postgres::Error> for ControlPlaneError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Pg(error)
    }
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn uuid_literal(value: Uuid) -> String {
    format!("UUID '{value}'")
}

fn xtdb_error(committed: bool, error: impl fmt::Display) -> ControlPlaneError {
    ControlPlaneError::Xtdb {
        committed,
        message: error.to_string(),
    }
}

fn string_column(row: &Row, column: &str) -> Result<String, ControlPlaneError> {
    row.try_get::<_, String>(column)
        .map_err(|error| xtdb_error(false, format!("column {column}: {error}")))
}

fn i64_column(row: &Row, column: &str) -> Result<i64, ControlPlaneError> {
    row.try_get::<_, i64>(column)
        .map_err(|error| xtdb_error(false, format!("column {column}: {error}")))
}

async fn lookup_tx_id(
    xtdb: &XtdbClient,
    request_id: Uuid,
    committed_on_error: bool,
) -> Result<i64, ControlPlaneError> {
    let pattern = format!("%{request_id}%");
    let sql = format!(
        "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs WHERE CAST(user_metadata AS VARCHAR) LIKE {} ORDER BY _id ASC LIMIT 1",
        sql_literal(&pattern)
    );
    let rows = xtdb
        .query(&sql, &[])
        .await
        .map_err(|error| xtdb_error(committed_on_error, error))?;
    let row = rows
        .first()
        .ok_or_else(|| xtdb_error(committed_on_error, "correlated xt.txs row is missing"))?;
    row.try_get::<_, i64>("tx_id")
        .map_err(|error| xtdb_error(committed_on_error, format!("column tx_id: {error}")))
}

async fn commit_xtdb(
    xtdb: &XtdbClient,
    request_id: Uuid,
    batch_id: Uuid,
    body: &str,
) -> Result<i64, ControlPlaneError> {
    let sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{}', event_batch_id: '{}' }}); {} COMMIT;",
        request_id, batch_id, body
    );
    if let Err(error) = xtdb.batch_execute(&sql).await {
        return Err(xtdb_error(false, error));
    }
    lookup_tx_id(xtdb, request_id, true).await
}

pub struct PauseXtDbRequest {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub task_id: Uuid,
    pub transition_id: Uuid,
    pub fencing_token: i64,
    pub snapshot: SnapshotPointer,
    pub actor_organization_member_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseCommitted {
    pub outcome: PauseOutcome,
    pub new_fencing_token: i64,
    pub tx_id: Option<i64>,
    pub transition_id: Uuid,
    pub replay: bool,
}

/// `PauseRunForHuman`: one XTDB transaction with the journal lookup,
/// approvals lost-wakeup check, fencing bump, snapshot pointer and events.
pub async fn pause_run_for_human_xtdb(
    xtdb: &XtdbClient,
    request: &PauseXtDbRequest,
) -> Result<PauseCommitted, ControlPlaneError> {
    let journal_id = format!("{}:{}", request.run_id, request.transition_id);
    let journal_sql = format!(
        "SELECT CAST(response AS VARCHAR) AS response FROM run_transitions WHERE _id = {}",
        sql_literal(&journal_id)
    );
    let journal_rows = xtdb
        .query(&journal_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    if let Some(row) = journal_rows.first() {
        let text = string_column(row, "response")?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|error| xtdb_error(false, format!("invalid transition journal: {error}")))?;
        let outcome = value
            .get("outcome")
            .and_then(serde_json::Value::as_str)
            .and_then(PauseOutcome::from_wire)
            .ok_or_else(|| xtdb_error(false, "transition journal lacks a valid outcome"))?;
        let new_fencing_token = value
            .get("fencing_token")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| xtdb_error(false, "transition journal lacks fencing_token"))?;
        return Ok(PauseCommitted {
            outcome,
            new_fencing_token,
            tx_id: None,
            transition_id: request.transition_id,
            replay: true,
        });
    }

    let run_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token FROM runs WHERE _id = {}",
        uuid_literal(request.run_id)
    );
    let run_rows = xtdb
        .query(&run_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let run_row = run_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("runs {}", request.run_id)))?;
    let status = string_column(run_row, "status")?;
    let current_token = i64_column(run_row, "fencing_token")?;
    if status != "running" {
        return Err(ControlPlaneError::InvalidState(format!(
            "run status is {status}, expected running"
        )));
    }

    let approvals_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status FROM approvals WHERE run_id = {}",
        uuid_literal(request.run_id)
    );
    let approval_rows = xtdb
        .query(&approvals_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let mut has_pending = false;
    let mut has_rejected = false;
    for row in &approval_rows {
        let approval_status = string_column(row, "status")?;
        if approval_status == "pending" {
            has_pending = true;
        } else if approval_status == "rejected" {
            has_rejected = true;
        }
    }
    let outcome = if has_pending {
        PauseOutcome::WaitingHuman
    } else if has_rejected {
        PauseOutcome::Failed
    } else {
        PauseOutcome::QueuedLostWakeup
    };
    let new_token = current_token + 1;

    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    let response = json!({
        "status": outcome.wire(),
        "fencing_token": new_token,
        "outcome": outcome.wire(),
    })
    .to_string();
    let event_id = Uuid::now_v7();
    let audit_id = Uuid::now_v7();
    let payload = json!({
        "transition_id": request.transition_id.to_string(),
        "outcome": outcome.wire(),
        "workspace_snapshot_s3_key": request.snapshot.s3_key,
    })
    .to_string();

    let mut body = String::new();
    body.push_str(&format!(
        "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'running' AND fencing_token = {}::BIGINT), 'run fencing mismatch'; ",
        uuid_literal(request.run_id),
        request.fencing_token
    ));
    match outcome {
        PauseOutcome::WaitingHuman => body.push_str(&format!(
            "ASSERT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending'), 'lost wakeup: expected pending approval'; ",
            uuid_literal(request.run_id)
        )),
        PauseOutcome::QueuedLostWakeup => {
            body.push_str(&format!(
                "ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending'), 'lost wakeup: approval still pending'; ",
                uuid_literal(request.run_id)
            ));
            body.push_str(&format!(
                "ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'rejected'), 'pause cannot queue rejected approvals'; ",
                uuid_literal(request.run_id)
            ));
        }
        PauseOutcome::Failed => body.push_str(&format!(
            "ASSERT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'rejected'), 'expected rejected approval'; ",
            uuid_literal(request.run_id)
        )),
    }
    body.push_str(&format!(
        "UPDATE runs SET status = '{}', fencing_token = {}::BIGINT, workspace_snapshot_s3_key = {}, workspace_snapshot_sha256 = {}, workspace_snapshot_size_bytes = {}::BIGINT WHERE _id = {}; ",
        outcome.wire(),
        new_token,
        sql_literal(&request.snapshot.s3_key),
        sql_literal(&request.snapshot.sha256_hex),
        request.snapshot.size_bytes,
        uuid_literal(request.run_id)
    ));
    if outcome == PauseOutcome::Failed {
        body.push_str(&format!(
            "UPDATE tasks SET status = 'failed' WHERE _id = {}; ",
            uuid_literal(request.task_id)
        ));
        body.push_str(&format!(
            "UPDATE approvals SET status = 'expired' WHERE run_id = {} AND status = 'pending'; ",
            uuid_literal(request.run_id)
        ));
    }
    body.push_str(&format!(
        "INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: 'running', to_status: '{}', resulting_fencing_token: {}::BIGINT, response: {} }}; ",
        sql_literal(&journal_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.transition_id),
        outcome.wire(),
        new_token,
        sql_literal(&response)
    ));
    body.push_str(&format!(
        "INSERT INTO domain_events RECORDS {{ _id: {}, organization_id: {}, entity_type: 'run', entity_id: {}, event_type: '{}', actor_type: 'organization_member', actor_id: {}, payload: {}, event_batch_id: {} }}; ",
        uuid_literal(event_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        outcome.domain_event_type(),
        uuid_literal(request.actor_organization_member_id),
        sql_literal(&payload),
        uuid_literal(batch_id)
    ));
    body.push_str(&format!(
        "INSERT INTO audit_events RECORDS {{ _id: {}, organization_id: {}, actor_type: 'organization_member', actor_id: {}, action: '{}', resource_type: 'run', resource_id: {}, decision: 'allow', client_ip_hmac: 'hmac-sha256:xf8-spike', metadata: {} }};",
        uuid_literal(audit_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.actor_organization_member_id),
        outcome.audit_action(),
        uuid_literal(request.run_id),
        sql_literal(&payload)
    ));
    let tx_id = commit_xtdb(xtdb, request_id, batch_id, &body).await?;
    Ok(PauseCommitted {
        outcome,
        new_fencing_token: new_token,
        tx_id: Some(tx_id),
        transition_id: request.transition_id,
        replay: false,
    })
}

pub struct ApprovalDecisionRequest {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub approval_id: Uuid,
    pub actor_organization_member_id: Uuid,
    pub transition_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionCommitted {
    pub new_fencing_token: i64,
    pub tx_id: i64,
    pub transition_id: Uuid,
}

pub type ResumeCommitted = TransitionCommitted;

/// Approval approval decision: atomically approves the single pending approval
/// and moves `waiting_human -> queued`, then materializes the queue wakeup in
/// PostgreSQL with `resume_count + 1` and without incrementing `attempt`.
pub async fn decide_approval_approve(
    xtdb: &XtdbClient,
    pg: &Client,
    request: &ApprovalDecisionRequest,
) -> Result<ResumeCommitted, ControlPlaneError> {
    let run_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token FROM runs WHERE _id = {}",
        uuid_literal(request.run_id)
    );
    let run_rows = xtdb
        .query(&run_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let run_row = run_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("runs {}", request.run_id)))?;
    let status = string_column(run_row, "status")?;
    let current_token = i64_column(run_row, "fencing_token")?;
    if status != "waiting_human" {
        return Err(ControlPlaneError::InvalidState(format!(
            "run status is {status}, expected waiting_human"
        )));
    }
    let approval_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status FROM approvals WHERE _id = {} AND run_id = {}",
        uuid_literal(request.approval_id),
        uuid_literal(request.run_id)
    );
    let approval_rows = xtdb
        .query(&approval_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let approval_row = approval_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("approvals {}", request.approval_id)))?;
    if string_column(approval_row, "status")? != "pending" {
        return Err(ControlPlaneError::InvalidState(
            "approval is not pending".to_string(),
        ));
    }
    let pending_sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id FROM approvals WHERE run_id = {} AND status = 'pending'",
        uuid_literal(request.run_id)
    );
    let pending_rows = xtdb
        .query(&pending_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    if pending_rows.len() != 1 {
        return Err(ControlPlaneError::InvalidState(
            "spike expects exactly one pending approval for the run".to_string(),
        ));
    }

    let new_token = current_token + 1;
    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    let response = json!({
        "status": "queued",
        "fencing_token": new_token,
    })
    .to_string();
    let payload = json!({
        "transition_id": request.transition_id.to_string(),
        "approval_id": request.approval_id.to_string(),
        "resume_count_incremented": true,
    })
    .to_string();
    let journal_id = format!("{}:{}", request.run_id, request.transition_id);
    let approval_event_id = Uuid::now_v7();
    let run_event_id = Uuid::now_v7();
    let approval_audit_id = Uuid::now_v7();
    let run_audit_id = Uuid::now_v7();

    let body = format!(
        "ASSERT EXISTS (SELECT 1 FROM approvals WHERE _id = {} AND run_id = {} AND status = 'pending'), 'approval not pending'; \
         ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending' AND _id <> {}), 'other pending approvals remain'; \
         ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'waiting_human' AND fencing_token = {}::BIGINT), 'run fencing mismatch'; \
         UPDATE approvals SET status = 'approved', decided_by_organization_member_id = {} WHERE _id = {}; \
         UPDATE runs SET status = 'queued', fencing_token = {}::BIGINT WHERE _id = {}; \
         INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: 'waiting_human', to_status: 'queued', resulting_fencing_token: {}::BIGINT, response: {} }}; \
         INSERT INTO domain_events RECORDS {{ _id: {}, organization_id: {}, entity_type: 'approval', entity_id: {}, event_type: 'approval.approved', actor_type: 'organization_member', actor_id: {}, payload: {}, event_batch_id: {} }}, {{ _id: {}, organization_id: {}, entity_type: 'run', entity_id: {}, event_type: 'run.resumed', actor_type: 'organization_member', actor_id: {}, payload: {}, event_batch_id: {} }}; \
         INSERT INTO audit_events RECORDS {{ _id: {}, organization_id: {}, actor_type: 'organization_member', actor_id: {}, action: 'approval.decide', resource_type: 'approval', resource_id: {}, decision: 'allow', client_ip_hmac: 'hmac-sha256:xf8-spike', metadata: {} }}, {{ _id: {}, organization_id: {}, actor_type: 'organization_member', actor_id: {}, action: 'run.resume', resource_type: 'run', resource_id: {}, decision: 'allow', client_ip_hmac: 'hmac-sha256:xf8-spike', metadata: {} }};",
        uuid_literal(request.approval_id),
        uuid_literal(request.run_id),
        uuid_literal(request.run_id),
        uuid_literal(request.approval_id),
        uuid_literal(request.run_id),
        current_token,
        uuid_literal(request.actor_organization_member_id),
        uuid_literal(request.approval_id),
        new_token,
        uuid_literal(request.run_id),
        sql_literal(&journal_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.transition_id),
        new_token,
        sql_literal(&response),
        uuid_literal(approval_event_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.approval_id),
        uuid_literal(request.actor_organization_member_id),
        sql_literal(&payload),
        uuid_literal(batch_id),
        uuid_literal(run_event_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.actor_organization_member_id),
        sql_literal(&payload),
        uuid_literal(batch_id),
        uuid_literal(approval_audit_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.actor_organization_member_id),
        uuid_literal(request.approval_id),
        sql_literal(&payload),
        uuid_literal(run_audit_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.actor_organization_member_id),
        uuid_literal(request.run_id),
        sql_literal(&payload)
    );
    let tx_id = commit_xtdb(xtdb, request_id, batch_id, &body).await?;

    let pg_sql = "WITH updated AS (\
            UPDATE run_queue SET status = 'ready', fencing_token = $2, \
                queue_version_tx_id = GREATEST(queue_version_tx_id, $3), \
                resume_count = resume_count + 1, human_wait_expires_at = NULL \
            WHERE organization_id = $1 AND run_id = $4 AND fencing_token <= $2 \
            RETURNING run_id\
        ), removed AS (\
            DELETE FROM run_leases \
            WHERE organization_id = $1 AND run_id = $4 AND fencing_token <= $2 \
            RETURNING run_id\
        ) \
        SELECT (SELECT count(*) FROM updated)::BIGINT AS updated_rows, \
               (SELECT count(*) FROM removed)::BIGINT AS removed_rows";
    let row = pg
        .query_one(
            pg_sql,
            &[
                &request.organization_id,
                &new_token,
                &tx_id,
                &request.run_id,
            ],
        )
        .await?;
    let updated_rows: i64 = row.try_get("updated_rows")?;
    let _deleted_rows: i64 = row.try_get("removed_rows")?;
    if updated_rows != 1 {
        return Err(ControlPlaneError::InvalidState(
            "run_queue was not ready for resume after approval decision".to_string(),
        ));
    }
    Ok(ResumeCommitted {
        new_fencing_token: new_token,
        tx_id,
        transition_id: request.transition_id,
    })
}

pub struct ClaimRunRequest {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub node_id: Uuid,
    pub selected_sandbox_runtime: String,
    pub claim_id: Uuid,
    pub actor_organization_member_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedRun {
    pub previous_fencing_token: i64,
    pub fencing_token: i64,
    pub attempt: i32,
    pub tx_id: i64,
}

pub async fn claim_run(
    xtdb: &XtdbClient,
    pg: &Client,
    request: &ClaimRunRequest,
) -> Result<ClaimedRun, ControlPlaneError> {
    let phase1_sql = "WITH updated AS (\
            UPDATE run_queue SET status = 'claiming', claiming_node_id = $2, \
                claim_id = $3, claim_expires_at = now() + interval '15 seconds' \
            WHERE organization_id = $1 AND run_id = $4 AND status = 'ready' \
            RETURNING fencing_token, attempt\
        ) SELECT fencing_token, attempt FROM updated";
    let phase1_rows = pg
        .query(
            phase1_sql,
            &[
                &request.organization_id,
                &request.node_id,
                &request.claim_id,
                &request.run_id,
            ],
        )
        .await?;
    let phase1_row = phase1_rows.first().ok_or_else(|| {
        ControlPlaneError::InvalidState("run_queue has no ready run to claim".to_string())
    })?;
    let previous_token: i64 = phase1_row.try_get("fencing_token")?;
    let attempt: i32 = phase1_row.try_get("attempt")?;
    let new_token = previous_token + 1;

    let request_id = Uuid::now_v7();
    let batch_id = Uuid::now_v7();
    let event_id = Uuid::now_v7();
    let audit_id = Uuid::now_v7();
    let payload = json!({
        "node_id": request.node_id.to_string(),
        "selected_sandbox_runtime": request.selected_sandbox_runtime,
        "fencing_token": new_token,
    })
    .to_string();
    let body = format!(
        "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'queued' AND fencing_token = {}::BIGINT), 'claim fencing mismatch'; \
         UPDATE runs SET status = 'leased', assigned_node_id = {}, selected_sandbox_runtime = {}, fencing_token = {}::BIGINT WHERE _id = {}; \
         INSERT INTO domain_events RECORDS {{ _id: {}, organization_id: {}, entity_type: 'run', entity_id: {}, event_type: 'run.leased', actor_type: 'organization_member', actor_id: {}, payload: {}, event_batch_id: {} }}; \
         INSERT INTO audit_events RECORDS {{ _id: {}, organization_id: {}, actor_type: 'organization_member', actor_id: {}, action: 'run.lease', resource_type: 'run', resource_id: {}, decision: 'allow', client_ip_hmac: 'hmac-sha256:xf8-spike', metadata: {} }};",
        uuid_literal(request.run_id),
        previous_token,
        uuid_literal(request.node_id),
        sql_literal(&request.selected_sandbox_runtime),
        new_token,
        uuid_literal(request.run_id),
        uuid_literal(event_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.actor_organization_member_id),
        sql_literal(&payload),
        uuid_literal(batch_id),
        uuid_literal(audit_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.actor_organization_member_id),
        uuid_literal(request.run_id),
        sql_literal(&payload)
    );
    let tx_id = commit_xtdb(xtdb, request_id, batch_id, &body).await?;

    let phase3_sql = "WITH finalized AS (\
            UPDATE run_queue SET status = 'leased', fencing_token = $5, \
                queue_version_tx_id = GREATEST(queue_version_tx_id, $6), \
                claiming_node_id = NULL, claim_id = NULL, claim_expires_at = NULL \
            WHERE organization_id = $1 AND run_id = $4 AND status = 'claiming' \
              AND claim_id = $3 AND claim_expires_at > now() \
            RETURNING run_id, organization_id, fencing_token\
        ) \
        INSERT INTO run_leases (run_id, organization_id, node_id, selected_sandbox_runtime, \
            fencing_token, lease_expires_at, cancel_requested, heartbeat_at) \
        SELECT f.run_id, f.organization_id, $2, $7, f.fencing_token, \
            now() + interval '25 seconds', false, now() \
        FROM finalized f \
        ON CONFLICT (run_id) DO UPDATE SET \
            node_id = EXCLUDED.node_id, \
            selected_sandbox_runtime = EXCLUDED.selected_sandbox_runtime, \
            fencing_token = EXCLUDED.fencing_token, \
            lease_expires_at = EXCLUDED.lease_expires_at, \
            cancel_requested = false, \
            heartbeat_at = now() \
        RETURNING run_id, fencing_token";
    let phase3_rows = pg
        .query(
            phase3_sql,
            &[
                &request.organization_id,
                &request.node_id,
                &request.claim_id,
                &request.run_id,
                &new_token,
                &tx_id,
                &request.selected_sandbox_runtime,
            ],
        )
        .await?;
    if phase3_rows.is_empty() {
        return Err(ControlPlaneError::InvalidState(
            "claim phase 3 did not finalize run_queue and run_leases".to_string(),
        ));
    }
    Ok(ClaimedRun {
        previous_fencing_token: previous_token,
        fencing_token: new_token,
        attempt,
        tx_id,
    })
}

#[derive(Debug, Clone)]
pub struct RunContext {
    pub attempt: i32,
    pub resume_count: i32,
    pub manifest_assigned_node_id: Uuid,
    pub manifest_selected_sandbox_runtime: String,
    pub current_node_id: Uuid,
    pub current_sandbox_runtime: String,
    pub snapshot: Option<SnapshotPointer>,
    pub node_reassigned: bool,
    pub context_manifest_event_id: Option<Uuid>,
}

pub async fn prepare_run_context(
    xtdb: &XtdbClient,
    pg: &Client,
    organization_id: Uuid,
    run_id: Uuid,
    node_id: Uuid,
    fencing_token: i64,
) -> Result<RunContext, ControlPlaneError> {
    let run_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token, \
         CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
         CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
         CAST(context_manifest_id AS VARCHAR) AS context_manifest_id, \
         CAST(workspace_snapshot_s3_key AS VARCHAR) AS workspace_snapshot_s3_key, \
         CAST(workspace_snapshot_sha256 AS VARCHAR) AS workspace_snapshot_sha256, \
         CAST(workspace_snapshot_size_bytes AS BIGINT) AS workspace_snapshot_size_bytes \
         FROM runs WHERE _id = {}",
        uuid_literal(run_id)
    );
    let run_rows = xtdb
        .query(&run_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let run_row = run_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("runs {run_id}")))?;
    let status = string_column(run_row, "status")?;
    let token = i64_column(run_row, "fencing_token")?;
    if status != "leased" || token != fencing_token {
        return Err(ControlPlaneError::InvalidState(format!(
            "stale worker: status={status} token={token} expected leased/{fencing_token}"
        )));
    }
    let current_node_id = Uuid::parse_str(&string_column(run_row, "assigned_node_id")?)
        .map_err(|error| ControlPlaneError::InvalidState(format!("assigned node: {error}")))?;
    if current_node_id != node_id {
        return Err(ControlPlaneError::InvalidState(
            "run is leased by another node".to_string(),
        ));
    }
    let current_runtime = string_column(run_row, "selected_sandbox_runtime")?;
    let manifest_id_text = string_column(run_row, "context_manifest_id")?;
    let manifest_id = Uuid::parse_str(&manifest_id_text)
        .map_err(|error| ControlPlaneError::InvalidState(format!("manifest id: {error}")))?;

    let manifest_sql = format!(
        "SELECT CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
         CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime \
         FROM context_manifests WHERE _id = {}",
        uuid_literal(run_id)
    );
    let manifest_rows = xtdb
        .query(&manifest_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let manifest_row = manifest_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("context_manifests {run_id}")))?;
    let manifest_node = Uuid::parse_str(&string_column(manifest_row, "assigned_node_id")?)
        .map_err(|error| ControlPlaneError::InvalidState(format!("manifest node: {error}")))?;
    let manifest_runtime = string_column(manifest_row, "selected_sandbox_runtime")?;
    let node_reassigned = manifest_node != current_node_id || manifest_runtime != current_runtime;

    let mut event_id = None;
    if node_reassigned {
        let new_event_id = Uuid::now_v7();
        let audit_id = Uuid::now_v7();
        let request_id = Uuid::now_v7();
        let batch_id = Uuid::now_v7();
        let payload = json!({
            "from_node_id": manifest_node.to_string(),
            "to_node_id": current_node_id.to_string(),
            "from_sandbox_runtime": manifest_runtime,
            "to_sandbox_runtime": current_runtime,
        })
        .to_string();
        let body = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'leased' AND fencing_token = {}::BIGINT), 'prepare fencing mismatch'; \
             INSERT INTO context_manifest_events RECORDS {{ _id: {}, organization_id: {}, run_id: {}, context_manifest_id: {}, event_kind: 'run_node_reassigned', payload: {} }}; \
             INSERT INTO audit_events RECORDS {{ _id: {}, organization_id: {}, actor_type: 'organization_member', actor_id: {}, action: 'run.node_reassigned', resource_type: 'run', resource_id: {}, decision: 'allow', client_ip_hmac: 'hmac-sha256:xf8-spike', metadata: {} }};",
            uuid_literal(run_id),
            fencing_token,
            uuid_literal(new_event_id),
            uuid_literal(organization_id),
            uuid_literal(run_id),
            uuid_literal(manifest_id),
            sql_literal(&payload),
            uuid_literal(audit_id),
            uuid_literal(organization_id),
            uuid_literal(manifest_node),
            uuid_literal(run_id),
            sql_literal(&payload)
        );
        commit_xtdb(xtdb, request_id, batch_id, &body).await?;
        event_id = Some(new_event_id);
    }

    let queue_sql = "SELECT attempt, resume_count, fencing_token FROM run_queue \
        WHERE organization_id = $1 AND run_id = $2";
    let queue_row = pg
        .query_opt(queue_sql, &[&organization_id, &run_id])
        .await?
        .ok_or_else(|| ControlPlaneError::NotFound(format!("run_queue {run_id}")))?;
    let attempt: i32 = queue_row.try_get("attempt")?;
    let resume_count: i32 = queue_row.try_get("resume_count")?;
    let queue_token: i64 = queue_row.try_get("fencing_token")?;
    if queue_token != fencing_token {
        return Err(ControlPlaneError::InvalidState(format!(
            "run_queue fencing token {queue_token} does not match {fencing_token}"
        )));
    }

    let snapshot_key: Option<String> = run_row
        .try_get("workspace_snapshot_s3_key")
        .map_err(|error| xtdb_error(false, error))?;
    let snapshot = match snapshot_key {
        None => None,
        Some(s3_key) => {
            let sha256_hex: Option<String> = run_row
                .try_get("workspace_snapshot_sha256")
                .map_err(|error| xtdb_error(false, error))?;
            let size_bytes: Option<i64> = run_row
                .try_get("workspace_snapshot_size_bytes")
                .map_err(|error| xtdb_error(false, error))?;
            let sha256_hex = sha256_hex.ok_or_else(|| {
                ControlPlaneError::InvalidState("snapshot sha256 is missing".to_string())
            })?;
            let size_bytes = size_bytes.ok_or_else(|| {
                ControlPlaneError::InvalidState("snapshot size is missing".to_string())
            })?;
            Some(SnapshotPointer {
                s3_key,
                sha256_hex,
                size_bytes,
            })
        }
    };

    Ok(RunContext {
        attempt,
        resume_count,
        manifest_assigned_node_id: manifest_node,
        manifest_selected_sandbox_runtime: manifest_runtime,
        current_node_id,
        current_sandbox_runtime: current_runtime,
        snapshot,
        node_reassigned,
        context_manifest_event_id: event_id,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReleaseOutcome {
    pub updated_queue_rows: u64,
    pub deleted_lease_rows: u64,
}

pub async fn mark_snapshot_pinned(
    pg: &Client,
    organization_id: Uuid,
    s3_key: &str,
    entity_type: &str,
    entity_id: Uuid,
    retention_days: i64,
) -> Result<u64, ControlPlaneError> {
    let sql = "UPDATE s3_blob_references \
        SET state = 'pinned', pending_expires_at = NULL, \
            pinned_until = now() + ($5::BIGINT * interval '1 day') \
        WHERE organization_id = $1 AND s3_key = $2 AND entity_type = $3 \
          AND entity_id = $4 AND state = 'pending'";
    let rows = pg
        .execute(
            sql,
            &[
                &organization_id,
                &s3_key,
                &entity_type,
                &entity_id,
                &retention_days,
            ],
        )
        .await?;
    Ok(rows)
}

pub async fn release_lease_for_pause(
    pg: &Client,
    organization_id: Uuid,
    run_id: Uuid,
    outcome: PauseOutcome,
    new_fencing_token: i64,
    queue_tx_id: Option<i64>,
    human_wait_timeout_sec: f64,
) -> Result<LeaseReleaseOutcome, ControlPlaneError> {
    if !human_wait_timeout_sec.is_finite() || human_wait_timeout_sec < 0.0 {
        return Err(ControlPlaneError::InvalidState(
            "human_wait_timeout_sec must be finite and non-negative".to_string(),
        ));
    }
    let queue_status = outcome.queue_status();
    let resume_inc = i32::from(outcome == PauseOutcome::QueuedLostWakeup);
    let human_wait_expr = if outcome == PauseOutcome::WaitingHuman {
        format!("now() + make_interval(secs => {human_wait_timeout_sec})")
    } else {
        "NULL".to_string()
    };
    let queue_version_expr = match queue_tx_id {
        Some(tx_id) => format!("GREATEST(queue_version_tx_id, {tx_id}::BIGINT)"),
        None => "queue_version_tx_id".to_string(),
    };
    let sql = format!(
        "WITH updated AS (\
            UPDATE run_queue SET status = '{queue_status}', fencing_token = {new_fencing_token}::BIGINT, \
                queue_version_tx_id = {queue_version_expr}, resume_count = resume_count + {resume_inc}, \
                human_wait_expires_at = {human_wait_expr} \
            WHERE organization_id = '{organization_id}'::UUID AND run_id = '{run_id}'::UUID \
              AND fencing_token <= {new_fencing_token}::BIGINT \
            RETURNING run_id\
        ), removed AS (\
            DELETE FROM run_leases \
            WHERE organization_id = '{organization_id}'::UUID AND run_id = '{run_id}'::UUID \
              AND fencing_token <= {new_fencing_token}::BIGINT \
            RETURNING run_id\
        ) \
        SELECT (SELECT count(*) FROM updated)::BIGINT AS updated_rows, \
               (SELECT count(*) FROM removed)::BIGINT AS removed_rows"
    );
    let row = pg.query_one(&sql, &[]).await?;
    let updated_rows: i64 = row.try_get("updated_rows")?;
    let deleted_rows: i64 = row.try_get("removed_rows")?;
    Ok(LeaseReleaseOutcome {
        updated_queue_rows: u64::try_from(updated_rows).unwrap_or(0),
        deleted_lease_rows: u64::try_from(deleted_rows).unwrap_or(0),
    })
}

pub struct ProjectorPauseApplyRequest {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub entity_type: String,
    pub retention_days: i64,
    pub queue_tx_id: Option<i64>,
    pub human_wait_timeout_sec: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectorPauseResult {
    pub outcome: PauseOutcome,
    pub new_fencing_token: i64,
    pub pinned_rows: u64,
    pub lease_release: LeaseReleaseOutcome,
}

/// Projector fallback for a pause whose XTDB commit succeeded but whose
/// fast-path PostgreSQL pin/queue update failed: pin the snapshot from the
/// authoritative `runs` row and idempotently release the old lease.
pub async fn projector_apply_pause_fallback(
    xtdb: &XtdbClient,
    pg: &Client,
    request: &ProjectorPauseApplyRequest,
) -> Result<ProjectorPauseResult, ControlPlaneError> {
    let run_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token, \
         CAST(workspace_snapshot_s3_key AS VARCHAR) AS workspace_snapshot_s3_key \
         FROM runs WHERE _id = {}",
        uuid_literal(request.run_id)
    );
    let run_rows = xtdb
        .query(&run_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let run_row = run_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("runs {}", request.run_id)))?;
    let status = string_column(run_row, "status")?;
    let outcome = match status.as_str() {
        "waiting_human" => PauseOutcome::WaitingHuman,
        "queued" => PauseOutcome::QueuedLostWakeup,
        "failed" => PauseOutcome::Failed,
        _ => {
            return Err(ControlPlaneError::InvalidState(format!(
                "run status {status} is not a paused outcome"
            )));
        }
    };
    let new_token = i64_column(run_row, "fencing_token")?;
    let s3_key = string_column(run_row, "workspace_snapshot_s3_key")?;
    let pinned_rows = mark_snapshot_pinned(
        pg,
        request.organization_id,
        &s3_key,
        &request.entity_type,
        request.run_id,
        request.retention_days,
    )
    .await?;
    if pinned_rows == 0 {
        let sql = "SELECT state FROM s3_blob_references \
            WHERE organization_id = $1 AND s3_key = $2 AND entity_type = $3 AND entity_id = $4";
        let row = pg
            .query_opt(
                sql,
                &[
                    &request.organization_id,
                    &s3_key,
                    &request.entity_type,
                    &request.run_id,
                ],
            )
            .await?
            .ok_or_else(|| {
                ControlPlaneError::NotFound("pause snapshot reference is missing".to_string())
            })?;
        let state: String = row.try_get("state")?;
        if state != "pinned" {
            return Err(ControlPlaneError::InvalidState(format!(
                "pause snapshot reference state is {state}"
            )));
        }
    }
    let lease_release = release_lease_for_pause(
        pg,
        request.organization_id,
        request.run_id,
        outcome,
        new_token,
        request.queue_tx_id,
        request.human_wait_timeout_sec,
    )
    .await?;
    Ok(ProjectorPauseResult {
        outcome,
        new_fencing_token: new_token,
        pinned_rows,
        lease_release,
    })
}

/// Verifies both independent fencing conditions from revision 7: the XTDB
/// `runs.fencing_token` is authoritative and an active PG `run_leases` row for
/// this node/run exists.
pub async fn verify_active_worker_lease(
    xtdb: &XtdbClient,
    pg: &Client,
    organization_id: Uuid,
    run_id: Uuid,
    node_id: Uuid,
    fencing_token: i64,
) -> Result<(), ControlPlaneError> {
    let run_sql = format!(
        "SELECT CAST(fencing_token AS BIGINT) AS fencing_token FROM runs WHERE _id = {}",
        uuid_literal(run_id)
    );
    let run_rows = xtdb
        .query(&run_sql, &[])
        .await
        .map_err(|error| xtdb_error(false, error))?;
    let run_row = run_rows
        .first()
        .ok_or_else(|| ControlPlaneError::NotFound(format!("runs {run_id}")))?;
    let xtdb_token = i64_column(run_row, "fencing_token")?;
    if xtdb_token != fencing_token {
        return Err(ControlPlaneError::InvalidState(format!(
            "stale fencing token {fencing_token}, authoritative token is {xtdb_token}"
        )));
    }
    let sql = "SELECT 1 AS active FROM run_leases \
        WHERE organization_id = $1 AND run_id = $2 AND node_id = $3 \
          AND fencing_token = $4 AND lease_expires_at > now()";
    let rows = pg
        .query(sql, &[&organization_id, &run_id, &node_id, &fencing_token])
        .await?;
    if rows.is_empty() {
        return Err(ControlPlaneError::InvalidState(
            "no active run_leases row for this node and fencing token".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xfeat_xtdb::XtdbError;

    #[tokio::test]
    async fn worker_xtdb_client_rejects_cross_database_and_attach_statements()
    -> Result<(), XtdbError> {
        let mut config = tokio_postgres::Config::new();
        config.host("127.0.0.1").port(1).user("xtdb");
        let database = "organization_0193f1a0_0000_7000_8000_000000000001";
        let xtdb = XtdbClient::new(config, database, 1)?;

        for sql in [
            "SELECT * FROM organization_0193f1a0_0000_7000_8000_000000000002.runs",
            "SELECT * FROM xtdb.txs",
        ] {
            let result = xtdb.query(sql, &[]).await;
            assert!(
                matches!(result, Err(XtdbError::SqlValidation { .. })),
                "expected validation rejection for: {sql}"
            );
        }

        for sql in [
            "ATTACH DATABASE organization_0193f1a0_0000_7000_8000_000000000002",
            "DETACH DATABASE organization_0193f1a0_0000_7000_8000_000000000001",
        ] {
            let result = xtdb.batch_execute(sql).await;
            assert!(
                matches!(result, Err(XtdbError::SqlValidation { .. })),
                "expected validation rejection for: {sql}"
            );
        }

        let result = xtdb
            .query(
                "SELECT CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token FROM runs WHERE _id = UUID '0193f1a0-0000-7000-8000-000000000001'",
                &[],
            )
            .await;
        assert!(
            !matches!(result, Err(XtdbError::SqlValidation { .. })),
            "control-plane SQL must pass validation"
        );
        Ok(())
    }
}
