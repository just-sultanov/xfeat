//! Base `ApprovalService` REST surface: listing trusted approvals and making
//! an approval decision with lost-wakeup resume / mandatory rejection handling.

use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use xfeat_core::{OrganizationId, RunStatus};
use xfeat_pg::TenantPrincipal;

use super::{
    RecordTable, audit_ip_hmac, find_record_organization_in_table, idempotency_key_header,
    idempotency_ttl_chrono, json_response, load_context_snapshot, map_xtdb_error, parse_json_body,
    parse_optional_i64_text, parse_optional_uuid_text, parse_uuid_text, row_i64, row_opt_text,
    row_text, sql_literal, uuid_literal, xtdb_client_for,
};
use crate::auth::AuthError;
use crate::auth_context::{OrganizationRole, ProjectRole};
use crate::iam::IamService;
use crate::idempotency::{
    IdempotentDomainOutcome, build_domain_idempotency_request, execute_domain_idempotent,
    validate_idempotency_key,
};

const APPROVAL_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(project_id AS VARCHAR) AS project_id, \
    CAST(target_project_id AS VARCHAR) AS target_project_id, \
    CAST(run_id AS VARCHAR) AS run_id, \
    CAST(approval_kind AS VARCHAR) AS approval_kind, \
    CAST(target_resource_type AS VARCHAR) AS target_resource_type, \
    CAST(target_resource_id AS VARCHAR) AS target_resource_id, \
    CAST(owner_team_id AS VARCHAR) AS owner_team_id, \
    CAST(escalated_to_team_id AS VARCHAR) AS escalated_to_team_id, \
    CAST(escalation_level AS VARCHAR) AS escalation_level, \
    CAST(context_sha256 AS VARCHAR) AS context_sha256, \
    CAST(status AS VARCHAR) AS status, \
    CAST(created_at AS VARCHAR) AS created_at, \
    CAST(escalated_at AS VARCHAR) AS escalated_at, \
    CAST(decided_by_organization_member_id AS VARCHAR) AS decided_by_organization_member_id, \
    CAST(expires_at AS VARCHAR) AS expires_at";

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub project_id: Uuid,
    pub target_project_id: Uuid,
    pub run_id: Uuid,
    pub approval_kind: String,
    pub target_resource_type: String,
    pub target_resource_id: Option<Uuid>,
    pub owner_team_id: Uuid,
    pub escalated_to_team_id: Option<Uuid>,
    pub escalation_level: i64,
    pub context_sha256: String,
    pub status: String,
    pub created_at: Option<String>,
    pub escalated_at: Option<String>,
    pub decided_by_organization_member_id: Option<Uuid>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApprovalListResponse {
    pub items: Vec<ApprovalView>,
}

fn approval_from_row(row: &tokio_postgres::Row) -> Result<ApprovalView, AuthError> {
    Ok(ApprovalView {
        id: parse_uuid_text(&row_text(row, "id")?, "approval id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        project_id: parse_uuid_text(&row_text(row, "project_id")?, "project_id")?,
        target_project_id: parse_uuid_text(
            &row_text(row, "target_project_id")?,
            "target_project_id",
        )?,
        run_id: parse_uuid_text(&row_text(row, "run_id")?, "run_id")?,
        approval_kind: row_text(row, "approval_kind")?,
        target_resource_type: row_text(row, "target_resource_type")?,
        target_resource_id: parse_optional_uuid_text(
            row_opt_text(row, "target_resource_id")?,
            "target_resource_id",
        )?,
        owner_team_id: parse_uuid_text(&row_text(row, "owner_team_id")?, "owner_team_id")?,
        escalated_to_team_id: parse_optional_uuid_text(
            row_opt_text(row, "escalated_to_team_id")?,
            "escalated_to_team_id",
        )?,
        escalation_level: parse_optional_i64_text(
            row_opt_text(row, "escalation_level")?,
            "escalation_level",
        )?
        .unwrap_or(0),
        context_sha256: row_opt_text(row, "context_sha256")?.unwrap_or_default(),
        status: row_text(row, "status")?,
        created_at: row_opt_text(row, "created_at")?,
        escalated_at: row_opt_text(row, "escalated_at")?,
        decided_by_organization_member_id: parse_optional_uuid_text(
            row_opt_text(row, "decided_by_organization_member_id")?,
            "decided_by_organization_member_id",
        )?,
        expires_at: row_opt_text(row, "expires_at")?,
    })
}

async fn fetch_approval(
    client: &xfeat_xtdb::XtdbClient,
    approval_id: Uuid,
) -> Result<Option<ApprovalView>, AuthError> {
    let sql = format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&approval_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    rows.first().map(approval_from_row).transpose()
}

async fn has_team_lead_role(
    service: &IamService,
    user_id: xfeat_core::UserId,
    organization_id: OrganizationId,
    team_id: Uuid,
) -> Result<bool, AuthError> {
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            &service.signer,
        )
        .await?;
    let is_lead: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM team_memberships \
         WHERE organization_id = $1 AND team_id = $2 AND user_id = $3 AND team_role = 'team_lead')",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .bind(user_id.as_uuid())
    .fetch_one(tx.connection())
    .await?;
    tx.rollback().await?;
    Ok(is_lead)
}

fn approver_final_escalation(ctx: &crate::auth_context::AuthContext) -> bool {
    matches!(
        ctx.organization_role,
        OrganizationRole::OrganizationOwner | OrganizationRole::OrganizationAdmin
    )
}

fn can_approve_target_project(ctx: &crate::auth_context::AuthContext, project_id: Uuid) -> bool {
    if matches!(
        ctx.organization_role,
        OrganizationRole::OrganizationOwner | OrganizationRole::OrganizationAdmin
    ) {
        return true;
    }
    matches!(
        ctx.project_role(project_id),
        Some(ProjectRole::ProjectMember | ProjectRole::ProjectAdmin)
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct ApprovalsQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    run_id: Option<Uuid>,
    #[serde(default)]
    limit: Option<u32>,
}

pub async fn list_approvals(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<ApprovalsQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let limit = query.limit.unwrap_or(100).clamp(1, 200);
    let organizations: Vec<OrganizationId> = if let Some(uuid) = query.organization_id {
        vec![super::parse_organization_uuid(uuid)?]
    } else {
        crate::auth_context::list_user_organizations(
            &service.pools,
            &service.signer,
            identity.user_id,
        )
        .await?
        .into_iter()
        .map(|entry| entry.organization_id)
        .collect()
    };
    let mut items = Vec::new();
    for organization_id in organizations {
        let Ok(ctx) = load_context_snapshot(&service, identity.user_id, organization_id).await
        else {
            continue;
        };
        if ctx.organization_role == OrganizationRole::OrganizationAuditor {
            continue;
        }
        let Ok(client) = xtdb_client_for(&service, organization_id.as_uuid()).await else {
            continue;
        };
        let mut sql = format!(
            "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE organization_id = {}",
            uuid_literal(organization_id.as_uuid())
        );
        if let Some(status) = query.status.as_deref() {
            sql.push_str(&format!(" AND status = {}", sql_literal(status)));
        }
        if let Some(run_id) = query.run_id {
            sql.push_str(&format!(" AND run_id = {}", uuid_literal(run_id)));
        }
        sql.push_str(&format!(
            " ORDER BY _system_from DESC, _id DESC LIMIT {limit}"
        ));
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            let approval = approval_from_row(&row)?;
            if !can_approve_target_project(&ctx, approval.target_project_id) {
                continue;
            }
            let approver_team = approval
                .escalated_to_team_id
                .unwrap_or(approval.owner_team_id);
            let is_lead =
                has_team_lead_role(&service, identity.user_id, organization_id, approver_team)
                    .await?;
            let final_level =
                approval.escalated_to_team_id.is_none() && approval.escalation_level > 0;
            let allowed = is_lead || (final_level && approver_final_escalation(&ctx));
            if allowed && items.len() < usize::try_from(limit).unwrap_or(200) {
                items.push(approval);
            }
        }
    }
    Ok((StatusCode::OK, Json(ApprovalListResponse { items })).into_response())
}

#[derive(Debug, Deserialize)]
pub struct DecideApprovalRequest {
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Approve,
    Reject,
}

fn parse_decision(value: &str) -> Result<Decision, AuthError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "approve" | "approved" | "allow" => Ok(Decision::Approve),
        "reject" | "rejected" | "deny" => Ok(Decision::Reject),
        _ => Err(AuthError::validation("decision must be approve or reject")),
    }
}

fn parse_timestamp_optional(value: Option<&str>) -> Option<DateTime<Utc>> {
    let value = value?.trim();
    let normalized = value.strip_suffix("[UTC]").unwrap_or(value);
    DateTime::parse_from_rfc3339(normalized)
        .map(|parsed| parsed.with_timezone(&Utc))
        .or_else(|_| {
            DateTime::parse_from_rfc3339(&normalized.replace(' ', "T"))
                .map(|parsed| parsed.with_timezone(&Utc))
        })
        .ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueFollowUp {
    Resume,
    Failure,
}

impl QueueFollowUp {
    fn update_sql(self) -> &'static str {
        match self {
            Self::Resume => {
                "UPDATE run_queue SET status = 'ready', fencing_token = $2, \
                 queue_version_tx_id = GREATEST(queue_version_tx_id, $3), \
                 resume_count = resume_count + 1, human_wait_expires_at = NULL, \
                 claiming_node_id = NULL, claim_id = NULL, claim_expires_at = NULL \
                 WHERE organization_id = $1 AND run_id = $4 AND fencing_token <= $2"
            }
            Self::Failure => {
                "UPDATE run_queue SET status = 'completed', fencing_token = $2, \
                 queue_version_tx_id = GREATEST(queue_version_tx_id, $3), \
                 human_wait_expires_at = NULL, claiming_node_id = NULL, claim_id = NULL, \
                 claim_expires_at = NULL \
                 WHERE organization_id = $1 AND run_id = $4 AND fencing_token <= $2"
            }
        }
    }
}

async fn update_run_queue_after_decision(
    service: &IamService,
    user_id: xfeat_core::UserId,
    organization_id: OrganizationId,
    run_id: Uuid,
    new_fencing_token: i64,
    xtdb_tx_id: i64,
    follow_up: QueueFollowUp,
) {
    let Ok(mut tx) = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            &service.signer,
        )
        .await
    else {
        // Best-effort queue maintenance: the approval decision is already
        // committed, so a failed tenant transaction start is intentionally
        // swallowed.
        return;
    };
    let update = sqlx::query(follow_up.update_sql())
        .bind(organization_id.as_uuid())
        .bind(new_fencing_token)
        .bind(xtdb_tx_id)
        .bind(run_id)
        .execute(&mut *tx)
        .await;
    // Intentionally swallow update failure: the approval decision is durable
    // and queue maintenance remains best effort.
    if update.is_ok() {
        // Intentionally ignore lease cleanup and commit errors: the approval
        // decision is durable and queue maintenance remains best effort.
        let _ = sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
            .bind(organization_id.as_uuid())
            .bind(run_id)
            .execute(&mut *tx)
            .await;
        let _ = tx.commit().await;
    }
}

enum ApprovalMutationOutcome {
    Committed {
        tx_id: i64,
    },
    Replayed {
        status: u16,
        body: serde_json::Value,
    },
}

struct ApprovalDecisionMutation<'a> {
    service: &'a IamService,
    client: &'a xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
    actor_member_id: Uuid,
    approval_id: Uuid,
    idempotency_key: Option<&'a str>,
    request_body: &'a [u8],
    response_body: &'a serde_json::Value,
    conflict_code: &'a str,
    conflict_message: &'a str,
    domain_sql: String,
    domain_events: Vec<xfeat_xtdb::DomainEventInput>,
    audit_events: Vec<xfeat_xtdb::AuditEventInput>,
}

async fn execute_approval_mutation(
    mutation: ApprovalDecisionMutation<'_>,
) -> Result<ApprovalMutationOutcome, AuthError> {
    if let Some(key) = mutation.idempotency_key {
        let expires_at = Utc::now() + idempotency_ttl_chrono(mutation.service)?;
        let path = format!("/v1/approvals/{}/decide", mutation.approval_id);
        let request = build_domain_idempotency_request(
            format!("member:{}", mutation.actor_member_id),
            "POST",
            path,
            key,
            mutation.request_body,
            "approval",
            mutation.approval_id,
            200,
            mutation.response_body.to_string(),
            expires_at,
        );
        let outcome = match execute_domain_idempotent(
            mutation.client,
            mutation.organization_id,
            &request,
            &mutation.domain_sql,
            &mutation.domain_events,
            &mutation.audit_events,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(xfeat_xtdb::XtdbError::AssertConflict(_)) => {
                return Err(AuthError::conflict(
                    mutation.conflict_code,
                    mutation.conflict_message,
                ));
            }
            Err(error) => return Err(map_xtdb_error(error)),
        };
        return match outcome {
            IdempotentDomainOutcome::Committed { tx_id, .. } => {
                Ok(ApprovalMutationOutcome::Committed { tx_id })
            }
            IdempotentDomainOutcome::Replayed {
                status,
                response_body,
            } => {
                let body: serde_json::Value =
                    serde_json::from_str(&response_body).unwrap_or(serde_json::Value::Null);
                Ok(ApprovalMutationOutcome::Replayed { status, body })
            }
            IdempotentDomainOutcome::Conflict409 => Err(AuthError::conflict(
                "IDEMPOTENCY_KEY_MISMATCH",
                "Idempotency-Key was reused with a different request body",
            )),
        };
    }
    match xfeat_xtdb::execute_domain_operation(
        mutation.client,
        mutation.organization_id,
        &mutation.domain_sql,
        &mutation.domain_events,
        &mutation.audit_events,
    )
    .await
    {
        Ok(tx_id) => Ok(ApprovalMutationOutcome::Committed { tx_id }),
        Err(xfeat_xtdb::XtdbError::AssertConflict(_)) => Err(AuthError::conflict(
            mutation.conflict_code,
            mutation.conflict_message,
        )),
        Err(error) => Err(map_xtdb_error(error)),
    }
}

async fn fetch_other_pending_approval_ids(
    client: &xfeat_xtdb::XtdbClient,
    run_id: Uuid,
    approval_id: Uuid,
) -> Result<Vec<String>, AuthError> {
    let sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id FROM approvals \
         WHERE run_id = {} AND status = 'pending' AND _id <> {}",
        uuid_literal(run_id),
        uuid_literal(approval_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    let mut approval_ids = Vec::with_capacity(rows.len());
    for row in &rows {
        approval_ids.push(row_text(row, "id")?);
    }
    Ok(approval_ids)
}

enum ApprovalQueueFollowUp {
    Resume { run_id: Uuid, fencing_token: i64 },
    Failure { run_id: Uuid, fencing_token: i64 },
}

async fn finish_approval_mutation(
    service: &IamService,
    user_id: xfeat_core::UserId,
    organization_id: OrganizationId,
    outcome: ApprovalMutationOutcome,
    response_body: serde_json::Value,
    follow_up: Option<ApprovalQueueFollowUp>,
) -> Result<Response, AuthError> {
    match outcome {
        ApprovalMutationOutcome::Committed { tx_id } => {
            if let Some(follow_up) = follow_up {
                let (run_id, fencing_token, queue_follow_up) = match follow_up {
                    ApprovalQueueFollowUp::Resume {
                        run_id,
                        fencing_token,
                    } => (run_id, fencing_token, QueueFollowUp::Resume),
                    ApprovalQueueFollowUp::Failure {
                        run_id,
                        fencing_token,
                    } => (run_id, fencing_token, QueueFollowUp::Failure),
                };
                update_run_queue_after_decision(
                    service,
                    user_id,
                    organization_id,
                    run_id,
                    fencing_token,
                    tx_id,
                    queue_follow_up,
                )
                .await;
            }
            Ok(json_response(200, response_body, false, Some(tx_id)))
        }
        ApprovalMutationOutcome::Replayed { status, body } => {
            Ok(json_response(status, body, true, None))
        }
    }
}

pub async fn decide_approval(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(approval_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: DecideApprovalRequest = parse_json_body(&body)?;
    let decision = parse_decision(&request.decision)?;
    let Some((organization_id, client)) = find_record_organization_in_table(
        &service,
        identity.user_id,
        RecordTable::Approvals,
        approval_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("approval not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_not_auditor()?;
    let idempotency_key = idempotency_key_header(&headers)?;
    if let Some(key) = idempotency_key.as_deref() {
        validate_idempotency_key(key)?;
    }
    let Some(approval) = fetch_approval(&client, approval_id).await? else {
        return Err(AuthError::not_found("approval not found"));
    };
    // A completed decision leaves the row non-pending; a matching
    // Idempotency-Key must still reach `idempotency_records` so the stored
    // response can be replayed instead of returning APPROVAL_NOT_PENDING.
    if approval.status != "pending" && idempotency_key.is_none() {
        return Err(AuthError::conflict(
            "APPROVAL_NOT_PENDING",
            format!("approval is already {}", approval.status),
        ));
    }
    if approval.status == "pending"
        && let Some(expires_at) = parse_timestamp_optional(approval.expires_at.as_deref())
        && expires_at <= Utc::now()
    {
        return Err(AuthError::conflict(
            "APPROVAL_EXPIRED",
            "approval has expired",
        ));
    }
    let run_sql = format!(
        "SELECT CAST(status AS VARCHAR) AS status, \
         CAST(fencing_token AS BIGINT) AS fencing_token, \
         CAST(task_id AS VARCHAR) AS task_id, \
         CAST(triggered_by_organization_member_id AS VARCHAR) AS triggered_by_organization_member_id \
         FROM runs WHERE _id = {}",
        uuid_literal(approval.run_id)
    );
    let run_rows = client.query(&run_sql, &[]).await.map_err(map_xtdb_error)?;
    let Some(run_row) = run_rows.first() else {
        return Err(AuthError::not_found("run not found"));
    };
    let run_status = row_text(run_row, "status")?;
    let run_token = row_i64(run_row, "fencing_token")?;
    let task_id = parse_uuid_text(&row_text(run_row, "task_id")?, "task_id")?;
    let triggered_by = parse_uuid_text(
        &row_text(run_row, "triggered_by_organization_member_id")?,
        "triggered_by_organization_member_id",
    )?;
    if !ctx.allow_self_approval && triggered_by == ctx.organization_member_id.as_uuid() {
        return Err(AuthError::forbidden(
            "SELF_APPROVAL_FORBIDDEN",
            "the run triggerer cannot decide their own approval",
        ));
    }
    let approver_team = approval
        .escalated_to_team_id
        .unwrap_or(approval.owner_team_id);
    let is_lead =
        has_team_lead_role(&service, identity.user_id, organization_id, approver_team).await?;
    let final_level = approval.escalated_to_team_id.is_none() && approval.escalation_level > 0;
    if !(is_lead || (final_level && approver_final_escalation(&ctx))) {
        return Err(AuthError::forbidden(
            "APPROVAL_TEAM_LEAD_REQUIRED",
            "team_lead role for the owning team (or the final escalation level) is required",
        ));
    }
    if !can_approve_target_project(&ctx, approval.target_project_id) {
        return Err(AuthError::forbidden(
            "APPROVAL_PROJECT_ACCESS_DENIED",
            "explicit RBAC access to the target project is required",
        ));
    }

    let actor_member_id = ctx.organization_member_id.as_uuid();
    let client_ip = audit_ip_hmac(&service, &peer);
    let approval_payload = json!({
        "approval_id": approval_id,
        "run_id": approval.run_id,
        "decision": if decision == Decision::Approve { "approved" } else { "rejected" },
        "decided_by_organization_member_id": actor_member_id,
        "reason": request.reason,
        "comment": request.comment,
    })
    .to_string();

    let mut updated_approval = approval.clone();
    updated_approval.status = match decision {
        Decision::Approve => "approved",
        Decision::Reject => "rejected",
    }
    .to_string();
    updated_approval.decided_by_organization_member_id = Some(actor_member_id);
    let response_body = serde_json::to_value(&updated_approval)?;

    match decision {
        Decision::Approve => {
            let other_pending = if run_status == RunStatus::WaitingHuman.as_str() {
                fetch_other_pending_approval_ids(&client, approval.run_id, approval_id).await?
            } else {
                Vec::new()
            };
            let resume_after_approve =
                run_status == RunStatus::WaitingHuman.as_str() && other_pending.is_empty();

            let mut events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
                "approval",
                approval_id,
                "approval.approved",
                actor_member_id,
                approval_payload.clone(),
            )];
            let mut audits = vec![xfeat_xtdb::AuditEventInput::allow(
                actor_member_id,
                "approval.decide",
                "approval",
                approval_id,
                client_ip.clone(),
                approval_payload.clone(),
            )];
            let mut new_token = None;
            let domain_sql = if resume_after_approve {
                let token = run_token
                    .checked_add(1)
                    .ok_or_else(|| AuthError::internal("fencing_token overflow"))?;
                new_token = Some(token);
                let transition_id = Uuid::now_v7();
                let transition_response = json!({
                    "status": "queued",
                    "fencing_token": token,
                    "approval_id": approval_id,
                })
                .to_string();
                let journal_id = format!("{}:{transition_id}", approval.run_id);
                let resume_payload = json!({
                    "transition_id": transition_id,
                    "approval_id": approval_id,
                    "from_status": "waiting_human",
                    "to_status": "queued",
                    "fencing_token": token,
                    "resume_count_incremented": true,
                    "cause": "approval_approved",
                })
                .to_string();
                events.push(xfeat_xtdb::DomainEventInput::for_organization_member(
                    "run",
                    approval.run_id,
                    "run.resumed",
                    actor_member_id,
                    resume_payload.clone(),
                ));
                audits.push(xfeat_xtdb::AuditEventInput::allow(
                    actor_member_id,
                    "run.resume",
                    "run",
                    approval.run_id,
                    client_ip.clone(),
                    resume_payload,
                ));
                format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE _id = {} AND run_id = {} AND status = 'pending'), 'approval not pending'; \
                     ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'waiting_human' AND fencing_token = {}::BIGINT), 'run fencing mismatch'; \
                     ASSERT NOT EXISTS (SELECT 1 FROM approvals WHERE run_id = {} AND status = 'pending' AND _id <> {}), 'other pending approvals remain'; \
                     UPDATE approvals SET status = 'approved', decided_by_organization_member_id = {} WHERE _id = {}; \
                     UPDATE runs SET status = 'queued', fencing_token = {}::BIGINT WHERE _id = {}; \
                     INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: 'waiting_human', to_status: 'queued', resulting_fencing_token: {}::BIGINT, response: {} }};",
                    uuid_literal(approval_id),
                    uuid_literal(approval.run_id),
                    uuid_literal(approval.run_id),
                    run_token,
                    uuid_literal(approval.run_id),
                    uuid_literal(approval_id),
                    uuid_literal(actor_member_id),
                    uuid_literal(approval_id),
                    token,
                    uuid_literal(approval.run_id),
                    sql_literal(&journal_id),
                    uuid_literal(organization_id.as_uuid()),
                    uuid_literal(approval.run_id),
                    uuid_literal(transition_id),
                    token,
                    sql_literal(&transition_response),
                )
            } else {
                format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE _id = {} AND run_id = {} AND status = 'pending'), 'approval not pending'; \
                     UPDATE approvals SET status = 'approved', decided_by_organization_member_id = {} WHERE _id = {};",
                    uuid_literal(approval_id),
                    uuid_literal(approval.run_id),
                    uuid_literal(actor_member_id),
                    uuid_literal(approval_id),
                )
            };
            let (conflict_code, conflict_message) = if resume_after_approve {
                (
                    "APPROVAL_DECISION_CONFLICT",
                    "approval or run changed concurrently",
                )
            } else {
                ("APPROVAL_NOT_PENDING", "approval is no longer pending")
            };
            let follow_up = new_token.map(|fencing_token| ApprovalQueueFollowUp::Resume {
                run_id: approval.run_id,
                fencing_token,
            });
            let outcome = execute_approval_mutation(ApprovalDecisionMutation {
                service: &service,
                client: &client,
                organization_id: organization_id.as_uuid(),
                actor_member_id,
                approval_id,
                idempotency_key: idempotency_key.as_deref(),
                request_body: &body,
                response_body: &response_body,
                conflict_code,
                conflict_message,
                domain_sql,
                domain_events: events,
                audit_events: audits,
            })
            .await?;
            finish_approval_mutation(
                &service,
                identity.user_id,
                organization_id,
                outcome,
                response_body,
                follow_up,
            )
            .await
        }
        Decision::Reject => {
            if run_status == RunStatus::WaitingHuman.as_str() {
                let pending_ids =
                    fetch_other_pending_approval_ids(&client, approval.run_id, approval_id).await?;
                let mut expired_ids = Vec::with_capacity(pending_ids.len());
                for pending_id in &pending_ids {
                    expired_ids.push(parse_uuid_text(pending_id, "approval id")?);
                }
                let new_token = run_token
                    .checked_add(1)
                    .ok_or_else(|| AuthError::internal("fencing_token overflow"))?;
                let transition_id = Uuid::now_v7();
                let response = json!({
                    "status": "failed",
                    "fencing_token": new_token,
                    "approval_id": approval_id,
                })
                .to_string();
                let journal_id = format!("{}:{transition_id}", approval.run_id);
                let domain_sql = format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE _id = {} AND run_id = {} AND status = 'pending'), 'approval not pending'; \
                     ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = 'waiting_human' AND fencing_token = {}::BIGINT), 'run fencing mismatch'; \
                     UPDATE approvals SET status = 'rejected', decided_by_organization_member_id = {} WHERE _id = {}; \
                     UPDATE approvals SET status = 'expired' WHERE run_id = {} AND status = 'pending' AND _id <> {}; \
                     UPDATE runs SET status = 'failed', fencing_token = {}::BIGINT, error_summary = 'mandatory approval rejected' WHERE _id = {}; \
                     UPDATE tasks SET status = 'failed' WHERE _id = {}; \
                     INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: 'waiting_human', to_status: 'failed', resulting_fencing_token: {}::BIGINT, response: {} }};",
                    uuid_literal(approval_id),
                    uuid_literal(approval.run_id),
                    uuid_literal(approval.run_id),
                    run_token,
                    uuid_literal(actor_member_id),
                    uuid_literal(approval_id),
                    uuid_literal(approval.run_id),
                    uuid_literal(approval_id),
                    new_token,
                    uuid_literal(approval.run_id),
                    uuid_literal(task_id),
                    sql_literal(&journal_id),
                    uuid_literal(organization_id.as_uuid()),
                    uuid_literal(approval.run_id),
                    uuid_literal(transition_id),
                    new_token,
                    sql_literal(&response),
                );
                let failed_payload = json!({
                    "transition_id": transition_id,
                    "approval_id": approval_id,
                    "from_status": "waiting_human",
                    "to_status": "failed",
                    "fencing_token": new_token,
                    "cause": "approval_rejected",
                    "error_summary": "mandatory approval rejected",
                })
                .to_string();
                let mut events = vec![
                    xfeat_xtdb::DomainEventInput::for_organization_member(
                        "approval",
                        approval_id,
                        "approval.rejected",
                        actor_member_id,
                        approval_payload.clone(),
                    ),
                    xfeat_xtdb::DomainEventInput::for_organization_member(
                        "run",
                        approval.run_id,
                        "run.failed",
                        actor_member_id,
                        failed_payload.clone(),
                    ),
                    xfeat_xtdb::DomainEventInput::for_organization_member(
                        "task",
                        task_id,
                        "task.failed",
                        actor_member_id,
                        failed_payload.clone(),
                    ),
                ];
                for expired_id in &expired_ids {
                    let expired_payload = json!({
                        "approval_id": expired_id,
                        "run_id": approval.run_id,
                        "reason": "peer_approval_rejected",
                    })
                    .to_string();
                    events.push(xfeat_xtdb::DomainEventInput::for_organization_member(
                        "approval",
                        *expired_id,
                        "approval.expired",
                        actor_member_id,
                        expired_payload,
                    ));
                }
                let audits = vec![
                    xfeat_xtdb::AuditEventInput::allow(
                        actor_member_id,
                        "approval.decide",
                        "approval",
                        approval_id,
                        client_ip.clone(),
                        approval_payload,
                    ),
                    xfeat_xtdb::AuditEventInput::allow(
                        actor_member_id,
                        "run.transition.failed",
                        "run",
                        approval.run_id,
                        client_ip,
                        failed_payload,
                    ),
                ];
                let outcome = execute_approval_mutation(ApprovalDecisionMutation {
                    service: &service,
                    client: &client,
                    organization_id: organization_id.as_uuid(),
                    actor_member_id,
                    approval_id,
                    idempotency_key: idempotency_key.as_deref(),
                    request_body: &body,
                    response_body: &response_body,
                    conflict_code: "APPROVAL_DECISION_CONFLICT",
                    conflict_message: "approval or run changed concurrently",
                    domain_sql,
                    domain_events: events,
                    audit_events: audits,
                })
                .await?;
                finish_approval_mutation(
                    &service,
                    identity.user_id,
                    organization_id,
                    outcome,
                    response_body,
                    Some(ApprovalQueueFollowUp::Failure {
                        run_id: approval.run_id,
                        fencing_token: new_token,
                    }),
                )
                .await
            } else {
                let domain_sql = format!(
                    "ASSERT EXISTS (SELECT 1 FROM approvals WHERE _id = {} AND run_id = {} AND status = 'pending'), 'approval not pending'; \
                     UPDATE approvals SET status = 'rejected', decided_by_organization_member_id = {} WHERE _id = {};",
                    uuid_literal(approval_id),
                    uuid_literal(approval.run_id),
                    uuid_literal(actor_member_id),
                    uuid_literal(approval_id),
                );
                let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
                    "approval",
                    approval_id,
                    "approval.rejected",
                    actor_member_id,
                    approval_payload.clone(),
                )];
                let audits = vec![xfeat_xtdb::AuditEventInput::allow(
                    actor_member_id,
                    "approval.decide",
                    "approval",
                    approval_id,
                    client_ip,
                    approval_payload,
                )];
                let outcome = execute_approval_mutation(ApprovalDecisionMutation {
                    service: &service,
                    client: &client,
                    organization_id: organization_id.as_uuid(),
                    actor_member_id,
                    approval_id,
                    idempotency_key: idempotency_key.as_deref(),
                    request_body: &body,
                    response_body: &response_body,
                    conflict_code: "APPROVAL_NOT_PENDING",
                    conflict_message: "approval is no longer pending",
                    domain_sql,
                    domain_events: events,
                    audit_events: audits,
                })
                .await?;
                finish_approval_mutation(
                    &service,
                    identity.user_id,
                    organization_id,
                    outcome,
                    response_body,
                    None,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, QueueFollowUp, parse_decision};

    #[test]
    fn resume_queue_sql_sets_ready_and_increments_resume_count() {
        let sql = QueueFollowUp::Resume.update_sql();
        assert!(sql.contains("status = 'ready'"));
        assert!(sql.contains("resume_count = resume_count + 1"));
        assert!(sql.contains("human_wait_expires_at = NULL"));
        assert!(sql.contains("queue_version_tx_id = GREATEST(queue_version_tx_id, $3)"));
        assert!(sql.contains("fencing_token <= $2"));
    }

    #[test]
    fn failure_queue_sql_completes_without_incrementing_resume_count() {
        let sql = QueueFollowUp::Failure.update_sql();
        assert!(sql.contains("status = 'completed'"));
        assert!(!sql.contains("resume_count"));
        assert!(sql.contains("human_wait_expires_at = NULL"));
        assert!(sql.contains("queue_version_tx_id = GREATEST(queue_version_tx_id, $3)"));
        assert!(sql.contains("fencing_token <= $2"));
    }

    #[test]
    fn parse_decision_accepts_approve_and_reject_aliases() {
        assert!(matches!(parse_decision("Approve"), Ok(Decision::Approve)));
        assert!(matches!(parse_decision("deny"), Ok(Decision::Reject)));
        assert!(parse_decision("maybe").is_err());
    }
}
