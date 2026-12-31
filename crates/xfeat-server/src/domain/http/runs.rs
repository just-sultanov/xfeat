//! Runs, run cancellation, context manifest and audit event listing.

use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use xfeat_core::{NodeSelector, RunStatus, SandboxPolicy, merge_effective_node_selector};
use xfeat_pg::TenantPrincipal;
use xfeat_proto::X_TX_ID_HEADER;

use super::agents_tasks::{fetch_agent, fetch_task};
use super::projects::fetch_project;
use super::{
    DomainMutation, RecordTable, audit_ip_hmac, execute_domain_mutation_http,
    find_record_organization_in_table, json_response, load_context_snapshot,
    load_organization_snapshot, map_app_error, map_xtdb_error, optional_uuid_literal,
    organization_sandbox_policy, parse_bool_text, parse_json_body, parse_json_or_null,
    parse_json_text, parse_optional_i64_text, parse_optional_uuid_text, parse_sandbox_policy,
    parse_uuid_text, policy_floor, row_i64, row_optional_string_array, row_optional_text, row_text,
    sql_literal, uuid_literal, xtdb_client_for,
};
use crate::auth::AuthError;
use crate::iam::IamService;

#[derive(Debug, Clone, Serialize)]
pub(super) struct RunView {
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) project_id: Uuid,
    pub(super) task_id: Uuid,
    pub(super) agent_id: Uuid,
    pub(super) triggered_by_organization_member_id: Uuid,
    pub(super) assigned_node_id: Option<Uuid>,
    pub(super) selected_sandbox_runtime: Option<String>,
    pub(super) effective_node_selector: Value,
    pub(super) execution_mode: String,
    pub(super) replay_of_run_id: Option<Uuid>,
    pub(super) replay_mode: Option<String>,
    pub(super) source_erased: bool,
    pub(super) status: String,
    pub(super) fencing_token: i64,
    pub(super) snapshot_system_time: Option<String>,
    pub(super) snapshot_valid_time: Option<String>,
    pub(super) snapshot_tx_id: Option<i64>,
    pub(super) context_manifest_id: Option<Uuid>,
    pub(super) pty_recording_s3_key: Option<String>,
    pub(super) pty_recording_sha256: Option<String>,
    pub(super) pty_recording_size_bytes: Option<i64>,
    pub(super) workspace_snapshot_s3_key: Option<String>,
    pub(super) workspace_snapshot_sha256: Option<String>,
    pub(super) workspace_snapshot_size_bytes: Option<i64>,
    pub(super) exit_code: Option<i32>,
    pub(super) error_summary: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct RunListResponse {
    items: Vec<RunView>,
}

const RUN_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(project_id AS VARCHAR) AS project_id, CAST(task_id AS VARCHAR) AS task_id, \
    CAST(agent_id AS VARCHAR) AS agent_id, \
    CAST(triggered_by_organization_member_id AS VARCHAR) AS triggered_by_organization_member_id, \
    CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
    CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
    CAST(effective_node_selector AS VARCHAR) AS effective_node_selector, \
    CAST(execution_mode AS VARCHAR) AS execution_mode, \
    CAST(replay_of_run_id AS VARCHAR) AS replay_of_run_id, \
    CAST(replay_mode AS VARCHAR) AS replay_mode, \
    CAST(source_erased AS VARCHAR) AS source_erased, CAST(status AS VARCHAR) AS status, \
    CAST(fencing_token AS BIGINT) AS fencing_token, \
    CAST(snapshot_system_time AS VARCHAR) AS snapshot_system_time, \
    CAST(snapshot_valid_time AS VARCHAR) AS snapshot_valid_time, \
    CAST(snapshot_tx_id AS VARCHAR) AS snapshot_tx_id, \
    CAST(context_manifest_id AS VARCHAR) AS context_manifest_id, \
    CAST(pty_recording_s3_key AS VARCHAR) AS pty_recording_s3_key, \
    CAST(pty_recording_sha256 AS VARCHAR) AS pty_recording_sha256, \
    CAST(pty_recording_size_bytes AS VARCHAR) AS pty_recording_size_bytes, \
    CAST(workspace_snapshot_s3_key AS VARCHAR) AS workspace_snapshot_s3_key, \
    CAST(workspace_snapshot_sha256 AS VARCHAR) AS workspace_snapshot_sha256, \
    CAST(workspace_snapshot_size_bytes AS VARCHAR) AS workspace_snapshot_size_bytes, \
    CAST(exit_code AS VARCHAR) AS exit_code, CAST(error_summary AS VARCHAR) AS error_summary";

fn run_from_row(row: &tokio_postgres::Row) -> Result<RunView, AuthError> {
    let snapshot_tx_id =
        parse_optional_i64_text(row_optional_text(row, "snapshot_tx_id")?, "snapshot_tx_id")?;
    let pty_recording_size_bytes = parse_optional_i64_text(
        row_optional_text(row, "pty_recording_size_bytes")?,
        "pty_recording_size_bytes",
    )?;
    let workspace_snapshot_size_bytes = parse_optional_i64_text(
        row_optional_text(row, "workspace_snapshot_size_bytes")?,
        "workspace_snapshot_size_bytes",
    )?;
    let exit_code = parse_optional_i64_text(row_optional_text(row, "exit_code")?, "exit_code")?
        .map(|value| {
            i32::try_from(value).map_err(|_| AuthError::internal("run exit_code overflow"))
        })
        .transpose()?;
    Ok(RunView {
        id: parse_uuid_text(&row_text(row, "id")?, "run id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        project_id: parse_uuid_text(&row_text(row, "project_id")?, "project_id")?,
        task_id: parse_uuid_text(&row_text(row, "task_id")?, "task_id")?,
        agent_id: parse_uuid_text(&row_text(row, "agent_id")?, "agent_id")?,
        triggered_by_organization_member_id: parse_uuid_text(
            &row_text(row, "triggered_by_organization_member_id")?,
            "triggered_by_organization_member_id",
        )?,
        assigned_node_id: parse_optional_uuid_text(
            row_optional_text(row, "assigned_node_id")?,
            "assigned_node_id",
        )?,
        selected_sandbox_runtime: row_optional_text(row, "selected_sandbox_runtime")?,
        effective_node_selector: parse_json_text(
            &row_text(row, "effective_node_selector")?,
            "effective_node_selector",
        )?,
        execution_mode: row_text(row, "execution_mode")?,
        replay_of_run_id: parse_optional_uuid_text(
            row_optional_text(row, "replay_of_run_id")?,
            "replay_of_run_id",
        )?,
        replay_mode: row_optional_text(row, "replay_mode")?,
        source_erased: parse_bool_text(&row_text(row, "source_erased")?, "source_erased")?,
        status: row_text(row, "status")?,
        fencing_token: row_i64(row, "fencing_token")?,
        snapshot_system_time: row_optional_text(row, "snapshot_system_time")?,
        snapshot_valid_time: row_optional_text(row, "snapshot_valid_time")?,
        snapshot_tx_id,
        context_manifest_id: parse_optional_uuid_text(
            row_optional_text(row, "context_manifest_id")?,
            "context_manifest_id",
        )?,
        pty_recording_s3_key: row_optional_text(row, "pty_recording_s3_key")?,
        pty_recording_sha256: row_optional_text(row, "pty_recording_sha256")?,
        pty_recording_size_bytes,
        workspace_snapshot_s3_key: row_optional_text(row, "workspace_snapshot_s3_key")?,
        workspace_snapshot_sha256: row_optional_text(row, "workspace_snapshot_sha256")?,
        workspace_snapshot_size_bytes,
        exit_code,
        error_summary: row_optional_text(row, "error_summary")?,
    })
}

pub(super) async fn fetch_run(
    client: &xfeat_xtdb::XtdbClient,
    run_id: Uuid,
) -> Result<Option<RunView>, AuthError> {
    let sql = format!("SELECT {RUN_COLUMNS} FROM runs WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&run_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    rows.first().map(run_from_row).transpose()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateRunRequest {
    #[serde(default)]
    execution_mode: Option<String>,
}

pub(super) async fn create_task_run(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateRunRequest = if body.is_empty() {
        CreateRunRequest::default()
    } else {
        parse_json_body(&body)?
    };
    let execution_mode = request
        .execution_mode
        .unwrap_or_else(|| "remote_team".to_string());
    if !matches!(
        execution_mode.as_str(),
        "remote_team" | "hybrid_local_node" | "standalone_local"
    ) {
        return Err(AuthError::validation(
            "execution_mode must be remote_team, hybrid_local_node or standalone_local",
        ));
    }
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Tasks, task_id)
            .await?
    else {
        return Err(AuthError::not_found("task not found"));
    };
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(task) = fetch_task(&client, task_id).await? else {
        return Err(AuthError::not_found("task not found"));
    };
    ctx.require_can_write_project(task.project_id)?;
    if matches!(task.status.as_str(), "done" | "cancelled") {
        return Err(AuthError::new(
            422,
            "TASK_NOT_RUNNABLE",
            "a terminal task cannot start a run",
        ));
    }
    let Some(agent_id) = task.assigned_agent_id else {
        return Err(AuthError::new(
            422,
            "ASSIGNED_AGENT_REQUIRED",
            "a task must have assigned_agent_id before a run can be created",
        ));
    };
    let Some(agent) = fetch_agent(&client, agent_id).await? else {
        return Err(AuthError::not_found("assigned agent not found"));
    };
    if !agent.is_active {
        return Err(AuthError::validation("assigned agent is inactive"));
    }
    if let Some(agent_project_id) = agent.project_id
        && agent_project_id != task.project_id
    {
        return Err(AuthError::new(
            422,
            "CROSS_PROJECT_AGENT",
            "assigned agent belongs to another project",
        ));
    }
    let Some(project) = fetch_project(&client, task.project_id).await? else {
        return Err(AuthError::not_found("project not found"));
    };
    if project.status != "active" {
        return Err(AuthError::new(
            422,
            "PROJECT_NOT_ACTIVE",
            "runs cannot start in an archived project",
        ));
    }
    let parent_floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let project_policy = parse_sandbox_policy(&project.sandbox_policy, "project sandbox_policy")?;
    let agent_policy = parse_sandbox_policy(&agent.sandbox_policy, "agent sandbox_policy")?;
    SandboxPolicy::merge_floor_layers(&[
        parent_floor.clone(),
        organization_policy.clone(),
        project_policy.clone(),
        agent_policy,
    ])
    .map_err(map_app_error)?;
    let parent_layer = NodeSelector::from_sandbox_policy(&parent_floor, false);
    let organization_layer = NodeSelector::from_sandbox_policy(
        &organization_policy,
        organization_policy
            .require_attested_sandbox
            .unwrap_or(false),
    );
    let project_layer =
        NodeSelector::from_sandbox_policy(&project_policy, project.require_attested_sandbox);
    let mut agent_layer: NodeSelector = serde_json::from_value(agent.node_selector.clone())
        .map_err(|error| AuthError::validation(format!("invalid agent node_selector: {error}")))?;
    let agent_kind: xfeat_core::AgentRuntimeKind = agent
        .agent_runtime_kind
        .parse()
        .map_err(|error: xfeat_core::AppError| map_app_error(error))?;
    agent_layer.agent_runtime_kind = Some(agent_kind);
    let mut task_layer: NodeSelector = serde_json::from_value(task.node_selector.clone())
        .map_err(|error| AuthError::validation(format!("invalid task node_selector: {error}")))?;
    if task_layer.priority.is_none() {
        task_layer.priority = Some(task.priority);
    }
    let effective = merge_effective_node_selector(&[
        parent_layer,
        organization_layer,
        project_layer,
        agent_layer,
        task_layer,
    ])
    .map_err(map_app_error)?;
    let effective_selector = serde_json::to_value(&effective)?;
    let run_id = Uuid::now_v7();
    let view = RunView {
        id: run_id,
        organization_id: organization_id.as_uuid(),
        project_id: task.project_id,
        task_id,
        agent_id,
        triggered_by_organization_member_id: ctx.organization_member_id.as_uuid(),
        assigned_node_id: None,
        selected_sandbox_runtime: None,
        effective_node_selector: effective_selector.clone(),
        execution_mode: execution_mode.clone(),
        replay_of_run_id: None,
        replay_mode: None,
        source_erased: false,
        status: "queued".to_string(),
        fencing_token: 0,
        snapshot_system_time: None,
        snapshot_valid_time: None,
        snapshot_tx_id: None,
        context_manifest_id: None,
        pty_recording_s3_key: None,
        pty_recording_sha256: None,
        pty_recording_size_bytes: None,
        workspace_snapshot_s3_key: None,
        workspace_snapshot_sha256: None,
        workspace_snapshot_size_bytes: None,
        exit_code: None,
        error_summary: None,
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "INSERT INTO runs RECORDS {{ _id: {}, organization_id: {}, project_id: {}, task_id: {}, \
         agent_id: {}, triggered_by_organization_member_id: {}, assigned_node_id: NULL, \
         selected_sandbox_runtime: NULL, effective_node_selector: {}, \
         execution_mode: {}, replay_of_run_id: NULL, replay_mode: NULL, source_erased: false, \
         status: 'queued', fencing_token: 0::BIGINT, snapshot_system_time: NULL, \
         snapshot_valid_time: NULL, snapshot_tx_id: NULL, context_manifest_id: NULL, \
         pty_recording_s3_key: NULL, pty_recording_sha256: NULL, \
         pty_recording_size_bytes: NULL, workspace_snapshot_s3_key: NULL, \
         workspace_snapshot_sha256: NULL, workspace_snapshot_size_bytes: NULL, \
         exit_code: NULL, error_summary: NULL }};",
        uuid_literal(run_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(task.project_id),
        uuid_literal(task_id),
        uuid_literal(agent_id),
        uuid_literal(ctx.organization_member_id.as_uuid()),
        sql_literal(&serde_json::to_string(&effective_selector)?),
        sql_literal(&execution_mode),
    );
    let event_payload = json!({
        "task_id": task_id,
        "agent_id": agent_id,
        "priority": effective.priority.unwrap_or(task.priority),
        "execution_mode": execution_mode,
    });
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "run",
        run_id,
        "run.queued",
        ctx.organization_member_id.as_uuid(),
        event_payload.to_string(),
    )];
    let audits = vec![xfeat_xtdb::AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "run.create",
        "run",
        run_id,
        audit_ip_hmac(&service, &peer),
        json!({ "task_id": task_id, "execution_mode": execution_mode }).to_string(),
    )];
    let path = format!("/v1/tasks/{task_id}/runs");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "run",
        entity_id: run_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "RUN_CONFLICT",
        conflict_message: "run mutation conflicted",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

pub(super) async fn list_task_runs(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Tasks, task_id)
            .await?
    else {
        return Err(AuthError::not_found("task not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(task) = fetch_task(&client, task_id).await? else {
        return Err(AuthError::not_found("task not found"));
    };
    ctx.require_can_read_project(task.project_id)?;
    let sql = format!(
        "SELECT {RUN_COLUMNS} FROM runs WHERE task_id = {} ORDER BY _id",
        uuid_literal(task_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(run_from_row(&row)?);
    }
    Ok((StatusCode::OK, Json(RunListResponse { items })).into_response())
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct RunsQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    project_id: Option<Uuid>,
    #[serde(default)]
    task_id: Option<Uuid>,
}

pub(super) async fn list_runs(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<RunsQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let mut items = Vec::new();
    if let Some(task_id) = query.task_id {
        let Some((organization_id, client)) = find_record_organization_in_table(
            &service,
            identity.user_id,
            RecordTable::Tasks,
            task_id,
        )
        .await?
        else {
            return Ok((StatusCode::OK, Json(RunListResponse { items })).into_response());
        };
        let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
        let Some(task) = fetch_task(&client, task_id).await? else {
            return Ok((StatusCode::OK, Json(RunListResponse { items })).into_response());
        };
        ctx.require_can_read_project(task.project_id)?;
        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE task_id = {} ORDER BY _id",
            uuid_literal(task_id)
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            items.push(run_from_row(&row)?);
        }
        return Ok((StatusCode::OK, Json(RunListResponse { items })).into_response());
    }
    if let Some(project_id) = query.project_id {
        let Some((organization_id, client)) = find_record_organization_in_table(
            &service,
            identity.user_id,
            RecordTable::Projects,
            project_id,
        )
        .await?
        else {
            return Err(AuthError::not_found("project not found"));
        };
        let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
        ctx.require_can_read_project(project_id)?;
        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE project_id = {} ORDER BY _id",
            uuid_literal(project_id)
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            items.push(run_from_row(&row)?);
        }
        return Ok((StatusCode::OK, Json(RunListResponse { items })).into_response());
    }
    let organizations = crate::auth_context::scoped_organization_ids(
        &service.pools,
        &service.signer,
        identity.user_id,
        query.organization_id,
    )
    .await?;
    let explicit_organization = query.organization_id.is_some();
    for organization_id in organizations {
        let ctx = match load_context_snapshot(&service, identity.user_id, organization_id).await {
            Ok(ctx) => ctx,
            Err(error) if explicit_organization => return Err(error),
            Err(_) => continue,
        };
        let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE organization_id = {} ORDER BY _id",
            uuid_literal(organization_id.as_uuid())
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            let run = run_from_row(&row)?;
            if ctx.can_read_project(run.project_id) {
                items.push(run);
            }
        }
    }
    Ok((StatusCode::OK, Json(RunListResponse { items })).into_response())
}

pub(super) async fn get_run(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Runs, run_id)
            .await?
    else {
        return Err(AuthError::not_found("run not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(run) = fetch_run(&client, run_id).await? else {
        return Err(AuthError::not_found("run not found"));
    };
    ctx.require_can_read_project(run.project_id)?;
    Ok((StatusCode::OK, Json(run)).into_response())
}

pub(super) async fn cancel_run(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Runs, run_id)
            .await?
    else {
        return Err(AuthError::not_found("run not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(current) = fetch_run(&client, run_id).await? else {
        return Err(AuthError::not_found("run not found"));
    };
    ctx.require_can_write_project(current.project_id)?;
    let current_status = RunStatus::parse(&current.status).map_err(|error| {
        AuthError::internal(format!("stored run status invalid: {}", error.message()))
    })?;
    if current_status.is_terminal() {
        return Err(AuthError::conflict(
            "INVALID_STATE_TRANSITION",
            format!(
                "invalid run transition from {} to cancelled",
                current_status.as_str()
            ),
        ));
    }
    if matches!(current_status, RunStatus::Leased | RunStatus::Running) {
        // Live leased/running runs receive a cancellation request from the
        // worker (ExtendLease.cancel_requested / StreamRunIO CancelRun); the
        // worker then confirms running -> cancelled with the current token.
        let mut tx = service
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await?;
        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE run_leases SET cancel_requested = true \
             WHERE organization_id = $1 AND run_id = $2 AND lease_expires_at > now() \
             RETURNING run_id",
        )
        .bind(organization_id.as_uuid())
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await?;
        if updated.is_some() {
            tx.commit().await?;
            return Ok((StatusCode::OK, Json(current)).into_response());
        }
        tx.rollback().await?;
    }
    let resulting_fencing_token = current.fencing_token + 1;
    let mut updated = current.clone();
    updated.status = "cancelled".to_string();
    updated.fencing_token = resulting_fencing_token;
    let response_body = serde_json::to_value(&updated)?;
    let transition_id = Uuid::now_v7();
    let transition_journal_id = format!("{run_id}:{transition_id}");
    let response = response_body.to_string();
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = {} AND fencing_token = {}::BIGINT), 'run cancel conflict'; \
         UPDATE runs SET status = 'cancelled', fencing_token = {}::BIGINT WHERE _id = {}; \
         INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, \
         transition_id: {}, from_status: {}, to_status: 'cancelled', \
         resulting_fencing_token: {}::BIGINT, response: {} }};",
        uuid_literal(run_id),
        sql_literal(&current.status),
        current.fencing_token,
        resulting_fencing_token,
        uuid_literal(run_id),
        sql_literal(&transition_journal_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(run_id),
        uuid_literal(transition_id),
        sql_literal(&current.status),
        resulting_fencing_token,
        sql_literal(&response),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "run",
        run_id,
        "run.cancelled",
        ctx.organization_member_id.as_uuid(),
        response,
    )];
    let audits = vec![xfeat_xtdb::AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "run.cancel",
        "run",
        run_id,
        audit_ip_hmac(&service, &peer),
        json!({ "previous_status": current.status, "fencing_token": resulting_fencing_token })
            .to_string(),
    )];
    let path = format!("/v1/runs/{run_id}/cancel");
    let response = execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: &path,
        headers: &headers,
        request_body: &[],
        entity_type: "run",
        entity_id: run_id,
        response_status: 200,
        response_body: &response_body,
        conflict_code: "RUN_CANCEL_CONFLICT",
        conflict_message: "run changed concurrently before cancellation",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await?;
    if let Some(tx_id) = response
        .headers()
        .get(X_TX_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        && let Ok(mut tx) = service
            .pools
            .begin_tenant_tx(
                organization_id,
                TenantPrincipal::InteractiveUser(identity.user_id),
                &service.signer,
            )
            .await
    {
        let updated = sqlx::query(
            "UPDATE run_queue SET status = 'completed', fencing_token = $2, \
             queue_version_tx_id = GREATEST(queue_version_tx_id, $3), \
             human_wait_expires_at = NULL, claiming_node_id = NULL, claim_id = NULL, \
             claim_expires_at = NULL \
             WHERE organization_id = $1 AND run_id = $4 AND fencing_token <= $2",
        )
        .bind(organization_id.as_uuid())
        .bind(resulting_fencing_token)
        .bind(tx_id)
        .bind(run_id)
        .execute(&mut *tx)
        .await;
        if updated.is_ok() {
            let _ =
                sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
                    .bind(organization_id.as_uuid())
                    .bind(run_id)
                    .execute(&mut *tx)
                    .await;
            let _ = tx.commit().await;
        }
    }
    Ok(response)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplayRunRequest {
    #[serde(default)]
    replay_mode: Option<String>,
    #[serde(default)]
    execution_mode: Option<String>,
}

pub(super) async fn replay_run(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    // Check RBAC early when the read model already knows the run, so a
    // read-only organization_auditor receives 403 even before any XTDB lookup.
    if let Some((organization_id, project_id)) = crate::auth_context::resolve_run_organization(
        &service.pools,
        &service.signer,
        identity.user_id,
        run_id,
    )
    .await?
    {
        let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
        ctx.require_can_replay_run(project_id)?;
    }
    let request: ReplayRunRequest = if body.is_empty() {
        ReplayRunRequest::default()
    } else {
        parse_json_body(&body)?
    };
    let replay_mode = request
        .replay_mode
        .unwrap_or_else(|| "frozen_context".to_string());
    if !matches!(replay_mode.as_str(), "frozen_context" | "fresh_context") {
        return Err(AuthError::validation(
            "replay_mode must be frozen_context or fresh_context",
        ));
    }
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Runs, run_id)
            .await?
    else {
        return Err(AuthError::not_found("run not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(source) = fetch_run(&client, run_id).await? else {
        return Err(AuthError::not_found("run not found"));
    };
    ctx.require_can_replay_run(source.project_id)?;
    if source.source_erased {
        return Err(AuthError::new(
            410,
            "FROZEN_ARTIFACT_ERASED",
            "the source artifacts of this run were erased",
        ));
    }
    let execution_mode = request
        .execution_mode
        .unwrap_or_else(|| source.execution_mode.clone());
    if !matches!(
        execution_mode.as_str(),
        "remote_team" | "hybrid_local_node" | "standalone_local"
    ) {
        return Err(AuthError::validation(
            "execution_mode must be remote_team, hybrid_local_node or standalone_local",
        ));
    }
    let new_run_id = Uuid::now_v7();
    let view = RunView {
        id: new_run_id,
        organization_id: organization_id.as_uuid(),
        project_id: source.project_id,
        task_id: source.task_id,
        agent_id: source.agent_id,
        triggered_by_organization_member_id: ctx.organization_member_id.as_uuid(),
        assigned_node_id: None,
        selected_sandbox_runtime: None,
        effective_node_selector: source.effective_node_selector.clone(),
        execution_mode: execution_mode.clone(),
        replay_of_run_id: Some(run_id),
        replay_mode: Some(replay_mode.clone()),
        source_erased: false,
        status: "queued".to_string(),
        fencing_token: 0,
        snapshot_system_time: None,
        snapshot_valid_time: None,
        snapshot_tx_id: None,
        context_manifest_id: None,
        pty_recording_s3_key: None,
        pty_recording_sha256: None,
        pty_recording_size_bytes: None,
        workspace_snapshot_s3_key: None,
        workspace_snapshot_sha256: None,
        workspace_snapshot_size_bytes: None,
        exit_code: None,
        error_summary: None,
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "INSERT INTO runs RECORDS {{ _id: {}, organization_id: {}, project_id: {}, task_id: {},          agent_id: {}, triggered_by_organization_member_id: {}, assigned_node_id: NULL,          selected_sandbox_runtime: NULL, effective_node_selector: {},          execution_mode: {}, replay_of_run_id: {}, replay_mode: {}, source_erased: false,          status: 'queued', fencing_token: 0::BIGINT, snapshot_system_time: NULL,          snapshot_valid_time: NULL, snapshot_tx_id: NULL, context_manifest_id: NULL,          pty_recording_s3_key: NULL, pty_recording_sha256: NULL,          pty_recording_size_bytes: NULL, workspace_snapshot_s3_key: NULL,          workspace_snapshot_sha256: NULL, workspace_snapshot_size_bytes: NULL,          exit_code: NULL, error_summary: NULL }};",
        uuid_literal(new_run_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(source.project_id),
        uuid_literal(source.task_id),
        uuid_literal(source.agent_id),
        uuid_literal(ctx.organization_member_id.as_uuid()),
        sql_literal(&serde_json::to_string(&source.effective_node_selector)?),
        sql_literal(&execution_mode),
        uuid_literal(run_id),
        sql_literal(&replay_mode),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "run",
        new_run_id,
        "run.replayed",
        ctx.organization_member_id.as_uuid(),
        json!({
            "task_id": source.task_id,
            "replay_of_run_id": run_id,
            "replay_mode": replay_mode,
            "execution_mode": execution_mode,
        })
        .to_string(),
    )];
    let audits = vec![xfeat_xtdb::AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "run.replay",
        "run",
        new_run_id,
        audit_ip_hmac(&service, &peer),
        json!({ "replay_of_run_id": run_id, "replay_mode": replay_mode }).to_string(),
    )];
    let path = format!("/v1/runs/{run_id}/replay");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "run",
        entity_id: new_run_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "RUN_REPLAY_CONFLICT",
        conflict_message: "run replay conflicted",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

#[derive(Debug, Serialize)]
pub(super) struct ContextManifestView {
    id: Uuid,
    organization_id: Uuid,
    run_id: Uuid,
    assigned_node_id: Option<Uuid>,
    snapshot_system_time: Option<String>,
    snapshot_valid_time: Option<String>,
    snapshot_tx_id: Option<i64>,
    task_version: i64,
    agent_profile_version: i64,
    skill_bundles_pinned: Value,
    skills_lock_sha256: Option<String>,
    agent_config_snapshot_s3_key: Option<String>,
    agent_config_sha256: Option<String>,
    required_isolation_tier: String,
    selected_sandbox_runtime: String,
    sandbox_attestation_status: String,
    effective_sandbox_policy_s3_key: Option<String>,
    sandbox_policy_sha256: Option<String>,
    workspace_repositories: Value,
    sandbox_image_digest: Option<String>,
    memory_references: Value,
    secret_ids_bound: Value,
    secret_names_bound: Option<Vec<String>>,
    prompt_bundle_s3_key: Option<String>,
    prompt_bundle_sha256: Option<String>,
    prompt_bundle_size_bytes: Option<i64>,
}

const MANIFEST_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, CAST(run_id AS VARCHAR) AS run_id, \
    CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
    CAST(snapshot_system_time AS VARCHAR) AS snapshot_system_time, \
    CAST(snapshot_tx_id AS VARCHAR) AS snapshot_tx_id, \
    CAST(snapshot_valid_time AS VARCHAR) AS snapshot_valid_time, \
    CAST(task_version AS BIGINT) AS task_version, \
    CAST(agent_profile_version AS BIGINT) AS agent_profile_version, \
    CAST(skill_bundles_pinned AS VARCHAR) AS skill_bundles_pinned, \
    CAST(skills_lock_sha256 AS VARCHAR) AS skills_lock_sha256, \
    CAST(agent_config_snapshot_s3_key AS VARCHAR) AS agent_config_snapshot_s3_key, \
    CAST(agent_config_sha256 AS VARCHAR) AS agent_config_sha256, \
    CAST(required_isolation_tier AS VARCHAR) AS required_isolation_tier, \
    CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
    CAST(sandbox_attestation_status AS VARCHAR) AS sandbox_attestation_status, \
    CAST(effective_sandbox_policy_s3_key AS VARCHAR) AS effective_sandbox_policy_s3_key, \
    CAST(sandbox_policy_sha256 AS VARCHAR) AS sandbox_policy_sha256, \
    CAST(workspace_repositories AS VARCHAR) AS workspace_repositories, \
    CAST(sandbox_image_digest AS VARCHAR) AS sandbox_image_digest, \
    CAST(memory_references AS VARCHAR) AS memory_references, \
    CAST(secret_ids_bound AS VARCHAR) AS secret_ids_bound, \
    secret_names_bound, \
    CAST(prompt_bundle_s3_key AS VARCHAR) AS prompt_bundle_s3_key, \
    CAST(prompt_bundle_sha256 AS VARCHAR) AS prompt_bundle_sha256, \
    CAST(prompt_bundle_size_bytes AS VARCHAR) AS prompt_bundle_size_bytes";

pub(super) async fn get_run_manifest(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Runs, run_id)
            .await?
    else {
        return Err(AuthError::not_found("run not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(run) = fetch_run(&client, run_id).await? else {
        return Err(AuthError::not_found("run not found"));
    };
    ctx.require_can_read_project(run.project_id)?;
    if run.source_erased {
        return Err(AuthError::new(
            410,
            "FROZEN_ARTIFACT_ERASED",
            "the source artifacts of this run were erased",
        ));
    }
    let sql = format!("SELECT {MANIFEST_COLUMNS} FROM context_manifests WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&run_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    let Some(row) = rows.first() else {
        return Err(AuthError::new(
            404,
            "CONTEXT_MANIFEST_NOT_AVAILABLE",
            "the run has no finalized context manifest yet",
        ));
    };
    let snapshot_tx_id =
        parse_optional_i64_text(row_optional_text(row, "snapshot_tx_id")?, "snapshot_tx_id")?;
    let prompt_bundle_size_bytes = parse_optional_i64_text(
        row_optional_text(row, "prompt_bundle_size_bytes")?,
        "prompt_bundle_size_bytes",
    )?;
    let manifest = ContextManifestView {
        id: parse_uuid_text(&row_text(row, "id")?, "manifest id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        run_id: parse_uuid_text(&row_text(row, "run_id")?, "run_id")?,
        assigned_node_id: parse_optional_uuid_text(
            row_optional_text(row, "assigned_node_id")?,
            "assigned_node_id",
        )?,
        snapshot_system_time: row_optional_text(row, "snapshot_system_time")?,
        snapshot_valid_time: row_optional_text(row, "snapshot_valid_time")?,
        snapshot_tx_id,
        task_version: row_i64(row, "task_version")?,
        agent_profile_version: row_i64(row, "agent_profile_version")?,
        skill_bundles_pinned: parse_json_or_null(
            row_optional_text(row, "skill_bundles_pinned")?,
            "skill_bundles_pinned",
        )?,
        skills_lock_sha256: row_optional_text(row, "skills_lock_sha256")?,
        agent_config_snapshot_s3_key: row_optional_text(row, "agent_config_snapshot_s3_key")?,
        agent_config_sha256: row_optional_text(row, "agent_config_sha256")?,
        required_isolation_tier: row_text(row, "required_isolation_tier")?,
        selected_sandbox_runtime: row_text(row, "selected_sandbox_runtime")?,
        sandbox_attestation_status: row_text(row, "sandbox_attestation_status")?,
        effective_sandbox_policy_s3_key: row_optional_text(row, "effective_sandbox_policy_s3_key")?,
        sandbox_policy_sha256: row_optional_text(row, "sandbox_policy_sha256")?,
        workspace_repositories: parse_json_or_null(
            row_optional_text(row, "workspace_repositories")?,
            "workspace_repositories",
        )?,
        sandbox_image_digest: row_optional_text(row, "sandbox_image_digest")?,
        memory_references: parse_json_or_null(
            row_optional_text(row, "memory_references")?,
            "memory_references",
        )?,
        secret_ids_bound: parse_json_or_null(
            row_optional_text(row, "secret_ids_bound")?,
            "secret_ids_bound",
        )?,
        secret_names_bound: row_optional_string_array(row, "secret_names_bound")?,
        prompt_bundle_s3_key: row_optional_text(row, "prompt_bundle_s3_key")?,
        prompt_bundle_sha256: row_optional_text(row, "prompt_bundle_sha256")?,
        prompt_bundle_size_bytes,
    };
    Ok((StatusCode::OK, Json(manifest)).into_response())
}

#[derive(Debug, Serialize)]
pub(super) struct AuditEventView {
    id: Uuid,
    organization_id: Uuid,
    actor_type: String,
    actor_id: Option<Uuid>,
    action: String,
    resource_type: String,
    resource_id: Option<Uuid>,
    decision: String,
    client_ip_hmac: String,
    metadata: Value,
    recorded_system_from: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct AuditEventListResponse {
    items: Vec<AuditEventView>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AuditQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resource_type: Option<String>,
    #[serde(default)]
    resource_id: Option<Uuid>,
    #[serde(default)]
    limit: Option<u32>,
}

pub(super) async fn list_audit_events(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let limit = query.limit.unwrap_or(100).clamp(1, 200);
    let organizations = crate::auth_context::scoped_organization_ids(
        &service.pools,
        &service.signer,
        identity.user_id,
        query.organization_id,
    )
    .await?;
    let mut items = Vec::new();
    let mut saw_requested = query.organization_id.is_none();
    for organization_id in organizations {
        let Ok((ctx, _)) =
            load_organization_snapshot(&service, identity.user_id, organization_id).await
        else {
            continue;
        };
        let allowed = ctx.organization_role
            == crate::auth_context::OrganizationRole::OrganizationAuditor
            || ctx.organization_role.is_admin_or_owner();
        if !allowed {
            if query.organization_id.is_some() {
                return Err(AuthError::forbidden(
                    "AUDIT_ACCESS_DENIED",
                    "organization_auditor or organization_admin+ role is required to read audit events",
                ));
            }
            continue;
        }
        saw_requested = true;
        let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
        let mut sql = format!(
            "SELECT CAST(_id AS VARCHAR) AS id, CAST(organization_id AS VARCHAR) AS organization_id, \
             CAST(actor_type AS VARCHAR) AS actor_type, CAST(actor_id AS VARCHAR) AS actor_id, \
             CAST(action AS VARCHAR) AS action, CAST(resource_type AS VARCHAR) AS resource_type, \
             CAST(resource_id AS VARCHAR) AS resource_id, CAST(decision AS VARCHAR) AS decision, \
             CAST(client_ip_hmac AS VARCHAR) AS client_ip_hmac, \
             CAST(metadata AS VARCHAR) AS metadata, \
             CAST(_system_from AS VARCHAR) AS recorded_system_from \
             FROM audit_events WHERE organization_id = {}",
            uuid_literal(organization_id.as_uuid())
        );
        if let Some(action) = query.action.as_deref() {
            sql.push_str(&format!(" AND action = {}", sql_literal(action)));
        }
        if let Some(resource_type) = query.resource_type.as_deref() {
            sql.push_str(&format!(
                " AND resource_type = {}",
                sql_literal(resource_type)
            ));
        }
        if let Some(resource_id) = query.resource_id {
            sql.push_str(&format!(" AND resource_id = {}", uuid_literal(resource_id)));
        }
        sql.push_str(&format!(
            " ORDER BY _system_from DESC, _id DESC LIMIT {limit}"
        ));
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            items.push(AuditEventView {
                id: parse_uuid_text(&row_text(&row, "id")?, "audit id")?,
                organization_id: parse_uuid_text(
                    &row_text(&row, "organization_id")?,
                    "organization_id",
                )?,
                actor_type: row_text(&row, "actor_type")?,
                actor_id: parse_optional_uuid_text(
                    row_optional_text(&row, "actor_id")?,
                    "actor_id",
                )?,
                action: row_text(&row, "action")?,
                resource_type: row_text(&row, "resource_type")?,
                resource_id: parse_optional_uuid_text(
                    row_optional_text(&row, "resource_id")?,
                    "resource_id",
                )?,
                decision: row_text(&row, "decision")?,
                client_ip_hmac: row_text(&row, "client_ip_hmac")?,
                metadata: parse_json_or_null(row_optional_text(&row, "metadata")?, "metadata")?,
                recorded_system_from: row_optional_text(&row, "recorded_system_from")?,
            });
        }
    }
    if !saw_requested {
        return Err(AuthError::forbidden(
            "AUDIT_ACCESS_DENIED",
            "organization_auditor or organization_admin+ role is required to read audit events",
        ));
    }
    Ok((StatusCode::OK, Json(AuditEventListResponse { items })).into_response())
}

// Keep a small reference to helpers only used by sibling modules.
#[allow(dead_code)]
fn _keep_imports() {
    let _ = (
        SandboxPolicy::default(),
        json_response,
        optional_uuid_literal,
        parse_json_body as fn(&Bytes) -> Result<serde_json::Value, AuthError>,
    );
}
