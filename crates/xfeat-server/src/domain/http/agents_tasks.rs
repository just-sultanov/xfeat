//! Agents, tasks, task dependencies and DAG version scopes.

use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use xfeat_core::{AgentRuntimeKind, NodeSelector, SandboxPolicy, TaskStatus};
use xfeat_xtdb::{
    AuditEventInput, IdempotentTaskDependencyOutcome, IdempotentTaskDependencyRemovalOutcome,
    MAX_DAG_CAS_ATTEMPTS, TaskDependencyOutcome, TaskDependencyRemovalOutcome,
    TaskDependencyRemovalRequest, TaskDependencyRequest,
    add_task_dependency as xtdb_add_task_dependency, add_task_dependency_idempotent,
    dag_cas_backoff, remove_task_dependency as xtdb_remove_task_dependency,
    remove_task_dependency_idempotent,
};

use super::projects::{ProjectView, dag_version, fetch_project};
use super::{
    DomainMutation, DomainMutationHttpOutcome, RecordTable, audit_ip_hmac,
    execute_domain_mutation_http, execute_domain_mutation_http_attempt,
    find_record_organization_in_table, idempotency_key_header, idempotency_key_mismatch_error,
    idempotency_ttl_duration, json_response, load_context_snapshot, load_organization_snapshot,
    map_app_error, map_xtdb_error, optional_uuid_literal, organization_sandbox_policy,
    parse_bool_text, parse_json_body, parse_json_text, parse_optional_uuid_text,
    parse_sandbox_policy, parse_uuid_text, policy_floor, replayed_idempotency_response,
    resolve_single_organization, row_i64, row_optional_text, row_text, sql_literal, uuid_literal,
    xtdb_client_for,
};
use crate::auth::AuthError;
use crate::auth_context::AuthContext;
use crate::domain::http::projects::{is_team_lead, team_exists};
use crate::domain::http::secret_proxy_validation::{
    SecretBindingScope, validate_secret_proxy_bindings_for_policy,
};
use crate::iam::IamService;
use crate::idempotency::{build_domain_idempotency_request, validate_idempotency_key};

fn require_can_manage_agent(
    ctx: &AuthContext,
    project_id: Option<Uuid>,
    team_lead: bool,
    organization_id: xfeat_core::OrganizationId,
) -> Result<(), AuthError> {
    ctx.require_not_auditor()?;
    if ctx.organization_role.is_admin_or_owner() {
        return Ok(());
    }
    let _ = organization_id;
    match project_id {
        Some(project_id) => ctx.require_can_manage_project(project_id),
        None if team_lead => Ok(()),
        None => Err(AuthError::forbidden(
            "TEAM_LEAD_REQUIRED",
            "project_admin+ or a team_lead of the owner team is required for an agent profile",
        )),
    }
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AgentView {
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) owner_team_id: Uuid,
    pub(super) project_id: Option<Uuid>,
    pub(super) name: String,
    pub(super) profile_version: i64,
    pub(super) gitops_source_url: Option<String>,
    pub(super) agent_runtime_kind: String,
    pub(super) model_id: Option<String>,
    pub(super) sandbox_image: Option<String>,
    pub(super) node_selector: Value,
    pub(super) sandbox_policy: Value,
    pub(super) skill_references: Value,
    pub(super) skills_lock_sha256: Option<String>,
    pub(super) default_repositories: Value,
    pub(super) capabilities: Value,
    pub(super) delegation_policy: String,
    pub(super) allowed_caller_project_ids: Value,
    pub(super) system_prompt_sha256: Option<String>,
    pub(super) is_active: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct AgentListResponse {
    items: Vec<AgentView>,
}

const AGENT_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(owner_team_id AS VARCHAR) AS owner_team_id, CAST(project_id AS VARCHAR) AS project_id, \
    CAST(name AS VARCHAR) AS name, CAST(profile_version AS BIGINT) AS profile_version, \
    CAST(gitops_source_url AS VARCHAR) AS gitops_source_url, \
    CAST(agent_runtime_kind AS VARCHAR) AS agent_runtime_kind, \
    CAST(model_id AS VARCHAR) AS model_id, CAST(sandbox_image AS VARCHAR) AS sandbox_image, \
    CAST(node_selector AS VARCHAR) AS node_selector, \
    CAST(sandbox_policy AS VARCHAR) AS sandbox_policy, \
    CAST(skill_references AS VARCHAR) AS skill_references, \
    CAST(skills_lock_sha256 AS VARCHAR) AS skills_lock_sha256, \
    CAST(default_repositories AS VARCHAR) AS default_repositories, \
    CAST(capabilities AS VARCHAR) AS capabilities, \
    CAST(delegation_policy AS VARCHAR) AS delegation_policy, \
    CAST(allowed_caller_project_ids AS VARCHAR) AS allowed_caller_project_ids, \
    CAST(system_prompt_sha256 AS VARCHAR) AS system_prompt_sha256, \
    CAST(is_active AS VARCHAR) AS is_active";

fn agent_from_row(row: &tokio_postgres::Row) -> Result<AgentView, AuthError> {
    Ok(AgentView {
        id: parse_uuid_text(&row_text(row, "id")?, "agent id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        owner_team_id: parse_uuid_text(&row_text(row, "owner_team_id")?, "owner_team_id")?,
        project_id: parse_optional_uuid_text(row_optional_text(row, "project_id")?, "project_id")?,
        name: row_text(row, "name")?,
        profile_version: row_i64(row, "profile_version")?,
        gitops_source_url: row_optional_text(row, "gitops_source_url")?,
        agent_runtime_kind: row_text(row, "agent_runtime_kind")?,
        model_id: row_optional_text(row, "model_id")?,
        sandbox_image: row_optional_text(row, "sandbox_image")?,
        node_selector: parse_json_text(&row_text(row, "node_selector")?, "node_selector")?,
        sandbox_policy: parse_json_text(&row_text(row, "sandbox_policy")?, "sandbox_policy")?,
        skill_references: parse_json_text(&row_text(row, "skill_references")?, "skill_references")?,
        skills_lock_sha256: row_optional_text(row, "skills_lock_sha256")?,
        default_repositories: parse_json_text(
            &row_text(row, "default_repositories")?,
            "default_repositories",
        )?,
        capabilities: parse_json_text(&row_text(row, "capabilities")?, "capabilities")?,
        delegation_policy: row_text(row, "delegation_policy")?,
        allowed_caller_project_ids: parse_json_text(
            &row_text(row, "allowed_caller_project_ids")?,
            "allowed_caller_project_ids",
        )?,
        system_prompt_sha256: row_optional_text(row, "system_prompt_sha256")?,
        is_active: parse_bool_text(&row_text(row, "is_active")?, "is_active")?,
    })
}

pub(super) async fn fetch_agent(
    client: &xfeat_xtdb::XtdbClient,
    agent_id: Uuid,
) -> Result<Option<AgentView>, AuthError> {
    let sql = format!("SELECT {AGENT_COLUMNS} FROM agents WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&agent_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    rows.first().map(agent_from_row).transpose()
}

pub(super) async fn fetch_agents_for_organization(
    client: &xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
) -> Result<Vec<AgentView>, AuthError> {
    let sql = format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE organization_id = {} ORDER BY name, _id",
        uuid_literal(organization_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    rows.iter().map(agent_from_row).collect()
}

fn validate_allowed_caller_projects(
    value: &Value,
    delegation_policy: &str,
) -> Result<Value, AuthError> {
    let entries = value
        .as_array()
        .ok_or_else(|| AuthError::validation("allowed_caller_project_ids must be an array"))?;
    for entry in entries {
        let text = entry.as_str().ok_or_else(|| {
            AuthError::validation("allowed_caller_project_ids entries must be UUID strings")
        })?;
        Uuid::parse_str(text)
            .map_err(|error| AuthError::validation(format!("invalid project id: {error}")))?;
    }
    if delegation_policy == "auto_accept" && entries.is_empty() {
        return Err(AuthError::validation(
            "delegation_policy=auto_accept requires a non-empty allowed_caller_project_ids allowlist",
        ));
    }
    Ok(value.clone())
}

fn validate_delegation_policy(value: &str) -> Result<(), AuthError> {
    if matches!(value, "auto_accept" | "require_team_approval" | "team_only") {
        Ok(())
    } else {
        Err(AuthError::validation(
            "delegation_policy must be auto_accept, require_team_approval or team_only",
        ))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateAgentRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    owner_team_id: Uuid,
    #[serde(default)]
    project_id: Option<Uuid>,
    name: String,
    #[serde(default)]
    gitops_source_url: Option<String>,
    agent_runtime_kind: String,
    #[serde(default)]
    model_id: Option<String>,
    #[serde(default)]
    sandbox_image: Option<String>,
    #[serde(default)]
    node_selector: Option<Value>,
    #[serde(default)]
    sandbox_policy: Option<Value>,
    #[serde(default)]
    skill_references: Option<Value>,
    #[serde(default)]
    skills_lock_sha256: Option<String>,
    #[serde(default)]
    default_repositories: Option<Value>,
    #[serde(default)]
    capabilities: Option<Value>,
    #[serde(default)]
    delegation_policy: Option<String>,
    #[serde(default)]
    allowed_caller_project_ids: Option<Value>,
    #[serde(default)]
    system_prompt_sha256: Option<String>,
    #[serde(default)]
    is_active: Option<bool>,
}

fn validate_agent_node_selector(
    value: Option<Value>,
    runtime_kind: AgentRuntimeKind,
) -> Result<(Value, NodeSelector), AuthError> {
    let value = value.unwrap_or_else(|| json!({}));
    let mut selector: NodeSelector = serde_json::from_value(value.clone())
        .map_err(|error| AuthError::validation(format!("invalid node_selector: {error}")))?;
    if let Some(selected) = selector.agent_runtime_kind
        && selected != runtime_kind
    {
        return Err(AuthError::new(
            422,
            "NODE_SELECTOR_CONFLICT",
            "agent node_selector.agent_runtime_kind conflicts with agents.agent_runtime_kind",
        ));
    }
    selector.agent_runtime_kind = Some(runtime_kind);
    Ok((serde_json::to_value(&selector)?, selector))
}

fn validate_agent_policy_layers(
    floor: &SandboxPolicy,
    organization_policy: &SandboxPolicy,
    project_policy: Option<&SandboxPolicy>,
    agent_policy: &SandboxPolicy,
) -> Result<SandboxPolicy, AuthError> {
    let mut layers = vec![floor.clone(), organization_policy.clone()];
    if let Some(project_policy) = project_policy {
        layers.push(project_policy.clone());
    }
    layers.push(agent_policy.clone());
    SandboxPolicy::merge_floor_layers(&layers).map_err(map_app_error)
}

pub(super) async fn create_agent(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateAgentRequest = parse_json_body(&body)?;
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 200 {
        return Err(AuthError::validation("name must be 1..=200 characters"));
    }
    let runtime_kind = AgentRuntimeKind::parse(&request.agent_runtime_kind)
        .map_err(|error| AuthError::new(error.http_status(), error.code(), error.message()))?;
    let delegation_policy = request
        .delegation_policy
        .unwrap_or_else(|| "require_team_approval".to_string());
    validate_delegation_policy(&delegation_policy)?;
    let allowed_caller_project_ids = request
        .allowed_caller_project_ids
        .unwrap_or_else(|| json!([]));
    let allowed_caller_project_ids =
        validate_allowed_caller_projects(&allowed_caller_project_ids, &delegation_policy)?;
    let organization_id =
        resolve_single_organization(&service, identity.user_id, request.organization_id).await?;
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
    if !team_exists(&client, organization_id.as_uuid(), request.owner_team_id).await? {
        return Err(AuthError::not_found("owner team not found"));
    }
    let team_lead = is_team_lead(
        &service,
        identity.user_id,
        organization_id,
        request.owner_team_id,
    )
    .await?;
    require_can_manage_agent(&ctx, request.project_id, team_lead, organization_id)?;
    let project_policy = match request.project_id {
        Some(project_id) => {
            let Some(project) = fetch_project(&client, project_id).await? else {
                return Err(AuthError::not_found("project not found"));
            };
            Some(parse_sandbox_policy(
                &project.sandbox_policy,
                "project sandbox_policy",
            )?)
        }
        None => None,
    };
    let floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let agent_policy = match request.sandbox_policy {
        Some(value) => parse_sandbox_policy(&value, "sandbox_policy")?,
        None => xfeat_core::SandboxPolicy::default(),
    };
    let _ = validate_agent_policy_layers(
        &floor,
        &organization_policy,
        project_policy.as_ref(),
        &agent_policy,
    )?;
    validate_secret_proxy_bindings_for_policy(
        &service,
        identity.user_id,
        organization_id.as_uuid(),
        match request.project_id {
            Some(project_id) => SecretBindingScope::Project(project_id),
            None => SecretBindingScope::Organization,
        },
        &agent_policy,
    )
    .await?;
    let (node_selector, _selector) =
        validate_agent_node_selector(request.node_selector, runtime_kind)?;
    let default_repositories = request.default_repositories.unwrap_or_else(|| json!([]));
    let skill_references = request.skill_references.unwrap_or_else(|| json!([]));
    let capabilities = request.capabilities.unwrap_or_else(|| json!({}));
    let sandbox_policy = serde_json::to_value(&agent_policy)?;
    let agent_id = Uuid::now_v7();
    let view = AgentView {
        id: agent_id,
        organization_id: organization_id.as_uuid(),
        owner_team_id: request.owner_team_id,
        project_id: request.project_id,
        name: name.to_string(),
        profile_version: 1,
        gitops_source_url: request.gitops_source_url,
        agent_runtime_kind: runtime_kind.as_str().to_string(),
        model_id: request.model_id,
        sandbox_image: request.sandbox_image,
        node_selector: node_selector.clone(),
        sandbox_policy: sandbox_policy.clone(),
        skill_references,
        skills_lock_sha256: request.skills_lock_sha256,
        default_repositories,
        capabilities,
        delegation_policy,
        allowed_caller_project_ids,
        system_prompt_sha256: request.system_prompt_sha256,
        is_active: request.is_active.unwrap_or(true),
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "INSERT INTO agents RECORDS {{ _id: {}, organization_id: {}, owner_team_id: {}, \
         project_id: {}, name: {}, profile_version: 1::BIGINT, gitops_source_url: {}, \
         agent_runtime_kind: {}, model_id: {}, sandbox_image: {}, node_selector: {}, \
         sandbox_policy: {}, skill_references: {}, skills_lock_sha256: {}, \
         default_repositories: {}, capabilities: {}, delegation_policy: {}, \
         allowed_caller_project_ids: {}, system_prompt_sha256: {}, is_active: {} }};",
        uuid_literal(agent_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(request.owner_team_id),
        optional_uuid_literal(request.project_id),
        sql_literal(name),
        optional_string_literal(view.gitops_source_url.as_deref()),
        sql_literal(runtime_kind.as_str()),
        optional_string_literal(view.model_id.as_deref()),
        optional_string_literal(view.sandbox_image.as_deref()),
        sql_literal(&serde_json::to_string(&node_selector)?),
        sql_literal(&serde_json::to_string(&sandbox_policy)?),
        sql_literal(&serde_json::to_string(&view.skill_references)?),
        optional_string_literal(view.skills_lock_sha256.as_deref()),
        sql_literal(&serde_json::to_string(&view.default_repositories)?),
        sql_literal(&serde_json::to_string(&view.capabilities)?),
        sql_literal(&view.delegation_policy),
        sql_literal(&serde_json::to_string(&view.allowed_caller_project_ids)?),
        optional_string_literal(view.system_prompt_sha256.as_deref()),
        view.is_active,
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "agent",
        agent_id,
        "agent.created",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "agent.create",
        "agent",
        agent_id,
        audit_ip_hmac(&service, &peer),
        json!({ "name": name }).to_string(),
    )];
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: "/v1/agents",
        headers: &headers,
        request_body: &body,
        entity_type: "agent",
        entity_id: agent_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "AGENT_CONFLICT",
        conflict_message: "agent mutation conflicted",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

fn optional_string_literal(value: Option<&str>) -> String {
    value.map(sql_literal).unwrap_or_else(|| "NULL".to_string())
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AgentsQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

pub(super) async fn list_agents(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<AgentsQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organizations = crate::auth_context::scoped_organization_ids(
        &service.pools,
        &service.signer,
        identity.user_id,
        query.organization_id,
    )
    .await?;
    let explicit_organization = query.organization_id.is_some();
    let mut items = Vec::new();
    for organization_id in organizations {
        match load_context_snapshot(&service, identity.user_id, organization_id).await {
            Ok(_) => {}
            Err(error) if explicit_organization => return Err(error),
            Err(_) => continue,
        }
        let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
        items.extend(fetch_agents_for_organization(&client, organization_id.as_uuid()).await?);
    }
    Ok((StatusCode::OK, Json(AgentListResponse { items })).into_response())
}

pub(super) async fn get_agent(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(agent_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let Some((organization_id, client)) = find_record_organization_in_table(
        &service,
        identity.user_id,
        RecordTable::Agents,
        agent_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("agent not found"));
    };
    let _ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(agent) = fetch_agent(&client, agent_id).await? else {
        return Err(AuthError::not_found("agent not found"));
    };
    Ok((StatusCode::OK, Json(agent)).into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateAgentRequest {
    #[serde(default)]
    project_id: Option<Option<Uuid>>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    gitops_source_url: Option<Option<String>>,
    #[serde(default)]
    agent_runtime_kind: Option<String>,
    #[serde(default)]
    model_id: Option<Option<String>>,
    #[serde(default)]
    sandbox_image: Option<Option<String>>,
    #[serde(default)]
    node_selector: Option<Value>,
    #[serde(default)]
    sandbox_policy: Option<Value>,
    #[serde(default)]
    skill_references: Option<Value>,
    #[serde(default)]
    skills_lock_sha256: Option<Option<String>>,
    #[serde(default)]
    default_repositories: Option<Value>,
    #[serde(default)]
    capabilities: Option<Value>,
    #[serde(default)]
    delegation_policy: Option<String>,
    #[serde(default)]
    allowed_caller_project_ids: Option<Value>,
    #[serde(default)]
    system_prompt_sha256: Option<Option<String>>,
    #[serde(default)]
    is_active: Option<bool>,
}

pub(super) async fn update_agent(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(agent_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateAgentRequest = parse_json_body(&body)?;
    let Some((organization_id, client)) = find_record_organization_in_table(
        &service,
        identity.user_id,
        RecordTable::Agents,
        agent_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("agent not found"));
    };
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(current) = fetch_agent(&client, agent_id).await? else {
        return Err(AuthError::not_found("agent not found"));
    };
    let team_lead = is_team_lead(
        &service,
        identity.user_id,
        organization_id,
        current.owner_team_id,
    )
    .await?;
    require_can_manage_agent(&ctx, current.project_id, team_lead, organization_id)?;
    let name = match request.name {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.chars().count() > 200 {
                return Err(AuthError::validation("name must be 1..=200 characters"));
            }
            trimmed.to_string()
        }
        None => current.name.clone(),
    };
    let project_id = match request.project_id {
        Some(value) => value,
        None => current.project_id,
    };
    if project_id != current.project_id {
        require_can_manage_agent(&ctx, project_id, team_lead, organization_id)?;
    }
    let project_policy = match project_id {
        Some(project_id) => {
            let Some(project) = fetch_project(&client, project_id).await? else {
                return Err(AuthError::not_found("project not found"));
            };
            Some(parse_sandbox_policy(
                &project.sandbox_policy,
                "project sandbox_policy",
            )?)
        }
        None => None,
    };
    let runtime_text = request
        .agent_runtime_kind
        .unwrap_or_else(|| current.agent_runtime_kind.clone());
    let runtime_kind = AgentRuntimeKind::parse(&runtime_text)
        .map_err(|error| AuthError::new(error.http_status(), error.code(), error.message()))?;
    let delegation_policy = request
        .delegation_policy
        .unwrap_or_else(|| current.delegation_policy.clone());
    validate_delegation_policy(&delegation_policy)?;
    let allowed_caller_project_ids = request
        .allowed_caller_project_ids
        .unwrap_or_else(|| current.allowed_caller_project_ids.clone());
    let allowed_caller_project_ids =
        validate_allowed_caller_projects(&allowed_caller_project_ids, &delegation_policy)?;
    let node_selector_value = request
        .node_selector
        .unwrap_or_else(|| current.node_selector.clone());
    let (node_selector, _selector) =
        validate_agent_node_selector(Some(node_selector_value), runtime_kind)?;
    let floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let agent_policy = match request.sandbox_policy {
        Some(value) => parse_sandbox_policy(&value, "sandbox_policy")?,
        None => parse_sandbox_policy(&current.sandbox_policy, "stored sandbox_policy")?,
    };
    let _ = validate_agent_policy_layers(
        &floor,
        &organization_policy,
        project_policy.as_ref(),
        &agent_policy,
    )?;
    validate_secret_proxy_bindings_for_policy(
        &service,
        identity.user_id,
        organization_id.as_uuid(),
        match project_id {
            Some(project_id) => SecretBindingScope::Project(project_id),
            None => SecretBindingScope::Organization,
        },
        &agent_policy,
    )
    .await?;
    let sandbox_policy = serde_json::to_value(&agent_policy)?;
    let view = AgentView {
        id: agent_id,
        organization_id: organization_id.as_uuid(),
        owner_team_id: current.owner_team_id,
        project_id,
        name,
        profile_version: current.profile_version + 1,
        gitops_source_url: request
            .gitops_source_url
            .unwrap_or(current.gitops_source_url),
        agent_runtime_kind: runtime_kind.as_str().to_string(),
        model_id: request.model_id.unwrap_or(current.model_id),
        sandbox_image: request.sandbox_image.unwrap_or(current.sandbox_image),
        node_selector: node_selector.clone(),
        sandbox_policy: sandbox_policy.clone(),
        skill_references: request.skill_references.unwrap_or(current.skill_references),
        skills_lock_sha256: request
            .skills_lock_sha256
            .unwrap_or(current.skills_lock_sha256),
        default_repositories: request
            .default_repositories
            .unwrap_or(current.default_repositories),
        capabilities: request.capabilities.unwrap_or(current.capabilities),
        delegation_policy,
        allowed_caller_project_ids,
        system_prompt_sha256: request
            .system_prompt_sha256
            .unwrap_or(current.system_prompt_sha256),
        is_active: request.is_active.unwrap_or(current.is_active),
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM agents WHERE _id = {}), 'agent not found'; \
         UPDATE agents SET project_id = {}, name = {}, profile_version = {}::BIGINT, \
         gitops_source_url = {}, agent_runtime_kind = {}, model_id = {}, sandbox_image = {}, \
         node_selector = {}, sandbox_policy = {}, skill_references = {}, \
         skills_lock_sha256 = {}, default_repositories = {}, capabilities = {}, \
         delegation_policy = {}, allowed_caller_project_ids = {}, system_prompt_sha256 = {}, \
         is_active = {} WHERE _id = {};",
        uuid_literal(agent_id),
        optional_uuid_literal(view.project_id),
        sql_literal(&view.name),
        view.profile_version,
        optional_string_literal(view.gitops_source_url.as_deref()),
        sql_literal(&view.agent_runtime_kind),
        optional_string_literal(view.model_id.as_deref()),
        optional_string_literal(view.sandbox_image.as_deref()),
        sql_literal(&serde_json::to_string(&node_selector)?),
        sql_literal(&serde_json::to_string(&sandbox_policy)?),
        sql_literal(&serde_json::to_string(&view.skill_references)?),
        optional_string_literal(view.skills_lock_sha256.as_deref()),
        sql_literal(&serde_json::to_string(&view.default_repositories)?),
        sql_literal(&serde_json::to_string(&view.capabilities)?),
        sql_literal(&view.delegation_policy),
        sql_literal(&serde_json::to_string(&view.allowed_caller_project_ids)?),
        optional_string_literal(view.system_prompt_sha256.as_deref()),
        view.is_active,
        uuid_literal(agent_id),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "agent",
        agent_id,
        "agent.updated",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "agent.update",
        "agent",
        agent_id,
        audit_ip_hmac(&service, &peer),
        json!({ "name": view.name }).to_string(),
    )];
    let path = format!("/v1/agents/{agent_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "PATCH",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "agent",
        entity_id: agent_id,
        response_status: 200,
        response_body: &response_body,
        conflict_code: "AGENT_NOT_FOUND",
        conflict_message: "agent not found",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

pub(super) async fn delete_agent(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(agent_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, client)) = find_record_organization_in_table(
        &service,
        identity.user_id,
        RecordTable::Agents,
        agent_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("agent not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(current) = fetch_agent(&client, agent_id).await? else {
        return Err(AuthError::not_found("agent not found"));
    };
    let team_lead = is_team_lead(
        &service,
        identity.user_id,
        organization_id,
        current.owner_team_id,
    )
    .await?;
    require_can_manage_agent(&ctx, current.project_id, team_lead, organization_id)?;
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM agents WHERE _id = {}), 'agent not found'; \
         UPDATE agents SET is_active = false WHERE _id = {};",
        uuid_literal(agent_id),
        uuid_literal(agent_id),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "agent",
        agent_id,
        "agent.deactivated",
        ctx.organization_member_id.as_uuid(),
        json!({ "id": agent_id, "is_active": false }).to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "agent.deactivate",
        "agent",
        agent_id,
        audit_ip_hmac(&service, &peer),
        json!({ "name": current.name }).to_string(),
    )];
    let path = format!("/v1/agents/{agent_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "DELETE",
        path: &path,
        headers: &headers,
        request_body: &[],
        entity_type: "agent",
        entity_id: agent_id,
        response_status: 204,
        response_body: &Value::Null,
        conflict_code: "AGENT_NOT_FOUND",
        conflict_message: "agent not found",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TaskView {
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) project_id: Uuid,
    pub(super) parent_task_id: Option<Uuid>,
    pub(super) title: String,
    pub(super) description: Option<String>,
    pub(super) status: String,
    pub(super) priority: i32,
    pub(super) assigned_agent_id: Option<Uuid>,
    pub(super) node_selector: Value,
    pub(super) retry_on_agent_error: bool,
    pub(super) created_by_organization_member_id: Uuid,
    pub(super) version: i64,
}

#[derive(Debug, Serialize)]
pub(super) struct TaskListResponse {
    items: Vec<TaskView>,
}

const TASK_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(project_id AS VARCHAR) AS project_id, \
    CAST(parent_task_id AS VARCHAR) AS parent_task_id, CAST(title AS VARCHAR) AS title, \
    CAST(description AS VARCHAR) AS description, CAST(status AS VARCHAR) AS status, \
    CAST(priority AS BIGINT) AS priority, \
    CAST(assigned_agent_id AS VARCHAR) AS assigned_agent_id, \
    CAST(node_selector AS VARCHAR) AS node_selector, \
    CAST(retry_on_agent_error AS VARCHAR) AS retry_on_agent_error, \
    CAST(created_by_organization_member_id AS VARCHAR) AS created_by_organization_member_id, \
    CAST(version AS BIGINT) AS version";

pub(super) fn task_from_row(row: &tokio_postgres::Row) -> Result<TaskView, AuthError> {
    Ok(TaskView {
        id: parse_uuid_text(&row_text(row, "id")?, "task id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        project_id: parse_uuid_text(&row_text(row, "project_id")?, "project_id")?,
        parent_task_id: parse_optional_uuid_text(
            row_optional_text(row, "parent_task_id")?,
            "parent_task_id",
        )?,
        title: row_text(row, "title")?,
        description: row_optional_text(row, "description")?,
        status: row_text(row, "status")?,
        priority: i32::try_from(row_i64(row, "priority")?)
            .map_err(|_| AuthError::internal("task priority overflow"))?,
        assigned_agent_id: parse_optional_uuid_text(
            row_optional_text(row, "assigned_agent_id")?,
            "assigned_agent_id",
        )?,
        node_selector: parse_json_text(&row_text(row, "node_selector")?, "node_selector")?,
        retry_on_agent_error: parse_bool_text(
            &row_text(row, "retry_on_agent_error")?,
            "retry_on_agent_error",
        )?,
        created_by_organization_member_id: parse_uuid_text(
            &row_text(row, "created_by_organization_member_id")?,
            "created_by_organization_member_id",
        )?,
        version: row_i64(row, "version")?,
    })
}

pub(super) async fn fetch_task(
    client: &xfeat_xtdb::XtdbClient,
    task_id: Uuid,
) -> Result<Option<TaskView>, AuthError> {
    let sql = format!("SELECT {TASK_COLUMNS} FROM tasks WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&task_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    rows.first().map(task_from_row).transpose()
}

fn validate_task_selector(
    value: Option<Value>,
    agent_kind: Option<&str>,
) -> Result<(Value, NodeSelector), AuthError> {
    let value = value.unwrap_or_else(|| json!({}));
    let selector: NodeSelector = serde_json::from_value(value.clone())
        .map_err(|error| AuthError::validation(format!("invalid node_selector: {error}")))?;
    if let (Some(task_kind), Some(agent_kind)) = (selector.agent_runtime_kind, agent_kind)
        && task_kind.as_str() != agent_kind
    {
        return Err(AuthError::new(
            422,
            "NODE_SELECTOR_CONFLICT",
            "task node_selector.agent_runtime_kind conflicts with the assigned agent",
        ));
    }
    Ok((serde_json::to_value(&selector)?, selector))
}

pub(super) async fn validate_task_references(
    client: &xfeat_xtdb::XtdbClient,
    project_id: Uuid,
    parent_task_id: Option<Uuid>,
    assigned_agent_id: Option<Uuid>,
    node_selector: Option<&NodeSelector>,
) -> Result<Option<String>, AuthError> {
    if let Some(parent_task_id) = parent_task_id {
        let Some(parent) = fetch_task(client, parent_task_id).await? else {
            return Err(AuthError::not_found("parent task not found"));
        };
        if parent.project_id != project_id {
            return Err(AuthError::new(
                422,
                "CROSS_PROJECT_TASK_REFERENCE",
                "parent_task_id must belong to the same project",
            ));
        }
    }
    let mut agent_kind = None;
    if let Some(agent_id) = assigned_agent_id {
        let Some(agent) = fetch_agent(client, agent_id).await? else {
            return Err(AuthError::not_found("assigned agent not found"));
        };
        if let Some(agent_project_id) = agent.project_id
            && agent_project_id != project_id
        {
            return Err(AuthError::new(
                422,
                "CROSS_PROJECT_AGENT",
                "assigned_agent_id belongs to another project",
            ));
        }
        if !agent.is_active {
            return Err(AuthError::validation("assigned agent is inactive"));
        }
        if let Some(selector) = node_selector
            && let Some(task_kind) = selector.agent_runtime_kind
            && task_kind.as_str() != agent.agent_runtime_kind
        {
            return Err(AuthError::new(
                422,
                "NODE_SELECTOR_CONFLICT",
                "task node_selector.agent_runtime_kind conflicts with the assigned agent",
            ));
        }
        agent_kind = Some(agent.agent_runtime_kind);
    }
    Ok(agent_kind)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateTaskRequest {
    project_id: Uuid,
    #[serde(default)]
    parent_task_id: Option<Uuid>,
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    assigned_agent_id: Option<Uuid>,
    #[serde(default)]
    node_selector: Option<Value>,
    #[serde(default)]
    retry_on_agent_error: Option<bool>,
}

pub(super) async fn create_task(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateTaskRequest = parse_json_body(&body)?;
    let title = request.title.trim();
    if title.is_empty() || title.chars().count() > 500 {
        return Err(AuthError::validation("title must be 1..=500 characters"));
    }
    let status_text = request.status.unwrap_or_else(|| "ready".to_string());
    let status = TaskStatus::parse(&status_text)
        .map_err(|error| AuthError::new(error.http_status(), error.code(), error.message()))?;
    let priority = request.priority.unwrap_or(20);
    let Some((organization_id, client)) = find_record_organization_in_table(
        &service,
        identity.user_id,
        RecordTable::Projects,
        request.project_id,
    )
    .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_can_write_project(request.project_id)?;
    let Some(project): Option<ProjectView> = fetch_project(&client, request.project_id).await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    if project.status != "active" {
        return Err(AuthError::new(
            422,
            "PROJECT_NOT_ACTIVE",
            "tasks can only be created in an active project",
        ));
    }
    let selector_pre = request.node_selector.clone();
    let parsed_selector: Option<NodeSelector> =
        match selector_pre {
            Some(value) => Some(serde_json::from_value(value).map_err(|error| {
                AuthError::validation(format!("invalid node_selector: {error}"))
            })?),
            None => None,
        };
    let _ = validate_task_references(
        &client,
        request.project_id,
        request.parent_task_id,
        request.assigned_agent_id,
        parsed_selector.as_ref(),
    )
    .await?;
    let node_selector = match parsed_selector {
        Some(selector) => serde_json::to_value(&selector)?,
        None => json!({}),
    };
    let task_id = Uuid::now_v7();
    let view = TaskView {
        id: task_id,
        organization_id: organization_id.as_uuid(),
        project_id: request.project_id,
        parent_task_id: request.parent_task_id,
        title: title.to_string(),
        description: request.description,
        status: status.as_str().to_string(),
        priority,
        assigned_agent_id: request.assigned_agent_id,
        node_selector: node_selector.clone(),
        retry_on_agent_error: request.retry_on_agent_error.unwrap_or(false),
        created_by_organization_member_id: ctx.organization_member_id.as_uuid(),
        version: 1,
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "INSERT INTO tasks RECORDS {{ _id: {}, organization_id: {}, project_id: {}, \
         parent_task_id: {}, title: {}, description: {}, status: {}, priority: {}::BIGINT, \
         assigned_agent_id: {}, node_selector: {}, retry_on_agent_error: {}, \
         created_by_organization_member_id: {}, version: 1::BIGINT }};",
        uuid_literal(task_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(request.project_id),
        optional_uuid_literal(request.parent_task_id),
        sql_literal(title),
        optional_string_literal(view.description.as_deref()),
        sql_literal(status.as_str()),
        priority,
        optional_uuid_literal(request.assigned_agent_id),
        sql_literal(&serde_json::to_string(&node_selector)?),
        view.retry_on_agent_error,
        uuid_literal(ctx.organization_member_id.as_uuid()),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "task",
        task_id,
        "task.created",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "task.create",
        "task",
        task_id,
        audit_ip_hmac(&service, &peer),
        json!({ "project_id": request.project_id }).to_string(),
    )];
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: "/v1/tasks",
        headers: &headers,
        request_body: &body,
        entity_type: "task",
        entity_id: task_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "TASK_CONFLICT",
        conflict_message: "task mutation conflicted",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct TasksQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    project_id: Option<Uuid>,
}

pub(super) async fn list_tasks(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<TasksQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let mut items = Vec::new();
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
            "SELECT {TASK_COLUMNS} FROM tasks WHERE project_id = {} ORDER BY _id",
            uuid_literal(project_id)
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            items.push(task_from_row(&row)?);
        }
        return Ok((StatusCode::OK, Json(TaskListResponse { items })).into_response());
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
            "SELECT {TASK_COLUMNS} FROM tasks WHERE organization_id = {} ORDER BY _id",
            uuid_literal(organization_id.as_uuid())
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            let task = task_from_row(&row)?;
            if ctx.can_read_project(task.project_id) {
                items.push(task);
            }
        }
    }
    Ok((StatusCode::OK, Json(TaskListResponse { items })).into_response())
}

pub(super) async fn get_task(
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
    Ok((StatusCode::OK, Json(task)).into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateTaskRequest {
    #[serde(default)]
    parent_task_id: Option<Option<Uuid>>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<Option<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    assigned_agent_id: Option<Option<Uuid>>,
    #[serde(default)]
    node_selector: Option<Value>,
    #[serde(default)]
    retry_on_agent_error: Option<bool>,
}

pub(super) async fn update_task(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateTaskRequest = parse_json_body(&body)?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Tasks, task_id)
            .await?
    else {
        return Err(AuthError::not_found("task not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(current) = fetch_task(&client, task_id).await? else {
        return Err(AuthError::not_found("task not found"));
    };
    ctx.require_can_write_project(current.project_id)?;
    let title = match request.title {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.chars().count() > 500 {
                return Err(AuthError::validation("title must be 1..=500 characters"));
            }
            trimmed.to_string()
        }
        None => current.title.clone(),
    };
    let status = match request.status {
        Some(value) => {
            let next = TaskStatus::parse(&value).map_err(|error| {
                AuthError::new(error.http_status(), error.code(), error.message())
            })?;
            let current_status = TaskStatus::parse(&current.status).map_err(|error| {
                AuthError::internal(format!("stored task status invalid: {}", error.message()))
            })?;
            if current_status != next && !current_status.can_transition_to(next) {
                return Err(AuthError::conflict(
                    "INVALID_STATE_TRANSITION",
                    format!(
                        "invalid task transition from {} to {}",
                        current_status.as_str(),
                        next.as_str()
                    ),
                ));
            }
            next
        }
        None => TaskStatus::parse(&current.status).map_err(|error| {
            AuthError::internal(format!("stored task status invalid: {}", error.message()))
        })?,
    };
    let parent_task_id = match request.parent_task_id {
        Some(value) => value,
        None => current.parent_task_id,
    };
    let assigned_agent_id = match request.assigned_agent_id {
        Some(value) => value,
        None => current.assigned_agent_id,
    };
    let node_selector_value = request
        .node_selector
        .unwrap_or_else(|| current.node_selector.clone());
    let (node_selector, selector) = validate_task_selector(Some(node_selector_value), None)?;
    let _ = validate_task_references(
        &client,
        current.project_id,
        parent_task_id,
        assigned_agent_id,
        Some(&selector),
    )
    .await?;
    let view = TaskView {
        id: task_id,
        organization_id: organization_id.as_uuid(),
        project_id: current.project_id,
        parent_task_id,
        title: title.clone(),
        description: request.description.unwrap_or(current.description),
        status: status.as_str().to_string(),
        priority: request.priority.unwrap_or(current.priority),
        assigned_agent_id,
        node_selector: node_selector.clone(),
        retry_on_agent_error: request
            .retry_on_agent_error
            .unwrap_or(current.retry_on_agent_error),
        created_by_organization_member_id: current.created_by_organization_member_id,
        version: current.version + 1,
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM tasks WHERE _id = {}), 'task not found'; \
         UPDATE tasks SET parent_task_id = {}, title = {}, description = {}, status = {}, \
         priority = {}::BIGINT, assigned_agent_id = {}, node_selector = {}, \
         retry_on_agent_error = {}, version = {}::BIGINT WHERE _id = {};",
        uuid_literal(task_id),
        optional_uuid_literal(view.parent_task_id),
        sql_literal(&view.title),
        optional_string_literal(view.description.as_deref()),
        sql_literal(&view.status),
        view.priority,
        optional_uuid_literal(view.assigned_agent_id),
        sql_literal(&serde_json::to_string(&node_selector)?),
        view.retry_on_agent_error,
        view.version,
        uuid_literal(task_id),
    );
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "task",
        task_id,
        "task.updated",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "task.update",
        "task",
        task_id,
        audit_ip_hmac(&service, &peer),
        json!({ "project_id": current.project_id }).to_string(),
    )];
    let path = format!("/v1/tasks/{task_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "PATCH",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "task",
        entity_id: task_id,
        response_status: 200,
        response_body: &response_body,
        conflict_code: "TASK_NOT_FOUND",
        conflict_message: "task not found",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

pub(super) async fn delete_task(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let Some((organization_id, client)) =
        find_record_organization_in_table(&service, identity.user_id, RecordTable::Tasks, task_id)
            .await?
    else {
        return Err(AuthError::not_found("task not found"));
    };
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let Some(current) = fetch_task(&client, task_id).await? else {
        return Err(AuthError::not_found("task not found"));
    };
    ctx.require_can_write_project(current.project_id)?;
    let scope_id = format!("project:{}", current.project_id);
    let events = vec![xfeat_xtdb::DomainEventInput::for_organization_member(
        "task",
        task_id,
        "task.deleted",
        ctx.organization_member_id.as_uuid(),
        json!({ "id": task_id, "project_id": current.project_id }).to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "task.delete",
        "task",
        task_id,
        audit_ip_hmac(&service, &peer),
        json!({ "project_id": current.project_id }).to_string(),
    )];
    let path = format!("/v1/tasks/{task_id}");
    let mut mutation = DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "DELETE",
        path: &path,
        headers: &headers,
        request_body: &[],
        entity_type: "task",
        entity_id: task_id,
        response_status: 204,
        response_body: &Value::Null,
        conflict_code: "TASK_NOT_FOUND",
        conflict_message: "task not found",
        domain_sql: String::new(),
        domain_events: events,
        audit_events: audits,
    };
    let mut attempts = 0_u32;
    let mut retries = 0_u32;
    loop {
        let sql = format!(
            "SELECT CAST(_id AS VARCHAR) AS id FROM task_dependencies \
             WHERE task_id = {} OR blocked_by_task_id = {}",
            uuid_literal(task_id),
            uuid_literal(task_id)
        );
        let dependency_rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        let (version, mut domain_sql) = if dependency_rows.is_empty() {
            (
                None,
                format!(
                    "ASSERT EXISTS (SELECT 1 FROM tasks WHERE _id = {}), 'task not found'; \
                     DELETE FROM tasks WHERE _id = {};",
                    uuid_literal(task_id),
                    uuid_literal(task_id),
                ),
            )
        } else {
            let version = dag_version(&client, &scope_id).await?;
            (
                Some(version),
                format!(
                    "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
                     ASSERT EXISTS (SELECT 1 FROM tasks WHERE _id = {}), 'task not found'; \
                     DELETE FROM tasks WHERE _id = {};",
                    sql_literal(&scope_id),
                    version,
                    uuid_literal(task_id),
                    uuid_literal(task_id),
                ),
            )
        };
        for row in &dependency_rows {
            let dependency_id = row_text(row, "id")?;
            domain_sql.push_str(&format!(
                " DELETE FROM task_dependencies WHERE _id = {};",
                sql_literal(&dependency_id)
            ));
        }
        if version.is_some() {
            domain_sql.push_str(&format!(
                " UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
                sql_literal(&scope_id)
            ));
        }
        attempts = attempts.saturating_add(1);
        mutation.domain_sql = domain_sql;
        match execute_domain_mutation_http_attempt(&mutation).await? {
            DomainMutationHttpOutcome::Response(response) => return Ok(response),
            DomainMutationHttpOutcome::AssertConflict => {
                let Some(version) = version else {
                    return Err(AuthError::conflict("TASK_NOT_FOUND", "task not found"));
                };
                if dag_version(&client, &scope_id).await? == version {
                    return Err(AuthError::conflict("TASK_NOT_FOUND", "task not found"));
                }
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(AuthError::conflict(
                        "TASK_DAG_CONFLICT",
                        "task dependencies changed concurrently",
                    ));
                }
                retries = retries.saturating_add(1);
                tokio::time::sleep(dag_cas_backoff(task_id, retries)).await;
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddTaskDependencyRequest {
    blocked_by_task_id: Uuid,
}

pub(super) async fn add_task_dependency(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: AddTaskDependencyRequest = parse_json_body(&body)?;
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
    ctx.require_can_write_project(task.project_id)?;
    let Some(blocker) = fetch_task(&client, request.blocked_by_task_id).await? else {
        return Err(AuthError::not_found("blocked_by_task_id not found"));
    };
    if blocker.organization_id != task.organization_id || blocker.project_id != task.project_id {
        return Err(AuthError::new(
            422,
            "CROSS_PROJECT_DEPENDENCY",
            "task dependencies must stay within the same project",
        ));
    }
    let request = TaskDependencyRequest {
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        client_ip_hmac: audit_ip_hmac(&service, &peer),
        project_id: task.project_id,
        task_id,
        blocked_by_task_id: request.blocked_by_task_id,
    };
    let response_body = json!({
        "task_id": task_id,
        "blocked_by_task_id": request.blocked_by_task_id,
        "project_id": task.project_id,
    });
    if let Some(key) = idempotency_key_header(&headers)? {
        validate_idempotency_key(&key)?;
        let expires_at = Utc::now() + idempotency_ttl_duration(&service)?;
        let idempotency = build_domain_idempotency_request(
            format!("member:{}", ctx.organization_member_id.as_uuid()),
            "POST",
            format!("/v1/tasks/{task_id}/dependencies"),
            key,
            &body,
            "task_dependency",
            task_id,
            201,
            response_body.to_string(),
            expires_at,
        );
        return match add_task_dependency_idempotent(&client, &request, &idempotency).await {
            Ok(IdempotentTaskDependencyOutcome::Committed { tx_id, .. }) => Ok(json_response(
                201,
                response_body.clone(),
                false,
                Some(tx_id),
            )),
            Ok(IdempotentTaskDependencyOutcome::AlreadyExists { version }) => Ok(json_response(
                200,
                json!({
                    "task_id": task_id,
                    "blocked_by_task_id": request.blocked_by_task_id,
                    "project_id": task.project_id,
                    "dag_version": version,
                    "already_exists": true,
                }),
                false,
                None,
            )),
            Ok(IdempotentTaskDependencyOutcome::Replayed {
                status,
                response_body,
            }) => Ok(replayed_idempotency_response(
                u16::try_from(status).unwrap_or(201),
                &response_body,
            )),
            Ok(IdempotentTaskDependencyOutcome::IdempotencyKeyMismatch) => {
                Err(idempotency_key_mismatch_error())
            }
            Err(error) => Err(map_xtdb_error(error)),
        };
    }
    match xtdb_add_task_dependency(&client, &request).await {
        Ok(TaskDependencyOutcome::Committed {
            tx_id,
            resulting_version,
            ..
        }) => Ok(json_response(
            201,
            json!({
                "task_id": task_id,
                "blocked_by_task_id": request.blocked_by_task_id,
                "project_id": task.project_id,
                "dag_version": resulting_version,
            }),
            false,
            Some(tx_id),
        )),
        Ok(TaskDependencyOutcome::AlreadyExists { version }) => Ok(json_response(
            200,
            json!({
                "task_id": task_id,
                "blocked_by_task_id": request.blocked_by_task_id,
                "project_id": task.project_id,
                "dag_version": version,
                "already_exists": true,
            }),
            false,
            None,
        )),
        Err(error) => Err(map_xtdb_error(error)),
    }
}

pub(super) async fn remove_task_dependency(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((task_id, blocked_by_task_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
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
    ctx.require_can_write_project(task.project_id)?;
    if let Some(blocker) = fetch_task(&client, blocked_by_task_id).await?
        && (blocker.organization_id != task.organization_id
            || blocker.project_id != task.project_id)
    {
        return Err(AuthError::new(
            422,
            "CROSS_PROJECT_DEPENDENCY",
            "task dependencies must stay within the same project",
        ));
    }
    let request = TaskDependencyRemovalRequest {
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        client_ip_hmac: audit_ip_hmac(&service, &peer),
        project_id: task.project_id,
        task_id,
        blocked_by_task_id,
    };
    let response_body = json!({
        "task_id": task_id,
        "blocked_by_task_id": blocked_by_task_id,
        "project_id": task.project_id,
    });
    if let Some(key) = idempotency_key_header(&headers)? {
        validate_idempotency_key(&key)?;
        let expires_at = Utc::now() + idempotency_ttl_duration(&service)?;
        let idempotency = build_domain_idempotency_request(
            format!("member:{}", ctx.organization_member_id.as_uuid()),
            "DELETE",
            format!("/v1/tasks/{task_id}/dependencies/{blocked_by_task_id}"),
            key,
            b"",
            "task_dependency",
            task_id,
            200,
            response_body.to_string(),
            expires_at,
        );
        return match remove_task_dependency_idempotent(&client, &request, &idempotency).await {
            Ok(IdempotentTaskDependencyRemovalOutcome::Removed { tx_id, .. }) => {
                Ok(json_response(200, response_body, false, Some(tx_id)))
            }
            Ok(IdempotentTaskDependencyRemovalOutcome::Replayed {
                status,
                response_body,
            }) => Ok(replayed_idempotency_response(
                u16::try_from(status).unwrap_or(200),
                &response_body,
            )),
            Ok(IdempotentTaskDependencyRemovalOutcome::IdempotencyKeyMismatch) => {
                Err(idempotency_key_mismatch_error())
            }
            Ok(IdempotentTaskDependencyRemovalOutcome::NotFound) => {
                Err(AuthError::not_found("task dependency not found"))
            }
            Err(error) => Err(map_xtdb_error(error)),
        };
    }
    match xtdb_remove_task_dependency(&client, &request).await {
        Ok(TaskDependencyRemovalOutcome::Removed {
            tx_id,
            resulting_version,
        }) => Ok(json_response(
            200,
            json!({
                "task_id": task_id,
                "blocked_by_task_id": blocked_by_task_id,
                "project_id": task.project_id,
                "dag_version": resulting_version,
            }),
            false,
            Some(tx_id),
        )),
        Ok(TaskDependencyRemovalOutcome::NotFound) => {
            Err(AuthError::not_found("task dependency not found"))
        }
        Err(error) => Err(map_xtdb_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_layer_participates_in_agent_policy_weakening_checks() {
        let floor = SandboxPolicy::default();
        let organization_policy = SandboxPolicy::default();
        let project_policy = match parse_sandbox_policy(
            &json!({"network": {"egress_allowlist": ["api.anthropic.com:443"]}}),
            "project",
        ) {
            Ok(policy) => policy,
            Err(error) => panic!("project policy fixture: {}", error.message()),
        };
        let weak_agent = match parse_sandbox_policy(
            &json!({"network": {"egress_allowlist": ["evil.example:443"]}}),
            "agent",
        ) {
            Ok(policy) => policy,
            Err(error) => panic!("agent policy fixture: {}", error.message()),
        };
        let error = match validate_agent_policy_layers(
            &floor,
            &organization_policy,
            Some(&project_policy),
            &weak_agent,
        ) {
            Ok(_) => panic!("project-scoped agent weakening project policy must fail"),
            Err(error) => error,
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "SANDBOX_POLICY_WEAKENING");
        assert!(
            validate_agent_policy_layers(&floor, &organization_policy, None, &weak_agent).is_ok(),
            "global agent without a project layer is allowed"
        );
        let strong_agent = match parse_sandbox_policy(
            &json!({"network": {"egress_allowlist": ["api.anthropic.com:443"]}}),
            "agent",
        ) {
            Ok(policy) => policy,
            Err(error) => panic!("strong agent fixture: {}", error.message()),
        };
        assert!(
            validate_agent_policy_layers(
                &floor,
                &organization_policy,
                Some(&project_policy),
                &strong_agent
            )
            .is_ok()
        );
    }
}
