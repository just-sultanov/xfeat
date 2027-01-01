//! Projects, effective SandboxPolicy, teams and team memberships.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use xfeat_core::{OrganizationId, SandboxPolicy, UserId};
use xfeat_pg::TenantPrincipal;
use xfeat_xtdb::{AuditEventInput, DomainEventInput, MAX_DAG_CAS_ATTEMPTS, dag_cas_backoff};

use super::{
    DomainMutation, DomainMutationHttpOutcome, RecordTable, audit_ip_hmac,
    execute_domain_mutation_http, execute_domain_mutation_http_attempt,
    find_record_organization_in_table, load_context_snapshot, load_organization_snapshot,
    map_app_error, map_sql_error, map_xtdb_error, optional_uuid_literal,
    organization_sandbox_policy, parse_bool_text, parse_json_body, parse_json_text,
    parse_optional_i64_text, parse_optional_uuid_text, parse_sandbox_policy, parse_uuid_text,
    policy_floor, resolve_single_organization, row_optional_text, row_text, sql_literal,
    uuid_literal, validate_display_name, validate_slug, xtdb_client_for,
};
use crate::auth::AuthError;
use crate::auth_context::AuthContext;
use crate::domain::http::secret_proxy_validation::{
    SecretBindingScope, validate_secret_proxy_bindings_for_policy,
};
use crate::http_support::load_context;
use crate::iam::IamService;
use crate::idempotency::HttpReply;
use crate::tenant_mutation::{MutationStart, TenantMutation, begin_tenant_mutation};

#[derive(Debug, Clone, Serialize)]
pub(super) struct ProjectView {
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) owner_team_id: Uuid,
    pub(super) slug: String,
    pub(super) display_name: String,
    pub(super) status: String,
    pub(super) require_attested_sandbox: bool,
    pub(super) sandbox_policy: Value,
    pub(super) created_by_organization_member_id: Uuid,
}

#[derive(Debug, Serialize)]
pub(super) struct ProjectListResponse {
    items: Vec<ProjectView>,
}

const PROJECT_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(owner_team_id AS VARCHAR) AS owner_team_id, CAST(slug AS VARCHAR) AS slug, \
    CAST(display_name AS VARCHAR) AS display_name, CAST(status AS VARCHAR) AS status, \
    CAST(require_attested_sandbox AS VARCHAR) AS require_attested_sandbox, \
    CAST(sandbox_policy AS VARCHAR) AS sandbox_policy, \
    CAST(created_by_organization_member_id AS VARCHAR) AS created_by_organization_member_id";

fn project_from_row(row: &tokio_postgres::Row) -> Result<ProjectView, AuthError> {
    Ok(ProjectView {
        id: parse_uuid_text(&row_text(row, "id")?, "project id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        owner_team_id: parse_uuid_text(&row_text(row, "owner_team_id")?, "owner_team_id")?,
        slug: row_text(row, "slug")?,
        display_name: row_text(row, "display_name")?,
        status: row_text(row, "status")?,
        require_attested_sandbox: parse_bool_text(
            &row_text(row, "require_attested_sandbox")?,
            "require_attested_sandbox",
        )?,
        sandbox_policy: parse_json_text(&row_text(row, "sandbox_policy")?, "sandbox_policy")?,
        created_by_organization_member_id: parse_uuid_text(
            &row_text(row, "created_by_organization_member_id")?,
            "created_by_organization_member_id",
        )?,
    })
}

pub(super) async fn fetch_project(
    client: &xfeat_xtdb::XtdbClient,
    project_id: Uuid,
) -> Result<Option<ProjectView>, AuthError> {
    let sql = format!("SELECT {PROJECT_COLUMNS} FROM projects WHERE _id = $1::UUID");
    let rows = client
        .query(&sql, &[&project_id.to_string()])
        .await
        .map_err(map_xtdb_error)?;
    rows.first().map(project_from_row).transpose()
}

pub(super) async fn fetch_teams(
    client: &xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
) -> Result<Vec<TeamView>, AuthError> {
    let sql = format!(
        "SELECT {TEAM_COLUMNS} FROM teams WHERE organization_id = {} ORDER BY slug",
        uuid_literal(organization_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    rows.iter().map(team_from_row).collect()
}

pub(super) async fn team_exists(
    client: &xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
    team_id: Uuid,
) -> Result<bool, AuthError> {
    let sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id FROM teams WHERE _id = {} AND organization_id = {}",
        uuid_literal(team_id),
        uuid_literal(organization_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    Ok(!rows.is_empty())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateProjectRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    slug: String,
    display_name: String,
    #[serde(default)]
    owner_team_id: Option<Uuid>,
    #[serde(default)]
    require_attested_sandbox: Option<bool>,
    #[serde(default)]
    sandbox_policy: Option<Value>,
}

fn resolve_effective_floor(
    floor: &SandboxPolicy,
    organization_policy: &SandboxPolicy,
    project_policy: &SandboxPolicy,
) -> Result<SandboxPolicy, AuthError> {
    SandboxPolicy::merge_floor_layers(&[
        floor.clone(),
        organization_policy.clone(),
        project_policy.clone(),
    ])
    .map_err(map_app_error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectStatus {
    Active,
    Archived,
}

impl ProjectStatus {
    fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "active" => Ok(Self::Active),
            "archived" => Ok(Self::Archived),
            _ => Err(AuthError::validation(
                "project status must be 'active' or 'archived'",
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TeamRole {
    TeamLead,
    TeamMember,
}

impl TeamRole {
    fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "team_lead" => Ok(Self::TeamLead),
            "team_member" => Ok(Self::TeamMember),
            _ => Err(AuthError::validation(
                "team_role must be 'team_lead' or 'team_member'",
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::TeamLead => "team_lead",
            Self::TeamMember => "team_member",
        }
    }
}

async fn locate_project(
    service: &IamService,
    user_id: UserId,
    project_id: Uuid,
) -> Result<(OrganizationId, xfeat_xtdb::XtdbClient), AuthError> {
    let Some((organization_id, client)) =
        find_record_organization_in_table(service, user_id, RecordTable::Projects, project_id)
            .await?
    else {
        return Err(AuthError::not_found("project not found"));
    };
    Ok((organization_id, client))
}

async fn locate_team(
    service: &IamService,
    user_id: UserId,
    team_id: Uuid,
) -> Result<(OrganizationId, xfeat_xtdb::XtdbClient), AuthError> {
    let Some((organization_id, client)) =
        find_record_organization_in_table(service, user_id, RecordTable::Teams, team_id).await?
    else {
        return Err(AuthError::not_found("team not found"));
    };
    Ok((organization_id, client))
}

pub(super) async fn create_project(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateProjectRequest = parse_json_body(&body)?;
    let slug = validate_slug(&request.slug)?;
    let display_name = validate_display_name(&request.display_name)?;
    let organization_id =
        resolve_single_organization(&service, identity.user_id, request.organization_id).await?;
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_organization_admin()?;
    let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;

    let floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let mut project_policy = match request.sandbox_policy {
        Some(value) => parse_sandbox_policy(&value, "sandbox_policy")?,
        None => SandboxPolicy::default(),
    };
    let require_attested_sandbox = request.require_attested_sandbox.unwrap_or(true);
    if project_policy.require_attested_sandbox.is_none() || require_attested_sandbox {
        project_policy.require_attested_sandbox = Some(
            project_policy.require_attested_sandbox.unwrap_or(false) || require_attested_sandbox,
        );
    }
    // Validate merge/weakening against floor and organization layers, but
    // validate secret bindings only for the layer being saved (the new
    // project policy). Presave validation for a new project follows the
    // organization-management rule for organization-scoped secrets; inherited
    // org/floor bindings were validated at their own save point and are
    // re-checked fail-closed by FetchRunSecrets.
    let _ = resolve_effective_floor(&floor, &organization_policy, &project_policy)?;
    let project_id = Uuid::now_v7();
    validate_secret_proxy_bindings_for_policy(
        &service,
        identity.user_id,
        organization_id.as_uuid(),
        SecretBindingScope::NewProject,
        &project_policy,
    )
    .await?;
    let policy = serde_json::to_value(&project_policy)?;
    let policy_text = serde_json::to_string(&policy)?;
    if let Some(owner_team_id) = request.owner_team_id
        && owner_team_id != Uuid::nil()
        && !team_exists(&client, organization_id.as_uuid(), owner_team_id).await?
    {
        return Err(AuthError::not_found("owner team not found"));
    }
    let owner_team_id = request.owner_team_id.unwrap_or_else(Uuid::nil);
    let view = ProjectView {
        id: project_id,
        organization_id: organization_id.as_uuid(),
        owner_team_id,
        slug: slug.clone(),
        display_name: display_name.clone(),
        status: "active".to_string(),
        require_attested_sandbox: project_policy.require_attested_sandbox.unwrap_or(true),
        sandbox_policy: policy,
        created_by_organization_member_id: ctx.organization_member_id.as_uuid(),
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "ASSERT NOT EXISTS (SELECT 1 FROM projects WHERE slug = {}), 'slug conflict'; \
         INSERT INTO projects RECORDS {{ _id: {}, organization_id: {}, owner_team_id: {}, \
         slug: {}, display_name: {}, status: 'active', require_attested_sandbox: {}, \
         sandbox_policy: {}, created_by_organization_member_id: {} }}; \
         INSERT INTO dag_versions RECORDS {{ _id: {}, organization_id: {}, version: 0 }};",
        sql_literal(&slug),
        uuid_literal(project_id),
        uuid_literal(organization_id.as_uuid()),
        uuid_literal(owner_team_id),
        sql_literal(&slug),
        sql_literal(&display_name),
        project_policy.require_attested_sandbox.unwrap_or(true),
        sql_literal(&policy_text),
        uuid_literal(ctx.organization_member_id.as_uuid()),
        sql_literal(&format!("project:{project_id}")),
        uuid_literal(organization_id.as_uuid()),
    );
    let payload = response_body.to_string();
    let events = vec![DomainEventInput::for_organization_member(
        "project",
        project_id,
        "project.created",
        ctx.organization_member_id.as_uuid(),
        payload.clone(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "project.create",
        "project",
        project_id,
        audit_ip_hmac(&service, &peer),
        json!({ "slug": slug }).to_string(),
    )];
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: "/v1/projects",
        headers: &headers,
        request_body: &body,
        entity_type: "project",
        entity_id: project_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "SLUG_ALREADY_EXISTS",
        conflict_message: "a project with this slug already exists",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct OrganizationQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

pub(super) async fn list_projects(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<OrganizationQuery>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let organizations = crate::auth_context::scoped_organization_ids(
        &service.pools,
        &service.signer,
        identity.user_id,
        query.organization_id,
    )
    .await?;
    let mut items = Vec::new();
    let explicit_organization = query.organization_id.is_some();
    for organization_id in organizations {
        let ctx = match load_context_snapshot(&service, identity.user_id, organization_id).await {
            Ok(ctx) => ctx,
            Err(error) if explicit_organization => return Err(error),
            Err(_) => continue,
        };
        let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
        let sql = format!(
            "SELECT {PROJECT_COLUMNS} FROM projects WHERE organization_id = {} ORDER BY slug",
            uuid_literal(organization_id.as_uuid())
        );
        let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
        for row in rows {
            let project = project_from_row(&row)?;
            if ctx.can_read_project(project.id) {
                items.push(project);
            }
        }
    }
    Ok((StatusCode::OK, Json(ProjectListResponse { items })).into_response())
}

pub(super) async fn get_project(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let (organization_id, client) = locate_project(&service, identity.user_id, project_id).await?;
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_can_read_project(project_id)?;
    let Some(project) = fetch_project(&client, project_id).await? else {
        return Err(AuthError::not_found("project not found"));
    };
    Ok((StatusCode::OK, Json(project)).into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateProjectRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    owner_team_id: Option<Uuid>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    require_attested_sandbox: Option<bool>,
    #[serde(default)]
    sandbox_policy: Option<Value>,
}

pub(super) async fn update_project(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateProjectRequest = parse_json_body(&body)?;
    let (organization_id, client) = locate_project(&service, identity.user_id, project_id).await?;
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_can_manage_project(project_id)?;
    let Some(current) = fetch_project(&client, project_id).await? else {
        return Err(AuthError::not_found("project not found"));
    };
    let display_name = match request.display_name {
        Some(value) => validate_display_name(&value)?,
        None => current.display_name.clone(),
    };
    let owner_team_id = request.owner_team_id.unwrap_or(current.owner_team_id);
    if owner_team_id != Uuid::nil()
        && !team_exists(&client, organization_id.as_uuid(), owner_team_id).await?
    {
        return Err(AuthError::not_found("owner team not found"));
    }
    let status = ProjectStatus::parse(&request.status.unwrap_or_else(|| current.status.clone()))?
        .as_str()
        .to_string();
    let mut project_policy =
        parse_sandbox_policy(&current.sandbox_policy, "stored project sandbox_policy")?;
    if let Some(value) = request.sandbox_policy {
        project_policy = parse_sandbox_policy(&value, "sandbox_policy")?;
    }
    let require_attested = request
        .require_attested_sandbox
        .unwrap_or(current.require_attested_sandbox);
    project_policy.require_attested_sandbox =
        Some(project_policy.require_attested_sandbox.unwrap_or(false) || require_attested);
    let floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let _ = resolve_effective_floor(&floor, &organization_policy, &project_policy)?;
    validate_secret_proxy_bindings_for_policy(
        &service,
        identity.user_id,
        organization_id.as_uuid(),
        SecretBindingScope::Project(project_id),
        &project_policy,
    )
    .await?;
    let policy = serde_json::to_value(&project_policy)?;
    let policy_text = serde_json::to_string(&policy)?;
    let view = ProjectView {
        id: project_id,
        organization_id: organization_id.as_uuid(),
        owner_team_id,
        slug: current.slug.clone(),
        display_name: display_name.clone(),
        status: status.clone(),
        require_attested_sandbox: require_attested,
        sandbox_policy: policy,
        created_by_organization_member_id: current.created_by_organization_member_id,
    };
    let response_body = serde_json::to_value(&view)?;
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM projects WHERE _id = {}), 'project not found'; \
         UPDATE projects SET display_name = {}, owner_team_id = {}, status = {}, \
         require_attested_sandbox = {}, sandbox_policy = {} WHERE _id = {};",
        uuid_literal(project_id),
        sql_literal(&display_name),
        uuid_literal(owner_team_id),
        sql_literal(&status),
        require_attested,
        sql_literal(&policy_text),
        uuid_literal(project_id),
    );
    let events = vec![DomainEventInput::for_organization_member(
        "project",
        project_id,
        "project.updated",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "project.update",
        "project",
        project_id,
        audit_ip_hmac(&service, &peer),
        json!({ "slug": current.slug }).to_string(),
    )];
    let path = format!("/v1/projects/{project_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "PATCH",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "project",
        entity_id: project_id,
        response_status: 200,
        response_body: &response_body,
        conflict_code: "PROJECT_NOT_FOUND",
        conflict_message: "project not found",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

pub(super) async fn delete_project(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let (organization_id, client) = locate_project(&service, identity.user_id, project_id).await?;
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_can_manage_project(project_id)?;
    let Some(current) = fetch_project(&client, project_id).await? else {
        return Err(AuthError::not_found("project not found"));
    };
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM projects WHERE _id = {}), 'project not found'; \
         UPDATE projects SET status = 'archived' WHERE _id = {};",
        uuid_literal(project_id),
        uuid_literal(project_id),
    );
    let events = vec![DomainEventInput::for_organization_member(
        "project",
        project_id,
        "project.archived",
        ctx.organization_member_id.as_uuid(),
        json!({ "id": project_id, "status": "archived" }).to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "project.archive",
        "project",
        project_id,
        audit_ip_hmac(&service, &peer),
        json!({ "slug": current.slug }).to_string(),
    )];
    let path = format!("/v1/projects/{project_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "DELETE",
        path: &path,
        headers: &headers,
        request_body: &[],
        entity_type: "project",
        entity_id: project_id,
        response_status: 204,
        response_body: &Value::Null,
        conflict_code: "PROJECT_NOT_FOUND",
        conflict_message: "project not found",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

pub(super) async fn get_project_effective_policy(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let (organization_id, client) = locate_project(&service, identity.user_id, project_id).await?;
    let (ctx, summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_can_read_project(project_id)?;
    let Some(project) = fetch_project(&client, project_id).await? else {
        return Err(AuthError::not_found("project not found"));
    };
    let floor = policy_floor(&summary.parent_policy_floor)?;
    let organization_policy = organization_sandbox_policy(&summary.policy)?;
    let project_policy = parse_sandbox_policy(&project.sandbox_policy, "project sandbox_policy")?;
    let effective = resolve_effective_floor(&floor, &organization_policy, &project_policy)?;
    Ok((StatusCode::OK, Json(effective)).into_response())
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TeamView {
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) parent_team_id: Option<Uuid>,
    pub(super) slug: String,
    pub(super) display_name: String,
    pub(super) default_skill_bundles: Value,
    pub(super) approval_escalation_timeout_sec: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct TeamListResponse {
    items: Vec<TeamView>,
}

const TEAM_COLUMNS: &str = "CAST(_id AS VARCHAR) AS id, \
    CAST(organization_id AS VARCHAR) AS organization_id, \
    CAST(parent_team_id AS VARCHAR) AS parent_team_id, CAST(slug AS VARCHAR) AS slug, \
    CAST(display_name AS VARCHAR) AS display_name, \
    CAST(default_skill_bundles AS VARCHAR) AS default_skill_bundles, \
    CAST(approval_escalation_timeout_sec AS VARCHAR) AS approval_escalation_timeout_sec";

fn team_from_row(row: &tokio_postgres::Row) -> Result<TeamView, AuthError> {
    let timeout = parse_optional_i64_text(
        row_optional_text(row, "approval_escalation_timeout_sec")?,
        "approval_escalation_timeout_sec",
    )?;
    Ok(TeamView {
        id: parse_uuid_text(&row_text(row, "id")?, "team id")?,
        organization_id: parse_uuid_text(&row_text(row, "organization_id")?, "organization_id")?,
        parent_team_id: parse_optional_uuid_text(
            row_optional_text(row, "parent_team_id")?,
            "parent_team_id",
        )?,
        slug: row_text(row, "slug")?,
        display_name: row_text(row, "display_name")?,
        default_skill_bundles: parse_json_text(
            &row_text(row, "default_skill_bundles")?,
            "default_skill_bundles",
        )?,
        approval_escalation_timeout_sec: timeout,
    })
}

fn team_hierarchy_cycle_error() -> AuthError {
    AuthError::new(
        422,
        "TEAM_HIERARCHY_CYCLE",
        "the team hierarchy change would create a cycle",
    )
}

fn team_hierarchy_depth_error() -> AuthError {
    AuthError::new(
        422,
        "TEAM_HIERARCHY_DEPTH_EXCEEDED",
        "the team hierarchy may contain at most 5 levels",
    )
}

fn validate_team_settings(
    default_skill_bundles: &Value,
    approval_escalation_timeout_sec: Option<i64>,
) -> Result<(), AuthError> {
    if !default_skill_bundles.is_array() {
        return Err(AuthError::validation(
            "default_skill_bundles must be an array",
        ));
    }
    if approval_escalation_timeout_sec.is_some_and(|timeout| timeout <= 0) {
        return Err(AuthError::validation(
            "approval_escalation_timeout_sec must be greater than zero",
        ));
    }
    Ok(())
}

fn team_parent_depth(
    teams: &HashMap<Uuid, Option<Uuid>>,
    team_id: Uuid,
) -> Result<usize, AuthError> {
    let mut depth = 0_usize;
    let mut current = team_id;
    let mut visited = std::collections::HashSet::new();
    while let Some(parent) = teams.get(&current).copied().flatten() {
        if !visited.insert(current) {
            return Err(team_hierarchy_cycle_error());
        }
        depth += 1;
        if depth > 4 {
            return Err(team_hierarchy_depth_error());
        }
        if !teams.contains_key(&parent) {
            return Err(AuthError::not_found("parent team not found"));
        }
        current = parent;
    }
    if !visited.insert(current) {
        return Err(team_hierarchy_cycle_error());
    }
    Ok(depth)
}

fn validate_team_hierarchy(
    teams: &HashMap<Uuid, Option<Uuid>>,
    override_parent: Option<(Uuid, Option<Uuid>)>,
) -> Result<(), AuthError> {
    let mut map = teams.clone();
    if let Some((team_id, parent)) = override_parent {
        map.insert(team_id, parent);
    }
    for (team_id, parent) in &map {
        if let Some(parent) = parent
            && !map.contains_key(parent)
        {
            return Err(AuthError::not_found("parent team not found"));
        }
        let _ = team_parent_depth(&map, *team_id)?;
    }
    Ok(())
}

pub(super) async fn team_hierarchy_map(
    client: &xfeat_xtdb::XtdbClient,
    organization_id: Uuid,
) -> Result<HashMap<Uuid, Option<Uuid>>, AuthError> {
    let sql = format!(
        "SELECT CAST(_id AS VARCHAR) AS id, CAST(parent_team_id AS VARCHAR) AS parent_team_id \
         FROM teams WHERE organization_id = {}",
        uuid_literal(organization_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    let mut map = HashMap::new();
    for row in rows {
        let id = parse_uuid_text(&row_text(&row, "id")?, "team id")?;
        let parent =
            parse_optional_uuid_text(row_optional_text(&row, "parent_team_id")?, "parent_team_id")?;
        map.insert(id, parent);
    }
    Ok(map)
}

pub(super) async fn dag_version(
    client: &xfeat_xtdb::XtdbClient,
    scope_id: &str,
) -> Result<i64, AuthError> {
    let sql = format!(
        "SELECT CAST(version AS VARCHAR) AS version FROM dag_versions WHERE _id = {}",
        sql_literal(scope_id)
    );
    let rows = client.query(&sql, &[]).await.map_err(map_xtdb_error)?;
    let Some(row) = rows.first() else {
        return Err(AuthError::internal(format!(
            "dag_versions row '{scope_id}' does not exist"
        )));
    };
    row_text(row, "version")?.parse::<i64>().map_err(|error| {
        AuthError::internal(format!(
            "invalid dag_versions.version '{scope_id}': {error}"
        ))
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateTeamRequest {
    #[serde(default)]
    organization_id: Option<Uuid>,
    slug: String,
    display_name: String,
    #[serde(default)]
    parent_team_id: Option<Uuid>,
    #[serde(default)]
    default_skill_bundles: Option<Value>,
    #[serde(default)]
    approval_escalation_timeout_sec: Option<i64>,
}

pub(super) async fn create_team(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: CreateTeamRequest = parse_json_body(&body)?;
    let slug = validate_slug(&request.slug)?;
    let display_name = validate_display_name(&request.display_name)?;
    let organization_id =
        resolve_single_organization(&service, identity.user_id, request.organization_id).await?;
    let (ctx, _summary) =
        load_organization_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_organization_admin()?;
    let client = xtdb_client_for(&service, organization_id.as_uuid()).await?;
    let mut teams = team_hierarchy_map(&client, organization_id.as_uuid()).await?;
    let team_id = Uuid::now_v7();
    teams.insert(team_id, request.parent_team_id);
    validate_team_hierarchy(&teams, None)?;
    let default_skill_bundles = request.default_skill_bundles.unwrap_or_else(|| json!([]));
    validate_team_settings(
        &default_skill_bundles,
        request.approval_escalation_timeout_sec,
    )?;
    let view = TeamView {
        id: team_id,
        organization_id: organization_id.as_uuid(),
        parent_team_id: request.parent_team_id,
        slug: slug.clone(),
        display_name: display_name.clone(),
        default_skill_bundles: default_skill_bundles.clone(),
        approval_escalation_timeout_sec: request.approval_escalation_timeout_sec,
    };
    let response_body = serde_json::to_value(&view)?;
    let scope_id = format!("teams:{}", organization_id.as_uuid());
    let timeout_literal = request
        .approval_escalation_timeout_sec
        .map(|value| format!("{value}::BIGINT"))
        .unwrap_or_else(|| "NULL".to_string());
    let events = vec![DomainEventInput::for_organization_member(
        "team",
        team_id,
        "team.created",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "team.create",
        "team",
        team_id,
        audit_ip_hmac(&service, &peer),
        json!({ "slug": slug }).to_string(),
    )];
    let mut mutation = DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "POST",
        path: "/v1/teams",
        headers: &headers,
        request_body: &body,
        entity_type: "team",
        entity_id: team_id,
        response_status: 201,
        response_body: &response_body,
        conflict_code: "SLUG_ALREADY_EXISTS",
        conflict_message: "a team with this slug already exists",
        domain_sql: String::new(),
        domain_events: events,
        audit_events: audits,
    };
    let mut attempts = 0_u32;
    let mut retries = 0_u32;
    loop {
        let version = dag_version(&client, &scope_id).await?;
        let domain_sql = format!(
            "ASSERT NOT EXISTS (SELECT 1 FROM teams WHERE slug = {}), 'slug conflict'; \
             ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'teams dag version conflict'; \
             INSERT INTO teams RECORDS {{ _id: {}, organization_id: {}, parent_team_id: {}, \
             slug: {}, display_name: {}, default_skill_bundles: {}, \
             approval_escalation_timeout_sec: {} }}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(&slug),
            sql_literal(&scope_id),
            version,
            uuid_literal(team_id),
            uuid_literal(organization_id.as_uuid()),
            optional_uuid_literal(request.parent_team_id),
            sql_literal(&slug),
            sql_literal(&display_name),
            sql_literal(&serde_json::to_string(&default_skill_bundles)?),
            timeout_literal,
            sql_literal(&scope_id),
        );
        attempts = attempts.saturating_add(1);
        mutation.domain_sql = domain_sql;
        match execute_domain_mutation_http_attempt(&mutation).await? {
            DomainMutationHttpOutcome::Response(response) => return Ok(response),
            DomainMutationHttpOutcome::AssertConflict => {
                if dag_version(&client, &scope_id).await? == version {
                    return Err(AuthError::conflict(
                        "SLUG_ALREADY_EXISTS",
                        "a team with this slug already exists",
                    ));
                }
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(AuthError::conflict(
                        "TEAM_DAG_CONFLICT",
                        "team hierarchy changed concurrently",
                    ));
                }
                retries = retries.saturating_add(1);
                tokio::time::sleep(dag_cas_backoff(team_id, retries)).await;
            }
        }
    }
}

pub(super) async fn list_teams(
    State(service): State<IamService>,
    headers: HeaderMap,
    Query(query): Query<OrganizationQuery>,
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
        items.extend(fetch_teams(&client, organization_id.as_uuid()).await?);
    }
    Ok((StatusCode::OK, Json(TeamListResponse { items })).into_response())
}

pub(super) async fn get_team(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(team_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let (organization_id, client) = locate_team(&service, identity.user_id, team_id).await?;
    let _ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    let teams = fetch_teams(&client, organization_id.as_uuid()).await?;
    let Some(team) = teams.into_iter().find(|team| team.id == team_id) else {
        return Err(AuthError::not_found("team not found"));
    };
    Ok((StatusCode::OK, Json(team)).into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateTeamRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    parent_team_id: Option<Option<Uuid>>,
    #[serde(default)]
    default_skill_bundles: Option<Value>,
    #[serde(default)]
    approval_escalation_timeout_sec: Option<i64>,
}

pub(super) async fn update_team(
    State(service): State<IamService>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(team_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: UpdateTeamRequest = parse_json_body(&body)?;
    let (organization_id, client) = locate_team(&service, identity.user_id, team_id).await?;
    let ctx = load_context_snapshot(&service, identity.user_id, organization_id).await?;
    ctx.require_organization_admin()?;
    let teams_list = fetch_teams(&client, organization_id.as_uuid()).await?;
    let Some(current) = teams_list.iter().find(|team| team.id == team_id).cloned() else {
        return Err(AuthError::not_found("team not found"));
    };
    let display_name = match request.display_name {
        Some(value) => validate_display_name(&value)?,
        None => current.display_name.clone(),
    };
    let parent_team_id = match request.parent_team_id {
        Some(value) => value,
        None => current.parent_team_id,
    };
    if parent_team_id == Some(team_id) {
        return Err(AuthError::new(
            422,
            "TEAM_HIERARCHY_CYCLE",
            "a team cannot be its own parent",
        ));
    }
    let map = team_hierarchy_map(&client, organization_id.as_uuid()).await?;
    validate_team_hierarchy(&map, Some((team_id, parent_team_id)))?;
    let default_skill_bundles = request
        .default_skill_bundles
        .unwrap_or_else(|| current.default_skill_bundles.clone());
    validate_team_settings(
        &default_skill_bundles,
        request.approval_escalation_timeout_sec,
    )?;
    let timeout = request
        .approval_escalation_timeout_sec
        .or(current.approval_escalation_timeout_sec);
    let view = TeamView {
        id: team_id,
        organization_id: organization_id.as_uuid(),
        parent_team_id,
        slug: current.slug.clone(),
        display_name: display_name.clone(),
        default_skill_bundles: default_skill_bundles.clone(),
        approval_escalation_timeout_sec: timeout,
    };
    let response_body = serde_json::to_value(&view)?;
    let scope_id = format!("teams:{}", organization_id.as_uuid());
    let version = dag_version(&client, &scope_id).await?;
    let timeout_literal = timeout
        .map(|value| format!("{value}::BIGINT"))
        .unwrap_or_else(|| "NULL".to_string());
    let domain_sql = format!(
        "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'teams dag version conflict'; \
         ASSERT EXISTS (SELECT 1 FROM teams WHERE _id = {}), 'team not found'; \
         UPDATE teams SET parent_team_id = {}, display_name = {}, default_skill_bundles = {}, \
         approval_escalation_timeout_sec = {} WHERE _id = {}; \
         UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
        sql_literal(&scope_id),
        version,
        uuid_literal(team_id),
        optional_uuid_literal(parent_team_id),
        sql_literal(&display_name),
        sql_literal(&serde_json::to_string(&default_skill_bundles)?),
        timeout_literal,
        uuid_literal(team_id),
        sql_literal(&scope_id),
    );
    let events = vec![DomainEventInput::for_organization_member(
        "team",
        team_id,
        "team.updated",
        ctx.organization_member_id.as_uuid(),
        response_body.to_string(),
    )];
    let audits = vec![AuditEventInput::allow(
        ctx.organization_member_id.as_uuid(),
        "team.update",
        "team",
        team_id,
        audit_ip_hmac(&service, &peer),
        json!({ "slug": current.slug }).to_string(),
    )];
    let path = format!("/v1/teams/{team_id}");
    execute_domain_mutation_http(DomainMutation {
        service: &service,
        client: &client,
        organization_id: organization_id.as_uuid(),
        actor_organization_member_id: ctx.organization_member_id.as_uuid(),
        method: "PATCH",
        path: &path,
        headers: &headers,
        request_body: &body,
        entity_type: "team",
        entity_id: team_id,
        response_status: 200,
        response_body: &response_body,
        conflict_code: "TEAM_DAG_CONFLICT",
        conflict_message: "team hierarchy changed concurrently",
        domain_sql,
        domain_events: events,
        audit_events: audits,
    })
    .await
}

#[derive(Debug, Serialize)]
pub(super) struct TeamMemberView {
    team_id: Uuid,
    user_id: Uuid,
    team_role: String,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct TeamMemberListResponse {
    items: Vec<TeamMemberView>,
}

async fn team_membership_role(
    tx: &mut xfeat_pg::TenantTx,
    organization_id: OrganizationId,
    team_id: Uuid,
    user_id: Uuid,
) -> Result<Option<String>, AuthError> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT team_role FROM team_memberships \
         WHERE organization_id = $1::UUID AND team_id = $2::UUID AND user_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .bind(user_id)
    .fetch_optional(tx.connection())
    .await?;
    Ok(role)
}

pub(super) async fn is_team_lead(
    service: &IamService,
    user_id: xfeat_core::UserId,
    organization_id: xfeat_core::OrganizationId,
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
    let role = team_membership_role(&mut tx, organization_id, team_id, user_id.as_uuid()).await?;
    tx.rollback().await?;
    Ok(role.as_deref() == Some(TeamRole::TeamLead.as_str()))
}

pub(super) async fn require_team_manager(
    tx: &mut xfeat_pg::TenantTx,
    ctx: &AuthContext,
    organization_id: OrganizationId,
    team_id: Uuid,
) -> Result<(), AuthError> {
    if ctx.organization_role.is_admin_or_owner() {
        return Ok(());
    }
    ctx.require_not_auditor()?;
    let role = team_membership_role(tx, organization_id, team_id, ctx.user_id.as_uuid()).await?;
    if role.as_deref() == Some(TeamRole::TeamLead.as_str()) {
        Ok(())
    } else {
        Err(AuthError::forbidden(
            "TEAM_LEAD_REQUIRED",
            "organization_admin+ or a team_lead of this team is required",
        ))
    }
}

pub(super) async fn list_team_members(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(team_id): Path<Uuid>,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_any(&headers).await?;
    let (organization_id, client) = locate_team(&service, identity.user_id, team_id).await?;
    let _ = client;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            &service.signer,
        )
        .await?;
    let ctx = load_context(&mut tx, identity.user_id, organization_id).await?;
    require_team_manager(&mut tx, &ctx, organization_id, team_id).await?;
    let rows: Vec<(Uuid, Uuid, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT team_id, user_id, team_role, created_at FROM team_memberships \
         WHERE organization_id = $1::UUID AND team_id = $2::UUID ORDER BY user_id",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .fetch_all(tx.connection())
    .await?;
    tx.rollback().await?;
    let items = rows
        .into_iter()
        .map(|(team_id, user_id, team_role, created_at)| TeamMemberView {
            team_id,
            user_id,
            team_role,
            created_at,
        })
        .collect();
    Ok((StatusCode::OK, Json(TeamMemberListResponse { items })).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddTeamMemberRequest {
    user_id: Uuid,
    team_role: String,
}

pub(super) async fn add_team_member(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(team_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let request: AddTeamMemberRequest = parse_json_body(&body)?;
    let team_role = TeamRole::parse(&request.team_role)?;
    let (organization_id, client) = locate_team(&service, identity.user_id, team_id).await?;
    if !team_exists(&client, organization_id.as_uuid(), team_id).await? {
        return Err(AuthError::not_found("team not found"));
    }
    let mut mutation = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "POST",
        &format!("/v1/teams/{team_id}/members"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let ctx = load_context(mutation.transaction(), identity.user_id, organization_id).await?;
    require_team_manager(mutation.transaction(), &ctx, organization_id, team_id).await?;
    let member_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_memberships \
         WHERE organization_id = $1::UUID AND user_id = $2::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(request.user_id)
    .fetch_optional(mutation.connection())
    .await?;
    let Some(member_role) = member_role else {
        return Err(AuthError::validation(
            "target user is not a member of this organization",
        ));
    };
    if member_role == "organization_auditor" {
        return Err(AuthError::validation(
            "organization_auditor role cannot hold a team membership",
        ));
    }
    let existing = team_membership_role(
        mutation.transaction(),
        organization_id,
        team_id,
        request.user_id,
    )
    .await?;
    sqlx::query(
        "INSERT INTO team_memberships (organization_id, team_id, user_id, team_role) \
         VALUES ($1::UUID, $2::UUID, $3::UUID, $4) \
         ON CONFLICT (organization_id, team_id, user_id) \
         DO UPDATE SET team_role = EXCLUDED.team_role",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .bind(request.user_id)
    .bind(team_role.as_str())
    .execute(mutation.connection())
    .await
    .map_err(map_sql_error)?;
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM team_memberships \
         WHERE organization_id = $1::UUID AND team_id = $2::UUID AND user_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .bind(request.user_id)
    .fetch_one(mutation.connection())
    .await?;
    let reply = HttpReply {
        status: if existing.is_some() { 200 } else { 201 },
        body: serde_json::to_value(TeamMemberView {
            team_id,
            user_id: request.user_id,
            team_role: team_role.as_str().to_string(),
            created_at,
        })?,
    };
    mutation.finish(reply).await
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct RemoveTeamMemberQuery {
    #[serde(default)]
    user_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoveTeamMemberRequest {
    user_id: Uuid,
}

pub(super) async fn remove_team_member(
    State(service): State<IamService>,
    headers: HeaderMap,
    Path(team_id): Path<Uuid>,
    Query(query): Query<RemoveTeamMemberQuery>,
    body: Bytes,
) -> Result<Response, AuthError> {
    let identity = service.auth.authenticate_mutation(&headers).await?;
    let user_id = match query.user_id {
        Some(id) => id,
        None => parse_json_body::<RemoveTeamMemberRequest>(&body)?.user_id,
    };
    let (organization_id, client) = locate_team(&service, identity.user_id, team_id).await?;
    let _ = client;
    let mut mutation = match begin_tenant_mutation(
        &service,
        identity.user_id,
        organization_id,
        "DELETE",
        &format!("/v1/teams/{team_id}/members"),
        &headers,
        &body,
    )
    .await?
    {
        MutationStart::Replayed(response) => return Ok(response),
        MutationStart::Execute { tx, pending } => TenantMutation::new(tx, pending),
    };
    let ctx = load_context(mutation.transaction(), identity.user_id, organization_id).await?;
    require_team_manager(mutation.transaction(), &ctx, organization_id, team_id).await?;
    let deleted = sqlx::query(
        "DELETE FROM team_memberships \
         WHERE organization_id = $1::UUID AND team_id = $2::UUID AND user_id = $3::UUID",
    )
    .bind(organization_id.as_uuid())
    .bind(team_id)
    .bind(user_id)
    .execute(mutation.connection())
    .await
    .map_err(map_sql_error)?;
    if deleted.rows_affected() == 0 {
        return Err(AuthError::not_found("team membership not found"));
    }
    let reply = HttpReply {
        status: 204,
        body: Value::Null,
    };
    mutation.finish(reply).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use xfeat_core::{
        ApprovalsPolicy, IsolationPolicy, IsolationTier, NetworkDefault, NetworkPolicy,
        ResourcesPolicy,
    };

    fn assert_error(error: &AuthError, status: u16, code: &str, message: &str) {
        assert_eq!(error.status(), status);
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
    }

    #[test]
    fn validate_team_settings_checks_array_before_timeout() {
        let Err(error) = validate_team_settings(&json!({}), Some(0)) else {
            panic!("non-array bundles must fail validation");
        };
        assert_error(
            &error,
            422,
            "VALIDATION_FAILED",
            "default_skill_bundles must be an array",
        );

        let Err(error) = validate_team_settings(&json!({}), Some(-5)) else {
            panic!("non-array bundles must fail validation");
        };
        assert_error(
            &error,
            422,
            "VALIDATION_FAILED",
            "default_skill_bundles must be an array",
        );
    }

    #[test]
    fn validate_team_settings_rejects_non_positive_timeout() {
        let Err(error) = validate_team_settings(&json!([]), Some(0)) else {
            panic!("zero timeout must fail validation");
        };
        assert_error(
            &error,
            422,
            "VALIDATION_FAILED",
            "approval_escalation_timeout_sec must be greater than zero",
        );

        let Err(error) = validate_team_settings(&json!([]), Some(-1)) else {
            panic!("negative timeout must fail validation");
        };
        assert_error(
            &error,
            422,
            "VALIDATION_FAILED",
            "approval_escalation_timeout_sec must be greater than zero",
        );
    }

    #[test]
    fn validate_team_settings_accepts_valid_settings() {
        assert_eq!(validate_team_settings(&json!([]), None), Ok(()));
        assert_eq!(validate_team_settings(&json!(["core"]), Some(1)), Ok(()));
    }

    #[test]
    fn project_status_parses_and_formats_exact_values() {
        let active = match ProjectStatus::parse("active") {
            Ok(status) => status,
            Err(_) => panic!("'active' must parse"),
        };
        assert_eq!(active, ProjectStatus::Active);
        assert_eq!(active.as_str(), "active");

        let archived = match ProjectStatus::parse("archived") {
            Ok(status) => status,
            Err(_) => panic!("'archived' must parse"),
        };
        assert_eq!(archived, ProjectStatus::Archived);
        assert_eq!(archived.as_str(), "archived");
    }

    #[test]
    fn project_status_rejects_other_values() {
        for value in ["Active", "ARCHIVED", "draft", ""] {
            let Err(error) = ProjectStatus::parse(value) else {
                panic!("unexpected project status '{value}' must fail");
            };
            assert_error(
                &error,
                422,
                "VALIDATION_FAILED",
                "project status must be 'active' or 'archived'",
            );
        }
    }

    #[test]
    fn team_role_parses_and_formats_exact_values() {
        let team_lead = match TeamRole::parse("team_lead") {
            Ok(role) => role,
            Err(_) => panic!("'team_lead' must parse"),
        };
        assert_eq!(team_lead, TeamRole::TeamLead);
        assert_eq!(team_lead.as_str(), "team_lead");

        let team_member = match TeamRole::parse("team_member") {
            Ok(role) => role,
            Err(_) => panic!("'team_member' must parse"),
        };
        assert_eq!(team_member, TeamRole::TeamMember);
        assert_eq!(team_member.as_str(), "team_member");
    }

    #[test]
    fn team_role_rejects_other_values() {
        for value in ["TeamLead", "TEAM_MEMBER", "organization_auditor", ""] {
            let Err(error) = TeamRole::parse(value) else {
                panic!("unexpected team role '{value}' must fail");
            };
            assert_error(
                &error,
                422,
                "VALIDATION_FAILED",
                "team_role must be 'team_lead' or 'team_member'",
            );
        }
    }

    #[test]
    fn hierarchy_error_constructors_preserve_codes_and_messages() {
        assert_error(
            &team_hierarchy_cycle_error(),
            422,
            "TEAM_HIERARCHY_CYCLE",
            "the team hierarchy change would create a cycle",
        );
        assert_error(
            &team_hierarchy_depth_error(),
            422,
            "TEAM_HIERARCHY_DEPTH_EXCEEDED",
            "the team hierarchy may contain at most 5 levels",
        );
    }

    #[test]
    fn resolve_effective_floor_merges_layers_in_order() {
        let floor = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::UserspaceKernel),
                allow_nested_docker: Some(false),
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(8),
                ..ResourcesPolicy::default()
            }),
            ..SandboxPolicy::default()
        };
        let organization_policy = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: None,
            }),
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec!["api.example.com:443".to_string()]),
                secret_proxy_bindings: None,
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(4),
                ..ResourcesPolicy::default()
            }),
            require_attested_sandbox: Some(true),
            ..SandboxPolicy::default()
        };
        let project_policy = SandboxPolicy {
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(2),
                memory_mb: Some(2048),
                ..ResourcesPolicy::default()
            }),
            approvals: Some(ApprovalsPolicy {
                require_human_for: Some(vec!["deploy".to_string()]),
            }),
            ..SandboxPolicy::default()
        };
        let effective = match resolve_effective_floor(&floor, &organization_policy, &project_policy)
        {
            Ok(policy) => policy,
            Err(_) => panic!("valid layers must merge"),
        };
        let expected = SandboxPolicy {
            version: 1,
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: Some(false),
            }),
            filesystem: None,
            network: Some(NetworkPolicy {
                default: Some(NetworkDefault::Deny),
                egress_allowlist: Some(vec!["api.example.com:443".to_string()]),
                secret_proxy_bindings: None,
            }),
            resources: Some(ResourcesPolicy {
                cpu_cores: Some(2),
                memory_mb: Some(2048),
                ..ResourcesPolicy::default()
            }),
            approvals: Some(ApprovalsPolicy {
                require_human_for: Some(vec!["deploy".to_string()]),
            }),
            require_attested_sandbox: Some(true),
        };
        assert_eq!(effective, expected);
    }

    #[test]
    fn resolve_effective_floor_rejects_organization_weakening() {
        let floor = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::Microvm),
                allow_nested_docker: None,
            }),
            ..SandboxPolicy::default()
        };
        let organization_policy = SandboxPolicy {
            isolation: Some(IsolationPolicy {
                required_isolation_tier: Some(IsolationTier::UserspaceKernel),
                allow_nested_docker: None,
            }),
            ..SandboxPolicy::default()
        };
        let Err(error) =
            resolve_effective_floor(&floor, &organization_policy, &SandboxPolicy::default())
        else {
            panic!("weakening organization policy must fail");
        };
        assert_error(
            &error,
            422,
            "SANDBOX_POLICY_WEAKENING",
            "child policy weakens parent restriction: isolation.required_isolation_tier",
        );
    }

    #[test]
    fn resolve_effective_floor_maps_weakening_error() {
        let floor = SandboxPolicy {
            require_attested_sandbox: Some(true),
            ..SandboxPolicy::default()
        };
        let organization_policy = SandboxPolicy::default();
        let project_policy = SandboxPolicy {
            require_attested_sandbox: Some(false),
            ..SandboxPolicy::default()
        };
        let Err(error) = resolve_effective_floor(&floor, &organization_policy, &project_policy)
        else {
            panic!("weakening project policy must fail");
        };
        assert_error(
            &error,
            422,
            "SANDBOX_POLICY_WEAKENING",
            "child policy weakens parent restriction: require_attested_sandbox",
        );
    }
    #[test]
    fn resolve_effective_floor_validates_cross_field_rules_after_merge_in_both_orders() {
        let binding = json!({"network": {"secret_proxy_bindings": [{
            "mode": "ephemeral_ca_mitm",
            "local_upstream_env": "HTTPS_PROXY",
            "secret_id": "0193f1a0-7000-7000-8000-000000000002",
            "upstream_url": "https://api.anthropic.com:443",
            "inject_header": "x-api-key"
        }]}});
        let ca = json!({"filesystem": {
            "rootfs_read_only": true,
            "read_only_mounts": ["/run/xfeat/ca-bundle.pem"]
        }});
        let binding_policy = match parse_sandbox_policy(&binding, "binding") {
            Ok(policy) => policy,
            Err(error) => panic!("binding layer should parse: {}", error.message()),
        };
        let ca_policy = match parse_sandbox_policy(&ca, "ca") {
            Ok(policy) => policy,
            Err(error) => panic!("CA layer should parse: {}", error.message()),
        };
        assert!(
            resolve_effective_floor(&binding_policy, &ca_policy, &SandboxPolicy::default()).is_ok()
        );
        assert!(
            resolve_effective_floor(&ca_policy, &binding_policy, &SandboxPolicy::default()).is_ok()
        );
        let Err(error) = resolve_effective_floor(
            &SandboxPolicy::default(),
            &SandboxPolicy::default(),
            &binding_policy,
        ) else {
            panic!("invalid effective policy must be rejected");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
    }
}
