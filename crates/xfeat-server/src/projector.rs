//! Two-step `XTDB -> PostgreSQL` Projector under `xfeat_projector`.
//!
//! Step 1 enumerates whole `xt.txs` rows strictly after the observed cursor
//! without filtering `committed`; step 2 reads all `domain_events` for the
//! selected continuous prefix (`committed = true`) joined on `system_time`.
//! Each event runs in a PostgreSQL `SAVEPOINT`; `40001`/`40P01` restart the
//! whole batch transaction, while a stable error after three attempts is
//! quarantined in `projector_dead_letter` and transitions the organization to
//! `degraded` without advancing `last_applied_tx_id` over the poison tx.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use uuid::Uuid;
use xfeat_core::OrganizationId;
use xfeat_pg::{PgError, TenantPrincipal, TenantSigner, TenantTx};
use xfeat_xtdb::{XtdbClient, XtdbError, XtdbTenantRouter};

use crate::leader::{LeaderError, LeaderFence, verify_leader_epoch};
use crate::metrics::Metrics;

pub const PROJECTOR_TX_BATCH_LIMIT: usize = 100;
pub const PROJECTOR_EVENT_MAX_ATTEMPTS: u32 = 3;
pub const PROJECTOR_BATCH_MAX_RETRIES: u32 = 5;
pub const PROJECTOR_POLL_INTERVAL: Duration = Duration::from_millis(250);
pub const PROJECTOR_ORGANIZATION_CONCURRENCY: usize = 8;
pub const PROJECTOR_STATEMENT_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug)]
pub enum ProjectorError {
    Database(sqlx::Error),
    Tenant(PgError),
    Xtdb(XtdbError),
    Leader(LeaderError),
    Invalid(String),
    Config(String),
    RetriesExhausted(usize),
}

impl fmt::Display for ProjectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "projector PostgreSQL error: {error}"),
            Self::Tenant(error) => write!(formatter, "projector tenant context error: {error}"),
            Self::Xtdb(error) => write!(formatter, "projector XTDB error: {error}"),
            Self::Leader(error) => write!(formatter, "projector leader fence error: {error}"),
            Self::Invalid(reason) => write!(formatter, "projector validation error: {reason}"),
            Self::Config(reason) => write!(formatter, "projector configuration error: {reason}"),
            Self::RetriesExhausted(attempts) => write!(
                formatter,
                "projector batch transaction did not recover after {attempts} attempts"
            ),
        }
    }
}

impl Error for ProjectorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Tenant(error) => Some(error),
            Self::Xtdb(error) => Some(error),
            Self::Leader(error) => Some(error),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for ProjectorError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<PgError> for ProjectorError {
    fn from(error: PgError) -> Self {
        Self::Tenant(error)
    }
}

impl From<XtdbError> for ProjectorError {
    fn from(error: XtdbError) -> Self {
        Self::Xtdb(error)
    }
}

impl From<LeaderError> for ProjectorError {
    fn from(error: LeaderError) -> Self {
        Self::Leader(error)
    }
}

#[derive(Debug)]
pub enum HandlerError {
    Database(sqlx::Error),
    Xtdb(XtdbError),
    Invalid(String),
    Stable(String),
}

impl HandlerError {
    fn is_serialization_failure(&self) -> bool {
        matches!(self, Self::Database(error) if is_serialization_failure(error))
    }
}

impl fmt::Display for HandlerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "handler PostgreSQL error: {error}"),
            Self::Xtdb(error) => write!(formatter, "handler XTDB error: {error}"),
            Self::Invalid(reason) => write!(formatter, "handler validation error: {reason}"),
            Self::Stable(reason) => write!(formatter, "handler stable error: {reason}"),
        }
    }
}

impl Error for HandlerError {}

impl From<sqlx::Error> for HandlerError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<XtdbError> for HandlerError {
    fn from(error: XtdbError) -> Self {
        Self::Xtdb(error)
    }
}

pub fn is_serialization_failure(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .is_some_and(|code| code == "40001" || code == "40P01")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEventRecord {
    pub event_id: Uuid,
    pub entity_type: String,
    pub entity_id: Uuid,
    pub event_type: String,
    pub payload: String,
    pub event_batch_id: String,
    pub tx_id: i64,
    pub system_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerOutcome {
    Applied,
    /// The entity document is absent from the XTDB snapshot (for example after
    /// `ERASE`); the safe action is a skip counted by
    /// `xfeat_projector_erased_skip_total`.
    ErasedSkip,
}

pub type HandlerFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HandlerError>> + Send + 'a>>;

pub trait ProjectionHandler: Send + Sync {
    fn name(&self) -> &str;
    fn handles(&self, event: &DomainEventRecord) -> bool;
    fn apply<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        xtdb: &'a XtdbClient,
        organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome>;
}

#[derive(Clone, Default)]
pub struct HandlerRegistry {
    handlers: Vec<Arc<dyn ProjectionHandler>>,
}

impl fmt::Debug for HandlerRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandlerRegistry")
            .field(
                "handlers",
                &self
                    .handlers
                    .iter()
                    .map(|handler| handler.name().to_string())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Block 1 base handlers: `projection_projects`, `projection_tasks`,
    /// `projection_runs`, `run_queue` and `s3_blob_references pending -> pinned`.
    pub fn block1_default() -> Self {
        Self::new()
            .register(Arc::new(ProjectProjectionHandler))
            .register(Arc::new(TaskProjectionHandler))
            .register(Arc::new(RunProjectionHandler))
            .register(Arc::new(S3BlobReferencePinHandler))
    }

    pub fn register(mut self, handler: Arc<dyn ProjectionHandler>) -> Self {
        self.handlers.push(handler);
        self
    }

    pub fn handler_names(&self) -> Vec<String> {
        self.handlers
            .iter()
            .map(|handler| handler.name().to_string())
            .collect()
    }

    async fn apply_event(
        &self,
        connection: &mut PgConnection,
        xtdb: &XtdbClient,
        organization_id: Uuid,
        event: &DomainEventRecord,
    ) -> Result<HandlerOutcome, HandlerError> {
        let mut matched = false;
        let mut applied = false;
        let mut erased_skipped = false;
        for handler in &self.handlers {
            if !handler.handles(event) {
                continue;
            }
            matched = true;
            match handler
                .apply(connection, xtdb, organization_id, event)
                .await?
            {
                HandlerOutcome::Applied => applied = true,
                HandlerOutcome::ErasedSkip => erased_skipped = true,
            }
        }
        if matched && !applied && erased_skipped {
            Ok(HandlerOutcome::ErasedSkip)
        } else {
            Ok(HandlerOutcome::Applied)
        }
    }
}

fn format_xtdb_timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_xtdb_timestamp(text: &str) -> Result<DateTime<Utc>, HandlerError> {
    let normalized = text.strip_suffix("[UTC]").unwrap_or(text);
    if let Ok(parsed) = DateTime::parse_from_rfc3339(normalized) {
        return Ok(parsed.with_timezone(&Utc));
    }
    let spaced = normalized.replace(' ', "T");
    DateTime::parse_from_rfc3339(&spaced)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| HandlerError::Invalid(format!("invalid XTDB timestamp '{text}': {error}")))
}

fn parse_uuid(text: &str, field: &str) -> Result<Uuid, HandlerError> {
    Uuid::parse_str(text)
        .map_err(|error| HandlerError::Invalid(format!("invalid {field} UUID '{text}': {error}")))
}

fn parse_bool_text(text: &str, field: &str) -> Result<bool, HandlerError> {
    match text {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(HandlerError::Invalid(format!(
            "invalid {field} boolean '{text}'"
        ))),
    }
}

fn parse_json(text: &str, field: &str) -> Result<Value, HandlerError> {
    serde_json::from_str::<Value>(text)
        .map_err(|error| HandlerError::Invalid(format!("invalid {field} JSON: {error}")))
}

fn row_text(row: &tokio_postgres::Row, column: &str) -> Result<String, HandlerError> {
    row.try_get::<_, String>(column)
        .map_err(|error| HandlerError::Invalid(format!("reading XTDB column {column}: {error}")))
}

fn row_optional_text(
    row: &tokio_postgres::Row,
    column: &str,
) -> Result<Option<String>, HandlerError> {
    row.try_get::<_, Option<String>>(column)
        .map_err(|error| HandlerError::Invalid(format!("reading XTDB column {column}: {error}")))
}

fn row_i64(row: &tokio_postgres::Row, column: &str) -> Result<i64, HandlerError> {
    row.try_get::<_, i64>(column)
        .map_err(|error| HandlerError::Invalid(format!("reading XTDB column {column}: {error}")))
}

async fn xtdb_as_of(
    client: &XtdbClient,
    table: &str,
    columns: &str,
    system_time: DateTime<Utc>,
    entity_id: Uuid,
) -> Result<Option<tokio_postgres::Row>, HandlerError> {
    let sql = format!(
        "SELECT {columns} FROM {table} FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID"
    );
    let timestamp = format_xtdb_timestamp(system_time);
    let id = entity_id.to_string();
    let rows = client.query(&sql, &[&timestamp, &id]).await?;
    Ok(rows.into_iter().next())
}

#[derive(Clone, Debug)]
struct ProjectProjectionHandler;

impl ProjectionHandler for ProjectProjectionHandler {
    fn name(&self) -> &str {
        "projection_projects"
    }

    fn handles(&self, event: &DomainEventRecord) -> bool {
        event.entity_type == "project"
    }

    fn apply<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        xtdb: &'a XtdbClient,
        organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome> {
        Box::pin(async move {
            let Some(row) = xtdb_as_of(
                xtdb,
                "projects",
                "CAST(_id AS VARCHAR) AS id, CAST(owner_team_id AS VARCHAR) AS owner_team_id, \
                 CAST(slug AS VARCHAR) AS slug, CAST(display_name AS VARCHAR) AS display_name, \
                 CAST(status AS VARCHAR) AS status, \
                 CAST(require_attested_sandbox AS VARCHAR) AS require_attested_sandbox, \
                 CAST(sandbox_policy AS VARCHAR) AS sandbox_policy",
                event.system_time,
                event.entity_id,
            )
            .await?
            else {
                return Ok(HandlerOutcome::ErasedSkip);
            };
            let id = parse_uuid(&row_text(&row, "id")?, "project id")?;
            let owner_team_id = parse_uuid(&row_text(&row, "owner_team_id")?, "owner_team_id")?;
            let slug = row_text(&row, "slug")?;
            let display_name = row_text(&row, "display_name")?;
            let status = row_text(&row, "status")?;
            let require_attested_sandbox = parse_bool_text(
                &row_text(&row, "require_attested_sandbox")?,
                "require_attested_sandbox",
            )?;
            let policy_text =
                row_optional_text(&row, "sandbox_policy")?.unwrap_or_else(|| "{}".to_string());
            let sandbox_policy = parse_json(&policy_text, "sandbox_policy")?;
            sqlx::query(
                "INSERT INTO projection_projects \
                 (id, organization_id, owner_team_id, slug, display_name, status, \
                  require_attested_sandbox, sandbox_policy, source_tx_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (organization_id, id) DO UPDATE SET \
                   owner_team_id = EXCLUDED.owner_team_id, \
                   slug = EXCLUDED.slug, \
                   display_name = EXCLUDED.display_name, \
                   status = EXCLUDED.status, \
                   require_attested_sandbox = EXCLUDED.require_attested_sandbox, \
                   sandbox_policy = EXCLUDED.sandbox_policy, \
                   source_tx_id = EXCLUDED.source_tx_id \
                 WHERE projection_projects.source_tx_id <= EXCLUDED.source_tx_id",
            )
            .bind(id)
            .bind(organization_id)
            .bind(owner_team_id)
            .bind(slug)
            .bind(display_name)
            .bind(status)
            .bind(require_attested_sandbox)
            .bind(sqlx::types::Json(sandbox_policy))
            .bind(event.tx_id)
            .execute(&mut *connection)
            .await?;
            Ok(HandlerOutcome::Applied)
        })
    }
}

#[derive(Clone, Debug)]
struct TaskProjectionHandler;

impl ProjectionHandler for TaskProjectionHandler {
    fn name(&self) -> &str {
        "projection_tasks"
    }

    fn handles(&self, event: &DomainEventRecord) -> bool {
        event.entity_type == "task"
    }

    fn apply<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        xtdb: &'a XtdbClient,
        organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome> {
        Box::pin(async move {
            let Some(row) = xtdb_as_of(
                xtdb,
                "tasks",
                "CAST(_id AS VARCHAR) AS id, CAST(project_id AS VARCHAR) AS project_id, \
                 CAST(parent_task_id AS VARCHAR) AS parent_task_id, CAST(title AS VARCHAR) AS title, \
                 CAST(status AS VARCHAR) AS status, CAST(priority AS BIGINT) AS priority, \
                 CAST(assigned_agent_id AS VARCHAR) AS assigned_agent_id, \
                 CAST(retry_on_agent_error AS VARCHAR) AS retry_on_agent_error",
                event.system_time,
                event.entity_id,
            )
            .await?
            else {
                return Ok(HandlerOutcome::ErasedSkip);
            };
            let id = parse_uuid(&row_text(&row, "id")?, "task id")?;
            let project_id = parse_uuid(&row_text(&row, "project_id")?, "project_id")?;
            let parent_task_id = row_optional_text(&row, "parent_task_id")?
                .map(|text| parse_uuid(&text, "parent_task_id"))
                .transpose()?;
            let title = row_text(&row, "title")?;
            let status = row_text(&row, "status")?;
            let priority = i32::try_from(row_i64(&row, "priority")?)
                .map_err(|_| HandlerError::Invalid("task priority overflow".to_string()))?;
            let assigned_agent_id = row_optional_text(&row, "assigned_agent_id")?
                .map(|text| parse_uuid(&text, "assigned_agent_id"))
                .transpose()?;
            let retry_on_agent_error = parse_bool_text(
                &row_text(&row, "retry_on_agent_error")?,
                "retry_on_agent_error",
            )?;
            sqlx::query(
                "INSERT INTO projection_tasks \
                 (id, organization_id, project_id, parent_task_id, title, status, priority, \
                  assigned_agent_id, retry_on_agent_error, source_tx_id, source_system_from) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (organization_id, id) DO UPDATE SET \
                   project_id = EXCLUDED.project_id, \
                   parent_task_id = EXCLUDED.parent_task_id, \
                   title = EXCLUDED.title, \
                   status = EXCLUDED.status, \
                   priority = EXCLUDED.priority, \
                   assigned_agent_id = EXCLUDED.assigned_agent_id, \
                   retry_on_agent_error = EXCLUDED.retry_on_agent_error, \
                   source_tx_id = EXCLUDED.source_tx_id, \
                   source_system_from = EXCLUDED.source_system_from \
                 WHERE projection_tasks.source_tx_id <= EXCLUDED.source_tx_id",
            )
            .bind(id)
            .bind(organization_id)
            .bind(project_id)
            .bind(parent_task_id)
            .bind(title)
            .bind(status)
            .bind(priority)
            .bind(assigned_agent_id)
            .bind(retry_on_agent_error)
            .bind(event.tx_id)
            .bind(event.system_time)
            .execute(&mut *connection)
            .await?;
            Ok(HandlerOutcome::Applied)
        })
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RunSelectorDocument {
    required_scope: Option<String>,
    required_isolation_tier: Option<String>,
    require_attested_sandbox: Option<bool>,
    allowed_sandbox_runtimes: Option<Vec<String>>,
    agent_runtime_kind: Option<String>,
    required_labels: Option<Value>,
    priority: Option<i32>,
    target_node_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RequiredScope {
    #[default]
    SharedOrganization,
    ProjectDedicated,
    PersonalLocal,
}

impl RequiredScope {
    fn parse(value: &str) -> Result<Self, HandlerError> {
        match value {
            "shared_organization" => Ok(Self::SharedOrganization),
            "project_dedicated" => Ok(Self::ProjectDedicated),
            "personal_local" => Ok(Self::PersonalLocal),
            other => Err(HandlerError::Invalid(format!(
                "invalid required_scope '{other}'"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::SharedOrganization => "shared_organization",
            Self::ProjectDedicated => "project_dedicated",
            Self::PersonalLocal => "personal_local",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum IsolationTier {
    #[default]
    Microvm,
    UserspaceKernel,
}

impl IsolationTier {
    fn parse(value: &str) -> Result<Self, HandlerError> {
        match value {
            "microvm" => Ok(Self::Microvm),
            "userspace_kernel" => Ok(Self::UserspaceKernel),
            other => Err(HandlerError::Invalid(format!(
                "invalid required_isolation_tier '{other}'"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Microvm => "microvm",
            Self::UserspaceKernel => "userspace_kernel",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AgentRuntimeKind {
    ClaudeCodeCli,
    CodexCli,
    OpencodeCli,
    PiCli,
    AntigravityCli,
    AcpGeneric,
    #[default]
    MockDeterministic,
}

impl AgentRuntimeKind {
    fn parse(value: &str) -> Result<Self, HandlerError> {
        match value {
            "claude_code_cli" => Ok(Self::ClaudeCodeCli),
            "codex_cli" => Ok(Self::CodexCli),
            "opencode_cli" => Ok(Self::OpencodeCli),
            "pi_cli" => Ok(Self::PiCli),
            "antigravity_cli" => Ok(Self::AntigravityCli),
            "acp_generic" => Ok(Self::AcpGeneric),
            "mock_deterministic" => Ok(Self::MockDeterministic),
            other => Err(HandlerError::Invalid(format!(
                "invalid agent_runtime_kind '{other}'"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCodeCli => "claude_code_cli",
            Self::CodexCli => "codex_cli",
            Self::OpencodeCli => "opencode_cli",
            Self::PiCli => "pi_cli",
            Self::AntigravityCli => "antigravity_cli",
            Self::AcpGeneric => "acp_generic",
            Self::MockDeterministic => "mock_deterministic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxRuntime {
    Kata,
    Gvisor,
    Libkrun,
    DockerSandbox,
    PodmanMicrovm,
    WindowsWhp,
}

impl SandboxRuntime {
    fn parse(value: &str) -> Result<Self, HandlerError> {
        match value {
            "kata" => Ok(Self::Kata),
            "gvisor" => Ok(Self::Gvisor),
            "libkrun" => Ok(Self::Libkrun),
            "docker_sandbox" => Ok(Self::DockerSandbox),
            "podman_microvm" => Ok(Self::PodmanMicrovm),
            "windows_whp" => Ok(Self::WindowsWhp),
            other => Err(HandlerError::Invalid(format!(
                "invalid allowed_sandbox_runtimes value '{other}'"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Kata => "kata",
            Self::Gvisor => "gvisor",
            Self::Libkrun => "libkrun",
            Self::DockerSandbox => "docker_sandbox",
            Self::PodmanMicrovm => "podman_microvm",
            Self::WindowsWhp => "windows_whp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunStatus {
    Queued,
    Leased,
    Running,
    WaitingHuman,
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
}

impl RunStatus {
    fn parse(value: &str) -> Result<Self, HandlerError> {
        match value {
            "queued" => Ok(Self::Queued),
            "leased" => Ok(Self::Leased),
            "running" => Ok(Self::Running),
            "waiting_human" => Ok(Self::WaitingHuman),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "timed_out" => Ok(Self::TimedOut),
            other => Err(HandlerError::Invalid(format!(
                "unknown run status '{other}'"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Leased => "leased",
            Self::Running => "running",
            Self::WaitingHuman => "waiting_human",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
        }
    }

    fn queue_status(self) -> &'static str {
        match self {
            Self::Queued => "ready",
            Self::Leased | Self::Running => "leased",
            Self::WaitingHuman => "paused_waiting_human",
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::TimedOut => "completed",
        }
    }

    fn status_key(self) -> &'static str {
        if matches!(self, Self::TimedOut) {
            "timed_out"
        } else {
            self.queue_status()
        }
    }

    fn clears_leases(self) -> bool {
        matches!(
            self,
            Self::Queued
                | Self::WaitingHuman
                | Self::Succeeded
                | Self::Failed
                | Self::Cancelled
                | Self::TimedOut
        )
    }
}

#[derive(Debug)]
struct RunSelectorSettings {
    required_scope: RequiredScope,
    required_isolation_tier: IsolationTier,
    require_attested_sandbox: bool,
    allowed_sandbox_runtimes: Vec<String>,
    agent_runtime_kind: AgentRuntimeKind,
    required_labels: Value,
    priority: i32,
    target_node_id: Option<Uuid>,
}

fn parse_run_selector(
    event: &DomainEventRecord,
    raw: &str,
) -> Result<RunSelectorSettings, HandlerError> {
    let selector: RunSelectorDocument = serde_json::from_str(raw).map_err(|error| {
        HandlerError::Invalid(format!(
            "invalid effective_node_selector for event {}: {error}",
            event.event_id
        ))
    })?;
    let required_scope = match selector.required_scope.as_deref() {
        Some(scope) => RequiredScope::parse(scope)?,
        None => RequiredScope::default(),
    };
    let required_isolation_tier = match selector.required_isolation_tier.as_deref() {
        Some(tier) => IsolationTier::parse(tier)?,
        None => IsolationTier::default(),
    };
    let agent_runtime_kind = match selector.agent_runtime_kind.as_deref() {
        Some(runtime) => AgentRuntimeKind::parse(runtime)?,
        None => AgentRuntimeKind::default(),
    };
    let allowed_sandbox_runtimes = match selector.allowed_sandbox_runtimes {
        Some(runtimes) => {
            let mut validated = Vec::with_capacity(runtimes.len());
            for runtime in runtimes {
                validated.push(SandboxRuntime::parse(&runtime)?.as_str().to_string());
            }
            validated
        }
        None => Vec::new(),
    };
    Ok(RunSelectorSettings {
        required_scope,
        required_isolation_tier,
        require_attested_sandbox: selector.require_attested_sandbox.unwrap_or(true),
        allowed_sandbox_runtimes,
        agent_runtime_kind,
        required_labels: selector
            .required_labels
            .unwrap_or_else(|| Value::Object(Default::default())),
        priority: selector.priority.unwrap_or(20),
        target_node_id: selector.target_node_id,
    })
}

#[derive(Clone, Debug)]
struct RunRow {
    id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    agent_id: Uuid,
    triggered_by_organization_member_id: Uuid,
    assigned_node_id: Option<Uuid>,
    selected_sandbox_runtime: Option<String>,
    execution_mode: String,
    source_erased: bool,
    status_text: String,
    fencing_token: i64,
    snapshot_system_time: Option<DateTime<Utc>>,
    snapshot_valid_time: Option<DateTime<Utc>>,
    context_manifest_id: Option<Uuid>,
    pty_recording_s3_key: Option<String>,
    workspace_snapshot_s3_key: Option<String>,
    exit_code: Option<i32>,
    error_summary: Option<String>,
    selector_raw: String,
}

#[derive(Debug)]
struct RunProjection {
    row: RunRow,
    selector: RunSelectorSettings,
    run_status: RunStatus,
}

#[derive(Clone, Debug)]
struct RunEventPayload {
    resume_increment: bool,
    attempt_increment: bool,
    backoff_seconds: Option<f64>,
    human_wait_timeout_sec: f64,
}

fn parse_run_row(row: &tokio_postgres::Row) -> Result<RunRow, HandlerError> {
    let id = parse_uuid(&row_text(row, "id")?, "run id")?;
    let project_id = parse_uuid(&row_text(row, "project_id")?, "project_id")?;
    let task_id = parse_uuid(&row_text(row, "task_id")?, "task_id")?;
    let agent_id = parse_uuid(&row_text(row, "agent_id")?, "agent_id")?;
    let triggered_by_organization_member_id = parse_uuid(
        &row_text(row, "triggered_by_organization_member_id")?,
        "triggered_by_organization_member_id",
    )?;
    let assigned_node_id = row_optional_text(row, "assigned_node_id")?
        .map(|text| parse_uuid(&text, "assigned_node_id"))
        .transpose()?;
    let selected_sandbox_runtime = row_optional_text(row, "selected_sandbox_runtime")?;
    let execution_mode = row_text(row, "execution_mode")?;
    let source_erased = parse_bool_text(&row_text(row, "source_erased")?, "source_erased")?;
    let status_text = row_text(row, "status")?;
    let fencing_token = row_i64(row, "fencing_token")?;
    let snapshot_system_time = row_optional_text(row, "snapshot_system_time")?
        .map(|text| parse_xtdb_timestamp(&text))
        .transpose()?;
    let snapshot_valid_time = row_optional_text(row, "snapshot_valid_time")?
        .map(|text| parse_xtdb_timestamp(&text))
        .transpose()?;
    let context_manifest_id = row_optional_text(row, "context_manifest_id")?
        .map(|text| parse_uuid(&text, "context_manifest_id"))
        .transpose()?;
    let pty_recording_s3_key = row_optional_text(row, "pty_recording_s3_key")?;
    let workspace_snapshot_s3_key = row_optional_text(row, "workspace_snapshot_s3_key")?;
    let exit_code = row_optional_text(row, "exit_code")?
        .map(|text| {
            let value = text.parse::<i64>().map_err(|error| {
                HandlerError::Invalid(format!("invalid run exit_code '{text}': {error}"))
            })?;
            i32::try_from(value)
                .map_err(|_| HandlerError::Invalid("run exit_code overflow".to_string()))
        })
        .transpose()?;
    let error_summary = row_optional_text(row, "error_summary")?;
    let selector_raw =
        row_optional_text(row, "effective_node_selector")?.unwrap_or_else(|| "{}".to_string());
    Ok(RunRow {
        id,
        project_id,
        task_id,
        agent_id,
        triggered_by_organization_member_id,
        assigned_node_id,
        selected_sandbox_runtime,
        execution_mode,
        source_erased,
        status_text,
        fencing_token,
        snapshot_system_time,
        snapshot_valid_time,
        context_manifest_id,
        pty_recording_s3_key,
        workspace_snapshot_s3_key,
        exit_code,
        error_summary,
        selector_raw,
    })
}

fn parse_run_event_payload(raw: &str) -> RunEventPayload {
    let event_payload = serde_json::from_str::<Value>(raw).unwrap_or(Value::Null);
    RunEventPayload {
        resume_increment: event_payload
            .get("resume_count_incremented")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        attempt_increment: event_payload
            .get("attempt_incremented")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        backoff_seconds: event_payload.get("backoff_seconds").and_then(Value::as_f64),
        human_wait_timeout_sec: event_payload
            .get("human_wait_timeout_sec")
            .and_then(Value::as_f64)
            .unwrap_or(86_400.0),
    }
}

async fn upsert_projection_run(
    connection: &mut PgConnection,
    organization_id: Uuid,
    event: &DomainEventRecord,
    projection: &RunProjection,
) -> Result<(), HandlerError> {
    let row = &projection.row;
    sqlx::query(
        "INSERT INTO projection_runs \
         (id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, assigned_node_id, selected_sandbox_runtime, \
          execution_mode, source_erased, status, fencing_token, snapshot_system_time, \
          snapshot_valid_time, context_manifest_id, pty_recording_s3_key, \
          workspace_snapshot_s3_key, exit_code, error_summary, source_tx_id, source_system_from) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                 $16, $17, $18, $19, $20, $21) \
         ON CONFLICT (organization_id, id) DO UPDATE SET \
           project_id = EXCLUDED.project_id, \
           task_id = EXCLUDED.task_id, \
           agent_id = EXCLUDED.agent_id, \
           triggered_by_organization_member_id = EXCLUDED.triggered_by_organization_member_id, \
           assigned_node_id = EXCLUDED.assigned_node_id, \
           selected_sandbox_runtime = EXCLUDED.selected_sandbox_runtime, \
           execution_mode = EXCLUDED.execution_mode, \
           source_erased = EXCLUDED.source_erased, \
           status = EXCLUDED.status, \
           fencing_token = EXCLUDED.fencing_token, \
           snapshot_system_time = EXCLUDED.snapshot_system_time, \
           snapshot_valid_time = EXCLUDED.snapshot_valid_time, \
           context_manifest_id = EXCLUDED.context_manifest_id, \
           pty_recording_s3_key = EXCLUDED.pty_recording_s3_key, \
           workspace_snapshot_s3_key = EXCLUDED.workspace_snapshot_s3_key, \
           exit_code = EXCLUDED.exit_code, \
           error_summary = EXCLUDED.error_summary, \
           source_tx_id = EXCLUDED.source_tx_id, \
           source_system_from = EXCLUDED.source_system_from \
         WHERE projection_runs.source_tx_id <= EXCLUDED.source_tx_id",
    )
    .bind(row.id)
    .bind(organization_id)
    .bind(row.project_id)
    .bind(row.task_id)
    .bind(row.agent_id)
    .bind(row.triggered_by_organization_member_id)
    .bind(row.assigned_node_id)
    .bind(&row.selected_sandbox_runtime)
    .bind(&row.execution_mode)
    .bind(row.source_erased)
    .bind(projection.run_status.as_str())
    .bind(row.fencing_token)
    .bind(row.snapshot_system_time)
    .bind(row.snapshot_valid_time)
    .bind(row.context_manifest_id)
    .bind(&row.pty_recording_s3_key)
    .bind(&row.workspace_snapshot_s3_key)
    .bind(row.exit_code)
    .bind(&row.error_summary)
    .bind(event.tx_id)
    .bind(event.system_time)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

async fn insert_run_queue(
    connection: &mut PgConnection,
    organization_id: Uuid,
    event: &DomainEventRecord,
    projection: &RunProjection,
) -> Result<(), HandlerError> {
    let row = &projection.row;
    let selector = &projection.selector;
    sqlx::query(
        "INSERT INTO run_queue \
         (run_id, organization_id, project_id, task_id, agent_id, \
          triggered_by_organization_member_id, required_scope, target_node_id, \
          agent_runtime_kind, required_isolation_tier, require_attested_sandbox, \
          allowed_sandbox_runtimes, required_labels, priority, status, \
          queue_version_tx_id, fencing_token) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                 $16, $17) \
         ON CONFLICT (organization_id, run_id) DO NOTHING",
    )
    .bind(row.id)
    .bind(organization_id)
    .bind(row.project_id)
    .bind(row.task_id)
    .bind(row.agent_id)
    .bind(row.triggered_by_organization_member_id)
    .bind(selector.required_scope.as_str())
    .bind(selector.target_node_id)
    .bind(selector.agent_runtime_kind.as_str())
    .bind(selector.required_isolation_tier.as_str())
    .bind(selector.require_attested_sandbox)
    .bind(&selector.allowed_sandbox_runtimes)
    .bind(sqlx::types::Json(selector.required_labels.clone()))
    .bind(selector.priority)
    .bind(projection.run_status.queue_status())
    .bind(event.tx_id)
    .bind(row.fencing_token)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

async fn update_run_queue(
    connection: &mut PgConnection,
    organization_id: Uuid,
    event: &DomainEventRecord,
    projection: &RunProjection,
    payload: &RunEventPayload,
) -> Result<(), HandlerError> {
    let row = &projection.row;
    let updated = sqlx::query(
        "UPDATE run_queue SET \
           status = CASE \
               WHEN $2::BIGINT > queue_version_tx_id AND $3::TEXT = 'timed_out' THEN \
                   CASE WHEN attempt + CASE WHEN $7::BOOLEAN THEN 1 ELSE 0 END >= max_attempts \
                        THEN 'dead_letter' ELSE 'completed' END \
               WHEN $2::BIGINT > queue_version_tx_id \
                    AND $3::TEXT IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter') \
                   THEN $3::TEXT \
               ELSE status END, \
           claiming_node_id = CASE WHEN $2::BIGINT > queue_version_tx_id \
                                   AND $3::TEXT IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter', 'timed_out') \
                              THEN NULL ELSE claiming_node_id END, \
           claim_id = CASE WHEN $2::BIGINT > queue_version_tx_id \
                           AND $3::TEXT IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter', 'timed_out') \
                      THEN NULL ELSE claim_id END, \
           claim_expires_at = CASE WHEN $2::BIGINT > queue_version_tx_id \
                                   AND $3::TEXT IN ('ready', 'paused_waiting_human', 'completed', 'dead_letter', 'timed_out') \
                              THEN NULL ELSE claim_expires_at END, \
           human_wait_expires_at = CASE \
               WHEN $2::BIGINT > queue_version_tx_id AND $3::TEXT = 'paused_waiting_human' \
                   THEN now() + make_interval(secs => $9::DOUBLE PRECISION) \
               WHEN $2::BIGINT > queue_version_tx_id \
                    AND $3::TEXT IN ('ready', 'completed', 'dead_letter', 'timed_out') \
                   THEN NULL \
               ELSE human_wait_expires_at END, \
           resume_count = resume_count + CASE \
               WHEN $2::BIGINT > queue_version_tx_id AND $3::TEXT = 'ready' AND $6::BOOLEAN \
                   THEN 1 ELSE 0 END, \
           attempt = attempt + CASE \
               WHEN $2::BIGINT > queue_version_tx_id AND $7::BOOLEAN THEN 1 ELSE 0 END, \
           visible_at = CASE \
               WHEN $2::BIGINT > queue_version_tx_id AND $7::BOOLEAN AND $8::DOUBLE PRECISION IS NOT NULL \
                   THEN now() + make_interval(secs => $8::DOUBLE PRECISION) \
               ELSE visible_at END, \
           fencing_token = CASE WHEN $2::BIGINT > queue_version_tx_id \
                                THEN $4::BIGINT ELSE fencing_token END, \
           queue_version_tx_id = GREATEST(queue_version_tx_id, $2::BIGINT) \
         WHERE organization_id = $1 AND run_id = $5 \
           AND $2::BIGINT > queue_version_tx_id",
    )
    .bind(organization_id)
    .bind(event.tx_id)
    .bind(projection.run_status.status_key())
    .bind(row.fencing_token)
    .bind(row.id)
    .bind(payload.resume_increment)
    .bind(payload.attempt_increment)
    .bind(payload.backoff_seconds)
    .bind(payload.human_wait_timeout_sec)
    .execute(&mut *connection)
    .await?;
    if updated.rows_affected() > 0 && projection.run_status.clears_leases() {
        sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
            .bind(organization_id)
            .bind(row.id)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct RunProjectionHandler;

impl ProjectionHandler for RunProjectionHandler {
    fn name(&self) -> &str {
        "projection_runs_and_run_queue"
    }

    fn handles(&self, event: &DomainEventRecord) -> bool {
        event.entity_type == "run"
    }

    fn apply<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        xtdb: &'a XtdbClient,
        organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome> {
        Box::pin(async move {
            let Some(row) = xtdb_as_of(
                xtdb,
                "runs",
                "CAST(_id AS VARCHAR) AS id, CAST(project_id AS VARCHAR) AS project_id, \
                 CAST(task_id AS VARCHAR) AS task_id, CAST(agent_id AS VARCHAR) AS agent_id, \
                 CAST(triggered_by_organization_member_id AS VARCHAR) AS triggered_by_organization_member_id, \
                 CAST(assigned_node_id AS VARCHAR) AS assigned_node_id, \
                 CAST(selected_sandbox_runtime AS VARCHAR) AS selected_sandbox_runtime, \
                 CAST(execution_mode AS VARCHAR) AS execution_mode, \
                 CAST(source_erased AS VARCHAR) AS source_erased, \
                 CAST(status AS VARCHAR) AS status, CAST(fencing_token AS BIGINT) AS fencing_token, \
                 CAST(snapshot_system_time AS VARCHAR) AS snapshot_system_time, \
                 CAST(snapshot_valid_time AS VARCHAR) AS snapshot_valid_time, \
                 CAST(context_manifest_id AS VARCHAR) AS context_manifest_id, \
                 CAST(pty_recording_s3_key AS VARCHAR) AS pty_recording_s3_key, \
                 CAST(workspace_snapshot_s3_key AS VARCHAR) AS workspace_snapshot_s3_key, \
                 CAST(exit_code AS VARCHAR) AS exit_code, \
                 CAST(error_summary AS VARCHAR) AS error_summary, \
                 CAST(effective_node_selector AS VARCHAR) AS effective_node_selector",
                event.system_time,
                event.entity_id,
            )
            .await?
            else {
                return Ok(HandlerOutcome::ErasedSkip);
            };
            let row = parse_run_row(&row)?;
            let selector = parse_run_selector(event, &row.selector_raw)?;
            let run_status = RunStatus::parse(&row.status_text)?;
            let projection = RunProjection {
                row,
                selector,
                run_status,
            };
            let event_payload = parse_run_event_payload(&event.payload);
            upsert_projection_run(&mut *connection, organization_id, event, &projection).await?;
            insert_run_queue(&mut *connection, organization_id, event, &projection).await?;
            update_run_queue(
                &mut *connection,
                organization_id,
                event,
                &projection,
                &event_payload,
            )
            .await?;
            Ok(HandlerOutcome::Applied)
        })
    }
}

#[derive(Clone, Debug)]
struct S3BlobReferencePinHandler;

impl S3BlobReferencePinHandler {
    async fn pin_key(
        connection: &mut PgConnection,
        organization_id: Uuid,
        s3_key: &str,
        pinned_until: Option<DateTime<Utc>>,
        retention_days: i64,
    ) -> Result<(), HandlerError> {
        sqlx::query(
            "UPDATE s3_blob_references \
             SET state = 'pinned', \
                 pinned_until = COALESCE($3::TIMESTAMPTZ, now() + ($4::BIGINT * interval '1 day')), \
                 pending_expires_at = NULL \
             WHERE organization_id = $1 AND s3_key = $2 AND state = 'pending'",
        )
        .bind(organization_id)
        .bind(s3_key)
        .bind(pinned_until)
        .bind(retention_days)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    async fn retention_days(
        connection: &mut PgConnection,
        organization_id: Uuid,
    ) -> Result<i64, HandlerError> {
        let row: Option<(i32,)> =
            sqlx::query_as("SELECT retention_days FROM organizations WHERE id = $1")
                .bind(organization_id)
                .fetch_optional(&mut *connection)
                .await?;
        match row {
            Some((days,)) => Ok(i64::from(days)),
            None => Err(HandlerError::Invalid(format!(
                "organization {organization_id} not found for blob pinning"
            ))),
        }
    }
}

impl ProjectionHandler for S3BlobReferencePinHandler {
    fn name(&self) -> &str {
        "s3_blob_references_pin"
    }

    fn handles(&self, event: &DomainEventRecord) -> bool {
        event.entity_type == "context_manifest"
            || event.event_type == "context_manifest.created"
            || event.event_type.starts_with("blob_reference.")
            || (event.entity_type == "run"
                && matches!(
                    event.event_type.as_str(),
                    "run.paused" | "run.resumed" | "run.failed"
                ))
    }

    fn apply<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        xtdb: &'a XtdbClient,
        organization_id: Uuid,
        event: &'a DomainEventRecord,
    ) -> HandlerFuture<'a, HandlerOutcome> {
        Box::pin(async move {
            let payload = parse_json(&event.payload, "event payload")?;
            let retention_days = Self::retention_days(connection, organization_id).await?;
            let payload_pinned_until = payload
                .get("pinned_until")
                .and_then(Value::as_str)
                .map(parse_xtdb_timestamp)
                .transpose()?;

            if let Some(s3_key) = payload.get("s3_key").and_then(Value::as_str) {
                Self::pin_key(
                    connection,
                    organization_id,
                    s3_key,
                    payload_pinned_until,
                    retention_days,
                )
                .await?;
                return Ok(HandlerOutcome::Applied);
            }
            if let Some(keys) = payload.get("s3_keys").and_then(Value::as_array) {
                for key in keys.iter().filter_map(Value::as_str) {
                    Self::pin_key(
                        connection,
                        organization_id,
                        key,
                        payload_pinned_until,
                        retention_days,
                    )
                    .await?;
                }
                return Ok(HandlerOutcome::Applied);
            }
            if event.entity_type != "context_manifest" {
                return Ok(HandlerOutcome::Applied);
            }

            let Some(row) = xtdb_as_of(
                xtdb,
                "context_manifests",
                "CAST(agent_config_snapshot_s3_key AS VARCHAR) AS agent_config_snapshot_s3_key, \
                 CAST(effective_sandbox_policy_s3_key AS VARCHAR) AS effective_sandbox_policy_s3_key, \
                 CAST(prompt_bundle_s3_key AS VARCHAR) AS prompt_bundle_s3_key, \
                 CAST(skill_bundles_pinned AS VARCHAR) AS skill_bundles_pinned",
                event.system_time,
                event.entity_id,
            )
            .await?
            else {
                return Ok(HandlerOutcome::ErasedSkip);
            };
            let mut keys = Vec::new();
            for column in [
                "agent_config_snapshot_s3_key",
                "effective_sandbox_policy_s3_key",
                "prompt_bundle_s3_key",
            ] {
                if let Some(value) = row_optional_text(&row, column)?
                    && !value.is_empty()
                {
                    keys.push(value);
                }
            }
            if let Some(skill_bundles_text) = row_optional_text(&row, "skill_bundles_pinned")?
                && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&skill_bundles_text)
            {
                for item in items {
                    if let Some(key) = item.get("bundle_s3_key").and_then(Value::as_str) {
                        keys.push(key.to_string());
                    }
                }
            }
            for key in keys {
                Self::pin_key(
                    connection,
                    organization_id,
                    &key,
                    payload_pinned_until,
                    retention_days,
                )
                .await?;
            }
            Ok(HandlerOutcome::Applied)
        })
    }
}

#[derive(Clone, Debug)]
struct OrganizationRow {
    id: Uuid,
    xtdb_cluster_id: String,
    xtdb_database_name: String,
}

#[derive(Clone, Debug)]
struct WatermarkRow {
    last_observed_tx_id: i64,
    last_applied_tx_id: i64,
    blocked_at_tx_id: Option<i64>,
}

#[derive(Clone, Debug)]
struct TxRecord {
    tx_id: i64,
    committed: bool,
    system_time: DateTime<Utc>,
    metadata_text: Option<String>,
    error_text: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingEventRecord {
    event_id: Uuid,
    entity_type: String,
    entity_id: Uuid,
    event_type: String,
    payload: String,
    event_batch_id: String,
    tx_id: i64,
}

#[derive(Debug, Clone)]
pub struct OrganizationProjectionReport {
    pub organization_id: Uuid,
    pub applied_txs: u64,
    pub applied_events: u64,
    pub erased_skipped: u64,
    pub dead_lettered: u64,
    pub serialization_retries: u32,
    pub last_observed_tx_id: i64,
    pub last_applied_tx_id: i64,
    pub blocked_at_tx_id: Option<i64>,
    pub replayed_dead_letter: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectorCycleReport {
    pub organizations: Vec<OrganizationProjectionReport>,
    pub errors: Vec<(Uuid, String)>,
}

#[derive(Debug)]
enum BatchAttemptOutcome {
    Committed(BatchCommitReport),
    SerializationRetry,
}

#[derive(Debug)]
struct BatchCommitReport {
    observed_tx_id: i64,
    applied_tx_id: i64,
    blocked_at_tx_id: Option<i64>,
    applied_txs: u64,
    applied_events: u64,
    erased_skipped: u64,
    dead_lettered: u64,
    blocked_found: bool,
    replayed_resolved: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ProjectorConfig {
    pub tx_batch_limit: usize,
    pub event_max_attempts: u32,
    pub batch_max_retries: u32,
    pub organization_concurrency: usize,
    pub statement_timeout_ms: u64,
    pub poll_interval: Duration,
}

impl Default for ProjectorConfig {
    fn default() -> Self {
        Self {
            tx_batch_limit: PROJECTOR_TX_BATCH_LIMIT,
            event_max_attempts: PROJECTOR_EVENT_MAX_ATTEMPTS,
            batch_max_retries: PROJECTOR_BATCH_MAX_RETRIES,
            organization_concurrency: PROJECTOR_ORGANIZATION_CONCURRENCY,
            statement_timeout_ms: PROJECTOR_STATEMENT_TIMEOUT_MS,
            poll_interval: PROJECTOR_POLL_INTERVAL,
        }
    }
}

#[derive(Clone)]
pub struct Projector {
    router: Arc<XtdbTenantRouter>,
    projector_pg: PgPool,
    signer: Arc<TenantSigner>,
    registry: Arc<HandlerRegistry>,
    metrics: Arc<Metrics>,
    config: ProjectorConfig,
    wakeup: Arc<Notify>,
}

impl fmt::Debug for Projector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Projector")
            .field("config", &self.config)
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl Projector {
    pub fn new(
        router: Arc<XtdbTenantRouter>,
        projector_pg: PgPool,
        signer: Arc<TenantSigner>,
        registry: Arc<HandlerRegistry>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            router,
            projector_pg,
            signer,
            registry,
            metrics,
            config: ProjectorConfig::default(),
            wakeup: Arc::new(Notify::new()),
        }
    }

    pub fn with_config(mut self, config: ProjectorConfig) -> Self {
        self.config = config;
        self
    }

    pub fn config(&self) -> ProjectorConfig {
        self.config
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn router(&self) -> Arc<XtdbTenantRouter> {
        Arc::clone(&self.router)
    }

    pub fn projector_pg(&self) -> PgPool {
        self.projector_pg.clone()
    }

    pub fn signer(&self) -> Arc<TenantSigner> {
        Arc::clone(&self.signer)
    }

    pub fn notify_wakeup(&self) {
        self.wakeup.notify_waiters();
    }

    pub fn wakeup_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wakeup.notified()
    }

    fn organization_id(value: Uuid) -> Result<OrganizationId, ProjectorError> {
        OrganizationId::from_uuid(value).map_err(|error| {
            ProjectorError::Invalid(format!("organization id {value} is not UUIDv7: {error}"))
        })
    }

    async fn load_organizations(
        &self,
        only_degraded: bool,
    ) -> Result<Vec<OrganizationRow>, ProjectorError> {
        let rows: Vec<(Uuid, String, String)> = if only_degraded {
            sqlx::query_as(
                "SELECT id, xtdb_cluster_id, xtdb_database_name FROM organizations \
                 WHERE provisioning_status IN ('active', 'purging') \
                   AND projection_status = 'degraded' ORDER BY id",
            )
            .fetch_all(&self.projector_pg)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id, xtdb_cluster_id, xtdb_database_name FROM organizations \
                 WHERE provisioning_status IN ('active', 'purging') ORDER BY id",
            )
            .fetch_all(&self.projector_pg)
            .await?
        };
        Ok(rows
            .into_iter()
            .map(
                |(id, xtdb_cluster_id, xtdb_database_name)| OrganizationRow {
                    id,
                    xtdb_cluster_id,
                    xtdb_database_name,
                },
            )
            .collect())
    }

    async fn load_watermark(
        &self,
        organization_id: Uuid,
        fence: &LeaderFence,
    ) -> Result<WatermarkRow, ProjectorError> {
        let parsed_organization_id = Self::organization_id(organization_id)?;
        let mut tx = TenantTx::begin(
            &self.projector_pg,
            parsed_organization_id,
            TenantPrincipal::Projector,
            &self.signer,
        )
        .await?;
        verify_leader_epoch(tx.connection(), fence).await?;
        sqlx::query(
            "INSERT INTO sync_watermarks (organization_id) VALUES ($1) \
             ON CONFLICT (organization_id) DO NOTHING",
        )
        .bind(organization_id)
        .execute(&mut *tx.connection())
        .await?;
        let (last_observed_tx_id, last_applied_tx_id, blocked_at_tx_id): (i64, i64, Option<i64>) =
            sqlx::query_as(
                "SELECT last_observed_tx_id, last_applied_tx_id, blocked_at_tx_id \
             FROM sync_watermarks WHERE organization_id = $1",
            )
            .bind(organization_id)
            .fetch_one(&mut *tx.connection())
            .await?;
        verify_leader_epoch(tx.connection(), fence).await?;
        tx.commit().await?;
        Ok(WatermarkRow {
            last_observed_tx_id,
            last_applied_tx_id,
            blocked_at_tx_id,
        })
    }

    async fn query_txs_after(
        client: &XtdbClient,
        after_tx_id: i64,
        limit: usize,
    ) -> Result<Vec<TxRecord>, ProjectorError> {
        let after_text = after_tx_id.to_string();
        let sql = format!(
            "SELECT CAST(_id AS BIGINT) AS tx_id, CAST(committed AS VARCHAR) AS committed, \
             CAST(system_time AS VARCHAR) AS system_time_text, \
             CAST(user_metadata AS VARCHAR) AS metadata_text, \
             CAST(error AS VARCHAR) AS error_text \
             FROM xt.txs WHERE _id > $1::BIGINT ORDER BY _id ASC LIMIT {limit}"
        );
        let rows = client.query(&sql, &[&after_text]).await?;
        let mut txs = Vec::with_capacity(rows.len());
        for row in rows {
            let tx_id = row
                .try_get::<_, i64>("tx_id")
                .map_err(|error| ProjectorError::Invalid(format!("reading tx_id: {error}")))?;
            let committed_text: String = row
                .try_get("committed")
                .map_err(|error| ProjectorError::Invalid(format!("reading committed: {error}")))?;
            let system_time_text: String = row.try_get("system_time_text").map_err(|error| {
                ProjectorError::Invalid(format!("reading system_time: {error}"))
            })?;
            let system_time = parse_xtdb_timestamp(&system_time_text).map_err(|error| {
                ProjectorError::Invalid(format!("invalid xt.txs system_time: {error}"))
            })?;
            let metadata_text: Option<String> = row.try_get("metadata_text").map_err(|error| {
                ProjectorError::Invalid(format!("reading user_metadata: {error}"))
            })?;
            let error_text: Option<String> = row
                .try_get("error_text")
                .map_err(|error| ProjectorError::Invalid(format!("reading error: {error}")))?;
            txs.push(TxRecord {
                tx_id,
                committed: committed_text == "true",
                system_time,
                metadata_text,
                error_text,
            });
        }
        Ok(txs)
    }

    async fn query_events_for_prefix(
        client: &XtdbClient,
        min_tx_id: i64,
        max_tx_id: i64,
    ) -> Result<HashMap<i64, Vec<PendingEventRecord>>, ProjectorError> {
        let sql = format!(
            "SELECT CAST(t._id AS BIGINT) AS tx_id, CAST(d._id AS VARCHAR) AS event_id, \
             CAST(d.entity_type AS VARCHAR) AS entity_type, CAST(d.entity_id AS VARCHAR) AS entity_id, \
             CAST(d.event_type AS VARCHAR) AS event_type, CAST(d.payload AS VARCHAR) AS payload, \
             CAST(d.event_batch_id AS VARCHAR) AS event_batch_id \
             FROM domain_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
             JOIN xt.txs t ON d._system_from = t.system_time \
             WHERE t.committed = true AND t._id BETWEEN {min_tx_id}::BIGINT AND {max_tx_id}::BIGINT \
             ORDER BY t._id ASC, d._id ASC;"
        );
        let rows = client.query(&sql, &[]).await?;
        let mut grouped: HashMap<i64, Vec<PendingEventRecord>> = HashMap::new();
        for row in rows {
            let tx_id = row.try_get::<_, i64>("tx_id").map_err(|error| {
                ProjectorError::Invalid(format!("reading event tx_id: {error}"))
            })?;
            let event_id_text: String = row
                .try_get("event_id")
                .map_err(|error| ProjectorError::Invalid(format!("reading event_id: {error}")))?;
            let entity_type: String = row.try_get("entity_type").map_err(|error| {
                ProjectorError::Invalid(format!("reading entity_type: {error}"))
            })?;
            let entity_id_text: String = row
                .try_get("entity_id")
                .map_err(|error| ProjectorError::Invalid(format!("reading entity_id: {error}")))?;
            let event_type: String = row
                .try_get("event_type")
                .map_err(|error| ProjectorError::Invalid(format!("reading event_type: {error}")))?;
            let payload: String = row
                .try_get("payload")
                .map_err(|error| ProjectorError::Invalid(format!("reading payload: {error}")))?;
            let event_batch_id: Option<String> =
                row.try_get("event_batch_id").map_err(|error| {
                    ProjectorError::Invalid(format!("reading event_batch_id: {error}"))
                })?;
            let event_id = Uuid::parse_str(&event_id_text).map_err(|error| {
                ProjectorError::Invalid(format!("invalid event_id '{event_id_text}': {error}"))
            })?;
            let entity_id = Uuid::parse_str(&entity_id_text).map_err(|error| {
                ProjectorError::Invalid(format!("invalid entity_id '{entity_id_text}': {error}"))
            })?;
            let record = PendingEventRecord {
                event_id,
                entity_type,
                entity_id,
                event_type,
                payload,
                event_batch_id: event_batch_id.unwrap_or_default(),
                tx_id,
            };
            grouped.entry(tx_id).or_default().push(record);
        }
        Ok(grouped)
    }

    pub async fn project_organization(
        &self,
        organization_id: Uuid,
        fence: &LeaderFence,
        force_replay: bool,
    ) -> Result<OrganizationProjectionReport, ProjectorError> {
        let organization_row: Option<(String, String)> = sqlx::query_as(
            "SELECT xtdb_cluster_id, xtdb_database_name FROM organizations WHERE id = $1",
        )
        .bind(organization_id)
        .fetch_optional(&self.projector_pg)
        .await?;
        let Some((xtdb_cluster_id, xtdb_database_name)) = organization_row else {
            return Err(ProjectorError::Invalid(format!(
                "organization {organization_id} does not exist"
            )));
        };
        self.project_organization_parts(
            organization_id,
            &xtdb_cluster_id,
            &xtdb_database_name,
            fence,
            force_replay,
        )
        .await
    }

    async fn project_organization_parts(
        &self,
        organization_id: Uuid,
        xtdb_cluster_id: &str,
        xtdb_database_name: &str,
        fence: &LeaderFence,
        force_replay: bool,
    ) -> Result<OrganizationProjectionReport, ProjectorError> {
        self.router
            .register_organization(organization_id, xtdb_cluster_id, xtdb_database_name)?;
        let client = self.router.client_for(organization_id).await?;
        let watermark = self.load_watermark(organization_id, fence).await?;
        let mut observed = watermark.last_observed_tx_id;
        let mut applied = watermark.last_applied_tx_id;
        let mut blocked = watermark.blocked_at_tx_id;
        let mut fetch_cursor = if force_replay && blocked.is_some() {
            applied
        } else {
            observed
        };
        let mut replay_active = force_replay && blocked.is_some();
        let mut report = OrganizationProjectionReport {
            organization_id,
            applied_txs: 0,
            applied_events: 0,
            erased_skipped: 0,
            dead_lettered: 0,
            serialization_retries: 0,
            last_observed_tx_id: observed,
            last_applied_tx_id: applied,
            blocked_at_tx_id: blocked,
            replayed_dead_letter: false,
        };

        loop {
            let txs =
                Self::query_txs_after(&client, fetch_cursor, self.config.tx_batch_limit).await?;
            if txs.is_empty() {
                break;
            }
            let Some(first_tx) = txs.first() else {
                break;
            };
            let Some(last_tx) = txs.last() else {
                break;
            };
            let batch_min = first_tx.tx_id;
            let batch_max = last_tx.tx_id;
            if batch_min <= fetch_cursor {
                return Err(ProjectorError::Invalid(format!(
                    "XTDB returned tx_id {batch_min} not greater than cursor {fetch_cursor}"
                )));
            }
            let pending_events_by_tx =
                Self::query_events_for_prefix(&client, batch_min, batch_max).await?;
            let events_by_tx =
                resolve_pending_events(&txs, batch_min, batch_max, pending_events_by_tx)?;

            let mut attempts = 0_u32;
            let commit_report = loop {
                attempts = attempts.saturating_add(1);
                let outcome = self
                    .attempt_batch(
                        organization_id,
                        &client,
                        &txs,
                        &events_by_tx,
                        fence,
                        replay_active,
                    )
                    .await?;
                match outcome {
                    BatchAttemptOutcome::Committed(report) => break report,
                    BatchAttemptOutcome::SerializationRetry => {
                        report.serialization_retries =
                            report.serialization_retries.saturating_add(1);
                        self.metrics.inc_serialization_retry();
                        if attempts >= self.config.batch_max_retries.max(1) {
                            return Err(ProjectorError::RetriesExhausted(attempts as usize));
                        }
                        tokio::time::sleep(Duration::from_millis(u64::from(attempts) * 10)).await;
                    }
                }
            };

            report.applied_txs += commit_report.applied_txs;
            report.applied_events += commit_report.applied_events;
            report.erased_skipped += commit_report.erased_skipped;
            report.dead_lettered += commit_report.dead_lettered;
            report.last_observed_tx_id = commit_report.observed_tx_id;
            report.last_applied_tx_id = commit_report.applied_tx_id;
            report.blocked_at_tx_id = commit_report.blocked_at_tx_id;
            if commit_report.replayed_resolved {
                report.replayed_dead_letter = true;
                replay_active = false;
            }
            self.metrics
                .add_events_applied(commit_report.applied_events);
            self.metrics
                .add_transactions_applied(commit_report.applied_txs);
            self.metrics.add_erased_skip(commit_report.erased_skipped);
            self.metrics.add_dead_letter(commit_report.dead_lettered);
            self.metrics.inc_batches_applied();
            if commit_report.blocked_found {
                self.metrics.inc_blocked();
            }
            observed = commit_report.observed_tx_id;
            applied = commit_report.applied_tx_id;
            blocked = commit_report.blocked_at_tx_id;
            if replay_active && blocked.is_some() && commit_report.blocked_found {
                // A replay attempt hit the same stable poison; Reconciler will
                // retry it later. Stop here instead of looping on the same tx.
                break;
            }
            fetch_cursor = batch_max;
            if txs.len() < self.config.tx_batch_limit {
                break;
            }
        }

        report.last_observed_tx_id = observed;
        report.last_applied_tx_id = applied;
        report.blocked_at_tx_id = blocked;
        Ok(report)
    }

    async fn attempt_batch(
        &self,
        organization_id: Uuid,
        client: &XtdbClient,
        txs: &[TxRecord],
        events_by_tx: &HashMap<i64, Vec<DomainEventRecord>>,
        fence: &LeaderFence,
        force_replay: bool,
    ) -> Result<BatchAttemptOutcome, ProjectorError> {
        let parsed_organization_id = Self::organization_id(organization_id)?;
        let tx = TenantTx::begin(
            &self.projector_pg,
            parsed_organization_id,
            TenantPrincipal::Projector,
            &self.signer,
        )
        .await?;
        let mut tx = check_leader(tx, fence).await?;
        let statement_timeout = self.config.statement_timeout_ms;
        let timeout_sql = sqlx::AssertSqlSafe(format!(
            "SET LOCAL statement_timeout = '{statement_timeout}ms'; SET LOCAL lock_timeout = '2000ms'"
        ));
        let connection = tx.connection();
        if let Err(error) = sqlx::raw_sql(timeout_sql).execute(&mut *connection).await {
            if is_serialization_failure(&error) {
                return Ok(BatchAttemptOutcome::SerializationRetry);
            }
            return Err(ProjectorError::Database(error));
        }

        let batch_max = txs.last().map(|tx| tx.tx_id).unwrap_or(-1);
        let connection = tx.connection();

        macro_rules! pg_try {
            ($expr:expr) => {
                match $expr {
                    Ok(value) => value,
                    Err(error) if is_serialization_failure(&error) => {
                        return Ok(BatchAttemptOutcome::SerializationRetry);
                    }
                    Err(error) => return Err(ProjectorError::Database(error)),
                }
            };
        }

        pg_try!(
            sqlx::query(
                "INSERT INTO sync_watermarks (organization_id) VALUES ($1) \
                 ON CONFLICT (organization_id) DO NOTHING",
            )
            .bind(organization_id)
            .execute(&mut *connection)
            .await
        );
        let row: Option<(i64, i64, Option<i64>, DateTime<Utc>)> = pg_try!(
            sqlx::query_as(
                "SELECT last_observed_tx_id, last_applied_tx_id, blocked_at_tx_id, last_system_from \
                 FROM sync_watermarks WHERE organization_id = $1 FOR UPDATE",
            )
            .bind(organization_id)
            .fetch_optional(&mut *connection)
            .await
        );
        let Some((last_observed, last_applied, blocked_at, last_system_from)) = row else {
            return Err(ProjectorError::Invalid(format!(
                "sync_watermarks row for organization {organization_id} disappeared"
            )));
        };
        let new_observed = last_observed.max(batch_max);

        if blocked_at.is_some() && !force_replay {
            pg_try!(
                sqlx::query(
                    "UPDATE sync_watermarks SET last_observed_tx_id = $2 \
                     WHERE organization_id = $1",
                )
                .bind(organization_id)
                .bind(new_observed)
                .execute(&mut *connection)
                .await
            );
            if let CommitOutcome::SerializationRetry = commit_fenced(tx, fence).await? {
                return Ok(BatchAttemptOutcome::SerializationRetry);
            }
            return Ok(BatchAttemptOutcome::Committed(BatchCommitReport {
                observed_tx_id: new_observed,
                applied_tx_id: last_applied,
                blocked_at_tx_id: blocked_at,
                applied_txs: 0,
                applied_events: 0,
                erased_skipped: 0,
                dead_lettered: 0,
                blocked_found: false,
                replayed_resolved: false,
            }));
        }

        let mut applied = last_applied;
        let mut applied_system_from = last_system_from;
        let mut applied_txs = 0_u64;
        let mut applied_events = 0_u64;
        let mut erased_skipped = 0_u64;
        let mut dead_lettered = 0_u64;
        let mut blocked_poison: Option<i64> = None;

        'txs: for tx_record in txs {
            if tx_record.tx_id <= applied {
                continue;
            }
            let tx_events = events_by_tx.get(&tx_record.tx_id);
            let events: &[DomainEventRecord] = match tx_events {
                Some(events) => events.as_slice(),
                None => &[],
            };
            if events.is_empty() {
                if !tx_record.committed {
                    let has_terminal_error = tx_record
                        .error_text
                        .as_deref()
                        .is_some_and(|text| !text.is_empty());
                    if !has_terminal_error {
                        // Fail closed: an aborted tx without terminal error cannot advance.
                        blocked_poison = Some(tx_record.tx_id);
                        break;
                    }
                }
                applied = tx_record.tx_id;
                applied_system_from = tx_record.system_time;
                applied_txs = applied_txs.saturating_add(1);
                continue;
            }

            if !tx_record.committed {
                let first_event = match events.first() {
                    Some(event) => event,
                    None => break,
                };
                pg_try!(
                    quarantine_dead_letter(
                        connection,
                        organization_id,
                        tx_record.tx_id,
                        first_event,
                        "aborted XTDB transaction unexpectedly contains domain_events",
                        &mut dead_lettered,
                    )
                    .await
                );
                blocked_poison = Some(tx_record.tx_id);
                break;
            }

            let metadata_text = tx_record.metadata_text.as_deref().unwrap_or_default();
            let mut batch_ids = HashSet::new();
            let mut correlation_error: Option<String> = None;
            for event in events {
                if event.event_batch_id.is_empty() || !metadata_text.contains(&event.event_batch_id)
                {
                    correlation_error = Some(format!(
                        "event_batch_id correlation missing or mismatched for event {}",
                        event.event_id
                    ));
                    break;
                }
                batch_ids.insert(event.event_batch_id.as_str());
            }
            if correlation_error.is_none() && batch_ids.len() != 1 {
                correlation_error = Some(format!(
                    "transaction {} carries {} event_batch_id values",
                    tx_record.tx_id,
                    batch_ids.len()
                ));
            }
            if let Some(reason) = correlation_error {
                let first_event = match events.first() {
                    Some(event) => event,
                    None => break,
                };
                pg_try!(
                    quarantine_dead_letter(
                        connection,
                        organization_id,
                        tx_record.tx_id,
                        first_event,
                        &reason,
                        &mut dead_lettered,
                    )
                    .await
                );
                blocked_poison = Some(tx_record.tx_id);
                break 'txs;
            }

            for event in events {
                let tombstone: Option<(i64,)> = pg_try!(
                    sqlx::query_as(
                        "SELECT erasure_tx_id FROM erasure_tombstones \
                         WHERE organization_id = $1 AND entity_type = $2 AND entity_id = $3",
                    )
                    .bind(organization_id)
                    .bind(&event.entity_type)
                    .bind(event.entity_id)
                    .fetch_optional(&mut *connection)
                    .await
                );
                if let Some((erasure_tx_id,)) = tombstone
                    && event.tx_id <= erasure_tx_id
                {
                    erased_skipped = erased_skipped.saturating_add(1);
                    continue;
                }

                match apply_event_with_savepoint(
                    &self.registry,
                    connection,
                    client,
                    organization_id,
                    event,
                    self.config.event_max_attempts,
                )
                .await?
                {
                    EventAttemptOutcome::Applied => {
                        applied_events = applied_events.saturating_add(1);
                    }
                    EventAttemptOutcome::ErasedSkip => {
                        erased_skipped = erased_skipped.saturating_add(1);
                    }
                    EventAttemptOutcome::SerializationRetry => {
                        return Ok(BatchAttemptOutcome::SerializationRetry);
                    }
                    EventAttemptOutcome::Poison(error) => {
                        pg_try!(
                            quarantine_dead_letter(
                                connection,
                                organization_id,
                                tx_record.tx_id,
                                event,
                                &error.to_string(),
                                &mut dead_lettered,
                            )
                            .await
                        );
                        blocked_poison = Some(tx_record.tx_id);
                        break 'txs;
                    }
                }
            }
            applied = tx_record.tx_id;
            applied_system_from = tx_record.system_time;
            applied_txs = applied_txs.saturating_add(1);
        }

        if let Some(poison_tx_id) = blocked_poison {
            pg_try!(
                sqlx::query(
                    "UPDATE sync_watermarks SET last_observed_tx_id = $2, \
                     last_applied_tx_id = $3, blocked_at_tx_id = $4, last_system_from = $5 \
                     WHERE organization_id = $1",
                )
                .bind(organization_id)
                .bind(new_observed)
                .bind(applied)
                .bind(poison_tx_id)
                .bind(applied_system_from)
                .execute(&mut *connection)
                .await
            );
            pg_try!(
                sqlx::query(
                    "UPDATE organizations SET projection_status = 'degraded' WHERE id = $1",
                )
                .bind(organization_id)
                .execute(&mut *connection)
                .await
            );
            if let CommitOutcome::SerializationRetry = commit_fenced(tx, fence).await? {
                return Ok(BatchAttemptOutcome::SerializationRetry);
            }
            return Ok(BatchAttemptOutcome::Committed(BatchCommitReport {
                observed_tx_id: new_observed,
                applied_tx_id: applied,
                blocked_at_tx_id: Some(poison_tx_id),
                applied_txs,
                applied_events,
                erased_skipped,
                dead_lettered,
                blocked_found: true,
                replayed_resolved: false,
            }));
        }

        pg_try!(
            sqlx::query(
                "UPDATE sync_watermarks SET last_observed_tx_id = $2, \
                 last_applied_tx_id = $3, blocked_at_tx_id = NULL, last_system_from = $4 \
                 WHERE organization_id = $1",
            )
            .bind(organization_id)
            .bind(new_observed)
            .bind(applied)
            .bind(applied_system_from)
            .execute(&mut *connection)
            .await
        );
        let cleared_block = blocked_at.is_some();
        if cleared_block || force_replay {
            pg_try!(
                sqlx::query(
                    "UPDATE organizations SET projection_status = 'healthy' WHERE id = $1",
                )
                .bind(organization_id)
                .execute(&mut *connection)
                .await
            );
        }
        pg_try!(
            sqlx::query(
                "DELETE FROM projector_dead_letter WHERE organization_id = $1 \
                 AND source_tx_id <= $2",
            )
            .bind(organization_id)
            .bind(applied)
            .execute(&mut *connection)
            .await
        );
        if let CommitOutcome::SerializationRetry = commit_fenced(tx, fence).await? {
            return Ok(BatchAttemptOutcome::SerializationRetry);
        }
        Ok(BatchAttemptOutcome::Committed(BatchCommitReport {
            observed_tx_id: new_observed,
            applied_tx_id: applied,
            blocked_at_tx_id: None,
            applied_txs,
            applied_events,
            erased_skipped,
            dead_lettered,
            blocked_found: false,
            replayed_resolved: cleared_block,
        }))
    }

    /// Runs one Projector pass over all `active`/`purging` organizations,
    /// iterating them concurrently with a bounded ceiling.
    pub async fn process_cycle(
        &self,
        fence: &LeaderFence,
    ) -> Result<ProjectorCycleReport, ProjectorError> {
        let organizations = self.load_organizations(false).await?;
        let semaphore = Arc::new(Semaphore::new(self.config.organization_concurrency.max(1)));
        let mut tasks = JoinSet::new();
        for organization in organizations {
            let permit =
                semaphore.clone().acquire_owned().await.map_err(|error| {
                    ProjectorError::Config(format!("semaphore closed: {error}"))
                })?;
            let projector = self.clone();
            let fence = fence.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let result = projector
                    .project_organization_parts(
                        organization.id,
                        &organization.xtdb_cluster_id,
                        &organization.xtdb_database_name,
                        &fence,
                        false,
                    )
                    .await;
                (organization.id, result)
            });
        }
        let mut report = ProjectorCycleReport::default();
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((_organization_id, Ok(organization_report))) => {
                    report.organizations.push(organization_report);
                }
                Ok((organization_id, Err(error))) => {
                    report.errors.push((organization_id, error.to_string()));
                }
                Err(error) => {
                    report.errors.push((Uuid::nil(), error.to_string()));
                }
            }
        }
        report
            .organizations
            .sort_by_key(|entry| entry.organization_id);
        Ok(report)
    }

    /// Replays degraded organizations from their blocked transaction through
    /// the deterministic event batch. The Reconciler calls this path.
    pub async fn replay_degraded_organizations(
        &self,
        fence: &LeaderFence,
    ) -> Result<Vec<OrganizationProjectionReport>, ProjectorError> {
        let organizations = self.load_organizations(true).await?;
        let mut reports = Vec::new();
        for organization in organizations {
            match self
                .project_organization_parts(
                    organization.id,
                    &organization.xtdb_cluster_id,
                    &organization.xtdb_database_name,
                    fence,
                    true,
                )
                .await
            {
                Ok(report) => reports.push(report),
                Err(error) => {
                    return Err(error);
                }
            }
        }
        Ok(reports)
    }
}

#[derive(Debug)]
enum CommitOutcome {
    Committed,
    SerializationRetry,
}

async fn check_leader(tx: TenantTx, fence: &LeaderFence) -> Result<TenantTx, ProjectorError> {
    let mut tx = tx;
    if let Err(error) = verify_leader_epoch(tx.connection(), fence).await {
        // The transaction is no longer fenced; its rollback result is
        // intentionally ignored so the leader fence error is surfaced.
        let _ = tx.rollback().await;
        return Err(error.into());
    }
    Ok(tx)
}

async fn commit_fenced(tx: TenantTx, fence: &LeaderFence) -> Result<CommitOutcome, ProjectorError> {
    let tx = check_leader(tx, fence).await?;
    match tx.commit().await {
        Ok(()) => Ok(CommitOutcome::Committed),
        Err(error) => map_commit_error(error),
    }
}

fn map_commit_error(error: PgError) -> Result<CommitOutcome, ProjectorError> {
    match error {
        PgError::Database(sql_error) if is_serialization_failure(&sql_error) => {
            Ok(CommitOutcome::SerializationRetry)
        }
        other => Err(ProjectorError::Tenant(other)),
    }
}

fn resolve_pending_events(
    txs: &[TxRecord],
    batch_min: i64,
    batch_max: i64,
    pending_events_by_tx: HashMap<i64, Vec<PendingEventRecord>>,
) -> Result<HashMap<i64, Vec<DomainEventRecord>>, ProjectorError> {
    let tx_system_times: HashMap<i64, DateTime<Utc>> =
        txs.iter().map(|tx| (tx.tx_id, tx.system_time)).collect();
    let mut events_by_tx: HashMap<i64, Vec<DomainEventRecord>> =
        HashMap::with_capacity(pending_events_by_tx.len());
    for (tx_id, pending_events) in pending_events_by_tx {
        let Some(&system_time) = tx_system_times.get(&tx_id) else {
            return Err(ProjectorError::Invalid(
                "step 2 returned events outside the selected transaction batch".to_string(),
            ));
        };
        let events = pending_events
            .into_iter()
            .map(|event| DomainEventRecord {
                event_id: event.event_id,
                entity_type: event.entity_type,
                entity_id: event.entity_id,
                event_type: event.event_type,
                payload: event.payload,
                event_batch_id: event.event_batch_id,
                tx_id: event.tx_id,
                system_time,
            })
            .collect();
        events_by_tx.insert(tx_id, events);
    }
    if events_by_tx
        .keys()
        .any(|tx_id| *tx_id < batch_min || *tx_id > batch_max)
    {
        return Err(ProjectorError::Invalid(
            "step 2 returned events outside the selected transaction prefix".to_string(),
        ));
    }
    Ok(events_by_tx)
}

#[derive(Debug)]
enum EventAttemptOutcome {
    Applied,
    ErasedSkip,
    SerializationRetry,
    Poison(HandlerError),
}

async fn run_savepoint_statement(
    connection: &mut PgConnection,
    sql: &'static str,
) -> Result<bool, ProjectorError> {
    match sqlx::raw_sql(sql).execute(&mut *connection).await {
        Ok(_) => Ok(false),
        Err(error) if is_serialization_failure(&error) => Ok(true),
        Err(error) => Err(ProjectorError::Database(error)),
    }
}

async fn apply_event_with_savepoint(
    registry: &HandlerRegistry,
    connection: &mut PgConnection,
    client: &XtdbClient,
    organization_id: Uuid,
    event: &DomainEventRecord,
    max_attempts: u32,
) -> Result<EventAttemptOutcome, ProjectorError> {
    let max_attempts = max_attempts.max(1);
    let outcome = 'attempts: loop {
        for attempt in 1..=max_attempts {
            if run_savepoint_statement(connection, "SAVEPOINT xfeat_event_savepoint").await? {
                return Ok(EventAttemptOutcome::SerializationRetry);
            }
            let result = registry
                .apply_event(connection, client, organization_id, event)
                .await;
            match result {
                Ok(handler_outcome) => {
                    if run_savepoint_statement(
                        connection,
                        "RELEASE SAVEPOINT xfeat_event_savepoint",
                    )
                    .await?
                    {
                        return Ok(EventAttemptOutcome::SerializationRetry);
                    }
                    break 'attempts match handler_outcome {
                        HandlerOutcome::Applied => EventAttemptOutcome::Applied,
                        HandlerOutcome::ErasedSkip => EventAttemptOutcome::ErasedSkip,
                    };
                }
                Err(error) if error.is_serialization_failure() => {
                    // Whole PG transaction must restart (40001/40P01).
                    return Ok(EventAttemptOutcome::SerializationRetry);
                }
                Err(error) => {
                    if run_savepoint_statement(
                        connection,
                        "ROLLBACK TO SAVEPOINT xfeat_event_savepoint; \
                         RELEASE SAVEPOINT xfeat_event_savepoint",
                    )
                    .await?
                    {
                        return Ok(EventAttemptOutcome::SerializationRetry);
                    }
                    if attempt >= max_attempts {
                        break 'attempts EventAttemptOutcome::Poison(error);
                    }
                }
            }
        }
    };
    Ok(outcome)
}

async fn quarantine_dead_letter(
    connection: &mut PgConnection,
    organization_id: Uuid,
    source_tx_id: i64,
    event: &DomainEventRecord,
    error_detail: &str,
    dead_lettered: &mut u64,
) -> Result<(), sqlx::Error> {
    *dead_lettered = dead_lettered.saturating_add(1);
    insert_dead_letter(
        connection,
        organization_id,
        source_tx_id,
        event,
        error_detail,
    )
    .await
}

async fn insert_dead_letter(
    connection: &mut PgConnection,
    organization_id: Uuid,
    source_tx_id: i64,
    event: &DomainEventRecord,
    error_detail: &str,
) -> Result<(), sqlx::Error> {
    let payload_value = serde_json::from_str::<Value>(&event.payload).unwrap_or(Value::Null);
    sqlx::query(
        "INSERT INTO projector_dead_letter \
         (id, organization_id, source_tx_id, event_id, entity_type, entity_id, error_detail, payload) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (organization_id, source_tx_id, event_id) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(organization_id)
    .bind(source_tx_id)
    .bind(event.event_id)
    .bind(&event.entity_type)
    .bind(event.entity_id)
    .bind(error_detail)
    .bind(sqlx::types::Json(payload_value))
    .execute(&mut *connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    fn value_or_panic<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected Ok, got {error}"),
        }
    }

    fn invalid_reason<T>(result: Result<T, HandlerError>) -> String {
        match result {
            Err(HandlerError::Invalid(reason)) => reason,
            Err(other) => panic!("expected invalid handler error, got {other}"),
            Ok(_) => panic!("expected invalid handler error"),
        }
    }

    fn projector_invalid_reason<T>(result: Result<T, ProjectorError>) -> String {
        match result {
            Err(ProjectorError::Invalid(reason)) => reason,
            Err(other) => panic!("expected invalid projector error, got {other}"),
            Ok(_) => panic!("expected invalid projector error"),
        }
    }

    fn sample_event() -> DomainEventRecord {
        DomainEventRecord {
            event_id: Uuid::from_u128(1),
            entity_type: "run".to_string(),
            entity_id: Uuid::from_u128(2),
            event_type: "run.created".to_string(),
            payload: "{}".to_string(),
            event_batch_id: "batch".to_string(),
            tx_id: 1,
            system_time: DateTime::<Utc>::UNIX_EPOCH,
        }
    }

    fn tx_record(tx_id: i64, system_time: DateTime<Utc>) -> TxRecord {
        TxRecord {
            tx_id,
            committed: true,
            system_time,
            metadata_text: None,
            error_text: None,
        }
    }

    fn pending_event(tx_id: i64, event_id: Uuid, entity_type: &str) -> PendingEventRecord {
        PendingEventRecord {
            event_id,
            entity_type: entity_type.to_string(),
            entity_id: Uuid::from_u128(1_000),
            event_type: format!("{entity_type}.created"),
            payload: "{}".to_string(),
            event_batch_id: format!("batch-{tx_id}"),
            tx_id,
        }
    }

    #[test]
    fn selector_enums_parse_as_str_defaults_and_reject_invalid_values() {
        assert_eq!(RequiredScope::default().as_str(), "shared_organization");
        assert_eq!(IsolationTier::default().as_str(), "microvm");
        assert_eq!(AgentRuntimeKind::default().as_str(), "mock_deterministic");

        for value in ["shared_organization", "project_dedicated", "personal_local"] {
            let parsed = value_or_panic(RequiredScope::parse(value));
            assert_eq!(parsed.as_str(), value);
        }
        assert_eq!(
            invalid_reason(RequiredScope::parse("SHARED_ORGANIZATION")),
            "invalid required_scope 'SHARED_ORGANIZATION'"
        );

        for value in ["microvm", "userspace_kernel"] {
            let parsed = value_or_panic(IsolationTier::parse(value));
            assert_eq!(parsed.as_str(), value);
        }
        assert_eq!(
            invalid_reason(IsolationTier::parse("MicroVM")),
            "invalid required_isolation_tier 'MicroVM'"
        );

        for value in [
            "claude_code_cli",
            "codex_cli",
            "opencode_cli",
            "pi_cli",
            "antigravity_cli",
            "acp_generic",
            "mock_deterministic",
        ] {
            let parsed = value_or_panic(AgentRuntimeKind::parse(value));
            assert_eq!(parsed.as_str(), value);
        }
        assert_eq!(
            invalid_reason(AgentRuntimeKind::parse("CODEX_CLI")),
            "invalid agent_runtime_kind 'CODEX_CLI'"
        );

        for value in [
            "kata",
            "gvisor",
            "libkrun",
            "docker_sandbox",
            "podman_microvm",
            "windows_whp",
        ] {
            let parsed = value_or_panic(SandboxRuntime::parse(value));
            assert_eq!(parsed.as_str(), value);
        }
        assert_eq!(
            invalid_reason(SandboxRuntime::parse("Kata")),
            "invalid allowed_sandbox_runtimes value 'Kata'"
        );
    }

    #[test]
    fn run_status_parse_maps_queue_status_status_key_and_lease_clearing() {
        let cases = [
            ("queued", RunStatus::Queued, "ready", "ready", true),
            ("leased", RunStatus::Leased, "leased", "leased", false),
            ("running", RunStatus::Running, "leased", "leased", false),
            (
                "waiting_human",
                RunStatus::WaitingHuman,
                "paused_waiting_human",
                "paused_waiting_human",
                true,
            ),
            (
                "succeeded",
                RunStatus::Succeeded,
                "completed",
                "completed",
                true,
            ),
            ("failed", RunStatus::Failed, "completed", "completed", true),
            (
                "cancelled",
                RunStatus::Cancelled,
                "completed",
                "completed",
                true,
            ),
            (
                "timed_out",
                RunStatus::TimedOut,
                "completed",
                "timed_out",
                true,
            ),
        ];
        for (raw, expected, queue_status, status_key, clears_leases) in cases {
            let parsed = value_or_panic(RunStatus::parse(raw));
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.queue_status(), queue_status);
            assert_eq!(parsed.status_key(), status_key);
            assert_eq!(parsed.clears_leases(), clears_leases);
        }
        assert_eq!(
            invalid_reason(RunStatus::parse("RUNNING")),
            "unknown run status 'RUNNING'"
        );
        assert_eq!(
            invalid_reason(RunStatus::parse("unknown")),
            "unknown run status 'unknown'"
        );
    }

    #[test]
    fn parse_run_selector_defaults_and_valid_values() {
        let event = sample_event();
        let defaults = value_or_panic(parse_run_selector(&event, "{}"));
        assert_eq!(defaults.required_scope, RequiredScope::SharedOrganization);
        assert_eq!(defaults.required_isolation_tier, IsolationTier::Microvm);
        assert_eq!(
            defaults.agent_runtime_kind,
            AgentRuntimeKind::MockDeterministic
        );
        assert!(defaults.require_attested_sandbox);
        assert!(defaults.allowed_sandbox_runtimes.is_empty());
        assert_eq!(defaults.required_labels, Value::Object(Default::default()));
        assert_eq!(defaults.priority, 20);
        assert_eq!(defaults.target_node_id, None);

        let target_node_id = Uuid::from_u128(99);
        let raw = format!(
            "{{\"required_scope\":\"project_dedicated\",\"required_isolation_tier\":\"userspace_kernel\",\
             \"require_attested_sandbox\":false,\"allowed_sandbox_runtimes\":[\"kata\",\"gvisor\"],\
             \"agent_runtime_kind\":\"opencode_cli\",\"required_labels\":{{\"tier\":\"gpu\"}},\
             \"priority\":7,\"target_node_id\":\"{target_node_id}\"}}"
        );
        let parsed = value_or_panic(parse_run_selector(&event, &raw));
        assert_eq!(parsed.required_scope, RequiredScope::ProjectDedicated);
        assert_eq!(
            parsed.required_isolation_tier,
            IsolationTier::UserspaceKernel
        );
        assert_eq!(parsed.agent_runtime_kind, AgentRuntimeKind::OpencodeCli);
        assert!(!parsed.require_attested_sandbox);
        assert_eq!(
            parsed.allowed_sandbox_runtimes,
            vec!["kata".to_string(), "gvisor".to_string()]
        );
        assert_eq!(parsed.required_labels, serde_json::json!({"tier": "gpu"}));
        assert_eq!(parsed.priority, 7);
        assert_eq!(parsed.target_node_id, Some(target_node_id));
    }

    #[test]
    fn parse_run_selector_reports_errors_in_validation_order() {
        let event = sample_event();
        let malformed = invalid_reason(parse_run_selector(&event, "not json"));
        let expected_prefix = format!(
            "invalid effective_node_selector for event {}: ",
            event.event_id
        );
        assert!(malformed.starts_with(&expected_prefix), "{malformed}");

        let invalid_scope = invalid_reason(parse_run_selector(
            &event,
            r#"{"required_scope":"bad_scope","required_isolation_tier":"bad_tier","agent_runtime_kind":"bad_runtime","allowed_sandbox_runtimes":["bad_sandbox"]}"#,
        ));
        assert_eq!(invalid_scope, "invalid required_scope 'bad_scope'");

        let invalid_tier = invalid_reason(parse_run_selector(
            &event,
            r#"{"required_scope":"shared_organization","required_isolation_tier":"bad_tier","agent_runtime_kind":"bad_runtime","allowed_sandbox_runtimes":["bad_sandbox"]}"#,
        ));
        assert_eq!(invalid_tier, "invalid required_isolation_tier 'bad_tier'");

        let invalid_runtime = invalid_reason(parse_run_selector(
            &event,
            r#"{"required_scope":"shared_organization","required_isolation_tier":"microvm","agent_runtime_kind":"bad_runtime","allowed_sandbox_runtimes":["bad_sandbox"]}"#,
        ));
        assert_eq!(invalid_runtime, "invalid agent_runtime_kind 'bad_runtime'");

        let invalid_allowed = invalid_reason(parse_run_selector(
            &event,
            r#"{"required_scope":"shared_organization","required_isolation_tier":"microvm","agent_runtime_kind":"mock_deterministic","allowed_sandbox_runtimes":["kata","bad_sandbox","gvisor"]}"#,
        ));
        assert_eq!(
            invalid_allowed,
            "invalid allowed_sandbox_runtimes value 'bad_sandbox'"
        );
    }

    #[test]
    fn resolve_pending_events_maps_transaction_system_time_and_preserves_event_order() {
        let first_time = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::seconds(5);
        let second_time = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::seconds(9);
        let txs = vec![tx_record(5, first_time), tx_record(6, second_time)];
        let first_event_id = Uuid::from_u128(10);
        let second_event_id = Uuid::from_u128(11);
        let third_event_id = Uuid::from_u128(12);
        let mut pending = HashMap::new();
        pending.insert(
            5,
            vec![
                pending_event(5, first_event_id, "task"),
                pending_event(5, second_event_id, "project"),
            ],
        );
        pending.insert(6, vec![pending_event(6, third_event_id, "run")]);
        let resolved = value_or_panic(resolve_pending_events(&txs, 5, 6, pending));
        assert_eq!(resolved.len(), 2);
        let Some(tx_five_events) = resolved.get(&5) else {
            panic!("expected events for tx 5");
        };
        assert_eq!(tx_five_events.len(), 2);
        assert_eq!(tx_five_events[0].event_id, first_event_id);
        assert_eq!(tx_five_events[1].event_id, second_event_id);
        assert_eq!(tx_five_events[0].system_time, first_time);
        assert_eq!(tx_five_events[1].system_time, first_time);
        assert_eq!(tx_five_events[0].event_batch_id, "batch-5");
        assert_eq!(tx_five_events[1].entity_type, "project");
        let Some(tx_six_events) = resolved.get(&6) else {
            panic!("expected events for tx 6");
        };
        assert_eq!(tx_six_events.len(), 1);
        assert_eq!(tx_six_events[0].event_id, third_event_id);
        assert_eq!(tx_six_events[0].system_time, second_time);
        assert_eq!(tx_six_events[0].tx_id, 6);
    }

    #[test]
    fn resolve_pending_events_rejects_missing_transaction_batch_before_prefix_range() {
        let timestamp = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::seconds(1);
        let txs = vec![tx_record(5, timestamp), tx_record(20, timestamp)];
        let mut pending = HashMap::new();
        pending.insert(20, vec![pending_event(20, Uuid::from_u128(30), "run")]);
        pending.insert(9, vec![pending_event(9, Uuid::from_u128(31), "run")]);
        let reason = projector_invalid_reason(resolve_pending_events(&txs, 5, 6, pending));
        assert_eq!(
            reason,
            "step 2 returned events outside the selected transaction batch"
        );
    }

    #[test]
    fn resolve_pending_events_rejects_out_of_range_transaction_prefix() {
        let timestamp = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::seconds(1);
        let txs = vec![tx_record(5, timestamp), tx_record(20, timestamp)];
        let mut pending = HashMap::new();
        pending.insert(20, vec![pending_event(20, Uuid::from_u128(30), "run")]);
        let reason = projector_invalid_reason(resolve_pending_events(&txs, 5, 6, pending));
        assert_eq!(
            reason,
            "step 2 returned events outside the selected transaction prefix"
        );
    }

    #[derive(Debug)]
    struct TestDatabaseError {
        code: &'static str,
    }

    impl std::fmt::Display for TestDatabaseError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "test database error {}", self.code)
        }
    }

    impl std::error::Error for TestDatabaseError {}

    impl sqlx::error::DatabaseError for TestDatabaseError {
        fn message(&self) -> &str {
            "test database error"
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    #[test]
    fn commit_error_mapping_retries_serialization_and_maps_other_errors_to_tenant() {
        for code in ["40001", "40P01"] {
            let error =
                PgError::Database(sqlx::Error::Database(Box::new(TestDatabaseError { code })));
            match map_commit_error(error) {
                Ok(CommitOutcome::SerializationRetry) => {}
                Ok(CommitOutcome::Committed) => {
                    panic!("expected serialization retry for {code}")
                }
                Err(other) => panic!("expected serialization retry for {code}, got {other}"),
            }
        }
        let non_serialization =
            PgError::Database(sqlx::Error::Database(Box::new(TestDatabaseError {
                code: "23505",
            })));
        match map_commit_error(non_serialization) {
            Err(ProjectorError::Tenant(PgError::Database(_))) => {}
            other => panic!("expected tenant database error, got {other:?}"),
        }
        match map_commit_error(PgError::InvalidTenantContext) {
            Err(ProjectorError::Tenant(PgError::InvalidTenantContext)) => {}
            other => panic!("expected tenant context error, got {other:?}"),
        }
    }
}
