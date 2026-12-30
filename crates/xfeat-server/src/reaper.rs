//! Background `LeaseReaper` + `ClaimReconciler` and human-wait expiry sweep.
//!
//! Runs under the unified `leader_leases` fence with PostgreSQL time and
//! epoch verification. It reconciles all failure points between PostgreSQL
//! `run_queue`/`run_leases` and authoritative XTDB `runs` state without
//! touching live leases/claims.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tokio::sync::RwLock;
use uuid::Uuid;
use xfeat_core::{FailureKind, OrganizationId, TaskStatus, classify_failure};
use xfeat_pg::{PgError, TenantPrincipal, TenantSigner, TenantTx};
use xfeat_xtdb::{AuditEventInput, DomainEventInput, XtdbClient, XtdbError, XtdbTenantRouter};

use crate::leader::{LeaderError, LeaderFence, verify_leader_epoch};
use crate::metrics::Metrics;

pub const LEASE_REAPER_INTERVAL: Duration = Duration::from_secs(3);
pub const CLAIM_RECONCILE_BATCH_LIMIT: i64 = 200;
const DEFAULT_HUMAN_WAIT_TIMEOUT_SECONDS: u64 = 86_400;
const REAPER_ACTOR: &str = "control_plane_reaper";
const REAPER_IP_HMAC: &str = "control_plane-reaper";

#[derive(Debug)]
pub enum ReaperError {
    Database(sqlx::Error),
    Tenant(PgError),
    Xtdb(XtdbError),
    Leader(LeaderError),
    Invalid(String),
}

impl fmt::Display for ReaperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "reaper PostgreSQL error: {error}"),
            Self::Tenant(error) => write!(formatter, "reaper tenant error: {error}"),
            Self::Xtdb(error) => write!(formatter, "reaper XTDB error: {error}"),
            Self::Leader(error) => write!(formatter, "reaper leader error: {error}"),
            Self::Invalid(reason) => write!(formatter, "reaper invalid state: {reason}"),
        }
    }
}

impl Error for ReaperError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Tenant(error) => Some(error),
            Self::Xtdb(error) => Some(error),
            Self::Leader(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

impl From<sqlx::Error> for ReaperError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<tokio_postgres::Error> for ReaperError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<PgError> for ReaperError {
    fn from(error: PgError) -> Self {
        Self::Tenant(error)
    }
}

impl From<XtdbError> for ReaperError {
    fn from(error: XtdbError) -> Self {
        Self::Xtdb(error)
    }
}

impl From<LeaderError> for ReaperError {
    fn from(error: LeaderError) -> Self {
        Self::Leader(error)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ReaperReport {
    pub processed: u64,
    pub claims_expired_with_token_bump: u64,
    pub leases_reaped: u64,
    pub queued_synchronized: u64,
    pub terminal_closed: u64,
    pub human_waits_expired: u64,
    pub errors: Vec<(Uuid, String)>,
}

#[derive(Clone)]
struct OrganizationRow {
    id: Uuid,
    xtdb_cluster_id: String,
    xtdb_database_name: String,
    policy: Value,
}

#[derive(Clone, Debug)]
struct XtdbRunState {
    status: String,
    fencing_token: i64,
    task_id: Uuid,
}

#[derive(Clone, Debug)]
struct QueueRow {
    run_id: Uuid,
    queue_status: String,
    attempt: i32,
    max_attempts: i32,
    queue_fencing_token: i64,
    task_id: Uuid,
    claim_expired: bool,
    human_wait_expired: bool,
    cancel_requested: bool,
    lease_expires_at: Option<DateTime<Utc>>,
    lease_expired: bool,
}

impl QueueRow {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, ReaperError> {
        Ok(Self {
            run_id: row.try_get("run_id")?,
            queue_status: row.try_get("status")?,
            attempt: row.try_get("attempt")?,
            max_attempts: row.try_get("max_attempts")?,
            queue_fencing_token: row.try_get("fencing_token")?,
            task_id: row.try_get("task_id")?,
            claim_expired: row.try_get("claim_expired")?,
            human_wait_expired: row.try_get("human_wait_expired")?,
            cancel_requested: row.try_get("cancel_requested")?,
            lease_expires_at: row.try_get("lease_expires_at")?,
            lease_expired: row.try_get("lease_expired")?,
        })
    }
}

struct EventPayload<'a> {
    transition_id: Uuid,
    from_status: &'a str,
    to_status: &'a str,
    fencing_token: i64,
    cause: &'a str,
    attempt_before: i32,
    attempt_after: i32,
    backoff_seconds: Option<u64>,
    dead_letter: bool,
    resume_count_incremented: bool,
    attempt_incremented: bool,
}

impl EventPayload<'_> {
    fn to_json_string(&self) -> String {
        json!({
            "transition_id": self.transition_id,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "fencing_token": self.fencing_token,
            "cause": self.cause,
            "attempt_before": self.attempt_before,
            "attempt": self.attempt_after,
            "backoff_seconds": self.backoff_seconds,
            "dead_letter": self.dead_letter,
            "resume_count_incremented": self.resume_count_incremented,
            "attempt_incremented": self.attempt_incremented,
        })
        .to_string()
    }
}

struct TransitionRequest<'a> {
    client: &'a XtdbClient,
    organization_id: Uuid,
    run_id: Uuid,
    task_id: Uuid,
    previous_status: &'a str,
    previous_token: i64,
    to_status: &'a str,
    task_failed: bool,
    cause: &'a str,
    attempt_before: i32,
    attempt_after: i32,
    backoff_seconds: Option<u64>,
    dead_letter: bool,
    attempt_incremented: bool,
}

struct QueueUpdate<'a> {
    fence: &'a LeaderFence,
    organization_core_id: OrganizationId,
    organization_id: Uuid,
    run_id: Uuid,
    status: &'a str,
    fencing_token: i64,
    queue_version_tx_id: i64,
    attempt: Option<i32>,
    visible_at_seconds: Option<f64>,
    human_wait_expires_at_seconds: Option<f64>,
    increment_resume_count: bool,
    expected_status_in: &'a [&'a str],
    delete_lease: bool,
}

struct TransitionPlan<'a> {
    to_status: String,
    task_failed: bool,
    attempt_after: Option<i32>,
    backoff: Option<u64>,
    dead_letter: bool,
    attempt_incremented: bool,
    cause: &'a str,
    expected_status_in: &'a [&'a str],
}

struct RowReconcile<'a> {
    fence: &'a LeaderFence,
    organization: &'a OrganizationRow,
    organization_core_id: OrganizationId,
    client: &'a XtdbClient,
    row: &'a QueueRow,
    state: &'a XtdbRunState,
}

pub struct LeaseReaper {
    router: Arc<XtdbTenantRouter>,
    projector_pg: PgPool,
    signer: Arc<TenantSigner>,
    #[allow(dead_code)]
    metrics: Arc<Metrics>,
    interval: RwLock<Duration>,
}

impl fmt::Debug for LeaseReaper {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeaseReaper")
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl LeaseReaper {
    pub fn new(
        router: Arc<XtdbTenantRouter>,
        projector_pg: PgPool,
        signer: Arc<TenantSigner>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            router,
            projector_pg,
            signer,
            metrics,
            interval: RwLock::new(LEASE_REAPER_INTERVAL),
        }
    }

    pub fn with_interval(self, interval: Duration) -> Self {
        Self {
            interval: RwLock::new(interval),
            ..self
        }
    }

    pub async fn interval(&self) -> Duration {
        *self.interval.read().await
    }

    async fn load_organizations(&self) -> Result<Vec<OrganizationRow>, ReaperError> {
        let rows = sqlx::query(
            "SELECT id, xtdb_cluster_id, xtdb_database_name, policy \
             FROM organizations WHERE provisioning_status IN ('active', 'purging') ORDER BY id",
        )
        .fetch_all(&self.projector_pg)
        .await?;
        let mut organizations = Vec::with_capacity(rows.len());
        for row in rows {
            organizations.push(OrganizationRow {
                id: row.try_get("id")?,
                xtdb_cluster_id: row.try_get("xtdb_cluster_id")?,
                xtdb_database_name: row.try_get("xtdb_database_name")?,
                policy: row
                    .try_get::<Value, _>("policy")
                    .unwrap_or_else(|_| Value::Null),
            });
        }
        Ok(organizations)
    }

    fn human_wait_timeout_seconds(policy: &Value) -> u64 {
        policy
            .get("sandbox_policy")
            .and_then(|policy| policy.get("resources"))
            .and_then(|resources| resources.get("human_wait_timeout_sec"))
            .and_then(Value::as_u64)
            .filter(|seconds| *seconds > 0)
            .unwrap_or(DEFAULT_HUMAN_WAIT_TIMEOUT_SECONDS)
    }

    async fn begin_tx(
        &self,
        organization_core_id: OrganizationId,
        fence: &LeaderFence,
    ) -> Result<TenantTx, ReaperError> {
        let mut tx = TenantTx::begin(
            &self.projector_pg,
            organization_core_id,
            TenantPrincipal::Projector,
            &self.signer,
        )
        .await?;
        if let Err(error) = verify_leader_epoch(tx.connection(), fence).await {
            let _ = tx.rollback().await;
            return Err(error.into());
        }
        Ok(tx)
    }

    async fn load_queue_rows(
        &self,
        organization_id: Uuid,
        fence: &LeaderFence,
    ) -> Result<Vec<QueueRow>, ReaperError> {
        let organization_core_id = organization_core_id(organization_id)?;
        let mut tx = self.begin_tx(organization_core_id, fence).await?;
        let rows = sqlx::query(
            "SELECT q.run_id, CAST(q.status AS VARCHAR) AS status, q.attempt, q.max_attempts, \
                    CAST(q.fencing_token AS BIGINT) AS fencing_token, q.task_id, \
                    COALESCE(q.claim_expires_at <= now(), false) AS claim_expired, \
                    COALESCE(q.human_wait_expires_at <= now(), false) AS human_wait_expired, \
                    COALESCE(l.cancel_requested, false) AS cancel_requested, \
                    l.lease_expires_at, \
                    COALESCE(l.lease_expires_at <= now(), false) AS lease_expired \
             FROM run_queue q \
             LEFT JOIN run_leases l \
               ON l.organization_id = q.organization_id AND l.run_id = q.run_id \
             WHERE q.organization_id = $1 \
               AND q.status IN ('ready', 'claiming', 'leased', 'paused_waiting_human') \
             ORDER BY q.created_at ASC LIMIT $2",
        )
        .bind(organization_id)
        .bind(CLAIM_RECONCILE_BATCH_LIMIT)
        .fetch_all(&mut *tx)
        .await?;
        let mut result = Vec::with_capacity(rows.len());
        for row in &rows {
            result.push(QueueRow::from_row(row)?);
        }
        let _ = tx.rollback().await;
        Ok(result)
    }

    async fn fetch_run_state(
        client: &XtdbClient,
        run_id: Uuid,
    ) -> Result<Option<XtdbRunState>, ReaperError> {
        let rows = client
            .query(
                "SELECT CAST(status AS VARCHAR) AS status, \
                 CAST(fencing_token AS BIGINT) AS fencing_token, \
                 CAST(task_id AS VARCHAR) AS task_id \
                 FROM runs WHERE _id = $1::UUID",
                &[&run_id.to_string()],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let status: String = row.try_get("status")?;
        let fencing_token: i64 = row.try_get("fencing_token")?;
        let task_id_text: String = row.try_get("task_id")?;
        let task_id = parse_xtdb_uuid(&task_id_text, "task_id")?;
        Ok(Some(XtdbRunState {
            status,
            fencing_token,
            task_id,
        }))
    }

    async fn latest_run_event(
        client: &XtdbClient,
        run_id: Uuid,
    ) -> Result<Option<(String, Value)>, ReaperError> {
        let rows = client
            .query(
                "SELECT CAST(event_type AS VARCHAR) AS event_type, \
                 CAST(payload AS VARCHAR) AS payload \
                 FROM domain_events \
                 WHERE entity_type = 'run' AND entity_id = $1::UUID \
                 ORDER BY _system_from DESC, _id DESC LIMIT 1",
                &[&run_id.to_string()],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let event_type: String = row.try_get("event_type")?;
        let payload_text: String = row.try_get("payload").unwrap_or_else(|_| "{}".into());
        let payload = serde_json::from_str::<Value>(&payload_text).unwrap_or(Value::Null);
        Ok(Some((event_type, payload)))
    }

    async fn latest_payload(client: &XtdbClient, run_id: Uuid) -> Result<Value, ReaperError> {
        let latest = Self::latest_run_event(client, run_id).await?;
        Ok(latest.map(|(_, payload)| payload).unwrap_or(Value::Null))
    }

    async fn pending_approval_ids(
        client: &XtdbClient,
        run_id: Uuid,
    ) -> Result<Vec<Uuid>, ReaperError> {
        let rows = client
            .query(
                "SELECT CAST(_id AS VARCHAR) AS id FROM approvals \
                 WHERE run_id = $1::UUID AND status = 'pending'",
                &[&run_id.to_string()],
            )
            .await?;
        let mut ids = Vec::new();
        for row in rows {
            let text: String = row.try_get("id")?;
            ids.push(parse_xtdb_uuid(&text, "approval id")?);
        }
        Ok(ids)
    }

    async fn xtdb_max_tx_id(client: &XtdbClient) -> Result<i64, ReaperError> {
        let rows = client
            .query(
                "SELECT COALESCE(MAX(CAST(_id AS BIGINT)), 0) AS tx_id FROM xt.txs",
                &[],
            )
            .await?;
        let row = rows
            .first()
            .ok_or_else(|| ReaperError::Invalid("xt.txs max tx_id returned no rows".into()))?;
        Ok(row.try_get("tx_id")?)
    }

    async fn bump_queued_token_for_expired_claim(
        &self,
        client: &XtdbClient,
        organization_id: Uuid,
        run_id: Uuid,
        previous_token: i64,
    ) -> Result<i64, ReaperError> {
        let new_token = next_fencing_token(previous_token)?;
        let transition_id = Uuid::now_v7();
        let journal_id = transition_journal_id(run_id, transition_id);
        let payload = EventPayload {
            transition_id,
            from_status: "queued",
            to_status: "queued",
            fencing_token: new_token,
            cause: "claim_expired",
            attempt_before: 0,
            attempt_after: 0,
            backoff_seconds: None,
            dead_letter: false,
            resume_count_incremented: false,
            attempt_incremented: false,
        }
        .to_json_string();
        let response = json!({
            "status": "queued",
            "fencing_token": new_token,
        })
        .to_string();
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = 'queued' AND fencing_token = {prev}::BIGINT), 'claim expired fencing mismatch'; \
             UPDATE runs SET fencing_token = {new}::BIGINT WHERE _id = {run}; \
             INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {organization}, run_id: {run}, transition_id: '{transition}', from_status: 'queued', to_status: 'queued', resulting_fencing_token: {new}::BIGINT, response: '{response}' }};",
            run = uuid_literal(run_id),
            prev = previous_token,
            new = new_token,
            journal = sql_string_literal(&journal_id),
            organization = uuid_literal(organization_id),
            transition = transition_id,
            response = sql_string_literal(&response),
        );
        let events = vec![reaper_event(
            "run",
            run_id,
            "run.claim_expired".into(),
            payload.clone(),
        )];
        let audits = vec![reaper_audit("run.claim_reconcile".into(), run_id, payload)];
        xfeat_xtdb::execute_domain_operation(
            client,
            organization_id,
            &domain_sql,
            &events,
            &audits,
        )
        .await?;
        Ok(new_token)
    }

    async fn transition_xtdb_from_active(
        &self,
        request: TransitionRequest<'_>,
    ) -> Result<i64, ReaperError> {
        let new_token = next_fencing_token(request.previous_token)?;
        let transition_id = Uuid::now_v7();
        let journal_id = transition_journal_id(request.run_id, transition_id);
        let payload = EventPayload {
            transition_id,
            from_status: request.previous_status,
            to_status: request.to_status,
            fencing_token: new_token,
            cause: request.cause,
            attempt_before: request.attempt_before,
            attempt_after: request.attempt_after,
            backoff_seconds: request.backoff_seconds,
            dead_letter: request.dead_letter,
            resume_count_incremented: false,
            attempt_incremented: request.attempt_incremented,
        }
        .to_json_string();
        let response = json!({
            "status": request.to_status,
            "fencing_token": new_token,
        })
        .to_string();
        let mut domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = '{from}' AND fencing_token = {prev}::BIGINT), 'reaper fencing mismatch'; \
             UPDATE runs SET status = '{to}', fencing_token = {new}::BIGINT, assigned_node_id = NULL, selected_sandbox_runtime = NULL WHERE _id = {run}; ",
            run = uuid_literal(request.run_id),
            from = sql_string_literal(request.previous_status),
            prev = request.previous_token,
            to = sql_string_literal(request.to_status),
            new = new_token,
        );
        if request.task_failed {
            domain_sql.push_str(&format!(
                "UPDATE tasks SET status = 'failed' WHERE _id = {}; ",
                uuid_literal(request.task_id),
            ));
        }
        domain_sql.push_str(&format!(
            "INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {organization}, run_id: {run}, transition_id: '{transition}', from_status: '{from}', to_status: '{to}', resulting_fencing_token: {new}::BIGINT, response: '{response}' }};",
            journal = sql_string_literal(&journal_id),
            organization = uuid_literal(request.organization_id),
            run = uuid_literal(request.run_id),
            transition = transition_id,
            from = sql_string_literal(request.previous_status),
            to = sql_string_literal(request.to_status),
            new = new_token,
            response = sql_string_literal(&response),
        ));
        let event_type = match request.to_status {
            "queued" => "run.requeued".to_string(),
            "timed_out" => "run.timed_out".to_string(),
            "cancelled" => "run.cancelled".to_string(),
            other => format!("run.{other}"),
        };
        let mut events = vec![reaper_event(
            "run",
            request.run_id,
            event_type,
            payload.clone(),
        )];
        if request.task_failed {
            events.push(reaper_event(
                "task",
                request.task_id,
                "task.failed".into(),
                payload.clone(),
            ));
        }
        let audits = vec![reaper_audit(
            format!("run.transition.{}", request.to_status),
            request.run_id,
            payload,
        )];
        xfeat_xtdb::execute_domain_operation(
            request.client,
            request.organization_id,
            &domain_sql,
            &events,
            &audits,
        )
        .await?;
        Ok(new_token)
    }

    async fn expire_human_wait_xtdb(
        &self,
        client: &XtdbClient,
        organization_id: Uuid,
        run_id: Uuid,
        state: &XtdbRunState,
        attempt: i32,
    ) -> Result<Option<i64>, ReaperError> {
        let pending_ids = Self::pending_approval_ids(client, run_id).await?;
        let new_token = next_fencing_token(state.fencing_token)?;
        let transition_id = Uuid::now_v7();
        let journal_id = transition_journal_id(run_id, transition_id);
        let payload = EventPayload {
            transition_id,
            from_status: "waiting_human",
            to_status: "timed_out",
            fencing_token: new_token,
            cause: "human_wait_expired",
            attempt_before: attempt,
            attempt_after: attempt,
            backoff_seconds: None,
            dead_letter: false,
            resume_count_incremented: false,
            attempt_incremented: false,
        }
        .to_json_string();
        let response = json!({
            "status": "timed_out",
            "fencing_token": new_token,
        })
        .to_string();
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = 'waiting_human' AND fencing_token = {prev}::BIGINT), 'human wait fencing mismatch'; \
             UPDATE approvals SET status = 'expired' WHERE run_id = {run} AND status = 'pending'; \
             UPDATE runs SET status = 'timed_out', fencing_token = {new}::BIGINT WHERE _id = {run}; \
             UPDATE tasks SET status = 'failed' WHERE _id = {task}; \
             INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {organization}, run_id: {run}, transition_id: '{transition}', from_status: 'waiting_human', to_status: 'timed_out', resulting_fencing_token: {new}::BIGINT, response: '{response}' }};",
            run = uuid_literal(run_id),
            prev = state.fencing_token,
            new = new_token,
            task = uuid_literal(state.task_id),
            journal = sql_string_literal(&journal_id),
            organization = uuid_literal(organization_id),
            transition = transition_id,
            response = sql_string_literal(&response),
        );
        let mut events = vec![
            reaper_event("run", run_id, "run.timed_out".into(), payload.clone()),
            reaper_event("task", state.task_id, "task.failed".into(), payload.clone()),
        ];
        for approval_id in pending_ids {
            events.push(reaper_event(
                "approval",
                approval_id,
                "approval.expired".into(),
                payload.clone(),
            ));
        }
        let audits = vec![reaper_audit(
            "run.human_wait_expired".into(),
            run_id,
            payload,
        )];
        match xfeat_xtdb::execute_domain_operation(
            client,
            organization_id,
            &domain_sql,
            &events,
            &audits,
        )
        .await
        {
            Ok(_) => Ok(Some(new_token)),
            Err(XtdbError::AssertConflict(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    async fn update_queue_pg(&self, update: QueueUpdate<'_>) -> Result<bool, ReaperError> {
        let mut tx = self
            .begin_tx(update.organization_core_id, update.fence)
            .await?;
        let result = sqlx::query(
            "UPDATE run_queue SET \
               status = $3, \
               fencing_token = GREATEST(fencing_token, $4::BIGINT), \
               queue_version_tx_id = GREATEST(queue_version_tx_id, $5::BIGINT), \
               attempt = COALESCE($6, attempt), \
               resume_count = resume_count + CASE WHEN $8::BOOLEAN THEN 1 ELSE 0 END, \
               visible_at = CASE WHEN $7::DOUBLE PRECISION IS NOT NULL \
                   THEN now() + make_interval(secs => $7::DOUBLE PRECISION) ELSE visible_at END, \
               human_wait_expires_at = CASE \
                   WHEN $3 = 'paused_waiting_human' THEN \
                       COALESCE(human_wait_expires_at, now() + make_interval(secs => COALESCE($9::DOUBLE PRECISION, 86400))) \
                   ELSE NULL END, \
               claiming_node_id = NULL, claim_id = NULL, claim_expires_at = NULL \
             WHERE organization_id = $1 AND run_id = $2 \
               AND status = ANY($10) \
               AND fencing_token <= $4::BIGINT",
        )
        .bind(update.organization_id)
        .bind(update.run_id)
        .bind(update.status)
        .bind(update.fencing_token)
        .bind(update.queue_version_tx_id)
        .bind(update.attempt)
        .bind(update.visible_at_seconds)
        .bind(update.increment_resume_count)
        .bind(update.human_wait_expires_at_seconds)
        .bind(
            update
                .expected_status_in
                .iter()
                .map(|value| (*value).to_string())
                .collect::<Vec<_>>(),
        )
        .execute(&mut *tx)
        .await?;
        let updated = result.rows_affected() > 0;
        if update.delete_lease && updated {
            sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
                .bind(update.organization_id)
                .bind(update.run_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Err(error) = verify_leader_epoch(tx.connection(), update.fence).await {
            let _ = tx.rollback().await;
            return Err(error.into());
        }
        tx.commit().await?;
        Ok(updated)
    }

    async fn process_row(
        &self,
        fence: &LeaderFence,
        organization: &OrganizationRow,
        organization_core_id: OrganizationId,
        client: &XtdbClient,
        row: &QueueRow,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let Some(state) = Self::fetch_run_state(client, row.run_id).await? else {
            return Ok(());
        };
        let context = RowReconcile {
            fence,
            organization,
            organization_core_id,
            client,
            row,
            state: &state,
        };
        match state.status.as_str() {
            "queued" => self.reconcile_queued(&context, report).await,
            "leased" | "running" => self.reconcile_active(&context, report).await,
            "waiting_human" => self.reconcile_waiting_human(&context, report).await,
            "succeeded" | "failed" | "cancelled" | "timed_out" => {
                self.reconcile_terminal(&context, report).await
            }
            // Unknown XTDB run states are left untouched.
            _ => Ok(()),
        }
    }

    async fn reconcile_queued(
        &self,
        context: &RowReconcile<'_>,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let row = context.row;
        let state = context.state;
        let organization = context.organization;
        if row.queue_status == "claiming" && !row.claim_expired {
            return Ok(());
        }
        if row.queue_status == "claiming"
            && row.claim_expired
            && state.fencing_token == row.queue_fencing_token
        {
            // Failure point 1->2: bump the XTDB fencing token so a
            // delayed Phase 2 commit receives an ASSERT rejection.
            let new_token = self
                .bump_queued_token_for_expired_claim(
                    context.client,
                    organization.id,
                    row.run_id,
                    state.fencing_token,
                )
                .await?;
            let tx_id = Self::xtdb_max_tx_id(context.client).await?;
            self.update_queue_pg(QueueUpdate {
                fence: context.fence,
                organization_core_id: context.organization_core_id,
                organization_id: organization.id,
                run_id: row.run_id,
                status: "ready",
                fencing_token: new_token,
                queue_version_tx_id: tx_id,
                attempt: None,
                visible_at_seconds: None,
                human_wait_expires_at_seconds: None,
                increment_resume_count: false,
                expected_status_in: &["claiming"],
                delete_lease: true,
            })
            .await?;
            report.claims_expired_with_token_bump += 1;
            return Ok(());
        }
        let has_lease = row.lease_expires_at.is_some();
        let needs_sync = row.queue_status != "ready"
            || row.queue_fencing_token != state.fencing_token
            || has_lease;
        if !needs_sync {
            return Ok(());
        }
        let payload = Self::latest_payload(context.client, row.run_id).await?;
        let resume_flag = payload
            .get("resume_count_incremented")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let attempt_flag = payload
            .get("attempt_incremented")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let backoff = payload.get("backoff_seconds").and_then(Value::as_u64);
        let stale_phase = matches!(
            row.queue_status.as_str(),
            "claiming" | "leased" | "paused_waiting_human"
        );
        let increment_resume = stale_phase && resume_flag;
        let attempt_update = if stale_phase && attempt_flag {
            Some(row.attempt.saturating_add(1))
        } else {
            None
        };
        let backoff_f64 = if stale_phase && attempt_flag {
            backoff.map(|seconds| seconds as f64).or_else(|| {
                let next = row.attempt.saturating_add(1);
                let exponent = u32::try_from(next.saturating_sub(1)).ok()?;
                let factor = if exponent >= 63 {
                    u64::MAX
                } else {
                    1_u64 << exponent
                };
                Some((5_u64.saturating_mul(factor)) as f64)
            })
        } else {
            None
        };
        let tx_id = Self::xtdb_max_tx_id(context.client).await?;
        let updated = self
            .update_queue_pg(QueueUpdate {
                fence: context.fence,
                organization_core_id: context.organization_core_id,
                organization_id: organization.id,
                run_id: row.run_id,
                status: "ready",
                fencing_token: state.fencing_token,
                queue_version_tx_id: tx_id,
                attempt: attempt_update,
                visible_at_seconds: backoff_f64,
                human_wait_expires_at_seconds: None,
                increment_resume_count: increment_resume,
                expected_status_in: &["ready", "claiming", "leased", "paused_waiting_human"],
                delete_lease: true,
            })
            .await?;
        if updated {
            report.queued_synchronized += 1;
        }
        Ok(())
    }

    async fn reconcile_active(
        &self,
        context: &RowReconcile<'_>,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let row = context.row;
        let state = context.state;
        if row.queue_status == "claiming" && !row.claim_expired {
            return Ok(());
        }
        if row.queue_status == "leased" && row.lease_expires_at.is_some() && !row.lease_expired {
            return Ok(());
        }
        if row.queue_status == "ready" || row.queue_status == "paused_waiting_human" {
            return Ok(());
        }
        if row.queue_status == "claiming" && row.claim_expired {
            // Failure point 2->3: claiming expired while XTDB already
            // committed leased/running.
            let plan = if state.status == "running" {
                build_infrastructure_transition_plan(row, "claim_expired", &["claiming", "leased"])?
            } else {
                TransitionPlan {
                    to_status: "queued".to_string(),
                    task_failed: false,
                    attempt_after: None,
                    backoff: None,
                    dead_letter: false,
                    attempt_incremented: false,
                    cause: "claim_expired",
                    expected_status_in: &["claiming", "leased"],
                }
            };
            self.apply_active_transition(context, plan, report).await?;
            return Ok(());
        }
        if row.queue_status == "leased" && (row.lease_expires_at.is_none() || row.lease_expired) {
            // Failure point 3: XTDB -> PG order with one XTDB
            // transaction before deleting run_leases / updating queue.
            let plan = if row.cancel_requested {
                TransitionPlan {
                    to_status: "cancelled".to_string(),
                    task_failed: false,
                    attempt_after: None,
                    backoff: None,
                    dead_letter: false,
                    attempt_incremented: false,
                    cause: "cancel_requested",
                    expected_status_in: &["leased"],
                }
            } else {
                build_infrastructure_transition_plan(row, "lease_expired", &["leased"])?
            };
            self.apply_active_transition(context, plan, report).await?;
        }
        Ok(())
    }

    async fn apply_active_transition(
        &self,
        context: &RowReconcile<'_>,
        plan: TransitionPlan<'_>,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let row = context.row;
        let state = context.state;
        let new_token = self
            .transition_xtdb_from_active(TransitionRequest {
                client: context.client,
                organization_id: context.organization.id,
                run_id: row.run_id,
                task_id: row.task_id,
                previous_status: &state.status,
                previous_token: state.fencing_token,
                to_status: &plan.to_status,
                task_failed: plan.task_failed,
                cause: plan.cause,
                attempt_before: row.attempt,
                attempt_after: plan.attempt_after.unwrap_or(row.attempt),
                backoff_seconds: plan.backoff,
                dead_letter: plan.dead_letter,
                attempt_incremented: plan.attempt_incremented,
            })
            .await?;
        let tx_id = Self::xtdb_max_tx_id(context.client).await?;
        let queue_status = match plan.to_status.as_str() {
            "queued" => "ready",
            "timed_out" if plan.dead_letter => "dead_letter",
            "timed_out" => "completed",
            _ => "completed",
        };
        self.update_queue_pg(QueueUpdate {
            fence: context.fence,
            organization_core_id: context.organization_core_id,
            organization_id: context.organization.id,
            run_id: row.run_id,
            status: queue_status,
            fencing_token: new_token,
            queue_version_tx_id: tx_id,
            attempt: plan.attempt_after,
            visible_at_seconds: plan.backoff.map(|seconds| seconds as f64),
            human_wait_expires_at_seconds: None,
            increment_resume_count: false,
            expected_status_in: plan.expected_status_in,
            delete_lease: true,
        })
        .await?;
        report.leases_reaped += 1;
        Ok(())
    }

    async fn reconcile_waiting_human(
        &self,
        context: &RowReconcile<'_>,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let row = context.row;
        let state = context.state;
        let timeout = Self::human_wait_timeout_seconds(&context.organization.policy);
        if row.queue_status == "paused_waiting_human" && row.human_wait_expired {
            let expired = self
                .expire_human_wait_xtdb(
                    context.client,
                    context.organization.id,
                    row.run_id,
                    state,
                    row.attempt,
                )
                .await?;
            let Some(new_token) = expired else {
                return Ok(());
            };
            let tx_id = Self::xtdb_max_tx_id(context.client).await?;
            self.update_queue_pg(QueueUpdate {
                fence: context.fence,
                organization_core_id: context.organization_core_id,
                organization_id: context.organization.id,
                run_id: row.run_id,
                status: "completed",
                fencing_token: new_token,
                queue_version_tx_id: tx_id,
                attempt: None,
                visible_at_seconds: None,
                human_wait_expires_at_seconds: None,
                increment_resume_count: false,
                expected_status_in: &["paused_waiting_human"],
                delete_lease: true,
            })
            .await?;
            report.human_waits_expired += 1;
            return Ok(());
        }
        let needs_close = row.queue_status != "paused_waiting_human"
            || row.queue_fencing_token != state.fencing_token
            || row.lease_expires_at.is_some();
        if !needs_close {
            return Ok(());
        }
        let tx_id = Self::xtdb_max_tx_id(context.client).await?;
        let updated = self
            .update_queue_pg(QueueUpdate {
                fence: context.fence,
                organization_core_id: context.organization_core_id,
                organization_id: context.organization.id,
                run_id: row.run_id,
                status: "paused_waiting_human",
                fencing_token: state.fencing_token,
                queue_version_tx_id: tx_id,
                attempt: None,
                visible_at_seconds: None,
                human_wait_expires_at_seconds: Some(timeout as f64),
                increment_resume_count: false,
                expected_status_in: &["ready", "claiming", "leased", "paused_waiting_human"],
                delete_lease: true,
            })
            .await?;
        if updated {
            report.terminal_closed += 1;
        }
        Ok(())
    }

    async fn reconcile_terminal(
        &self,
        context: &RowReconcile<'_>,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let row = context.row;
        let state = context.state;
        let payload = Self::latest_payload(context.client, row.run_id).await?;
        let event_attempt = payload
            .get("attempt")
            .and_then(Value::as_i64)
            .and_then(|value| i32::try_from(value).ok());
        let effective_attempt = event_attempt.unwrap_or(row.attempt);
        let queue_status = if state.status == "timed_out" {
            if effective_attempt >= row.max_attempts {
                "dead_letter"
            } else {
                "completed"
            }
        } else {
            "completed"
        };
        let needs_close = row.queue_status != queue_status
            || row.queue_fencing_token != state.fencing_token
            || row.lease_expires_at.is_some()
            || row.queue_status == "paused_waiting_human";
        if !needs_close {
            return Ok(());
        }
        let tx_id = Self::xtdb_max_tx_id(context.client).await?;
        let updated = self
            .update_queue_pg(QueueUpdate {
                fence: context.fence,
                organization_core_id: context.organization_core_id,
                organization_id: context.organization.id,
                run_id: row.run_id,
                status: queue_status,
                fencing_token: state.fencing_token,
                queue_version_tx_id: tx_id,
                attempt: event_attempt,
                visible_at_seconds: None,
                human_wait_expires_at_seconds: None,
                increment_resume_count: false,
                expected_status_in: &["ready", "claiming", "leased", "paused_waiting_human"],
                delete_lease: true,
            })
            .await?;
        if updated {
            report.terminal_closed += 1;
        }
        Ok(())
    }

    async fn reap_organization(
        &self,
        fence: &LeaderFence,
        organization: &OrganizationRow,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let organization_core_id = organization_core_id(organization.id)?;
        self.router
            .register_organization(
                organization.id,
                &organization.xtdb_cluster_id,
                &organization.xtdb_database_name,
            )
            .map_err(|error| match error {
                XtdbError::Config(reason) => ReaperError::Invalid(reason),
                other => ReaperError::Xtdb(other),
            })?;
        let client = self.router.client_for(organization.id).await?;
        let rows = self.load_queue_rows(organization.id, fence).await?;
        for row in rows {
            report.processed += 1;
            if let Err(error) = self
                .process_row(
                    fence,
                    organization,
                    organization_core_id,
                    &client,
                    &row,
                    report,
                )
                .await
            {
                report.errors.push((row.run_id, error.to_string()));
            }
        }
        Ok(())
    }

    /// Runs one leader-fenced reconciliation pass over all active
    /// organizations.
    pub async fn reap_once(&self, fence: &LeaderFence) -> Result<ReaperReport, ReaperError> {
        let mut report = ReaperReport::default();
        let organizations = self.load_organizations().await?;
        for organization in organizations {
            if let Err(error) = self
                .reap_organization(fence, &organization, &mut report)
                .await
            {
                report.errors.push((organization.id, error.to_string()));
            }
        }
        Ok(report)
    }
}

fn uuid_literal(value: Uuid) -> String {
    format!("UUID '{value}'")
}

fn sql_string_literal(value: &str) -> String {
    value.replace('\'', "''")
}

fn transition_journal_id(run_id: Uuid, transition_id: Uuid) -> String {
    format!("{run_id}:{transition_id}")
}

fn next_fencing_token(previous: i64) -> Result<i64, ReaperError> {
    previous
        .checked_add(1)
        .ok_or_else(|| ReaperError::Invalid("fencing_token overflow".into()))
}

fn parse_xtdb_uuid(text: &str, field_label: &str) -> Result<Uuid, ReaperError> {
    Uuid::parse_str(text)
        .map_err(|error| ReaperError::Invalid(format!("invalid {field_label}: {error}")))
}

fn build_infrastructure_transition_plan<'a>(
    row: &QueueRow,
    cause: &'a str,
    expected_status_in: &'a [&'a str],
) -> Result<TransitionPlan<'a>, ReaperError> {
    let disposition = classify_failure(
        FailureKind::Infrastructure,
        false,
        u32::try_from(row.attempt).unwrap_or(0),
        u32::try_from(row.max_attempts).unwrap_or(1),
    )
    .map_err(|error| ReaperError::Invalid(error.message().to_string()))?;
    Ok(TransitionPlan {
        to_status: disposition.run_status.as_str().to_string(),
        task_failed: disposition.task_status == TaskStatus::Failed,
        attempt_after: Some(disposition.next_attempt as i32),
        backoff: disposition.backoff_seconds,
        dead_letter: disposition.run_queue_status.as_str() == "dead_letter",
        attempt_incremented: true,
        cause,
        expected_status_in,
    })
}

fn organization_core_id(organization_id: Uuid) -> Result<OrganizationId, ReaperError> {
    OrganizationId::from_uuid(organization_id)
        .map_err(|error| ReaperError::Invalid(error.to_string()))
}

fn reaper_event(
    entity_type: &str,
    entity_id: Uuid,
    event_type: String,
    payload: String,
) -> DomainEventInput {
    DomainEventInput {
        entity_type: entity_type.into(),
        entity_id,
        event_type,
        actor_type: REAPER_ACTOR.into(),
        actor_id: None,
        payload,
    }
}

fn reaper_audit(action: String, run_id: Uuid, payload: String) -> AuditEventInput {
    AuditEventInput {
        actor_type: REAPER_ACTOR.into(),
        actor_id: None,
        action,
        resource_type: "run".into(),
        resource_id: Some(run_id),
        decision: "allow".into(),
        client_ip_hmac: REAPER_IP_HMAC.into(),
        metadata: payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_fencing_token_increments() {
        let Ok(token) = next_fencing_token(41) else {
            panic!("incrementing a non-maximum token must succeed");
        };
        assert_eq!(token, 42);
    }

    #[test]
    fn next_fencing_token_reports_overflow() {
        let Err(ReaperError::Invalid(reason)) = next_fencing_token(i64::MAX) else {
            panic!("overflow must return an invalid state error");
        };
        assert_eq!(reason, "fencing_token overflow");
    }

    #[test]
    fn parse_xtdb_uuid_parses_valid_and_reports_labeled_errors() {
        let valid = Uuid::from_u128(13);
        let Ok(task_id) = parse_xtdb_uuid(&valid.to_string(), "task_id") else {
            panic!("valid task UUID must parse");
        };
        assert_eq!(task_id, valid);
        let Ok(approval_id) = parse_xtdb_uuid(&valid.to_string(), "approval id") else {
            panic!("valid approval UUID must parse");
        };
        assert_eq!(approval_id, valid);

        let Err(ReaperError::Invalid(task_reason)) = parse_xtdb_uuid("not-a-uuid", "task_id")
        else {
            panic!("invalid task UUID must return an invalid state error");
        };
        assert!(task_reason.starts_with("invalid task_id: "));

        let Err(ReaperError::Invalid(approval_reason)) =
            parse_xtdb_uuid("not-a-uuid", "approval id")
        else {
            panic!("invalid approval UUID must return an invalid state error");
        };
        assert!(approval_reason.starts_with("invalid approval id: "));
    }

    #[test]
    fn sql_string_literal_escapes_single_quotes() {
        assert_eq!(sql_string_literal("plain"), "plain");
        assert_eq!(sql_string_literal("it's"), "it''s");
        assert_eq!(sql_string_literal("a'b''c"), "a''b''''c");
    }

    #[test]
    fn transition_journal_id_joins_run_and_transition() {
        let run_id = Uuid::from_u128(1);
        let transition_id = Uuid::from_u128(2);
        assert_eq!(
            transition_journal_id(run_id, transition_id),
            "00000000-0000-0000-0000-000000000001:00000000-0000-0000-0000-000000000002"
        );
    }

    #[test]
    fn event_payload_serializes_exact_keys_and_values() {
        let transition_id = Uuid::from_u128(7);
        let payload = EventPayload {
            transition_id,
            from_status: "leased",
            to_status: "timed_out",
            fencing_token: 9,
            cause: "lease_expired",
            attempt_before: 2,
            attempt_after: 3,
            backoff_seconds: Some(5),
            dead_letter: true,
            resume_count_incremented: false,
            attempt_incremented: true,
        };
        let serialized = payload.to_json_string();
        let Ok(value) = serde_json::from_str::<Value>(&serialized) else {
            panic!("event payload must be valid JSON");
        };
        assert_eq!(
            value,
            json!({
                "transition_id": transition_id.to_string(),
                "from_status": "leased",
                "to_status": "timed_out",
                "fencing_token": 9,
                "cause": "lease_expired",
                "attempt_before": 2,
                "attempt": 3,
                "backoff_seconds": 5,
                "dead_letter": true,
                "resume_count_incremented": false,
                "attempt_incremented": true,
            })
        );
    }

    #[test]
    fn event_payload_serializes_null_backoff_seconds() {
        let payload = EventPayload {
            transition_id: Uuid::from_u128(8),
            from_status: "queued",
            to_status: "queued",
            fencing_token: 1,
            cause: "claim_expired",
            attempt_before: 0,
            attempt_after: 0,
            backoff_seconds: None,
            dead_letter: false,
            resume_count_incremented: false,
            attempt_incremented: false,
        };
        let Ok(value) = serde_json::from_str::<Value>(&payload.to_json_string()) else {
            panic!("event payload must be valid JSON");
        };
        assert_eq!(value.get("backoff_seconds"), Some(&Value::Null));
    }

    #[test]
    fn reaper_event_pins_reaper_actor() {
        let entity_id = Uuid::from_u128(11);
        let event = reaper_event("run", entity_id, "run.requeued".into(), "{}".into());
        assert_eq!(event.entity_type, "run");
        assert_eq!(event.entity_id, entity_id);
        assert_eq!(event.event_type, "run.requeued");
        assert_eq!(event.actor_type, REAPER_ACTOR);
        assert_eq!(event.actor_id, None);
        assert_eq!(event.payload, "{}");
    }

    #[test]
    fn reaper_audit_pins_reaper_actor_and_resource() {
        let run_id = Uuid::from_u128(12);
        let audit = reaper_audit("run.transition.timed_out".into(), run_id, "{}".into());
        assert_eq!(audit.actor_type, REAPER_ACTOR);
        assert_eq!(audit.actor_id, None);
        assert_eq!(audit.action, "run.transition.timed_out");
        assert_eq!(audit.resource_type, "run");
        assert_eq!(audit.resource_id, Some(run_id));
        assert_eq!(audit.decision, "allow");
        assert_eq!(audit.client_ip_hmac, REAPER_IP_HMAC);
        assert_eq!(audit.metadata, "{}");
    }
}
