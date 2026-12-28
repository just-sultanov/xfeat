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
    policy_json: Value,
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
            "SELECT id, xtdb_cluster_id, xtdb_database_name, policy_json \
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
                policy_json: row
                    .try_get::<Value, _>("policy_json")
                    .unwrap_or_else(|_| Value::Null),
            });
        }
        Ok(organizations)
    }

    fn human_wait_timeout_seconds(policy_json: &Value) -> u64 {
        policy_json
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
        let organization_core_id = OrganizationId::from_uuid(organization_id)
            .map_err(|error| ReaperError::Invalid(error.to_string()))?;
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
        for row in rows {
            result.push(QueueRow {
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
            });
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
        let task_id = Uuid::parse_str(&task_id_text)
            .map_err(|error| ReaperError::Invalid(format!("invalid task_id: {error}")))?;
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
                 CAST(payload_json AS VARCHAR) AS payload_json \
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
        let payload_text: String = row.try_get("payload_json").unwrap_or_else(|_| "{}".into());
        let payload = serde_json::from_str::<Value>(&payload_text).unwrap_or(Value::Null);
        Ok(Some((event_type, payload)))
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
            let id = Uuid::parse_str(&text)
                .map_err(|error| ReaperError::Invalid(format!("invalid approval id: {error}")))?;
            ids.push(id);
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

    #[allow(clippy::too_many_arguments)]
    fn event_payload(
        transition_id: Uuid,
        from_status: &str,
        to_status: &str,
        fencing_token: i64,
        cause: &str,
        attempt_before: i32,
        attempt_after: i32,
        backoff_seconds: Option<u64>,
        dead_letter: bool,
        resume_count_incremented: bool,
        attempt_incremented: bool,
    ) -> String {
        json!({
            "transition_id": transition_id,
            "from_status": from_status,
            "to_status": to_status,
            "fencing_token": fencing_token,
            "cause": cause,
            "attempt_before": attempt_before,
            "attempt": attempt_after,
            "backoff_seconds": backoff_seconds,
            "dead_letter": dead_letter,
            "resume_count_incremented": resume_count_incremented,
            "attempt_incremented": attempt_incremented,
        })
        .to_string()
    }

    async fn bump_queued_token_for_expired_claim(
        &self,
        client: &XtdbClient,
        organization_id: Uuid,
        run_id: Uuid,
        previous_token: i64,
    ) -> Result<i64, ReaperError> {
        let new_token = previous_token
            .checked_add(1)
            .ok_or_else(|| ReaperError::Invalid("fencing_token overflow".into()))?;
        let transition_id = Uuid::now_v7();
        let journal_id = format!("{run_id}:{transition_id}");
        let payload = Self::event_payload(
            transition_id,
            "queued",
            "queued",
            new_token,
            "claim_expired",
            0,
            0,
            None,
            false,
            false,
            false,
        );
        let response_json = json!({
            "status": "queued",
            "fencing_token": new_token,
        })
        .to_string();
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = 'queued' AND fencing_token = {prev}::BIGINT), 'claim expired fencing mismatch'; \
             UPDATE runs SET fencing_token = {new}::BIGINT WHERE _id = {run}; \
             INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {org}, run_id: {run}, transition_id: '{transition}', from_status: 'queued', to_status: 'queued', resulting_fencing_token: {new}::BIGINT, response_json: '{response}' }};",
            run = uuid_literal(run_id),
            prev = previous_token,
            new = new_token,
            journal = journal_id.replace('\'', "''"),
            org = uuid_literal(organization_id),
            transition = transition_id,
            response = response_json.replace('\'', "''"),
        );
        let events = vec![DomainEventInput {
            entity_type: "run".into(),
            entity_id: run_id,
            event_type: "run.claim_expired".into(),
            actor_type: REAPER_ACTOR.into(),
            actor_id: None,
            payload_json: payload.clone(),
        }];
        let audits = vec![AuditEventInput {
            actor_type: REAPER_ACTOR.into(),
            actor_id: None,
            action: "run.claim_reconcile".into(),
            resource_type: "run".into(),
            resource_id: Some(run_id),
            decision: "allow".into(),
            client_ip_hmac: REAPER_IP_HMAC.into(),
            metadata_json: payload,
        }];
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

    #[allow(clippy::too_many_arguments)]
    async fn transition_xtdb_from_active(
        &self,
        client: &XtdbClient,
        organization_id: Uuid,
        run_id: Uuid,
        task_id: Uuid,
        previous_status: &str,
        previous_token: i64,
        to_status: &str,
        task_failed: bool,
        cause: &str,
        attempt_before: i32,
        attempt_after: i32,
        backoff_seconds: Option<u64>,
        dead_letter: bool,
        attempt_incremented: bool,
    ) -> Result<i64, ReaperError> {
        let new_token = previous_token
            .checked_add(1)
            .ok_or_else(|| ReaperError::Invalid("fencing_token overflow".into()))?;
        let transition_id = Uuid::now_v7();
        let journal_id = format!("{run_id}:{transition_id}");
        let payload = Self::event_payload(
            transition_id,
            previous_status,
            to_status,
            new_token,
            cause,
            attempt_before,
            attempt_after,
            backoff_seconds,
            dead_letter,
            false,
            attempt_incremented,
        );
        let response_json = json!({
            "status": to_status,
            "fencing_token": new_token,
        })
        .to_string();
        let mut domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = '{from}' AND fencing_token = {prev}::BIGINT), 'reaper fencing mismatch'; \
             UPDATE runs SET status = '{to}', fencing_token = {new}::BIGINT, assigned_node_id = NULL, selected_sandbox_runtime = NULL WHERE _id = {run}; ",
            run = uuid_literal(run_id),
            from = previous_status.replace('\'', "''"),
            prev = previous_token,
            to = to_status.replace('\'', "''"),
            new = new_token,
        );
        if task_failed {
            domain_sql.push_str(&format!(
                "UPDATE tasks SET status = 'failed' WHERE _id = {}; ",
                uuid_literal(task_id),
            ));
        }
        domain_sql.push_str(&format!(
            "INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {org}, run_id: {run}, transition_id: '{transition}', from_status: '{from}', to_status: '{to}', resulting_fencing_token: {new}::BIGINT, response_json: '{response}' }};",
            journal = journal_id.replace('\'', "''"),
            org = uuid_literal(organization_id),
            run = uuid_literal(run_id),
            transition = transition_id,
            from = previous_status.replace('\'', "''"),
            to = to_status.replace('\'', "''"),
            new = new_token,
            response = response_json.replace('\'', "''"),
        ));
        let event_type = match to_status {
            "queued" => "run.requeued".to_string(),
            "timed_out" => "run.timed_out".to_string(),
            "cancelled" => "run.cancelled".to_string(),
            other => format!("run.{other}"),
        };
        let mut events = vec![DomainEventInput {
            entity_type: "run".into(),
            entity_id: run_id,
            event_type,
            actor_type: REAPER_ACTOR.into(),
            actor_id: None,
            payload_json: payload.clone(),
        }];
        if task_failed {
            events.push(DomainEventInput {
                entity_type: "task".into(),
                entity_id: task_id,
                event_type: "task.failed".into(),
                actor_type: REAPER_ACTOR.into(),
                actor_id: None,
                payload_json: payload.clone(),
            });
        }
        let audits = vec![AuditEventInput {
            actor_type: REAPER_ACTOR.into(),
            actor_id: None,
            action: format!("run.transition.{to_status}"),
            resource_type: "run".into(),
            resource_id: Some(run_id),
            decision: "allow".into(),
            client_ip_hmac: REAPER_IP_HMAC.into(),
            metadata_json: payload,
        }];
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

    async fn expire_human_wait_xtdb(
        &self,
        client: &XtdbClient,
        organization_id: Uuid,
        run_id: Uuid,
        state: &XtdbRunState,
        attempt: i32,
    ) -> Result<Option<i64>, ReaperError> {
        let pending_ids = Self::pending_approval_ids(client, run_id).await?;
        let new_token = state
            .fencing_token
            .checked_add(1)
            .ok_or_else(|| ReaperError::Invalid("fencing_token overflow".into()))?;
        let transition_id = Uuid::now_v7();
        let journal_id = format!("{run_id}:{transition_id}");
        let payload = Self::event_payload(
            transition_id,
            "waiting_human",
            "timed_out",
            new_token,
            "human_wait_expired",
            attempt,
            attempt,
            None,
            false,
            false,
            false,
        );
        let response_json = json!({
            "status": "timed_out",
            "fencing_token": new_token,
        })
        .to_string();
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {run} AND status = 'waiting_human' AND fencing_token = {prev}::BIGINT), 'human wait fencing mismatch'; \
             UPDATE approvals SET status = 'expired' WHERE run_id = {run} AND status = 'pending'; \
             UPDATE runs SET status = 'timed_out', fencing_token = {new}::BIGINT WHERE _id = {run}; \
             UPDATE tasks SET status = 'failed' WHERE _id = {task}; \
             INSERT INTO run_transitions RECORDS {{ _id: '{journal}', organization_id: {org}, run_id: {run}, transition_id: '{transition}', from_status: 'waiting_human', to_status: 'timed_out', resulting_fencing_token: {new}::BIGINT, response_json: '{response}' }};",
            run = uuid_literal(run_id),
            prev = state.fencing_token,
            new = new_token,
            task = uuid_literal(state.task_id),
            journal = journal_id.replace('\'', "''"),
            org = uuid_literal(organization_id),
            transition = transition_id,
            response = response_json.replace('\'', "''"),
        );
        let mut events = vec![
            DomainEventInput {
                entity_type: "run".into(),
                entity_id: run_id,
                event_type: "run.timed_out".into(),
                actor_type: REAPER_ACTOR.into(),
                actor_id: None,
                payload_json: payload.clone(),
            },
            DomainEventInput {
                entity_type: "task".into(),
                entity_id: state.task_id,
                event_type: "task.failed".into(),
                actor_type: REAPER_ACTOR.into(),
                actor_id: None,
                payload_json: payload.clone(),
            },
        ];
        for approval_id in pending_ids {
            events.push(DomainEventInput {
                entity_type: "approval".into(),
                entity_id: approval_id,
                event_type: "approval.expired".into(),
                actor_type: REAPER_ACTOR.into(),
                actor_id: None,
                payload_json: payload.clone(),
            });
        }
        let audits = vec![AuditEventInput {
            actor_type: REAPER_ACTOR.into(),
            actor_id: None,
            action: "run.human_wait_expired".into(),
            resource_type: "run".into(),
            resource_id: Some(run_id),
            decision: "allow".into(),
            client_ip_hmac: REAPER_IP_HMAC.into(),
            metadata_json: payload,
        }];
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

    #[allow(clippy::too_many_arguments)]
    async fn update_queue_pg(
        &self,
        fence: &LeaderFence,
        organization_core_id: OrganizationId,
        organization_id: Uuid,
        run_id: Uuid,
        status: &str,
        fencing_token: i64,
        queue_version_tx_id: i64,
        attempt: Option<i32>,
        visible_at_seconds: Option<f64>,
        human_wait_expires_at_seconds: Option<f64>,
        increment_resume_count: bool,
        expected_status_in: &[&str],
        delete_lease: bool,
    ) -> Result<bool, ReaperError> {
        let mut tx = self.begin_tx(organization_core_id, fence).await?;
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
        .bind(organization_id)
        .bind(run_id)
        .bind(status)
        .bind(fencing_token)
        .bind(queue_version_tx_id)
        .bind(attempt)
        .bind(visible_at_seconds)
        .bind(increment_resume_count)
        .bind(human_wait_expires_at_seconds)
        .bind(
            expected_status_in
                .iter()
                .map(|value| (*value).to_string())
                .collect::<Vec<_>>(),
        )
        .execute(&mut *tx)
        .await?;
        let updated = result.rows_affected() > 0;
        if delete_lease && updated {
            sqlx::query("DELETE FROM run_leases WHERE organization_id = $1 AND run_id = $2")
                .bind(organization_id)
                .bind(run_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Err(error) = verify_leader_epoch(tx.connection(), fence).await {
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
        let timeout = Self::human_wait_timeout_seconds(&organization.policy_json);
        match state.status.as_str() {
            "queued" => {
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
                            client,
                            organization.id,
                            row.run_id,
                            state.fencing_token,
                        )
                        .await?;
                    let tx_id = Self::xtdb_max_tx_id(client).await?;
                    self.update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        "ready",
                        new_token,
                        tx_id,
                        None,
                        None,
                        None,
                        false,
                        &["claiming"],
                        true,
                    )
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
                let latest = Self::latest_run_event(client, row.run_id).await?;
                let payload = latest
                    .as_ref()
                    .map(|(_, payload)| payload.clone())
                    .unwrap_or(Value::Null);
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
                let tx_id = Self::xtdb_max_tx_id(client).await?;
                let updated = self
                    .update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        "ready",
                        state.fencing_token,
                        tx_id,
                        attempt_update,
                        backoff_f64,
                        None,
                        increment_resume,
                        &["ready", "claiming", "leased", "paused_waiting_human"],
                        true,
                    )
                    .await?;
                if updated {
                    report.queued_synchronized += 1;
                }
            }
            "leased" | "running" => {
                if row.queue_status == "claiming" && !row.claim_expired {
                    return Ok(());
                }
                if row.queue_status == "leased"
                    && row.lease_expires_at.is_some()
                    && !row.lease_expired
                {
                    return Ok(());
                }
                if row.queue_status == "ready" || row.queue_status == "paused_waiting_human" {
                    return Ok(());
                }
                if row.queue_status == "claiming" && row.claim_expired {
                    // Failure point 2->3: claiming expired while XTDB already
                    // committed leased/running.
                    let (to_status, task_failed, attempt_after, backoff, dead_letter, attempt_inc) =
                        if state.status == "running" {
                            let disposition = classify_failure(
                                FailureKind::Infrastructure,
                                false,
                                u32::try_from(row.attempt).unwrap_or(0),
                                u32::try_from(row.max_attempts).unwrap_or(1),
                            )
                            .map_err(|error| ReaperError::Invalid(error.message().to_string()))?;
                            let to = disposition.run_status.as_str();
                            let task_failed = disposition.task_status == TaskStatus::Failed;
                            (
                                to.to_string(),
                                task_failed,
                                Some(disposition.next_attempt as i32),
                                disposition.backoff_seconds,
                                disposition.run_queue_status.as_str() == "dead_letter",
                                true,
                            )
                        } else {
                            ("queued".to_string(), false, None, None, false, false)
                        };
                    let new_token = self
                        .transition_xtdb_from_active(
                            client,
                            organization.id,
                            row.run_id,
                            row.task_id,
                            &state.status,
                            state.fencing_token,
                            &to_status,
                            task_failed,
                            "claim_expired",
                            row.attempt,
                            attempt_after.unwrap_or(row.attempt),
                            backoff,
                            dead_letter,
                            attempt_inc,
                        )
                        .await?;
                    let tx_id = Self::xtdb_max_tx_id(client).await?;
                    let queue_status = match to_status.as_str() {
                        "queued" => "ready",
                        "timed_out" if dead_letter => "dead_letter",
                        "timed_out" => "completed",
                        "cancelled" => "completed",
                        _ => "completed",
                    };
                    self.update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        queue_status,
                        new_token,
                        tx_id,
                        attempt_after,
                        backoff.map(|seconds| seconds as f64),
                        None,
                        false,
                        &["claiming", "leased"],
                        true,
                    )
                    .await?;
                    report.leases_reaped += 1;
                    return Ok(());
                }
                if row.queue_status == "leased"
                    && (row.lease_expires_at.is_none() || row.lease_expired)
                {
                    // Failure point 3: XTDB -> PG order with one XTDB
                    // transaction before deleting run_leases / updating queue.
                    let (to_status, task_failed, attempt_after, backoff, dead_letter, attempt_inc) =
                        if row.cancel_requested {
                            ("cancelled".to_string(), false, None, None, false, false)
                        } else {
                            let disposition = classify_failure(
                                FailureKind::Infrastructure,
                                false,
                                u32::try_from(row.attempt).unwrap_or(0),
                                u32::try_from(row.max_attempts).unwrap_or(1),
                            )
                            .map_err(|error| ReaperError::Invalid(error.message().to_string()))?;
                            (
                                disposition.run_status.as_str().to_string(),
                                disposition.task_status == TaskStatus::Failed,
                                Some(disposition.next_attempt as i32),
                                disposition.backoff_seconds,
                                disposition.run_queue_status.as_str() == "dead_letter",
                                true,
                            )
                        };
                    let new_token = self
                        .transition_xtdb_from_active(
                            client,
                            organization.id,
                            row.run_id,
                            row.task_id,
                            &state.status,
                            state.fencing_token,
                            &to_status,
                            task_failed,
                            if row.cancel_requested {
                                "cancel_requested"
                            } else {
                                "lease_expired"
                            },
                            row.attempt,
                            attempt_after.unwrap_or(row.attempt),
                            backoff,
                            dead_letter,
                            attempt_inc,
                        )
                        .await?;
                    let tx_id = Self::xtdb_max_tx_id(client).await?;
                    let queue_status = match to_status.as_str() {
                        "queued" => "ready",
                        "timed_out" if dead_letter => "dead_letter",
                        "timed_out" => "completed",
                        _ => "completed",
                    };
                    self.update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        queue_status,
                        new_token,
                        tx_id,
                        attempt_after,
                        backoff.map(|seconds| seconds as f64),
                        None,
                        false,
                        &["leased"],
                        true,
                    )
                    .await?;
                    report.leases_reaped += 1;
                }
            }
            "waiting_human" => {
                if row.queue_status == "paused_waiting_human" && row.human_wait_expired {
                    let expired = self
                        .expire_human_wait_xtdb(
                            client,
                            organization.id,
                            row.run_id,
                            &state,
                            row.attempt,
                        )
                        .await?;
                    let Some(new_token) = expired else {
                        return Ok(());
                    };
                    let tx_id = Self::xtdb_max_tx_id(client).await?;
                    self.update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        "completed",
                        new_token,
                        tx_id,
                        None,
                        None,
                        None,
                        false,
                        &["paused_waiting_human"],
                        true,
                    )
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
                let tx_id = Self::xtdb_max_tx_id(client).await?;
                let updated = self
                    .update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        "paused_waiting_human",
                        state.fencing_token,
                        tx_id,
                        None,
                        None,
                        Some(timeout as f64),
                        false,
                        &["ready", "claiming", "leased", "paused_waiting_human"],
                        true,
                    )
                    .await?;
                if updated {
                    report.terminal_closed += 1;
                }
            }
            "succeeded" | "failed" | "cancelled" | "timed_out" => {
                let latest = Self::latest_run_event(client, row.run_id).await?;
                let payload = latest
                    .as_ref()
                    .map(|(_, payload)| payload.clone())
                    .unwrap_or(Value::Null);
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
                let tx_id = Self::xtdb_max_tx_id(client).await?;
                let updated = self
                    .update_queue_pg(
                        fence,
                        organization_core_id,
                        organization.id,
                        row.run_id,
                        queue_status,
                        state.fencing_token,
                        tx_id,
                        event_attempt,
                        None,
                        None,
                        false,
                        &["ready", "claiming", "leased", "paused_waiting_human"],
                        true,
                    )
                    .await?;
                if updated {
                    report.terminal_closed += 1;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn reap_organization(
        &self,
        fence: &LeaderFence,
        organization: &OrganizationRow,
        report: &mut ReaperReport,
    ) -> Result<(), ReaperError> {
        let organization_core_id = OrganizationId::from_uuid(organization.id)
            .map_err(|error| ReaperError::Invalid(error.to_string()))?;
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
