//! Base `Reconciler`: dead-letter replay, 24 h sliding window and daily
//! section-by-section historical reconciliation.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio_postgres::Row;
use uuid::Uuid;
use xfeat_core::OrganizationId;
use xfeat_pg::{TenantPrincipal, TenantSigner, TenantTx};
use xfeat_xtdb::{XtdbClient, XtdbTenantRouter};

use crate::leader::LeaderFence;
use crate::metrics::Metrics;
use crate::projector::{OrganizationProjectionReport, Projector, ProjectorError};

pub const RECONCILER_INTERVAL: Duration = Duration::from_secs(600);
pub const RECONCILER_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
pub const RECONCILER_DAILY_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const RECONCILER_DAILY_SECTION_TXS: i64 = 1_000;

#[derive(Clone, Copy, Debug)]
pub struct ReconcilerConfig {
    pub interval: Duration,
    pub window: Duration,
    pub daily_interval: Duration,
    pub daily_section_txs: i64,
}

impl Default for ReconcilerConfig {
    fn default() -> Self {
        Self {
            interval: RECONCILER_INTERVAL,
            window: RECONCILER_WINDOW,
            daily_interval: RECONCILER_DAILY_INTERVAL,
            daily_section_txs: RECONCILER_DAILY_SECTION_TXS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileMismatch {
    pub entity_type: String,
    pub entity_id: Uuid,
    pub missing_in_postgres: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowReconcileCheck {
    pub organization_id: Uuid,
    pub window_events: u64,
    pub compared_entities: u64,
    pub xtdb_checksum: String,
    pub postgres_checksum: String,
    pub mismatches: Vec<ReconcileMismatch>,
}

#[derive(Clone, Debug, Default)]
pub struct ReconcilerReport {
    pub replayed: Vec<OrganizationProjectionReport>,
    pub replay_errors: Vec<(Uuid, String)>,
    pub window_checks: Vec<WindowReconcileCheck>,
    pub errors: Vec<(Uuid, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DailyReconcileReport {
    pub organization_id: Uuid,
    pub sections: u64,
    pub compared_entities: u64,
    pub mismatches: Vec<ReconcileMismatch>,
}

#[derive(Clone, Debug, Default)]
pub struct DailyReconcilerReport {
    pub organizations: Vec<DailyReconcileReport>,
    pub errors: Vec<(Uuid, String)>,
}

#[derive(Clone)]
struct OrganizationRow {
    id: Uuid,
    xtdb_cluster_id: String,
    xtdb_database_name: String,
}

#[derive(Clone, Debug)]
struct ProjectionOrganizationState {
    projects: HashSet<Uuid>,
    tasks: HashSet<Uuid>,
    runs: HashSet<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompareOutcome {
    compared: u64,
    xtdb_checksum: String,
    postgres_checksum: String,
    mismatches: Vec<ReconcileMismatch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntityKind {
    Project,
    Task,
    Run,
}

impl EntityKind {
    const ALL: [Self; 3] = [Self::Project, Self::Task, Self::Run];

    fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Task => "task",
            Self::Run => "run",
        }
    }

    fn xtdb_table(self) -> &'static str {
        match self {
            Self::Project => "projects",
            Self::Task => "tasks",
            Self::Run => "runs",
        }
    }

    fn pg_ids(self, pg_state: &ProjectionOrganizationState) -> &HashSet<Uuid> {
        match self {
            Self::Project => &pg_state.projects,
            Self::Task => &pg_state.tasks,
            Self::Run => &pg_state.runs,
        }
    }
}

pub struct Reconciler {
    router: Arc<XtdbTenantRouter>,
    projector_pg: PgPool,
    signer: Arc<TenantSigner>,
    projector: Arc<Projector>,
    metrics: Arc<Metrics>,
    config: ReconcilerConfig,
    daily_cursor: Arc<Mutex<HashMap<Uuid, i64>>>,
}

impl fmt::Debug for Reconciler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reconciler")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Reconciler {
    pub fn new(
        router: Arc<XtdbTenantRouter>,
        projector_pg: PgPool,
        signer: Arc<TenantSigner>,
        projector: Arc<Projector>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            router,
            projector_pg,
            signer,
            projector,
            metrics,
            config: ReconcilerConfig::default(),
            daily_cursor: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_config(mut self, config: ReconcilerConfig) -> Self {
        self.config = config;
        self
    }

    pub fn config(&self) -> ReconcilerConfig {
        self.config
    }

    async fn load_organizations(&self) -> Result<Vec<OrganizationRow>, ProjectorError> {
        let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT id, xtdb_cluster_id, xtdb_database_name FROM organizations \
             WHERE provisioning_status IN ('active', 'purging') ORDER BY id",
        )
        .fetch_all(&self.projector_pg)
        .await?;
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

    fn organization_id(uuid: Uuid) -> Result<OrganizationId, ProjectorError> {
        OrganizationId::from_uuid(uuid).map_err(|error| {
            ProjectorError::Invalid(format!("organization id {uuid} is not UUIDv7: {error}"))
        })
    }

    async fn load_projection_state(
        &self,
        organization_id: Uuid,
    ) -> Result<ProjectionOrganizationState, ProjectorError> {
        let parsed_organization_id = Self::organization_id(organization_id)?;
        let mut tx = TenantTx::begin(
            &self.projector_pg,
            parsed_organization_id,
            TenantPrincipal::Projector,
            &self.signer,
        )
        .await?;
        let projects = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM projection_projects WHERE organization_id = $1",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx.connection())
        .await?;
        let tasks = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM projection_tasks WHERE organization_id = $1",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx.connection())
        .await?;
        let runs = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM projection_runs WHERE organization_id = $1",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx.connection())
        .await?;
        tx.commit().await?;
        Ok(ProjectionOrganizationState {
            projects: projects.into_iter().collect(),
            tasks: tasks.into_iter().collect(),
            runs: runs.into_iter().collect(),
        })
    }

    async fn xtdb_current_ids(
        client: &XtdbClient,
        table: &str,
    ) -> Result<HashSet<Uuid>, ProjectorError> {
        let rows = client
            .query(
                &format!("SELECT CAST(_id AS VARCHAR) AS id FROM {table}"),
                &[],
            )
            .await?;
        let mut ids = HashSet::new();
        for row in rows {
            let text: String = row
                .try_get("id")
                .map_err(|error| ProjectorError::Invalid(format!("reading {table} id: {error}")))?;
            let id = Uuid::parse_str(&text).map_err(|error| {
                ProjectorError::Invalid(format!("invalid {table} id '{text}': {error}"))
            })?;
            ids.insert(id);
        }
        Ok(ids)
    }

    fn checksum(mut ids: Vec<(String, Uuid)>) -> String {
        ids.sort();
        let mut hasher = Sha256::new();
        for (entity_type, id) in ids {
            hasher.update(entity_type.as_bytes());
            hasher.update(b":");
            hasher.update(id.to_string().as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut output = String::with_capacity(digest.len() * 2);
        for byte in digest {
            output.push_str(&format!("{byte:02x}"));
        }
        output
    }

    async fn compare_touched_entities(
        client: &XtdbClient,
        pg_state: &ProjectionOrganizationState,
        touched: &HashMap<String, HashSet<Uuid>>,
    ) -> Result<CompareOutcome, ProjectorError> {
        let mut xtdb_all: HashMap<String, HashSet<Uuid>> = HashMap::new();
        for kind in EntityKind::ALL {
            xtdb_all.insert(
                kind.as_str().to_string(),
                Self::xtdb_current_ids(client, kind.xtdb_table()).await?,
            );
        }

        let mut compared = 0_u64;
        let mut xtdb_entries = Vec::new();
        let mut pg_entries = Vec::new();
        let mut mismatches = Vec::new();

        for kind in EntityKind::ALL {
            let entity_type = kind.as_str();
            let Some(touched_ids) = touched.get(entity_type) else {
                continue;
            };
            let current_ids = xtdb_all.get(entity_type);
            let pg_ids = kind.pg_ids(pg_state);
            for id in touched_ids {
                let exists_in_xtdb = current_ids.is_some_and(|ids| ids.contains(id));
                let exists_in_pg = pg_ids.contains(id);
                if exists_in_xtdb {
                    xtdb_entries.push((entity_type.to_string(), *id));
                    compared = compared.saturating_add(1);
                }
                if exists_in_pg {
                    pg_entries.push((entity_type.to_string(), *id));
                }
                if exists_in_xtdb != exists_in_pg {
                    mismatches.push(ReconcileMismatch {
                        entity_type: entity_type.to_string(),
                        entity_id: *id,
                        missing_in_postgres: exists_in_xtdb,
                    });
                }
            }
        }
        let xtdb_checksum = Self::checksum(xtdb_entries);
        let postgres_checksum = Self::checksum(pg_entries);
        Ok(CompareOutcome {
            compared,
            xtdb_checksum,
            postgres_checksum,
            mismatches,
        })
    }

    fn parse_entity_event_row(row: &Row) -> Result<(String, Uuid), ProjectorError> {
        let entity_type: String = row
            .try_get("entity_type")
            .map_err(|error| ProjectorError::Invalid(format!("reading entity_type: {error}")))?;
        let entity_id_text: String = row
            .try_get("entity_id")
            .map_err(|error| ProjectorError::Invalid(format!("reading entity_id: {error}")))?;
        let entity_id = Uuid::parse_str(&entity_id_text).map_err(|error| {
            ProjectorError::Invalid(format!("invalid entity_id '{entity_id_text}': {error}"))
        })?;
        Ok((entity_type, entity_id))
    }

    async fn window_touched_entities(
        client: &XtdbClient,
        since: DateTime<Utc>,
    ) -> Result<(u64, HashMap<String, HashSet<Uuid>>), ProjectorError> {
        let timestamp = since.to_rfc3339_opts(SecondsFormat::Micros, true);
        let rows = client
            .query(
                "SELECT CAST(d.entity_type AS VARCHAR) AS entity_type, \
                 CAST(d.entity_id AS VARCHAR) AS entity_id \
                 FROM domain_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
                 JOIN xt.txs t ON d._system_from = t.system_time \
                 WHERE t.committed = true AND t.system_time >= $1::TIMESTAMPTZ",
                &[&timestamp],
            )
            .await?;
        let mut touched: HashMap<String, HashSet<Uuid>> = HashMap::new();
        let events = rows.len() as u64;
        for row in rows {
            let (entity_type, entity_id) = Self::parse_entity_event_row(&row)?;
            touched.entry(entity_type).or_default().insert(entity_id);
        }
        Ok((events, touched))
    }

    async fn reconcile_organization_window(
        &self,
        organization: &OrganizationRow,
        since: DateTime<Utc>,
    ) -> Result<WindowReconcileCheck, ProjectorError> {
        self.router.register_organization(
            organization.id,
            &organization.xtdb_cluster_id,
            &organization.xtdb_database_name,
        )?;
        let client = self.router.client_for(organization.id).await?;
        let (window_events, touched) = Self::window_touched_entities(&client, since).await?;
        let pg_state = self.load_projection_state(organization.id).await?;
        let outcome = Self::compare_touched_entities(&client, &pg_state, &touched).await?;
        Ok(WindowReconcileCheck {
            organization_id: organization.id,
            window_events,
            compared_entities: outcome.compared,
            xtdb_checksum: outcome.xtdb_checksum,
            postgres_checksum: outcome.postgres_checksum,
            mismatches: outcome.mismatches,
        })
    }

    async fn reconcile_cutoff(&self) -> Result<DateTime<Utc>, ProjectorError> {
        let cutoff: DateTime<Utc> =
            sqlx::query_scalar("SELECT now() - ($1::BIGINT * interval '1 second')")
                .bind(i64::try_from(self.config.window.as_secs()).unwrap_or(i64::MAX))
                .fetch_one(&self.projector_pg)
                .await?;
        Ok(cutoff)
    }

    /// Replays degraded organizations through the Projector and compares a
    /// 24 h sliding window of touched entities between XTDB and PostgreSQL.
    pub async fn reconcile_once(
        &self,
        fence: &LeaderFence,
    ) -> Result<ReconcilerReport, ProjectorError> {
        self.metrics.inc_reconciler_pass();
        let mut report = ReconcilerReport::default();

        match self.projector.replay_degraded_organizations(fence).await {
            Ok(replayed) => {
                for organization_report in replayed {
                    if organization_report.replayed_dead_letter {
                        self.metrics.inc_reconciler_replay();
                    }
                    report.replayed.push(organization_report);
                }
            }
            Err(error) => {
                report.replay_errors.push((Uuid::nil(), error.to_string()));
            }
        }

        let since = self.reconcile_cutoff().await?;
        let organizations = self.load_organizations().await?;
        for organization in organizations {
            match self
                .reconcile_organization_window(&organization, since)
                .await
            {
                Ok(check) => {
                    if !check.mismatches.is_empty() {
                        self.metrics
                            .add_reconciler_mismatches(check.mismatches.len() as u64);
                    }
                    report.window_checks.push(check);
                }
                Err(error) => {
                    report.errors.push((organization.id, error.to_string()));
                }
            }
        }
        Ok(report)
    }

    async fn daily_section_events(
        client: &XtdbClient,
        tx_cursor: i64,
        section_txs: i64,
        cutoff: DateTime<Utc>,
    ) -> Result<(Option<i64>, u64, HashMap<String, HashSet<Uuid>>), ProjectorError> {
        let cursor_text = tx_cursor.to_string();
        let limit = section_txs.max(1);
        let sql = format!(
            "SELECT CAST(_id AS BIGINT) AS tx_id, CAST(system_time AS VARCHAR) AS system_time_text \
             FROM xt.txs WHERE _id > $1::BIGINT ORDER BY _id ASC LIMIT {limit}"
        );
        let tx_rows = client.query(&sql, &[&cursor_text]).await?;
        let mut section_end: Option<i64> = None;
        for row in tx_rows {
            let tx_id: i64 = row
                .try_get("tx_id")
                .map_err(|error| ProjectorError::Invalid(format!("reading tx_id: {error}")))?;
            let system_time_text: String = row.try_get("system_time_text").map_err(|error| {
                ProjectorError::Invalid(format!("reading system_time: {error}"))
            })?;
            let normalized = system_time_text
                .strip_suffix("[UTC]")
                .unwrap_or(&system_time_text);
            let parsed = DateTime::parse_from_rfc3339(normalized)
                .map(|value| value.with_timezone(&Utc))
                .or_else(|_| {
                    DateTime::parse_from_rfc3339(&normalized.replace(' ', "T"))
                        .map(|value| value.with_timezone(&Utc))
                })
                .map_err(|error| {
                    ProjectorError::Invalid(format!(
                        "invalid xt.txs system_time '{system_time_text}': {error}"
                    ))
                })?;
            if parsed >= cutoff {
                break;
            }
            section_end = Some(tx_id);
        }
        let Some(section_end) = section_end else {
            return Ok((None, 0, HashMap::new()));
        };
        let sql = format!(
            "SELECT CAST(d.entity_type AS VARCHAR) AS entity_type, \
             CAST(d.entity_id AS VARCHAR) AS entity_id \
             FROM domain_events FOR ALL SYSTEM_TIME FOR ALL VALID_TIME d \
             JOIN xt.txs t ON d._system_from = t.system_time \
             WHERE t.committed = true AND t._id > {tx_cursor}::BIGINT AND t._id <= {section_end}::BIGINT"
        );
        let rows = client.query(&sql, &[]).await?;
        let mut touched: HashMap<String, HashSet<Uuid>> = HashMap::new();
        let events = rows.len() as u64;
        for row in rows {
            let (entity_type, entity_id) = Self::parse_entity_event_row(&row)?;
            touched.entry(entity_type).or_default().insert(entity_id);
        }
        Ok((Some(section_end), events, touched))
    }

    async fn reconcile_organization_daily(
        &self,
        organization: &OrganizationRow,
        cutoff: DateTime<Utc>,
    ) -> Result<DailyReconcileReport, ProjectorError> {
        self.router.register_organization(
            organization.id,
            &organization.xtdb_cluster_id,
            &organization.xtdb_database_name,
        )?;
        let client = self.router.client_for(organization.id).await?;
        let pg_state = self.load_projection_state(organization.id).await?;
        let mut sections = 0_u64;
        let mut compared = 0_u64;
        let mut mismatches = Vec::new();
        loop {
            let cursor = {
                let cursors = self.daily_cursor.lock().await;
                cursors.get(&organization.id).copied().unwrap_or(-1)
            };
            let (section_end, events, touched) =
                Self::daily_section_events(&client, cursor, self.config.daily_section_txs, cutoff)
                    .await?;
            let Some(section_end) = section_end else {
                break;
            };
            sections = sections.saturating_add(1);
            if events > 0 {
                let outcome = Self::compare_touched_entities(&client, &pg_state, &touched).await?;
                compared = compared.saturating_add(outcome.compared);
                mismatches.extend(outcome.mismatches);
            }
            let mut cursors = self.daily_cursor.lock().await;
            cursors.insert(organization.id, section_end);
        }
        if !mismatches.is_empty() {
            self.metrics
                .add_reconciler_mismatches(mismatches.len() as u64);
        }
        Ok(DailyReconcileReport {
            organization_id: organization.id,
            sections,
            compared_entities: compared,
            mismatches,
        })
    }

    /// The daily pass walks historical transaction ranges older than the 24 h
    /// window section by section using a per-organization tx_id cursor.
    pub async fn run_daily_pass(&self) -> Result<DailyReconcilerReport, ProjectorError> {
        let cutoff = self.reconcile_cutoff().await?;
        let organizations = self.load_organizations().await?;
        let mut report = DailyReconcilerReport::default();
        for organization in organizations {
            match self
                .reconcile_organization_daily(&organization, cutoff)
                .await
            {
                Ok(organization_report) => report.organizations.push(organization_report),
                Err(error) => report.errors.push((organization.id, error.to_string())),
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entity_kind_maps_entity_types_and_tables_in_order() {
        let entity_types: Vec<&str> = EntityKind::ALL.iter().map(|kind| kind.as_str()).collect();
        assert_eq!(entity_types, vec!["project", "task", "run"]);
        let tables: Vec<&str> = EntityKind::ALL
            .iter()
            .map(|kind| kind.xtdb_table())
            .collect();
        assert_eq!(tables, vec!["projects", "tasks", "runs"]);
    }

    #[test]
    fn entity_kind_selects_matching_projection_ids() {
        let project_id = Uuid::from_u128(1);
        let task_id = Uuid::from_u128(2);
        let run_id = Uuid::from_u128(3);
        let pg_state = ProjectionOrganizationState {
            projects: HashSet::from([project_id]),
            tasks: HashSet::from([task_id]),
            runs: HashSet::from([run_id]),
        };
        assert_eq!(
            EntityKind::Project.pg_ids(&pg_state),
            &HashSet::from([project_id])
        );
        assert_eq!(
            EntityKind::Task.pg_ids(&pg_state),
            &HashSet::from([task_id])
        );
        assert_eq!(EntityKind::Run.pg_ids(&pg_state), &HashSet::from([run_id]));
    }
}
