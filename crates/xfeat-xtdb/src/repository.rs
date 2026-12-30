//! Atomic XTDB domain operations.
//!
//! Every domain transaction written here carries the mandatory
//! `domain_events` and append-only `audit_events` records in the same XTDB
//! transaction as the entity mutation. `run_transitions` provides idempotent
//! transition replay (including retrying T1 after T2), `dag_versions` uses an
//! optimistic version CAS with bounded jittered retry, and
//! `idempotency_records` uses the transactional `ASSERT NOT EXISTS` pattern
//! with `request_hash` comparison (`409` on mismatch) and expiry overwrite.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use sha2::{Digest, Sha256};
use tokio_postgres::Row;
use uuid::Uuid;

use crate::client::{XtdbClient, XtdbError, is_assert_failed, xtdb_error_message};

pub const MAX_DAG_CAS_ATTEMPTS: u32 = 64;
const DAG_RETRY_BASE_MS: u64 = 25;
const DAG_RETRY_CAP_MS: u64 = 125;

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn uuid_literal(value: Uuid) -> String {
    format!("UUID '{value}'")
}

fn optional_uuid_literal(value: Option<Uuid>) -> String {
    value
        .map(uuid_literal)
        .unwrap_or_else(|| "NULL".to_string())
}

fn validate_json(field: &str, value: &str) -> Result<(), XtdbError> {
    serde_json::from_str::<serde_json::Value>(value)
        .map(|_| ())
        .map_err(|error| XtdbError::Validation(format!("{field} is not valid JSON: {error}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEventInput {
    pub entity_type: String,
    pub entity_id: Uuid,
    pub event_type: String,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub payload: String,
}

impl DomainEventInput {
    pub fn for_organization_member(
        entity_type: impl Into<String>,
        entity_id: Uuid,
        event_type: impl Into<String>,
        actor_organization_member_id: Uuid,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            entity_type: entity_type.into(),
            entity_id,
            event_type: event_type.into(),
            actor_type: "organization_member".to_string(),
            actor_id: Some(actor_organization_member_id),
            payload: payload.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventInput {
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub decision: String,
    pub client_ip_hmac: String,
    pub metadata: String,
}

impl AuditEventInput {
    pub fn allow(
        actor_organization_member_id: Uuid,
        action: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: Uuid,
        client_ip_hmac: impl Into<String>,
        metadata: impl Into<String>,
    ) -> Self {
        Self {
            actor_type: "organization_member".to_string(),
            actor_id: Some(actor_organization_member_id),
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id: Some(resource_id),
            decision: "allow".to_string(),
            client_ip_hmac: client_ip_hmac.into(),
            metadata: metadata.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRequest {
    pub principal_id: String,
    pub method: String,
    pub path: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub result_entity_type: String,
    pub result_entity_id: Uuid,
    pub response_status: i32,
    pub response_body: String,
    pub expires_at: DateTime<Utc>,
}

impl IdempotencyRequest {
    /// `_id = 'sha256:' || hex(sha256(organization_id || ':' || principal_id ||
    /// ':' || method || ':' || path || ':' || idempotency_key))`.
    pub fn record_id(&self, organization_id: Uuid) -> String {
        let mut hasher = Sha256::new();
        hasher.update(organization_id.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(self.principal_id.as_bytes());
        hasher.update(b":");
        hasher.update(self.method.as_bytes());
        hasher.update(b":");
        hasher.update(self.path.as_bytes());
        hasher.update(b":");
        hasher.update(self.idempotency_key.as_bytes());
        format!("sha256:{}", hex_encode(&hasher.finalize()))
    }

    fn validate(&self) -> Result<(), XtdbError> {
        if self.principal_id.is_empty()
            || self.method.is_empty()
            || self.path.is_empty()
            || self.idempotency_key.is_empty()
            || self.request_hash.is_empty()
        {
            return Err(XtdbError::Validation(
                "idempotency request fields must not be empty".to_string(),
            ));
        }
        validate_json("response_body", &self.response_body)
    }
}

/// Builds an idempotency record `_id` for the canonical tuple.
pub fn idempotency_record_id(
    organization_id: Uuid,
    principal_id: &str,
    method: &str,
    path: &str,
    idempotency_key: &str,
) -> String {
    let request = IdempotencyRequest {
        principal_id: principal_id.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        idempotency_key: idempotency_key.to_string(),
        request_hash: String::new(),
        result_entity_type: String::new(),
        result_entity_id: Uuid::nil(),
        response_status: 0,
        response_body: "{}".to_string(),
        expires_at: Utc::now(),
    };
    request.record_id(organization_id)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

struct TransactionPieces {
    request_id: Uuid,
    transaction_sql: String,
}

fn build_transaction(
    organization_id: Uuid,
    domain_sql: &str,
    idempotency: Option<(&str, &IdempotencyRequest)>,
    domain_events: &[DomainEventInput],
    audit_events: &[AuditEventInput],
) -> Result<TransactionPieces, XtdbError> {
    if domain_events.is_empty() {
        return Err(XtdbError::Validation(
            "a domain operation must record at least one domain_event".to_string(),
        ));
    }
    if audit_events.is_empty() {
        return Err(XtdbError::Validation(
            "a domain operation must record at least one audit_event".to_string(),
        ));
    }
    let request_id = Uuid::now_v7();
    let event_batch_id = Uuid::now_v7();
    let mut sql = format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: {}, event_batch_id: {} }}); ",
        sql_literal(&request_id.to_string()),
        sql_literal(&event_batch_id.to_string()),
    );
    if let Some((record_id, idempotency)) = idempotency {
        idempotency.validate()?;
        sql.push_str(&format!(
            "ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; ",
            sql_literal(record_id)
        ));
    }
    if !domain_sql.trim().is_empty() {
        sql.push_str(domain_sql);
        if !domain_sql.trim_end().ends_with(';') {
            sql.push_str("; ");
        } else {
            sql.push(' ');
        }
    }
    for event in domain_events {
        validate_json("domain event payload", &event.payload)?;
        let event_id = Uuid::now_v7();
        sql.push_str(&format!(
            "INSERT INTO domain_events RECORDS {{ _id: {}, organization_id: {}, entity_type: {}, entity_id: {}, event_type: {}, actor_type: {}, actor_id: {}, payload: {}, event_batch_id: {} }}; ",
            uuid_literal(event_id),
            uuid_literal(organization_id),
            sql_literal(&event.entity_type),
            uuid_literal(event.entity_id),
            sql_literal(&event.event_type),
            sql_literal(&event.actor_type),
            optional_uuid_literal(event.actor_id),
            sql_literal(&event.payload),
            uuid_literal(event_batch_id),
        ));
    }
    for audit in audit_events {
        validate_json("audit metadata", &audit.metadata)?;
        let audit_id = Uuid::now_v7();
        sql.push_str(&format!(
            "INSERT INTO audit_events RECORDS {{ _id: {}, organization_id: {}, actor_type: {}, actor_id: {}, action: {}, resource_type: {}, resource_id: {}, decision: {}, client_ip_hmac: {}, metadata: {} }}; ",
            uuid_literal(audit_id),
            uuid_literal(organization_id),
            sql_literal(&audit.actor_type),
            optional_uuid_literal(audit.actor_id),
            sql_literal(&audit.action),
            sql_literal(&audit.resource_type),
            optional_uuid_literal(audit.resource_id),
            sql_literal(&audit.decision),
            sql_literal(&audit.client_ip_hmac),
            sql_literal(&audit.metadata),
        ));
    }
    if let Some((record_id, idempotency)) = idempotency {
        let expires_at = idempotency
            .expires_at
            .to_rfc3339_opts(SecondsFormat::Micros, true);
        sql.push_str(&format!(
            "INSERT INTO idempotency_records RECORDS {{ _id: {}, organization_id: {}, principal_id: {}, method: {}, path: {}, request_hash: {}, result_entity_type: {}, result_entity_id: {}, response_status: {}::BIGINT, response_body: {}, expires_at: TIMESTAMP {} }}; ",
            sql_literal(record_id),
            uuid_literal(organization_id),
            sql_literal(&idempotency.principal_id),
            sql_literal(&idempotency.method),
            sql_literal(&idempotency.path),
            sql_literal(&idempotency.request_hash),
            sql_literal(&idempotency.result_entity_type),
            uuid_literal(idempotency.result_entity_id),
            idempotency.response_status,
            sql_literal(&idempotency.response_body),
            sql_literal(&expires_at),
        ));
    }
    sql.push_str("COMMIT;");
    Ok(TransactionPieces {
        request_id,
        transaction_sql: sql,
    })
}

async fn lookup_tx_id(client: &XtdbClient, request_id: Uuid) -> Result<i64, XtdbError> {
    let pattern = format!("%{request_id}%");
    let rows = client
        .query(
            "SELECT CAST(_id AS BIGINT) AS tx_id FROM xt.txs \
             WHERE CAST(user_metadata AS VARCHAR) LIKE $1::VARCHAR ORDER BY _id ASC LIMIT 1",
            &[&pattern],
        )
        .await?;
    let row = rows.first().ok_or_else(|| {
        XtdbError::Provisioning("correlated xt.txs row is missing after commit".to_string())
    })?;
    row.try_get::<_, i64>("tx_id").map_err(Into::into)
}

fn first_string(row: &Row, column: &str) -> Result<String, XtdbError> {
    row.try_get::<_, String>(column).map_err(Into::into)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainMutationRequest {
    pub organization_id: Uuid,
    /// Trusted internal SQL statements for the domain entity mutation(s).
    pub domain_sql: String,
    pub domain_events: Vec<DomainEventInput>,
    pub audit_events: Vec<AuditEventInput>,
    pub idempotency: IdempotencyRequest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainMutationOutcome {
    Committed {
        tx_id: i64,
        response_status: i32,
        response_body: String,
    },
    Replayed {
        response_status: i32,
        response_body: String,
    },
    Conflict409,
}

/// Atomic domain mutation with mandatory `domain_events`, append-only
/// `audit_events` and transactional `idempotency_records`.
pub async fn execute_domain_mutation(
    client: &XtdbClient,
    request: &DomainMutationRequest,
) -> Result<DomainMutationOutcome, XtdbError> {
    let record_id = request.idempotency.record_id(request.organization_id);
    let pieces = build_transaction(
        request.organization_id,
        &request.domain_sql,
        Some((&record_id, &request.idempotency)),
        &request.domain_events,
        &request.audit_events,
    )?;
    match client.batch_execute(&pieces.transaction_sql).await {
        Ok(()) => {
            let tx_id = lookup_tx_id(client, pieces.request_id).await?;
            Ok(DomainMutationOutcome::Committed {
                tx_id,
                response_status: request.idempotency.response_status,
                response_body: request.idempotency.response_body.clone(),
            })
        }
        Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
            let rows = client
                .query(
                    "SELECT CAST(request_hash AS VARCHAR) AS request_hash, \
                     CAST(response_status AS BIGINT) AS response_status, \
                     CAST(response_body AS VARCHAR) AS response_body \
                     FROM idempotency_records WHERE _id = $1::VARCHAR \
                     AND expires_at > CURRENT_TIMESTAMP",
                    &[&record_id],
                )
                .await?;
            let Some(row) = rows.first() else {
                return Err(XtdbError::AssertConflict(xtdb_error_message(&error)));
            };
            let request_hash = first_string(row, "request_hash")?;
            if request_hash != request.idempotency.request_hash {
                return Ok(DomainMutationOutcome::Conflict409);
            }
            let response_status = row.try_get::<_, i64>("response_status")? as i32;
            let response_body = first_string(row, "response_body")?;
            Ok(DomainMutationOutcome::Replayed {
                response_status,
                response_body,
            })
        }
        Err(error) => Err(error),
    }
}

/// Atomic domain operation without a transactional idempotency record.
/// Use this for callers that did not supply an `Idempotency-Key`; it still
/// records mandatory `domain_events` and append-only `audit_events` and
/// returns the committed `tx_id` (`X-Tx-Id`).
pub async fn execute_domain_operation(
    client: &XtdbClient,
    organization_id: Uuid,
    domain_sql: &str,
    domain_events: &[DomainEventInput],
    audit_events: &[AuditEventInput],
) -> Result<i64, XtdbError> {
    let pieces = build_transaction(
        organization_id,
        domain_sql,
        None,
        domain_events,
        audit_events,
    )?;
    match client.batch_execute(&pieces.transaction_sql).await {
        Ok(()) => lookup_tx_id(client, pieces.request_id).await,
        Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
            Err(XtdbError::AssertConflict(xtdb_error_message(&error)))
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunTransitionRequest {
    pub organization_id: Uuid,
    pub actor_organization_member_id: Uuid,
    pub client_ip_hmac: String,
    pub run_id: Uuid,
    pub transition_id: Uuid,
    pub expected_from_status: String,
    pub to_status: String,
    pub worker_fencing_token: i64,
    pub resulting_fencing_token: i64,
    pub response: String,
    pub domain_event_type: String,
    pub payload: String,
    pub audit_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunTransitionOutcome {
    pub replay: bool,
    pub tx_id: Option<i64>,
    pub from_status: String,
    pub to_status: String,
    pub resulting_fencing_token: i64,
    pub response: String,
}

/// Records a run transition idempotently by `run_transitions._id =
/// run_id || ':' || transition_id`, with `ASSERT` on both status and fencing
/// token and mandatory `domain_events` + `audit_events` in the same
/// transaction.
pub async fn record_run_transition(
    client: &XtdbClient,
    request: &RunTransitionRequest,
) -> Result<RunTransitionOutcome, XtdbError> {
    let journal_id = format!("{}:{}", request.run_id, request.transition_id);
    if let Some(existing) = lookup_run_transition(client, &journal_id).await? {
        return Ok(RunTransitionOutcome {
            replay: true,
            tx_id: None,
            from_status: existing.from_status,
            to_status: existing.to_status,
            resulting_fencing_token: existing.resulting_fencing_token,
            response: existing.response,
        });
    }
    let body = format!(
        "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = {} AND fencing_token = {}::BIGINT), 'run transition fencing mismatch'; \
         UPDATE runs SET status = {}, fencing_token = {}::BIGINT WHERE _id = {}; \
         INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: {}, to_status: {}, resulting_fencing_token: {}::BIGINT, response: {} }};",
        uuid_literal(request.run_id),
        sql_literal(&request.expected_from_status),
        request.worker_fencing_token,
        sql_literal(&request.to_status),
        request.resulting_fencing_token,
        uuid_literal(request.run_id),
        sql_literal(&journal_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.transition_id),
        sql_literal(&request.expected_from_status),
        sql_literal(&request.to_status),
        request.resulting_fencing_token,
        sql_literal(&request.response),
    );
    let domain_events = vec![DomainEventInput::for_organization_member(
        "run",
        request.run_id,
        request.domain_event_type.clone(),
        request.actor_organization_member_id,
        request.payload.clone(),
    )];
    let audit_events = vec![AuditEventInput::allow(
        request.actor_organization_member_id,
        request.audit_action.clone(),
        "run",
        request.run_id,
        request.client_ip_hmac.clone(),
        request.payload.clone(),
    )];
    let pieces = build_transaction(
        request.organization_id,
        &body,
        None,
        &domain_events,
        &audit_events,
    )?;
    match client.batch_execute(&pieces.transaction_sql).await {
        Ok(()) => {
            let tx_id = lookup_tx_id(client, pieces.request_id).await?;
            Ok(RunTransitionOutcome {
                replay: false,
                tx_id: Some(tx_id),
                from_status: request.expected_from_status.clone(),
                to_status: request.to_status.clone(),
                resulting_fencing_token: request.resulting_fencing_token,
                response: request.response.clone(),
            })
        }
        Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
            if let Some(existing) = lookup_run_transition(client, &journal_id).await? {
                return Ok(RunTransitionOutcome {
                    replay: true,
                    tx_id: None,
                    from_status: existing.from_status,
                    to_status: existing.to_status,
                    resulting_fencing_token: existing.resulting_fencing_token,
                    response: existing.response,
                });
            }
            Err(XtdbError::AssertConflict(xtdb_error_message(&error)))
        }
        Err(error) => Err(error),
    }
}

struct StoredTransition {
    from_status: String,
    to_status: String,
    resulting_fencing_token: i64,
    response: String,
}

async fn lookup_run_transition(
    client: &XtdbClient,
    journal_id: &str,
) -> Result<Option<StoredTransition>, XtdbError> {
    let rows = client
        .query(
            "SELECT CAST(from_status AS VARCHAR) AS from_status, \
             CAST(to_status AS VARCHAR) AS to_status, \
             CAST(resulting_fencing_token AS BIGINT) AS resulting_fencing_token, \
             CAST(response AS VARCHAR) AS response \
             FROM run_transitions WHERE _id = $1::VARCHAR",
            &[&journal_id],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(StoredTransition {
        from_status: first_string(row, "from_status")?,
        to_status: first_string(row, "to_status")?,
        resulting_fencing_token: row.try_get::<_, i64>("resulting_fencing_token")?,
        response: first_string(row, "response")?,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyRequest {
    pub organization_id: Uuid,
    pub actor_organization_member_id: Uuid,
    pub client_ip_hmac: String,
    pub project_id: Uuid,
    pub task_id: Uuid,
    pub blocked_by_task_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskDependencyOutcome {
    Committed {
        tx_id: i64,
        resulting_version: i64,
        attempts: u32,
        conflicts: u32,
    },
    AlreadyExists {
        version: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Edge {
    task_id: Uuid,
    blocked_by_task_id: Uuid,
}

fn has_reverse_path(edges: &[Edge], task_id: Uuid, blocked_by_task_id: Uuid) -> bool {
    let mut adjacency: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for edge in edges {
        adjacency
            .entry(edge.blocked_by_task_id)
            .or_default()
            .push(edge.task_id);
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([task_id]);
    while let Some(node) = queue.pop_front() {
        if node == blocked_by_task_id {
            return true;
        }
        if !visited.insert(node) {
            continue;
        }
        if let Some(next_nodes) = adjacency.get(&node) {
            queue.extend(next_nodes.iter().copied());
        }
    }
    false
}

async fn read_dag_snapshot(
    client: &XtdbClient,
    scope_id: &str,
    project_id: Uuid,
) -> Result<(i64, Vec<Edge>), XtdbError> {
    let sql = format!(
        "SELECT CAST(d.version AS VARCHAR) AS version, \
         CAST(e.blocked_by_task_id AS VARCHAR) AS blocked_by_task_id, \
         CAST(e.task_id AS VARCHAR) AS task_id \
         FROM (SELECT version FROM dag_versions WHERE _id = {}) d \
         LEFT JOIN task_dependencies e ON e.project_id = {}",
        sql_literal(scope_id),
        uuid_literal(project_id),
    );
    let rows = client.query(&sql, &[]).await?;
    let first = rows.first().ok_or_else(|| {
        XtdbError::NotFound(format!("dag_versions row '{scope_id}' does not exist"))
    })?;
    let version_text = first_string(first, "version")?;
    let version = version_text
        .parse::<i64>()
        .map_err(|error| XtdbError::Validation(format!("invalid dag version: {error}")))?;
    let mut edges = Vec::with_capacity(rows.len());
    for row in rows {
        let blocked_by: Option<String> = row.try_get("blocked_by_task_id")?;
        let task: Option<String> = row.try_get("task_id")?;
        if let (Some(blocked_by), Some(task)) = (blocked_by, task) {
            edges.push(Edge {
                task_id: Uuid::parse_str(&task).map_err(|error| {
                    XtdbError::Validation(format!("invalid task_id in DAG snapshot: {error}"))
                })?,
                blocked_by_task_id: Uuid::parse_str(&blocked_by).map_err(|error| {
                    XtdbError::Validation(format!(
                        "invalid blocked_by_task_id in DAG snapshot: {error}"
                    ))
                })?,
            });
        }
    }
    Ok((version, edges))
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    value
}

pub fn dag_cas_backoff(seed: Uuid, retry: u32) -> Duration {
    let cap_ms = DAG_RETRY_BASE_MS
        .saturating_mul(1_u64 << retry.min(5).saturating_sub(1))
        .min(DAG_RETRY_CAP_MS);
    let seed_bytes = seed.as_u128();
    let mut state = (seed_bytes as u64) ^ ((seed_bytes >> 64) as u64) ^ u64::from(retry + 1);
    if state == 0 {
        state = 0x9E37_79B9_7F4A_7C15;
    }
    let unit = (xorshift64(&mut state) >> 11) as f64 / (1_u64 << 53) as f64;
    let delay_ms = cap_ms as f64 * (0.5 + 0.5 * unit);
    Duration::from_secs_f64(delay_ms / 1000.0)
}

/// Adds an acyclic task dependency using optimistic CAS on
/// `dag_versions.version` with jittered exponential retry/backoff. Each
/// committed attempt records mandatory `domain_events` and `audit_events`.
pub async fn add_task_dependency(
    client: &XtdbClient,
    request: &TaskDependencyRequest,
) -> Result<TaskDependencyOutcome, XtdbError> {
    let scope_id = format!("project:{}", request.project_id);
    let new_edge = Edge {
        task_id: request.task_id,
        blocked_by_task_id: request.blocked_by_task_id,
    };
    let mut attempts = 0_u32;
    let mut conflicts = 0_u32;
    let mut retry = 0_u32;
    loop {
        let (version, edges) = read_dag_snapshot(client, &scope_id, request.project_id).await?;
        if edges.contains(&new_edge) {
            return Ok(TaskDependencyOutcome::AlreadyExists { version });
        }
        if has_reverse_path(&edges, request.task_id, request.blocked_by_task_id) {
            return Err(XtdbError::DagCycle);
        }
        attempts = attempts.saturating_add(1);
        let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             INSERT INTO task_dependencies RECORDS {{ _id: {}, organization_id: {}, project_id: {}, task_id: {}, blocked_by_task_id: {} }}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(&scope_id),
            version,
            sql_literal(&edge_id),
            uuid_literal(request.organization_id),
            uuid_literal(request.project_id),
            uuid_literal(request.task_id),
            uuid_literal(request.blocked_by_task_id),
            sql_literal(&scope_id),
        );
        let payload = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "task_id": request.task_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
            "resulting_version": version + 1,
        })
        .to_string();
        let metadata = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
        })
        .to_string();
        let domain_events = vec![DomainEventInput::for_organization_member(
            "task",
            request.task_id,
            "task.dependency_added",
            request.actor_organization_member_id,
            payload.clone(),
        )];
        let audit_events = vec![AuditEventInput::allow(
            request.actor_organization_member_id,
            "task.dependency_added",
            "task",
            request.task_id,
            request.client_ip_hmac.clone(),
            metadata,
        )];
        let pieces = build_transaction(
            request.organization_id,
            &domain_sql,
            None,
            &domain_events,
            &audit_events,
        )?;
        match client.batch_execute(&pieces.transaction_sql).await {
            Ok(()) => {
                let tx_id = lookup_tx_id(client, pieces.request_id).await?;
                return Ok(TaskDependencyOutcome::Committed {
                    tx_id,
                    resulting_version: version + 1,
                    attempts,
                    conflicts,
                });
            }
            Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
                conflicts = conflicts.saturating_add(1);
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(XtdbError::AssertConflict(format!(
                        "dag_versions CAS did not converge after {attempts} attempts: {}",
                        xtdb_error_message(&error)
                    )));
                }
                retry = retry.saturating_add(1);
                let seed = Uuid::from_u128(
                    (request.task_id.as_u128()) ^ ((request.blocked_by_task_id.as_u128()) << 1),
                );
                tokio::time::sleep(dag_cas_backoff(seed, retry)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentTaskDependencyOutcome {
    Committed {
        tx_id: i64,
        resulting_version: i64,
        attempts: u32,
        conflicts: u32,
    },
    AlreadyExists {
        version: i64,
    },
    Replayed {
        status: i32,
        response_body: String,
    },
    Conflict409,
}

async fn replay_idempotency(
    client: &XtdbClient,
    organization_id: Uuid,
    idempotency: &IdempotencyRequest,
) -> Result<Option<IdempotentTaskDependencyOutcome>, XtdbError> {
    let record_id = idempotency.record_id(organization_id);
    let Some((stored_hash, status, response_body)) =
        lookup_idempotency_record(client, &record_id).await?
    else {
        return Ok(None);
    };
    if stored_hash != idempotency.request_hash {
        return Ok(Some(IdempotentTaskDependencyOutcome::Conflict409));
    }
    Ok(Some(IdempotentTaskDependencyOutcome::Replayed {
        status,
        response_body,
    }))
}

/// Idempotent variant of `add_task_dependency`: the `idempotency_records`
/// row is written in the same XTDB transaction as the DAG edge and version
/// CAS. Replays return the stored response and a different request hash
/// returns `Conflict409`.
pub async fn add_task_dependency_idempotent(
    client: &XtdbClient,
    request: &TaskDependencyRequest,
    idempotency: &IdempotencyRequest,
) -> Result<IdempotentTaskDependencyOutcome, XtdbError> {
    if let Some(outcome) = replay_idempotency(client, request.organization_id, idempotency).await? {
        return Ok(outcome);
    }
    let scope_id = format!("project:{}", request.project_id);
    let new_edge = Edge {
        task_id: request.task_id,
        blocked_by_task_id: request.blocked_by_task_id,
    };
    let mut attempts = 0_u32;
    let mut conflicts = 0_u32;
    let mut retry = 0_u32;
    loop {
        let (version, edges) = read_dag_snapshot(client, &scope_id, request.project_id).await?;
        if edges.contains(&new_edge) {
            return Ok(IdempotentTaskDependencyOutcome::AlreadyExists { version });
        }
        if has_reverse_path(&edges, request.task_id, request.blocked_by_task_id) {
            return Err(XtdbError::DagCycle);
        }
        attempts = attempts.saturating_add(1);
        let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             INSERT INTO task_dependencies RECORDS {{ _id: {}, organization_id: {}, project_id: {}, task_id: {}, blocked_by_task_id: {} }}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(&scope_id),
            version,
            sql_literal(&edge_id),
            uuid_literal(request.organization_id),
            uuid_literal(request.project_id),
            uuid_literal(request.task_id),
            uuid_literal(request.blocked_by_task_id),
            sql_literal(&scope_id),
        );
        let payload = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "task_id": request.task_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
            "resulting_version": version + 1,
        })
        .to_string();
        let metadata = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
        })
        .to_string();
        let domain_events = vec![DomainEventInput::for_organization_member(
            "task",
            request.task_id,
            "task.dependency_added",
            request.actor_organization_member_id,
            payload,
        )];
        let audit_events = vec![AuditEventInput::allow(
            request.actor_organization_member_id,
            "task.dependency_added",
            "task",
            request.task_id,
            request.client_ip_hmac.clone(),
            metadata,
        )];
        let record_id = idempotency.record_id(request.organization_id);
        let pieces = build_transaction(
            request.organization_id,
            &domain_sql,
            Some((&record_id, idempotency)),
            &domain_events,
            &audit_events,
        )?;
        match client.batch_execute(&pieces.transaction_sql).await {
            Ok(()) => {
                let tx_id = lookup_tx_id(client, pieces.request_id).await?;
                return Ok(IdempotentTaskDependencyOutcome::Committed {
                    tx_id,
                    resulting_version: version + 1,
                    attempts,
                    conflicts,
                });
            }
            Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
                if let Some(outcome) =
                    replay_idempotency(client, request.organization_id, idempotency).await?
                {
                    return Ok(outcome);
                }
                conflicts = conflicts.saturating_add(1);
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(XtdbError::AssertConflict(format!(
                        "dag_versions CAS did not converge after {attempts} attempts: {}",
                        xtdb_error_message(&error)
                    )));
                }
                retry = retry.saturating_add(1);
                let seed = Uuid::from_u128(
                    (request.task_id.as_u128()) ^ ((request.blocked_by_task_id.as_u128()) << 1),
                );
                tokio::time::sleep(dag_cas_backoff(seed, retry)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyRemovalRequest {
    pub organization_id: Uuid,
    pub actor_organization_member_id: Uuid,
    pub client_ip_hmac: String,
    pub project_id: Uuid,
    pub task_id: Uuid,
    pub blocked_by_task_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskDependencyRemovalOutcome {
    Removed { tx_id: i64, resulting_version: i64 },
    NotFound,
}

/// Removes a task dependency with optimistic CAS on the project scope's
/// `dag_versions` row and records mandatory events in the same transaction.
pub async fn remove_task_dependency(
    client: &XtdbClient,
    request: &TaskDependencyRemovalRequest,
) -> Result<TaskDependencyRemovalOutcome, XtdbError> {
    let scope_id = format!("project:{}", request.project_id);
    let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
    let mut attempts = 0_u32;
    let mut retry = 0_u32;
    loop {
        let (version, edges) = read_dag_snapshot(client, &scope_id, request.project_id).await?;
        let edge = Edge {
            task_id: request.task_id,
            blocked_by_task_id: request.blocked_by_task_id,
        };
        if !edges.contains(&edge) {
            return Ok(TaskDependencyRemovalOutcome::NotFound);
        }
        attempts = attempts.saturating_add(1);
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             ASSERT EXISTS (SELECT 1 FROM task_dependencies WHERE _id = {}), 'dependency not found'; \
             DELETE FROM task_dependencies WHERE _id = {}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(&scope_id),
            version,
            sql_literal(&edge_id),
            sql_literal(&edge_id),
            sql_literal(&scope_id),
        );
        let payload = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "task_id": request.task_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
            "resulting_version": version + 1,
        })
        .to_string();
        let metadata = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
        })
        .to_string();
        let domain_events = vec![DomainEventInput::for_organization_member(
            "task",
            request.task_id,
            "task.dependency_removed",
            request.actor_organization_member_id,
            payload,
        )];
        let audit_events = vec![AuditEventInput::allow(
            request.actor_organization_member_id,
            "task.dependency_removed",
            "task",
            request.task_id,
            request.client_ip_hmac.clone(),
            metadata,
        )];
        let pieces = build_transaction(
            request.organization_id,
            &domain_sql,
            None,
            &domain_events,
            &audit_events,
        )?;
        match client.batch_execute(&pieces.transaction_sql).await {
            Ok(()) => {
                let tx_id = lookup_tx_id(client, pieces.request_id).await?;
                return Ok(TaskDependencyRemovalOutcome::Removed {
                    tx_id,
                    resulting_version: version + 1,
                });
            }
            Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(XtdbError::AssertConflict(format!(
                        "dag_versions CAS did not converge after {attempts} attempts: {}",
                        xtdb_error_message(&error)
                    )));
                }
                retry = retry.saturating_add(1);
                let seed = Uuid::from_u128(
                    (request.task_id.as_u128()) ^ ((request.blocked_by_task_id.as_u128()) << 1),
                );
                tokio::time::sleep(dag_cas_backoff(seed, retry)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentTaskDependencyRemovalOutcome {
    Removed { tx_id: i64, resulting_version: i64 },
    NotFound,
    Replayed { status: i32, response_body: String },
    Conflict409,
}

async fn removal_replay(
    client: &XtdbClient,
    organization_id: Uuid,
    idempotency: &IdempotencyRequest,
) -> Result<Option<IdempotentTaskDependencyRemovalOutcome>, XtdbError> {
    let record_id = idempotency.record_id(organization_id);
    let Some((stored_hash, status, response_body)) =
        lookup_idempotency_record(client, &record_id).await?
    else {
        return Ok(None);
    };
    if stored_hash != idempotency.request_hash {
        return Ok(Some(IdempotentTaskDependencyRemovalOutcome::Conflict409));
    }
    Ok(Some(IdempotentTaskDependencyRemovalOutcome::Replayed {
        status,
        response_body,
    }))
}

pub async fn remove_task_dependency_idempotent(
    client: &XtdbClient,
    request: &TaskDependencyRemovalRequest,
    idempotency: &IdempotencyRequest,
) -> Result<IdempotentTaskDependencyRemovalOutcome, XtdbError> {
    if let Some(outcome) = removal_replay(client, request.organization_id, idempotency).await? {
        return Ok(outcome);
    }
    let scope_id = format!("project:{}", request.project_id);
    let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
    let mut attempts = 0_u32;
    let mut retry = 0_u32;
    loop {
        let (version, edges) = read_dag_snapshot(client, &scope_id, request.project_id).await?;
        let edge = Edge {
            task_id: request.task_id,
            blocked_by_task_id: request.blocked_by_task_id,
        };
        if !edges.contains(&edge) {
            return Ok(IdempotentTaskDependencyRemovalOutcome::NotFound);
        }
        attempts = attempts.saturating_add(1);
        let domain_sql = format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             ASSERT EXISTS (SELECT 1 FROM task_dependencies WHERE _id = {}), 'dependency not found'; \
             DELETE FROM task_dependencies WHERE _id = {}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(&scope_id),
            version,
            sql_literal(&edge_id),
            sql_literal(&edge_id),
            sql_literal(&scope_id),
        );
        let payload = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "task_id": request.task_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
            "resulting_version": version + 1,
        })
        .to_string();
        let metadata = serde_json::json!({
            "project_id": request.project_id.to_string(),
            "blocked_by_task_id": request.blocked_by_task_id.to_string(),
        })
        .to_string();
        let domain_events = vec![DomainEventInput::for_organization_member(
            "task",
            request.task_id,
            "task.dependency_removed",
            request.actor_organization_member_id,
            payload,
        )];
        let audit_events = vec![AuditEventInput::allow(
            request.actor_organization_member_id,
            "task.dependency_removed",
            "task",
            request.task_id,
            request.client_ip_hmac.clone(),
            metadata,
        )];
        let record_id = idempotency.record_id(request.organization_id);
        let pieces = build_transaction(
            request.organization_id,
            &domain_sql,
            Some((&record_id, idempotency)),
            &domain_events,
            &audit_events,
        )?;
        match client.batch_execute(&pieces.transaction_sql).await {
            Ok(()) => {
                let tx_id = lookup_tx_id(client, pieces.request_id).await?;
                return Ok(IdempotentTaskDependencyRemovalOutcome::Removed {
                    tx_id,
                    resulting_version: version + 1,
                });
            }
            Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
                if let Some(outcome) =
                    removal_replay(client, request.organization_id, idempotency).await?
                {
                    return Ok(outcome);
                }
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(XtdbError::AssertConflict(format!(
                        "dag_versions CAS did not converge after {attempts} attempts: {}",
                        xtdb_error_message(&error)
                    )));
                }
                retry = retry.saturating_add(1);
                let seed = Uuid::from_u128(
                    (request.task_id.as_u128()) ^ ((request.blocked_by_task_id.as_u128()) << 1),
                );
                tokio::time::sleep(dag_cas_backoff(seed, retry)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Reads an active idempotency record's stored response for a replay check.
pub async fn lookup_idempotency_record(
    client: &XtdbClient,
    record_id: &str,
) -> Result<Option<(String, i32, String)>, XtdbError> {
    let rows = client
        .query(
            "SELECT CAST(request_hash AS VARCHAR) AS request_hash, \
             CAST(response_status AS BIGINT) AS response_status, \
             CAST(response_body AS VARCHAR) AS response_body \
             FROM idempotency_records WHERE _id = $1::VARCHAR AND expires_at > CURRENT_TIMESTAMP",
            &[&record_id],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some((
        first_string(row, "request_hash")?,
        row.try_get::<_, i64>("response_status")? as i32,
        first_string(row, "response_body")?,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_cas_backoff_stays_within_jittered_exponential_cap() {
        for retry in 1..=8_u32 {
            let cap_ms = 25_u64
                .saturating_mul(1_u64 << retry.min(5).saturating_sub(1))
                .min(125);
            let lower = cap_ms as f64 * 0.5 / 1000.0;
            let upper = cap_ms as f64 / 1000.0;
            for index in 1..=32_u128 {
                let delay = dag_cas_backoff(Uuid::from_u128(index), retry).as_secs_f64();
                assert!(
                    delay >= lower - 1e-9 && delay <= upper + 1e-9,
                    "retry {retry} delay {delay}s outside [{lower}s, {upper}s]"
                );
            }
        }
    }
}
