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

/// Formats a string as an XTDB SQL single-quoted literal, doubling `'`.
pub fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Formats a UUID as an XTDB `UUID '...'` SQL literal.
pub fn uuid_literal(value: Uuid) -> String {
    format!("UUID '{value}'")
}

/// Formats an optional UUID as `NULL` or an XTDB UUID SQL literal.
pub fn optional_uuid_literal(value: Option<Uuid>) -> String {
    value
        .map(uuid_literal)
        .unwrap_or_else(|| "NULL".to_string())
}

/// Formats a UTC timestamp as an XTDB microsecond RFC 3339 string with `Z`.
pub fn format_xtdb_timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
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
        canonical_idempotency_record_id(
            organization_id,
            &self.principal_id,
            &self.method,
            &self.path,
            &self.idempotency_key,
        )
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
    canonical_idempotency_record_id(organization_id, principal_id, method, path, idempotency_key)
}

fn canonical_idempotency_record_id(
    organization_id: Uuid,
    principal_id: &str,
    method: &str,
    path: &str,
    idempotency_key: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(organization_id.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(principal_id.as_bytes());
    hasher.update(b":");
    hasher.update(method.as_bytes());
    hasher.update(b":");
    hasher.update(path.as_bytes());
    hasher.update(b":");
    hasher.update(idempotency_key.as_bytes());
    format!("sha256:{}", hex_encode(&hasher.finalize()))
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

struct IdempotencyWrite<'a> {
    record_id: &'a str,
    request: &'a IdempotencyRequest,
}

fn transaction_begin_sql(request_id: Uuid, event_batch_id: Uuid) -> String {
    format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: {}, event_batch_id: {} }}); ",
        sql_literal(&request_id.to_string()),
        sql_literal(&event_batch_id.to_string()),
    )
}

fn idempotency_assert_sql(record_id: &str) -> String {
    format!(
        "ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = {} AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; ",
        sql_literal(record_id)
    )
}

fn append_domain_sql(sql: &mut String, domain_sql: &str) {
    if !domain_sql.trim().is_empty() {
        sql.push_str(domain_sql);
        if !domain_sql.trim_end().ends_with(';') {
            sql.push_str("; ");
        } else {
            sql.push(' ');
        }
    }
}

fn domain_event_insert_sql(
    organization_id: Uuid,
    event: &DomainEventInput,
    event_id: Uuid,
    event_batch_id: Uuid,
) -> String {
    format!(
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
    )
}

fn audit_event_insert_sql(
    organization_id: Uuid,
    audit: &AuditEventInput,
    audit_id: Uuid,
) -> String {
    format!(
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
    )
}

fn idempotency_insert_sql(organization_id: Uuid, idempotency: &IdempotencyWrite<'_>) -> String {
    let expires_at = format_xtdb_timestamp(idempotency.request.expires_at);
    format!(
        "INSERT INTO idempotency_records RECORDS {{ _id: {}, organization_id: {}, principal_id: {}, method: {}, path: {}, request_hash: {}, result_entity_type: {}, result_entity_id: {}, response_status: {}::BIGINT, response_body: {}, expires_at: TIMESTAMP {} }}; ",
        sql_literal(idempotency.record_id),
        uuid_literal(organization_id),
        sql_literal(&idempotency.request.principal_id),
        sql_literal(&idempotency.request.method),
        sql_literal(&idempotency.request.path),
        sql_literal(&idempotency.request.request_hash),
        sql_literal(&idempotency.request.result_entity_type),
        uuid_literal(idempotency.request.result_entity_id),
        idempotency.request.response_status,
        sql_literal(&idempotency.request.response_body),
        sql_literal(&expires_at),
    )
}

fn build_transaction(
    organization_id: Uuid,
    domain_sql: &str,
    idempotency: Option<IdempotencyWrite<'_>>,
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
    let mut sql = transaction_begin_sql(request_id, event_batch_id);
    if let Some(idempotency) = idempotency.as_ref() {
        idempotency.request.validate()?;
        sql.push_str(&idempotency_assert_sql(idempotency.record_id));
    }
    append_domain_sql(&mut sql, domain_sql);
    for event in domain_events {
        validate_json("domain event payload", &event.payload)?;
        let event_id = Uuid::now_v7();
        sql.push_str(&domain_event_insert_sql(
            organization_id,
            event,
            event_id,
            event_batch_id,
        ));
    }
    for audit in audit_events {
        validate_json("audit metadata", &audit.metadata)?;
        let audit_id = Uuid::now_v7();
        sql.push_str(&audit_event_insert_sql(organization_id, audit, audit_id));
    }
    if let Some(idempotency) = idempotency.as_ref() {
        sql.push_str(&idempotency_insert_sql(organization_id, idempotency));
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
    IdempotencyKeyMismatch,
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
        Some(IdempotencyWrite {
            record_id: &record_id,
            request: &request.idempotency,
        }),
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
            let replay =
                lookup_mutation_replay(client, &record_id, &request.idempotency.request_hash)
                    .await?;
            match replay {
                Replay::Missing => Err(XtdbError::AssertConflict(xtdb_error_message(&error))),
                Replay::RequestHashMismatch => Ok(DomainMutationOutcome::IdempotencyKeyMismatch),
                Replay::Replayed {
                    status: response_status,
                    response_body,
                } => Ok(DomainMutationOutcome::Replayed {
                    response_status,
                    response_body,
                }),
            }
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

fn run_transition_domain_sql(request: &RunTransitionRequest, journal_id: &str) -> String {
    format!(
        "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = {} AND status = {} AND fencing_token = {}::BIGINT), 'run transition fencing mismatch'; \
         UPDATE runs SET status = {}, fencing_token = {}::BIGINT WHERE _id = {}; \
         INSERT INTO run_transitions RECORDS {{ _id: {}, organization_id: {}, run_id: {}, transition_id: {}, from_status: {}, to_status: {}, resulting_fencing_token: {}::BIGINT, response: {} }};",
        uuid_literal(request.run_id),
        sql_literal(&request.expected_from_status),
        request.worker_fencing_token,
        sql_literal(&request.to_status),
        request.resulting_fencing_token,
        uuid_literal(request.run_id),
        sql_literal(journal_id),
        uuid_literal(request.organization_id),
        uuid_literal(request.run_id),
        uuid_literal(request.transition_id),
        sql_literal(&request.expected_from_status),
        sql_literal(&request.to_status),
        request.resulting_fencing_token,
        sql_literal(&request.response),
    )
}

fn replay_outcome(existing: StoredTransition) -> RunTransitionOutcome {
    RunTransitionOutcome {
        replay: true,
        tx_id: None,
        from_status: existing.from_status,
        to_status: existing.to_status,
        resulting_fencing_token: existing.resulting_fencing_token,
        response: existing.response,
    }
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
        return Ok(replay_outcome(existing));
    }
    let body = run_transition_domain_sql(request, &journal_id);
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
                return Ok(replay_outcome(existing));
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredIdempotency {
    request_hash: String,
    response_status: i32,
    response_body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Replay {
    Missing,
    RequestHashMismatch,
    Replayed { status: i32, response_body: String },
}

const IDEMPOTENCY_LOOKUP_SQL: &str = "SELECT CAST(request_hash AS VARCHAR) AS request_hash, \
     CAST(response_status AS BIGINT) AS response_status, \
     CAST(response_body AS VARCHAR) AS response_body \
     FROM idempotency_records WHERE _id = $1::VARCHAR AND expires_at > CURRENT_TIMESTAMP";

fn classify_replay(stored: Option<StoredIdempotency>, expected_request_hash: &str) -> Replay {
    match stored {
        None => Replay::Missing,
        Some(stored) if stored.request_hash != expected_request_hash => Replay::RequestHashMismatch,
        Some(stored) => Replay::Replayed {
            status: stored.response_status,
            response_body: stored.response_body,
        },
    }
}

async fn query_idempotency_row(
    client: &XtdbClient,
    record_id: &str,
) -> Result<Option<Row>, XtdbError> {
    let rows = client.query(IDEMPOTENCY_LOOKUP_SQL, &[&record_id]).await?;
    Ok(rows.into_iter().next())
}

fn stored_idempotency_from_row(row: &Row) -> Result<StoredIdempotency, XtdbError> {
    Ok(StoredIdempotency {
        request_hash: first_string(row, "request_hash")?,
        response_status: row.try_get::<_, i64>("response_status")? as i32,
        response_body: first_string(row, "response_body")?,
    })
}

/// Decodes every selected field, matching the public lookup and idempotent
/// replay semantics where corrupt stored fields surface as errors.
async fn lookup_stored_idempotency(
    client: &XtdbClient,
    record_id: &str,
) -> Result<Option<StoredIdempotency>, XtdbError> {
    let Some(row) = query_idempotency_row(client, record_id).await? else {
        return Ok(None);
    };
    Ok(Some(stored_idempotency_from_row(&row)?))
}

/// Checks `request_hash` before decoding response fields so a mismatched
/// corrupt record still classifies as `IdempotencyKeyMismatch` for domain mutations.
async fn lookup_mutation_replay(
    client: &XtdbClient,
    record_id: &str,
    expected_request_hash: &str,
) -> Result<Replay, XtdbError> {
    let Some(row) = query_idempotency_row(client, record_id).await? else {
        return Ok(Replay::Missing);
    };
    let request_hash = first_string(&row, "request_hash")?;
    if request_hash != expected_request_hash {
        return Ok(Replay::RequestHashMismatch);
    }
    let response_status = row.try_get::<_, i64>("response_status")? as i32;
    let response_body = first_string(&row, "response_body")?;
    Ok(Replay::Replayed {
        status: response_status,
        response_body,
    })
}

async fn replay_idempotency(
    client: &XtdbClient,
    organization_id: Uuid,
    idempotency: &IdempotencyRequest,
) -> Result<Replay, XtdbError> {
    let record_id = idempotency.record_id(organization_id);
    let stored = lookup_stored_idempotency(client, &record_id).await?;
    Ok(classify_replay(stored, &idempotency.request_hash))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DagOperation {
    Add,
    Remove,
}

impl DagOperation {
    const fn event_type(self) -> &'static str {
        match self {
            Self::Add => "task.dependency_added",
            Self::Remove => "task.dependency_removed",
        }
    }

    const fn counts_conflicts(self) -> bool {
        matches!(self, Self::Add)
    }
}

struct DagRequest<'a> {
    organization_id: Uuid,
    actor_organization_member_id: Uuid,
    client_ip_hmac: &'a str,
    project_id: Uuid,
    task_id: Uuid,
    blocked_by_task_id: Uuid,
}

impl<'a> DagRequest<'a> {
    fn from_task_dependency(request: &'a TaskDependencyRequest) -> Self {
        Self {
            organization_id: request.organization_id,
            actor_organization_member_id: request.actor_organization_member_id,
            client_ip_hmac: &request.client_ip_hmac,
            project_id: request.project_id,
            task_id: request.task_id,
            blocked_by_task_id: request.blocked_by_task_id,
        }
    }

    fn from_removal(request: &'a TaskDependencyRemovalRequest) -> Self {
        Self {
            organization_id: request.organization_id,
            actor_organization_member_id: request.actor_organization_member_id,
            client_ip_hmac: &request.client_ip_hmac,
            project_id: request.project_id,
            task_id: request.task_id,
            blocked_by_task_id: request.blocked_by_task_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DagCasOutcome {
    Committed {
        tx_id: i64,
        resulting_version: i64,
        attempts: u32,
        conflicts: u32,
    },
    AlreadyExists {
        version: i64,
    },
    NotFound,
    Replayed {
        status: i32,
        response_body: String,
    },
    IdempotencyKeyMismatch,
}

fn dag_operation_domain_sql(
    operation: DagOperation,
    scope_id: &str,
    edge_id: &str,
    request: &DagRequest<'_>,
    version: i64,
) -> String {
    match operation {
        DagOperation::Add => format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             INSERT INTO task_dependencies RECORDS {{ _id: {}, organization_id: {}, project_id: {}, task_id: {}, blocked_by_task_id: {} }}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(scope_id),
            version,
            sql_literal(edge_id),
            uuid_literal(request.organization_id),
            uuid_literal(request.project_id),
            uuid_literal(request.task_id),
            uuid_literal(request.blocked_by_task_id),
            sql_literal(scope_id),
        ),
        DagOperation::Remove => format!(
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = {} AND version = {}::BIGINT), 'dag version conflict'; \
             ASSERT EXISTS (SELECT 1 FROM task_dependencies WHERE _id = {}), 'dependency not found'; \
             DELETE FROM task_dependencies WHERE _id = {}; \
             UPDATE dag_versions SET version = version + 1 WHERE _id = {};",
            sql_literal(scope_id),
            version,
            sql_literal(edge_id),
            sql_literal(edge_id),
            sql_literal(scope_id),
        ),
    }
}

fn dag_events(
    operation: DagOperation,
    request: &DagRequest<'_>,
    resulting_version: i64,
) -> (Vec<DomainEventInput>, Vec<AuditEventInput>) {
    let payload = serde_json::json!({
        "project_id": request.project_id.to_string(),
        "task_id": request.task_id.to_string(),
        "blocked_by_task_id": request.blocked_by_task_id.to_string(),
        "resulting_version": resulting_version,
    })
    .to_string();
    let metadata = serde_json::json!({
        "project_id": request.project_id.to_string(),
        "blocked_by_task_id": request.blocked_by_task_id.to_string(),
    })
    .to_string();
    let event_type = operation.event_type();
    let domain_events = vec![DomainEventInput::for_organization_member(
        "task",
        request.task_id,
        event_type,
        request.actor_organization_member_id,
        payload,
    )];
    let audit_events = vec![AuditEventInput::allow(
        request.actor_organization_member_id,
        event_type,
        "task",
        request.task_id,
        request.client_ip_hmac.to_string(),
        metadata,
    )];
    (domain_events, audit_events)
}

fn dag_retry_seed(request: &DagRequest<'_>) -> Uuid {
    Uuid::from_u128((request.task_id.as_u128()) ^ ((request.blocked_by_task_id.as_u128()) << 1))
}

async fn sleep_dag_backoff(request: &DagRequest<'_>, retry: u32) {
    tokio::time::sleep(dag_cas_backoff(dag_retry_seed(request), retry)).await;
}

fn dag_convergence_error(attempts: u32, error: &tokio_postgres::Error) -> XtdbError {
    XtdbError::AssertConflict(format!(
        "dag_versions CAS did not converge after {attempts} attempts: {}",
        xtdb_error_message(error)
    ))
}

fn dag_replay_outcome(replay: Replay) -> Option<DagCasOutcome> {
    match replay {
        Replay::Missing => None,
        Replay::RequestHashMismatch => Some(DagCasOutcome::IdempotencyKeyMismatch),
        Replay::Replayed {
            status,
            response_body,
        } => Some(DagCasOutcome::Replayed {
            status,
            response_body,
        }),
    }
}

async fn execute_dag_cas(
    client: &XtdbClient,
    operation: DagOperation,
    request: &DagRequest<'_>,
    idempotency: Option<&IdempotencyRequest>,
) -> Result<DagCasOutcome, XtdbError> {
    if let Some(idempotency) = idempotency
        && let Some(outcome) = dag_replay_outcome(
            replay_idempotency(client, request.organization_id, idempotency).await?,
        )
    {
        return Ok(outcome);
    }
    let scope_id = format!("project:{}", request.project_id);
    let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
    let new_edge = Edge {
        task_id: request.task_id,
        blocked_by_task_id: request.blocked_by_task_id,
    };
    let mut attempts = 0_u32;
    let mut conflicts = 0_u32;
    let mut retry = 0_u32;
    loop {
        let (version, edges) = read_dag_snapshot(client, &scope_id, request.project_id).await?;
        match operation {
            DagOperation::Add => {
                if edges.contains(&new_edge) {
                    return Ok(DagCasOutcome::AlreadyExists { version });
                }
                if has_reverse_path(&edges, request.task_id, request.blocked_by_task_id) {
                    return Err(XtdbError::DagCycle);
                }
            }
            DagOperation::Remove => {
                if !edges.contains(&new_edge) {
                    return Ok(DagCasOutcome::NotFound);
                }
            }
        }
        attempts = attempts.saturating_add(1);
        let resulting_version = version + 1;
        let domain_sql = dag_operation_domain_sql(operation, &scope_id, &edge_id, request, version);
        let (domain_events, audit_events) = dag_events(operation, request, resulting_version);
        let record_id = idempotency
            .map(|idempotency_request| idempotency_request.record_id(request.organization_id));
        let idempotency_write = match (idempotency, record_id.as_deref()) {
            (Some(idempotency_request), Some(record_id)) => Some(IdempotencyWrite {
                record_id,
                request: idempotency_request,
            }),
            _ => None,
        };
        let pieces = build_transaction(
            request.organization_id,
            &domain_sql,
            idempotency_write,
            &domain_events,
            &audit_events,
        )?;
        match client.batch_execute(&pieces.transaction_sql).await {
            Ok(()) => {
                let tx_id = lookup_tx_id(client, pieces.request_id).await?;
                return Ok(DagCasOutcome::Committed {
                    tx_id,
                    resulting_version,
                    attempts,
                    conflicts,
                });
            }
            Err(XtdbError::Postgres(error)) if is_assert_failed(&error) => {
                if let Some(idempotency_request) = idempotency
                    && let Some(outcome) = dag_replay_outcome(
                        replay_idempotency(client, request.organization_id, idempotency_request)
                            .await?,
                    )
                {
                    return Ok(outcome);
                }
                if operation.counts_conflicts() {
                    conflicts = conflicts.saturating_add(1);
                }
                if attempts >= MAX_DAG_CAS_ATTEMPTS {
                    return Err(dag_convergence_error(attempts, &error));
                }
                retry = retry.saturating_add(1);
                sleep_dag_backoff(request, retry).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Adds an acyclic task dependency using optimistic CAS on
/// `dag_versions.version` with jittered exponential retry/backoff. Each
/// committed attempt records mandatory `domain_events` and `audit_events`.
pub async fn add_task_dependency(
    client: &XtdbClient,
    request: &TaskDependencyRequest,
) -> Result<TaskDependencyOutcome, XtdbError> {
    let dag_request = DagRequest::from_task_dependency(request);
    match execute_dag_cas(client, DagOperation::Add, &dag_request, None).await? {
        DagCasOutcome::Committed {
            tx_id,
            resulting_version,
            attempts,
            conflicts,
        } => Ok(TaskDependencyOutcome::Committed {
            tx_id,
            resulting_version,
            attempts,
            conflicts,
        }),
        DagCasOutcome::AlreadyExists { version } => {
            Ok(TaskDependencyOutcome::AlreadyExists { version })
        }
        DagCasOutcome::NotFound
        | DagCasOutcome::Replayed { .. }
        | DagCasOutcome::IdempotencyKeyMismatch => {
            unreachable!("non-idempotent add returned an incompatible DAG CAS outcome")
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
    IdempotencyKeyMismatch,
}

/// Idempotent variant of `add_task_dependency`: the `idempotency_records`
/// row is written in the same XTDB transaction as the DAG edge and version
/// CAS. Replays return the stored response and a different request hash
/// returns `IdempotencyKeyMismatch`.
pub async fn add_task_dependency_idempotent(
    client: &XtdbClient,
    request: &TaskDependencyRequest,
    idempotency: &IdempotencyRequest,
) -> Result<IdempotentTaskDependencyOutcome, XtdbError> {
    let dag_request = DagRequest::from_task_dependency(request);
    match execute_dag_cas(client, DagOperation::Add, &dag_request, Some(idempotency)).await? {
        DagCasOutcome::Committed {
            tx_id,
            resulting_version,
            attempts,
            conflicts,
        } => Ok(IdempotentTaskDependencyOutcome::Committed {
            tx_id,
            resulting_version,
            attempts,
            conflicts,
        }),
        DagCasOutcome::AlreadyExists { version } => {
            Ok(IdempotentTaskDependencyOutcome::AlreadyExists { version })
        }
        DagCasOutcome::Replayed {
            status,
            response_body,
        } => Ok(IdempotentTaskDependencyOutcome::Replayed {
            status,
            response_body,
        }),
        DagCasOutcome::IdempotencyKeyMismatch => {
            Ok(IdempotentTaskDependencyOutcome::IdempotencyKeyMismatch)
        }
        DagCasOutcome::NotFound => {
            unreachable!("idempotent add returned an incompatible DAG CAS outcome")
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
    let dag_request = DagRequest::from_removal(request);
    match execute_dag_cas(client, DagOperation::Remove, &dag_request, None).await? {
        DagCasOutcome::Committed {
            tx_id,
            resulting_version,
            ..
        } => Ok(TaskDependencyRemovalOutcome::Removed {
            tx_id,
            resulting_version,
        }),
        DagCasOutcome::NotFound => Ok(TaskDependencyRemovalOutcome::NotFound),
        DagCasOutcome::AlreadyExists { .. }
        | DagCasOutcome::Replayed { .. }
        | DagCasOutcome::IdempotencyKeyMismatch => {
            unreachable!("non-idempotent removal returned an incompatible DAG CAS outcome")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentTaskDependencyRemovalOutcome {
    Removed { tx_id: i64, resulting_version: i64 },
    NotFound,
    Replayed { status: i32, response_body: String },
    IdempotencyKeyMismatch,
}

pub async fn remove_task_dependency_idempotent(
    client: &XtdbClient,
    request: &TaskDependencyRemovalRequest,
    idempotency: &IdempotencyRequest,
) -> Result<IdempotentTaskDependencyRemovalOutcome, XtdbError> {
    let dag_request = DagRequest::from_removal(request);
    match execute_dag_cas(
        client,
        DagOperation::Remove,
        &dag_request,
        Some(idempotency),
    )
    .await?
    {
        DagCasOutcome::Committed {
            tx_id,
            resulting_version,
            ..
        } => Ok(IdempotentTaskDependencyRemovalOutcome::Removed {
            tx_id,
            resulting_version,
        }),
        DagCasOutcome::NotFound => Ok(IdempotentTaskDependencyRemovalOutcome::NotFound),
        DagCasOutcome::Replayed {
            status,
            response_body,
        } => Ok(IdempotentTaskDependencyRemovalOutcome::Replayed {
            status,
            response_body,
        }),
        DagCasOutcome::IdempotencyKeyMismatch => {
            Ok(IdempotentTaskDependencyRemovalOutcome::IdempotencyKeyMismatch)
        }
        DagCasOutcome::AlreadyExists { .. } => {
            unreachable!("idempotent removal returned an incompatible DAG CAS outcome")
        }
    }
}

/// Reads an active idempotency record's stored response for a replay check.
pub async fn lookup_idempotency_record(
    client: &XtdbClient,
    record_id: &str,
) -> Result<Option<(String, i32, String)>, XtdbError> {
    let Some(stored) = lookup_stored_idempotency(client, record_id).await? else {
        return Ok(None);
    };
    Ok(Some((
        stored.request_hash,
        stored.response_status,
        stored.response_body,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json_value(value: &str) -> serde_json::Value {
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(value) else {
            panic!("test JSON must parse: {value}");
        };
        parsed
    }

    fn test_expiry() -> DateTime<Utc> {
        let Ok(expires_at) = DateTime::parse_from_rfc3339("2026-01-02T03:04:05.12Z") else {
            panic!("fixed test timestamp must parse");
        };
        expires_at.with_timezone(&Utc)
    }

    fn test_idempotency_request() -> IdempotencyRequest {
        IdempotencyRequest {
            principal_id: "member:xf17-principal".to_string(),
            method: "POST".to_string(),
            path: "/v1/tasks".to_string(),
            idempotency_key: "key-vector-1".to_string(),
            request_hash: "sha256:hash-one".to_string(),
            result_entity_type: "task".to_string(),
            result_entity_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0002),
            response_status: 201,
            response_body: "{\"ok\":true}".to_string(),
            expires_at: test_expiry(),
        }
    }

    fn test_dag_request() -> DagRequest<'static> {
        DagRequest {
            organization_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0020),
            actor_organization_member_id: Uuid::from_u128(
                0x0190_0000_0000_7000_8000_0000_0000_0021,
            ),
            client_ip_hmac: "hmac-sha256:test",
            project_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0022),
            task_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0023),
            blocked_by_task_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0024),
        }
    }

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

    #[test]
    fn canonical_idempotency_record_id_matches_fixed_vector_and_delegates() {
        let organization_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        let expected = "sha256:4af4342707ad2e693e6f13a3651ead7b5a1ad3a5826f997fe4b967bb76ee6100";
        let record_id = canonical_idempotency_record_id(
            organization_id,
            "member:xf17-principal",
            "POST",
            "/v1/tasks",
            "key-vector-1",
        );
        assert_eq!(record_id, expected);
        assert_eq!(
            idempotency_record_id(
                organization_id,
                "member:xf17-principal",
                "POST",
                "/v1/tasks",
                "key-vector-1",
            ),
            expected
        );
        assert_eq!(
            test_idempotency_request().record_id(organization_id),
            expected
        );
        let Some(hex) = record_id.strip_prefix("sha256:") else {
            panic!("record id must carry the sha256 prefix");
        };
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        );
    }

    #[test]
    fn transaction_helpers_preserve_metadata_and_assert_sql() {
        let request_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0010);
        let event_batch_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0011);
        assert_eq!(
            transaction_begin_sql(request_id, event_batch_id),
            "BEGIN READ WRITE WITH (METADATA = { xfeat_request_id: '01900000-0000-7000-8000-000000000010', event_batch_id: '01900000-0000-7000-8000-000000000011' }); "
        );
        assert_eq!(
            idempotency_assert_sql("sha256:record-id"),
            "ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records WHERE _id = 'sha256:record-id' AND expires_at > CURRENT_TIMESTAMP), 'idempotency conflict'; "
        );
    }

    #[test]
    fn append_domain_sql_preserves_semicolon_and_spacing_rules() {
        let mut without_semicolon = String::from("BEGIN; ");
        append_domain_sql(&mut without_semicolon, "UPDATE tasks SET status = 'ready'");
        assert_eq!(
            without_semicolon,
            "BEGIN; UPDATE tasks SET status = 'ready'; "
        );

        let mut with_semicolon = String::from("BEGIN; ");
        append_domain_sql(&mut with_semicolon, "UPDATE tasks SET status = 'ready';");
        assert_eq!(with_semicolon, "BEGIN; UPDATE tasks SET status = 'ready'; ");

        let mut with_blank_domain = String::from("BEGIN; ");
        append_domain_sql(&mut with_blank_domain, "   ");
        assert_eq!(with_blank_domain, "BEGIN; ");
    }

    #[test]
    fn idempotency_insert_sql_formats_micros_expiry_and_fields() {
        let organization_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        let request = test_idempotency_request();
        let sql = idempotency_insert_sql(
            organization_id,
            &IdempotencyWrite {
                record_id: "sha256:record-id",
                request: &request,
            },
        );
        assert_eq!(
            sql,
            "INSERT INTO idempotency_records RECORDS { _id: 'sha256:record-id', organization_id: UUID '01900000-0000-7000-8000-000000000001', principal_id: 'member:xf17-principal', method: 'POST', path: '/v1/tasks', request_hash: 'sha256:hash-one', result_entity_type: 'task', result_entity_id: UUID '01900000-0000-7000-8000-000000000002', response_status: 201::BIGINT, response_body: '{\"ok\":true}', expires_at: TIMESTAMP '2026-01-02T03:04:05.120000Z' }; "
        );
        assert!(!sql.contains("+00:00"));
    }

    #[test]
    fn build_transaction_orders_idempotency_domain_events_audit_and_commit() {
        let organization_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        let request = test_idempotency_request();
        let domain_event = DomainEventInput::for_organization_member(
            "task",
            Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0003),
            "task.created",
            Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0004),
            "{\"name\":\"one\"}",
        );
        let audit_event = AuditEventInput::allow(
            Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0004),
            "task.create",
            "task",
            Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0003),
            "hmac-sha256:test",
            "{\"source\":\"test\"}",
        );
        let Ok(pieces) = build_transaction(
            organization_id,
            "INSERT INTO tasks RECORDS { _id: UUID '01900000-0000-7000-8000-000000000003' }",
            Some(IdempotencyWrite {
                record_id: "sha256:record-id",
                request: &request,
            }),
            &[domain_event],
            &[audit_event],
        ) else {
            panic!("valid transaction pieces must build");
        };
        let sql = pieces.transaction_sql;
        let markers = [
            "BEGIN READ WRITE WITH (METADATA = { xfeat_request_id: ",
            "ASSERT NOT EXISTS (SELECT 1 FROM idempotency_records",
            "INSERT INTO tasks RECORDS",
            "INSERT INTO domain_events RECORDS",
            "INSERT INTO audit_events RECORDS",
            "INSERT INTO idempotency_records RECORDS",
            "COMMIT;",
        ];
        let mut previous = 0_usize;
        for marker in markers {
            let Some(position) = sql[previous..].find(marker) else {
                panic!("missing marker {marker} in transaction SQL: {sql}");
            };
            previous += position + marker.len();
        }
        assert!(sql.ends_with("COMMIT;"));
        assert_eq!(sql.matches("COMMIT;").count(), 1);
        assert!(sql.contains(
            "RECORDS { _id: UUID '01900000-0000-7000-8000-000000000003' }; INSERT INTO domain_events"
        ));
    }

    #[test]
    fn build_transaction_reports_domain_event_and_audit_validation_messages() {
        let organization_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        let actor_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0004);
        let entity_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0003);
        let invalid_event = DomainEventInput::for_organization_member(
            "task",
            entity_id,
            "task.created",
            actor_id,
            "not-json",
        );
        let valid_audit = AuditEventInput::allow(
            actor_id,
            "task.create",
            "task",
            entity_id,
            "hmac-sha256:test",
            "{}",
        );
        let Err(event_error) =
            build_transaction(organization_id, "", None, &[invalid_event], &[valid_audit])
        else {
            panic!("invalid domain event payload must fail validation");
        };
        assert!(matches!(
            event_error,
            XtdbError::Validation(message)
                if message.starts_with("domain event payload is not valid JSON:")
        ));

        let valid_event = DomainEventInput::for_organization_member(
            "task",
            entity_id,
            "task.created",
            actor_id,
            "{}",
        );
        let invalid_audit = AuditEventInput::allow(
            actor_id,
            "task.create",
            "task",
            entity_id,
            "hmac-sha256:test",
            "not-json",
        );
        let Err(audit_error) =
            build_transaction(organization_id, "", None, &[valid_event], &[invalid_audit])
        else {
            panic!("invalid audit metadata must fail validation");
        };
        assert!(matches!(
            audit_error,
            XtdbError::Validation(message)
                if message.starts_with("audit metadata is not valid JSON:")
        ));
    }

    #[test]
    fn classify_replay_distinguishes_missing_mismatch_and_replayed() {
        let expected_request_hash = "sha256:expected";
        assert_eq!(
            classify_replay(None, expected_request_hash),
            Replay::Missing
        );
        let mismatched = StoredIdempotency {
            request_hash: "sha256:different".to_string(),
            response_status: 201,
            response_body: "{\"stored\":true}".to_string(),
        };
        assert_eq!(
            classify_replay(Some(mismatched), expected_request_hash),
            Replay::RequestHashMismatch
        );
        let matching = StoredIdempotency {
            request_hash: expected_request_hash.to_string(),
            response_status: 202,
            response_body: "{\"replayed\":true}".to_string(),
        };
        assert_eq!(
            classify_replay(Some(matching), expected_request_hash),
            Replay::Replayed {
                status: 202,
                response_body: "{\"replayed\":true}".to_string(),
            }
        );
    }

    #[test]
    fn dag_replay_outcome_maps_missing_mismatch_and_replayed() {
        assert_eq!(dag_replay_outcome(Replay::Missing), None);
        assert_eq!(
            dag_replay_outcome(Replay::RequestHashMismatch),
            Some(DagCasOutcome::IdempotencyKeyMismatch)
        );
        let replayed = Replay::Replayed {
            status: 200,
            response_body: "{\"ok\":true}".to_string(),
        };
        assert_eq!(
            dag_replay_outcome(replayed),
            Some(DagCasOutcome::Replayed {
                status: 200,
                response_body: "{\"ok\":true}".to_string(),
            })
        );
    }

    #[test]
    fn run_transition_domain_sql_and_replay_outcome_are_exact() {
        let request = RunTransitionRequest {
            organization_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0030),
            actor_organization_member_id: Uuid::from_u128(
                0x0190_0000_0000_7000_8000_0000_0000_0031,
            ),
            client_ip_hmac: "hmac-sha256:test".to_string(),
            run_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0032),
            transition_id: Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0033),
            expected_from_status: "queued".to_string(),
            to_status: "running".to_string(),
            worker_fencing_token: 4,
            resulting_fencing_token: 5,
            response: "{\"ok\":true}".to_string(),
            domain_event_type: "run.started".to_string(),
            payload: "{\"step\":1}".to_string(),
            audit_action: "run.start".to_string(),
        };
        let journal_id = format!("{}:{}", request.run_id, request.transition_id);
        assert_eq!(
            journal_id,
            "01900000-0000-7000-8000-000000000032:01900000-0000-7000-8000-000000000033"
        );
        assert_eq!(
            run_transition_domain_sql(&request, &journal_id),
            "ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = UUID '01900000-0000-7000-8000-000000000032' AND status = 'queued' AND fencing_token = 4::BIGINT), 'run transition fencing mismatch'; UPDATE runs SET status = 'running', fencing_token = 5::BIGINT WHERE _id = UUID '01900000-0000-7000-8000-000000000032'; INSERT INTO run_transitions RECORDS { _id: '01900000-0000-7000-8000-000000000032:01900000-0000-7000-8000-000000000033', organization_id: UUID '01900000-0000-7000-8000-000000000030', run_id: UUID '01900000-0000-7000-8000-000000000032', transition_id: UUID '01900000-0000-7000-8000-000000000033', from_status: 'queued', to_status: 'running', resulting_fencing_token: 5::BIGINT, response: '{\"ok\":true}' };"
        );
        let outcome = replay_outcome(StoredTransition {
            from_status: "queued".to_string(),
            to_status: "running".to_string(),
            resulting_fencing_token: 5,
            response: "{\"ok\":true}".to_string(),
        });
        assert_eq!(
            outcome,
            RunTransitionOutcome {
                replay: true,
                tx_id: None,
                from_status: "queued".to_string(),
                to_status: "running".to_string(),
                resulting_fencing_token: 5,
                response: "{\"ok\":true}".to_string(),
            }
        );
    }

    #[test]
    fn dag_operation_builders_preserve_add_and_remove_sql_and_events() {
        let request = test_dag_request();
        let scope_id = format!("project:{}", request.project_id);
        let edge_id = format!("{}:{}", request.task_id, request.blocked_by_task_id);
        assert_eq!(scope_id, "project:01900000-0000-7000-8000-000000000022");
        assert_eq!(
            edge_id,
            "01900000-0000-7000-8000-000000000023:01900000-0000-7000-8000-000000000024"
        );
        assert_eq!(
            dag_operation_domain_sql(DagOperation::Add, &scope_id, &edge_id, &request, 7),
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = 'project:01900000-0000-7000-8000-000000000022' AND version = 7::BIGINT), 'dag version conflict'; INSERT INTO task_dependencies RECORDS { _id: '01900000-0000-7000-8000-000000000023:01900000-0000-7000-8000-000000000024', organization_id: UUID '01900000-0000-7000-8000-000000000020', project_id: UUID '01900000-0000-7000-8000-000000000022', task_id: UUID '01900000-0000-7000-8000-000000000023', blocked_by_task_id: UUID '01900000-0000-7000-8000-000000000024' }; UPDATE dag_versions SET version = version + 1 WHERE _id = 'project:01900000-0000-7000-8000-000000000022';"
        );
        assert_eq!(
            dag_operation_domain_sql(DagOperation::Remove, &scope_id, &edge_id, &request, 7),
            "ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = 'project:01900000-0000-7000-8000-000000000022' AND version = 7::BIGINT), 'dag version conflict'; ASSERT EXISTS (SELECT 1 FROM task_dependencies WHERE _id = '01900000-0000-7000-8000-000000000023:01900000-0000-7000-8000-000000000024'), 'dependency not found'; DELETE FROM task_dependencies WHERE _id = '01900000-0000-7000-8000-000000000023:01900000-0000-7000-8000-000000000024'; UPDATE dag_versions SET version = version + 1 WHERE _id = 'project:01900000-0000-7000-8000-000000000022';"
        );
        let project_id = request.project_id.to_string();
        let task_id = request.task_id.to_string();
        let blocked_by_task_id = request.blocked_by_task_id.to_string();
        for (operation, event_type) in [
            (DagOperation::Add, "task.dependency_added"),
            (DagOperation::Remove, "task.dependency_removed"),
        ] {
            let (domain_events, audit_events) = dag_events(operation, &request, 8);
            assert_eq!(domain_events.len(), 1);
            assert_eq!(audit_events.len(), 1);
            let domain_event = &domain_events[0];
            assert_eq!(domain_event.entity_type, "task");
            assert_eq!(domain_event.entity_id, request.task_id);
            assert_eq!(domain_event.event_type, event_type);
            assert_eq!(domain_event.actor_type, "organization_member");
            assert_eq!(
                domain_event.actor_id,
                Some(request.actor_organization_member_id)
            );
            let payload = parse_json_value(&domain_event.payload);
            assert_eq!(payload["project_id"].as_str(), Some(project_id.as_str()));
            assert_eq!(payload["task_id"].as_str(), Some(task_id.as_str()));
            assert_eq!(
                payload["blocked_by_task_id"].as_str(),
                Some(blocked_by_task_id.as_str())
            );
            assert_eq!(payload["resulting_version"].as_i64(), Some(8));
            let audit_event = &audit_events[0];
            assert_eq!(audit_event.actor_type, "organization_member");
            assert_eq!(
                audit_event.actor_id,
                Some(request.actor_organization_member_id)
            );
            assert_eq!(audit_event.action, event_type);
            assert_eq!(audit_event.resource_type, "task");
            assert_eq!(audit_event.resource_id, Some(request.task_id));
            assert_eq!(audit_event.decision, "allow");
            assert_eq!(audit_event.client_ip_hmac.as_str(), request.client_ip_hmac);
            let metadata = parse_json_value(&audit_event.metadata);
            assert_eq!(metadata["project_id"].as_str(), Some(project_id.as_str()));
            assert_eq!(
                metadata["blocked_by_task_id"].as_str(),
                Some(blocked_by_task_id.as_str())
            );
        }
        assert!(DagOperation::Add.counts_conflicts());
        assert!(!DagOperation::Remove.counts_conflicts());
        assert_eq!(
            dag_retry_seed(&request),
            Uuid::from_u128(0x02b0_0000_0000_9001_8000_0000_0000_006b)
        );
    }

    #[test]
    fn sql_literal_escapes_single_quotes() {
        assert_eq!(sql_literal("plain"), "'plain'");
        assert_eq!(sql_literal("it's"), "'it''s'");
        assert_eq!(sql_literal("a'b''c"), "'a''b''''c'");
    }

    #[test]
    fn uuid_literal_formats_uuid_keyword() {
        let value = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0002);
        assert_eq!(
            uuid_literal(value),
            "UUID '01900000-0000-7000-8000-000000000002'"
        );
    }

    #[test]
    fn optional_uuid_literal_formats_null_and_some() {
        assert_eq!(optional_uuid_literal(None), "NULL");
        let value = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0003);
        assert_eq!(
            optional_uuid_literal(Some(value)),
            "UUID '01900000-0000-7000-8000-000000000003'"
        );
    }

    #[test]
    fn format_xtdb_timestamp_pins_microseconds_and_utc_suffix() {
        assert_eq!(
            format_xtdb_timestamp(test_expiry()),
            "2026-01-02T03:04:05.120000Z"
        );
        let Ok(offset) = DateTime::parse_from_rfc3339("2026-01-02T05:04:05.123456+02:00") else {
            panic!("offset timestamp must parse");
        };
        assert_eq!(
            format_xtdb_timestamp(offset.with_timezone(&Utc)),
            "2026-01-02T03:04:05.123456Z"
        );
    }
}
