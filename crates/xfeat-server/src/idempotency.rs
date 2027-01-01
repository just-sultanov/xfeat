//! `Idempotency-Key` primitives for the three documented iteration domains:
//!
//! - PG tenant mutations: `idempotency_keys` in the same `TenantTx` as the
//!   mutation, keyed by `(organization_id, principal_id, method, path, key)`;
//! - bootstrap PG operations without an organization: global
//!   `bootstrap_idempotency_keys`;
//! - XTDB domain mutations: `idempotency_records` inside the same XTDB
//!   transaction via `xfeat_xtdb::execute_domain_mutation`.
//!
//! A different `request_hash` for an active key is always `409 Conflict`; a
//! matching retry returns the stored status/body without re-executing the
//! mutation. Keys are bound to `principal_id` (`user:<uuid>`), so another user
//! reusing the same `Idempotency-Key` value gets an independent record.

use std::time::Duration;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::TenantTx;
use xfeat_proto::IDEMPOTENCY_KEY_HEADER;
use xfeat_xtdb::{
    AuditEventInput, DomainEventInput, DomainMutationOutcome, IdempotencyRequest, XtdbClient,
    XtdbError, execute_domain_mutation,
};

use crate::auth::AuthError;
use crate::auth::crypto::sha256_hex;

pub const DEFAULT_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
pub const MAX_IDEMPOTENCY_KEY_LENGTH: usize = 255;

#[derive(Clone, Debug, PartialEq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub enum IdempotentOutcome {
    Executed(HttpReply),
    Replayed(HttpReply),
}

impl IdempotentOutcome {
    pub fn reply(&self) -> &HttpReply {
        match self {
            Self::Executed(reply) | Self::Replayed(reply) => reply,
        }
    }

    pub fn into_reply(self) -> HttpReply {
        match self {
            Self::Executed(reply) | Self::Replayed(reply) => reply,
        }
    }

    pub fn replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }
}

pub fn request_hash(body: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(body))
}

pub fn validate_idempotency_key(key: &str) -> Result<(), AuthError> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LENGTH || key.chars().any(char::is_control)
    {
        return Err(AuthError::validation(format!(
            "Idempotency-Key must be 1..={MAX_IDEMPOTENCY_KEY_LENGTH} characters without control characters"
        )));
    }
    Ok(())
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, AuthError> {
    let Some(value) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::validation("Idempotency-Key header is not valid ASCII"))?;
    Ok(Some(value.to_string()))
}

fn expiry(ttl: Duration) -> Result<DateTime<Utc>, AuthError> {
    let duration = chrono::Duration::from_std(ttl)
        .map_err(|error| AuthError::validation(format!("invalid idempotency TTL: {error}")))?;
    Ok(Utc::now() + duration)
}

fn http_status_from_i32(status: i32) -> u16 {
    u16::try_from(status).unwrap_or(500)
}

fn prepare_pg_claim(
    idempotency_key: Option<&str>,
    request_body: &[u8],
    ttl: Duration,
) -> Result<Option<(String, DateTime<Utc>)>, AuthError> {
    let hash = request_hash(request_body);
    prepare_pg_claim_with_hash(idempotency_key, &hash, ttl)
}

fn prepare_pg_claim_with_hash(
    idempotency_key: Option<&str>,
    computed_hash: &str,
    ttl: Duration,
) -> Result<Option<(String, DateTime<Utc>)>, AuthError> {
    let Some(key) = idempotency_key else {
        return Ok(None);
    };
    validate_idempotency_key(key)?;
    let expires_at = expiry(ttl)?;
    Ok(Some((computed_hash.to_string(), expires_at)))
}

#[derive(Clone, Copy, Debug)]
enum PgReplayScope {
    Tenant,
    Bootstrap,
}

impl PgReplayScope {
    fn missing_record_message(self) -> &'static str {
        match self {
            Self::Tenant => "idempotency conflict resolved without a stored record",
            Self::Bootstrap => "bootstrap idempotency conflict resolved without a stored record",
        }
    }

    fn incomplete_response_message(self) -> &'static str {
        match self {
            Self::Tenant => "stored idempotency record has no completed response",
            Self::Bootstrap => "stored bootstrap idempotency record has no completed response",
        }
    }
}

fn resolve_replay(
    scope: PgReplayScope,
    existing: Option<(String, Option<i32>, Option<Value>)>,
    expected_hash: &str,
) -> Result<HttpReply, AuthError> {
    let Some((stored_hash, response_status, response_body)) = existing else {
        return Err(AuthError::internal(scope.missing_record_message()));
    };
    if stored_hash != expected_hash {
        return Err(AuthError::conflict(
            "IDEMPOTENCY_KEY_MISMATCH",
            "Idempotency-Key was reused with a different request body",
        ));
    }
    let (Some(status), Some(body)) = (response_status, response_body) else {
        return Err(AuthError::internal(scope.incomplete_response_message()));
    };
    let status = http_status_from_i32(status);
    Ok(HttpReply { status, body })
}

#[derive(Clone, Debug)]
pub struct PendingTenantIdempotency {
    pub organization_id: OrganizationId,
    pub principal_id: String,
    pub method: String,
    pub path: String,
    pub idempotency_key: String,
}

#[derive(Clone, Debug)]
pub enum TenantIdempotencyStart {
    Execute(Option<PendingTenantIdempotency>),
    Replayed(HttpReply),
}

/// Claims or verifies the `Idempotency-Key` record inside an already-open
/// signed `TenantTx`. On `Execute` the caller must finish with
/// `finish_tenant_pg_idempotency` and commit the same transaction; on
/// `Replayed` the transaction has only performed reads and can be rolled back.
#[expect(
    clippy::too_many_arguments,
    reason = "public tenant idempotency boundary mirrors the documented request identity tuple"
)]
pub async fn begin_tenant_pg_idempotency(
    tx: &mut TenantTx,
    organization_id: OrganizationId,
    user_id: UserId,
    method: &str,
    path: &str,
    idempotency_key: Option<&str>,
    request_body: &[u8],
    ttl: Duration,
) -> Result<TenantIdempotencyStart, AuthError> {
    let computed_hash = request_hash(request_body);
    begin_tenant_pg_idempotency_internal(
        tx,
        organization_id,
        user_id,
        method,
        path,
        idempotency_key,
        &computed_hash,
        ttl,
    )
    .await
}

/// Claims or verifies the `Idempotency-Key` record using a caller-supplied
/// keyed request hash (for example an HMAC that does not expose low-entropy
/// request bodies to offline verification).
#[expect(
    clippy::too_many_arguments,
    reason = "tenant idempotency boundary mirrors the documented request identity tuple"
)]
pub async fn begin_tenant_pg_idempotency_with_request_hash(
    tx: &mut TenantTx,
    organization_id: OrganizationId,
    user_id: UserId,
    method: &str,
    path: &str,
    idempotency_key: Option<&str>,
    request_hash: &str,
    ttl: Duration,
) -> Result<TenantIdempotencyStart, AuthError> {
    begin_tenant_pg_idempotency_internal(
        tx,
        organization_id,
        user_id,
        method,
        path,
        idempotency_key,
        request_hash,
        ttl,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared tenant idempotency implementation for plain and keyed request hashes"
)]
async fn begin_tenant_pg_idempotency_internal(
    tx: &mut TenantTx,
    organization_id: OrganizationId,
    user_id: UserId,
    method: &str,
    path: &str,
    idempotency_key: Option<&str>,
    computed_hash: &str,
    ttl: Duration,
) -> Result<TenantIdempotencyStart, AuthError> {
    let principal_id = format!("user:{}", user_id.as_uuid());
    let prepared = prepare_pg_claim_with_hash(idempotency_key, computed_hash, ttl)?;
    let (Some(key), Some((hash, expires_at))) = (idempotency_key, prepared) else {
        return Ok(TenantIdempotencyStart::Execute(None));
    };
    let claimed: Option<String> = sqlx::query_scalar(
        "INSERT INTO idempotency_keys \
         (organization_id, principal_id, method, path, idempotency_key, request_hash, expires_at) \
         VALUES ($1::UUID, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (organization_id, principal_id, method, path, idempotency_key) \
         DO UPDATE SET request_hash = EXCLUDED.request_hash, \
                       response_status = NULL, response_body = NULL, \
                       expires_at = EXCLUDED.expires_at, created_at = now() \
         WHERE idempotency_keys.expires_at <= now() \
         RETURNING request_hash",
    )
    .bind(organization_id.as_uuid())
    .bind(&principal_id)
    .bind(method)
    .bind(path)
    .bind(key)
    .bind(&hash)
    .bind(expires_at)
    .fetch_optional(tx.connection())
    .await?;
    if claimed.is_some() {
        return Ok(TenantIdempotencyStart::Execute(Some(
            PendingTenantIdempotency {
                organization_id,
                principal_id,
                method: method.to_string(),
                path: path.to_string(),
                idempotency_key: key.to_string(),
            },
        )));
    }
    let existing: Option<(String, Option<i32>, Option<Value>)> = sqlx::query_as(
        "SELECT request_hash, response_status, response_body FROM idempotency_keys \
         WHERE organization_id = $1::UUID AND principal_id = $2 AND method = $3 \
           AND path = $4 AND idempotency_key = $5",
    )
    .bind(organization_id.as_uuid())
    .bind(&principal_id)
    .bind(method)
    .bind(path)
    .bind(key)
    .fetch_optional(tx.connection())
    .await?;
    let reply = resolve_replay(PgReplayScope::Tenant, existing, &hash)?;
    Ok(TenantIdempotencyStart::Replayed(reply))
}

pub async fn finish_tenant_pg_idempotency(
    tx: &mut TenantTx,
    pending: &Option<PendingTenantIdempotency>,
    reply: &HttpReply,
) -> Result<(), AuthError> {
    let Some(pending) = pending else {
        return Ok(());
    };
    let status = i32::from(reply.status);
    sqlx::query(
        "UPDATE idempotency_keys \
         SET response_status = $6, response_body = $7 \
         WHERE organization_id = $1::UUID AND principal_id = $2 AND method = $3 \
           AND path = $4 AND idempotency_key = $5",
    )
    .bind(pending.organization_id.as_uuid())
    .bind(&pending.principal_id)
    .bind(&pending.method)
    .bind(&pending.path)
    .bind(&pending.idempotency_key)
    .bind(status)
    .bind(&reply.body)
    .execute(tx.connection())
    .await?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct PendingBootstrapIdempotency {
    pub principal_id: String,
    pub method: String,
    pub path: String,
    pub idempotency_key: String,
}

#[derive(Clone, Debug)]
pub enum BootstrapIdempotencyStart {
    Execute(Option<PendingBootstrapIdempotency>),
    Replayed(HttpReply),
}

/// Claims or verifies a global `bootstrap_idempotency_keys` record inside a
/// PG transaction opened with the API pool (no tenant context exists yet).
pub async fn begin_bootstrap_pg_idempotency(
    connection: &mut PgConnection,
    principal_id: &str,
    method: &str,
    path: &str,
    idempotency_key: Option<&str>,
    request_body: &[u8],
    ttl: Duration,
) -> Result<BootstrapIdempotencyStart, AuthError> {
    let prepared = prepare_pg_claim(idempotency_key, request_body, ttl)?;
    let (Some(key), Some((hash, expires_at))) = (idempotency_key, prepared) else {
        return Ok(BootstrapIdempotencyStart::Execute(None));
    };
    let claimed: Option<String> = sqlx::query_scalar(
        "INSERT INTO bootstrap_idempotency_keys \
         (principal_id, method, path, idempotency_key, request_hash, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (principal_id, method, path, idempotency_key) \
         DO UPDATE SET request_hash = EXCLUDED.request_hash, \
                       response_status = NULL, response_body = NULL, \
                       expires_at = EXCLUDED.expires_at, created_at = now() \
         WHERE bootstrap_idempotency_keys.expires_at <= now() \
         RETURNING request_hash",
    )
    .bind(principal_id)
    .bind(method)
    .bind(path)
    .bind(key)
    .bind(&hash)
    .bind(expires_at)
    .fetch_optional(&mut *connection)
    .await?;
    if claimed.is_some() {
        return Ok(BootstrapIdempotencyStart::Execute(Some(
            PendingBootstrapIdempotency {
                principal_id: principal_id.to_string(),
                method: method.to_string(),
                path: path.to_string(),
                idempotency_key: key.to_string(),
            },
        )));
    }
    let existing: Option<(String, Option<i32>, Option<Value>)> = sqlx::query_as(
        "SELECT request_hash, response_status, response_body FROM bootstrap_idempotency_keys \
         WHERE principal_id = $1 AND method = $2 AND path = $3 AND idempotency_key = $4",
    )
    .bind(principal_id)
    .bind(method)
    .bind(path)
    .bind(key)
    .fetch_optional(&mut *connection)
    .await?;
    let reply = resolve_replay(PgReplayScope::Bootstrap, existing, &hash)?;
    Ok(BootstrapIdempotencyStart::Replayed(reply))
}

pub async fn finish_bootstrap_pg_idempotency(
    connection: &mut PgConnection,
    pending: &Option<PendingBootstrapIdempotency>,
    reply: &HttpReply,
) -> Result<(), AuthError> {
    let Some(pending) = pending else {
        return Ok(());
    };
    let status = i32::from(reply.status);
    sqlx::query(
        "UPDATE bootstrap_idempotency_keys \
         SET response_status = $5, response_body = $6 \
         WHERE principal_id = $1 AND method = $2 AND path = $3 AND idempotency_key = $4",
    )
    .bind(&pending.principal_id)
    .bind(&pending.method)
    .bind(&pending.path)
    .bind(&pending.idempotency_key)
    .bind(status)
    .bind(&reply.body)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotentDomainOutcome {
    Committed {
        tx_id: i64,
        status: u16,
        response_body: String,
    },
    Replayed {
        status: u16,
        response_body: String,
    },
    IdempotencyKeyMismatch,
}

impl IdempotentDomainOutcome {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Committed { status, .. } | Self::Replayed { status, .. } => *status,
            Self::IdempotencyKeyMismatch => 409,
        }
    }

    pub fn tx_id(&self) -> Option<i64> {
        match self {
            Self::Committed { tx_id, .. } => Some(*tx_id),
            Self::Replayed { .. } | Self::IdempotencyKeyMismatch => None,
        }
    }

    pub fn is_replay(&self) -> bool {
        matches!(self, Self::Replayed { .. })
    }
}

/// Builds the transactional XTDB `idempotency_records` input from the raw
/// request body. `principal_id` must be bound to the authenticated subject.
#[expect(
    clippy::too_many_arguments,
    reason = "public domain idempotency record builder mirrors the transactional record fields"
)]
pub fn build_domain_idempotency_request(
    principal_id: impl Into<String>,
    method: impl Into<String>,
    path: impl Into<String>,
    idempotency_key: impl Into<String>,
    request_body: &[u8],
    result_entity_type: impl Into<String>,
    result_entity_id: Uuid,
    response_status: u16,
    response_body: impl Into<String>,
    expires_at: DateTime<Utc>,
) -> IdempotencyRequest {
    IdempotencyRequest {
        principal_id: principal_id.into(),
        method: method.into(),
        path: path.into(),
        idempotency_key: idempotency_key.into(),
        request_hash: request_hash(request_body),
        result_entity_type: result_entity_type.into(),
        result_entity_id,
        response_status: i32::from(response_status),
        response_body: response_body.into(),
        expires_at,
    }
}

/// Executes an XTDB domain mutation with `ASSERT NOT EXISTS` on
/// `idempotency_records` in the same transaction, returning `409` on a
/// different `request_hash` and the fresh `tx_id` (`X-Tx-Id`) on commit.
pub async fn execute_domain_idempotent(
    client: &XtdbClient,
    organization_id: Uuid,
    request: &IdempotencyRequest,
    domain_sql: &str,
    domain_events: &[DomainEventInput],
    audit_events: &[AuditEventInput],
) -> Result<IdempotentDomainOutcome, XtdbError> {
    let mutation = xfeat_xtdb::DomainMutationRequest {
        organization_id,
        domain_sql: domain_sql.to_string(),
        domain_events: domain_events.to_vec(),
        audit_events: audit_events.to_vec(),
        idempotency: request.clone(),
    };
    match execute_domain_mutation(client, &mutation).await? {
        DomainMutationOutcome::Committed {
            tx_id,
            response_status,
            response_body,
        } => Ok(IdempotentDomainOutcome::Committed {
            tx_id,
            status: http_status_from_i32(response_status),
            response_body,
        }),
        DomainMutationOutcome::Replayed {
            response_status,
            response_body,
        } => Ok(IdempotentDomainOutcome::Replayed {
            status: http_status_from_i32(response_status),
            response_body,
        }),
        DomainMutationOutcome::IdempotencyKeyMismatch => {
            Ok(IdempotentDomainOutcome::IdempotencyKeyMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn idempotency_key_returns_none_when_header_missing() {
        let headers = HeaderMap::new();
        assert_eq!(idempotency_key(&headers), Ok(None));
    }

    #[test]
    fn idempotency_key_returns_exact_header_value() {
        let mut headers = HeaderMap::new();
        let Ok(value) = HeaderValue::from_str("Key-1 ") else {
            panic!("header value should be constructible");
        };
        headers.insert(IDEMPOTENCY_KEY_HEADER, value);
        assert_eq!(idempotency_key(&headers), Ok(Some("Key-1 ".to_string())));
    }

    #[test]
    fn idempotency_key_rejects_non_ascii_header_value() {
        let mut headers = HeaderMap::new();
        let Ok(value) = HeaderValue::from_bytes(b"key-\xff") else {
            panic!("non-ASCII header value should be constructible");
        };
        headers.insert(IDEMPOTENCY_KEY_HEADER, value);
        let error = match idempotency_key(&headers) {
            Ok(_) => panic!("non-ASCII header must fail"),
            Err(error) => error,
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(error.message(), "Idempotency-Key header is not valid ASCII");
    }

    #[test]
    fn domain_request_binds_principal_and_request_hash() {
        let organization_id = Uuid::nil();
        let agent_id = Uuid::nil();
        let expires_at = Utc::now() + chrono::Duration::seconds(60);
        let request = build_domain_idempotency_request(
            "user:01900000-0000-7000-8000-000000000001",
            "POST",
            "/v1/tasks",
            "key-1",
            br#"{"title":"x"}"#,
            "task",
            agent_id,
            201,
            r#"{"id":"01900000-0000-7000-8000-000000000001"}"#,
            expires_at,
        );
        assert_eq!(request.request_hash, request_hash(br#"{"title":"x"}"#));
        assert!(request.record_id(organization_id).starts_with("sha256:"));
        assert!(validate_idempotency_key(&request.idempotency_key).is_ok());
    }

    #[test]
    fn request_hash_is_prefixed_sha256() {
        let hash = request_hash(br#"{"a":1}"#);
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), 7 + 64);
        assert_ne!(hash, request_hash(br#"{"a":2}"#));
    }

    #[test]
    fn idempotency_key_limits_are_explicit() {
        assert!(validate_idempotency_key("key-1").is_ok());
        assert!(validate_idempotency_key("").is_err());
        assert!(validate_idempotency_key(&"a".repeat(MAX_IDEMPOTENCY_KEY_LENGTH)).is_ok());
        assert!(validate_idempotency_key(&"a".repeat(MAX_IDEMPOTENCY_KEY_LENGTH + 1)).is_err());
        assert!(validate_idempotency_key("bad\nkey").is_err());
    }

    #[test]
    fn http_status_from_i32_preserves_in_range_statuses() {
        for (status, expected) in [(200, 200_u16), (201, 201), (409, 409), (504, 504)] {
            assert_eq!(http_status_from_i32(status), expected);
        }
    }

    #[test]
    fn http_status_from_i32_falls_back_to_500_out_of_range() {
        for status in [-1, 65_536, i32::MIN, i32::MAX] {
            assert_eq!(http_status_from_i32(status), 500);
        }
    }

    #[test]
    fn resolve_replay_missing_record_reports_scope_specific_internal_error() {
        for (scope, expected_reason) in [
            (
                PgReplayScope::Tenant,
                "idempotency conflict resolved without a stored record",
            ),
            (
                PgReplayScope::Bootstrap,
                "bootstrap idempotency conflict resolved without a stored record",
            ),
        ] {
            let error = match resolve_replay(scope, None, "sha256:expected") {
                Ok(_) => panic!("missing record must fail"),
                Err(error) => error,
            };
            assert_eq!(error.status(), 500);
            assert_eq!(error.code(), "INTERNAL_ERROR");
            assert_eq!(error.reason(), Some(expected_reason));
        }
    }

    #[test]
    fn resolve_replay_hash_mismatch_precedes_incomplete_response_check() {
        for scope in [PgReplayScope::Tenant, PgReplayScope::Bootstrap] {
            let existing = Some(("sha256:stored".to_string(), None, None));
            let error = match resolve_replay(scope, existing, "sha256:expected") {
                Ok(_) => panic!("hash mismatch must fail"),
                Err(error) => error,
            };
            assert_eq!(error.status(), 409);
            assert_eq!(error.code(), "IDEMPOTENCY_KEY_MISMATCH");
            assert_eq!(
                error.message(),
                "Idempotency-Key was reused with a different request body"
            );
        }
    }

    #[test]
    fn resolve_replay_incomplete_matching_record_reports_scope_specific_internal_error() {
        let expected_hash = "sha256:expected";
        for (scope, expected_reason) in [
            (
                PgReplayScope::Tenant,
                "stored idempotency record has no completed response",
            ),
            (
                PgReplayScope::Bootstrap,
                "stored bootstrap idempotency record has no completed response",
            ),
        ] {
            for (response_status, response_body) in
                [(None, None), (Some(200), None), (None, Some(Value::Null))]
            {
                let existing = Some((expected_hash.to_string(), response_status, response_body));
                let error = match resolve_replay(scope, existing, expected_hash) {
                    Ok(_) => panic!("incomplete response must fail"),
                    Err(error) => error,
                };
                assert_eq!(error.status(), 500);
                assert_eq!(error.code(), "INTERNAL_ERROR");
                assert_eq!(error.reason(), Some(expected_reason));
            }
        }
    }

    #[test]
    fn resolve_replay_completed_record_returns_status_and_body() {
        let expected_hash = "sha256:expected";
        let body = serde_json::json!({"ok": true});
        let existing = Some((expected_hash.to_string(), Some(201), Some(body.clone())));
        assert_eq!(
            resolve_replay(PgReplayScope::Tenant, existing, expected_hash),
            Ok(HttpReply { status: 201, body })
        );
    }

    #[test]
    fn prepare_pg_claim_returns_none_without_key_even_for_invalid_ttl() {
        assert_eq!(
            prepare_pg_claim(None, br#"{"a":1}"#, Duration::MAX),
            Ok(None)
        );
    }

    #[test]
    fn prepare_pg_claim_validates_key_before_ttl() {
        let error = match prepare_pg_claim(Some("bad\nkey"), b"body", Duration::MAX) {
            Ok(_) => panic!("invalid key must fail"),
            Err(error) => error,
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(
            error.message(),
            "Idempotency-Key must be 1..=255 characters without control characters"
        );
    }

    #[test]
    fn prepare_pg_claim_returns_hash_and_expiry_for_valid_key() {
        let before = Utc::now();
        let prepared = prepare_pg_claim(Some("key-1"), br#"{"a":1}"#, Duration::from_secs(60));
        let after = Utc::now();
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => panic!("prepare_pg_claim failed: {error}"),
        };
        let Some((hash, expires_at)) = prepared else {
            panic!("valid key must produce a claim");
        };
        assert_eq!(hash, request_hash(br#"{"a":1}"#));
        assert!(expires_at >= before + chrono::Duration::seconds(60));
        assert!(expires_at <= after + chrono::Duration::seconds(60));
    }
}
