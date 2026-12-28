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

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::TenantTx;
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

fn expiry(ttl: Duration) -> Result<DateTime<Utc>, AuthError> {
    let duration = chrono::Duration::from_std(ttl)
        .map_err(|error| AuthError::validation(format!("invalid idempotency TTL: {error}")))?;
    Ok(Utc::now() + duration)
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
#[allow(clippy::too_many_arguments)]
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
    if let Some(key) = idempotency_key {
        validate_idempotency_key(key)?;
    }
    let principal_id = format!("user:{}", user_id.as_uuid());
    let Some(key) = idempotency_key else {
        return Ok(TenantIdempotencyStart::Execute(None));
    };
    let hash = request_hash(request_body);
    let expires_at = expiry(ttl)?;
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
    let Some((stored_hash, response_status, response_body)) = existing else {
        return Err(AuthError::internal(
            "idempotency conflict resolved without a stored record",
        ));
    };
    if stored_hash != hash {
        return Err(AuthError::conflict(
            "IDEMPOTENCY_KEY_MISMATCH",
            "Idempotency-Key was reused with a different request body",
        ));
    }
    let (Some(status), Some(body)) = (response_status, response_body) else {
        return Err(AuthError::internal(
            "stored idempotency record has no completed response",
        ));
    };
    let status = u16::try_from(status).unwrap_or(500);
    Ok(TenantIdempotencyStart::Replayed(HttpReply { status, body }))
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
    if let Some(key) = idempotency_key {
        validate_idempotency_key(key)?;
    }
    let Some(key) = idempotency_key else {
        return Ok(BootstrapIdempotencyStart::Execute(None));
    };
    let hash = request_hash(request_body);
    let expires_at = expiry(ttl)?;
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
    let Some((stored_hash, response_status, response_body)) = existing else {
        return Err(AuthError::internal(
            "bootstrap idempotency conflict resolved without a stored record",
        ));
    };
    if stored_hash != hash {
        return Err(AuthError::conflict(
            "IDEMPOTENCY_KEY_MISMATCH",
            "Idempotency-Key was reused with a different request body",
        ));
    }
    let (Some(status), Some(body)) = (response_status, response_body) else {
        return Err(AuthError::internal(
            "stored bootstrap idempotency record has no completed response",
        ));
    };
    let status = u16::try_from(status).unwrap_or(500);
    Ok(BootstrapIdempotencyStart::Replayed(HttpReply {
        status,
        body,
    }))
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
        body_json: String,
    },
    Replayed {
        status: u16,
        body_json: String,
    },
    Conflict409,
}

impl IdempotentDomainOutcome {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Committed { status, .. } | Self::Replayed { status, .. } => *status,
            Self::Conflict409 => 409,
        }
    }

    pub fn tx_id(&self) -> Option<i64> {
        match self {
            Self::Committed { tx_id, .. } => Some(*tx_id),
            Self::Replayed { .. } | Self::Conflict409 => None,
        }
    }

    pub fn is_replay(&self) -> bool {
        matches!(self, Self::Replayed { .. })
    }
}

/// Builds the transactional XTDB `idempotency_records` input from the raw
/// request body. `principal_id` must be bound to the authenticated subject.
#[allow(clippy::too_many_arguments)]
pub fn build_domain_idempotency_request(
    principal_id: impl Into<String>,
    method: impl Into<String>,
    path: impl Into<String>,
    idempotency_key: impl Into<String>,
    request_body: &[u8],
    result_entity_type: impl Into<String>,
    result_entity_id: Uuid,
    response_status: u16,
    response_body_json: impl Into<String>,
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
        response_body_json: response_body_json.into(),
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
            response_body_json,
        } => Ok(IdempotentDomainOutcome::Committed {
            tx_id,
            status: u16::try_from(response_status).unwrap_or(500),
            body_json: response_body_json,
        }),
        DomainMutationOutcome::Replayed {
            response_status,
            response_body_json,
        } => Ok(IdempotentDomainOutcome::Replayed {
            status: u16::try_from(response_status).unwrap_or(500),
            body_json: response_body_json,
        }),
        DomainMutationOutcome::Conflict409 => Ok(IdempotentDomainOutcome::Conflict409),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
