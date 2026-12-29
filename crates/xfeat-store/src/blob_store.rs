//! SeaweedFS `xfeat-blobs` object store with per-organization key isolation
//! and two-phase PostgreSQL reference accounting.
//!
//! Upload order is: S3 PUT under `organizations/<organization_id>/...` ->
//! PostgreSQL `s3_blob_references(state = 'pending', pending_expires_at =
//! now() + 24h)`. After the domain mutation commits to XTDB the caller moves
//! the reference `pending -> pinned` with `pinned_until`. Keys outside the
//! organization prefix are rejected before any S3 call.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use xfeat_core::OrganizationId;
use xfeat_pg::{PgError, TenantPrincipal, TenantSigner, TenantTx};

use crate::s3::{S3Client, S3Error};

#[derive(Debug)]
pub enum BlobStoreError {
    S3(S3Error),
    Database(sqlx::Error),
    Tenant(PgError),
    InvalidKey(String),
    AlreadyPinned(String),
    NotFound(String),
}

impl fmt::Display for BlobStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3(error) => write!(formatter, "blob store S3 error: {error}"),
            Self::Database(error) => write!(formatter, "blob store PostgreSQL error: {error}"),
            Self::Tenant(error) => write!(formatter, "blob store tenant context error: {error}"),
            Self::InvalidKey(reason) => write!(formatter, "invalid blob key: {reason}"),
            Self::AlreadyPinned(reason) => {
                write!(formatter, "blob reference already pinned: {reason}")
            }
            Self::NotFound(reason) => write!(formatter, "blob reference not found: {reason}"),
        }
    }
}

impl Error for BlobStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::S3(error) => Some(error),
            Self::Database(error) => Some(error),
            Self::Tenant(error) => Some(error),
            Self::InvalidKey(_) | Self::AlreadyPinned(_) | Self::NotFound(_) => None,
        }
    }
}

impl From<S3Error> for BlobStoreError {
    fn from(error: S3Error) -> Self {
        Self::S3(error)
    }
}

impl From<sqlx::Error> for BlobStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<PgError> for BlobStoreError {
    fn from(error: PgError) -> Self {
        Self::Tenant(error)
    }
}

/// Request-scoped signed tenant context for blob reference operations.
#[derive(Debug, Clone, Copy)]
pub struct BlobStoreContext {
    pub organization_id: OrganizationId,
    pub principal: TenantPrincipal,
}

impl BlobStoreContext {
    pub fn interactive_user(organization_id: OrganizationId, user_id: xfeat_core::UserId) -> Self {
        Self {
            organization_id,
            principal: TenantPrincipal::InteractiveUser(user_id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    pub s3_key: String,
    pub sha256_hex: String,
    pub size_bytes: i64,
    pub state: String,
    pub pending_expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedBlobReference {
    pub s3_key: String,
    pub state: String,
    pub pinned_until: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobReference {
    pub s3_key: String,
    pub entity_type: String,
    pub entity_id: Uuid,
    pub state: String,
    pub pending_expires_at: Option<DateTime<Utc>>,
    pub pinned_until: Option<DateTime<Utc>>,
}

/// Returns the mandatory per-organization S3 key prefix.
pub fn organization_blob_prefix(organization_id: Uuid) -> String {
    format!("organizations/{organization_id}/")
}

/// Builds and validates a full S3 key for `organization_id`. Relative suffixes
/// must not contain path traversal or absolute components, and full keys must
/// already carry the organization's own prefix.
pub fn organization_blob_key(
    organization_id: Uuid,
    suffix_or_key: &str,
) -> Result<String, BlobStoreError> {
    let prefix = organization_blob_prefix(organization_id);
    if suffix_or_key.is_empty() {
        return Err(BlobStoreError::InvalidKey(
            "object key suffix must not be empty".to_string(),
        ));
    }
    if suffix_or_key.contains('\\') || suffix_or_key.contains('\0') {
        return Err(BlobStoreError::InvalidKey(
            "object key contains forbidden characters".to_string(),
        ));
    }
    let full = if suffix_or_key.starts_with("organizations/") {
        suffix_or_key.to_string()
    } else {
        let trimmed = suffix_or_key.trim_start_matches('/');
        format!("{prefix}{trimmed}")
    };
    if !full.starts_with(&prefix) {
        return Err(BlobStoreError::InvalidKey(format!(
            "key '{full}' is outside organization prefix '{prefix}'"
        )));
    }
    let remainder = &full[prefix.len()..];
    if remainder.is_empty() {
        return Err(BlobStoreError::InvalidKey(
            "object key must name an object below the organization prefix".to_string(),
        ));
    }
    if remainder
        .split('/')
        .any(|segment| segment == ".." || segment == "." || segment.is_empty())
    {
        return Err(BlobStoreError::InvalidKey(format!(
            "key '{full}' contains an invalid path segment"
        )));
    }
    Ok(full)
}

fn validate_organization_key(organization_id: Uuid, s3_key: &str) -> Result<(), BlobStoreError> {
    let normalized = organization_blob_key(organization_id, s3_key)?;
    if normalized != s3_key {
        return Err(BlobStoreError::InvalidKey(format!(
            "key '{s3_key}' is not normalized"
        )));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

pub struct S3BlobStore {
    s3: S3Client,
    pg: PgPool,
    tenant_signer: Arc<TenantSigner>,
}

impl fmt::Debug for S3BlobStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3BlobStore")
            .field("bucket", &self.s3.bucket())
            .finish_non_exhaustive()
    }
}

impl S3BlobStore {
    pub fn new(s3: S3Client, pg: PgPool, tenant_signer: Arc<TenantSigner>) -> Self {
        Self {
            s3,
            pg,
            tenant_signer,
        }
    }

    pub fn s3(&self) -> &S3Client {
        &self.s3
    }

    pub fn pg(&self) -> &PgPool {
        &self.pg
    }

    /// Uploads bytes under the organization prefix and registers a `pending`
    /// reference with a 24-hour TTL. If the PostgreSQL phase fails the newly
    /// uploaded object is deleted as compensation.
    pub async fn put_pending(
        &self,
        context: BlobStoreContext,
        entity_type: &str,
        entity_id: Uuid,
        suffix_or_key: &str,
        body: &[u8],
    ) -> Result<StoredBlob, BlobStoreError> {
        if entity_type.is_empty() {
            return Err(BlobStoreError::InvalidKey(
                "entity_type must not be empty".to_string(),
            ));
        }
        let s3_key = organization_blob_key(context.organization_id.as_uuid(), suffix_or_key)?;
        if let Some(existing) = self
            .get_reference(context, entity_type, entity_id, &s3_key)
            .await?
            && existing.state == "pinned"
        {
            return Err(BlobStoreError::AlreadyPinned(format!(
                "{entity_type}/{entity_id} {s3_key}"
            )));
        }
        let sha256_hex = sha256_hex(body);
        let size_bytes = i64::try_from(body.len())
            .map_err(|_| BlobStoreError::InvalidKey("blob is too large".to_string()))?;
        let put_response = self.s3.put_object(&s3_key, body, &[]).await?;
        if !(200..300).contains(&put_response.status) {
            return Err(BlobStoreError::S3(S3Error::Http {
                status: put_response.status,
                body: put_response.body_text(),
            }));
        }

        let organization_uuid = context.organization_id;
        let result = async {
            let mut tx = TenantTx::begin(
                &self.pg,
                context.organization_id,
                context.principal,
                &self.tenant_signer,
            )
            .await?;
            let row = sqlx::query(
                "INSERT INTO s3_blob_references \
                 (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
                 VALUES ($1, $2, $3, $4, 'pending', now() + interval '24 hours') \
                 ON CONFLICT (organization_id, s3_key, entity_type, entity_id) DO UPDATE \
                 SET pending_expires_at = GREATEST( \
                         s3_blob_references.pending_expires_at, \
                         EXCLUDED.pending_expires_at) \
                 WHERE s3_blob_references.state = 'pending' \
                 RETURNING state, pending_expires_at",
            )
            .bind(organization_uuid.as_uuid())
            .bind(&s3_key)
            .bind(entity_type)
            .bind(entity_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                let _ = tx.rollback().await;
                return Err(BlobStoreError::AlreadyPinned(s3_key.clone()));
            };
            tx.commit().await?;
            let state: String = sqlx::Row::try_get(&row, "state")?;
            let pending_expires_at: DateTime<Utc> = sqlx::Row::try_get(&row, "pending_expires_at")?;
            Ok(StoredBlob {
                s3_key: s3_key.clone(),
                sha256_hex: sha256_hex.clone(),
                size_bytes,
                state,
                pending_expires_at,
            })
        }
        .await;

        if matches!(result, Err(ref error) if !matches!(error, BlobStoreError::AlreadyPinned(_))) {
            let _ = self.s3.delete_object(&s3_key).await;
        }
        result
    }

    /// Moves a `pending` reference to `pinned` with `pinned_until`.
    ///
    /// Repeated pinning is idempotent and never shortens an existing pin
    /// (`GREATEST` is used for the retention deadline).
    pub async fn pin_reference(
        &self,
        context: BlobStoreContext,
        entity_type: &str,
        entity_id: Uuid,
        s3_key: &str,
        pinned_until: DateTime<Utc>,
    ) -> Result<PinnedBlobReference, BlobStoreError> {
        validate_organization_key(context.organization_id.as_uuid(), s3_key)?;
        let mut tx = TenantTx::begin(
            &self.pg,
            context.organization_id,
            context.principal,
            &self.tenant_signer,
        )
        .await?;
        let row = sqlx::query(
            "UPDATE s3_blob_references \
             SET state = 'pinned', \
                 pinned_until = GREATEST(COALESCE(pinned_until, $5), $5), \
                 pending_expires_at = NULL \
             WHERE organization_id = $1 AND s3_key = $2 \
               AND entity_type = $3 AND entity_id = $4 \
               AND state IN ('pending', 'pinned') \
             RETURNING s3_key, state, pinned_until",
        )
        .bind(context.organization_id.as_uuid())
        .bind(s3_key)
        .bind(entity_type)
        .bind(entity_id)
        .bind(pinned_until)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            let _ = tx.rollback().await;
            return Err(BlobStoreError::NotFound(format!(
                "{entity_type}/{entity_id} {s3_key}"
            )));
        };
        tx.commit().await?;
        let state: String = sqlx::Row::try_get(&row, "state")?;
        let pinned_until: DateTime<Utc> = sqlx::Row::try_get(&row, "pinned_until")?;
        let s3_key: String = sqlx::Row::try_get(&row, "s3_key")?;
        Ok(PinnedBlobReference {
            s3_key,
            state,
            pinned_until,
        })
    }

    pub async fn pin_reference_for_retention_days(
        &self,
        context: BlobStoreContext,
        entity_type: &str,
        entity_id: Uuid,
        s3_key: &str,
        retention_days: i32,
    ) -> Result<PinnedBlobReference, BlobStoreError> {
        let pinned_until = Utc::now() + chrono::Duration::days(i64::from(retention_days));
        self.pin_reference(context, entity_type, entity_id, s3_key, pinned_until)
            .await
    }

    pub async fn get_reference(
        &self,
        context: BlobStoreContext,
        entity_type: &str,
        entity_id: Uuid,
        s3_key: &str,
    ) -> Result<Option<BlobReference>, BlobStoreError> {
        validate_organization_key(context.organization_id.as_uuid(), s3_key)?;
        let mut tx = TenantTx::begin(
            &self.pg,
            context.organization_id,
            context.principal,
            &self.tenant_signer,
        )
        .await?;
        let row = sqlx::query(
            "SELECT s3_key, entity_type, entity_id, state, pending_expires_at, pinned_until \
             FROM s3_blob_references \
             WHERE organization_id = $1 AND s3_key = $2 \
               AND entity_type = $3 AND entity_id = $4",
        )
        .bind(context.organization_id.as_uuid())
        .bind(s3_key)
        .bind(entity_type)
        .bind(entity_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(BlobReference {
            s3_key: sqlx::Row::try_get(&row, "s3_key")?,
            entity_type: sqlx::Row::try_get(&row, "entity_type")?,
            entity_id: sqlx::Row::try_get(&row, "entity_id")?,
            state: sqlx::Row::try_get(&row, "state")?,
            pending_expires_at: sqlx::Row::try_get(&row, "pending_expires_at")?,
            pinned_until: sqlx::Row::try_get(&row, "pinned_until")?,
        }))
    }

    /// Reads an object back for a caller that already validated the key.
    pub async fn get_object(
        &self,
        organization_id: OrganizationId,
        s3_key: &str,
    ) -> Result<Vec<u8>, BlobStoreError> {
        validate_organization_key(organization_id.as_uuid(), s3_key)?;
        let response = self.s3.get_object(s3_key).await?;
        Ok(response.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_keys_are_confined_to_the_tenant_prefix() {
        let organization_a = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000001")
            .unwrap_or_else(|error| panic!("uuid: {error}"));
        let organization_b = Uuid::parse_str("0193f1a0-0000-7000-8000-000000000002")
            .unwrap_or_else(|error| panic!("uuid: {error}"));
        let key = organization_blob_key(organization_a, "runs/111/pty.cast.zst");
        assert!(key.is_ok());
        if let Ok(key) = key {
            assert_eq!(
                key,
                "organizations/0193f1a0-0000-7000-8000-000000000001/runs/111/pty.cast.zst"
            );
        }
        for suffix in [
            "../../organization_b/secret",
            "runs/../../organization_b/secret",
            "/runs//bad",
            "organizations/0193f1a0-0000-7000-8000-000000000002/secret",
        ] {
            assert!(
                organization_blob_key(organization_a, suffix).is_err(),
                "expected rejection for {suffix}"
            );
        }
        assert!(
            organization_blob_key(
                organization_b,
                &format!("organizations/{organization_a}/secret")
            )
            .is_err()
        );
    }
}
