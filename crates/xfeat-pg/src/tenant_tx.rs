//! Transaction-scoped, HMAC-signed tenant context (`TenantTx::begin`).

use std::ops::{Deref, DerefMut};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use xfeat_core::OrganizationId;

use crate::PgError;
use crate::context::{TenantEnvelope, TenantPrincipal, TenantSigner, hex_encode};

/// Explicit PostgreSQL transaction with a verified signed tenant context.
///
/// Rollback on drop (or an explicit `rollback`) clears all transaction-local
/// GUCs because every `set_config(..., true)` is scoped to this transaction.
pub struct TenantTx {
    transaction: Transaction<'static, Postgres>,
    organization_id: OrganizationId,
}

impl TenantTx {
    /// Opens an explicit transaction, reads the backend PID and txid on the
    /// same connection, signs the canonical v1 envelope with a fresh nonce,
    /// sets all transaction-local GUCs and verifies
    /// `app.tenant_context_is_valid()` before returning.
    pub async fn begin(
        pool: &PgPool,
        organization_id: OrganizationId,
        principal: TenantPrincipal,
        signer: &TenantSigner,
    ) -> Result<Self, PgError> {
        let mut transaction = pool.begin().await?;
        let (backend_pid, txid) = read_transaction_identity(&mut transaction).await?;
        let nonce = generate_nonce()?;
        let envelope = TenantEnvelope::for_principal(
            organization_id,
            principal,
            signer.key_id().to_string(),
            backend_pid,
            txid,
            nonce,
        );
        let signature = signer.sign_envelope(&envelope)?;
        apply_context(&mut transaction, &envelope, &signature).await?;

        let valid: bool = sqlx::query_scalar("SELECT app.tenant_context_is_valid()")
            .fetch_one(&mut *transaction)
            .await?;
        if !valid {
            let _ = transaction.rollback().await;
            return Err(PgError::InvalidTenantContext);
        }

        Ok(Self {
            transaction,
            organization_id,
        })
    }

    pub fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    pub fn connection(&mut self) -> &mut PgConnection {
        &mut self.transaction
    }

    pub async fn commit(self) -> Result<(), PgError> {
        self.transaction.commit().await?;
        Ok(())
    }

    pub async fn rollback(self) -> Result<(), PgError> {
        self.transaction.rollback().await?;
        Ok(())
    }
}

impl Deref for TenantTx {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}

impl DerefMut for TenantTx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.transaction
    }
}

async fn read_transaction_identity(
    connection: &mut PgConnection,
) -> Result<(i32, String), PgError> {
    Ok(
        sqlx::query_as("SELECT pg_backend_pid(), txid_current()::TEXT")
            .fetch_one(connection)
            .await?,
    )
}

async fn apply_context(
    connection: &mut PgConnection,
    envelope: &TenantEnvelope,
    signature: &str,
) -> Result<(), PgError> {
    let organization_text = envelope.organization_id.to_string();
    let user_text = envelope
        .user_id
        .map(|value| value.to_string())
        .unwrap_or_default();
    sqlx::query(
        "SELECT set_config('app.organization_id', $1, true), \
         set_config('app.user_id', $2, true), \
         set_config('app.principal', $3, true), \
         set_config('app.context_key_id', $4, true), \
         set_config('app.context_nonce', $5, true), \
         set_config('app.context_signature', $6, true)",
    )
    .bind(&organization_text)
    .bind(&user_text)
    .bind(&envelope.principal)
    .bind(&envelope.key_id)
    .bind(&envelope.nonce)
    .bind(signature)
    .execute(connection)
    .await?;
    Ok(())
}

fn generate_nonce() -> Result<String, PgError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| PgError::Random(error.to_string()))?;
    Ok(hex_encode(&bytes))
}
