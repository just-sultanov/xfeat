//! Signed PostgreSQL tenant context prototype matching revision-7
//! `app.tenant_context_is_valid()`.
//!
//! The signer computes the HMAC over the exact canonical JSONB array produced
//! by PostgreSQL and sets transaction-local GUCs. The caller must have started
//! an explicit transaction first; the GUCs disappear on commit/rollback.

use std::error::Error;
use std::fmt::{self, Write as _};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio_postgres::GenericClient;
use uuid::Uuid;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
pub enum TenantContextError {
    Database(tokio_postgres::Error),
    Crypto(String),
}

impl fmt::Display for TenantContextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "PostgreSQL error: {error}"),
            Self::Crypto(reason) => write!(formatter, "tenant context signing error: {reason}"),
        }
    }
}

impl Error for TenantContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Crypto(_) => None,
        }
    }
}

impl From<tokio_postgres::Error> for TenantContextError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}

#[derive(Debug, Clone)]
pub struct TenantContext {
    pub organization_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub principal: String,
    pub nonce: String,
}

impl TenantContext {
    pub fn interactive_user(
        organization_id: Uuid,
        user_id: Uuid,
        nonce: impl Into<String>,
    ) -> Self {
        Self {
            organization_id: Some(organization_id),
            user_id: Some(user_id),
            principal: "interactive_user".to_string(),
            nonce: nonce.into(),
        }
    }

    pub fn service(
        organization_id: Uuid,
        principal: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Self {
        Self {
            organization_id: Some(organization_id),
            user_id: None,
            principal: principal.into(),
            nonce: nonce.into(),
        }
    }
}

#[derive(Clone)]
pub struct TenantContextSigner {
    key_id: String,
    key_material: [u8; 32],
}

impl fmt::Debug for TenantContextSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TenantContextSigner")
            .field("key_id", &self.key_id)
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl Drop for TenantContextSigner {
    fn drop(&mut self) {
        self.key_material.zeroize();
    }
}

impl TenantContextSigner {
    pub fn new(key_id: impl Into<String>, key_material: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            key_material,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Sets the six transaction-local GUCs expected by
    /// `app.tenant_context_is_valid()` on an already-open transaction.
    pub async fn set_context<C: GenericClient>(
        &self,
        client: &C,
        context: &TenantContext,
    ) -> Result<(), TenantContextError> {
        let organization = context
            .organization_id
            .map(|value| value.to_string())
            .unwrap_or_default();
        let user = context
            .user_id
            .map(|value| value.to_string())
            .unwrap_or_default();
        let signature = self
            .sign_payload(client, &organization, &user, context)
            .await?;
        self.apply_context_gucs(client, &organization, &user, context, &signature)
            .await
    }

    async fn sign_payload<C: GenericClient>(
        &self,
        client: &C,
        organization: &str,
        user: &str,
        context: &TenantContext,
    ) -> Result<String, TenantContextError> {
        let payload_row = client
            .query_one(
                "SELECT jsonb_build_array('v1', $1::TEXT, $2::TEXT, $3::TEXT, $4::TEXT, \
                 pg_backend_pid(), txid_current()::TEXT, $5::TEXT)::TEXT",
                &[
                    &organization,
                    &user,
                    &context.principal,
                    &self.key_id,
                    &context.nonce,
                ],
            )
            .await?;
        let payload: String = payload_row.get(0);
        let mut mac = HmacSha256::new_from_slice(&self.key_material)
            .map_err(|_| TenantContextError::Crypto("invalid HMAC key".to_string()))?;
        mac.update(payload.as_bytes());
        Ok(hex_encode(&mac.finalize().into_bytes()))
    }

    async fn apply_context_gucs<C: GenericClient>(
        &self,
        client: &C,
        organization: &str,
        user: &str,
        context: &TenantContext,
        signature: &str,
    ) -> Result<(), TenantContextError> {
        client
            .execute(
                "SELECT set_config('app.organization_id', $1, true), \
                 set_config('app.user_id', $2, true), \
                 set_config('app.principal', $3, true), \
                 set_config('app.context_key_id', $4, true), \
                 set_config('app.context_nonce', $5, true), \
                 set_config('app.context_signature', $6, true)",
                &[
                    &organization,
                    &user,
                    &context.principal,
                    &self.key_id,
                    &context.nonce,
                    &signature,
                ],
            )
            .await?;
        Ok(())
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_key_material() {
        let key_material = [0xAB_u8; 32];
        let signer = TenantContextSigner::new("test-key-id", key_material);
        let debug = format!("{signer:?}");
        let expected =
            "TenantContextSigner { key_id: \"test-key-id\", key_material: \"<redacted>\" }";
        assert_eq!(debug, expected);
        assert!(debug.contains("test-key-id"));
        assert!(debug.contains("key_material: \"<redacted>\""));
        let raw_key_debug = format!("{key_material:?}");
        assert!(!debug.contains(&raw_key_debug));
    }

    #[test]
    fn hex_encode_outputs_lowercase_zero_padded_hex() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }
}
