//! Signed transaction-scoped tenant context matching the PostgreSQL verifier
//! `app.tenant_context_is_valid()`.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use xfeat_core::{OrganizationId, UserId};

use crate::PgError;

type HmacSha256 = Hmac<Sha256>;

/// Allow-listed signed principal bound to a real PostgreSQL login group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantPrincipal {
    InteractiveUser(UserId),
    RunWorker,
    WebhookIngress,
    Projector,
    GdprProjector,
    OrganizationPurge,
}

impl TenantPrincipal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::InteractiveUser(_) => "interactive_user",
            Self::RunWorker => "run_worker",
            Self::WebhookIngress => "webhook_ingress",
            Self::Projector => "projector",
            Self::GdprProjector => "gdpr_projector",
            Self::OrganizationPurge => "organization_purge",
        }
    }

    pub const fn user_id(self) -> Option<UserId> {
        match self {
            Self::InteractiveUser(user_id) => Some(user_id),
            Self::RunWorker
            | Self::WebhookIngress
            | Self::Projector
            | Self::GdprProjector
            | Self::OrganizationPurge => None,
        }
    }

    /// The PostgreSQL group role required by `app.tenant_context_is_valid()`.
    pub const fn required_group(self) -> &'static str {
        match self {
            Self::InteractiveUser(_) | Self::RunWorker | Self::WebhookIngress => "xfeat_app",
            Self::Projector | Self::GdprProjector => "xfeat_projector",
            Self::OrganizationPurge => "xfeat_admin",
        }
    }
}

/// Canonical fields of the versioned tenant context envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantEnvelope {
    pub organization_id: OrganizationId,
    pub user_id: Option<UserId>,
    pub principal: String,
    pub key_id: String,
    pub backend_pid: i32,
    pub txid: String,
    pub nonce: String,
}

impl TenantEnvelope {
    /// Serializes the exact `jsonb_build_array('v1', organization_id,
    /// user_id, principal, key_id, pg_backend_pid(), txid_current()::text,
    /// nonce)::text` bytes used by PostgreSQL.
    pub fn canonical_json(&self) -> String {
        let organization_id = self.organization_id.to_string();
        let user_id = self
            .user_id
            .map(|value| value.to_string())
            .unwrap_or_default();
        let mut output = String::new();
        output.push('[');
        push_json_string(&mut output, "v1");
        output.push_str(", ");
        push_json_string(&mut output, &organization_id);
        output.push_str(", ");
        push_json_string(&mut output, &user_id);
        output.push_str(", ");
        push_json_string(&mut output, &self.principal);
        output.push_str(", ");
        push_json_string(&mut output, &self.key_id);
        output.push_str(", ");
        output.push_str(&self.backend_pid.to_string());
        output.push_str(", ");
        push_json_string(&mut output, &self.txid);
        output.push_str(", ");
        push_json_string(&mut output, &self.nonce);
        output.push(']');
        output
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_json().into_bytes()
    }
}

/// HMAC-SHA256 signer for tenant contexts. The key material stays in memory
/// and is never exposed to PostgreSQL login roles or formatted in `Debug`.
pub struct TenantSigner {
    key_id: String,
    key_material: [u8; 32],
}

impl fmt::Debug for TenantSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TenantSigner")
            .field("key_id", &self.key_id)
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl TenantSigner {
    pub fn new(key_id: impl Into<String>, key_material: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            key_material,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn sign_envelope(&self, envelope: &TenantEnvelope) -> Result<String, PgError> {
        self.sign_payload(&envelope.canonical_bytes())
    }

    pub fn sign_payload(&self, payload: &[u8]) -> Result<String, PgError> {
        let mut mac = HmacSha256::new_from_slice(&self.key_material)
            .map_err(|_| PgError::Crypto("invalid HMAC key".to_string()))?;
        mac.update(payload);
        Ok(hex_encode(&mac.finalize().into_bytes()))
    }
}

impl Drop for TenantSigner {
    fn drop(&mut self) {
        self.key_material.fill(0);
    }
}

fn push_json_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000C}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x42; 32];

    fn test_organization() -> OrganizationId {
        let Ok(uuid) = uuid::Uuid::parse_str("01900000-0000-7000-8000-000000000001") else {
            panic!("fixture organization UUID must parse");
        };
        match OrganizationId::from_uuid(uuid) {
            Ok(value) => value,
            Err(_) => panic!("fixture organization UUID must be UUIDv7"),
        }
    }

    fn test_user() -> UserId {
        let Ok(uuid) = uuid::Uuid::parse_str("01900000-0000-7000-8000-000000000002") else {
            panic!("fixture user UUID must parse");
        };
        match UserId::from_uuid(uuid) {
            Ok(value) => value,
            Err(_) => panic!("fixture user UUID must be UUIDv7"),
        }
    }

    #[test]
    fn interactive_user_golden_vector_matches_postgres_envelope()
    -> Result<(), Box<dyn std::error::Error>> {
        let envelope = TenantEnvelope {
            organization_id: test_organization(),
            user_id: Some(test_user()),
            principal: "interactive_user".to_string(),
            key_id: "xf16-k1".to_string(),
            backend_pid: 4242,
            txid: "987654".to_string(),
            nonce: "nonce-0123456789abcdef".to_string(),
        };
        let expected_payload = concat!(
            "[\"v1\", \"01900000-0000-7000-8000-000000000001\", ",
            "\"01900000-0000-7000-8000-000000000002\", \"interactive_user\", ",
            "\"xf16-k1\", 4242, \"987654\", \"nonce-0123456789abcdef\"]"
        );
        assert_eq!(envelope.canonical_json(), expected_payload);

        let signer = TenantSigner::new("xf16-k1", KEY);
        assert_eq!(
            signer.sign_envelope(&envelope)?,
            "b2a6a49d1073b8da676e97a10a577f28995166a0254a3e15b0450690fa1c65a0"
        );
        Ok(())
    }

    #[test]
    fn service_golden_vector_preserves_postgres_jsonb_escaping()
    -> Result<(), Box<dyn std::error::Error>> {
        let envelope = TenantEnvelope {
            organization_id: test_organization(),
            user_id: None,
            principal: "projector".to_string(),
            key_id: "xf16\"k1".to_string(),
            backend_pid: 7,
            txid: "42".to_string(),
            nonce: "line\n\u{0001}".to_string(),
        };
        let expected_payload = concat!(
            "[\"v1\", \"01900000-0000-7000-8000-000000000001\", \"\", ",
            "\"projector\", \"xf16\\\"k1\", 7, \"42\", \"line\\n\\u0001\"]"
        );
        assert_eq!(envelope.canonical_json(), expected_payload);

        let signer = TenantSigner::new("xf16-k1", KEY);
        assert_eq!(
            signer.sign_envelope(&envelope)?,
            "66f7a9105d11c786b63752a0c145ab637d6a3d6976a0ab16cda49828f4ea17d7"
        );
        Ok(())
    }

    #[test]
    fn principal_allowlist_binds_groups_and_user_ids() {
        let user_id = test_user();
        assert_eq!(
            TenantPrincipal::InteractiveUser(user_id).name(),
            "interactive_user"
        );
        assert_eq!(
            TenantPrincipal::InteractiveUser(user_id).user_id(),
            Some(user_id)
        );
        assert_eq!(
            TenantPrincipal::InteractiveUser(user_id).required_group(),
            "xfeat_app"
        );
        assert_eq!(TenantPrincipal::RunWorker.required_group(), "xfeat_app");
        assert_eq!(
            TenantPrincipal::WebhookIngress.required_group(),
            "xfeat_app"
        );
        assert_eq!(
            TenantPrincipal::Projector.required_group(),
            "xfeat_projector"
        );
        assert_eq!(
            TenantPrincipal::GdprProjector.required_group(),
            "xfeat_projector"
        );
        assert_eq!(
            TenantPrincipal::OrganizationPurge.required_group(),
            "xfeat_admin"
        );
        for principal in [
            TenantPrincipal::RunWorker,
            TenantPrincipal::WebhookIngress,
            TenantPrincipal::Projector,
            TenantPrincipal::GdprProjector,
            TenantPrincipal::OrganizationPurge,
        ] {
            assert_eq!(principal.user_id(), None);
        }
    }
}
