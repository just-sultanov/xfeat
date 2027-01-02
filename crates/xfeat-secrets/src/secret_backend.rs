//! Canonical secret envelope encryption (`SecretBackend`) and per-table AAD.
//!
//! `PgEnvelopeSecretBackend` implements AES-256-GCM envelope encryption with a
//! random per-record 256-bit DEK and random nonces. Every table domain has its
//! own length-prefixed, domain-tagged AAD encoding; wrapping the DEK and
//! encrypting the value both bind the same AAD bytes. The DEK envelope is
//! self-contained as `nonce || ciphertext || tag`, which allows tables without
//! a separate nonce column (`subject_s3_keys`) to share the same helpers.

use std::collections::BTreeMap;
use std::fmt;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// AES-256 key length in bytes.
pub const AES_256_KEY_BYTES: usize = 32;
/// AES-GCM nonce length in bytes.
pub const GCM_NONCE_BYTES: usize = 12;
/// AES-GCM authentication tag length in bytes.
pub const GCM_TAG_BYTES: usize = 16;
/// Length of a wrapped DEK envelope (`nonce || ciphertext(DEK) || tag`).
pub const WRAPPED_DEK_BYTES: usize = GCM_NONCE_BYTES + AES_256_KEY_BYTES + GCM_TAG_BYTES;

const DOMAIN_SECRETS: &[u8] = b"xfeat.secret.aad.v1.secrets";
const DOMAIN_USER_PROVIDER_CREDENTIALS: &[u8] = b"xfeat.secret.aad.v1.user_provider_credentials";
const DOMAIN_SUBJECT_S3_KEYS: &[u8] = b"xfeat.secret.aad.v1.subject_s3_keys";
const DOMAIN_SSH_BOT_KEY: &[u8] = b"xfeat.secret.aad.v1.ssh_bot_key";

/// Domain-separated AAD for encrypted rows.
///
/// The encoded bytes are canonical: a length-prefixed domain tag followed by
/// fixed-width UUIDs, an explicit optional-UUID marker, network-endian integers
/// and length-prefixed UTF-8 strings. Values from different tables or rows can
/// never produce the same AAD bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretAad {
    Secrets {
        organization_id: Uuid,
        project_id: Option<Uuid>,
        secret_id: Uuid,
        key_version: u32,
    },
    UserProviderCredentials {
        organization_id: Uuid,
        owner_user_id: Uuid,
        credential_id: Uuid,
        provider: String,
        key_version: u32,
    },
    SubjectS3Keys {
        organization_id: Uuid,
        organization_member_id: Uuid,
        key_version: u32,
    },
    SshBotKey {
        organization_id: Uuid,
        key_id: Uuid,
        key_version: u32,
    },
}

impl SecretAad {
    pub fn key_version(&self) -> u32 {
        match self {
            Self::Secrets { key_version, .. }
            | Self::UserProviderCredentials { key_version, .. }
            | Self::SubjectS3Keys { key_version, .. }
            | Self::SshBotKey { key_version, .. } => *key_version,
        }
    }

    pub fn with_key_version(&self, key_version: u32) -> Self {
        match self {
            Self::Secrets {
                organization_id,
                project_id,
                secret_id,
                ..
            } => Self::Secrets {
                organization_id: *organization_id,
                project_id: *project_id,
                secret_id: *secret_id,
                key_version,
            },
            Self::UserProviderCredentials {
                organization_id,
                owner_user_id,
                credential_id,
                provider,
                ..
            } => Self::UserProviderCredentials {
                organization_id: *organization_id,
                owner_user_id: *owner_user_id,
                credential_id: *credential_id,
                provider: provider.clone(),
                key_version,
            },
            Self::SubjectS3Keys {
                organization_id,
                organization_member_id,
                ..
            } => Self::SubjectS3Keys {
                organization_id: *organization_id,
                organization_member_id: *organization_member_id,
                key_version,
            },
            Self::SshBotKey {
                organization_id,
                key_id,
                ..
            } => Self::SshBotKey {
                organization_id: *organization_id,
                key_id: *key_id,
                key_version,
            },
        }
    }

    /// Stable domain tag for the table/record kind.
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            Self::Secrets { .. } => DOMAIN_SECRETS,
            Self::UserProviderCredentials { .. } => DOMAIN_USER_PROVIDER_CREDENTIALS,
            Self::SubjectS3Keys { .. } => DOMAIN_SUBJECT_S3_KEYS,
            Self::SshBotKey { .. } => DOMAIN_SSH_BOT_KEY,
        }
    }

    /// Canonical unambiguous AAD bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        push_bytes(&mut output, self.domain_tag());
        match self {
            Self::Secrets {
                organization_id,
                project_id,
                secret_id,
                key_version,
            } => {
                output.extend_from_slice(organization_id.as_bytes());
                push_optional_uuid(&mut output, *project_id);
                output.extend_from_slice(secret_id.as_bytes());
                output.extend_from_slice(&key_version.to_be_bytes());
            }
            Self::UserProviderCredentials {
                organization_id,
                owner_user_id,
                credential_id,
                provider,
                key_version,
            } => {
                output.extend_from_slice(organization_id.as_bytes());
                output.extend_from_slice(owner_user_id.as_bytes());
                output.extend_from_slice(credential_id.as_bytes());
                push_bytes(&mut output, provider.as_bytes());
                output.extend_from_slice(&key_version.to_be_bytes());
            }
            Self::SubjectS3Keys {
                organization_id,
                organization_member_id,
                key_version,
            } => {
                output.extend_from_slice(organization_id.as_bytes());
                output.extend_from_slice(organization_member_id.as_bytes());
                output.extend_from_slice(&key_version.to_be_bytes());
            }
            Self::SshBotKey {
                organization_id,
                key_id,
                key_version,
            } => {
                output.extend_from_slice(organization_id.as_bytes());
                output.extend_from_slice(key_id.as_bytes());
                output.extend_from_slice(&key_version.to_be_bytes());
            }
        }
        output
    }
}

fn push_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
}

fn push_optional_uuid(output: &mut Vec<u8>, value: Option<Uuid>) {
    match value {
        Some(uuid) => {
            output.push(1);
            output.extend_from_slice(uuid.as_bytes());
        }
        None => output.push(0),
    }
}

/// Plaintext secret bytes that zeroize on drop and never appear in `Debug`.
pub struct PlaintextSecret(Zeroizing<Vec<u8>>);

impl PlaintextSecret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Moves the zeroizing buffer without creating an unzeroized copy.
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl PartialEq for PlaintextSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

impl Eq for PlaintextSecret {}

impl fmt::Debug for PlaintextSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PlaintextSecret(<redacted>)")
    }
}

/// Stored envelope fields for one encrypted row.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedSecret {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub dek_encrypted: Vec<u8>,
    pub key_version: u32,
}

impl EncryptedSecret {
    pub fn new(
        ciphertext: Vec<u8>,
        nonce: Vec<u8>,
        dek_encrypted: Vec<u8>,
        key_version: u32,
    ) -> Self {
        Self {
            ciphertext,
            nonce,
            dek_encrypted,
            key_version,
        }
    }
}

impl fmt::Debug for EncryptedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedSecret")
            .field("ciphertext", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("dek_encrypted", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Stable, secret-free backend errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretBackendError {
    Configuration(String),
    InvalidKeyLength { expected: usize, actual: usize },
    InvalidNonceLength { expected: usize, actual: usize },
    InvalidCiphertext,
    InvalidDekLength,
    InvalidKeyVersion(i32),
    UnknownKeyVersion(u32),
    InactiveKeyVersion(u32),
    KeyVersionMismatch { aad: u32, record: u32 },
    AuthenticationFailed,
    RandomFailure,
}

impl fmt::Display for SecretBackendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(reason) => {
                write!(formatter, "secret backend configuration: {reason}")
            }
            Self::InvalidKeyLength { expected, actual } => {
                write!(
                    formatter,
                    "invalid key length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidNonceLength { expected, actual } => {
                write!(
                    formatter,
                    "invalid nonce length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidCiphertext => formatter.write_str("invalid ciphertext envelope"),
            Self::InvalidDekLength => formatter.write_str("invalid wrapped DEK length"),
            Self::InvalidKeyVersion(version) => {
                write!(formatter, "invalid key_version {version}")
            }
            Self::UnknownKeyVersion(version) => {
                write!(formatter, "unknown key_version {version}")
            }
            Self::InactiveKeyVersion(version) => {
                write!(formatter, "key_version {version} is not active")
            }
            Self::KeyVersionMismatch { aad, record } => {
                write!(
                    formatter,
                    "key_version mismatch between AAD ({aad}) and record ({record})"
                )
            }
            Self::AuthenticationFailed => formatter.write_str("secret authentication failed"),
            Self::RandomFailure => formatter.write_str("secret backend random source failed"),
        }
    }
}

impl std::error::Error for SecretBackendError {}

/// Converts a stored PostgreSQL `key_version INT` into the canonical AAD type.
pub fn key_version_from_i32(value: i32) -> Result<u32, SecretBackendError> {
    if value <= 0 {
        return Err(SecretBackendError::InvalidKeyVersion(value));
    }
    u32::try_from(value).map_err(|_| SecretBackendError::InvalidKeyVersion(value))
}

/// Storage backend contract used by the Control Plane and worker services.
pub trait SecretBackend: Send + Sync + fmt::Debug {
    fn active_key_version(&self) -> u32;

    fn encrypt_secret(
        &self,
        aad: &SecretAad,
        plaintext: &[u8],
    ) -> Result<EncryptedSecret, SecretBackendError>;

    fn decrypt_secret(
        &self,
        aad: &SecretAad,
        record: &EncryptedSecret,
    ) -> Result<PlaintextSecret, SecretBackendError>;

    /// Computes a keyed request hash for idempotency records without exposing
    /// KEK material. Implementations derive a domain-separated subkey from the
    /// configured root key material and return `hmac-sha256:<hex>`.
    fn keyed_request_hash(&self, domain: &str, body: &[u8]) -> Result<String, SecretBackendError>;

    /// Re-encrypts `record` under the active key version with a fresh DEK and
    /// nonce. The caller is responsible for persisting the returned envelope.
    fn rotate_secret(
        &self,
        aad: &SecretAad,
        record: &EncryptedSecret,
    ) -> Result<EncryptedSecret, SecretBackendError> {
        let plaintext = self.decrypt_secret(aad, record)?;
        let active = self.active_key_version();
        let rotated_aad = aad.with_key_version(active);
        self.encrypt_secret(&rotated_aad, plaintext.as_bytes())
    }
}

/// Versioned KEK keyring with AES-256-GCM envelope encryption.
///
/// Keys are zeroized on drop and never printed by `Debug`. Reads select the
/// key by the row's `key_version`; writes require the active version and
/// unknown versions fail closed.
pub struct PgEnvelopeSecretBackend {
    keys: BTreeMap<u32, [u8; AES_256_KEY_BYTES]>,
    active_version: u32,
}

impl fmt::Debug for PgEnvelopeSecretBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<u32> = self.keys.keys().copied().collect();
        formatter
            .debug_struct("PgEnvelopeSecretBackend")
            .field("active_version", &self.active_version)
            .field("key_versions", &versions)
            .field("keys", &"<redacted>")
            .finish()
    }
}

impl Drop for PgEnvelopeSecretBackend {
    fn drop(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
    }
}

impl PgEnvelopeSecretBackend {
    pub fn new(
        mut keys: BTreeMap<u32, [u8; AES_256_KEY_BYTES]>,
        active_version: u32,
    ) -> Result<Self, SecretBackendError> {
        let validate = || -> Result<(), SecretBackendError> {
            if active_version == 0 {
                return Err(SecretBackendError::Configuration(
                    "active key version must be positive".to_string(),
                ));
            }
            if keys.is_empty() {
                return Err(SecretBackendError::Configuration(
                    "secret keyring must contain at least one KEK".to_string(),
                ));
            }
            if keys
                .keys()
                .any(|version| *version == 0 || i32::try_from(*version).is_err())
            {
                return Err(SecretBackendError::Configuration(
                    "secret key versions must be positive 32-bit integers".to_string(),
                ));
            }
            if !keys.contains_key(&active_version) {
                return Err(SecretBackendError::Configuration(format!(
                    "active key version {active_version} is not present in the keyring"
                )));
            }
            Ok(())
        };
        if let Err(error) = validate() {
            for key in keys.values_mut() {
                key.zeroize();
            }
            return Err(error);
        }
        Ok(Self {
            keys,
            active_version,
        })
    }

    pub fn key_versions(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    fn key_for_version(
        &self,
        version: u32,
    ) -> Result<&[u8; AES_256_KEY_BYTES], SecretBackendError> {
        self.keys
            .get(&version)
            .ok_or(SecretBackendError::UnknownKeyVersion(version))
    }
}

impl SecretBackend for PgEnvelopeSecretBackend {
    fn active_key_version(&self) -> u32 {
        self.active_version
    }

    fn encrypt_secret(
        &self,
        aad: &SecretAad,
        plaintext: &[u8],
    ) -> Result<EncryptedSecret, SecretBackendError> {
        if aad.key_version() != self.active_version {
            return Err(SecretBackendError::InactiveKeyVersion(aad.key_version()));
        }
        let kek = self.key_for_version(self.active_version)?;
        let aad_bytes = aad.encode();
        let mut dek = generate_dek()?;
        let result = (|| {
            let dek_encrypted = seal_self_contained(kek, &dek, &aad_bytes)?;
            let mut nonce = [0_u8; GCM_NONCE_BYTES];
            fill_random(&mut nonce)?;
            let ciphertext = seal_with_nonce(&dek, &nonce, plaintext, &aad_bytes)?;
            Ok(EncryptedSecret::new(
                ciphertext,
                nonce.to_vec(),
                dek_encrypted,
                self.active_version,
            ))
        })();
        dek.zeroize();
        result
    }

    fn keyed_request_hash(&self, domain: &str, body: &[u8]) -> Result<String, SecretBackendError> {
        let kek = self.key_for_version(self.active_version)?;
        let mut subkey_mac = Hmac::<Sha256>::new_from_slice(kek).map_err(|_| {
            SecretBackendError::Configuration("invalid HMAC key material".to_string())
        })?;
        subkey_mac.update(domain.as_bytes());
        let subkey = Zeroizing::new(subkey_mac.finalize().into_bytes().to_vec());
        let mut mac = Hmac::<Sha256>::new_from_slice(subkey.as_slice()).map_err(|_| {
            SecretBackendError::Configuration("invalid HMAC subkey material".to_string())
        })?;
        mac.update(body);
        let tag = mac.finalize().into_bytes();
        let mut output = String::from("hmac-sha256:");
        for byte in tag {
            use std::fmt::Write as _;
            let _ = write!(output, "{byte:02x}");
        }
        Ok(output)
    }

    fn decrypt_secret(
        &self,
        aad: &SecretAad,
        record: &EncryptedSecret,
    ) -> Result<PlaintextSecret, SecretBackendError> {
        if aad.key_version() != record.key_version {
            return Err(SecretBackendError::KeyVersionMismatch {
                aad: aad.key_version(),
                record: record.key_version,
            });
        }
        let kek = self.key_for_version(record.key_version)?;
        let aad_bytes = aad.encode();
        let dek_plaintext = open_self_contained_bytes(kek, &record.dek_encrypted, &aad_bytes)?;
        let mut dek: [u8; AES_256_KEY_BYTES] = dek_plaintext
            .as_slice()
            .try_into()
            .map_err(|_| SecretBackendError::InvalidDekLength)?;
        let result = open_with_nonce(&dek, &record.nonce, &record.ciphertext, &aad_bytes);
        dek.zeroize();
        result
    }
}

/// Generates a fresh 256-bit DEK.
pub fn generate_dek() -> Result<[u8; AES_256_KEY_BYTES], SecretBackendError> {
    let mut dek = [0_u8; AES_256_KEY_BYTES];
    fill_random(&mut dek)?;
    Ok(dek)
}

fn fill_random(bytes: &mut [u8]) -> Result<(), SecretBackendError> {
    getrandom::fill(bytes).map_err(|_| SecretBackendError::RandomFailure)
}

fn cipher_for_key(key: &[u8; AES_256_KEY_BYTES]) -> Result<Aes256Gcm, SecretBackendError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| SecretBackendError::InvalidKeyLength {
        expected: AES_256_KEY_BYTES,
        actual: AES_256_KEY_BYTES,
    })
}

fn seal_with_nonce(
    key: &[u8; AES_256_KEY_BYTES],
    nonce: &[u8; GCM_NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, SecretBackendError> {
    let cipher = cipher_for_key(key)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SecretBackendError::AuthenticationFailed)
}

fn open_with_nonce(
    key: &[u8; AES_256_KEY_BYTES],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<PlaintextSecret, SecretBackendError> {
    if nonce.len() != GCM_NONCE_BYTES {
        return Err(SecretBackendError::InvalidNonceLength {
            expected: GCM_NONCE_BYTES,
            actual: nonce.len(),
        });
    }
    if ciphertext.len() < GCM_TAG_BYTES {
        return Err(SecretBackendError::InvalidCiphertext);
    }
    let cipher = cipher_for_key(key)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| SecretBackendError::AuthenticationFailed)?;
    Ok(PlaintextSecret::new(plaintext))
}

/// Seals bytes under `key` as a self-contained `nonce || ciphertext || tag`.
fn seal_self_contained(
    key: &[u8; AES_256_KEY_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, SecretBackendError> {
    let mut nonce = [0_u8; GCM_NONCE_BYTES];
    fill_random(&mut nonce)?;
    let ciphertext = seal_with_nonce(key, &nonce, plaintext, aad)?;
    let mut envelope = Vec::with_capacity(GCM_NONCE_BYTES + ciphertext.len());
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Opens a self-contained `nonce || ciphertext || tag` envelope.
pub fn open_self_contained_bytes(
    key: &[u8],
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretBackendError> {
    let mut key_bytes: [u8; AES_256_KEY_BYTES] =
        key.try_into()
            .map_err(|_| SecretBackendError::InvalidKeyLength {
                expected: AES_256_KEY_BYTES,
                actual: key.len(),
            })?;
    if envelope.len() < GCM_NONCE_BYTES + GCM_TAG_BYTES {
        key_bytes.zeroize();
        return Err(SecretBackendError::InvalidCiphertext);
    }
    let (nonce, ciphertext) = envelope.split_at(GCM_NONCE_BYTES);
    let plaintext = open_with_nonce(&key_bytes, nonce, ciphertext, aad);
    key_bytes.zeroize();
    Ok(plaintext?.into_zeroizing())
}

/// Seals bytes under a raw 256-bit key as `nonce || ciphertext || tag`.
pub fn seal_self_contained_bytes(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, SecretBackendError> {
    let mut key_bytes: [u8; AES_256_KEY_BYTES] =
        key.try_into()
            .map_err(|_| SecretBackendError::InvalidKeyLength {
                expected: AES_256_KEY_BYTES,
                actual: key.len(),
            })?;
    let result = seal_self_contained(&key_bytes, plaintext, aad);
    key_bytes.zeroize();
    result
}

/// Wraps a 256-bit subject S3 DEK using the canonical `SubjectS3Keys` AAD.
///
/// The returned envelope is self-contained (`nonce || ciphertext || tag`) so
/// it fits `subject_s3_keys.dek_encrypted` without a separate nonce column.
pub fn wrap_subject_s3_key(
    kek: &[u8],
    organization_id: Uuid,
    organization_member_id: Uuid,
    key_version: u32,
    dek: &[u8],
) -> Result<Vec<u8>, SecretBackendError> {
    if dek.len() != AES_256_KEY_BYTES {
        return Err(SecretBackendError::InvalidDekLength);
    }
    let aad = SecretAad::SubjectS3Keys {
        organization_id,
        organization_member_id,
        key_version,
    };
    seal_self_contained_bytes(kek, dek, &aad.encode())
}

/// Unwraps a subject S3 DEK sealed with [`wrap_subject_s3_key`].
pub fn unwrap_subject_s3_key(
    kek: &[u8],
    organization_id: Uuid,
    organization_member_id: Uuid,
    key_version: u32,
    dek_encrypted: &[u8],
) -> Result<[u8; AES_256_KEY_BYTES], SecretBackendError> {
    let aad = SecretAad::SubjectS3Keys {
        organization_id,
        organization_member_id,
        key_version,
    };
    let plaintext = open_self_contained_bytes(kek, dek_encrypted, &aad.encode())?;
    plaintext
        .as_slice()
        .try_into()
        .map_err(|_| SecretBackendError::InvalidDekLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(
        versions: &[(u32, u8)],
        active: u32,
    ) -> Result<PgEnvelopeSecretBackend, SecretBackendError> {
        let keys: BTreeMap<u32, [u8; AES_256_KEY_BYTES]> = versions
            .iter()
            .map(|(version, fill)| (*version, [*fill; AES_256_KEY_BYTES]))
            .collect();
        PgEnvelopeSecretBackend::new(keys, active)
    }

    fn secrets_aad(version: u32) -> SecretAad {
        SecretAad::Secrets {
            organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
            project_id: Some(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002)),
            secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
            key_version: version,
        }
    }

    fn credentials_aad(version: u32) -> SecretAad {
        SecretAad::UserProviderCredentials {
            organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
            owner_user_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0004),
            credential_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0005),
            provider: "anthropic".to_string(),
            key_version: version,
        }
    }

    fn subject_aad(version: u32) -> SecretAad {
        SecretAad::SubjectS3Keys {
            organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
            organization_member_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0006),
            key_version: version,
        }
    }

    fn ssh_bot_key_aad(version: u32) -> SecretAad {
        SecretAad::SshBotKey {
            organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
            key_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0007),
            key_version: version,
        }
    }

    fn decrypt_fails(backend: &PgEnvelopeSecretBackend, record: &EncryptedSecret, aad: &SecretAad) {
        assert!(
            backend.decrypt_secret(aad, record).is_err(),
            "decryption with wrong AAD must fail"
        );
    }

    #[test]
    fn secret_aad_domains_are_stable_and_distinct() -> Result<(), SecretBackendError> {
        let secrets = secrets_aad(1);
        let credentials = credentials_aad(1);
        let subject = subject_aad(1);
        let ssh_bot_key = ssh_bot_key_aad(1);
        assert_eq!(secrets.encode(), secrets_aad(1).encode());
        assert_eq!(secrets.domain_tag(), DOMAIN_SECRETS);
        assert_eq!(credentials.domain_tag(), DOMAIN_USER_PROVIDER_CREDENTIALS);
        assert_eq!(subject.domain_tag(), DOMAIN_SUBJECT_S3_KEYS);
        assert_eq!(ssh_bot_key.domain_tag(), DOMAIN_SSH_BOT_KEY);
        assert_eq!(ssh_bot_key.encode(), ssh_bot_key_aad(1).encode());
        assert_eq!(ssh_bot_key.key_version(), 1);
        assert_eq!(ssh_bot_key.with_key_version(2).key_version(), 2);
        assert_ne!(
            ssh_bot_key.encode(),
            ssh_bot_key.with_key_version(2).encode()
        );
        assert_eq!(ssh_bot_key.encode(), {
            let mut expected = Vec::new();
            expected.extend_from_slice(&(DOMAIN_SSH_BOT_KEY.len() as u32).to_be_bytes());
            expected.extend_from_slice(DOMAIN_SSH_BOT_KEY);
            expected.extend_from_slice(
                Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001).as_bytes(),
            );
            expected.extend_from_slice(
                Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0007).as_bytes(),
            );
            expected.extend_from_slice(&1_u32.to_be_bytes());
            expected
        });

        match ssh_bot_key.with_key_version(2) {
            SecretAad::SshBotKey {
                organization_id,
                key_id,
                key_version,
            } => {
                assert_eq!(
                    organization_id,
                    Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001)
                );
                assert_eq!(
                    key_id,
                    Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0007)
                );
                assert_eq!(key_version, 2);
            }
            _ => {
                return Err(SecretBackendError::Configuration(
                    "unexpected variant".into(),
                ));
            }
        }
        let all = [secrets, credentials, subject, ssh_bot_key];
        for (index, source) in all.iter().enumerate() {
            for (other_index, target) in all.iter().enumerate() {
                if index != other_index {
                    assert_ne!(source.domain_tag(), target.domain_tag());
                    assert_ne!(source.encode(), target.encode());
                }
            }
        }

        let backend = backend(&[(1, 0x11)], 1)?;
        let plaintext = b"same plaintext across domains";
        for source in &all {
            let record = backend.encrypt_secret(source, plaintext)?;
            for target in &all {
                if target.domain_tag() != source.domain_tag() {
                    decrypt_fails(&backend, &record, target);
                } else {
                    assert_eq!(
                        backend.decrypt_secret(target, &record)?.as_bytes(),
                        plaintext
                    );
                }
            }
        }
        let ssh_record = backend.encrypt_secret(&ssh_bot_key_aad(1), plaintext)?;
        assert_eq!(
            backend.decrypt_secret(&secrets_aad(1), &ssh_record),
            Err(SecretBackendError::AuthenticationFailed)
        );
        assert_eq!(
            backend.decrypt_secret(&credentials_aad(1), &ssh_record),
            Err(SecretBackendError::AuthenticationFailed)
        );
        assert_eq!(
            backend.decrypt_secret(&subject_aad(1), &ssh_record),
            Err(SecretBackendError::AuthenticationFailed)
        );
        let secrets_record = backend.encrypt_secret(&secrets_aad(1), plaintext)?;
        assert_eq!(
            backend.decrypt_secret(&ssh_bot_key_aad(1), &secrets_record),
            Err(SecretBackendError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn secret_aad_field_binding_rejects_wrong_fields() -> Result<(), SecretBackendError> {
        let backend = backend(&[(1, 0x22)], 1)?;
        let plaintext = b"field-binding-canary";

        let secrets = secrets_aad(1);
        let record = backend.encrypt_secret(&secrets, plaintext)?;
        let mutations = [
            SecretAad::Secrets {
                organization_id: Uuid::from_u128(9),
                project_id: Some(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002)),
                secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
                key_version: 1,
            },
            SecretAad::Secrets {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                project_id: None,
                secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
                key_version: 1,
            },
            SecretAad::Secrets {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                project_id: Some(Uuid::from_u128(9)),
                secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
                key_version: 1,
            },
            SecretAad::Secrets {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                project_id: Some(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002)),
                secret_id: Uuid::from_u128(9),
                key_version: 1,
            },
            SecretAad::Secrets {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                project_id: Some(Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002)),
                secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
                key_version: 2,
            },
        ];
        for mutated in &mutations {
            decrypt_fails(&backend, &record, mutated);
        }
        let none_project = SecretAad::Secrets {
            organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
            project_id: None,
            secret_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0003),
            key_version: 1,
        };
        let none_record = backend.encrypt_secret(&none_project, plaintext)?;
        let some_project = none_project.with_key_version(1);
        let some_project = match some_project {
            SecretAad::Secrets {
                organization_id,
                secret_id,
                key_version,
                ..
            } => SecretAad::Secrets {
                organization_id,
                project_id: Some(Uuid::from_u128(7)),
                secret_id,
                key_version,
            },
            _ => {
                return Err(SecretBackendError::Configuration(
                    "unexpected variant".into(),
                ));
            }
        };
        decrypt_fails(&backend, &none_record, &some_project);

        let credentials = credentials_aad(1);
        let record = backend.encrypt_secret(&credentials, plaintext)?;
        let credential_mutations = [
            SecretAad::UserProviderCredentials {
                organization_id: Uuid::from_u128(9),
                owner_user_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0004),
                credential_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0005),
                provider: "anthropic".to_string(),
                key_version: 1,
            },
            SecretAad::UserProviderCredentials {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                owner_user_id: Uuid::from_u128(9),
                credential_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0005),
                provider: "anthropic".to_string(),
                key_version: 1,
            },
            SecretAad::UserProviderCredentials {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                owner_user_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0004),
                credential_id: Uuid::from_u128(9),
                provider: "anthropic".to_string(),
                key_version: 1,
            },
            SecretAad::UserProviderCredentials {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                owner_user_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0004),
                credential_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0005),
                provider: "openai".to_string(),
                key_version: 1,
            },
            SecretAad::UserProviderCredentials {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                owner_user_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0004),
                credential_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0005),
                provider: "anthropic".to_string(),
                key_version: 2,
            },
        ];
        for mutated in &credential_mutations {
            decrypt_fails(&backend, &record, mutated);
        }

        let subject = subject_aad(1);
        let record = backend.encrypt_secret(&subject, plaintext)?;
        let subject_mutations = [
            SecretAad::SubjectS3Keys {
                organization_id: Uuid::from_u128(9),
                organization_member_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0006),
                key_version: 1,
            },
            SecretAad::SubjectS3Keys {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                organization_member_id: Uuid::from_u128(9),
                key_version: 1,
            },
            SecretAad::SubjectS3Keys {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                organization_member_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0006),
                key_version: 2,
            },
        ];
        for mutated in &subject_mutations {
            decrypt_fails(&backend, &record, mutated);
        }

        let ssh_bot_key = ssh_bot_key_aad(1);
        let record = backend.encrypt_secret(&ssh_bot_key, plaintext)?;
        let ssh_bot_key_mutations = [
            SecretAad::SshBotKey {
                organization_id: Uuid::from_u128(9),
                key_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0007),
                key_version: 1,
            },
            SecretAad::SshBotKey {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                key_id: Uuid::from_u128(9),
                key_version: 1,
            },
            SecretAad::SshBotKey {
                organization_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001),
                key_id: Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0007),
                key_version: 2,
            },
        ];
        for mutated in &ssh_bot_key_mutations {
            decrypt_fails(&backend, &record, mutated);
        }
        Ok(())
    }

    #[test]
    fn envelope_encrypt_decrypt_roundtrip_and_tamper() -> Result<(), SecretBackendError> {
        let backend = backend(&[(1, 0x33)], 1)?;
        for aad in [
            secrets_aad(1),
            credentials_aad(1),
            subject_aad(1),
            ssh_bot_key_aad(1),
        ] {
            let plaintext = b"roundtrip secret value";
            let record = backend.encrypt_secret(&aad, plaintext)?;
            assert_eq!(backend.decrypt_secret(&aad, &record)?.as_bytes(), plaintext);
            assert_eq!(record.key_version, 1);
            assert_eq!(record.nonce.len(), GCM_NONCE_BYTES);
            assert_eq!(record.ciphertext.len(), plaintext.len() + GCM_TAG_BYTES);
            assert_eq!(record.dek_encrypted.len(), WRAPPED_DEK_BYTES);

            let mut bad_ciphertext = record.clone();
            bad_ciphertext.ciphertext[0] ^= 0x01;
            assert!(backend.decrypt_secret(&aad, &bad_ciphertext).is_err());

            let mut bad_tag = record.clone();
            let last = bad_tag.ciphertext.len() - 1;
            bad_tag.ciphertext[last] ^= 0x01;
            assert!(backend.decrypt_secret(&aad, &bad_tag).is_err());

            let mut bad_nonce = record.clone();
            bad_nonce.nonce[0] ^= 0x01;
            assert!(backend.decrypt_secret(&aad, &bad_nonce).is_err());

            let mut bad_dek = record.clone();
            bad_dek.dek_encrypted[GCM_NONCE_BYTES + 3] ^= 0x01;
            assert!(backend.decrypt_secret(&aad, &bad_dek).is_err());

            let mut truncated = record.clone();
            truncated.ciphertext.truncate(3);
            assert!(backend.decrypt_secret(&aad, &truncated).is_err());

            let mut extended = record.clone();
            extended.ciphertext.push(0);
            assert!(backend.decrypt_secret(&aad, &extended).is_err());

            let other = backend.encrypt_secret(&aad, b"another secret")?;
            let mut swapped = record.clone();
            swapped.ciphertext = other.ciphertext.clone();
            swapped.nonce = other.nonce.clone();
            assert!(backend.decrypt_secret(&aad, &swapped).is_err());

            let second = backend.encrypt_secret(&aad, plaintext)?;
            assert_ne!(record.ciphertext, second.ciphertext);
            assert_ne!(record.nonce, second.nonce);
            assert_ne!(record.dek_encrypted, second.dek_encrypted);
        }
        Ok(())
    }

    #[test]
    fn keyring_rotation_reads_old_writes_active_and_rejects_unknown_version()
    -> Result<(), SecretBackendError> {
        let old_backend = backend(&[(1, 0x44)], 1)?;
        let aad_v1 = secrets_aad(1);
        let old_record = old_backend.encrypt_secret(&aad_v1, b"rotate-me")?;
        assert_eq!(old_record.key_version, 1);

        let rotated_backend = backend(&[(1, 0x44), (2, 0x55)], 2)?;
        assert_eq!(rotated_backend.active_key_version(), 2);
        assert_eq!(
            rotated_backend
                .decrypt_secret(&aad_v1, &old_record)?
                .as_bytes(),
            b"rotate-me"
        );
        let aad_v2 = secrets_aad(2);
        let new_record = rotated_backend.encrypt_secret(&aad_v2, b"new-write")?;
        assert_eq!(new_record.key_version, 2);
        assert_eq!(
            rotated_backend
                .decrypt_secret(&aad_v2, &new_record)?
                .as_bytes(),
            b"new-write"
        );
        assert_eq!(
            rotated_backend.encrypt_secret(&aad_v1, b"inactive"),
            Err(SecretBackendError::InactiveKeyVersion(1))
        );

        let rotated = rotated_backend.rotate_secret(&aad_v1, &old_record)?;
        assert_eq!(rotated.key_version, 2);
        assert_ne!(rotated.ciphertext, old_record.ciphertext);
        assert_ne!(rotated.nonce, old_record.nonce);
        assert_ne!(rotated.dek_encrypted, old_record.dek_encrypted);
        assert_eq!(
            rotated_backend
                .decrypt_secret(&aad_v2, &rotated)?
                .as_bytes(),
            b"rotate-me"
        );

        let ssh_bot_key_v1 = ssh_bot_key_aad(1);
        let ssh_bot_key_old = old_backend.encrypt_secret(&ssh_bot_key_v1, b"ssh-key-canary")?;
        let ssh_bot_key_rotated =
            rotated_backend.rotate_secret(&ssh_bot_key_v1, &ssh_bot_key_old)?;
        assert_eq!(ssh_bot_key_rotated.key_version, 2);
        assert_eq!(
            rotated_backend
                .decrypt_secret(&ssh_bot_key_aad(2), &ssh_bot_key_rotated)?
                .as_bytes(),
            b"ssh-key-canary"
        );
        assert!(matches!(
            rotated_backend.decrypt_secret(&secrets_aad(2), &ssh_bot_key_rotated),
            Err(SecretBackendError::AuthenticationFailed)
        ));

        let unknown_aad = secrets_aad(9);
        let mut unknown_record = old_record.clone();
        unknown_record.key_version = 9;
        assert_eq!(
            rotated_backend.decrypt_secret(&unknown_aad, &unknown_record),
            Err(SecretBackendError::UnknownKeyVersion(9))
        );
        let no_v1 = backend(&[(2, 0x55)], 2)?;
        assert_eq!(
            no_v1.decrypt_secret(&aad_v1, &old_record),
            Err(SecretBackendError::UnknownKeyVersion(1))
        );
        let no_active =
            PgEnvelopeSecretBackend::new(BTreeMap::from([(1, [0x44; AES_256_KEY_BYTES])]), 2);
        assert!(matches!(
            no_active,
            Err(SecretBackendError::Configuration(_))
        ));
        let empty = PgEnvelopeSecretBackend::new(BTreeMap::new(), 1);
        assert!(matches!(empty, Err(SecretBackendError::Configuration(_))));
        Ok(())
    }

    #[test]
    fn secret_errors_and_debug_output_redact_material() -> Result<(), SecretBackendError> {
        let backend = backend(&[(1, 0x66)], 1)?;
        let canary = b"CANARY-PLAINTEXT-DO-NOT-PRINT";
        let record = backend.encrypt_secret(&secrets_aad(1), canary)?;
        let plaintext = backend.decrypt_secret(&secrets_aad(1), &record)?;
        let canary_text = String::from_utf8_lossy(canary).to_string();
        let key_text = "102, 102, 102";
        for rendered in [
            format!("{backend:?}"),
            format!("{record:?}"),
            format!("{plaintext:?}"),
            format!("{:?}", secrets_aad(1)),
            format!("{:?}", backend.active_key_version()),
        ] {
            assert!(!rendered.contains(&canary_text));
            assert!(!rendered.contains(key_text));
        }
        let errors = [
            SecretBackendError::Configuration("bad config".to_string()),
            SecretBackendError::InvalidKeyLength {
                expected: 32,
                actual: 31,
            },
            SecretBackendError::InvalidNonceLength {
                expected: 12,
                actual: 3,
            },
            SecretBackendError::InvalidCiphertext,
            SecretBackendError::InvalidDekLength,
            SecretBackendError::InvalidKeyVersion(0),
            SecretBackendError::UnknownKeyVersion(9),
            SecretBackendError::InactiveKeyVersion(1),
            SecretBackendError::KeyVersionMismatch { aad: 1, record: 2 },
            SecretBackendError::AuthenticationFailed,
            SecretBackendError::RandomFailure,
        ];
        for error in &errors {
            let rendered = format!("{error} {:?}", error);
            assert!(!rendered.contains(&canary_text));
            assert!(!rendered.contains("CANARY"));
            assert!(!rendered.contains(key_text));
        }
        assert_eq!(format!("{plaintext:?}"), "PlaintextSecret(<redacted>)");
        assert_eq!(plaintext.into_zeroizing().as_slice(), canary);
        Ok(())
    }

    #[test]
    fn subject_s3_key_envelope_is_self_contained_and_domain_bound() -> Result<(), SecretBackendError>
    {
        let kek = [0x77_u8; AES_256_KEY_BYTES];
        let organization_id = Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0001);
        let member_id = Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0006);
        let dek = generate_dek()?;
        let wrapped = wrap_subject_s3_key(&kek, organization_id, member_id, 1, &dek)?;
        assert_eq!(
            wrapped.len(),
            GCM_NONCE_BYTES + AES_256_KEY_BYTES + GCM_TAG_BYTES
        );
        let unwrapped = unwrap_subject_s3_key(&kek, organization_id, member_id, 1, &wrapped)?;
        assert_eq!(unwrapped, dek);
        assert!(
            unwrap_subject_s3_key(&kek, organization_id, Uuid::from_u128(9), 1, &wrapped).is_err()
        );
        assert!(unwrap_subject_s3_key(&kek, Uuid::from_u128(9), member_id, 1, &wrapped).is_err());
        assert!(unwrap_subject_s3_key(&kek, organization_id, member_id, 2, &wrapped).is_err());

        let wrong_domain_aad = SecretAad::Secrets {
            organization_id,
            project_id: None,
            secret_id: member_id,
            key_version: 1,
        };
        assert!(open_self_contained_bytes(&kek, &wrapped, &wrong_domain_aad.encode()).is_err());
        let credentials_aad = credentials_aad(1);
        assert!(open_self_contained_bytes(&kek, &wrapped, &credentials_aad.encode()).is_err());
        let mut tampered = wrapped.clone();
        tampered[0] ^= 0x01;
        assert!(unwrap_subject_s3_key(&kek, organization_id, member_id, 1, &tampered).is_err());
        Ok(())
    }

    #[test]
    fn keyed_request_hash_is_domain_and_key_bound() -> Result<(), SecretBackendError> {
        let backend = backend(&[(1, 0x25)], 1)?;
        let other_key = backend_with_same_shape()?;
        let first = backend.keyed_request_hash("xfeat.test.domain.v1", b"body")?;
        let second = backend.keyed_request_hash("xfeat.test.domain.v1", b"body")?;
        assert_eq!(first, second);
        assert!(first.starts_with("hmac-sha256:"));
        assert_ne!(
            first,
            backend.keyed_request_hash("xfeat.test.other.v1", b"body")?
        );
        assert_ne!(
            first,
            backend.keyed_request_hash("xfeat.test.domain.v1", b"other")?
        );
        assert_ne!(
            first,
            other_key.keyed_request_hash("xfeat.test.domain.v1", b"body")?
        );
        assert_ne!(
            first,
            format!("sha256:{}", {
                use sha2::Digest as _;
                let digest = Sha256::digest(b"body");
                let mut hex = String::new();
                for byte in digest {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{byte:02x}");
                }
                hex
            })
        );
        Ok(())
    }

    fn backend_with_same_shape() -> Result<PgEnvelopeSecretBackend, SecretBackendError> {
        let keys: BTreeMap<u32, [u8; AES_256_KEY_BYTES]> =
            BTreeMap::from([(1, [0x26; AES_256_KEY_BYTES])]);
        PgEnvelopeSecretBackend::new(keys, 1)
    }
}
