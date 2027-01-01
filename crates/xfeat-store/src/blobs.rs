//! Envelope encryption helpers for per-subject S3 blobs.
//!
//! A random 256-bit data-encryption key (DEK) is generated per subject,
//! wrapped by the deployment KEK, and stored in `subject_s3_keys`. Personal
//! blobs are encrypted with the DEK and never deduplicated across subjects.
//! Destroying the wrapped DEK is the crypto-shredding step.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use xfeat_secrets::{key_version_from_i32, unwrap_subject_s3_key, wrap_subject_s3_key};

use crate::s3::S3Error;

const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;
const DEK_LENGTH: usize = 32;

fn random_array<const N: usize>() -> Result<[u8; N], S3Error> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(|error| S3Error::Crypto(format!("getrandom: {error}")))?;
    Ok(bytes)
}

fn validate_key_length(key: &[u8]) -> Result<(), S3Error> {
    if key.len() != DEK_LENGTH {
        return Err(S3Error::Crypto(format!(
            "expected {DEK_LENGTH}-byte key, got {} bytes",
            key.len()
        )));
    }
    Ok(())
}

/// Generates a fresh 256-bit subject DEK.
pub fn generate_subject_dek() -> Result<[u8; DEK_LENGTH], S3Error> {
    xfeat_secrets::generate_dek()
        .map_err(|error| S3Error::Crypto(format!("subject DEK generation failed: {error}")))
}

fn fresh_nonce() -> Result<[u8; NONCE_LENGTH], S3Error> {
    random_array::<NONCE_LENGTH>()
}

// ChaCha20-Poly1305 is retained only for personal blob payloads (worker
// snapshots) per ADR-0019. Subject DEK wrapping above uses the canonical
// AES-256-GCM `SubjectS3Keys` helpers from `xfeat-secrets`.
fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    validate_key_length(key)?;
    let nonce_bytes = fresh_nonce()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| S3Error::Crypto("encryption failed".to_string()))?;
    let mut payload = Vec::with_capacity(NONCE_LENGTH + ciphertext.len());
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

fn open(key: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    validate_key_length(key)?;
    if ciphertext.len() < NONCE_LENGTH + TAG_LENGTH {
        return Err(S3Error::Crypto(
            "ciphertext is shorter than nonce and tag".to_string(),
        ));
    }
    let (nonce_bytes, body) = ciphertext.split_at(NONCE_LENGTH);
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(nonce, Payload { msg: body, aad })
        .map_err(|_| S3Error::Crypto("decryption failed: key destroyed or payload tampered".into()))
}

/// Wraps a subject DEK with the deployment KEK, binding it to
/// `(organization_id, organization_member_id, key_version)` through the
/// canonical `xfeat-secrets` `SubjectS3Keys` AAD and AES-256-GCM envelope.
/// The returned envelope is self-contained (`nonce || ciphertext || tag`).
pub fn wrap_subject_dek(
    kek: &[u8],
    organization_id: uuid::Uuid,
    organization_member_id: uuid::Uuid,
    key_version: i32,
    dek: &[u8],
) -> Result<Vec<u8>, S3Error> {
    let key_version = key_version_from_i32(key_version)
        .map_err(|error| S3Error::Crypto(format!("subject DEK wrap failed: {error}")))?;
    wrap_subject_s3_key(
        kek,
        organization_id,
        organization_member_id,
        key_version,
        dek,
    )
    .map_err(|error| S3Error::Crypto(format!("subject DEK wrap failed: {error}")))
}

/// Unwraps a subject DEK. Fails closed when the key was destroyed (no
/// ciphertext) or the envelope/AAD does not match.
pub fn unwrap_subject_dek(
    kek: &[u8],
    organization_id: uuid::Uuid,
    organization_member_id: uuid::Uuid,
    key_version: i32,
    dek_encrypted: &[u8],
) -> Result<[u8; DEK_LENGTH], S3Error> {
    let key_version = key_version_from_i32(key_version)
        .map_err(|error| S3Error::Crypto(format!("subject DEK unwrap failed: {error}")))?;
    unwrap_subject_s3_key(
        kek,
        organization_id,
        organization_member_id,
        key_version,
        dek_encrypted,
    )
    .map_err(|error| S3Error::Crypto(format!("subject DEK unwrap failed: {error}")))
}

/// Encrypts a personal blob with the subject DEK and its AAD.
pub fn encrypt_blob(dek: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    seal(dek, plaintext, aad)
}

/// Decrypts a personal blob with the subject DEK and its AAD.
pub fn decrypt_blob(dek: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    open(dek, ciphertext, aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_aad_binding() -> Result<(), S3Error> {
        let kek = [7_u8; 32];
        let organization_id = uuid::Uuid::now_v7();
        let member_id = uuid::Uuid::now_v7();
        let dek = generate_subject_dek()?;
        let wrapped = wrap_subject_dek(&kek, organization_id, member_id, 1, &dek)?;
        let unwrapped = unwrap_subject_dek(&kek, organization_id, member_id, 1, &wrapped)?;
        assert_eq!(unwrapped, dek);
        assert!(
            unwrap_subject_dek(&kek, organization_id, member_id, 2, &wrapped).is_err(),
            "wrong key version must fail"
        );

        let plaintext = b"pty transcript with personal data";
        let aad = b"s3:organizations/example/pty.record";
        let ciphertext = encrypt_blob(&dek, plaintext, aad)?;
        assert_ne!(ciphertext, plaintext);
        let decrypted = decrypt_blob(&dek, &ciphertext, aad)?;
        assert_eq!(decrypted, plaintext);
        assert!(
            decrypt_blob(&dek, &ciphertext, b"other-aad").is_err(),
            "wrong AAD must fail"
        );
        Ok(())
    }
    #[test]
    fn subject_dek_envelope_is_self_contained_and_aes_gcm_domain_bound() -> Result<(), S3Error> {
        let kek = [9_u8; 32];
        let organization_id = uuid::Uuid::now_v7();
        let member_id = uuid::Uuid::now_v7();
        let dek = generate_subject_dek()?;
        let wrapped = wrap_subject_dek(&kek, organization_id, member_id, 1, &dek)?;
        assert_eq!(wrapped.len(), 12 + 32 + 16);
        assert_eq!(
            unwrap_subject_dek(&kek, organization_id, member_id, 1, &wrapped)?,
            dek
        );
        assert!(
            unwrap_subject_dek(&kek, organization_id, uuid::Uuid::now_v7(), 1, &wrapped).is_err()
        );
        assert!(unwrap_subject_dek(&kek, organization_id, member_id, 2, &wrapped).is_err());
        assert!(wrap_subject_dek(&kek, organization_id, member_id, 0, &dek).is_err());
        Ok(())
    }
}
