//! Envelope encryption helpers for per-subject S3 blobs.
//!
//! A random 256-bit data-encryption key (DEK) is generated per subject,
//! wrapped by the deployment KEK, and stored in `subject_s3_keys`. Personal
//! blobs are encrypted with the DEK and never deduplicated across subjects.
//! Destroying the wrapped DEK is the crypto-shredding step.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use crate::s3::S3Error;

const NONCE_LENGTH: usize = 12;
const DEK_LENGTH: usize = 32;

/// Generates a fresh 256-bit subject DEK.
pub fn generate_subject_dek() -> Result<[u8; DEK_LENGTH], S3Error> {
    let mut dek = [0_u8; DEK_LENGTH];
    getrandom::fill(&mut dek).map_err(|error| S3Error::Crypto(format!("getrandom: {error}")))?;
    Ok(dek)
}

fn fresh_nonce() -> Result<[u8; NONCE_LENGTH], S3Error> {
    let mut nonce = [0_u8; NONCE_LENGTH];
    getrandom::fill(&mut nonce).map_err(|error| S3Error::Crypto(format!("getrandom: {error}")))?;
    Ok(nonce)
}

fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    if key.len() != DEK_LENGTH {
        return Err(S3Error::Crypto(format!(
            "expected {DEK_LENGTH}-byte key, got {} bytes",
            key.len()
        )));
    }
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
    if key.len() != DEK_LENGTH {
        return Err(S3Error::Crypto(format!(
            "expected {DEK_LENGTH}-byte key, got {} bytes",
            key.len()
        )));
    }
    if ciphertext.len() < NONCE_LENGTH + 16 {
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
/// `(organization_id, organization_member_id, key_version)` through AAD.
pub fn wrap_subject_dek(
    kek: &[u8],
    organization_id: uuid::Uuid,
    organization_member_id: uuid::Uuid,
    key_version: i32,
    dek: &[u8],
) -> Result<Vec<u8>, S3Error> {
    let aad = subject_aad(organization_id, organization_member_id, key_version);
    seal(kek, dek, aad.as_bytes())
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
    let aad = subject_aad(organization_id, organization_member_id, key_version);
    let plaintext = open(kek, dek_encrypted, aad.as_bytes())?;
    let dek: [u8; DEK_LENGTH] = plaintext
        .try_into()
        .map_err(|_| S3Error::Crypto("unwrapped DEK has invalid length".to_string()))?;
    Ok(dek)
}

/// Encrypts a personal blob with the subject DEK and its AAD.
pub fn encrypt_blob(dek: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    seal(dek, plaintext, aad)
}

/// Decrypts a personal blob with the subject DEK and its AAD.
pub fn decrypt_blob(dek: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, S3Error> {
    open(dek, ciphertext, aad)
}

fn subject_aad(
    organization_id: uuid::Uuid,
    organization_member_id: uuid::Uuid,
    key_version: i32,
) -> String {
    format!("{organization_id}:{organization_member_id}:{key_version}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_aad_binding() {
        let kek = [7_u8; 32];
        let organization_id = uuid::Uuid::now_v7();
        let member_id = uuid::Uuid::now_v7();
        let dek = generate_subject_dek();
        assert!(dek.is_ok());
        let dek = match dek {
            Ok(dek) => dek,
            Err(error) => panic!("dek generation failed: {error}"),
        };
        let wrapped = wrap_subject_dek(&kek, organization_id, member_id, 1, &dek);
        assert!(wrapped.is_ok());
        let wrapped = match wrapped {
            Ok(wrapped) => wrapped,
            Err(error) => panic!("wrap failed: {error}"),
        };
        let unwrapped = unwrap_subject_dek(&kek, organization_id, member_id, 1, &wrapped);
        assert!(unwrapped.is_ok());
        if let Ok(unwrapped) = unwrapped {
            assert_eq!(unwrapped, dek);
        }
        assert!(
            unwrap_subject_dek(&kek, organization_id, member_id, 2, &wrapped).is_err(),
            "wrong key version must fail"
        );

        let plaintext = b"pty transcript with personal data";
        let aad = b"s3:organizations/example/pty.record";
        let ciphertext = encrypt_blob(&dek, plaintext, aad);
        assert!(ciphertext.is_ok());
        let ciphertext = match ciphertext {
            Ok(ciphertext) => ciphertext,
            Err(error) => panic!("encrypt failed: {error}"),
        };
        assert_ne!(ciphertext, plaintext);
        let decrypted = decrypt_blob(&dek, &ciphertext, aad);
        assert!(decrypted.is_ok());
        if let Ok(decrypted) = decrypted {
            assert_eq!(decrypted, plaintext);
        }
        assert!(
            decrypt_blob(&dek, &ciphertext, b"other-aad").is_err(),
            "wrong AAD must fail"
        );
    }
}
