//! Cryptographically secure tokens, hashing, PKCE and refresh-token encryption.

use std::fmt;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use super::error::AuthError;

pub const SESSION_COOKIE_DEFAULT: &str = "xfeat_bff_session";
pub const CSRF_COOKIE_DEFAULT: &str = "xfeat_csrf";
pub const REFRESH_TOKEN_KEY_VERSION: i32 = 1;

pub fn random_bytes(length: usize) -> Result<Vec<u8>, AuthError> {
    let mut bytes = vec![0_u8; length];
    getrandom::fill(&mut bytes).map_err(|error| AuthError::internal(error.to_string()))?;
    Ok(bytes)
}

pub fn random_token() -> Result<String, AuthError> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes(32)?))
}

pub fn random_hex_token() -> Result<String, AuthError> {
    let bytes = random_bytes(32)?;
    Ok(hex_lower(&bytes))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    hex_lower(&digest)
}

pub fn base64url_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|error| AuthError::invalid_token().with_reason(error.to_string()))
}

pub fn constant_time_equals_hex(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq;
    if left.len() != right.len() {
        return false;
    }
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

pub fn pkce_challenge(code_verifier: &str) -> String {
    base64url_encode(Sha256::digest(code_verifier.as_bytes()).as_slice())
}

/// AES-256-GCM KEK for `bff_sessions.refresh_token_encrypted`; AAD is the current
/// `session_id_sha256` so ciphertext cannot be moved to another session row.
pub struct RefreshTokenCipher {
    key: [u8; 32],
}

impl fmt::Debug for RefreshTokenCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshTokenCipher")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl RefreshTokenCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn encrypt(
        &self,
        plaintext: &[u8],
        session_id_sha256: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), AuthError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let nonce_bytes = random_bytes(12)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: session_id_sha256.as_bytes(),
                },
            )
            .map_err(|_| AuthError::internal("refresh token encryption failed"))?;
        Ok((ciphertext, nonce_bytes))
    }

    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        nonce_bytes: &[u8],
        session_id_sha256: &str,
    ) -> Result<Vec<u8>, AuthError> {
        if nonce_bytes.len() != 12 {
            return Err(AuthError::internal("invalid refresh token nonce"));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: session_id_sha256.as_bytes(),
                },
            )
            .map_err(|_| AuthError::internal("refresh token decryption failed"))
    }
}

impl Drop for RefreshTokenCipher {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_token_cipher_binds_aad() -> Result<(), AuthError> {
        let cipher = RefreshTokenCipher::new([0x11; 32]);
        let (ciphertext, nonce) = cipher.encrypt(b"refresh-secret", "session-a")?;
        assert_ne!(ciphertext, b"refresh-secret");
        assert_eq!(
            cipher.decrypt(&ciphertext, &nonce, "session-a")?,
            b"refresh-secret"
        );
        assert!(cipher.decrypt(&ciphertext, &nonce, "session-b").is_err());
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(cipher.decrypt(&tampered, &nonce, "session-a").is_err());
        Ok(())
    }

    #[test]
    fn hex_lower_formats_lowercase_two_digit_bytes() {
        assert_eq!(hex_lower(&[]), "");
        assert_eq!(hex_lower(&[0x00]), "00");
        assert_eq!(hex_lower(&[0x0f, 0xa5, 0xff]), "0fa5ff");
        assert_eq!(hex_lower(b"abc"), "616263");
    }

    #[test]
    fn sha256_hex_matches_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn pkce_challenge_is_s256_base64url() -> Result<(), AuthError> {
        let verifier = random_token()?;
        assert_eq!(verifier.len(), 43);
        let challenge = pkce_challenge(&verifier);
        assert_ne!(verifier, challenge);
        assert_eq!(challenge.len(), 43);
        assert!(!challenge.contains('='));
        Ok(())
    }
}
