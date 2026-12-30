//! Run-Scoped JWT (Ed25519) signing and zero-downtime key rotation.
//!
//! Tokens carry `alg`/`kid` agility (allowlist `EdDSA` for v1.0), a short
//! `exp` (TTL = run `timeout_sec`) and the authoritative `fencing_token`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xfeat_core::{OrganizationId, OrganizationMemberId, RunId};

pub const RUN_SCOPED_JWT_ALGORITHM: &str = "EdDSA";
pub const RUN_SCOPED_JWT_ISSUER: &str = "xfeat-server";
pub const RUN_SCOPED_JWT_AUDIENCE: &str = "xfeat-run-scoped";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunJwtError {
    Validation(String),
    UnknownKey(String),
    InvalidAlgorithm(String),
    InvalidSignature,
    Expired,
    RunIdMismatch,
    FencingMismatch { expected: u64, actual: u64 },
    Crypto(String),
}

impl fmt::Display for RunJwtError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(reason) => {
                write!(formatter, "run-scoped JWT validation error: {reason}")
            }
            Self::UnknownKey(kid) => write!(formatter, "unknown run-scoped JWT key id {kid}"),
            Self::InvalidAlgorithm(alg) => {
                write!(formatter, "disallowed run-scoped JWT algorithm: {alg}")
            }
            Self::InvalidSignature => write!(formatter, "invalid run-scoped JWT signature"),
            Self::Expired => write!(formatter, "run-scoped JWT is expired"),
            Self::RunIdMismatch => write!(formatter, "run-scoped JWT belongs to another run"),
            Self::FencingMismatch { expected, actual } => write!(
                formatter,
                "run-scoped JWT fencing token mismatch: expected {expected}, got {actual}"
            ),
            Self::Crypto(reason) => write!(formatter, "run-scoped JWT crypto error: {reason}"),
        }
    }
}

impl std::error::Error for RunJwtError {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScopedJwtClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub run_id: RunId,
    pub organization_id: OrganizationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_member_id: Option<OrganizationMemberId>,
    pub fencing_token: u64,
    pub permissions: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

impl RunScopedJwtClaims {
    pub fn new(
        run_id: RunId,
        organization_id: OrganizationId,
        fencing_token: u64,
        permissions: Vec<String>,
        timeout: Duration,
        now: DateTime<Utc>,
    ) -> Result<Self, RunJwtError> {
        let ttl_seconds = i64::try_from(timeout.as_secs())
            .map_err(|error| RunJwtError::Validation(error.to_string()))?;
        if ttl_seconds <= 0 {
            return Err(RunJwtError::Validation(
                "timeout must be positive".to_string(),
            ));
        }
        let iat = now.timestamp();
        let mut permissions = permissions;
        permissions.sort();
        permissions.dedup();
        Ok(Self {
            iss: RUN_SCOPED_JWT_ISSUER.to_string(),
            aud: RUN_SCOPED_JWT_AUDIENCE.to_string(),
            sub: run_id.to_string(),
            run_id,
            organization_id,
            organization_member_id: None,
            fencing_token,
            permissions,
            iat,
            exp: iat.saturating_add(ttl_seconds),
            jti: Uuid::now_v7().to_string(),
        })
    }

    /// Builds a Run-Scoped JWT bound additionally to the triggering
    /// `organization_member_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_bound(
        run_id: RunId,
        organization_id: OrganizationId,
        organization_member_id: OrganizationMemberId,
        fencing_token: u64,
        permissions: Vec<String>,
        timeout: Duration,
        now: DateTime<Utc>,
    ) -> Result<Self, RunJwtError> {
        let mut claims = Self::new(
            run_id,
            organization_id,
            fencing_token,
            permissions,
            timeout,
            now,
        )?;
        claims.organization_member_id = Some(organization_member_id);
        Ok(claims)
    }

    pub fn remaining_seconds(&self, now: DateTime<Utc>) -> i64 {
        self.exp.saturating_sub(now.timestamp())
    }
}

/// `permissions = user_role_scopes ∩ agent_grants.allowed_scopes`.
pub fn intersect_permissions(
    user_role_scopes: &[String],
    allowed_scopes: &[String],
) -> Vec<String> {
    let allowed: std::collections::HashSet<&str> =
        allowed_scopes.iter().map(String::as_str).collect();
    let mut result: Vec<String> = user_role_scopes
        .iter()
        .filter(|scope| allowed.contains(scope.as_str()))
        .cloned()
        .collect();
    result.sort();
    result.dedup();
    result
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Clone, Debug)]
struct KeyRecord {
    kid: String,
    key: SigningKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRunScopedJwt {
    pub claims: RunScopedJwtClaims,
    pub kid: String,
}

/// Ed25519 key ring with one active signing key and retained verification
/// keys for overlap. Old keys are retired explicitly after grace period;
/// private key material zeroizes on drop through `SigningKey`.
pub struct RunScopedJwtKeyRing {
    active: KeyRecord,
    verification: BTreeMap<String, KeyRecord>,
    leeway_seconds: i64,
}

impl fmt::Debug for RunScopedJwtKeyRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunScopedJwtKeyRing")
            .field("active_kid", &self.active.kid)
            .field(
                "verification_kids",
                &self.verification.keys().collect::<Vec<_>>(),
            )
            .field("leeway_seconds", &self.leeway_seconds)
            .finish()
    }
}

impl RunScopedJwtKeyRing {
    fn validate_key_id(kid: &str) -> Result<(), RunJwtError> {
        if kid.trim().is_empty() {
            return Err(RunJwtError::Validation(
                "key id must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn signing_key_from_seed(seed: &mut [u8; 32]) -> SigningKey {
        let key = SigningKey::from_bytes(seed);
        seed.fill(0);
        key
    }

    fn generate_seed(seed: &mut [u8; 32]) -> Result<(), RunJwtError> {
        if let Err(error) = getrandom::fill(seed) {
            seed.fill(0);
            return Err(RunJwtError::Crypto(error.to_string()));
        }
        Ok(())
    }

    pub fn from_seed(
        active_kid: impl Into<String>,
        mut seed: [u8; 32],
    ) -> Result<Self, RunJwtError> {
        let active_kid = active_kid.into();
        if let Err(error) = Self::validate_key_id(&active_kid) {
            seed.fill(0);
            return Err(error);
        }
        let key = Self::signing_key_from_seed(&mut seed);
        seed.fill(0);
        Ok(Self {
            active: KeyRecord {
                kid: active_kid,
                key,
            },
            verification: BTreeMap::new(),
            leeway_seconds: 0,
        })
    }

    pub fn generate(active_kid: impl Into<String>) -> Result<Self, RunJwtError> {
        let mut seed = [0_u8; 32];
        Self::generate_seed(&mut seed)?;
        let result = Self::from_seed(active_kid, seed);
        seed.fill(0);
        result
    }

    pub fn with_leeway_seconds(mut self, leeway_seconds: i64) -> Self {
        self.leeway_seconds = leeway_seconds.max(0);
        self
    }

    pub fn active_key_id(&self) -> &str {
        &self.active.kid
    }

    pub fn verification_key_ids(&self) -> Vec<String> {
        self.verification.keys().cloned().collect()
    }

    /// Generates a new active key and keeps the previous active key as a
    /// verification key so tokens issued before rotation remain valid.
    pub fn rotate(&mut self, new_kid: impl Into<String>) -> Result<(), RunJwtError> {
        let new_kid = new_kid.into();
        Self::validate_key_id(&new_kid)?;
        if new_kid == self.active.kid || self.verification.contains_key(&new_kid) {
            return Err(RunJwtError::Validation(format!(
                "key id {new_kid} already exists"
            )));
        }
        let new_key = Self::generate_seed_key()?;
        let old_active = std::mem::replace(
            &mut self.active,
            KeyRecord {
                kid: new_kid,
                key: new_key,
            },
        );
        self.verification.insert(old_active.kid.clone(), old_active);
        Ok(())
    }

    fn generate_seed_key() -> Result<SigningKey, RunJwtError> {
        let mut seed = [0_u8; 32];
        Self::generate_seed(&mut seed)?;
        let key = Self::signing_key_from_seed(&mut seed);
        seed.fill(0);
        Ok(key)
    }

    /// Removes a non-active verification key after its grace period.
    pub fn retire_key(&mut self, kid: &str) -> Result<bool, RunJwtError> {
        if kid == self.active.kid {
            return Err(RunJwtError::Validation(
                "cannot retire the active signing key".to_string(),
            ));
        }
        Ok(self.verification.remove(kid).is_some())
    }

    pub fn sign(&self, claims: &RunScopedJwtClaims) -> Result<String, RunJwtError> {
        let header = JwtHeader {
            alg: RUN_SCOPED_JWT_ALGORITHM.to_string(),
            typ: "JWT".to_string(),
            kid: self.active.kid.clone(),
        };
        let header_bytes =
            serde_json::to_vec(&header).map_err(|error| RunJwtError::Crypto(error.to_string()))?;
        let payload =
            serde_json::to_vec(claims).map_err(|error| RunJwtError::Crypto(error.to_string()))?;
        let header_part = URL_SAFE_NO_PAD.encode(header_bytes);
        let payload_part = URL_SAFE_NO_PAD.encode(payload);
        let signing_input = format!("{header_part}.{payload_part}");
        let signature = self.active.key.sign(signing_input.as_bytes());
        let signature_part = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signing_input}.{signature_part}"))
    }

    pub fn verify(&self, token: &str) -> Result<VerifiedRunScopedJwt, RunJwtError> {
        self.verify_at(token, Utc::now())
    }

    pub fn verify_at(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedRunScopedJwt, RunJwtError> {
        let (header_part, payload_part, signature_part) = Self::split_token(token)?;
        let header = Self::parse_header(header_part)?;
        let record = self.resolve_key(&header.kid)?;
        let signing_input = format!("{header_part}.{payload_part}");
        Self::verify_signature(record, &signing_input, signature_part)?;
        let claims = Self::parse_claims(payload_part)?;
        self.validate_claims(&claims, now)?;
        Ok(VerifiedRunScopedJwt {
            claims,
            kid: record.kid.clone(),
        })
    }

    fn split_token(token: &str) -> Result<(&str, &str, &str), RunJwtError> {
        let invalid_segments =
            || RunJwtError::Validation("JWT must have three dot-separated segments".to_string());
        let Some((header_part, rest)) = token.split_once('.') else {
            return Err(invalid_segments());
        };
        let Some((payload_part, signature_part)) = rest.split_once('.') else {
            return Err(invalid_segments());
        };
        if signature_part.contains('.') {
            return Err(invalid_segments());
        }
        Ok((header_part, payload_part, signature_part))
    }

    fn parse_header(header_part: &str) -> Result<JwtHeader, RunJwtError> {
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_part)
            .map_err(|error| RunJwtError::Validation(error.to_string()))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|error| RunJwtError::Validation(error.to_string()))?;
        if header.alg != RUN_SCOPED_JWT_ALGORITHM {
            return Err(RunJwtError::InvalidAlgorithm(header.alg));
        }
        if header.typ != "JWT" {
            return Err(RunJwtError::Validation("unexpected JWT typ".to_string()));
        }
        Ok(header)
    }

    fn resolve_key(&self, kid: &str) -> Result<&KeyRecord, RunJwtError> {
        if kid == self.active.kid {
            Ok(&self.active)
        } else {
            self.verification
                .get(kid)
                .ok_or_else(|| RunJwtError::UnknownKey(kid.to_string()))
        }
    }

    fn verify_signature(
        record: &KeyRecord,
        signing_input: &str,
        signature_part: &str,
    ) -> Result<(), RunJwtError> {
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(signature_part)
            .map_err(|_| RunJwtError::InvalidSignature)?;
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| RunJwtError::InvalidSignature)?;
        let signature = Signature::from_bytes(&signature_array);
        let verifying_key: VerifyingKey = record.key.verifying_key();
        verifying_key
            .verify_strict(signing_input.as_bytes(), &signature)
            .map_err(|_| RunJwtError::InvalidSignature)
    }

    fn parse_claims(payload_part: &str) -> Result<RunScopedJwtClaims, RunJwtError> {
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_part)
            .map_err(|error| RunJwtError::Validation(error.to_string()))?;
        serde_json::from_slice(&payload_bytes)
            .map_err(|error| RunJwtError::Validation(error.to_string()))
    }

    fn validate_claims(
        &self,
        claims: &RunScopedJwtClaims,
        now: DateTime<Utc>,
    ) -> Result<(), RunJwtError> {
        if claims.iss != RUN_SCOPED_JWT_ISSUER || claims.aud != RUN_SCOPED_JWT_AUDIENCE {
            return Err(RunJwtError::Validation(
                "unexpected JWT issuer or audience".to_string(),
            ));
        }
        if claims.sub != claims.run_id.to_string() {
            return Err(RunJwtError::Validation(
                "JWT subject does not match run_id".to_string(),
            ));
        }
        if claims.exp <= now.timestamp() - self.leeway_seconds {
            return Err(RunJwtError::Expired);
        }
        if claims.iat > now.timestamp() + self.leeway_seconds {
            return Err(RunJwtError::Validation(
                "JWT issued-at is in the future".to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies the signature/claims and binds the token to the current run
    /// fencing epoch; a stale token after resume/cancel fails closed.
    pub fn verify_for_run(
        &self,
        token: &str,
        run_id: RunId,
        expected_fencing_token: u64,
    ) -> Result<VerifiedRunScopedJwt, RunJwtError> {
        let verified = self.verify(token)?;
        if verified.claims.run_id != run_id {
            return Err(RunJwtError::RunIdMismatch);
        }
        if verified.claims.fencing_token != expected_fencing_token {
            return Err(RunJwtError::FencingMismatch {
                expected: expected_fencing_token,
                actual: verified.claims.fencing_token,
            });
        }
        Ok(verified)
    }

    pub fn public_jwks(&self) -> serde_json::Value {
        let mut keys = Vec::new();
        let mut records: Vec<&KeyRecord> = vec![&self.active];
        records.extend(self.verification.values());
        for record in records {
            let x = URL_SAFE_NO_PAD.encode(record.key.verifying_key().to_bytes());
            keys.push(serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
                "kid": record.kid,
                "use": "sig",
                "alg": RUN_SCOPED_JWT_ALGORITHM,
            }));
        }
        serde_json::json!({ "keys": keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_claims(
        fencing_token: u64,
        permissions: Vec<&str>,
    ) -> Result<RunScopedJwtClaims, RunJwtError> {
        RunScopedJwtClaims::new(
            RunId::generate(),
            OrganizationId::generate(),
            fencing_token,
            permissions.into_iter().map(str::to_string).collect(),
            Duration::from_secs(60),
            Utc::now(),
        )
    }

    #[test]
    fn sign_verify_rotation_and_retirement() -> Result<(), RunJwtError> {
        let mut ring = RunScopedJwtKeyRing::generate("run-k1")?;
        let claims = test_claims(7, vec!["memory.search", "task.create_subtask"])?;
        let token_k1 = ring.sign(&claims)?;
        let verified = ring.verify(&token_k1)?;
        assert_eq!(verified.kid, "run-k1");
        assert_eq!(verified.claims.fencing_token, 7);
        assert_eq!(
            ring.verify_for_run(&token_k1, claims.run_id, 7)?.kid,
            "run-k1"
        );
        assert!(matches!(
            ring.verify_for_run(&token_k1, claims.run_id, 8),
            Err(RunJwtError::FencingMismatch {
                expected: 8,
                actual: 7
            })
        ));

        ring.rotate("run-k2")?;
        assert_eq!(ring.active_key_id(), "run-k2");
        assert_eq!(ring.verification_key_ids(), vec!["run-k1".to_string()]);
        let token_k2 = ring.sign(&claims)?;
        assert_eq!(ring.verify(&token_k2)?.kid, "run-k2");
        assert_eq!(ring.verify(&token_k1)?.kid, "run-k1");

        let jwks = ring.public_jwks();
        let keys = jwks["keys"].as_array().map(Vec::len).unwrap_or(0);
        assert_eq!(keys, 2);

        assert!(ring.retire_key("run-k2").is_err());
        assert!(ring.retire_key("run-k1")?);
        assert!(matches!(
            ring.verify(&token_k1),
            Err(RunJwtError::UnknownKey(_))
        ));
        assert!(ring.verify(&token_k2).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_expired_tampered_and_wrong_algorithm_tokens() -> Result<(), RunJwtError> {
        let mut ring = RunScopedJwtKeyRing::generate("run-k1")?;
        let expired = RunScopedJwtClaims::new(
            RunId::generate(),
            OrganizationId::generate(),
            1,
            vec!["memory.search".to_string()],
            Duration::from_secs(60),
            Utc::now() - chrono::Duration::seconds(120),
        )?;
        let token = ring.sign(&expired)?;
        assert_eq!(ring.verify(&token), Err(RunJwtError::Expired));

        ring.rotate("run-k2")?;
        // Token signed by the old key after retirement is rejected; a
        // tampered payload is rejected; alg=none is rejected.
        let claims = test_claims(1, vec!["memory.search"])?;
        let token = ring.sign(&claims)?;
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered_payload = URL_SAFE_NO_PAD.encode(b"{\"tampered\":true}");
        parts[1] = &tampered_payload;
        assert_eq!(
            ring.verify(&parts.join(".")),
            Err(RunJwtError::InvalidSignature)
        );

        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT","kid":"run-k2"}"#);
        let none_token = format!("{none_header}.{}.", parts[1]);
        assert!(matches!(
            ring.verify(&none_token),
            Err(RunJwtError::InvalidAlgorithm(_))
        ));
        Ok(())
    }

    #[test]
    fn verify_checks_header_key_signature_and_payload_in_order() -> Result<(), RunJwtError> {
        let ring = RunScopedJwtKeyRing::generate("run-k1")?;
        let claims = test_claims(1, vec!["memory.search"])?;

        let bad_alg_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT","kid":"missing-key"}"#);
        let bad_alg_token = format!("{bad_alg_header}.payload.!!!");
        assert_eq!(
            ring.verify(&bad_alg_token),
            Err(RunJwtError::InvalidAlgorithm("none".to_string()))
        );

        let bad_alg_wrong_typ_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"NOTJWT","kid":"run-k1"}"#);
        let bad_alg_wrong_typ_token = format!("{bad_alg_wrong_typ_header}.payload.!!!");
        assert_eq!(
            ring.verify(&bad_alg_wrong_typ_token),
            Err(RunJwtError::InvalidAlgorithm("none".to_string()))
        );

        let wrong_typ_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"NOTJWT","kid":"run-k1"}"#);
        let wrong_typ_token = format!("{wrong_typ_header}.payload.!!!");
        assert_eq!(
            ring.verify(&wrong_typ_token),
            Err(RunJwtError::Validation("unexpected JWT typ".to_string()))
        );

        let unknown_kid_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"missing-key"}"#);
        let unknown_kid_token = format!("{unknown_kid_header}.payload.!!!");
        assert_eq!(
            ring.verify(&unknown_kid_token),
            Err(RunJwtError::UnknownKey("missing-key".to_string()))
        );

        let valid_token = ring.sign(&claims)?;
        let parts: Vec<&str> = valid_token.split('.').collect();
        let [header_part, _, signature_part] = parts.as_slice() else {
            panic!("signed token must have three segments");
        };
        let malformed_payload = URL_SAFE_NO_PAD.encode(b"not-json");
        let bad_signature_token = format!("{header_part}.{malformed_payload}.{signature_part}");
        assert_eq!(
            ring.verify(&bad_signature_token),
            Err(RunJwtError::InvalidSignature)
        );

        let segment_error = Err(RunJwtError::Validation(
            "JWT must have three dot-separated segments".to_string(),
        ));
        assert_eq!(
            ring.verify(&format!("{header_part}.payload")),
            segment_error
        );
        assert_eq!(
            ring.verify(&format!("{header_part}.payload.signature.extra")),
            segment_error
        );
        Ok(())
    }

    #[test]
    fn leeway_boundaries_for_expiry_and_future_issued_at() -> Result<(), RunJwtError> {
        let ring = RunScopedJwtKeyRing::generate("run-k1")?.with_leeway_seconds(30);
        let now = DateTime::<Utc>::from_timestamp(1_767_225_600, 0)
            .ok_or_else(|| RunJwtError::Validation("invalid test timestamp".to_string()))?;
        let mut claims = RunScopedJwtClaims::new(
            RunId::generate(),
            OrganizationId::generate(),
            1,
            vec!["memory.search".to_string()],
            Duration::from_secs(120),
            now,
        )?;
        claims.iat = now.timestamp();
        claims.exp = now.timestamp() - 30;
        let expired_token = ring.sign(&claims)?;
        assert_eq!(
            ring.verify_at(&expired_token, now),
            Err(RunJwtError::Expired)
        );

        claims.exp = now.timestamp() - 29;
        let valid_expiry_token = ring.sign(&claims)?;
        assert!(ring.verify_at(&valid_expiry_token, now).is_ok());

        claims.exp = now.timestamp() + 120;
        claims.iat = now.timestamp() + 30;
        let boundary_iat_token = ring.sign(&claims)?;
        assert!(ring.verify_at(&boundary_iat_token, now).is_ok());

        claims.iat = now.timestamp() + 31;
        let future_iat_token = ring.sign(&claims)?;
        match ring.verify_at(&future_iat_token, now) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "JWT issued-at is in the future");
            }
            other => panic!("expected future issued-at validation error, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_claims_future_iat_and_run_mismatch() -> Result<(), RunJwtError> {
        let ring = RunScopedJwtKeyRing::generate("run-k1")?;
        let now = Utc::now();
        let claims = RunScopedJwtClaims::new(
            RunId::generate(),
            OrganizationId::generate(),
            7,
            vec!["memory.search".to_string()],
            Duration::from_secs(60),
            now,
        )?;

        let mut wrong_issuer = claims.clone();
        wrong_issuer.iss = "another-issuer".to_string();
        let wrong_issuer_token = ring.sign(&wrong_issuer)?;
        match ring.verify(&wrong_issuer_token) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "unexpected JWT issuer or audience");
            }
            other => panic!("expected issuer validation error, got {other:?}"),
        }

        let mut wrong_audience = claims.clone();
        wrong_audience.aud = "another-audience".to_string();
        let wrong_audience_token = ring.sign(&wrong_audience)?;
        match ring.verify(&wrong_audience_token) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "unexpected JWT issuer or audience");
            }
            other => panic!("expected audience validation error, got {other:?}"),
        }

        let mut wrong_subject = claims.clone();
        wrong_subject.sub = "not-the-run-id".to_string();
        let wrong_subject_token = ring.sign(&wrong_subject)?;
        match ring.verify(&wrong_subject_token) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "JWT subject does not match run_id");
            }
            other => panic!("expected subject validation error, got {other:?}"),
        }

        let mut wrong_issuer_and_subject = claims.clone();
        wrong_issuer_and_subject.iss = "another-issuer".to_string();
        wrong_issuer_and_subject.sub = "not-the-run-id".to_string();
        let wrong_issuer_and_subject_token = ring.sign(&wrong_issuer_and_subject)?;
        match ring.verify(&wrong_issuer_and_subject_token) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "unexpected JWT issuer or audience");
            }
            other => {
                panic!("expected issuer/audience validation error before subject, got {other:?}")
            }
        }

        let mut future_claims = claims.clone();
        future_claims.iat = now.timestamp() + 1;
        let future_token = ring.sign(&future_claims)?;
        match ring.verify_at(&future_token, now) {
            Err(RunJwtError::Validation(reason)) => {
                assert_eq!(reason, "JWT issued-at is in the future");
            }
            other => panic!("expected future issued-at validation error, got {other:?}"),
        }

        let mut expired_future_claims = claims.clone();
        expired_future_claims.iat = now.timestamp() + 1;
        expired_future_claims.exp = now.timestamp() - 1;
        let expired_future_token = ring.sign(&expired_future_claims)?;
        assert_eq!(
            ring.verify_at(&expired_future_token, now),
            Err(RunJwtError::Expired)
        );

        let token = ring.sign(&claims)?;
        let other_run = RunId::generate();
        assert_eq!(
            ring.verify_for_run(&token, other_run, 7),
            Err(RunJwtError::RunIdMismatch)
        );
        assert_eq!(
            ring.verify_for_run(&token, other_run, 8),
            Err(RunJwtError::RunIdMismatch)
        );
        Ok(())
    }

    #[test]
    fn key_id_validation_rotation_errors_and_retire_active() -> Result<(), RunJwtError> {
        let empty_message = "key id must not be empty";
        assert_eq!(
            RunScopedJwtKeyRing::from_seed("", [7_u8; 32]).err(),
            Some(RunJwtError::Validation(empty_message.to_string()))
        );
        assert_eq!(
            RunScopedJwtKeyRing::from_seed("   ", [7_u8; 32]).err(),
            Some(RunJwtError::Validation(empty_message.to_string()))
        );
        assert_eq!(
            RunScopedJwtKeyRing::generate("").err(),
            Some(RunJwtError::Validation(empty_message.to_string()))
        );

        let mut ring = RunScopedJwtKeyRing::generate("run-k1")?;
        let claims = test_claims(1, vec!["memory.search"])?;
        let token = ring.sign(&claims)?;

        assert_eq!(
            ring.retire_key("run-k1"),
            Err(RunJwtError::Validation(
                "cannot retire the active signing key".to_string()
            ))
        );
        assert_eq!(ring.active_key_id(), "run-k1");
        assert!(ring.verification_key_ids().is_empty());

        assert_eq!(
            ring.rotate("   "),
            Err(RunJwtError::Validation(empty_message.to_string()))
        );
        assert_eq!(ring.active_key_id(), "run-k1");
        assert!(ring.verification_key_ids().is_empty());

        assert_eq!(
            ring.rotate("run-k1"),
            Err(RunJwtError::Validation(
                "key id run-k1 already exists".to_string()
            ))
        );
        assert_eq!(ring.active_key_id(), "run-k1");
        assert!(ring.verification_key_ids().is_empty());
        assert_eq!(ring.verify(&token)?.kid, "run-k1");

        ring.rotate("run-k2")?;
        assert_eq!(ring.active_key_id(), "run-k2");
        assert_eq!(ring.verification_key_ids(), vec!["run-k1".to_string()]);

        assert_eq!(
            ring.rotate("run-k1"),
            Err(RunJwtError::Validation(
                "key id run-k1 already exists".to_string()
            ))
        );
        assert_eq!(
            ring.rotate("run-k2"),
            Err(RunJwtError::Validation(
                "key id run-k2 already exists".to_string()
            ))
        );
        assert_eq!(ring.active_key_id(), "run-k2");
        assert_eq!(ring.verification_key_ids(), vec!["run-k1".to_string()]);
        assert_eq!(ring.verify(&token)?.kid, "run-k1");
        Ok(())
    }

    #[test]
    fn permissions_are_intersected_and_sorted() {
        let user = vec![
            "memory.search".to_string(),
            "run:create".to_string(),
            "ui.render_surface".to_string(),
        ];
        let allowed = vec![
            "ui.render_surface".to_string(),
            "memory.search".to_string(),
            "repository.grep".to_string(),
        ];
        assert_eq!(
            intersect_permissions(&user, &allowed),
            vec!["memory.search".to_string(), "ui.render_surface".to_string()]
        );
    }
}
