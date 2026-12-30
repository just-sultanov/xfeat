//! External append-only Erasure Ledger in the Object Lock bucket.
//!
//! Every stage event has a deterministic ID `sha256(erasure_request_id ||
//! ':' || stage)`, a payload checksum, an Ed25519 signed segment manifest and
//! a verified read-after-write receipt. The ledger lives in a separate WORM
//! bucket that is excluded from the restorable backup perimeter.

use std::error::Error;
use std::fmt;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::s3::{S3Client, S3Error, S3Response};
use crate::tenant_context::hex_encode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerStage {
    Requested,
    Completed,
}

impl LedgerStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Completed => "completed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEventPayload {
    pub schema_version: u32,
    pub event_id: String,
    pub erasure_request_id: Uuid,
    pub organization_id: Uuid,
    pub stage: LedgerStage,
    pub subject_kind: String,
    pub target_ids: Vec<Uuid>,
    pub organization_member_ids: Vec<Uuid>,
    pub erasure_tx_id: Option<i64>,
    pub recorded_at: DateTime<Utc>,
}

impl LedgerEventPayload {
    /// Deterministic event ID from `(erasure_request_id, stage)`.
    pub fn deterministic_event_id(erasure_request_id: Uuid, stage: LedgerStage) -> String {
        let mut hasher = Sha256::new();
        hasher.update(erasure_request_id.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(stage.as_str().as_bytes());
        hex_encode(&hasher.finalize())
    }

    pub fn validate(&self) -> Result<(), S3Error> {
        if self.schema_version != 1 {
            return Err(S3Error::Protocol(format!(
                "unsupported ledger schema version {}",
                self.schema_version
            )));
        }
        let expected = Self::deterministic_event_id(self.erasure_request_id, self.stage);
        if self.event_id != expected {
            return Err(S3Error::Protocol(format!(
                "event_id {} does not match deterministic id {expected}",
                self.event_id
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEvent {
    pub payload: LedgerEventPayload,
    pub checksum_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSegmentManifest {
    pub schema_version: u32,
    pub event_id: String,
    pub key_id: String,
    pub segment_sha256: String,
    pub payload_checksum_sha256: String,
    pub signature_ed25519_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReceiptBody {
    schema_version: u32,
    event_id: String,
    organization_id: Uuid,
    segment_key: String,
    segment_version_id: String,
    manifest_key: String,
    manifest_version_id: String,
    segment_sha256: String,
    payload_checksum_sha256: String,
    signature_ed25519_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerReceipt {
    #[serde(flatten)]
    body: ReceiptBody,
    pub receipt_sha256: String,
}

impl LedgerReceipt {
    pub fn event_id(&self) -> &str {
        &self.body.event_id
    }

    pub fn organization_id(&self) -> Uuid {
        self.body.organization_id
    }

    pub fn segment_version_id(&self) -> &str {
        &self.body.segment_version_id
    }

    pub fn segment_sha256(&self) -> &str {
        &self.body.segment_sha256
    }

    pub fn signature_hex(&self) -> &str {
        &self.body.signature_ed25519_hex
    }

    pub fn receipt_sha256_hex(&self) -> &str {
        &self.receipt_sha256
    }

    pub fn receipt_sha256_bytes(&self) -> Result<[u8; 32], S3Error> {
        decode_hex_32(&self.receipt_sha256)
    }
}

#[derive(Debug)]
pub enum VerifyError {
    S3(S3Error),
    Signature(String),
    Header(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3(error) => write!(formatter, "ledger S3 error: {error}"),
            Self::Signature(reason) => write!(formatter, "ledger signature error: {reason}"),
            Self::Header(reason) => write!(formatter, "ledger version header error: {reason}"),
        }
    }
}

impl Error for VerifyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::S3(error) => Some(error),
            _ => None,
        }
    }
}

impl From<S3Error> for VerifyError {
    fn from(error: S3Error) -> Self {
        Self::S3(error)
    }
}

#[derive(Debug, Clone)]
pub struct ErasureLedger {
    s3: S3Client,
    signing_key: SigningKey,
    key_id: String,
    retention_days: i64,
}

impl ErasureLedger {
    pub fn new(
        s3: S3Client,
        signing_key: SigningKey,
        key_id: impl Into<String>,
        retention_days: i64,
    ) -> Self {
        Self {
            s3,
            signing_key,
            key_id: key_id.into(),
            retention_days,
        }
    }

    pub fn signing_key_for_tests() -> SigningKey {
        let mut seed = [0_u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(11);
        }
        SigningKey::from_bytes(&seed)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn segment_key(organization_id: Uuid, event_id: &str) -> String {
        format!("organizations/{organization_id}/erasure/segments/{event_id}.json")
    }

    pub fn manifest_key(organization_id: Uuid, event_id: &str) -> String {
        manifest_key_for_segment(&Self::segment_key(organization_id, event_id))
    }

    /// Appends a stage event idempotently: if the deterministic event object
    /// already exists, it is read back, verified and returned instead of
    /// creating another version.
    pub async fn append_event(
        &self,
        payload: &LedgerEventPayload,
    ) -> Result<(LedgerEvent, LedgerReceipt), S3Error> {
        payload.validate()?;
        let segment_key = Self::segment_key(payload.organization_id, &payload.event_id);
        let manifest_key = Self::manifest_key(payload.organization_id, &payload.event_id);
        if let Some(existing) = self
            .load_existing_event(payload, &segment_key, &manifest_key)
            .await?
        {
            return Ok(existing);
        }
        self.publish_segment_and_manifest(payload, &segment_key, &manifest_key)
            .await
    }

    async fn load_existing_event(
        &self,
        payload: &LedgerEventPayload,
        segment_key: &str,
        manifest_key: &str,
    ) -> Result<Option<(LedgerEvent, LedgerReceipt)>, S3Error> {
        let Some(response) = self
            .s3
            .get_object_in_bucket_optional(self.s3.bucket(), segment_key, None)
            .await?
        else {
            return Ok(None);
        };
        let version_id = version_id_from(&response, segment_key)?;
        let event = decode_event(&response.body)?;
        if event.payload != *payload {
            return Err(S3Error::Protocol(format!(
                "existing ledger event {} has different payload",
                payload.event_id
            )));
        }
        let receipt = self
            .verify_stored_event(&event, &version_id, segment_key, manifest_key)
            .await?;
        Ok(Some((event, receipt)))
    }

    async fn publish_segment_and_manifest(
        &self,
        payload: &LedgerEventPayload,
        segment_key: &str,
        manifest_key: &str,
    ) -> Result<(LedgerEvent, LedgerReceipt), S3Error> {
        let payload_bytes = serde_json::to_vec(payload)
            .map_err(|error| S3Error::Protocol(format!("serialize payload: {error}")))?;
        let payload_checksum_sha256 = sha256_hex(&payload_bytes);
        let event = LedgerEvent {
            payload: payload.clone(),
            checksum_sha256: payload_checksum_sha256.clone(),
        };
        let segment_bytes = serde_json::to_vec(&event)
            .map_err(|error| S3Error::Protocol(format!("serialize event: {error}")))?;
        let segment_sha256 = sha256_hex(&segment_bytes);
        let signature = self.signing_key.sign(&segment_bytes);
        let signature_hex = hex_encode(&signature.to_bytes());
        let manifest = SignedSegmentManifest {
            schema_version: 1,
            event_id: payload.event_id.clone(),
            key_id: self.key_id.clone(),
            segment_sha256: segment_sha256.clone(),
            payload_checksum_sha256,
            signature_ed25519_hex: signature_hex.clone(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|error| S3Error::Protocol(format!("serialize manifest: {error}")))?;
        let retain_until = (Utc::now() + Duration::days(self.retention_days))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let headers = [
            ("x-amz-object-lock-mode", "COMPLIANCE"),
            ("x-amz-object-lock-retain-until-date", retain_until.as_str()),
            ("x-amz-object-lock-legal-hold", "ON"),
        ];
        self.put_worm_object(segment_key, &segment_bytes, &headers)
            .await?;
        self.put_worm_object(manifest_key, &manifest_bytes, &headers)
            .await?;
        self.read_after_write(
            payload,
            segment_key,
            manifest_key,
            &segment_sha256,
            &signature_hex,
        )
        .await
    }

    async fn put_worm_object(
        &self,
        key: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<(), S3Error> {
        let response = self.s3.put_object(key, body, headers).await?;
        if !(200..300).contains(&response.status) {
            return Err(S3Error::Http {
                status: response.status,
                body: response.body_text(),
            });
        }
        Ok(())
    }

    async fn read_after_write(
        &self,
        payload: &LedgerEventPayload,
        segment_key: &str,
        manifest_key: &str,
        segment_sha256: &str,
        signature_hex: &str,
    ) -> Result<(LedgerEvent, LedgerReceipt), S3Error> {
        // Read-after-write verification: fetch both objects back from WORM and
        // verify checksum, manifest and Ed25519 signature before returning.
        let segment_get = self.s3.get_object(segment_key).await?;
        let manifest_get = self.s3.get_object(manifest_key).await?;
        let verified_segment = verify_segment_bytes(
            &segment_get.body,
            &manifest_get.body,
            &self.signing_key.verifying_key(),
            &self.key_id,
        )
        .map_err(|error| S3Error::Protocol(error.to_string()))?;
        let stored_event = verified_segment.event;
        if stored_event.payload != *payload {
            return Err(S3Error::Protocol(
                "read-after-write returned a different ledger payload".to_string(),
            ));
        }
        let segment_version_id = version_id_from(&segment_get, segment_key)?;
        let manifest_version_id = version_id_from(&manifest_get, manifest_key)?;
        let stored_segment = StoredSegment {
            object: StoredObject {
                key: segment_key,
                version_id: &segment_version_id,
            },
            sha256: segment_sha256,
        };
        let stored_manifest = StoredManifest {
            object: StoredObject {
                key: manifest_key,
                version_id: &manifest_version_id,
            },
            signature_hex,
        };
        let receipt = build_receipt(&stored_event, &stored_segment, &stored_manifest)?;
        Ok((stored_event, receipt))
    }

    async fn verify_stored_event(
        &self,
        event: &LedgerEvent,
        segment_version_id: &str,
        segment_key: &str,
        manifest_key: &str,
    ) -> Result<LedgerReceipt, S3Error> {
        let manifest_get = self.s3.get_object(manifest_key).await?;
        let manifest = parse_manifest(&manifest_get.body)?;
        let segment_get = self
            .s3
            .get_object_in_bucket(self.s3.bucket(), segment_key, Some(segment_version_id))
            .await?;
        let verified_segment = verify_manifest_and_segment(
            &segment_get.body,
            &manifest,
            &self.signing_key.verifying_key(),
            &self.key_id,
        )?;
        let manifest_version_id = version_id_from(&manifest_get, manifest_key)?;
        let stored_segment = StoredSegment {
            object: StoredObject {
                key: segment_key,
                version_id: segment_version_id,
            },
            sha256: &verified_segment.segment_sha256,
        };
        let stored_manifest = StoredManifest {
            object: StoredObject {
                key: manifest_key,
                version_id: &manifest_version_id,
            },
            signature_hex: &manifest.signature_ed25519_hex,
        };
        build_receipt(event, &stored_segment, &stored_manifest)
    }

    /// Lists and verifies every ledger event under `prefix` (default full
    /// bucket). Fails closed on any invalid checksum or signature.
    pub async fn load_verified_events(
        &self,
        prefix: &str,
    ) -> Result<Vec<(LedgerEvent, LedgerReceipt)>, VerifyError> {
        let listed = self.s3.list_objects(prefix).await?;
        let mut events = Vec::with_capacity(listed.keys.len());
        for key in listed.keys {
            if !is_segment_key(&key) {
                continue;
            }
            let segment_get = self.s3.get_object(&key).await?;
            let manifest_key = manifest_key_for_segment(&key);
            let manifest_get = self.s3.get_object(&manifest_key).await?;
            let manifest = parse_manifest(&manifest_get.body)
                .map_err(|error| VerifyError::Signature(error.to_string()))?;
            let verified_segment = verify_event_and_manifest(
                &segment_get.body,
                &manifest,
                &self.signing_key.verifying_key(),
                &self.key_id,
            )?;
            let event = verified_segment.event;
            let segment_version_id = version_id_from(&segment_get, &key)
                .map_err(|error| VerifyError::Header(error.to_string()))?;
            let manifest_version_id = version_id_from(&manifest_get, &manifest_key)
                .map_err(|error| VerifyError::Header(error.to_string()))?;
            let stored_segment = StoredSegment {
                object: StoredObject {
                    key: &key,
                    version_id: &segment_version_id,
                },
                sha256: &verified_segment.segment_sha256,
            };
            let stored_manifest = StoredManifest {
                object: StoredObject {
                    key: &manifest_key,
                    version_id: &manifest_version_id,
                },
                signature_hex: &manifest.signature_ed25519_hex,
            };
            let receipt = build_receipt(&event, &stored_segment, &stored_manifest)?;
            events.push((event, receipt));
        }
        events.sort_by(|(left_event, _), (right_event, _)| {
            (
                left_event.payload.recorded_at,
                left_event.payload.event_id.as_str(),
            )
                .cmp(&(
                    right_event.payload.recorded_at,
                    right_event.payload.event_id.as_str(),
                ))
        });
        Ok(events)
    }
}

fn decode_event(segment_bytes: &[u8]) -> Result<LedgerEvent, S3Error> {
    let event: LedgerEvent = serde_json::from_slice(segment_bytes)
        .map_err(|error| S3Error::Protocol(format!("parse ledger event: {error}")))?;
    event.payload.validate()?;
    let payload_bytes = serde_json::to_vec(&event.payload)
        .map_err(|error| S3Error::Protocol(format!("serialize payload: {error}")))?;
    let expected = sha256_hex(&payload_bytes);
    if expected != event.checksum_sha256 {
        return Err(S3Error::Protocol(format!(
            "ledger payload checksum mismatch for {}",
            event.payload.event_id
        )));
    }
    Ok(event)
}

fn is_segment_key(key: &str) -> bool {
    key.contains("/erasure/segments/") && key.ends_with(".json") && !key.ends_with(".sig.json")
}

fn manifest_key_for_segment(segment_key: &str) -> String {
    format!("{segment_key}.sig.json")
}

fn parse_manifest(manifest_bytes: &[u8]) -> Result<SignedSegmentManifest, S3Error> {
    serde_json::from_slice(manifest_bytes)
        .map_err(|error| S3Error::Protocol(format!("parse manifest: {error}")))
}

struct VerifiedSegment {
    event: LedgerEvent,
    segment_sha256: String,
}

fn verify_segment_bytes(
    segment_bytes: &[u8],
    manifest_bytes: &[u8],
    verifying_key: &VerifyingKey,
    expected_key_id: &str,
) -> Result<VerifiedSegment, S3Error> {
    let manifest = parse_manifest(manifest_bytes)?;
    verify_manifest_and_segment(segment_bytes, &manifest, verifying_key, expected_key_id)
}

fn verify_event_and_manifest(
    segment_bytes: &[u8],
    manifest: &SignedSegmentManifest,
    verifying_key: &VerifyingKey,
    expected_key_id: &str,
) -> Result<VerifiedSegment, VerifyError> {
    verify_manifest_and_segment(segment_bytes, manifest, verifying_key, expected_key_id)
        .map_err(|error| VerifyError::Signature(error.to_string()))
}

fn verify_manifest_and_segment(
    segment_bytes: &[u8],
    manifest: &SignedSegmentManifest,
    verifying_key: &VerifyingKey,
    expected_key_id: &str,
) -> Result<VerifiedSegment, S3Error> {
    if manifest.key_id != expected_key_id {
        return Err(S3Error::Protocol(format!(
            "manifest key_id {} does not match pinned key_id {expected_key_id}",
            manifest.key_id
        )));
    }
    let event = decode_event(segment_bytes)?;
    let segment_sha256 = sha256_hex(segment_bytes);
    if segment_sha256 != manifest.segment_sha256 {
        return Err(S3Error::Protocol(
            "segment sha256 does not match signed manifest".to_string(),
        ));
    }
    if event.payload.event_id != manifest.event_id
        || event.checksum_sha256 != manifest.payload_checksum_sha256
    {
        return Err(S3Error::Protocol(
            "manifest does not match segment event metadata".to_string(),
        ));
    }
    let signature_bytes = decode_hex(&manifest.signature_ed25519_hex)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| S3Error::Protocol("invalid Ed25519 signature encoding".to_string()))?;
    verifying_key
        .verify(segment_bytes, &signature)
        .map_err(|_| S3Error::Protocol("Ed25519 signature verification failed".to_string()))?;
    Ok(VerifiedSegment {
        event,
        segment_sha256,
    })
}

struct StoredObject<'a> {
    key: &'a str,
    version_id: &'a str,
}

struct StoredSegment<'a> {
    object: StoredObject<'a>,
    sha256: &'a str,
}

struct StoredManifest<'a> {
    object: StoredObject<'a>,
    signature_hex: &'a str,
}

fn build_receipt(
    event: &LedgerEvent,
    segment: &StoredSegment<'_>,
    manifest: &StoredManifest<'_>,
) -> Result<LedgerReceipt, S3Error> {
    let body = ReceiptBody {
        schema_version: 1,
        event_id: event.payload.event_id.clone(),
        organization_id: event.payload.organization_id,
        segment_key: segment.object.key.to_string(),
        segment_version_id: segment.object.version_id.to_string(),
        manifest_key: manifest.object.key.to_string(),
        manifest_version_id: manifest.object.version_id.to_string(),
        segment_sha256: segment.sha256.to_string(),
        payload_checksum_sha256: event.checksum_sha256.clone(),
        signature_ed25519_hex: manifest.signature_hex.to_string(),
    };
    let body_bytes = serde_json::to_vec(&body)
        .map_err(|error| S3Error::Protocol(format!("serialize receipt: {error}")))?;
    let receipt_sha256 = sha256_hex(&body_bytes);
    Ok(LedgerReceipt {
        body,
        receipt_sha256,
    })
}

fn version_id_from(response: &S3Response, key: &str) -> Result<String, S3Error> {
    response
        .header("x-amz-version-id")
        .or_else(|| response.header("x-amz-meta-version-id"))
        .map(|value| value.to_string())
        .ok_or_else(|| {
            S3Error::Protocol(format!("response for {key} has no x-amz-version-id header"))
        })
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, S3Error> {
    if !value.len().is_multiple_of(2) {
        return Err(S3Error::Protocol("hex string has odd length".to_string()));
    }
    let raw = value.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], S3Error> {
    let bytes = decode_hex(value)?;
    bytes
        .try_into()
        .map_err(|_| S3Error::Protocol("expected 32-byte hex digest".to_string()))
}

fn hex_nibble(byte: u8) -> Result<u8, S3Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(S3Error::Protocol(format!(
            "invalid hex character: {}",
            byte as char
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_event_ids_and_changed_payload_fail_validation() {
        let request_id = Uuid::parse_str("0193f1a0-9000-7000-8000-000000000001");
        let request_id = match request_id {
            Ok(value) => value,
            Err(error) => panic!("invalid uuid: {error}"),
        };
        let requested =
            LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Requested);
        let completed =
            LedgerEventPayload::deterministic_event_id(request_id, LedgerStage::Completed);
        assert_eq!(requested.len(), 64);
        assert_eq!(completed.len(), 64);
        assert_ne!(requested, completed);
        let payload = LedgerEventPayload {
            schema_version: 1,
            event_id: requested.clone(),
            erasure_request_id: request_id,
            organization_id: Uuid::nil(),
            stage: LedgerStage::Requested,
            subject_kind: "user_pii".to_string(),
            target_ids: vec![Uuid::nil()],
            organization_member_ids: vec![Uuid::nil()],
            erasure_tx_id: None,
            recorded_at: Utc::now(),
        };
        assert!(payload.validate().is_ok());
        let mut bad = payload.clone();
        bad.event_id = completed;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn manifest_signature_detects_tampering() {
        let signing_key = ErasureLedger::signing_key_for_tests();
        let verifying_key = signing_key.verifying_key();
        let bytes = b"{\"payload\":\"example\"}";
        let signature = signing_key.sign(bytes);
        let manifest = SignedSegmentManifest {
            schema_version: 1,
            event_id: "event".to_string(),
            key_id: "k1".to_string(),
            segment_sha256: sha256_hex(bytes),
            payload_checksum_sha256: sha256_hex(bytes),
            signature_ed25519_hex: hex_encode(&signature.to_bytes()),
        };
        let manifest_bytes = match serde_json::to_vec(&manifest) {
            Ok(bytes) => bytes,
            Err(error) => panic!("serialize: {error}"),
        };
        // Verification requires a valid ledger event payload; test the Ed25519
        // layer directly here and the full chain in the integration test.
        let parsed: SignedSegmentManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(value) => value,
            Err(error) => panic!("parse: {error}"),
        };
        let sig_bytes = decode_hex(&parsed.signature_ed25519_hex);
        assert!(sig_bytes.is_ok());
        if let Ok(sig_bytes) = sig_bytes {
            let sig = Signature::from_slice(&sig_bytes);
            assert!(sig.is_ok());
            if let Ok(sig) = sig {
                assert!(verifying_key.verify(bytes, &sig).is_ok());
                assert!(verifying_key.verify(b"tampered", &sig).is_err());
            }
        }
    }

    #[test]
    fn decode_hex_rejects_odd_length_and_invalid_characters() {
        match decode_hex("abc") {
            Err(S3Error::Protocol(message)) => assert_eq!(message, "hex string has odd length"),
            other => panic!("expected protocol error, got {other:?}"),
        }
        match decode_hex("0g") {
            Err(S3Error::Protocol(message)) => {
                assert_eq!(message, "invalid hex character: g");
            }
            other => panic!("expected protocol error, got {other:?}"),
        }
    }

    #[test]
    fn receipt_digest_and_serialization_are_stable() {
        let organization_id = Uuid::nil();
        let event_id = "event-1";
        let segment_key =
            "organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json";
        let manifest_key = "organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json.sig.json";
        let segment_sha256 = "aa".repeat(32);
        let payload_checksum_sha256 = "bb".repeat(32);
        let signature_hex = "cc".repeat(64);
        let event = LedgerEvent {
            payload: LedgerEventPayload {
                schema_version: 1,
                event_id: event_id.to_string(),
                erasure_request_id: Uuid::nil(),
                organization_id,
                stage: LedgerStage::Requested,
                subject_kind: "user_pii".to_string(),
                target_ids: vec![Uuid::nil()],
                organization_member_ids: vec![Uuid::nil()],
                erasure_tx_id: None,
                recorded_at: DateTime::<Utc>::UNIX_EPOCH,
            },
            checksum_sha256: payload_checksum_sha256.clone(),
        };
        let stored_segment = StoredSegment {
            object: StoredObject {
                key: segment_key,
                version_id: "segment-version-1",
            },
            sha256: &segment_sha256,
        };
        let stored_manifest = StoredManifest {
            object: StoredObject {
                key: manifest_key,
                version_id: "manifest-version-1",
            },
            signature_hex: &signature_hex,
        };
        let Ok(receipt) = build_receipt(&event, &stored_segment, &stored_manifest) else {
            panic!("build_receipt failed");
        };
        assert_eq!(
            receipt.receipt_sha256,
            "9261046751ff49752abba59bf5dbc897422d0c5e5833436fb3d8c0153019cc6b"
        );
        assert_eq!(
            receipt.receipt_sha256_hex(),
            "9261046751ff49752abba59bf5dbc897422d0c5e5833436fb3d8c0153019cc6b"
        );
        assert_eq!(receipt.body.schema_version, 1);
        assert_eq!(receipt.body.event_id, event_id);
        assert_eq!(receipt.body.organization_id, organization_id);
        assert_eq!(receipt.body.segment_key, segment_key);
        assert_eq!(receipt.body.segment_version_id, "segment-version-1");
        assert_eq!(receipt.body.manifest_key, manifest_key);
        assert_eq!(receipt.body.manifest_version_id, "manifest-version-1");
        assert_eq!(receipt.body.segment_sha256, segment_sha256);
        assert_eq!(
            receipt.body.payload_checksum_sha256,
            payload_checksum_sha256
        );
        assert_eq!(receipt.body.signature_ed25519_hex, signature_hex);
        let expected_body = r#"{"schema_version":1,"event_id":"event-1","organization_id":"00000000-0000-0000-0000-000000000000","segment_key":"organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json","segment_version_id":"segment-version-1","manifest_key":"organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json.sig.json","manifest_version_id":"manifest-version-1","segment_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","payload_checksum_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","signature_ed25519_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#;
        let Ok(body_bytes) = serde_json::to_vec(&receipt.body) else {
            panic!("serialize receipt body failed");
        };
        assert_eq!(String::from_utf8_lossy(&body_bytes), expected_body);
        let expected_receipt = r#"{"schema_version":1,"event_id":"event-1","organization_id":"00000000-0000-0000-0000-000000000000","segment_key":"organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json","segment_version_id":"segment-version-1","manifest_key":"organizations/00000000-0000-0000-0000-000000000000/erasure/segments/event-1.json.sig.json","manifest_version_id":"manifest-version-1","segment_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","payload_checksum_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","signature_ed25519_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","receipt_sha256":"9261046751ff49752abba59bf5dbc897422d0c5e5833436fb3d8c0153019cc6b"}"#;
        let Ok(receipt_bytes) = serde_json::to_vec(&receipt) else {
            panic!("serialize receipt failed");
        };
        assert_eq!(String::from_utf8_lossy(&receipt_bytes), expected_receipt);
    }
}
