//! Idempotent `WormAuditExporter` for append-only `audit_events`.
//!
//! One pass reads active organizations through the `xfeat_projector` role,
//! reads `audit_events` ordered by `(tx_id, _id)` from each organization's
//! XTDB database, extends the per-organization sequential hash chain
//! (`prev_hash -> event_hash`), builds deterministic zstd-compressed JSONL
//! segments under `organizations/<organization_id>/audit/segments/`, signs
//! the manifest with Ed25519 (key-id aware, rotation-capable) and uploads both
//! objects to the Object-Lock bucket `xfeat-audit-worm`.
//!
//! Scheduling every 5 minutes or 1000 events under `leader_leases` is wired
//! by `XF-18`; this module exposes one idempotent pass and the full signature
//! and chain verifier.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use xfeat_store::{S3Client, S3Error};
use xfeat_xtdb::{XtdbError, XtdbTenantRouter};

pub const AUDIT_WORM_BUCKET: &str = "xfeat-audit-worm";
pub const WORM_AUDIT_EXPORT_INTERVAL: Duration = Duration::from_secs(300);
pub const AUDIT_SEGMENT_MAX_EVENTS: usize = 1000;
pub const AUDIT_CHAIN_SCHEMA_VERSION: u32 = 1;
/// Hash before the first event of an organization's chain (64 hex zeros).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

#[derive(Debug)]
pub enum AuditError {
    S3(S3Error),
    Database(sqlx::Error),
    Xtdb(XtdbError),
    Signature(String),
    Manifest(String),
    Chain(String),
    Repository(String),
    Compress(String),
    Json(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3(error) => write!(formatter, "audit WORM S3 error: {error}"),
            Self::Database(error) => write!(formatter, "audit exporter PostgreSQL error: {error}"),
            Self::Xtdb(error) => write!(formatter, "audit exporter XTDB error: {error}"),
            Self::Signature(reason) => write!(formatter, "audit signature error: {reason}"),
            Self::Manifest(reason) => write!(formatter, "audit manifest error: {reason}"),
            Self::Chain(reason) => write!(formatter, "audit hash chain error: {reason}"),
            Self::Repository(reason) => write!(formatter, "audit repository error: {reason}"),
            Self::Compress(reason) => {
                write!(formatter, "audit segment compression error: {reason}")
            }
            Self::Json(reason) => write!(formatter, "audit segment JSON error: {reason}"),
        }
    }
}

impl Error for AuditError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::S3(error) => Some(error),
            Self::Database(error) => Some(error),
            Self::Xtdb(error) => Some(error),
            Self::Compress(_) | Self::Json(_) => None,
            _ => None,
        }
    }
}

impl From<S3Error> for AuditError {
    fn from(error: S3Error) -> Self {
        Self::S3(error)
    }
}

impl From<sqlx::Error> for AuditError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<XtdbError> for AuditError {
    fn from(error: XtdbError) -> Self {
        Self::Xtdb(error)
    }
}

impl From<std::io::Error> for AuditError {
    fn from(error: std::io::Error) -> Self {
        Self::Compress(error.to_string())
    }
}

impl From<serde_json::Error> for AuditError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}

/// Ed25519 signing key ring with `key_id` selection and rotation support.
/// The active key signs new manifests; verification accepts the active key
/// and any explicitly registered previous verification keys.
#[derive(Clone)]
pub struct AuditKeyRing {
    active_key_id: String,
    signing_key: SigningKey,
    verifying_keys: BTreeMap<String, VerifyingKey>,
}

impl fmt::Debug for AuditKeyRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuditKeyRing")
            .field("active_key_id", &self.active_key_id)
            .field(
                "verification_key_ids",
                &self.verifying_keys.keys().cloned().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl AuditKeyRing {
    pub fn new(active_key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        let active_key_id = active_key_id.into();
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(active_key_id.clone(), signing_key.verifying_key());
        Self {
            active_key_id,
            signing_key,
            verifying_keys,
        }
    }

    /// Adds a previous key's verification key for rotation/verification.
    pub fn with_verification_key(
        mut self,
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Self {
        self.verifying_keys.insert(key_id.into(), verifying_key);
        self
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    pub fn verifying_key(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.verifying_keys.get(key_id)
    }

    fn sign(&self, payload: &[u8]) -> (String, String) {
        let signature = self.signing_key.sign(payload);
        (
            self.active_key_id.clone(),
            hex_encode(&signature.to_bytes()),
        )
    }

    fn verify(&self, key_id: &str, payload: &[u8], signature_hex: &str) -> Result<(), AuditError> {
        let verifying_key = self.verifying_keys.get(key_id).ok_or_else(|| {
            AuditError::Signature(format!("unknown audit signing key_id '{key_id}'"))
        })?;
        let signature_bytes =
            decode_hex(signature_hex).map_err(|error| AuditError::Signature(error.to_string()))?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| AuditError::Signature("invalid Ed25519 signature encoding".to_string()))?;
        verifying_key
            .verify(payload, &signature)
            .map_err(|_| AuditError::Signature("Ed25519 signature verification failed".to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSegmentManifestPayload {
    pub schema_version: u32,
    pub organization_id: Uuid,
    pub from_seq: i64,
    pub to_seq: i64,
    pub event_count: u64,
    pub prev_hash: String,
    pub first_event_hash: String,
    pub last_event_hash: String,
    pub segment_sha256: String,
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSegmentManifest {
    #[serde(flatten)]
    pub payload: AuditSegmentManifestPayload,
    pub signature_ed25519_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEvent {
    pub schema_version: u32,
    pub organization_id: Uuid,
    pub seq: i64,
    pub tx_id: i64,
    pub event_id: String,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub decision: String,
    pub client_ip_hmac: String,
    pub metadata_json: String,
    pub recorded_system_from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainRecord {
    #[serde(flatten)]
    pub event: AuditChainEvent,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuditSegment {
    pub organization_id: Uuid,
    pub from_seq: i64,
    pub to_seq: i64,
    pub event_count: u64,
    pub prev_hash: String,
    pub first_event_hash: String,
    pub last_event_hash: String,
    pub key_id: String,
    pub segment_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuditChain {
    pub organization_id: Uuid,
    pub segment_count: usize,
    pub event_count: u64,
    pub last_seq: i64,
    pub last_event_hash: String,
    pub segments: Vec<VerifiedAuditSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentExport {
    pub from_seq: i64,
    pub to_seq: i64,
    pub event_count: u64,
    pub segment_key: String,
    pub manifest_key: String,
    pub key_id: String,
    pub segment_sha256: String,
    pub last_event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditExportReport {
    pub organization_id: Uuid,
    pub events_written: u64,
    pub segments_written: Vec<SegmentExport>,
    pub last_seq: i64,
    pub last_event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditExportPass {
    pub organizations: Vec<AuditExportReport>,
    pub segments_written: usize,
    pub events_written: u64,
}

pub fn audit_segment_key(organization_id: Uuid, from_seq: i64, to_seq: i64) -> String {
    format!("organizations/{organization_id}/audit/segments/{from_seq}-{to_seq}.jsonl.zst")
}

pub fn audit_manifest_key(organization_id: Uuid, from_seq: i64, to_seq: i64) -> String {
    format!(
        "{}.sig.json",
        audit_segment_key(organization_id, from_seq, to_seq)
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn decode_hex(value: &str) -> Result<Vec<u8>, AuditError> {
    if !value.len().is_multiple_of(2) {
        return Err(AuditError::Signature(
            "hex string has odd length".to_string(),
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let raw = value.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        let high = hex_nibble(raw[index])?;
        let low = hex_nibble(raw[index + 1])?;
        bytes.push((high << 4) | low);
        index += 2;
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Result<u8, AuditError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(AuditError::Signature(format!(
            "invalid hex character: {}",
            byte as char
        ))),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn compute_event_hash(prev_hash: &str, event: &AuditChainEvent) -> Result<String, AuditError> {
    let canonical = serde_json::to_vec(event)?;
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b":");
    hasher.update(&canonical);
    Ok(hex_encode(&hasher.finalize()))
}

fn sign_manifest(
    payload: AuditSegmentManifestPayload,
    keys: &AuditKeyRing,
) -> Result<AuditSegmentManifest, AuditError> {
    let payload_bytes = serde_json::to_vec(&payload)?;
    let (key_id, signature_hex) = keys.sign(&payload_bytes);
    if payload.key_id != key_id {
        return Err(AuditError::Manifest(
            "manifest key_id does not match active signing key".to_string(),
        ));
    }
    Ok(AuditSegmentManifest {
        payload,
        signature_ed25519_hex: signature_hex,
    })
}

fn verify_manifest_signature(
    manifest: &AuditSegmentManifest,
    keys: &AuditKeyRing,
) -> Result<(), AuditError> {
    if manifest.payload.schema_version != AUDIT_CHAIN_SCHEMA_VERSION {
        return Err(AuditError::Manifest(format!(
            "unsupported audit manifest schema version {}",
            manifest.payload.schema_version
        )));
    }
    let payload_bytes = serde_json::to_vec(&manifest.payload)?;
    keys.verify(
        &manifest.payload.key_id,
        &payload_bytes,
        &manifest.signature_ed25519_hex,
    )
}

fn compress_segment(records: &[AuditChainRecord]) -> Result<Vec<u8>, AuditError> {
    let mut jsonl = Vec::new();
    for record in records {
        let line = serde_json::to_vec(record)?;
        jsonl.extend_from_slice(&line);
        jsonl.push(b'\n');
    }
    zstd::stream::encode_all(jsonl.as_slice(), ZSTD_COMPRESSION_LEVEL).map_err(Into::into)
}

fn decompress_segment(segment_bytes: &[u8]) -> Result<Vec<u8>, AuditError> {
    zstd::stream::decode_all(segment_bytes).map_err(|error| {
        AuditError::Compress(format!("zstd segment decompression failed: {error}"))
    })
}

/// Verifies one signed segment: manifest signature with `key_id`, exact segment
/// SHA-256, decompressed JSONL records, per-event hash links and manifest
/// first/last sequence metadata.
pub fn verify_segment(
    segment_bytes: &[u8],
    manifest_bytes: &[u8],
    keys: &AuditKeyRing,
) -> Result<VerifiedAuditSegment, AuditError> {
    let manifest: AuditSegmentManifest = serde_json::from_slice(manifest_bytes)?;
    verify_manifest_signature(&manifest, keys)?;
    let payload = &manifest.payload;
    if payload.from_seq <= 0 || payload.to_seq < payload.from_seq {
        return Err(AuditError::Manifest(format!(
            "invalid segment range {}-{}",
            payload.from_seq, payload.to_seq
        )));
    }
    let expected_count = u64::try_from(payload.to_seq - payload.from_seq + 1)
        .map_err(|_| AuditError::Manifest("segment sequence range overflow".to_string()))?;
    if payload.event_count != expected_count {
        return Err(AuditError::Manifest(format!(
            "manifest event_count {} does not match range {}-{}",
            payload.event_count, payload.from_seq, payload.to_seq
        )));
    }
    let segment_sha256 = sha256_hex(segment_bytes);
    if segment_sha256 != payload.segment_sha256 {
        return Err(AuditError::Signature(
            "segment sha256 does not match signed manifest".to_string(),
        ));
    }
    let jsonl = decompress_segment(segment_bytes)?;
    let mut records = Vec::new();
    for line in jsonl.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: AuditChainRecord = serde_json::from_slice(line)?;
        records.push(record);
    }
    if records.len() as u64 != payload.event_count {
        return Err(AuditError::Manifest(format!(
            "segment contains {} records, manifest declares {}",
            records.len(),
            payload.event_count
        )));
    }
    let mut expected_prev = payload.prev_hash.clone();
    let mut first_hash: Option<String> = None;
    for (offset, record) in records.iter().enumerate() {
        let expected_seq = payload.from_seq
            + i64::try_from(offset)
                .map_err(|_| AuditError::Chain("segment sequence overflow".to_string()))?;
        if record.event.schema_version != AUDIT_CHAIN_SCHEMA_VERSION {
            return Err(AuditError::Chain(format!(
                "unsupported chain event schema version {}",
                record.event.schema_version
            )));
        }
        if record.event.organization_id != payload.organization_id {
            return Err(AuditError::Chain(format!(
                "chain record organization {} does not match manifest {}",
                record.event.organization_id, payload.organization_id
            )));
        }
        if record.event.seq != expected_seq {
            return Err(AuditError::Chain(format!(
                "chain sequence gap: expected {expected_seq}, found {}",
                record.event.seq
            )));
        }
        if record.prev_hash != expected_prev {
            return Err(AuditError::Chain(format!(
                "prev_hash mismatch at seq {}",
                record.event.seq
            )));
        }
        let recomputed = compute_event_hash(&record.prev_hash, &record.event)?;
        if recomputed != record.event_hash {
            return Err(AuditError::Chain(format!(
                "event_hash mismatch at seq {}",
                record.event.seq
            )));
        }
        if first_hash.is_none() {
            first_hash = Some(record.event_hash.clone());
        }
        expected_prev = record.event_hash.clone();
    }
    let first_event_hash = first_hash
        .ok_or_else(|| AuditError::Manifest("segment has no chain records".to_string()))?;
    if first_event_hash != payload.first_event_hash {
        return Err(AuditError::Manifest(
            "first_event_hash mismatch".to_string(),
        ));
    }
    if expected_prev != payload.last_event_hash {
        return Err(AuditError::Manifest("last_event_hash mismatch".to_string()));
    }
    Ok(VerifiedAuditSegment {
        organization_id: payload.organization_id,
        from_seq: payload.from_seq,
        to_seq: payload.to_seq,
        event_count: payload.event_count,
        prev_hash: payload.prev_hash.clone(),
        first_event_hash,
        last_event_hash: payload.last_event_hash.clone(),
        key_id: payload.key_id.clone(),
        segment_sha256,
    })
}

/// Verifies a sequence of signed segments as one continuous chain for the
/// organization. First segment must start at seq 1 with `AUDIT_GENESIS_HASH`;
/// every following segment must continue at `to_seq + 1` and link `prev_hash`
/// to the previous `last_event_hash`.
pub fn verify_chain_segments(
    organization_id: Uuid,
    segments: &[(Vec<u8>, Vec<u8>)],
    keys: &AuditKeyRing,
) -> Result<VerifiedAuditChain, AuditError> {
    let mut verified = Vec::with_capacity(segments.len());
    for (segment_bytes, manifest_bytes) in segments {
        let segment = verify_segment(segment_bytes, manifest_bytes, keys)?;
        if segment.organization_id != organization_id {
            return Err(AuditError::Chain(format!(
                "segment organization {} does not match expected {organization_id}",
                segment.organization_id
            )));
        }
        verified.push(segment);
    }
    verified.sort_by_key(|segment| segment.from_seq);
    let mut last_seq = 0_i64;
    let mut last_hash = AUDIT_GENESIS_HASH.to_string();
    let mut event_count = 0_u64;
    for segment in &verified {
        if segment.from_seq != last_seq + 1 {
            return Err(AuditError::Chain(format!(
                "segment chain gap: expected seq {}, found {}",
                last_seq + 1,
                segment.from_seq
            )));
        }
        if segment.prev_hash != last_hash {
            return Err(AuditError::Chain(format!(
                "segment chain prev_hash mismatch at seq {}",
                segment.from_seq
            )));
        }
        last_seq = segment.to_seq;
        last_hash = segment.last_event_hash.clone();
        event_count += segment.event_count;
    }
    Ok(VerifiedAuditChain {
        organization_id,
        segment_count: verified.len(),
        event_count,
        last_seq,
        last_event_hash: last_hash,
        segments: verified,
    })
}

/// Reads all exported segments from the WORM bucket for one organization and
/// verifies the complete chain. Fails closed on a missing manifest.
pub async fn verify_exported_chain(
    s3: &S3Client,
    keys: &AuditKeyRing,
    organization_id: Uuid,
) -> Result<VerifiedAuditChain, AuditError> {
    let prefix = format!("organizations/{organization_id}/audit/segments/");
    let listed = s3.list_objects(&prefix).await?;
    let mut keys_and_ranges: Vec<(i64, i64, String)> = Vec::new();
    for key in listed.keys {
        if !key.ends_with(".jsonl.zst") {
            continue;
        }
        let range = parse_segment_range(&key)?;
        keys_and_ranges.push((range.0, range.1, key));
    }
    keys_and_ranges.sort_by_key(|(from_seq, _, _)| *from_seq);
    let mut segments = Vec::new();
    for (_, _, key) in keys_and_ranges {
        let segment_response = s3.get_object(&key).await?;
        let manifest_key = format!("{key}.sig.json");
        let manifest_response = s3.get_object(&manifest_key).await?;
        segments.push((segment_response.body, manifest_response.body));
    }
    verify_chain_segments(organization_id, &segments, keys)
}

fn parse_segment_range(key: &str) -> Result<(i64, i64), AuditError> {
    let file = key
        .rsplit('/')
        .next()
        .ok_or_else(|| AuditError::Manifest(format!("invalid segment key '{key}'")))?;
    let stem = file
        .strip_suffix(".jsonl.zst")
        .ok_or_else(|| AuditError::Manifest(format!("invalid segment key '{key}'")))?;
    let (from, to) = stem
        .split_once('-')
        .ok_or_else(|| AuditError::Manifest(format!("invalid segment key '{key}'")))?;
    let from_seq = from
        .parse::<i64>()
        .map_err(|_| AuditError::Manifest(format!("invalid segment range '{key}'")))?;
    let to_seq = to
        .parse::<i64>()
        .map_err(|_| AuditError::Manifest(format!("invalid segment range '{key}'")))?;
    Ok((from_seq, to_seq))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditRow {
    tx_id: i64,
    event_id: String,
    organization_id: Uuid,
    actor_type: String,
    actor_id: Option<String>,
    action: String,
    resource_type: String,
    resource_id: Option<String>,
    decision: String,
    client_ip_hmac: String,
    metadata_json: String,
    recorded_system_from: String,
}

struct ExportedState {
    last_seq: i64,
    last_hash: String,
}

pub struct WormAuditExporter {
    s3: S3Client,
    router: Arc<XtdbTenantRouter>,
    projector_pg: PgPool,
    keys: AuditKeyRing,
    retention_days: i64,
    max_events_per_segment: usize,
    export_interval: Duration,
}

impl fmt::Debug for WormAuditExporter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WormAuditExporter")
            .field("bucket", &self.s3.bucket())
            .field("active_key_id", &self.keys.active_key_id())
            .field("retention_days", &self.retention_days)
            .field("max_events_per_segment", &self.max_events_per_segment)
            .field("export_interval", &self.export_interval)
            .finish_non_exhaustive()
    }
}

impl WormAuditExporter {
    pub fn new(
        s3: S3Client,
        router: Arc<XtdbTenantRouter>,
        projector_pg: PgPool,
        keys: AuditKeyRing,
    ) -> Self {
        Self {
            s3,
            router,
            projector_pg,
            keys,
            retention_days: 365 * 5,
            max_events_per_segment: AUDIT_SEGMENT_MAX_EVENTS,
            export_interval: WORM_AUDIT_EXPORT_INTERVAL,
        }
    }

    pub fn with_retention_days(mut self, retention_days: i64) -> Self {
        self.retention_days = retention_days;
        self
    }

    pub fn with_max_events_per_segment(mut self, max_events_per_segment: usize) -> Self {
        self.max_events_per_segment = max_events_per_segment.max(1);
        self
    }

    pub fn export_interval(&self) -> Duration {
        self.export_interval
    }

    pub fn with_export_interval(mut self, export_interval: Duration) -> Self {
        self.export_interval = export_interval.max(Duration::from_millis(1));
        self
    }

    pub fn max_events_per_segment(&self) -> usize {
        self.max_events_per_segment
    }

    pub fn keys(&self) -> &AuditKeyRing {
        &self.keys
    }

    /// Executes one idempotent export pass across all active/purging
    /// organizations read through the `xfeat_projector` role.
    pub async fn run_pass(&self) -> Result<AuditExportPass, AuditError> {
        let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT id, xtdb_cluster_id, xtdb_database_name FROM organizations \
             WHERE provisioning_status IN ('active', 'purging') ORDER BY id",
        )
        .fetch_all(&self.projector_pg)
        .await?;
        let mut reports = Vec::with_capacity(rows.len());
        let mut segments_written = 0_usize;
        let mut events_written = 0_u64;
        for (organization_id, cluster_id, database_name) in rows {
            self.router
                .register_organization(organization_id, &cluster_id, &database_name)?;
            let report = self.export_organization(organization_id).await?;
            segments_written += report.segments_written.len();
            events_written += report.events_written;
            reports.push(report);
        }
        Ok(AuditExportPass {
            organizations: reports,
            segments_written,
            events_written,
        })
    }

    pub async fn export_organization(
        &self,
        organization_id: Uuid,
    ) -> Result<AuditExportReport, AuditError> {
        let client = self.router.client_for(organization_id).await?;
        let rows = read_audit_rows(&client, organization_id).await?;
        let state = self.load_exported_state(organization_id).await?;
        let available = rows.len() as i64;
        if available < state.last_seq {
            return Err(AuditError::Chain(format!(
                "audit journal for {organization_id} has {available} events, but {} were already exported",
                state.last_seq
            )));
        }
        let mut cursor = usize::try_from(state.last_seq)
            .map_err(|_| AuditError::Chain("exported sequence overflow".to_string()))?;
        let mut last_seq = state.last_seq;
        let mut last_hash = state.last_hash;
        let mut segments_written = Vec::new();
        let mut events_written = 0_u64;
        while cursor < rows.len() {
            let end = (cursor + self.max_events_per_segment).min(rows.len());
            let chunk = &rows[cursor..end];
            let segment = self
                .build_and_upload_segment(
                    organization_id,
                    &chunk_rows_to_chain(chunk, last_seq + 1, &last_hash)?,
                    &last_hash,
                )
                .await?;
            events_written += segment.event_count;
            last_seq = segment.to_seq;
            last_hash = segment.last_event_hash.clone();
            segments_written.push(segment);
            cursor = end;
        }
        Ok(AuditExportReport {
            organization_id,
            events_written,
            segments_written,
            last_seq,
            last_event_hash: last_hash,
        })
    }

    async fn load_exported_state(
        &self,
        organization_id: Uuid,
    ) -> Result<ExportedState, AuditError> {
        let prefix = format!("organizations/{organization_id}/audit/segments/");
        let listed = self.s3.list_objects(&prefix).await?;
        let mut complete_keys = Vec::new();
        for key in &listed.keys {
            if !key.ends_with(".jsonl.zst") {
                continue;
            }
            if listed
                .keys
                .iter()
                .any(|candidate| candidate == &format!("{key}.sig.json"))
            {
                complete_keys.push(key.trim_start_matches(&prefix).to_string());
            }
        }
        complete_keys.sort();
        let mut segments = Vec::new();
        for file in &complete_keys {
            let segment_key = format!("{prefix}{file}");
            let manifest_key = format!("{segment_key}.sig.json");
            let segment_response = self.s3.get_object(&segment_key).await?;
            let manifest_response = self.s3.get_object(&manifest_key).await?;
            segments.push((segment_response.body, manifest_response.body));
        }
        let chain = verify_chain_segments(organization_id, &segments, &self.keys)?;
        Ok(ExportedState {
            last_seq: chain.last_seq,
            last_hash: chain.last_event_hash,
        })
    }

    async fn build_and_upload_segment(
        &self,
        organization_id: Uuid,
        records: &[AuditChainRecord],
        previous_hash: &str,
    ) -> Result<SegmentExport, AuditError> {
        if records.is_empty() {
            return Err(AuditError::Chain("empty audit segment".to_string()));
        }
        let from_seq = records[0].event.seq;
        let to_seq = records[records.len() - 1].event.seq;
        let first_event_hash = records[0].event_hash.clone();
        let last_event_hash = records[records.len() - 1].event_hash.clone();
        let segment_bytes = compress_segment(records)?;
        let segment_sha256 = sha256_hex(&segment_bytes);
        let payload = AuditSegmentManifestPayload {
            schema_version: AUDIT_CHAIN_SCHEMA_VERSION,
            organization_id,
            from_seq,
            to_seq,
            event_count: records.len() as u64,
            prev_hash: previous_hash.to_string(),
            first_event_hash,
            last_event_hash: last_event_hash.clone(),
            segment_sha256: segment_sha256.clone(),
            key_id: self.keys.active_key_id().to_string(),
        };
        let manifest = sign_manifest(payload, &self.keys)?;
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let segment_key = audit_segment_key(organization_id, from_seq, to_seq);
        let manifest_key = audit_manifest_key(organization_id, from_seq, to_seq);

        self.ensure_segment_object(&segment_key, &segment_bytes)
            .await?;
        self.ensure_manifest_object(&manifest_key, &manifest_bytes)
            .await?;

        // Read-after-write verification through the WORM bucket.
        let stored_segment = self.s3.get_object(&segment_key).await?;
        let stored_manifest = self.s3.get_object(&manifest_key).await?;
        verify_segment(&stored_segment.body, &stored_manifest.body, &self.keys)?;

        Ok(SegmentExport {
            from_seq,
            to_seq,
            event_count: records.len() as u64,
            segment_key,
            manifest_key,
            key_id: manifest.payload.key_id,
            segment_sha256,
            last_event_hash,
        })
    }

    async fn ensure_segment_object(
        &self,
        key: &str,
        expected_bytes: &[u8],
    ) -> Result<(), AuditError> {
        if let Some(existing) = self
            .s3
            .get_object_in_bucket_optional(self.s3.bucket(), key, None)
            .await?
        {
            if existing.body != expected_bytes {
                return Err(AuditError::Chain(format!(
                    "existing WORM segment {key} differs from deterministic rebuild"
                )));
            }
            return Ok(());
        }
        let headers = self.worm_headers();
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let response = self
            .s3
            .put_object(key, expected_bytes, &header_refs)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(AuditError::S3(S3Error::Http {
                status: response.status,
                body: response.body_text(),
            }));
        }
        Ok(())
    }

    async fn ensure_manifest_object(
        &self,
        key: &str,
        expected_bytes: &[u8],
    ) -> Result<(), AuditError> {
        if let Some(existing) = self
            .s3
            .get_object_in_bucket_optional(self.s3.bucket(), key, None)
            .await?
        {
            if existing.body != expected_bytes {
                return Err(AuditError::Manifest(format!(
                    "existing WORM manifest {key} differs from deterministic rebuild"
                )));
            }
            return Ok(());
        }
        let headers = self.worm_headers();
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let response = self
            .s3
            .put_object(key, expected_bytes, &header_refs)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(AuditError::S3(S3Error::Http {
                status: response.status,
                body: response.body_text(),
            }));
        }
        Ok(())
    }

    fn worm_headers(&self) -> Vec<(&'static str, String)> {
        let retain_until = (Utc::now() + ChronoDuration::days(self.retention_days))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        vec![
            ("x-amz-object-lock-mode", "COMPLIANCE".to_string()),
            ("x-amz-object-lock-retain-until-date", retain_until),
            ("x-amz-object-lock-legal-hold", "ON".to_string()),
        ]
    }
}

fn chunk_rows_to_chain(
    rows: &[AuditRow],
    first_seq: i64,
    previous_hash: &str,
) -> Result<Vec<AuditChainRecord>, AuditError> {
    let mut records = Vec::with_capacity(rows.len());
    let mut prev_hash = previous_hash.to_string();
    for (offset, row) in rows.iter().enumerate() {
        let seq = first_seq
            + i64::try_from(offset)
                .map_err(|_| AuditError::Chain("sequence overflow".to_string()))?;
        let event = AuditChainEvent {
            schema_version: AUDIT_CHAIN_SCHEMA_VERSION,
            organization_id: row.organization_id,
            seq,
            tx_id: row.tx_id,
            event_id: row.event_id.clone(),
            actor_type: row.actor_type.clone(),
            actor_id: row.actor_id.clone(),
            action: row.action.clone(),
            resource_type: row.resource_type.clone(),
            resource_id: row.resource_id.clone(),
            decision: row.decision.clone(),
            client_ip_hmac: row.client_ip_hmac.clone(),
            metadata_json: row.metadata_json.clone(),
            recorded_system_from: row.recorded_system_from.clone(),
        };
        let event_hash = compute_event_hash(&prev_hash, &event)?;
        records.push(AuditChainRecord {
            event,
            prev_hash: prev_hash.clone(),
            event_hash: event_hash.clone(),
        });
        prev_hash = event_hash;
    }
    Ok(records)
}

async fn read_audit_rows(
    client: &xfeat_xtdb::XtdbClient,
    expected_organization_id: Uuid,
) -> Result<Vec<AuditRow>, AuditError> {
    let rows = client
        .query(
            "SELECT CAST(t._id AS BIGINT) AS tx_id, \
             CAST(a._id AS VARCHAR) AS event_id, \
             CAST(a.organization_id AS VARCHAR) AS organization_id, \
             CAST(a.actor_type AS VARCHAR) AS actor_type, \
             CAST(a.actor_id AS VARCHAR) AS actor_id, \
             CAST(a.action AS VARCHAR) AS action, \
             CAST(a.resource_type AS VARCHAR) AS resource_type, \
             CAST(a.resource_id AS VARCHAR) AS resource_id, \
             CAST(a.decision AS VARCHAR) AS decision, \
             CAST(a.client_ip_hmac AS VARCHAR) AS client_ip_hmac, \
             CAST(a.metadata_json AS VARCHAR) AS metadata_json, \
             CAST(a._system_from AS VARCHAR) AS recorded_system_from \
             FROM audit_events a JOIN xt.txs t ON a._system_from = t.system_time \
             ORDER BY tx_id ASC, event_id ASC",
            &[],
        )
        .await
        .map_err(|error| AuditError::Repository(error.to_string()))?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let parse_uuid =
            |column: &str, value: Option<String>| -> Result<Option<Uuid>, AuditError> {
                match value {
                    None => Ok(None),
                    Some(text) => Uuid::parse_str(&text).map(Some).map_err(|error| {
                        AuditError::Chain(format!("invalid {column} UUID '{text}': {error}"))
                    }),
                }
            };
        let tx_id: i64 = row
            .try_get("tx_id")
            .map_err(|error| AuditError::Repository(format!("reading tx_id: {error}")))?;
        let event_id: String = row
            .try_get("event_id")
            .map_err(|error| AuditError::Repository(format!("reading event_id: {error}")))?;
        let organization_id_text: String = row
            .try_get("organization_id")
            .map_err(|error| AuditError::Repository(format!("reading organization_id: {error}")))?;
        let organization_id = Uuid::parse_str(&organization_id_text).map_err(|error| {
            AuditError::Chain(format!(
                "invalid audit organization_id '{organization_id_text}': {error}"
            ))
        })?;
        if organization_id != expected_organization_id {
            return Err(AuditError::Chain(format!(
                "audit_events contains organization {organization_id}, expected {expected_organization_id}"
            )));
        }
        let actor_id_text: Option<String> = row
            .try_get("actor_id")
            .map_err(|error| AuditError::Repository(format!("reading actor_id: {error}")))?;
        let resource_id_text: Option<String> = row
            .try_get("resource_id")
            .map_err(|error| AuditError::Repository(format!("reading resource_id: {error}")))?;
        let actor_id = parse_uuid("actor_id", actor_id_text)?;
        let resource_id = parse_uuid("resource_id", resource_id_text)?;
        let string_column = |column: &str| -> Result<String, AuditError> {
            row.try_get(column)
                .map_err(|error| AuditError::Repository(format!("reading {column}: {error}")))
        };
        result.push(AuditRow {
            tx_id,
            event_id,
            organization_id,
            actor_type: string_column("actor_type")?,
            actor_id: actor_id.map(|value| value.to_string()),
            action: string_column("action")?,
            resource_type: string_column("resource_type")?,
            resource_id: resource_id.map(|value| value.to_string()),
            decision: string_column("decision")?,
            client_ip_hmac: string_column("client_ip_hmac")?,
            metadata_json: string_column("metadata_json")?,
            recorded_system_from: string_column("recorded_system_from")?,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8).wrapping_mul(11);
        }
        SigningKey::from_bytes(&bytes)
    }

    fn sample_manifest() -> (AuditKeyRing, Vec<u8>, Vec<u8>) {
        let keys = AuditKeyRing::new("k1", key(3));
        let record = AuditChainRecord {
            event: AuditChainEvent {
                schema_version: 1,
                organization_id: Uuid::from_u128(9),
                seq: 1,
                tx_id: 7,
                event_id: "event-1".to_string(),
                actor_type: "organization_member".to_string(),
                actor_id: Some(Uuid::from_u128(2).to_string()),
                action: "task.create".to_string(),
                resource_type: "task".to_string(),
                resource_id: Some(Uuid::from_u128(4).to_string()),
                decision: "allow".to_string(),
                client_ip_hmac: "hmac-sha256:test".to_string(),
                metadata_json: "{\"status\":\"ready\"}".to_string(),
                recorded_system_from: "2026-12-28 12:00:00Z".to_string(),
            },
            prev_hash: AUDIT_GENESIS_HASH.to_string(),
            event_hash: String::new(),
        };
        let mut record = record;
        record.event_hash = compute_event_hash(&record.prev_hash, &record.event)
            .unwrap_or_else(|error| panic!("hash: {error}"));
        let segment =
            compress_segment(&[record.clone()]).unwrap_or_else(|error| panic!("compress: {error}"));
        let payload = AuditSegmentManifestPayload {
            schema_version: 1,
            organization_id: Uuid::from_u128(9),
            from_seq: 1,
            to_seq: 1,
            event_count: 1,
            prev_hash: AUDIT_GENESIS_HASH.to_string(),
            first_event_hash: record.event_hash.clone(),
            last_event_hash: record.event_hash,
            segment_sha256: sha256_hex(&segment),
            key_id: "k1".to_string(),
        };
        let manifest =
            sign_manifest(payload, &keys).unwrap_or_else(|error| panic!("manifest: {error}"));
        let manifest_bytes =
            serde_json::to_vec(&manifest).unwrap_or_else(|error| panic!("manifest json: {error}"));
        (keys, segment, manifest_bytes)
    }

    #[test]
    fn defaults_match_export_cadence_and_batch_limit() {
        assert_eq!(WORM_AUDIT_EXPORT_INTERVAL, Duration::from_secs(300));
        assert_eq!(AUDIT_SEGMENT_MAX_EVENTS, 1000);
    }

    #[test]
    fn signature_and_chain_verifier_detect_tampering() {
        let (keys, segment, manifest_bytes) = sample_manifest();
        let verified = verify_segment(&segment, &manifest_bytes, &keys);
        assert!(verified.is_ok());
        let chain = verify_chain_segments(
            Uuid::from_u128(9),
            &[(segment.clone(), manifest_bytes.clone())],
            &keys,
        );
        assert!(chain.is_ok());
        let mut tampered_segment = segment.clone();
        tampered_segment[0] ^= 0x01;
        assert!(verify_segment(&tampered_segment, &manifest_bytes, &keys).is_err());
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&manifest_bytes).unwrap_or(serde_json::Value::Null);
        manifest["last_event_hash"] = serde_json::Value::String("0".repeat(64));
        let tampered_manifest = serde_json::to_vec(&manifest).unwrap_or_default();
        assert!(verify_segment(&segment, &tampered_manifest, &keys).is_err());
    }

    #[test]
    fn rotation_accepts_old_manifest_key_and_signs_new_with_active() {
        let old_signing = key(3);
        let old_verifying = old_signing.verifying_key();
        let (keys, segment, manifest_bytes) = sample_manifest();
        assert_eq!(keys.verifying_key("k1"), Some(&old_verifying));
        let rotated = AuditKeyRing::new("k2", key(9)).with_verification_key("k1", old_verifying);
        assert!(verify_segment(&segment, &manifest_bytes, &rotated).is_ok());
        assert!(
            verify_segment(&segment, &manifest_bytes, &AuditKeyRing::new("k2", key(9))).is_err()
        );
    }

    #[test]
    fn genesis_and_k1_key_names_are_used() {
        assert_eq!(AUDIT_GENESIS_HASH.len(), 64);
        let organization_id = Uuid::from_u128(10);
        assert_eq!(
            audit_segment_key(organization_id, 1, 1000),
            format!("organizations/{organization_id}/audit/segments/1-1000.jsonl.zst")
        );
        assert_eq!(
            audit_manifest_key(organization_id, 1, 1000),
            format!("organizations/{organization_id}/audit/segments/1-1000.jsonl.zst.sig.json")
        );
    }
}
