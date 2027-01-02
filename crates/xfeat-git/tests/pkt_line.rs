//! Cross-platform property/corpus/raw tests and Unix real-Git capture tests for `XF-195`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use chrono::{DateTime, Utc};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
#[cfg(unix)]
use uuid::Uuid;
#[cfg(unix)]
use xfeat_git::GitError;
#[cfg(unix)]
use xfeat_git::gateway::GatewayConfig;
use xfeat_git::gateway::ZERO_OID;
use xfeat_git::pkt_line::{
    AdvertisedReference, Advertisement, CapabilitySet, PKT_LINE_MAX_LENGTH, PktLineFrame,
    PktLineLimits, PktLineReader, ProtocolRejection, ProtocolViolationKind, admit_receive_pack,
    encode_advertisement,
};

#[cfg(unix)]
use xfeat_secrets::{
    ChangeSetState, CommitIdentity, GitAuditError, GitAuditHook, GitAuditReasonCode, PeerIdentity,
    SshBotKeyVerificationSet,
};
use xfeat_secrets::{
    GitAuditAction, GitAuditDecision, GitAuditEvent, GitAuditMetadata, GitAuditResourceType,
};
#[cfg(unix)]
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;
type RawRejectionCase = (
    &'static str,
    Vec<u8>,
    ProtocolViolationKind,
    &'static str,
    Option<&'static str>,
    usize,
);
type StagingRejectionCase = (
    &'static str,
    Vec<u8>,
    ProtocolViolationKind,
    Option<&'static str>,
    usize,
    Option<usize>,
);
#[cfg(unix)]
type AuditCaptureCase = (
    &'static str,
    Vec<u8>,
    ProtocolViolationKind,
    &'static str,
    Option<&'static str>,
);

const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
// Documented parser grammar fixture; GatewayConfig configs derive it from metadata.
const EXPECTED_REFNAME: &str = "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository";
const OID_ONE: &str = "1111111111111111111111111111111111111111";
const OID_TWO: &str = "2222222222222222222222222222222222222222";
const NEW_OID: &str = "0123456789abcdef0123456789abcdef01234567";
#[cfg(unix)]
const VERIFICATION_TIME_TEXT: &str = "2026-01-01T00:00:00Z";
const CORPUS_SEED: [u8; 32] = [
    0x19, 0x5, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let length = payload.len() + 4;
    assert!(length <= 0xffff);
    let mut output = format!("{length:04x}").into_bytes();
    output.extend_from_slice(payload);
    output
}

fn command_payload(old_oid: &str, new_oid: &str, refname: &str) -> Vec<u8> {
    format!("{old_oid} {new_oid} {refname}\n").into_bytes()
}

fn command_payload_with_capabilities(
    old_oid: &str,
    new_oid: &str,
    refname: &str,
    capability_text: &str,
) -> Vec<u8> {
    let mut payload = format!("{old_oid} {new_oid} {refname}").into_bytes();
    payload.push(0);
    payload.extend_from_slice(capability_text.as_bytes());
    payload.push(b'\n');
    payload
}

fn advertisement_line(oid: &str, refname: &str, capability_text: &str) -> Vec<u8> {
    let mut payload = format!("{oid} {refname}").into_bytes();
    payload.push(0);
    payload.extend_from_slice(capability_text.as_bytes());
    payload.push(b'\n');
    frame(&payload)
}

struct CountingReader {
    data: Vec<u8>,
    position: usize,
    bytes_read: Arc<AtomicUsize>,
}

impl CountingReader {
    fn new(data: Vec<u8>) -> (Self, Arc<AtomicUsize>) {
        let bytes_read = Arc::new(AtomicUsize::new(0));
        (
            Self {
                data,
                position: 0,
                bytes_read: Arc::clone(&bytes_read),
            },
            bytes_read,
        )
    }

    fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> &[u8] {
        &self.data[self.position..]
    }
}

impl Read for CountingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.position >= self.data.len() {
            return Ok(0);
        }
        let count = (self.data.len() - self.position).min(buffer.len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        self.bytes_read.fetch_add(count, Ordering::SeqCst);
        Ok(count)
    }
}

#[derive(Clone)]
enum ReadStep {
    Bytes(Vec<u8>),
    Error(ErrorKind),
}

struct ScriptedReader {
    steps: VecDeque<ReadStep>,
    bytes_returned: Arc<AtomicUsize>,
}

impl ScriptedReader {
    fn new(steps: Vec<ReadStep>) -> (Self, Arc<AtomicUsize>) {
        let bytes_returned = Arc::new(AtomicUsize::new(0));
        (
            Self {
                steps: steps.into(),
                bytes_returned: Arc::clone(&bytes_returned),
            },
            bytes_returned,
        )
    }
}

impl Read for ScriptedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.steps.pop_front() {
            Some(ReadStep::Bytes(bytes)) => {
                let count = bytes.len().min(buffer.len());
                buffer[..count].copy_from_slice(&bytes[..count]);
                if count < bytes.len() {
                    self.steps
                        .push_front(ReadStep::Bytes(bytes[count..].to_vec()));
                }
                self.bytes_returned.fetch_add(count, Ordering::SeqCst);
                Ok(count)
            }
            Some(ReadStep::Error(kind)) => Err(io::Error::new(kind, "CANARY_SCRIPTED_IO_SECRET")),
            None => Ok(0),
        }
    }
}

struct StagingCacheProbe {
    _temporary: tempfile::TempDir,
    staging_path: PathBuf,
    mirror_cache_path: PathBuf,
    staged_pack_bytes: usize,
    staged_operations: usize,
    initial_staging: Vec<(String, Vec<u8>)>,
    initial_cache: Vec<(String, Vec<u8>)>,
}

impl StagingCacheProbe {
    fn new() -> Result<Self, TestError> {
        let temporary = tempfile::tempdir()?;
        let staging_path = temporary.path().join("staging");
        let mirror_cache_path = temporary.path().join("mirror-cache");
        fs::create_dir_all(&staging_path)?;
        fs::create_dir_all(&mirror_cache_path)?;
        fs::write(staging_path.join("sentinel.txt"), b"staging-sentinel")?;
        fs::write(mirror_cache_path.join("sentinel.txt"), b"cache-sentinel")?;
        let initial_staging = snapshot_directory(&staging_path)?;
        let initial_cache = snapshot_directory(&mirror_cache_path)?;
        Ok(Self {
            _temporary: temporary,
            staging_path,
            mirror_cache_path,
            staged_pack_bytes: 0,
            staged_operations: 0,
            initial_staging,
            initial_cache,
        })
    }

    fn stage_from<R: Read>(
        &mut self,
        admitted: xfeat_git::pkt_line::AdmittedReceivePack<R>,
    ) -> Result<xfeat_git::pkt_line::PackStream<R>, TestError> {
        let marker = format!(
            "command={}\nheader_bytes={}\n",
            admitted.command().refname,
            admitted.header_bytes()
        );
        let pack_stream = admitted.into_pack_stream();
        fs::write(self.staging_path.join("admitted.marker"), marker.as_bytes())?;
        self.staged_operations += 1;
        Ok(pack_stream)
    }

    fn record_pack_bytes(&mut self, count: usize) {
        self.staged_pack_bytes += count;
    }

    fn staged_pack_bytes(&self) -> usize {
        self.staged_pack_bytes
    }

    fn staged_operations(&self) -> usize {
        self.staged_operations
    }

    fn assert_no_staging(&self) -> TestResult {
        assert_eq!(self.staged_pack_bytes, 0);
        assert_eq!(self.staged_operations, 0);
        assert_eq!(
            snapshot_directory(&self.staging_path)?,
            self.initial_staging
        );
        assert_eq!(
            snapshot_directory(&self.mirror_cache_path)?,
            self.initial_cache
        );
        Ok(())
    }

    fn assert_unchanged(&self) -> TestResult {
        self.assert_no_staging()
    }

    fn staging_path(&self) -> &Path {
        &self.staging_path
    }

    fn mirror_cache_path(&self) -> &Path {
        &self.mirror_cache_path
    }
}

fn snapshot_directory(path: &Path) -> Result<Vec<(String, Vec<u8>)>, TestError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = fs::read(entry.path())?;
        entries.push((name, bytes));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

#[cfg(unix)]
#[derive(Default)]
struct RecordingHook {
    events: Mutex<Vec<GitAuditEvent>>,
}

#[cfg(unix)]
impl RecordingHook {
    fn events(&self) -> Result<Vec<GitAuditEvent>, TestError> {
        Ok(self
            .events
            .lock()
            .map_err(|_| test_error("recording hook lock poisoned"))?
            .clone())
    }
}

#[cfg(unix)]
impl GitAuditHook for RecordingHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        self.events
            .lock()
            .map_err(|_| GitAuditError {
                code: "lock_poisoned".to_string(),
            })?
            .push(event.clone());
        Ok(())
    }
}

#[cfg(unix)]
struct FailingHook {
    attempts: Mutex<Vec<GitAuditEvent>>,
}

#[cfg(unix)]
impl FailingHook {
    fn new() -> Self {
        Self {
            attempts: Mutex::new(Vec::new()),
        }
    }

    fn attempts(&self) -> Result<Vec<GitAuditEvent>, TestError> {
        Ok(self
            .attempts
            .lock()
            .map_err(|_| test_error("failing hook lock poisoned"))?
            .clone())
    }
}

#[cfg(unix)]
impl GitAuditHook for FailingHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        self.attempts
            .lock()
            .map_err(|_| GitAuditError {
                code: "lock_poisoned".to_string(),
            })?
            .push(event.clone());
        Err(GitAuditError {
            code: "audit_sink_unavailable".to_string(),
        })
    }
}

#[cfg(unix)]
fn gateway_config() -> Result<GatewayConfig, TestError> {
    let time = DateTime::parse_from_rfc3339(VERIFICATION_TIME_TEXT)?.with_timezone(&Utc);
    let identity = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
    let organization_uuid = Uuid::parse_str(ORGANIZATION_ID)?;
    let verification_keys =
        SshBotKeyVerificationSet::from_records(organization_uuid, time, Vec::new())?;
    let metadata = FixtureRepositoryMetadata {
        task_id: "0190a000-0000-7000-8000-000000000003".to_string(),
        run_id: RUN_ID.to_string(),
        attempt: 0,
        repository_id: REPOSITORY_ID.to_string(),
        slug: "repository".to_string(),
        branch_repository_token: "repository".to_string(),
        base_oid: OID_ONE.to_string(),
        upstream_url: "/tmp/upstream.git".to_string(),
    };
    let resolved = BranchResolver::new().resolve(&metadata)?;
    Ok(GatewayConfig {
        organization_id: ORGANIZATION_ID.to_string(),
        repository_id: REPOSITORY_ID.to_string(),
        task_id: metadata.task_id,
        run_id: metadata.run_id,
        slug: metadata.slug,
        branch_repository_token: metadata.branch_repository_token,
        attempt: metadata.attempt,
        expected_branch_name: resolved.expected_branch_name,
        expected_refname: resolved.expected_refname,
        base_oid: OID_ONE.to_string(),
        expected_upstream_oid: ZERO_OID.to_string(),
        upstream_path: "/tmp/upstream.git".to_string(),
        require_signed_commits: false,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state: ChangeSetState::Open,
        fencing_token: 7,
        peer_identity: PeerIdentity::VsockGuestCid(42),
        trusted_author_identity: identity.clone(),
        trusted_committer_identity: identity,
        verification_time: time,
        verification_keys,
        rejected_verification_keys: Vec::new(),
    })
}

fn assert_submitted_refname_validates(rejection: &ProtocolRejection) -> TestResult {
    let metadata = GitAuditMetadata {
        repository_id: Some(REPOSITORY_ID.to_string()),
        run_id: Some(RUN_ID.to_string()),
        attempt: Some(0),
        fencing_token: Some(7),
        change_set_id: Some(CHANGE_SET_ID.to_string()),
        expected_refname: Some(EXPECTED_REFNAME.to_string()),
        submitted_refname: rejection.audit_submitted_refname().map(str::to_owned),
        reason_code: Some(rejection.reason_code()),
        ..GitAuditMetadata::default()
    };
    let event = GitAuditEvent {
        organization_id: ORGANIZATION_ID.to_string(),
        action: GitAuditAction::GitGatewayPushReject,
        decision: GitAuditDecision::Deny,
        resource_type: GitAuditResourceType::Repository,
        resource_id: REPOSITORY_ID.to_string(),
        metadata,
    };
    event
        .validate()
        .map_err(|error| test_error(format!("audit event invalid: {error}")))
}

fn valid_advertised_refname(refname: &str) -> bool {
    if refname.is_empty() || !refname.is_ascii() || refname.len() > 255 {
        return false;
    }
    let base = refname.strip_suffix("^{}").unwrap_or(refname);
    if !base.starts_with("refs/") {
        return false;
    }
    base.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !component.ends_with('.')
            && !component.ends_with(".lock")
            && !component.contains("..")
            && !component.contains("@{")
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn valid_lower_oid(oid: &str) -> bool {
    oid.len() == 40
        && oid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn assert_advertisement_invariants(advertisement: &Advertisement) -> TestResult {
    assert!(!advertisement.references().is_empty());
    for reference in advertisement.references() {
        assert!(valid_lower_oid(&reference.oid) || reference.oid == ZERO_OID);
        if reference.refname == "capabilities^{}" {
            assert_eq!(reference.oid, ZERO_OID);
            assert_eq!(advertisement.references().len(), 1);
        } else {
            assert_ne!(reference.oid, ZERO_OID);
            assert!(valid_advertised_refname(&reference.refname));
        }
    }
    for token in advertisement.capabilities().tokens() {
        assert!(!token.is_empty());
        assert!(token.len() <= 256);
        let lower = token.to_ascii_lowercase();
        assert!(!lower.starts_with("push-option"));
        assert!(!lower.starts_with("version="));
        if lower.starts_with("object-format=") {
            assert_eq!(token, "object-format=sha1");
        }
        if token == "agent=" {
            return Err(test_error("empty agent capability accepted"));
        }
    }
    Ok(())
}

fn assert_admission_invariants<R: Read>(
    admitted: &xfeat_git::pkt_line::AdmittedReceivePack<R>,
) -> TestResult {
    let command = admitted.command();
    assert!(valid_lower_oid(&command.old_oid) || command.old_oid == ZERO_OID);
    assert!(valid_lower_oid(&command.new_oid));
    assert_ne!(command.new_oid, ZERO_OID);
    assert_eq!(command.refname, EXPECTED_REFNAME);
    let lower_refname = command.refname.to_ascii_lowercase();
    assert!(lower_refname.starts_with("refs/heads/"));
    assert!(!lower_refname.contains(".."));
    assert!(!lower_refname.contains("@{"));
    assert!(!lower_refname.ends_with(".lock"));
    let advertised = CapabilitySet::gateway_default();
    let advertised_tokens: Vec<&str> = advertised.tokens().collect();
    let mut seen_agent = false;
    for token in admitted.capabilities() {
        let lower = token.to_ascii_lowercase();
        assert!(!lower.starts_with("push-option"));
        if token.starts_with("agent=") {
            assert!(!seen_agent);
            seen_agent = true;
            assert!(
                advertised_tokens
                    .iter()
                    .any(|value| value.starts_with("agent="))
            );
        } else {
            assert!(advertised_tokens.contains(&token.as_str()));
        }
        assert!(
            matches!(
                token.as_str(),
                "report-status"
                    | "report-status-v2"
                    | "side-band-64k"
                    | "quiet"
                    | "atomic"
                    | "ofs-delta"
                    | "object-format=sha1"
            ) || token.starts_with("agent=")
        );
    }
    Ok(())
}

fn first_frame_length(bytes: &[u8]) -> Result<usize, TestError> {
    if bytes.len() < 4 {
        return Err(test_error("missing frame header"));
    }
    let header =
        std::str::from_utf8(&bytes[..4]).map_err(|_| test_error("frame header is not ASCII"))?;
    let declared = usize::from_str_radix(header, 16)
        .map_err(|_| test_error(format!("invalid frame header {header}")))?;
    Ok(declared)
}

fn observe_arbitrary_bytes(
    data: &[u8],
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
    probe: &StagingCacheProbe,
) -> Result<String, TestError> {
    let (advertisement_reader, advertisement_handle) = CountingReader::new(data.to_vec());
    let mut advertisement_slice = advertisement_reader;
    let advertisement_result = Advertisement::parse(&mut advertisement_slice, limits);
    let advertisement_physical = advertisement_handle.load(Ordering::SeqCst);
    if advertisement_physical > data.len()
        || advertisement_slice.position() != advertisement_physical
    {
        return Err(test_error("advertisement read beyond input"));
    }
    let advertisement_summary = match advertisement_result {
        Ok(advertisement) => {
            assert_advertisement_invariants(&advertisement)?;
            "ok".to_string()
        }
        Err(rejection) => {
            if rejection.audit_submitted_refname().is_some() {
                return Err(test_error(
                    "advertisement rejection carried submitted_refname",
                ));
            }
            format!("err:{:?}", rejection.kind())
        }
    };

    let (reader, handle) = CountingReader::new(data.to_vec());
    let admit_result = admit_receive_pack(reader, EXPECTED_REFNAME, advertised, limits);
    let physical = handle.load(Ordering::SeqCst);
    if physical > data.len() {
        return Err(test_error("admission read beyond input"));
    }
    let admit_summary = match admit_result {
        Ok(admitted) => {
            assert_admission_invariants(&admitted)?;
            if admitted.header_bytes() != physical {
                return Err(test_error(
                    "accepted header_bytes does not equal physical reads",
                ));
            }
            let header_bytes = admitted.header_bytes();
            let pack_stream = admitted.into_pack_stream();
            if pack_stream.bytes_read() != 0 {
                return Err(test_error("pack read during admission"));
            }
            let inner = pack_stream.into_inner();
            if inner.position() != header_bytes || inner.remaining() != &data[header_bytes..] {
                return Err(test_error("reader not positioned at first pack byte"));
            }
            format!("ok:{header_bytes}")
        }
        Err(rejection) => {
            if let Some(submitted_refname) = rejection.audit_submitted_refname() {
                let metadata = GitAuditMetadata {
                    repository_id: Some(REPOSITORY_ID.to_string()),
                    run_id: Some(RUN_ID.to_string()),
                    attempt: Some(0),
                    fencing_token: Some(7),
                    change_set_id: Some(CHANGE_SET_ID.to_string()),
                    expected_refname: Some(EXPECTED_REFNAME.to_string()),
                    submitted_refname: Some(submitted_refname.to_string()),
                    reason_code: Some(rejection.reason_code()),
                    ..GitAuditMetadata::default()
                };
                let event = GitAuditEvent {
                    organization_id: ORGANIZATION_ID.to_string(),
                    action: GitAuditAction::GitGatewayPushReject,
                    decision: GitAuditDecision::Deny,
                    resource_type: GitAuditResourceType::Repository,
                    resource_id: REPOSITORY_ID.to_string(),
                    metadata,
                };
                event
                    .validate()
                    .map_err(|error| test_error(format!("submitted refname invalid: {error}")))?;
            }
            let reason_token = rejection.reason_code().as_str();
            if !matches!(
                reason_token,
                "push_options_rejected"
                    | "refname_rejected"
                    | "multiple_references_rejected"
                    | "protocol_violation"
            ) {
                return Err(test_error("unknown audit reason token"));
            }
            format!(
                "err:{:?}:{:?}",
                rejection.kind(),
                rejection.audit_submitted_refname()
            )
        }
    };
    probe.assert_no_staging()?;
    Ok(format!("{advertisement_summary}|{admit_summary}"))
}

fn run_arbitrary_property_once(
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
    probe: &StagingCacheProbe,
) -> Result<Vec<String>, TestError> {
    let outcomes = RefCell::new(Vec::new());
    let strategy = proptest::collection::vec(any::<u8>(), 0..=4096);
    let config = Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CORPUS_SEED),
    );
    runner
        .run(&strategy, |data| {
            let summary = observe_arbitrary_bytes(&data, advertised, limits, probe)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            outcomes.borrow_mut().push(summary);
            Ok(())
        })
        .map_err(|error| test_error(format!("arbitrary bytes property failed: {error}")))?;
    Ok(outcomes.into_inner())
}

#[test]
fn deterministic_property_arbitrary_bytes_never_panic_and_never_read_pack() -> TestResult {
    let advertised = CapabilitySet::gateway_default();
    let limits = PktLineLimits::default();
    let probe = StagingCacheProbe::new()?;
    let first_run = run_arbitrary_property_once(&advertised, &limits, &probe)?;
    let second_run = run_arbitrary_property_once(&advertised, &limits, &probe)?;
    assert_eq!(first_run, second_run);
    assert_eq!(first_run.len(), 256);
    probe.assert_unchanged()?;
    Ok(())
}

fn mutate_request(template: &[u8], selector: usize, index: usize, value: u8) -> Vec<u8> {
    match selector % 14 {
        0 => {
            let mut mutated = template.to_vec();
            if !mutated.is_empty() {
                let offset = index % mutated.len();
                mutated[offset] ^= value;
            }
            mutated
        }
        1 => {
            let mut mutated = template.to_vec();
            let offset = index % 4;
            mutated[offset] = value;
            mutated
        }
        2 => {
            let limit = index % (template.len() + 1);
            template[..limit].to_vec()
        }
        3 => {
            let mut mutated = template.to_vec();
            mutated.push(value);
            mutated
        }
        4 => {
            let mut mutated = template.to_vec();
            mutated.extend_from_slice(template);
            mutated
        }
        5 => {
            let mut mutated = template.to_vec();
            let offset = index % (mutated.len() + 1);
            mutated.splice(offset..offset, b"0001".iter().copied());
            mutated
        }
        6 => {
            let mut mutated = template.to_vec();
            let offset = index % (mutated.len() + 1);
            mutated.insert(offset, 0);
            mutated
        }
        7 => {
            let payload = command_payload(&"a".repeat(64), NEW_OID, EXPECTED_REFNAME);
            frame(&payload)
        }
        8 => {
            let payload = command_payload(OID_ONE, ZERO_OID, EXPECTED_REFNAME);
            frame(&payload)
        }
        9 => {
            let payload = command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                " push-option",
            );
            frame(&payload)
        }
        10 => {
            let payload = command_payload(OID_ONE, OID_TWO, "refs/heads/other");
            let mut mutated = template.to_vec();
            mutated.extend_from_slice(&frame(&payload));
            mutated
        }
        11 => {
            let oversized_refname = format!("refs/heads/{}", "a".repeat(300));
            let payload = command_payload(ZERO_OID, NEW_OID, &oversized_refname);
            frame(&payload)
        }
        12 => {
            let payload = command_payload(ZERO_OID, NEW_OID, "refs/heads/main");
            frame(&payload)
        }
        _ => {
            let payload = command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                "report-status\0quiet",
            );
            frame(&payload)
        }
    }
}

fn mutate_advertisement(template: &[u8], selector: usize, index: usize, value: u8) -> Vec<u8> {
    match selector % 10 {
        0 => {
            let mut mutated = template.to_vec();
            if !mutated.is_empty() {
                let offset = index % mutated.len();
                mutated[offset] ^= value;
            }
            mutated
        }
        1 => {
            let mut mutated = template.to_vec();
            mutated[index % 4] = value;
            mutated
        }
        2 => {
            let limit = index % (template.len() + 1);
            template[..limit].to_vec()
        }
        3 => {
            let mut mutated = template.to_vec();
            mutated.push(value);
            mutated
        }
        4 => {
            let mut mutated = template.to_vec();
            mutated.extend_from_slice(template);
            mutated
        }
        5 => {
            let mut mutated = template.to_vec();
            let offset = index % (mutated.len() + 1);
            mutated.splice(offset..offset, b"0001".iter().copied());
            mutated
        }
        6 => {
            let mut mutated = template.to_vec();
            let offset = index % (mutated.len() + 1);
            mutated.insert(offset, 0);
            mutated
        }
        7 => advertisement_line(OID_ONE, "refs/heads/x", "push-options"),
        8 => frame(b"version 1\n"),
        _ => advertisement_line(OID_ONE, "HEAD", ""),
    }
}

#[test]
fn deterministic_property_structured_mutations_preserve_admission_invariants() -> TestResult {
    let mut request_template = frame(&command_payload_with_capabilities(
        ZERO_OID,
        NEW_OID,
        EXPECTED_REFNAME,
        " report-status",
    ));
    request_template.extend_from_slice(b"0000PACK");
    let mut advertisement_template = advertisement_line(OID_ONE, "refs/heads/x", "report-status");
    advertisement_template
        .extend_from_slice(&frame(format!("{OID_TWO} refs/tags/v1\n").as_bytes()));
    advertisement_template.extend_from_slice(b"0000");
    let advertised = CapabilitySet::gateway_default();
    let limits = PktLineLimits::default();
    let probe = StagingCacheProbe::new()?;
    let strategy = (any::<bool>(), 0_usize..16, any::<usize>(), any::<u8>());
    let config = Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CORPUS_SEED),
    );
    runner
        .run(&strategy, |(is_advertisement, selector, index, value)| {
            if is_advertisement {
                let mutated = mutate_advertisement(&advertisement_template, selector, index, value);
                let (mut reader, handle) = CountingReader::new(mutated.clone());
                let result = Advertisement::parse(&mut reader, &limits);
                let physical = handle.load(Ordering::SeqCst);
                if physical > mutated.len() {
                    return Err(TestCaseError::fail("advertisement over-read"));
                }
                if reader.position() != physical {
                    return Err(TestCaseError::fail("advertisement position mismatch"));
                }
                match result {
                    Ok(advertisement) => {
                        if let Err(error) = assert_advertisement_invariants(&advertisement) {
                            return Err(TestCaseError::fail(format!("advert invariant: {error}")));
                        }
                    }
                    Err(rejection) => {
                        if rejection.audit_submitted_refname().is_some() {
                            return Err(TestCaseError::fail(
                                "advertisement rejection carried submitted refname",
                            ));
                        }
                    }
                }
            } else {
                let mutated = mutate_request(&request_template, selector, index, value);
                let (reader, handle) = CountingReader::new(mutated.clone());
                let result = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits);
                let physical = handle.load(Ordering::SeqCst);
                if physical > mutated.len() {
                    return Err(TestCaseError::fail("admission over-read"));
                }
                match result {
                    Ok(admitted) => {
                        if let Err(error) = assert_admission_invariants(&admitted) {
                            return Err(TestCaseError::fail(format!(
                                "admission invariant: {error}"
                            )));
                        }
                        if admitted.header_bytes() != physical {
                            return Err(TestCaseError::fail("header_bytes mismatch"));
                        }
                        let header_bytes = admitted.header_bytes();
                        let pack_stream = admitted.into_pack_stream();
                        if pack_stream.bytes_read() != 0 {
                            return Err(TestCaseError::fail("pack read before stream"));
                        }
                        let inner = pack_stream.into_inner();
                        if inner.position() != header_bytes
                            || inner.remaining() != &mutated[header_bytes..]
                        {
                            return Err(TestCaseError::fail("pack boundary mismatch"));
                        }
                    }
                    Err(rejection) => {
                        if rejection.audit_submitted_refname().is_some()
                            && assert_submitted_refname_validates(&rejection).is_err()
                        {
                            return Err(TestCaseError::fail("submitted refname failed validator"));
                        }
                        let token = rejection.reason_code().as_str();
                        if !matches!(
                            token,
                            "push_options_rejected"
                                | "refname_rejected"
                                | "multiple_references_rejected"
                                | "protocol_violation"
                        ) {
                            return Err(TestCaseError::fail("unknown audit reason token"));
                        }
                    }
                }
            }
            if let Err(error) = probe.assert_no_staging() {
                return Err(TestCaseError::fail(format!("staging mutated: {error}")));
            }
            Ok(())
        })
        .map_err(|error| test_error(format!("structured mutations property failed: {error}")))?;
    probe.assert_unchanged()?;
    Ok(())
}

const DETERMINISTIC_CORPUS: &[(&str, &[u8])] = &[
    ("adv_empty", b""),
    ("adv_malformed_hex", b"zzzz"),
    ("adv_length_below_four", b"0003"),
    ("adv_length_empty_data", b"0004"),
    ("adv_oversized_declared", b"fff1"),
    ("adv_truncated_header", b"000"),
    ("adv_truncated_payload", b"0008ab"),
    ("adv_valid_v0_single", b"00481111111111111111111111111111111111111111 refs/heads/x\0report-status\n0000"),
    ("adv_push_options_capability", b"00551111111111111111111111111111111111111111 refs/heads/x\0report-status push-options\n"),
    ("adv_version_capability", b"00441111111111111111111111111111111111111111 refs/heads/x\0version=1\n"),
    ("adv_object_format_sha256_capability", b"004f1111111111111111111111111111111111111111 refs/heads/x\0object-format=sha256\n"),
    ("adv_peeled_tag_reference", b"003e1111111111111111111111111111111111111111 refs/tags/v1^{}\0\n0000"),
    ("adv_valid_v0_real_shape", b"00b81111111111111111111111111111111111111111 refs/heads/main\0report-status report-status-v2 delete-refs side-band-64k quiet atomic ofs-delta object-format=sha1 agent=git/2.98.0-Darwin\n003e2222222222222222222222222222222222222222 refs/tags/v0.1.1\n00461111111111111111111111111111111111111111 refs/remotes/origin/HEAD\n00382222222222222222222222222222222222222222 refs/stash\n0000"),
    ("adv_bare_head_reference", b"00331111111111111111111111111111111111111111 HEAD\0\n"),
    ("adv_zero_oid_reference", b"003b0000000000000000000000000000000000000000 refs/heads/x\0\n"),
    ("adv_refname_256", b"012f1111111111111111111111111111111111111111 refs/heads/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\0\n"),
    ("adv_pseudo_empty_repository", b"004b0000000000000000000000000000000000000000 capabilities^{}\0report-status\n0000"),
    ("adv_pseudo_nonzero_oid", b"003e1111111111111111111111111111111111111111 capabilities^{}\0\n"),
    ("adv_pseudo_nonfirst", b"00481111111111111111111111111111111111111111 refs/heads/x\0report-status\n003d0000000000000000000000000000000000000000 capabilities^{}\n"),
    ("adv_version_0_no_nul", b"000eversion 0\n"),
    ("adv_version_1_no_nul", b"000eversion 1\n"),
    ("adv_version_2_no_nul", b"000eversion 2\n"),
    ("adv_version_3_no_nul", b"000eversion 3\n"),
    ("adv_version_99_no_nul", b"000fversion 99\n"),
    ("adv_version_equals_no_nul", b"000eversion=1\n"),
    ("adv_version_bare_prefix_no_nul", b"0010version foo\n"),
    ("adv_version_one_caps_nul", b"0013version 1\0caps\n"),
    ("adv_version_one_bad_caps_nul", b"0013version 1\0bad!\n"),
    ("adv_version_missing_lf", b"000dversion 1"),
    ("adv_version_missing_lf_caps", b"0012version 1\0caps"),
    ("adv_version_extra_lf", b"000fversion 1\n\n"),
    ("adv_version_cr", b"000fversion 1\r\n"),
    ("adv_version_tab", b"000eversion\t1\n"),
    ("adv_version_del", b"000fversion 1\x7f\n"),
    ("adv_version_non_ascii", b"000fversion 1\x80\n"),
    ("adv_version_double_nul", b"0010version 1\0\0\n"),
    ("adv_version_truncated", b"000eversion 1"),
    ("adv_version_short_declared_missing_lf", b"000aversion 1"),
    ("adv_version_line_limit_zero", b"000eversion 1\n"),
    ("adv_version_later_line", b"00481111111111111111111111111111111111111111 refs/heads/x\0report-status\n000eversion 1\n"),
    ("adv_version_later_line_nul", b"00481111111111111111111111111111111111111111 refs/heads/x\0report-status\n0013version 1\0caps\n"),
    ("adv_non_version_no_nul_head", b"0009HEAD\n"),
    ("adv_non_version_no_nul_version1", b"000dversion1\n"),
    ("adv_non_version_no_nul_uppercase", b"000eVersion 1\n"),
    ("cmd_empty", b""),
    ("cmd_malformed_hex", b"zzzz"),
    ("cmd_length_below_four", b"0003"),
    ("cmd_truncated_length", b"000"),
    ("cmd_truncated_payload", b"0014short"),
    ("cmd_delimiter", b"0001"),
    ("cmd_response_end", b"0002"),
    ("cmd_missing_command", b"0000"),
    ("cmd_malformed_command", b"000emalformed\n"),
    ("cmd_version_line", b"000eversion 1\n"),
    ("cmd_version_equals", b"000eversion=1\n"),
    ("cmd_shallow_feature", b"000cshallow\n"),
    ("cmd_push_cert_feature", b"000epush-cert\n"),
    ("cmd_second_line_multiple", b"00bd1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository0004"),
    ("cmd_max_command_lines_one", b"00bd1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository0004"),
    ("cmd_max_command_lines_zero", b"00bd1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"),
    ("cmd_wrong_branch", b"00661111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/main\n"),
    ("cmd_forbidden_tag_safe", b"00631111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/tags/v1\n"),
    ("cmd_forbidden_tag_unsafe", b"00641111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/tags/x@y\n"),
    ("cmd_forbidden_notes_safe", b"00691111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/notes/commits\n"),
    ("cmd_forbidden_stash_safe", b"00611111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/stash\n"),
    ("cmd_deletion", b"00be1111111111111111111111111111111111111111 0000000000000000000000000000000000000000 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\n"),
    ("cmd_invalid_oid", b"009dbad-old 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\n"),
    ("cmd_unsupported_object_format", b"00d6aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\n"),
    ("cmd_invalid_refname_unsafe", b"00651111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/x@y\n"),
    ("cmd_invalid_refname_safe_wrong_namespace", b"00631111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/foo/bar\n"),
    ("cmd_oversized_refname", b"01571111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
    ("cmd_nul_smuggling", b"00c21111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0x\0y\n"),
    ("cmd_control_refname", b"00651111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/x\x01y\n"),
    ("cmd_push_option_request", b"00cb1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 push-option\n"),
    ("cmd_version_capability", b"00c91111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 version=1\n"),
    ("cmd_malformed_caps", b"00dc1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 report-status  side-band-64k\n"),
    ("cmd_object_format_capability", b"00d41111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 object-format=sha256\n"),
    ("cmd_unsupported_capability", b"00c71111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 unknown\n"),
    ("cmd_valid_create", b"00cd0000000000000000000000000000000000000000 0123456789abcdef0123456789abcdef01234567 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 report-status\n0000"),
    ("cmd_valid_update", b"00be1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\n0000"),
    ("cmd_gap1_read_failed", b"0004"),
    ("cmd_gap1_interrupted_retry_success", b"00cd0000000000000000000000000000000000000000 0123456789abcdef0123456789abcdef01234567 refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository\0 report-status\n0000"),
    ("cmd_gap1_interrupted_cap", b"0004"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CorpusTarget {
    Advertisement,
    Admission,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CorpusReaderKind {
    Standard,
    Failing,
    InterruptedSuccess,
    InterruptedCap,
}

#[derive(Clone, Copy)]
struct CorpusExpectation {
    target: CorpusTarget,
    accepted: bool,
    kind: Option<ProtocolViolationKind>,
    reason: &'static str,
    submitted_refname: Option<&'static str>,
    physical_reads: usize,
    limits: PktLineLimits,
    reader: CorpusReaderKind,
}

fn default_expectation(target: CorpusTarget) -> CorpusExpectation {
    CorpusExpectation {
        target,
        accepted: true,
        kind: None,
        reason: "",
        submitted_refname: None,
        physical_reads: 0,
        limits: PktLineLimits::default(),
        reader: CorpusReaderKind::Standard,
    }
}

fn rejected(
    target: CorpusTarget,
    kind: ProtocolViolationKind,
    reason: &'static str,
    submitted_refname: Option<&'static str>,
    bytes: &[u8],
) -> CorpusExpectation {
    CorpusExpectation {
        target,
        accepted: false,
        kind: Some(kind),
        reason,
        submitted_refname,
        physical_reads: bytes.len(),
        limits: PktLineLimits::default(),
        reader: CorpusReaderKind::Standard,
    }
}

fn corpus_expectation(name: &str, bytes: &[u8]) -> Result<CorpusExpectation, TestError> {
    let advertisement = CorpusTarget::Advertisement;
    let admission = CorpusTarget::Admission;
    let expectation = match name {
        "adv_empty" => rejected(
            advertisement,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_malformed_hex" => rejected(
            advertisement,
            ProtocolViolationKind::MalformedLength,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_length_below_four" => rejected(
            advertisement,
            ProtocolViolationKind::LengthBelowFour,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_length_empty_data" => rejected(
            advertisement,
            ProtocolViolationKind::MalformedAdvertisement,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_oversized_declared" => rejected(
            advertisement,
            ProtocolViolationKind::LineTooLong,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_truncated_header" => rejected(
            advertisement,
            ProtocolViolationKind::TruncatedLength,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_truncated_payload" => rejected(
            advertisement,
            ProtocolViolationKind::TruncatedLine,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_valid_v0_single"
        | "adv_peeled_tag_reference"
        | "adv_valid_v0_real_shape"
        | "adv_pseudo_empty_repository" => default_expectation(advertisement),
        "adv_push_options_capability" => rejected(
            advertisement,
            ProtocolViolationKind::PushOptionsAdvertised,
            "push_options_rejected",
            None,
            bytes,
        ),
        "adv_version_capability" => rejected(
            advertisement,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_object_format_sha256_capability" => rejected(
            advertisement,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_bare_head_reference" | "adv_refname_256" => rejected(
            advertisement,
            ProtocolViolationKind::InvalidRefname,
            "refname_rejected",
            None,
            bytes,
        ),
        "adv_zero_oid_reference" => rejected(
            advertisement,
            ProtocolViolationKind::InvalidOid,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_pseudo_nonzero_oid" | "adv_pseudo_nonfirst" => rejected(
            advertisement,
            ProtocolViolationKind::MalformedAdvertisement,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_0_no_nul"
        | "adv_version_1_no_nul"
        | "adv_version_2_no_nul"
        | "adv_version_3_no_nul"
        | "adv_version_99_no_nul"
        | "adv_version_equals_no_nul"
        | "adv_version_bare_prefix_no_nul"
        | "adv_version_one_caps_nul"
        | "adv_version_one_bad_caps_nul"
        | "adv_version_later_line" => rejected(
            advertisement,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_missing_lf"
        | "adv_version_missing_lf_caps"
        | "adv_non_version_no_nul_head"
        | "adv_non_version_no_nul_version1"
        | "adv_non_version_no_nul_uppercase" => rejected(
            advertisement,
            ProtocolViolationKind::MalformedAdvertisement,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_extra_lf"
        | "adv_version_cr"
        | "adv_version_tab"
        | "adv_version_del"
        | "adv_version_non_ascii" => rejected(
            advertisement,
            ProtocolViolationKind::InvalidControlByte,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_double_nul" | "adv_version_later_line_nul" => rejected(
            advertisement,
            ProtocolViolationKind::UnexpectedNul,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_truncated" => rejected(
            advertisement,
            ProtocolViolationKind::TruncatedLine,
            "protocol_violation",
            None,
            bytes,
        ),
        "adv_version_short_declared_missing_lf" => CorpusExpectation {
            physical_reads: 10,
            ..rejected(
                advertisement,
                ProtocolViolationKind::MalformedAdvertisement,
                "protocol_violation",
                None,
                bytes,
            )
        },
        "adv_version_line_limit_zero" => CorpusExpectation {
            physical_reads: 4,
            limits: PktLineLimits {
                max_advertisement_lines: 0,
                ..PktLineLimits::default()
            },
            ..rejected(
                advertisement,
                ProtocolViolationKind::AdvertisementLineLimitExceeded,
                "protocol_violation",
                None,
                bytes,
            )
        },
        "cmd_empty" => rejected(
            admission,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_malformed_hex" => rejected(
            admission,
            ProtocolViolationKind::MalformedLength,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_length_below_four" => rejected(
            admission,
            ProtocolViolationKind::LengthBelowFour,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_truncated_length" => rejected(
            admission,
            ProtocolViolationKind::TruncatedLength,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_truncated_payload" => rejected(
            admission,
            ProtocolViolationKind::TruncatedLine,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_delimiter" => rejected(
            admission,
            ProtocolViolationKind::DelimiterRejected,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_response_end" => rejected(
            admission,
            ProtocolViolationKind::ResponseEndRejected,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_missing_command" => rejected(
            admission,
            ProtocolViolationKind::MissingCommand,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_malformed_command" => rejected(
            admission,
            ProtocolViolationKind::MalformedCommand,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_version_line" | "cmd_version_equals" | "cmd_version_capability" => rejected(
            admission,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_shallow_feature" | "cmd_push_cert_feature" => rejected(
            admission,
            ProtocolViolationKind::UnsupportedFeature,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_second_line_multiple" => rejected(
            admission,
            ProtocolViolationKind::MultipleReferencesRejected,
            "multiple_references_rejected",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_max_command_lines_one" => CorpusExpectation {
            limits: PktLineLimits {
                max_command_lines: 1,
                ..PktLineLimits::default()
            },
            ..rejected(
                admission,
                ProtocolViolationKind::CommandLineLimitExceeded,
                "protocol_violation",
                None,
                bytes,
            )
        },
        "cmd_max_command_lines_zero" => CorpusExpectation {
            physical_reads: 4,
            limits: PktLineLimits {
                max_command_lines: 0,
                ..PktLineLimits::default()
            },
            ..rejected(
                admission,
                ProtocolViolationKind::CommandLineLimitExceeded,
                "protocol_violation",
                None,
                bytes,
            )
        },
        "cmd_wrong_branch" => rejected(
            admission,
            ProtocolViolationKind::UnexpectedRefname,
            "refname_rejected",
            Some("refs/heads/main"),
            bytes,
        ),
        "cmd_forbidden_tag_safe" => rejected(
            admission,
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/tags/v1"),
            bytes,
        ),
        "cmd_forbidden_tag_unsafe" => rejected(
            admission,
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            None,
            bytes,
        ),
        "cmd_forbidden_notes_safe" => rejected(
            admission,
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/notes/commits"),
            bytes,
        ),
        "cmd_forbidden_stash_safe" => rejected(
            admission,
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/stash"),
            bytes,
        ),
        "cmd_deletion" => rejected(
            admission,
            ProtocolViolationKind::DeletionRejected,
            "refname_rejected",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_invalid_oid" => rejected(
            admission,
            ProtocolViolationKind::InvalidOid,
            "protocol_violation",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_unsupported_object_format" => rejected(
            admission,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "protocol_violation",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_invalid_refname_unsafe" => rejected(
            admission,
            ProtocolViolationKind::InvalidRefname,
            "refname_rejected",
            None,
            bytes,
        ),
        "cmd_invalid_refname_safe_wrong_namespace" => rejected(
            admission,
            ProtocolViolationKind::InvalidRefname,
            "refname_rejected",
            Some("refs/foo/bar"),
            bytes,
        ),
        "cmd_oversized_refname" => rejected(
            admission,
            ProtocolViolationKind::InvalidRefname,
            "refname_rejected",
            None,
            bytes,
        ),
        "cmd_nul_smuggling" => rejected(
            admission,
            ProtocolViolationKind::UnexpectedNul,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_control_refname" => rejected(
            admission,
            ProtocolViolationKind::InvalidControlByte,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_push_option_request" => rejected(
            admission,
            ProtocolViolationKind::PushOptionsRequested,
            "push_options_rejected",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_malformed_caps" => rejected(
            admission,
            ProtocolViolationKind::MalformedCommand,
            "protocol_violation",
            None,
            bytes,
        ),
        "cmd_object_format_capability" => rejected(
            admission,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "protocol_violation",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_unsupported_capability" => rejected(
            admission,
            ProtocolViolationKind::UnsupportedCapability,
            "protocol_violation",
            Some(EXPECTED_REFNAME),
            bytes,
        ),
        "cmd_valid_create" | "cmd_valid_update" => default_expectation(admission),
        "cmd_gap1_read_failed" => CorpusExpectation {
            physical_reads: 0,
            reader: CorpusReaderKind::Failing,
            ..rejected(
                admission,
                ProtocolViolationKind::ReadFailed,
                "protocol_violation",
                None,
                bytes,
            )
        },
        "cmd_gap1_interrupted_retry_success" => CorpusExpectation {
            accepted: true,
            kind: None,
            reason: "",
            submitted_refname: None,
            limits: PktLineLimits::default(),
            reader: CorpusReaderKind::InterruptedSuccess,
            physical_reads: bytes.len(),
            target: admission,
        },
        "cmd_gap1_interrupted_cap" => CorpusExpectation {
            physical_reads: 0,
            reader: CorpusReaderKind::InterruptedCap,
            ..rejected(
                admission,
                ProtocolViolationKind::ReadFailed,
                "protocol_violation",
                None,
                bytes,
            )
        },
        _ => return Err(test_error(format!("unknown corpus row {name}"))),
    };
    Ok(expectation)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CorpusObserved {
    accepted: bool,
    kind: Option<ProtocolViolationKind>,
    reason: Option<String>,
    submitted_refname: Option<String>,
    physical_reads: usize,
}

fn observe_corpus_admission<R: Read>(
    name: &str,
    bytes_length: usize,
    result: Result<xfeat_git::pkt_line::AdmittedReceivePack<R>, ProtocolRejection>,
    expectation: CorpusExpectation,
    physical: usize,
) -> Result<CorpusObserved, TestError> {
    let observed = match result {
        Ok(admitted) => {
            assert!(expectation.accepted, "{name}: unexpected acceptance");
            assert_admission_invariants(&admitted)?;
            assert_eq!(
                admitted.header_bytes(),
                bytes_length,
                "{name}: header_bytes"
            );
            let pack_stream = admitted.into_pack_stream();
            assert_eq!(pack_stream.bytes_read(), 0);
            CorpusObserved {
                accepted: true,
                kind: None,
                reason: None,
                submitted_refname: None,
                physical_reads: physical,
            }
        }
        Err(rejection) => {
            assert!(!expectation.accepted, "{name}: unexpected rejection");
            let expected_kind = expectation
                .kind
                .ok_or_else(|| test_error("missing expected kind"))?;
            assert_eq!(rejection.kind(), expected_kind, "{name}");
            assert_eq!(
                rejection.reason_code().as_str(),
                expectation.reason,
                "{name}"
            );
            assert_eq!(
                rejection.audit_submitted_refname(),
                expectation.submitted_refname,
                "{name}"
            );
            if rejection.audit_submitted_refname().is_some() {
                assert_submitted_refname_validates(&rejection)?;
            }
            CorpusObserved {
                accepted: false,
                kind: Some(rejection.kind()),
                reason: Some(rejection.reason_code().as_str().to_string()),
                submitted_refname: rejection.audit_submitted_refname().map(str::to_owned),
                physical_reads: physical,
            }
        }
    };
    if expectation.accepted {
        assert_eq!(observed.physical_reads, bytes_length, "{name}");
    } else {
        assert_eq!(
            observed.physical_reads, expectation.physical_reads,
            "{name}"
        );
    }
    Ok(observed)
}

fn run_corpus_row(
    name: &str,
    bytes: &[u8],
    probe: &StagingCacheProbe,
) -> Result<CorpusObserved, TestError> {
    let expectation = corpus_expectation(name, bytes)?;
    let limits = expectation.limits;
    let advertised = CapabilitySet::gateway_default();
    match expectation.target {
        CorpusTarget::Advertisement => match expectation.reader {
            CorpusReaderKind::Standard => {
                let (mut reader, handle) = CountingReader::new(bytes.to_vec());
                let result = Advertisement::parse(&mut reader, &limits);
                let physical = handle.load(Ordering::SeqCst);
                let observed = match result {
                    Ok(advertisement) => {
                        assert!(expectation.accepted, "{name}: unexpected acceptance");
                        assert_advertisement_invariants(&advertisement)?;
                        CorpusObserved {
                            accepted: true,
                            kind: None,
                            reason: None,
                            submitted_refname: None,
                            physical_reads: physical,
                        }
                    }
                    Err(rejection) => {
                        assert!(!expectation.accepted, "{name}: unexpected rejection");
                        let expected_kind = expectation
                            .kind
                            .ok_or_else(|| test_error("missing expected kind"))?;
                        assert_eq!(rejection.kind(), expected_kind, "{name}");
                        assert_eq!(
                            rejection.reason_code().as_str(),
                            expectation.reason,
                            "{name}"
                        );
                        assert_eq!(
                            rejection.audit_submitted_refname(),
                            expectation.submitted_refname,
                            "{name}"
                        );
                        assert!(rejection.audit_submitted_refname().is_none());
                        CorpusObserved {
                            accepted: false,
                            kind: Some(rejection.kind()),
                            reason: Some(rejection.reason_code().as_str().to_string()),
                            submitted_refname: rejection
                                .audit_submitted_refname()
                                .map(str::to_owned),
                            physical_reads: physical,
                        }
                    }
                };
                if expectation.accepted {
                    assert_eq!(observed.physical_reads, bytes.len(), "{name}");
                } else {
                    assert_eq!(
                        observed.physical_reads, expectation.physical_reads,
                        "{name}"
                    );
                }
                assert_eq!(
                    reader.remaining().len(),
                    bytes.len() - observed.physical_reads,
                    "{name}: remaining bytes"
                );
                probe.assert_unchanged()?;
                Ok(observed)
            }
            _ => Err(test_error(format!(
                "{name}: scripted reader not used for advertisement rows"
            ))),
        },
        CorpusTarget::Admission => {
            let observed = match expectation.reader {
                CorpusReaderKind::Standard => {
                    let (reader, handle) = CountingReader::new(bytes.to_vec());
                    let result = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits);
                    let physical = handle.load(Ordering::SeqCst);
                    observe_corpus_admission(name, bytes.len(), result, expectation, physical)?
                }
                CorpusReaderKind::Failing => {
                    let (mut reader, handle) =
                        ScriptedReader::new(vec![ReadStep::Error(ErrorKind::Other)]);
                    let result =
                        admit_receive_pack(&mut reader, EXPECTED_REFNAME, &advertised, &limits);
                    let physical = handle.load(Ordering::SeqCst);
                    observe_corpus_admission(name, bytes.len(), result, expectation, physical)?
                }
                CorpusReaderKind::InterruptedSuccess => {
                    let mut steps = Vec::new();
                    for _ in 0..64 {
                        steps.push(ReadStep::Error(ErrorKind::Interrupted));
                    }
                    steps.push(ReadStep::Bytes(bytes.to_vec()));
                    let (mut reader, handle) = ScriptedReader::new(steps);
                    let result =
                        admit_receive_pack(&mut reader, EXPECTED_REFNAME, &advertised, &limits);
                    let physical = handle.load(Ordering::SeqCst);
                    observe_corpus_admission(name, bytes.len(), result, expectation, physical)?
                }
                CorpusReaderKind::InterruptedCap => {
                    let mut steps = Vec::new();
                    for _ in 0..=64 {
                        steps.push(ReadStep::Error(ErrorKind::Interrupted));
                    }
                    let (mut reader, handle) = ScriptedReader::new(steps);
                    let result =
                        admit_receive_pack(&mut reader, EXPECTED_REFNAME, &advertised, &limits);
                    let physical = handle.load(Ordering::SeqCst);
                    observe_corpus_admission(name, bytes.len(), result, expectation, physical)?
                }
            };
            probe.assert_unchanged()?;
            Ok(observed)
        }
    }
}

#[test]
fn checked_in_deterministic_corpus_pins_every_grammar_class_and_reruns_identically() -> TestResult {
    let probe = StagingCacheProbe::new()?;
    let mut first_run = Vec::new();
    let mut names = Vec::new();
    for (name, bytes) in DETERMINISTIC_CORPUS {
        assert!(!names.contains(name), "duplicate corpus row {name}");
        names.push(*name);
        let observed = run_corpus_row(name, bytes, &probe)?;
        first_run.push((*name, observed));
    }
    let mut second_run = Vec::new();
    for (name, bytes) in DETERMINISTIC_CORPUS {
        let observed = run_corpus_row(name, bytes, &probe)?;
        second_run.push((*name, observed));
    }
    assert_eq!(first_run, second_run);
    assert!(DETERMINISTIC_CORPUS.len() >= 80);
    probe.assert_unchanged()?;
    Ok(())
}

#[test]
fn raw_pkt_line_cases_cover_normal_and_all_banned_operations() -> TestResult {
    let advertised = CapabilitySet::gateway_default();
    let limits = PktLineLimits::default();
    let probe = StagingCacheProbe::new()?;
    assert_eq!(limits.max_line_bytes, PKT_LINE_MAX_LENGTH);

    let codec_bytes = b"0000000100020005z".to_vec();
    let (codec_reader, _) = CountingReader::new(codec_bytes);
    let mut codec = PktLineReader::new(codec_reader, limits);
    assert_eq!(codec.read_frame(PKT_LINE_MAX_LENGTH)?, PktLineFrame::Flush);
    assert_eq!(codec.read_frame(PKT_LINE_MAX_LENGTH)?, PktLineFrame::Delim);
    assert_eq!(
        codec.read_frame(PKT_LINE_MAX_LENGTH)?,
        PktLineFrame::ResponseEnd
    );
    assert_eq!(
        codec.read_frame(PKT_LINE_MAX_LENGTH)?,
        PktLineFrame::Data(b"z".to_vec())
    );
    assert_eq!(codec.bytes_consumed(), 17);

    let encoded_references = vec![AdvertisedReference {
        oid: OID_ONE.to_string(),
        refname: "refs/heads/main".to_string(),
    }];
    let encoded = encode_advertisement(&encoded_references, &CapabilitySet::gateway_default())?;
    assert!(!encoded.windows(7).any(|window| window == b"push-op"));
    let mut encoded_slice = encoded.as_slice();
    let encoded_advertisement = Advertisement::parse(&mut encoded_slice, &limits)?;
    assert_eq!(
        encoded_advertisement.references(),
        encoded_references.as_slice()
    );

    let normal_pack = b"PACK\x02\x00\x00\x00\x00normal";
    let create_payload = command_payload_with_capabilities(
        ZERO_OID,
        NEW_OID,
        EXPECTED_REFNAME,
        " report-status-v2 side-band-64k object-format=sha1 agent=git/2.98.0-Darwin",
    );
    let create_frame = frame(&create_payload);
    let mut create_stream = create_frame.clone();
    create_stream.extend_from_slice(b"0000");
    create_stream.extend_from_slice(normal_pack);
    let (reader, handle) = CountingReader::new(create_stream.clone());
    let admitted = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits)?;
    assert_eq!(admitted.command().old_oid, ZERO_OID);
    assert_eq!(admitted.command().new_oid, NEW_OID);
    assert_eq!(admitted.header_bytes(), create_frame.len() + 4);
    assert_eq!(handle.load(Ordering::SeqCst), create_frame.len() + 4);
    let mut pack_stream = admitted.into_pack_stream();
    let mut received_pack = Vec::new();
    pack_stream.read_to_end(&mut received_pack)?;
    assert_eq!(received_pack, normal_pack);
    assert_eq!(pack_stream.bytes_read(), normal_pack.len() as u64);

    let update_payload = command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME);
    let update_frame = frame(&update_payload);
    let mut update_stream = update_frame.clone();
    update_stream.extend_from_slice(b"0000");
    let admitted = admit_receive_pack(
        update_stream.as_slice(),
        EXPECTED_REFNAME,
        &advertised,
        &limits,
    )?;
    assert_eq!(admitted.command().old_oid, OID_ONE);
    assert_eq!(admitted.command().new_oid, OID_TWO);
    assert!(admitted.capabilities().is_empty());

    let raw_rejections: Vec<RawRejectionCase> = vec![
        (
            "push option capability",
            {
                let mut bytes = frame(&command_payload_with_capabilities(
                    ZERO_OID,
                    NEW_OID,
                    EXPECTED_REFNAME,
                    " push-option",
                ));
                bytes.extend_from_slice(&frame(b"ci.skip"));
                bytes.extend_from_slice(&frame(b"another-option"));
                bytes.extend_from_slice(b"0000PACK");
                bytes
            },
            ProtocolViolationKind::PushOptionsRequested,
            "push_options_rejected",
            Some(EXPECTED_REFNAME),
            0,
        ),
        (
            "tag reference",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/tags/v1")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/tags/v1"),
            0,
        ),
        (
            "notes reference",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/notes/commits")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/notes/commits"),
            0,
        ),
        (
            "stash reference",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/stash")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/stash"),
            0,
        ),
        (
            "deletion",
            frame(&command_payload(OID_ONE, ZERO_OID, EXPECTED_REFNAME)),
            ProtocolViolationKind::DeletionRejected,
            "refname_rejected",
            Some(EXPECTED_REFNAME),
            0,
        ),
        (
            "wrong branch",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/heads/main")),
            ProtocolViolationKind::UnexpectedRefname,
            "refname_rejected",
            Some("refs/heads/main"),
            0,
        ),
        (
            "nul in reference",
            frame(format!("{ZERO_OID} {NEW_OID} {EXPECTED_REFNAME}\0x\0y\n").as_bytes()),
            ProtocolViolationKind::UnexpectedNul,
            "protocol_violation",
            None,
            0,
        ),
        (
            "capability version",
            frame(&command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                " version=1",
            )),
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            0,
        ),
        (
            "malformed capability spacing",
            frame(&command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                " report-status  side-band-64k",
            )),
            ProtocolViolationKind::MalformedCommand,
            "protocol_violation",
            None,
            0,
        ),
        (
            "capability object format",
            frame(&command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                " object-format=sha256",
            )),
            ProtocolViolationKind::UnsupportedObjectFormat,
            "protocol_violation",
            Some(EXPECTED_REFNAME),
            0,
        ),
        (
            "command version line",
            frame(b"version 1\n"),
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            0,
        ),
        (
            "command version equals line",
            frame(b"version=1\n"),
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "protocol_violation",
            None,
            0,
        ),
        (
            "malformed command",
            frame(b"malformed\n"),
            ProtocolViolationKind::MalformedCommand,
            "protocol_violation",
            None,
            0,
        ),
        (
            "unsupported feature shallow",
            frame(b"shallow\n"),
            ProtocolViolationKind::UnsupportedFeature,
            "protocol_violation",
            None,
            0,
        ),
        (
            "delimiter",
            b"0001".to_vec(),
            ProtocolViolationKind::DelimiterRejected,
            "protocol_violation",
            None,
            0,
        ),
        (
            "response end",
            b"0002".to_vec(),
            ProtocolViolationKind::ResponseEndRejected,
            "protocol_violation",
            None,
            0,
        ),
        (
            "unsafe forbidden namespace",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/tags/x@y")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            None,
            0,
        ),
        (
            "pull namespace",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/pull/12/head")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/pull/12/head"),
            0,
        ),
        (
            "merge-requests namespace",
            frame(&command_payload(
                OID_ONE,
                OID_TWO,
                "refs/merge-requests/7/head",
            )),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/merge-requests/7/head"),
            0,
        ),
        (
            "remote namespace",
            frame(&command_payload(
                OID_ONE,
                OID_TWO,
                "refs/remotes/origin/HEAD",
            )),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/remotes/origin/HEAD"),
            0,
        ),
        (
            "exact tags namespace",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/tags")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/tags"),
            0,
        ),
        (
            "exact notes namespace",
            frame(&command_payload(OID_ONE, OID_TWO, "refs/notes")),
            ProtocolViolationKind::ForbiddenNamespace,
            "refname_rejected",
            Some("refs/notes"),
            0,
        ),
    ];
    for (label, bytes, expected_kind, expected_reason, expected_refname, _unused) in raw_rejections
    {
        let (reader, handle) = CountingReader::new(bytes.clone());
        let result = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(admitted) => {
                let _ = admitted.into_pack_stream();
                return Err(test_error(format!("{label}: unexpectedly accepted")));
            }
        };
        assert_eq!(rejection.kind(), expected_kind, "{label}");
        assert_eq!(rejection.reason_code().as_str(), expected_reason, "{label}");
        assert_eq!(
            rejection.audit_submitted_refname(),
            expected_refname,
            "{label}"
        );
        let physical = handle.load(Ordering::SeqCst);
        let expected_physical = if label == "push option capability" {
            first_frame_length(&bytes)?
        } else {
            bytes.len()
        };
        assert_eq!(physical, expected_physical, "{label}");
        if let Some(submitted_refname) = rejection.audit_submitted_refname() {
            assert!(submitted_refname.len() <= 255);
            assert_submitted_refname_validates(&rejection)?;
        }
        probe.assert_unchanged()?;
    }

    let narrow_advertised = CapabilitySet::from_tokens(["report-status"])?;
    for (label, capability_text) in [
        ("unadvertised side-band", " side-band-64k"),
        ("unknown agent", " agent=git/unknown"),
    ] {
        let bytes = frame(&command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            capability_text,
        ));
        let (reader, handle) = CountingReader::new(bytes.clone());
        let rejection =
            match admit_receive_pack(reader, EXPECTED_REFNAME, &narrow_advertised, &limits) {
                Err(rejection) => rejection,
                Ok(_) => return Err(test_error(format!("{label}: unexpectedly accepted"))),
            };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::UnsupportedCapability
        );
        assert_eq!(rejection.reason_code().as_str(), "protocol_violation");
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_eq!(handle.load(Ordering::SeqCst), bytes.len());
        probe.assert_unchanged()?;
    }

    let second_payload = command_payload(OID_ONE, OID_TWO, "refs/heads/other");
    let second_frame = frame(&second_payload);
    let mut multiple_stream = frame(&update_payload);
    multiple_stream.extend_from_slice(&second_frame);
    multiple_stream.extend_from_slice(b"0000PACK");
    let (reader, handle) = CountingReader::new(multiple_stream.clone());
    let result = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits);
    let rejection = match result {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("multiple references unexpectedly accepted")),
    };
    assert_eq!(
        rejection.kind(),
        ProtocolViolationKind::MultipleReferencesRejected
    );
    assert_eq!(
        rejection.reason_code().as_str(),
        "multiple_references_rejected"
    );
    assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
    let expected_physical = frame(&update_payload).len() + 4;
    assert_eq!(handle.load(Ordering::SeqCst), expected_physical);
    assert!(handle.load(Ordering::SeqCst) < multiple_stream.len());
    probe.assert_unchanged()?;

    let version_advertisement = b"000eversion 1\n";
    let (mut reader, handle) = CountingReader::new(version_advertisement.to_vec());
    let rejection = match Advertisement::parse(&mut reader, &limits) {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("version advertisement unexpectedly accepted")),
    };
    assert_eq!(
        rejection.kind(),
        ProtocolViolationKind::UnsupportedProtocolVersion
    );
    assert_eq!(rejection.reason_code().as_str(), "protocol_violation");
    assert!(rejection.audit_submitted_refname().is_none());
    assert_eq!(handle.load(Ordering::SeqCst), 14);
    assert!(reader.remaining().is_empty());

    let advertisement_raw_cases: Vec<(&str, Vec<u8>, ProtocolViolationKind)> = vec![
        (
            "malformed length",
            b"zzzz".to_vec(),
            ProtocolViolationKind::MalformedLength,
        ),
        (
            "truncated payload",
            b"0014short".to_vec(),
            ProtocolViolationKind::TruncatedLine,
        ),
        (
            "oversized advertisement",
            b"fff1".to_vec(),
            ProtocolViolationKind::LineTooLong,
        ),
        (
            "empty advertisement",
            b"0000".to_vec(),
            ProtocolViolationKind::EmptyAdvertisement,
        ),
        (
            "delimiter advertisement",
            b"0001".to_vec(),
            ProtocolViolationKind::DelimiterRejected,
        ),
        (
            "response end advertisement",
            b"0002".to_vec(),
            ProtocolViolationKind::ResponseEndRejected,
        ),
        (
            "version advertisement",
            b"000eversion 2\n".to_vec(),
            ProtocolViolationKind::UnsupportedProtocolVersion,
        ),
    ];
    for (label, bytes, expected_kind) in advertisement_raw_cases {
        let (mut reader, handle) = CountingReader::new(bytes.clone());
        let rejection = match Advertisement::parse(&mut reader, &limits) {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error(format!("{label}: unexpectedly accepted"))),
        };
        assert_eq!(rejection.kind(), expected_kind, "{label}");
        assert_eq!(
            rejection.reason_code().as_str(),
            "protocol_violation",
            "{label}"
        );
        assert!(rejection.audit_submitted_refname().is_none(), "{label}");
        assert_eq!(handle.load(Ordering::SeqCst), bytes.len(), "{label}");
        assert!(reader.remaining().is_empty(), "{label}");
    }
    let advertisement_canary =
        frame(format!("{OID_ONE} refs/heads/CANARY_ADV_SECRET@example\0\n").as_bytes());
    let (mut reader, _) = CountingReader::new(advertisement_canary);
    let rejection = match Advertisement::parse(&mut reader, &limits) {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("canary advertisement unexpectedly accepted")),
    };
    assert_eq!(rejection.kind(), ProtocolViolationKind::InvalidRefname);
    assert!(rejection.audit_submitted_refname().is_none());
    assert!(!format!("{rejection:?}").contains("CANARY_ADV_SECRET"));
    assert!(!rejection.to_string().contains("CANARY_ADV_SECRET"));

    let gap9_truncated = b"000eversion 1";
    let (mut reader, handle) = CountingReader::new(gap9_truncated.to_vec());
    let rejection = match Advertisement::parse(&mut reader, &limits) {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("truncated version unexpectedly accepted")),
    };
    assert_eq!(rejection.kind(), ProtocolViolationKind::TruncatedLine);
    assert_eq!(handle.load(Ordering::SeqCst), 13);
    assert!(rejection.audit_submitted_refname().is_none());

    let gap9_short_declared = b"000aversion 1";
    let (mut reader, handle) = CountingReader::new(gap9_short_declared.to_vec());
    let rejection = match Advertisement::parse(&mut reader, &limits) {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("short declared version unexpectedly accepted")),
    };
    assert_eq!(
        rejection.kind(),
        ProtocolViolationKind::MalformedAdvertisement
    );
    assert_eq!(handle.load(Ordering::SeqCst), 10);
    assert_eq!(reader.remaining(), b"n 1");
    assert!(rejection.audit_submitted_refname().is_none());

    let canary_command = frame(
        format!("{ZERO_OID} {NEW_OID} refs/heads/CANARY_RAW_GUEST_SECRET@example\n").as_bytes(),
    );
    let (reader, _) = CountingReader::new(canary_command);
    let rejection = match admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits) {
        Err(rejection) => rejection,
        Ok(_) => return Err(test_error("canary reference unexpectedly accepted")),
    };
    assert_eq!(rejection.kind(), ProtocolViolationKind::InvalidRefname);
    assert!(rejection.audit_submitted_refname().is_none());
    assert!(!format!("{rejection:?}").contains("CANARY_RAW_GUEST_SECRET"));
    assert!(!rejection.to_string().contains("CANARY_RAW_GUEST_SECRET"));
    probe.assert_unchanged()?;
    Ok(())
}

#[test]
fn rejection_cases_leave_zero_staged_pack_bytes_and_zero_cache_mutation() -> TestResult {
    let advertised = CapabilitySet::gateway_default();
    let limits = PktLineLimits::default();
    let mut probe = StagingCacheProbe::new()?;
    assert_eq!(probe.staged_pack_bytes(), 0);
    assert_eq!(probe.staged_operations(), 0);
    let pack_marker = b"PACK\x02\x00\x00\x00\x00CANARY_PACK_MARKER";
    let rejection_cases: Vec<StagingRejectionCase> = vec![
        (
            "push option lines",
            {
                let mut bytes = frame(&command_payload_with_capabilities(
                    ZERO_OID,
                    NEW_OID,
                    EXPECTED_REFNAME,
                    " push-option",
                ));
                bytes.extend_from_slice(&frame(b"ci.skip"));
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::PushOptionsRequested,
            Some(EXPECTED_REFNAME),
            0,
            None,
        ),
        (
            "second command followed by pack",
            {
                let mut bytes = frame(&command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME));
                bytes.extend_from_slice(&frame(&command_payload(
                    OID_ONE,
                    OID_TWO,
                    "refs/heads/other",
                )));
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::MultipleReferencesRejected,
            Some(EXPECTED_REFNAME),
            4,
            None,
        ),
        (
            "oversized length with payload available",
            {
                let mut bytes = b"1001".to_vec();
                bytes.extend_from_slice(&vec![b'a'; 5000]);
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::LineTooLong,
            None,
            0,
            Some(4),
        ),
        (
            "tag reference with pack marker",
            {
                let mut bytes = frame(&command_payload(OID_ONE, OID_TWO, "refs/tags/v1"));
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::ForbiddenNamespace,
            Some("refs/tags/v1"),
            0,
            None,
        ),
        (
            "unsafe tag reference",
            {
                let mut bytes = frame(&command_payload(
                    OID_ONE,
                    OID_TWO,
                    "refs/tags/CANARY_PII@example",
                ));
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::ForbiddenNamespace,
            None,
            0,
            None,
        ),
        (
            "deletion with pack marker",
            {
                let mut bytes = frame(&command_payload(OID_ONE, ZERO_OID, EXPECTED_REFNAME));
                bytes.extend_from_slice(pack_marker);
                bytes
            },
            ProtocolViolationKind::DeletionRejected,
            Some(EXPECTED_REFNAME),
            0,
            None,
        ),
    ];
    for (label, bytes, expected_kind, expected_refname, second_header_extra, physical_override) in
        rejection_cases
    {
        let (reader, handle) = CountingReader::new(bytes.clone());
        let result = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(admitted) => {
                let _ = admitted.into_pack_stream();
                return Err(test_error(format!("{label}: unexpectedly accepted")));
            }
        };
        assert_eq!(rejection.kind(), expected_kind, "{label}");
        assert_eq!(
            rejection.audit_submitted_refname(),
            expected_refname,
            "{label}"
        );
        let physical = handle.load(Ordering::SeqCst);
        let expected_physical =
            physical_override.unwrap_or(first_frame_length(&bytes)? + second_header_extra);
        assert_eq!(physical, expected_physical, "{label}");
        assert!(
            physical + pack_marker.len() <= bytes.len(),
            "{label}: pack marker consumed"
        );
        probe.assert_unchanged()?;
    }

    let valid_payload =
        command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, " report-status");
    let valid_frame = frame(&valid_payload);
    let mut accepted_stream = valid_frame.clone();
    accepted_stream.extend_from_slice(b"0000");
    accepted_stream.extend_from_slice(pack_marker);
    let (reader, handle) = CountingReader::new(accepted_stream.clone());
    let admitted = admit_receive_pack(reader, EXPECTED_REFNAME, &advertised, &limits)?;
    assert_eq!(admitted.header_bytes(), valid_frame.len() + 4);
    assert_eq!(handle.load(Ordering::SeqCst), valid_frame.len() + 4);
    let mut pack_stream = probe.stage_from(admitted)?;
    assert_eq!(probe.staged_operations(), 1);
    let mut staged_pack = Vec::new();
    pack_stream.read_to_end(&mut staged_pack)?;
    probe.record_pack_bytes(staged_pack.len());
    assert_eq!(staged_pack, pack_marker);
    assert_eq!(probe.staged_pack_bytes(), pack_marker.len());
    assert_eq!(pack_stream.bytes_read(), pack_marker.len() as u64);
    assert_ne!(
        snapshot_directory(probe.staging_path())?,
        vec![("sentinel.txt".to_string(), b"staging-sentinel".to_vec())]
    );
    assert_eq!(
        snapshot_directory(probe.mirror_cache_path())?,
        vec![("sentinel.txt".to_string(), b"cache-sentinel".to_vec())]
    );
    Ok(())
}

#[cfg(unix)]
mod real_git_push {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    fn host_git_version() -> Result<String, TestError> {
        let output = Command::new("git")
            .arg("--version")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|error| test_error(format!("host git is required: {error}")))?;
        if !output.status.success() {
            return Err(test_error("git --version failed"));
        }
        let version_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let version = version_text
            .split_whitespace()
            .nth(2)
            .ok_or_else(|| test_error(format!("unexpected git version output: {version_text}")))?;
        let mut parts = version.split('.');
        let major = parts
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| test_error(format!("unparsable git version: {version_text}")))?;
        let minor = parts
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| test_error(format!("unparsable git version: {version_text}")))?;
        if major < 2 || (major == 2 && minor < 44) {
            return Err(test_error(format!(
                "host git {version_text} is older than 2.44.0"
            )));
        }
        Ok(version_text)
    }

    fn sanitized_git_command(program: &str, directory: &Path, home: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(directory)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("HOME", home)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_COMMON_DIR");
        command
    }

    fn run_command_with_timeout(
        mut command: Command,
        timeout: Duration,
    ) -> Result<(bool, String, String), TestError> {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()?;
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(test_error("bounded git command timed out and was killed"));
            }
            std::thread::park_timeout(Duration::from_millis(10));
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(mut handle) = child.stdout.take() {
            handle.read_to_end(&mut stdout)?;
        }
        if let Some(mut handle) = child.stderr.take() {
            handle.read_to_end(&mut stderr)?;
        }
        Ok((
            status.success(),
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    }

    fn run_git(home: &Path, directory: &Path, args: &[&str]) -> Result<Vec<u8>, TestError> {
        let mut command = sanitized_git_command("git", directory, home);
        command.args(args);
        let (success, stdout, stderr) = run_command_with_timeout(command, Duration::from_secs(30))?;
        if !success {
            return Err(test_error(format!(
                "git {} failed: {stderr}",
                args.join(" ")
            )));
        }
        Ok(stdout.into_bytes())
    }

    fn run_git_text(home: &Path, directory: &Path, args: &[&str]) -> Result<String, TestError> {
        let stdout = run_git(home, directory, args)?;
        Ok(String::from_utf8_lossy(&stdout).trim().to_string())
    }

    struct PushCapture {
        success: bool,
        stderr: String,
        captured: Vec<u8>,
    }

    struct RealGitFixture {
        temporary: tempfile::TempDir,
        upstream: PathBuf,
        work: PathBuf,
        capture_path: PathBuf,
        capture_script: PathBuf,
        empty_hooks: PathBuf,
        home: PathBuf,
    }

    impl RealGitFixture {
        fn new() -> Result<Self, TestError> {
            let _version = host_git_version()?;
            let temporary = tempfile::tempdir()?;
            let home = temporary.path().join("home");
            let upstream = temporary.path().join("upstream.git");
            let work = temporary.path().join("work");
            let empty_hooks = temporary.path().join("empty-hooks");
            let capture_path = temporary.path().join("capture.bin");
            let capture_script = temporary.path().join("capture.sh");
            fs::create_dir_all(&home)?;
            fs::create_dir_all(&empty_hooks)?;
            run_git(
                &home,
                temporary.path(),
                &["init", "-q", "--bare", upstream.to_str().unwrap_or("")],
            )?;
            run_git(
                &home,
                temporary.path(),
                &["init", "-q", "-b", "main", work.to_str().unwrap_or("")],
            )?;
            fs::write(work.join("base.txt"), b"base\n")?;
            run_git(&home, &work, &["add", "base.txt"])?;
            run_git(
                &home,
                &work,
                &[
                    "-c",
                    "user.name=XFeat Bot",
                    "-c",
                    "user.email=bot@xfeat.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "base",
                ],
            )?;
            run_git(
                &home,
                &work,
                &[
                    "push",
                    "-q",
                    upstream.to_str().unwrap_or(""),
                    "HEAD:refs/heads/main",
                ],
            )?;
            let script = format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--advertise-refs\" ]; then\n\
                   git receive-pack --advertise-refs \"$2\"\n\
                   exit $?\n\
                 fi\n\
                 git receive-pack --advertise-refs \"$1\" || exit 1\n\
                 tee {} | git receive-pack --stateless-rpc \"$1\"\n",
                shell_quote(&capture_path.to_string_lossy())
            );
            fs::write(&capture_script, script)?;
            fs::set_permissions(&capture_script, fs::Permissions::from_mode(0o755))?;
            Ok(Self {
                temporary,
                upstream,
                work,
                capture_path,
                capture_script,
                empty_hooks,
                home,
            })
        }

        fn commit_change(&self, message: &str) -> Result<(), TestError> {
            let counter = message.len();
            fs::write(
                self.work.join("change.txt"),
                format!("{message}-{counter}\n").as_bytes(),
            )?;
            run_git(&self.home, &self.work, &["add", "change.txt"])?;
            run_git(
                &self.home,
                &self.work,
                &[
                    "-c",
                    "user.name=XFeat Bot",
                    "-c",
                    "user.email=bot@xfeat.invalid",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            )?;
            Ok(())
        }

        fn advertisement(&self, variable: Option<(&str, &str)>) -> Result<Vec<u8>, TestError> {
            let mut command = sanitized_git_command("git", self.temporary.path(), &self.home);
            command.args([
                "-c",
                &format!("core.hooksPath={}", self.empty_hooks.to_string_lossy()),
                "receive-pack",
                "--advertise-refs",
                self.upstream.to_str().unwrap_or(""),
            ]);
            if let Some((key, value)) = variable {
                command.env(key, value);
            }
            let (success, stdout, stderr) =
                run_command_with_timeout(command, Duration::from_secs(30))?;
            if !success {
                return Err(test_error(format!("advertise-refs failed: {stderr}")));
            }
            Ok(stdout.into_bytes())
        }

        fn push(&self, extra: &[&str], refspecs: &[&str]) -> Result<PushCapture, TestError> {
            if self.capture_path.exists() {
                fs::remove_file(&self.capture_path)?;
            }
            let mut command = sanitized_git_command("git", &self.work, &self.home);
            command.args([
                "-c",
                "core.hooksPath=/dev/null",
                "push",
                "--receive-pack",
                &self.capture_script.to_string_lossy(),
            ]);
            command.args(extra);
            command.arg(&self.upstream);
            command.args(refspecs);
            let (success, _, stderr) = run_command_with_timeout(command, Duration::from_secs(45))?;
            let captured = fs::read(&self.capture_path).map_err(|error| {
                test_error(format!(
                    "capture missing after push: {error}; stderr={stderr}"
                ))
            })?;
            if captured.is_empty() {
                return Err(test_error(format!(
                    "capture was empty after push; stderr={stderr}"
                )));
            }
            Ok(PushCapture {
                success,
                stderr,
                captured,
            })
        }

        fn set_advertise_push_options(&self, enabled: bool) -> Result<(), TestError> {
            run_git(
                &self.home,
                &self.upstream,
                &[
                    "config",
                    "receive.advertisePushOptions",
                    if enabled { "true" } else { "false" },
                ],
            )?;
            Ok(())
        }

        fn upstream_path(&self) -> &Path {
            &self.upstream
        }
    }

    fn admit_captured(
        captured: &[u8],
        expected_refname: &str,
        advertised: &CapabilitySet,
        limits: &PktLineLimits,
    ) -> (
        Result<xfeat_git::pkt_line::AdmittedReceivePack<CountingReader>, ProtocolRejection>,
        usize,
    ) {
        let (reader, handle) = CountingReader::new(captured.to_vec());
        let result = admit_receive_pack(reader, expected_refname, advertised, limits);
        (result, handle.load(Ordering::SeqCst))
    }

    #[test]
    fn advertisement_from_real_receive_pack_parses_and_push_options_advertisement_rejects()
    -> TestResult {
        let fixture = RealGitFixture::new()?;
        fixture.commit_change("advert tag")?;
        let commit = run_git_text(&fixture.home, &fixture.work, &["rev-parse", "HEAD"])?;
        run_git(
            &fixture.home,
            &fixture.work,
            &[
                "-c",
                "user.name=XFeat Bot",
                "-c",
                "user.email=bot@xfeat.invalid",
                "tag",
                "v0.1.1",
            ],
        )?;
        run_git(
            &fixture.home,
            &fixture.work,
            &[
                "push",
                "-q",
                fixture.upstream.to_str().unwrap_or(""),
                "refs/tags/v0.1.1",
            ],
        )?;
        run_git(
            &fixture.home,
            fixture.upstream_path(),
            &["update-ref", "refs/remotes/origin/HEAD", &commit],
        )?;
        run_git(
            &fixture.home,
            fixture.upstream_path(),
            &["update-ref", "refs/stash", &commit],
        )?;
        fixture.set_advertise_push_options(false)?;
        let advertisement_bytes = fixture.advertisement(None)?;
        assert!(!advertisement_bytes.is_empty());
        let (mut reader, handle) = CountingReader::new(advertisement_bytes.clone());
        let advertisement = Advertisement::parse(&mut reader, &PktLineLimits::default())?;
        assert_advertisement_invariants(&advertisement)?;
        let reference_names: Vec<&str> = advertisement
            .references()
            .iter()
            .map(|reference| reference.refname.as_str())
            .collect();
        assert!(reference_names.contains(&"refs/heads/main"));
        assert!(reference_names.contains(&"refs/tags/v0.1.1"));
        assert!(reference_names.contains(&"refs/remotes/origin/HEAD"));
        assert!(reference_names.contains(&"refs/stash"));
        assert!(
            advertisement
                .capabilities()
                .tokens()
                .any(|token| token.starts_with("agent="))
        );
        assert!(handle.load(Ordering::SeqCst) > 0);
        assert!(reader.remaining().is_empty());

        fixture.set_advertise_push_options(true)?;
        let push_option_advertisement = fixture.advertisement(None)?;
        let (mut reader, handle) = CountingReader::new(push_option_advertisement.clone());
        let rejection = match Advertisement::parse(&mut reader, &PktLineLimits::default()) {
            Err(rejection) => rejection,
            Ok(_) => {
                return Err(test_error(
                    "push-options advertisement unexpectedly accepted",
                ));
            }
        };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::PushOptionsAdvertised
        );
        assert_eq!(rejection.reason_code().as_str(), "push_options_rejected");
        assert!(rejection.audit_submitted_refname().is_none());
        assert!(handle.load(Ordering::SeqCst) <= push_option_advertisement.len());

        let version_rows: Vec<(&[u8], ProtocolViolationKind)> = vec![
            (
                b"000eversion 1\n",
                ProtocolViolationKind::UnsupportedProtocolVersion,
            ),
            (
                b"000eversion 2\n",
                ProtocolViolationKind::UnsupportedProtocolVersion,
            ),
            (
                b"000dversion 1",
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                b"000fversion 1\n\n",
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                b"000fversion 1\r\n",
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                b"000eversion\t1\n",
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                b"000fversion 1\x7f\n",
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                b"000fversion 1\x80\n",
                ProtocolViolationKind::InvalidControlByte,
            ),
            (b"0010version 1\0\0\n", ProtocolViolationKind::UnexpectedNul),
            (b"0009HEAD\n", ProtocolViolationKind::MalformedAdvertisement),
            (
                b"000dversion1\n",
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                b"000eVersion 1\n",
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (b"000eversion 1", ProtocolViolationKind::TruncatedLine),
        ];
        for (bytes, expected_kind) in version_rows {
            let (mut reader, handle) = CountingReader::new(bytes.to_vec());
            let rejection = match Advertisement::parse(&mut reader, &PktLineLimits::default()) {
                Err(rejection) => rejection,
                Ok(_) => return Err(test_error("version row unexpectedly accepted")),
            };
            assert_eq!(rejection.kind(), expected_kind);
            assert_eq!(rejection.reason_code().as_str(), "protocol_violation");
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(handle.load(Ordering::SeqCst), bytes.len());
        }
        let short_declared = b"000aversion 1";
        let (mut reader, handle) = CountingReader::new(short_declared.to_vec());
        let rejection = match Advertisement::parse(&mut reader, &PktLineLimits::default()) {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("short declared row unexpectedly accepted")),
        };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::MalformedAdvertisement
        );
        assert_eq!(handle.load(Ordering::SeqCst), 10);
        assert_eq!(reader.remaining(), b"n 1");

        let host_v1 = fixture.advertisement(Some(("GIT_PROTOCOL", "version=1")))?;
        assert!(host_v1.starts_with(b"000eversion 1\n"));
        let (mut reader, handle) = CountingReader::new(host_v1.clone());
        let rejection = match Advertisement::parse(&mut reader, &PktLineLimits::default()) {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("host v1 advertisement unexpectedly accepted")),
        };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::UnsupportedProtocolVersion
        );
        assert_eq!(handle.load(Ordering::SeqCst), 14);
        assert_eq!(reader.remaining().len(), host_v1.len() - 14);
        assert!(rejection.audit_submitted_refname().is_none());
        Ok(())
    }

    fn push_option_capture(fixture: &RealGitFixture) -> Result<Vec<u8>, TestError> {
        fixture.set_advertise_push_options(true)?;
        fixture.commit_change("push option")?;
        // Host receive-pack may accept or reject push-options; admission must reject the capture.
        let captured = fixture
            .push(&["-o", "ci.skip"], &[&format!("HEAD:{EXPECTED_REFNAME}")])?
            .captured;
        fixture.set_advertise_push_options(false)?;
        Ok(captured)
    }

    #[test]
    fn real_git_push_captured_requests_admit_normal_and_reject_banned_with_zero_staging()
    -> TestResult {
        let fixture = RealGitFixture::new()?;
        let advertised = CapabilitySet::gateway_default();
        let limits = PktLineLimits::default();
        let mut probe = StagingCacheProbe::new()?;

        fixture.commit_change("create")?;
        let create_push = fixture.push(&[], &[&format!("HEAD:{EXPECTED_REFNAME}")])?;
        assert!(
            create_push.success,
            "normal create push failed: {}",
            create_push.stderr
        );
        let created_head = run_git_text(&fixture.home, &fixture.work, &["rev-parse", "HEAD"])?;
        assert_eq!(
            run_git_text(
                &fixture.home,
                fixture.upstream_path(),
                &["rev-parse", EXPECTED_REFNAME],
            )?,
            created_head
        );
        let create_capture = create_push.captured;
        let (result, physical) =
            admit_captured(&create_capture, EXPECTED_REFNAME, &advertised, &limits);
        let admitted = match result {
            Ok(admitted) => admitted,
            Err(rejection) => {
                return Err(test_error(format!(
                    "create capture rejected: {rejection:?}"
                )));
            }
        };
        let command_frame_length = first_frame_length(&create_capture)?;
        assert_eq!(admitted.header_bytes(), command_frame_length + 4);
        assert_eq!(physical, admitted.header_bytes());
        assert!(physical < create_capture.len());
        assert_admission_invariants(&admitted)?;
        let mut pack_stream = probe.stage_from(admitted)?;
        let mut pack_bytes = Vec::new();
        pack_stream.read_to_end(&mut pack_bytes)?;
        probe.record_pack_bytes(pack_bytes.len());
        assert!(pack_bytes.starts_with(b"PACK"));
        assert_eq!(pack_bytes, create_capture[command_frame_length + 4..]);
        assert_eq!(pack_stream.bytes_read() as usize, pack_bytes.len());
        assert_eq!(probe.staged_operations(), 1);
        assert_eq!(probe.staged_pack_bytes(), pack_bytes.len());

        fixture.commit_change("update")?;
        let update_push = fixture.push(&[], &[&format!("HEAD:{EXPECTED_REFNAME}")])?;
        assert!(
            update_push.success,
            "normal update push failed: {}",
            update_push.stderr
        );
        let update_capture = update_push.captured;
        let updated_head = run_git_text(&fixture.home, &fixture.work, &["rev-parse", "HEAD"])?;
        assert_ne!(updated_head, created_head);
        assert_eq!(
            run_git_text(
                &fixture.home,
                fixture.upstream_path(),
                &["rev-parse", EXPECTED_REFNAME],
            )?,
            updated_head
        );
        let (result, physical) =
            admit_captured(&update_capture, EXPECTED_REFNAME, &advertised, &limits);
        let admitted = match result {
            Ok(admitted) => admitted,
            Err(rejection) => {
                return Err(test_error(format!(
                    "update capture rejected: {rejection:?}"
                )));
            }
        };
        assert_admission_invariants(&admitted)?;
        assert_eq!(admitted.command().old_oid, created_head);
        assert_eq!(admitted.command().new_oid, updated_head);
        assert_eq!(physical, admitted.header_bytes());
        let update_frame_length = first_frame_length(&update_capture)?;
        let mut update_pack = admitted.into_pack_stream();
        let mut update_pack_bytes = Vec::new();
        update_pack.read_to_end(&mut update_pack_bytes)?;
        assert!(update_pack_bytes.starts_with(b"PACK"));
        assert_eq!(update_pack_bytes, update_capture[update_frame_length + 4..]);

        let negative_probe = StagingCacheProbe::new()?;
        let push_option_capture = push_option_capture(&fixture)?;
        let (result, physical) =
            admit_captured(&push_option_capture, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("push-option capture unexpectedly accepted")),
        };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::PushOptionsRequested
        );
        assert_eq!(rejection.reason_code().as_str(), "push_options_rejected");
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_eq!(physical, first_frame_length(&push_option_capture)?);
        assert!(physical < push_option_capture.len());
        negative_probe.assert_unchanged()?;

        let tag_oid = run_git_text(&fixture.home, &fixture.work, &["rev-parse", "HEAD"])?;
        run_git(
            &fixture.home,
            &fixture.work,
            &["update-ref", "refs/tags/v1", &tag_oid],
        )?;
        let tag_capture = fixture.push(&[], &["refs/tags/v1:refs/tags/v1"])?.captured;
        let (result, physical) =
            admit_captured(&tag_capture, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("tag capture unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::ForbiddenNamespace);
        assert_eq!(rejection.reason_code().as_str(), "refname_rejected");
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/tags/v1"));
        assert_eq!(physical, first_frame_length(&tag_capture)?);
        negative_probe.assert_unchanged()?;

        run_git(
            &fixture.home,
            &fixture.work,
            &["update-ref", "refs/notes/commits", &tag_oid],
        )?;
        let notes_capture = fixture
            .push(&[], &["refs/notes/commits:refs/notes/commits"])?
            .captured;
        let (result, physical) =
            admit_captured(&notes_capture, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("notes capture unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::ForbiddenNamespace);
        assert_eq!(
            rejection.audit_submitted_refname(),
            Some("refs/notes/commits")
        );
        assert_eq!(physical, first_frame_length(&notes_capture)?);
        negative_probe.assert_unchanged()?;

        fixture.commit_change("two refspecs")?;
        let two_capture = fixture
            .push(
                &[],
                &[&format!("HEAD:{EXPECTED_REFNAME}"), "HEAD:refs/heads/other"],
            )?
            .captured;
        let first_length = first_frame_length(&two_capture)?;
        let (result, physical) =
            admit_captured(&two_capture, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("two-refspec capture unexpectedly accepted")),
        };
        assert_eq!(
            rejection.kind(),
            ProtocolViolationKind::MultipleReferencesRejected
        );
        assert_eq!(
            rejection.reason_code().as_str(),
            "multiple_references_rejected"
        );
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_eq!(physical, first_length + 4);
        assert!(physical < two_capture.len());
        negative_probe.assert_unchanged()?;

        let delete_capture = fixture
            .push(&[], &[&format!(":{EXPECTED_REFNAME}")])?
            .captured;
        let (result, physical) =
            admit_captured(&delete_capture, EXPECTED_REFNAME, &advertised, &limits);
        let rejection = match result {
            Err(rejection) => rejection,
            Ok(_) => return Err(test_error("deletion capture unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::DeletionRejected);
        assert_eq!(rejection.reason_code().as_str(), "refname_rejected");
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_eq!(physical, first_frame_length(&delete_capture)?);
        negative_probe.assert_unchanged()?;
        Ok(())
    }

    #[test]
    fn gateway_admit_receive_pack_audits_real_captured_requests() -> TestResult {
        let fixture = RealGitFixture::new()?;
        let advertised = CapabilitySet::gateway_default();
        let limits = PktLineLimits::default();
        let config = gateway_config()?;
        assert_eq!(config.expected_refname, EXPECTED_REFNAME);
        let probe = StagingCacheProbe::new()?;

        fixture.commit_change("gateway normal")?;
        let normal_push = fixture.push(&[], &[&format!("HEAD:{EXPECTED_REFNAME}")])?;
        assert!(
            normal_push.success,
            "normal gateway push failed: {}",
            normal_push.stderr
        );
        let normal_capture = normal_push.captured;
        let hook = RecordingHook::default();
        let (reader, _) = CountingReader::new(normal_capture.clone());
        let admitted = config.admit_receive_pack(reader, &advertised, &limits, &hook)?;
        assert_eq!(admitted.command().refname, EXPECTED_REFNAME);
        assert!(hook.events()?.is_empty());
        probe.assert_unchanged()?;

        let push_option_capture = push_option_capture(&fixture)?;
        let tag_oid = run_git_text(&fixture.home, &fixture.work, &["rev-parse", "HEAD"])?;
        run_git(
            &fixture.home,
            &fixture.work,
            &["update-ref", "refs/tags/v1", &tag_oid],
        )?;
        let tag_capture = fixture.push(&[], &["refs/tags/v1:refs/tags/v1"])?.captured;
        run_git(
            &fixture.home,
            &fixture.work,
            &["update-ref", "refs/notes/commits", &tag_oid],
        )?;
        let notes_capture = fixture
            .push(&[], &["refs/notes/commits:refs/notes/commits"])?
            .captured;
        fixture.commit_change("two refspecs")?;
        let two_capture = fixture
            .push(
                &[],
                &[&format!("HEAD:{EXPECTED_REFNAME}"), "HEAD:refs/heads/other"],
            )?
            .captured;
        let delete_capture = fixture
            .push(&[], &[&format!(":{EXPECTED_REFNAME}")])?
            .captured;
        let audit_cases: Vec<AuditCaptureCase> = vec![
            (
                "push-option",
                push_option_capture,
                ProtocolViolationKind::PushOptionsRequested,
                "push_options_rejected",
                Some(EXPECTED_REFNAME),
            ),
            (
                "tag",
                tag_capture,
                ProtocolViolationKind::ForbiddenNamespace,
                "refname_rejected",
                Some("refs/tags/v1"),
            ),
            (
                "notes",
                notes_capture,
                ProtocolViolationKind::ForbiddenNamespace,
                "refname_rejected",
                Some("refs/notes/commits"),
            ),
            (
                "two refspecs",
                two_capture,
                ProtocolViolationKind::MultipleReferencesRejected,
                "multiple_references_rejected",
                Some(EXPECTED_REFNAME),
            ),
            (
                "deletion",
                delete_capture,
                ProtocolViolationKind::DeletionRejected,
                "refname_rejected",
                Some(EXPECTED_REFNAME),
            ),
        ];
        for (label, captured, expected_kind, expected_reason, expected_refname) in audit_cases {
            let hook = RecordingHook::default();
            let (reader, _) = CountingReader::new(captured.clone());
            let result = config.admit_receive_pack(reader, &advertised, &limits, &hook);
            let rejection = match result {
                Err(GitError::ProtocolViolation(rejection)) => rejection,
                Err(other) => {
                    return Err(test_error(format!("{label}: unexpected error {other}")));
                }
                Ok(_) => return Err(test_error(format!("{label}: unexpectedly accepted"))),
            };
            assert_eq!(rejection.kind(), expected_kind, "{label}");
            assert_eq!(rejection.reason_code().as_str(), expected_reason, "{label}");
            assert_eq!(
                rejection.audit_submitted_refname(),
                expected_refname,
                "{label}"
            );
            let events = hook.events()?;
            assert_eq!(events.len(), 1, "{label}");
            let event = &events[0];
            event
                .validate()
                .map_err(|error| test_error(format!("{label}: invalid event {error}")))?;
            assert_eq!(event.action, GitAuditAction::GitGatewayPushReject);
            assert_eq!(event.decision, GitAuditDecision::Deny);
            assert_eq!(event.resource_type, GitAuditResourceType::Repository);
            assert_eq!(event.resource_id, REPOSITORY_ID);
            assert_eq!(event.organization_id, ORGANIZATION_ID);
            assert_eq!(event.metadata.repository_id.as_deref(), Some(REPOSITORY_ID));
            assert_eq!(event.metadata.run_id.as_deref(), Some(RUN_ID));
            assert_eq!(event.metadata.attempt, Some(0));
            assert_eq!(event.metadata.fencing_token, Some(7));
            assert_eq!(event.metadata.change_set_id.as_deref(), Some(CHANGE_SET_ID));
            assert_eq!(
                event.metadata.expected_refname.as_deref(),
                Some(EXPECTED_REFNAME)
            );
            assert_eq!(
                event.metadata.submitted_refname.as_deref(),
                expected_refname
            );
            assert_eq!(
                event.metadata.reason_code.map(GitAuditReasonCode::as_str),
                Some(expected_reason)
            );
            assert!(event.metadata.commit_oid.is_none());
            assert!(event.metadata.key_id.is_none());
            assert!(event.metadata.algorithm.is_none());
            assert!(event.metadata.key_status.is_none());
            assert!(event.metadata.verify_until.is_none());
            assert!(event.metadata.destination_class.is_none());
            probe.assert_unchanged()?;
        }

        let failing_hook = FailingHook::new();
        let (reader, _) =
            CountingReader::new(tag_capture_via_raw(OID_ONE, OID_TWO, "refs/tags/v1"));
        let result = config.admit_receive_pack(reader, &advertised, &limits, &failing_hook);
        let rejection = match result {
            Err(GitError::ProtocolViolation(rejection)) => rejection,
            Err(other) => return Err(test_error(format!("failing hook error: {other}"))),
            Ok(_) => return Err(test_error("failing hook unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::ForbiddenNamespace);
        assert_eq!(failing_hook.attempts()?.len(), 1);

        let unsafe_payload = command_payload(
            OID_ONE,
            OID_TWO,
            "refs/tags/CANARY_REAL_PII@example.invalid",
        );
        let unsafe_bytes = frame(&unsafe_payload);
        let hook = RecordingHook::default();
        let (reader, _) = CountingReader::new(unsafe_bytes);
        let result = config.admit_receive_pack(reader, &advertised, &limits, &hook);
        let rejection = match result {
            Err(GitError::ProtocolViolation(rejection)) => rejection,
            Err(other) => return Err(test_error(format!("unsafe ref error: {other}"))),
            Ok(_) => return Err(test_error("unsafe ref unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::ForbiddenNamespace);
        assert!(rejection.audit_submitted_refname().is_none());
        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        assert!(events[0].metadata.submitted_refname.is_none());
        assert!(!format!("{rejection:?}").contains("CANARY_REAL_PII"));
        assert!(!format!("{:?}", events[0]).contains("CANARY_REAL_PII"));
        probe.assert_unchanged()?;
        Ok(())
    }

    fn tag_capture_via_raw(old_oid: &str, new_oid: &str, refname: &str) -> Vec<u8> {
        frame(&command_payload(old_oid, new_oid, refname))
    }
}
