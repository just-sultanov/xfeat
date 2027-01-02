#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, ErrorKind, Read, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use sha1::{Digest, Sha1};
use tempfile::TempDir;
use uuid::Uuid;
use xfeat_git::GitError;
use xfeat_git::branch::is_canonical_uuid_v7;
use xfeat_git::gateway::{GatewayConfig, ZERO_OID};
use xfeat_git::pack_staging::{
    DEFAULT_MAX_DELTA_DEPTH, DEFAULT_MAX_OBJECT_MB, DEFAULT_MAX_OBJECTS, DEFAULT_MAX_PACK_MB,
    DEFAULT_MAX_STAGING_MB, DEFAULT_MAX_UNPACKED_MB, DEFAULT_STAGING_TIMEOUT, GatewayLimits,
    HostGit, HostGitVersion, MIB_BYTES, PackLimit, PackRejectionKind, PackStager, PackStagingError,
    StagingCancellation, StagingCleanupReport, ValidatedPackStaging,
};
use xfeat_git::pkt_line::{AdmittedReceivePack, CapabilitySet, PktLineLimits, admit_receive_pack};
use xfeat_secrets::{
    ChangeSetState, CommitIdentity, GitAuditAction, GitAuditDecision, GitAuditError, GitAuditEvent,
    GitAuditHook, GitAuditReasonCode, GitAuditResourceType, PeerIdentity, SshBotKeyVerificationSet,
};
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const ORGANIZATION_ID_ONE: &str = "0190a000-0000-7000-8000-000000000001";
const ORGANIZATION_ID_TWO: &str = "0190a000-0000-7000-8000-000000000006";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
const OID_ONE: &str = "1111111111111111111111111111111111111111";
const NEW_OID: &str = "0123456789abcdef0123456789abcdef01234567";
const VERIFICATION_TIME_TEXT: &str = "2026-01-01T00:00:00Z";
const SECRET_CANARY: &str = "PACK_STAGING_SECRET_CANARY_12345";
const HOSTILE_ENV_MARKER: &str = "PACK_STAGING_HOSTILE_ENV_CHILD";
const HOSTILE_ENV_MARKER_FILE: &str = "PACK_STAGING_HOSTILE_ENV_CHILD_MARKER";
const INDEX_PACK_EXPECTED_ARGUMENTS: [&str; 20] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "pack.writeReverseIndex=false",
    "index-pack",
    "--strict",
    "--index-version=2",
    "objects/pack/incoming.pack",
];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(io::Error::other(message.into()))
}

fn assert_staging_root_empty(root: &Path) -> TestResult {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root)? {
        entries.push(entry?.file_name());
    }
    if !entries.is_empty() {
        return Err(test_error(format!(
            "staging root is not empty: {entries:?}"
        )));
    }
    Ok(())
}

fn expect_rejection(
    result: Result<ValidatedPackStaging, PackStagingError>,
    expected: PackRejectionKind,
) -> TestResult {
    match result {
        Err(PackStagingError::PackRejected(kind)) => {
            if kind != expected {
                return Err(test_error(format!(
                    "expected rejection {expected}, got {kind}"
                )));
            }
            let display = PackStagingError::PackRejected(kind).to_string();
            if display.contains('/') || display.contains(SECRET_CANARY) {
                return Err(test_error(format!(
                    "rejection display leaked data: {display}"
                )));
            }
            Ok(())
        }
        Err(other) => Err(test_error(format!(
            "expected rejection {expected}, got {other:?}"
        ))),
        Ok(_handle) => Err(test_error(format!(
            "expected rejection {expected}, got success"
        ))),
    }
}

fn expect_error(
    result: Result<ValidatedPackStaging, PackStagingError>,
    expected: PackStagingError,
) -> TestResult {
    match result {
        Err(error) => {
            if error != expected {
                return Err(test_error(format!(
                    "expected error {expected:?}, got {error:?}"
                )));
            }
            Ok(())
        }
        Ok(_handle) => Err(test_error(format!(
            "expected error {expected:?}, got success"
        ))),
    }
}

fn expect_git_error(
    result: Result<ValidatedPackStaging, GitError>,
    expected: GitError,
) -> TestResult {
    match result {
        Err(error) => {
            if error != expected {
                return Err(test_error(format!(
                    "expected git error {expected:?}, got {error:?}"
                )));
            }
            Ok(())
        }
        Ok(_handle) => Err(test_error(format!(
            "expected git error {expected:?}, got success"
        ))),
    }
}

fn write_executable_script(path: &Path, body: &str) -> Result<PathBuf, TestError> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(path.to_path_buf())
}

fn shell_quote(path: &Path) -> Result<String, TestError> {
    let text = path
        .to_str()
        .ok_or_else(|| test_error("path is not valid UTF-8"))?;
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    kind: String,
    bytes: Vec<u8>,
    nlink: u64,
    mode: u32,
    symlink_target: Option<PathBuf>,
}

type TreeSnapshot = BTreeMap<String, SnapshotEntry>;

fn snapshot_tree(root: &Path) -> Result<TreeSnapshot, TestError> {
    let mut snapshot = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            let relative = path.strip_prefix(root)?.to_string_lossy().into_owned();
            let metadata = fs::symlink_metadata(&path)?;
            let file_type = metadata.file_type();
            let (kind, bytes, symlink_target) = if file_type.is_symlink() {
                (
                    "symlink".to_string(),
                    Vec::new(),
                    Some(fs::read_link(&path)?),
                )
            } else if file_type.is_dir() {
                pending.push(path);
                ("dir".to_string(), Vec::new(), None)
            } else if file_type.is_file() {
                ("file".to_string(), fs::read(&path)?, None)
            } else {
                ("other".to_string(), Vec::new(), None)
            };
            snapshot.insert(
                relative,
                SnapshotEntry {
                    kind,
                    bytes,
                    nlink: metadata.nlink(),
                    mode: metadata.permissions().mode() & 0o777,
                    symlink_target,
                },
            );
        }
    }
    Ok(snapshot)
}

fn create_sentinel_cache(cache: &Path) -> TestResult {
    fs::create_dir_all(cache.join("objects/pack"))?;
    fs::write(
        cache.join("objects/pack/pack-sentinel.pack"),
        b"cache-pack-sentinel",
    )?;
    fs::write(
        cache.join("objects/pack/pack-sentinel.idx"),
        b"cache-index-sentinel",
    )?;
    fs::write(cache.join("HEAD"), b"ref: refs/heads/main\n")?;
    std::os::unix::fs::symlink("HEAD", cache.join("HEAD-link"))?;
    Ok(())
}

struct StagingEnvironment {
    _temporary: TempDir,
    temporary_path: PathBuf,
    root: PathBuf,
    cache: PathBuf,
    cache_snapshot: TreeSnapshot,
}

impl StagingEnvironment {
    fn new() -> Result<Self, TestError> {
        let temporary = tempfile::tempdir()?;
        let temporary_path = temporary.path().to_path_buf();
        let root = temporary_path.join("staging-root");
        fs::create_dir(&root)?;
        let cache = temporary_path.join("mirror-cache");
        create_sentinel_cache(&cache)?;
        let cache_snapshot = snapshot_tree(&cache)?;
        Ok(Self {
            _temporary: temporary,
            temporary_path,
            root,
            cache,
            cache_snapshot,
        })
    }

    fn stager(&self, limits: GatewayLimits) -> Result<PackStager, TestError> {
        Ok(PackStager::new(
            &self.root,
            limits,
            HostGit::system(),
            Duration::from_secs(30),
        )?)
    }

    fn stager_with_timeout(
        &self,
        limits: GatewayLimits,
        timeout: Duration,
    ) -> Result<PackStager, TestError> {
        Ok(PackStager::new(
            &self.root,
            limits,
            HostGit::system(),
            timeout,
        )?)
    }

    fn stager_with_host_git(
        &self,
        limits: GatewayLimits,
        timeout: Duration,
        host_git: HostGit,
    ) -> Result<PackStager, TestError> {
        Ok(PackStager::new(&self.root, limits, host_git, timeout)?)
    }

    fn assert_cache_unchanged(&self) -> TestResult {
        assert_eq!(snapshot_tree(&self.cache)?, self.cache_snapshot);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CompressionMode {
    Default,
    None,
}

impl CompressionMode {
    fn compression(self) -> Compression {
        match self {
            Self::Default => Compression::default(),
            Self::None => Compression::none(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeltaKind {
    OfsDelta,
    RefDelta,
}

struct DeltaSpec {
    kind: DeltaKind,
    base_entry: Option<usize>,
    base_oid: Option<[u8; 20]>,
    target: Vec<u8>,
    base_size_override: Option<u64>,
    stream_override: Option<Vec<u8>>,
    declared_size_override: Option<u64>,
}

enum EntrySpec {
    Base { object_type: u8, content: Vec<u8> },
    Delta(DeltaSpec),
}

struct BuiltPack {
    bytes: Vec<u8>,
    entry_offsets: Vec<u64>,
    entry_final_sizes: Vec<u64>,
    trailer: [u8; 20],
}

fn blob(content: impl Into<Vec<u8>>) -> EntrySpec {
    EntrySpec::Base {
        object_type: 3,
        content: content.into(),
    }
}

fn ofs_delta(base_entry: usize, target: impl Into<Vec<u8>>) -> EntrySpec {
    EntrySpec::Delta(DeltaSpec {
        kind: DeltaKind::OfsDelta,
        base_entry: Some(base_entry),
        base_oid: None,
        target: target.into(),
        base_size_override: None,
        stream_override: None,
        declared_size_override: None,
    })
}

fn reference_delta(base_entry: usize, target: impl Into<Vec<u8>>) -> EntrySpec {
    EntrySpec::Delta(DeltaSpec {
        kind: DeltaKind::RefDelta,
        base_entry: Some(base_entry),
        base_oid: None,
        target: target.into(),
        base_size_override: None,
        stream_override: None,
        declared_size_override: None,
    })
}

fn sha1_bytes(bytes: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = [0_u8; 20];
    output.copy_from_slice(&digest);
    output
}

fn git_object_oid(object_type: u8, content: &[u8]) -> [u8; 20] {
    let type_name = match object_type {
        1 => "commit",
        2 => "tree",
        3 => "blob",
        4 => "tag",
        _ => "blob",
    };
    let mut data = format!("{type_name} {}\0", content.len()).into_bytes();
    data.extend_from_slice(content);
    sha1_bytes(&data)
}

fn encode_entry_header(object_type: u8, size: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut value = size;
    let mut first = (object_type << 4) | ((value & 0x0f) as u8);
    value >>= 4;
    if value > 0 {
        first |= 0x80;
    }
    bytes.push(first);
    while value > 0 {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value > 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
    }
    bytes
}

fn encode_ofs_distance(mut distance: u64) -> Vec<u8> {
    let mut bytes = vec![(distance & 0x7f) as u8];
    distance >>= 7;
    while distance > 0 {
        distance -= 1;
        bytes.push(0x80 | (distance & 0x7f) as u8);
        distance >>= 7;
    }
    bytes.reverse();
    bytes
}

fn encode_delta_varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value > 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
        if value == 0 {
            break;
        }
    }
    bytes
}

fn build_delta_stream(base_size: usize, target: &[u8]) -> Vec<u8> {
    let mut stream = encode_delta_varint(base_size as u64);
    stream.extend_from_slice(&encode_delta_varint(target.len() as u64));
    for chunk in target.chunks(127) {
        stream.push(chunk.len() as u8);
        stream.extend_from_slice(chunk);
    }
    stream
}

fn zlib_compress(data: &[u8], mode: CompressionMode) -> Result<Vec<u8>, TestError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), mode.compression());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn build_pack(entries: &[EntrySpec], mode: CompressionMode) -> Result<BuiltPack, TestError> {
    let mut bytes = vec![0_u8; 12];
    bytes[0..4].copy_from_slice(b"PACK");
    bytes[4..8].copy_from_slice(&2_u32.to_be_bytes());
    let mut entry_offsets = Vec::new();
    let mut entry_oids = Vec::new();
    let mut entry_contents: Vec<Vec<u8>> = Vec::new();
    let mut entry_final_sizes = Vec::new();

    for spec in entries {
        let entry_offset = bytes.len() as u64;
        entry_offsets.push(entry_offset);
        match spec {
            EntrySpec::Base {
                object_type,
                content,
            } => {
                let header = encode_entry_header(*object_type, content.len() as u64);
                let compressed = zlib_compress(content, mode)?;
                bytes.extend_from_slice(&header);
                bytes.extend_from_slice(&compressed);
                entry_oids.push(git_object_oid(*object_type, content));
                entry_final_sizes.push(content.len() as u64);
                entry_contents.push(content.clone());
            }
            EntrySpec::Delta(delta) => {
                let base_length = match delta.base_size_override {
                    Some(length) => length,
                    None => {
                        let base_entry = delta
                            .base_entry
                            .ok_or_else(|| test_error("delta base length requires base entry"))?;
                        entry_contents
                            .get(base_entry)
                            .ok_or_else(|| test_error("delta base entry out of range"))?
                            .len() as u64
                    }
                };
                let stream = match &delta.stream_override {
                    Some(stream) => stream.clone(),
                    None => {
                        if delta.base_size_override.is_some() {
                            encode_delta_varint(base_length)
                                .into_iter()
                                .chain(encode_delta_varint(delta.target.len() as u64))
                                .chain(delta.target.chunks(127).flat_map(|chunk| {
                                    std::iter::once(chunk.len() as u8).chain(chunk.iter().copied())
                                }))
                                .collect()
                        } else {
                            build_delta_stream(base_length as usize, &delta.target)
                        }
                    }
                };
                let declared_size = delta.declared_size_override.unwrap_or(stream.len() as u64);
                let type_nibble = match delta.kind {
                    DeltaKind::OfsDelta => 6,
                    DeltaKind::RefDelta => 7,
                };
                let header = encode_entry_header(type_nibble, declared_size);
                let base_bytes = match delta.kind {
                    DeltaKind::OfsDelta => {
                        let base_entry = delta
                            .base_entry
                            .ok_or_else(|| test_error("ofs delta requires base entry"))?;
                        let base_offset = *entry_offsets
                            .get(base_entry)
                            .ok_or_else(|| test_error("ofs base out of range"))?;
                        let distance = entry_offset
                            .checked_sub(base_offset)
                            .ok_or_else(|| test_error("ofs base after entry"))?;
                        encode_ofs_distance(distance)
                    }
                    DeltaKind::RefDelta => {
                        let base_oid = match delta.base_oid {
                            Some(oid) => oid,
                            None => {
                                let base_entry = delta
                                    .base_entry
                                    .ok_or_else(|| test_error("reference delta requires base"))?;
                                *entry_oids
                                    .get(base_entry)
                                    .ok_or_else(|| test_error("reference base out of range"))?
                            }
                        };
                        base_oid.to_vec()
                    }
                };
                let compressed = zlib_compress(&stream, mode)?;
                bytes.extend_from_slice(&header);
                bytes.extend_from_slice(&base_bytes);
                bytes.extend_from_slice(&compressed);
                entry_oids.push(git_object_oid(3, &delta.target));
                entry_final_sizes.push(delta.target.len() as u64);
                entry_contents.push(delta.target.clone());
            }
        }
    }
    let count = u32::try_from(entries.len()).map_err(|_| test_error("too many entries"))?;
    bytes[8..12].copy_from_slice(&count.to_be_bytes());
    let trailer = sha1_bytes(&bytes);
    bytes.extend_from_slice(&trailer);
    Ok(BuiltPack {
        bytes,
        entry_offsets,
        entry_final_sizes,
        trailer,
    })
}

fn finish_with_trailer(mut bytes: Vec<u8>) -> Vec<u8> {
    let trailer = sha1_bytes(&bytes);
    bytes.extend_from_slice(&trailer);
    bytes
}

fn pack_header_bytes(magic: &[u8; 4], version: u32, count: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes
}

fn valid_pack_header(version: u32, count: u32) -> Vec<u8> {
    pack_header_bytes(b"PACK", version, count)
}

fn craft_blob_pack_exact_total(target_length: u64) -> Result<BuiltPack, TestError> {
    let mut content_length = target_length.saturating_sub(64);
    for _attempt in 0..64 {
        let content = vec![0_u8; content_length as usize];
        let built = build_pack(&[blob(content)], CompressionMode::None)?;
        let actual = built.bytes.len() as u64;
        if actual == target_length {
            return Ok(built);
        }
        if actual > target_length {
            let difference = actual - target_length;
            if content_length < difference {
                return Err(test_error("target pack length is too small"));
            }
            content_length -= difference;
        } else {
            content_length += target_length - actual;
        }
    }
    Err(test_error("could not craft exact-length pack"))
}

fn build_chain_pack(depth: usize, kinds: &[DeltaKind]) -> Result<BuiltPack, TestError> {
    if kinds.is_empty() {
        return Err(test_error("chain kinds must not be empty"));
    }
    let mut entries = vec![blob(b"base".to_vec())];
    for level in 1..=depth {
        let target = format!("level-{level}").into_bytes();
        let kind = kinds[(level - 1) % kinds.len()];
        entries.push(match kind {
            DeltaKind::OfsDelta => ofs_delta(level - 1, target),
            DeltaKind::RefDelta => reference_delta(level - 1, target),
        });
    }
    build_pack(&entries, CompressionMode::Default)
}

struct SharedCountingReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R: Read> SharedCountingReader<R> {
    fn new(inner: R) -> (Self, Arc<AtomicU64>) {
        let bytes_read = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                bytes_read: Arc::clone(&bytes_read),
            },
            bytes_read,
        )
    }
}

impl<R: Read> Read for SharedCountingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.bytes_read.fetch_add(count as u64, Ordering::SeqCst);
        Ok(count)
    }
}

struct ChunkedReader {
    data: Vec<u8>,
    position: usize,
    next_size: usize,
}

impl ChunkedReader {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            position: 0,
            next_size: 1,
        }
    }
}

impl Read for ChunkedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.position >= self.data.len() {
            return Ok(0);
        }
        let count = buffer
            .len()
            .min(self.data.len() - self.position)
            .min(self.next_size);
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        self.next_size = self.next_size % 7 + 1;
        Ok(count)
    }
}

struct FailingAtReader {
    data: Vec<u8>,
    position: usize,
    fail_at: usize,
    kind: ErrorKind,
    failed: bool,
}

impl FailingAtReader {
    fn new(data: Vec<u8>, fail_at: usize, kind: ErrorKind) -> Self {
        Self {
            data,
            position: 0,
            fail_at,
            kind,
            failed: false,
        }
    }
}

impl Read for FailingAtReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.position >= self.fail_at {
            self.failed = true;
            return Err(io::Error::new(self.kind, SECRET_CANARY));
        }
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let limit = self.fail_at.min(self.data.len());
        let count = (limit - self.position).min(buffer.len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct InterruptingReader {
    data: Vec<u8>,
    position: usize,
    interrupt_start: usize,
    remaining_interrupts: usize,
}

impl InterruptingReader {
    fn new(data: Vec<u8>, interrupt_start: usize, interrupts: usize) -> Self {
        Self {
            data,
            position: 0,
            interrupt_start,
            remaining_interrupts: interrupts,
        }
    }
}

impl Read for InterruptingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.position >= self.interrupt_start && self.remaining_interrupts > 0 {
            self.remaining_interrupts -= 1;
            return Err(io::Error::new(ErrorKind::Interrupted, "interrupted"));
        }
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let count = (self.data.len() - self.position).min(buffer.len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct GatedReader {
    data: Vec<u8>,
    position: usize,
    gate_at: usize,
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    gated: bool,
    error_on_release: bool,
}

impl GatedReader {
    fn new(
        data: Vec<u8>,
        gate_at: usize,
        error_on_release: bool,
    ) -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (started_sender, started_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        (
            Self {
                data,
                position: 0,
                gate_at,
                started: started_sender,
                release: release_receiver,
                gated: false,
                error_on_release,
            },
            started_receiver,
            release_sender,
        )
    }
}

impl Read for GatedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.position >= self.gate_at && !self.gated {
            self.gated = true;
            let _ = self.started.send(());
            let _ = self.release.recv();
            if self.error_on_release {
                return Err(io::Error::other(SECRET_CANARY));
            }
        }
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let limit = if self.position < self.gate_at {
            self.gate_at.min(self.data.len())
        } else {
            self.data.len()
        };
        if self.position >= limit {
            return Ok(0);
        }
        let count = (limit - self.position).min(buffer.len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct PanicAfterReader {
    data: Vec<u8>,
    position: usize,
    panic_at: usize,
}

impl Read for PanicAfterReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.position >= self.panic_at {
            panic!("{SECRET_CANARY}");
        }
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let limit = self.panic_at.min(self.data.len());
        let count = (limit - self.position).min(buffer.len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct SlowAfterReader {
    data: Vec<u8>,
    position: usize,
    slow_at: usize,
    chunk_size: usize,
    delay: Duration,
}

impl Read for SlowAfterReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.position >= self.data.len() {
            return Ok(0);
        }
        if self.position < self.slow_at {
            let count = buffer
                .len()
                .min(self.data.len() - self.position)
                .min(self.slow_at - self.position);
            buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
            self.position += count;
            return Ok(count);
        }
        thread::sleep(self.delay);
        let count = buffer
            .len()
            .min(self.data.len() - self.position)
            .min(self.chunk_size);
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

#[derive(Default)]
struct RecordingHook {
    events: Mutex<Vec<GitAuditEvent>>,
}

impl RecordingHook {
    fn events(&self) -> Result<Vec<GitAuditEvent>, TestError> {
        Ok(self
            .events
            .lock()
            .map_err(|_| test_error("recording hook lock poisoned"))?
            .clone())
    }
}

impl GitAuditHook for RecordingHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        event.validate()?;
        self.events
            .lock()
            .map_err(|_| GitAuditError {
                code: "lock_poisoned".to_string(),
            })?
            .push(event.clone());
        Ok(())
    }
}

struct FailingHook {
    attempts: Mutex<Vec<GitAuditEvent>>,
}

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

impl GitAuditHook for FailingHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        event.validate()?;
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

fn pkt_frame(payload: &[u8]) -> Vec<u8> {
    let length = payload.len() + 4;
    let mut output = format!("{length:04x}").into_bytes();
    output.extend_from_slice(payload);
    output
}

fn receive_pack_prefix(config: &GatewayConfig) -> Result<Vec<u8>, TestError> {
    let payload = format!(
        "{ZERO_OID} {NEW_OID} {}\0 report-status\n",
        config.expected_refname
    );
    let mut bytes = pkt_frame(payload.as_bytes());
    bytes.extend_from_slice(b"0000");
    Ok(bytes)
}

fn receive_pack_stream(config: &GatewayConfig, pack_bytes: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut bytes = receive_pack_prefix(config)?;
    bytes.extend_from_slice(pack_bytes);
    Ok(bytes)
}

fn gateway_config(organization_id: &str, attempt: u32) -> Result<GatewayConfig, TestError> {
    let time = DateTime::parse_from_rfc3339(VERIFICATION_TIME_TEXT)?.with_timezone(&Utc);
    let identity = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
    let organization_uuid = Uuid::parse_str(organization_id)?;
    let verification_keys =
        SshBotKeyVerificationSet::from_records(organization_uuid, time, Vec::new())?;
    let metadata = FixtureRepositoryMetadata {
        task_id: TASK_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt,
        repository_id: REPOSITORY_ID.to_string(),
        slug: "repository".to_string(),
        branch_repository_token: "repository".to_string(),
        base_oid: OID_ONE.to_string(),
        upstream_url: "/tmp/upstream.git".to_string(),
    };
    let resolved = BranchResolver::new().resolve(&metadata)?;
    Ok(GatewayConfig {
        organization_id: organization_id.to_string(),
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

fn admit_pack<R: Read>(
    reader: R,
    config: &GatewayConfig,
) -> Result<AdmittedReceivePack<R>, TestError> {
    let advertised = CapabilitySet::gateway_default();
    Ok(admit_receive_pack(
        reader,
        &config.expected_refname,
        &advertised,
        &PktLineLimits::default(),
    )?)
}

fn assert_pack_reject_event(event: &GitAuditEvent, config: &GatewayConfig) -> TestResult {
    event.validate()?;
    assert_eq!(event.organization_id, config.organization_id);
    assert_eq!(event.action, GitAuditAction::GitGatewayPushReject);
    assert_eq!(event.decision, GitAuditDecision::Deny);
    assert_eq!(event.resource_type, GitAuditResourceType::Repository);
    assert_eq!(event.resource_id, config.repository_id);
    let metadata = &event.metadata;
    assert_eq!(
        metadata.repository_id.as_deref(),
        Some(config.repository_id.as_str())
    );
    assert_eq!(metadata.run_id.as_deref(), Some(config.run_id.as_str()));
    assert_eq!(metadata.attempt, Some(config.attempt));
    assert_eq!(metadata.fencing_token, Some(config.fencing_token));
    assert_eq!(
        metadata.change_set_id.as_deref(),
        Some(config.change_set_id.as_str())
    );
    assert_eq!(
        metadata.expected_refname.as_deref(),
        Some(config.expected_refname.as_str())
    );
    assert_eq!(metadata.reason_code, Some(GitAuditReasonCode::PackRejected));
    assert_eq!(metadata.submitted_refname, None);
    assert_eq!(metadata.commit_oid, None);
    assert_eq!(metadata.key_id, None);
    assert_eq!(metadata.algorithm, None);
    assert_eq!(metadata.key_status, None);
    assert_eq!(metadata.verify_until, None);
    assert_eq!(metadata.destination_class, None);
    assert!(!format!("{event:?}").contains(SECRET_CANARY));
    Ok(())
}

fn parse_env_file(path: &Path) -> Result<BTreeMap<String, String>, TestError> {
    let text = fs::read_to_string(path)?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.to_string(), value.to_string());
        }
    }
    Ok(values)
}

const SHELL_MANAGED_KEYS: [&str; 4] = ["PWD", "SHLVL", "_", "OLDPWD"];

fn is_shell_managed_key(key: &str) -> bool {
    SHELL_MANAGED_KEYS.contains(&key)
}

fn probe_output_shim(
    directory: &Path,
    name: &str,
    output: &[u8],
    exit_code: i32,
    stderr_only: bool,
) -> Result<PathBuf, TestError> {
    let output_path = directory.join(format!("{name}.stdout"));
    fs::write(&output_path, output)?;
    let quoted_output = shell_quote(&output_path)?;
    let body = if stderr_only {
        format!("#!/bin/sh\n/bin/cat {quoted_output} >&2\nexit {exit_code}\n")
    } else {
        format!("#!/bin/sh\n/bin/cat {quoted_output}\nexit {exit_code}\n")
    };
    write_executable_script(&directory.join(name), &body)
}

struct CapturePaths<'a> {
    probe_environment: &'a Path,
    index_environment: &'a Path,
    index_arguments: &'a Path,
    index_directory: &'a Path,
    index_stdio: &'a Path,
}

fn capture_shim(
    directory: &Path,
    name: &str,
    probe_output: &[u8],
    paths: &CapturePaths<'_>,
) -> Result<PathBuf, TestError> {
    let probe_output_path = directory.join(format!("{name}.probe-output"));
    fs::write(&probe_output_path, probe_output)?;
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           /usr/bin/env > {probe_env}\n\
           /bin/cat {probe_output}\n\
           exit 0\n\
         fi\n\
         /usr/bin/env > {index_env}\n\
         : > {index_args}\n\
         for arg in \"$@\"; do printf '%s\\n' \"$arg\" >> {index_args}; done\n\
         pwd > {index_cwd}\n\
         {{\n\
           if [ -t 0 ]; then printf 'stdin_tty=yes\\n'; else printf 'stdin_tty=no\\n'; fi\n\
           if [ -t 1 ]; then printf 'stdout_tty=yes\\n'; else printf 'stdout_tty=no\\n'; fi\n\
           if [ -t 2 ]; then printf 'stderr_tty=yes\\n'; else printf 'stderr_tty=no\\n'; fi\n\
           if [ -p /dev/fd/0 ]; then printf 'stdin_pipe=yes\\n'; else printf 'stdin_pipe=no\\n'; fi\n\
           if [ -p /dev/fd/1 ]; then printf 'stdout_pipe=yes\\n'; else printf 'stdout_pipe=no\\n'; fi\n\
           if [ -p /dev/fd/2 ]; then printf 'stderr_pipe=yes\\n'; else printf 'stderr_pipe=no\\n'; fi\n\
         }} > {index_stdio}\n\
         exec git \"$@\"\n",
        probe_env = shell_quote(paths.probe_environment)?,
        probe_output = shell_quote(&probe_output_path)?,
        index_env = shell_quote(paths.index_environment)?,
        index_args = shell_quote(paths.index_arguments)?,
        index_cwd = shell_quote(paths.index_directory)?,
        index_stdio = shell_quote(paths.index_stdio)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn assert_stdio_suppressed(path: &Path) -> TestResult {
    let content = fs::read_to_string(path)?;
    let mut values = BTreeMap::new();
    for line in content.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.to_string(), value.to_string());
        }
    }
    for key in [
        "stdin_tty",
        "stdout_tty",
        "stderr_tty",
        "stdin_pipe",
        "stdout_pipe",
        "stderr_pipe",
    ] {
        if values.get(key).map(String::as_str) != Some("no") {
            return Err(test_error(format!(
                "stdio check {key} did not report suppressed: {values:?}"
            )));
        }
    }
    Ok(())
}

fn spawning_git_shim(
    directory: &Path,
    name: &str,
    pid_marker: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$$\" >> {marker}\n\
         exec git \"$@\"\n",
        marker = shell_quote(pid_marker)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn failing_index_pack_shim(
    directory: &Path,
    name: &str,
    exit_code: i32,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         exit {exit_code}\n"
    );
    write_executable_script(&directory.join(name), &body)
}

fn sleeping_index_pack_shim(
    directory: &Path,
    name: &str,
    pid_marker: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$$\" > {marker}\n\
         exec sleep 30\n",
        marker = shell_quote(pid_marker)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn descendant_index_pack_shim(
    directory: &Path,
    name: &str,
    parent_marker: &Path,
    child_marker: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$$\" > {parent_marker}\n\
         sleep 30 &\n\
         child=$!\n\
         printf '%s\\n' \"$child\" > {child_marker}\n\
         wait \"$child\"\n",
        parent_marker = shell_quote(parent_marker)?,
        child_marker = shell_quote(child_marker)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn quota_writing_shim(
    directory: &Path,
    name: &str,
    pid_marker: &Path,
    payload_path: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$$\" > {marker}\n\
         cat {payload} > objects/pack/oversize.bin\n\
         exec sleep 30\n",
        marker = shell_quote(pid_marker)?,
        payload = shell_quote(payload_path)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn symlink_writing_shim(
    directory: &Path,
    name: &str,
    pid_marker: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$$\" > {marker}\n\
         ln -s /etc/hosts objects/pack/link\n\
         exec sleep 30\n",
        marker = shell_quote(pid_marker)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn temp_file_index_shim(
    directory: &Path,
    name: &str,
    extra_bytes: &[u8],
) -> Result<PathBuf, TestError> {
    let extra_path = directory.join(format!("{name}.extra"));
    fs::write(&extra_path, extra_bytes)?;
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         git \"$@\" || exit $?\n\
         cat {extra} > tmp/extra-file\n\
         exit 0\n",
        extra = shell_quote(&extra_path)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn zero_exit_index_shim(
    directory: &Path,
    name: &str,
    index_bytes_path: &Path,
) -> Result<PathBuf, TestError> {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           printf 'git version 2.44.0\\n'\n\
           exit 0\n\
         fi\n\
         cp {index_bytes} objects/pack/incoming.idx\n\
         exit 0\n",
        index_bytes = shell_quote(index_bytes_path)?,
    );
    write_executable_script(&directory.join(name), &body)
}

fn process_exists(pid: &str) -> Result<bool, TestError> {
    let status = Command::new("kill")
        .args(["-0", pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

fn wait_for_marker(path: &Path) -> Result<String, TestError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        if Instant::now() >= deadline {
            return Err(test_error("timed out waiting for child pid marker"));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn wait_process_gone(pid: &str) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if !process_exists(pid)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(test_error(format!("child process {pid} is still alive")));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_no_symlinks_and_single_links(directory: &Path) -> TestResult {
    let snapshot = snapshot_tree(directory)?;
    for (relative, entry) in snapshot {
        assert_ne!(entry.kind, "symlink", "unexpected symlink {relative}");
        if entry.kind == "file" {
            assert_eq!(entry.nlink, 1, "unexpected hardlink count for {relative}");
        }
    }
    Ok(())
}

fn build_index_bytes_for_entries(
    entries: &[([u8; 20], u64)],
    pack_trailer: &[u8; 20],
) -> Result<Vec<u8>, TestError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
    bytes.extend_from_slice(&2_u32.to_be_bytes());
    let mut buckets = [0_u32; 256];
    for (oid, _offset) in entries {
        buckets[usize::from(oid[0])] += 1;
    }
    let mut running = 0_u32;
    for bucket in buckets {
        running += bucket;
        bytes.extend_from_slice(&running.to_be_bytes());
    }
    for (oid, _offset) in entries {
        bytes.extend_from_slice(oid);
    }
    for _entry in entries {
        bytes.extend_from_slice(&0_u32.to_be_bytes());
    }
    let mut large_offsets = Vec::new();
    for (_oid, offset) in entries {
        if *offset > u64::from(u32::MAX) {
            let large_index = large_offsets.len() as u32;
            large_offsets.push(*offset);
            bytes.extend_from_slice(&(0x8000_0000 | large_index).to_be_bytes());
        } else {
            bytes.extend_from_slice(&(*offset as u32).to_be_bytes());
        }
    }
    for offset in large_offsets {
        bytes.extend_from_slice(&offset.to_be_bytes());
    }
    bytes.extend_from_slice(pack_trailer);
    bytes.extend_from_slice(&[0_u8; 20]);
    Ok(bytes)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

fn assert_index_v2_matches(
    index_bytes: &[u8],
    object_count: usize,
    pack_trailer: &[u8; 20],
    expected_offsets: &[u64],
) -> TestResult {
    assert_eq!(index_bytes.len(), 1072 + 28 * object_count);
    assert_eq!(&index_bytes[0..4], &[0xff, 0x74, 0x4f, 0x63]);
    assert_eq!(
        u32::from_be_bytes([
            index_bytes[4],
            index_bytes[5],
            index_bytes[6],
            index_bytes[7]
        ]),
        2
    );
    let fanout_end = 8 + 1024;
    let mut previous = 0_u32;
    for bucket in 0..256 {
        let position = 8 + bucket * 4;
        let value = u32::from_be_bytes([
            index_bytes[position],
            index_bytes[position + 1],
            index_bytes[position + 2],
            index_bytes[position + 3],
        ]);
        assert!(value >= previous);
        previous = value;
    }
    assert_eq!(previous as usize, object_count);
    let mut oid_position = fanout_end;
    let mut previous_oid: Option<[u8; 20]> = None;
    for _object in 0..object_count {
        let mut oid = [0_u8; 20];
        oid.copy_from_slice(&index_bytes[oid_position..oid_position + 20]);
        if let Some(previous_oid) = previous_oid {
            assert!(oid > previous_oid);
        }
        previous_oid = Some(oid);
        oid_position += 20;
    }
    let crc_start = oid_position;
    let mut offsets = Vec::new();
    for object in 0..object_count {
        let position = crc_start + object_count * 4 + object * 4;
        let raw = u32::from_be_bytes([
            index_bytes[position],
            index_bytes[position + 1],
            index_bytes[position + 2],
            index_bytes[position + 3],
        ]);
        assert_eq!(raw & 0x8000_0000, 0);
        offsets.push(u64::from(raw));
    }
    offsets.sort_unstable();
    let mut expected_sorted = expected_offsets.to_vec();
    expected_sorted.sort_unstable();
    assert_eq!(offsets, expected_sorted);
    let checksum_start = index_bytes.len() - 40;
    assert_eq!(
        &index_bytes[checksum_start..checksum_start + 20],
        pack_trailer
    );
    assert_eq!(index_bytes[checksum_start + 20..].len(), 20);
    Ok(())
}

fn host_git_binary() -> HostGit {
    HostGit::system()
}

fn run_git_bytes(
    current_dir: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<Vec<u8>, TestError> {
    let path = match std::env::var_os("PATH") {
        Some(value) if !value.is_empty() => value,
        _ => std::ffi::OsString::from("/usr/bin:/bin"),
    };
    let mut child = Command::new("git")
        .current_dir(current_dir)
        .args(args)
        .env_clear()
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", current_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output.stdout)
}

fn build_fsck_invalid_pack(temporary: &Path) -> Result<Vec<u8>, TestError> {
    let repository = temporary.join(format!("fsck-repository-{}", Uuid::now_v7()));
    fs::create_dir(&repository)?;
    run_git_bytes(&repository, &["init", "-q", "."], b"")?;
    let invalid_commit = b"tree 0000000000000000000000000000000000000000\nauthor A <a@b> 1000000000 +0000\ncommitter A <a@b> 1000000000 +0000\n\nmessage\n";
    let oid_output = run_git_bytes(
        &repository,
        &[
            "hash-object",
            "--literally",
            "-t",
            "commit",
            "-w",
            "--stdin",
        ],
        invalid_commit,
    )?;
    let oid = String::from_utf8(oid_output)?.trim().to_string();
    let pack_output = run_git_bytes(
        &repository,
        &["pack-objects", "--stdout", "-q"],
        format!("{oid}\n").as_bytes(),
    )?;
    Ok(pack_output)
}

fn run_wrapper_rejection(
    environment: &StagingEnvironment,
    config: &GatewayConfig,
    stager: &PackStager,
    pack_bytes: &[u8],
    expected_kind: PackRejectionKind,
) -> TestResult {
    let hook = RecordingHook::default();
    let stream = receive_pack_stream(config, pack_bytes)?;
    let admitted = admit_pack(Cursor::new(stream), config)?;
    let result = config.stage_admitted_pack(admitted, stager, &StagingCancellation::new(), &hook);
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::PackRejected(expected_kind)),
    )?;
    let events = hook.events()?;
    assert_eq!(events.len(), 1);
    assert_pack_reject_event(&events[0], config)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn limits_defaults_and_stager_validation_order() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits::default();
    assert_eq!(limits.max_pack_mb, DEFAULT_MAX_PACK_MB);
    assert_eq!(limits.max_objects, DEFAULT_MAX_OBJECTS);
    assert_eq!(limits.max_unpacked_mb, DEFAULT_MAX_UNPACKED_MB);
    assert_eq!(limits.max_object_mb, DEFAULT_MAX_OBJECT_MB);
    assert_eq!(limits.max_delta_depth, DEFAULT_MAX_DELTA_DEPTH);
    assert_eq!(limits.max_staging_mb, DEFAULT_MAX_STAGING_MB);
    assert_eq!(limits.max_pack_bytes()?, 268_435_456);
    assert_eq!(limits.max_unpacked_bytes()?, 536_870_912);
    assert_eq!(limits.max_object_bytes()?, 67_108_864);
    assert_eq!(limits.max_staging_bytes()?, 1_073_741_824);
    assert_eq!(DEFAULT_STAGING_TIMEOUT, Duration::from_secs(120));

    let zero_limits = GatewayLimits {
        max_pack_mb: 0,
        max_objects: 0,
        max_unpacked_mb: 0,
        max_object_mb: 0,
        max_delta_depth: 0,
        max_staging_mb: 0,
    };
    assert!(zero_limits.validate().is_ok());
    assert_eq!(zero_limits.max_pack_bytes()?, 0);

    let overflow_limits = GatewayLimits {
        max_pack_mb: u64::MAX,
        ..GatewayLimits::default()
    };
    assert_eq!(
        overflow_limits.validate(),
        Err(PackStagingError::InvalidConfiguration(
            "pack limit overflow"
        ))
    );
    let missing_root = environment.temporary_path.join("missing-root");
    assert_eq!(
        PackStager::new(
            &missing_root,
            overflow_limits,
            host_git_binary(),
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::InvalidConfiguration(
            "pack limit overflow"
        ))
    );
    assert!(!missing_root.exists());
    assert_eq!(
        PackStager::new(
            &missing_root,
            GatewayLimits::default(),
            host_git_binary(),
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::InvalidConfiguration("staging root"))
    );
    assert!(!missing_root.exists());
    let file_root = environment.temporary_path.join("root-file");
    fs::write(&file_root, b"not a directory")?;
    assert_eq!(
        PackStager::new(
            &file_root,
            GatewayLimits::default(),
            host_git_binary(),
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::InvalidConfiguration("staging root"))
    );

    let shims = environment.temporary_path.join("shims");
    fs::create_dir(&shims)?;
    let modern_git = probe_output_shim(&shims, "git-modern", b"git version 2.98.0\n", 0, false)?;
    let modern_git = HostGit::from_program(modern_git);
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            modern_git.clone(),
            Duration::ZERO
        )
        .map(|_| ()),
        Err(PackStagingError::InvalidConfiguration("staging timeout"))
    );
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            modern_git.clone(),
            Duration::from_secs(u64::MAX)
        )
        .map(|_| ()),
        Err(PackStagingError::InvalidConfiguration("staging timeout"))
    );
    let missing_program = HostGit::from_program(shims.join("missing-git"));
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            missing_program,
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::HostGitUnavailable)
    );
    let malformed_git = probe_output_shim(&shims, "git-malformed", b"git version\n", 0, false)?;
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            HostGit::from_program(malformed_git),
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::HostGitUnavailable)
    );
    let old_git = probe_output_shim(&shims, "git-old", b"git version 2.43.9\n", 0, false)?;
    let old_host = HostGit::from_program(old_git);
    assert_eq!(
        old_host.probe()?,
        HostGitVersion {
            major: 2,
            minor: 43,
            patch: 9
        }
    );
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            old_host,
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::HostGitVersionTooOld {
            found: HostGitVersion {
                major: 2,
                minor: 43,
                patch: 9
            }
        })
    );
    assert_staging_root_empty(&environment.root)?;

    let stager =
        PackStager::with_default_timeout(&environment.root, GatewayLimits::default(), modern_git)?;
    assert_eq!(stager.timeout(), Duration::from_secs(120));
    assert_eq!(
        stager.host_git_version(),
        HostGitVersion {
            major: 2,
            minor: 98,
            patch: 0
        }
    );
    assert_eq!(stager.limits(), GatewayLimits::default());

    let root_target = environment.temporary_path.join("root-target");
    fs::create_dir(&root_target)?;
    let root_link = environment.temporary_path.join("root-link");
    std::os::unix::fs::symlink(&root_target, &root_link)?;
    let linked_stager = PackStager::new(
        &root_link,
        GatewayLimits::default(),
        HostGit::system(),
        Duration::from_secs(5),
    )?;
    let pack = build_pack(&[blob(b"hello")], CompressionMode::Default)?;
    let handle = linked_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert!(handle.directory().starts_with(&root_link));
    assert!(fs::canonicalize(handle.directory())?.starts_with(fs::canonicalize(&root_target)?));
    drop(handle);
    assert_staging_root_empty(&root_target)?;

    let authoring_host = HostGit::system();
    let detected = authoring_host.probe()?;
    assert!(detected.is_supported());
    assert_eq!(authoring_host.program(), Path::new("git"));
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn host_git_probe_shims_accept_and_reject_grammar_table() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let shims = environment.temporary_path.join("shims");
    fs::create_dir(&shims)?;
    let accepted: [(&str, &[u8], HostGitVersion); 10] = [
        (
            "no-newline",
            b"git version 2.44.0",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
        (
            "lf",
            b"git version 2.44.0\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
        (
            "crlf",
            b"git version 2.44.0\r\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
        (
            "patch",
            b"git version 2.44.1\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 1,
            },
        ),
        (
            "minor",
            b"git version 2.45.0\n",
            HostGitVersion {
                major: 2,
                minor: 45,
                patch: 0,
            },
        ),
        (
            "major",
            b"git version 3.0.0\n",
            HostGitVersion {
                major: 3,
                minor: 0,
                patch: 0,
            },
        ),
        (
            "darwin",
            b"git version 2.98.0-Darwin\n",
            HostGitVersion {
                major: 2,
                minor: 98,
                patch: 0,
            },
        ),
        (
            "windows",
            b"git version 2.44.0.windows.1\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
        (
            "rc",
            b"git version 2.44.0.rc0.123.gabcdef\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
        (
            "dot-one",
            b"git version 2.44.0.1\n",
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0,
            },
        ),
    ];
    for (name, output, expected) in accepted {
        let shim = probe_output_shim(&shims, name, output, 0, false)?;
        let host = HostGit::from_program(shim);
        assert_eq!(host.probe()?, expected, "accepted case {name}");
        let stager = PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            host,
            Duration::from_secs(5),
        )?;
        assert_eq!(stager.host_git_version(), expected);
    }

    let rejected_outputs: Vec<(&str, Vec<u8>)> = vec![
        ("rc1", b"git version 2.44.0rc1\n".to_vec()),
        ("foo", b"git version 2.44.0foo\n".to_vec()),
        ("dash", b"git version 2.44.0-\n".to_vec()),
        ("dot", b"git version 2.44.0.\n".to_vec()),
        ("double-dot", b"git version 2.44.0..1\n".to_vec()),
        ("two-part", b"git version 2.44\n".to_vec()),
        ("prefix-only", b"git version\n".to_vec()),
        ("missing-prefix", b"version 2.44.0\n".to_vec()),
        ("empty", Vec::new()),
        ("apple", b"git version 2.44.0 (Apple Git-154)\n".to_vec()),
        ("leading-zero-major", b"git version 02.44.0\n".to_vec()),
        ("leading-zero-patch", b"git version 2.44.00\n".to_vec()),
        ("leading-zero-minor", b"git version 2.044.0\n".to_vec()),
        ("multiple-lines", b"git version 2.44.0\n2.99.0\n".to_vec()),
        ("extra-newline", b"git version 2.44.0\n\n".to_vec()),
        ("leading-space", b" git version 2.44.0\n".to_vec()),
        ("trailing-space", b"git version 2.44.0 \n".to_vec()),
        ("lone-cr", b"git version 2.44.0\r".to_vec()),
        (
            "overflow",
            b"git version 18446744073709551616.0.0\n".to_vec(),
        ),
        (
            "overflow-large",
            b"git version 99999999999999999999.0.0\n".to_vec(),
        ),
        ("nul", b"git version 2.44.0\0\n".to_vec()),
        ("non-ascii", b"git version 2.44.0\xff\n".to_vec()),
        (
            "oversize",
            [b"git version 2.44.0-".as_slice(), &[b'a'; 300]].concat(),
        ),
    ];
    for (name, output) in rejected_outputs {
        let shim = probe_output_shim(&shims, name, &output, 0, false)?;
        let host = HostGit::from_program(shim);
        assert_eq!(
            host.probe(),
            Err(PackStagingError::HostGitUnavailable),
            "rejected case {name}"
        );
    }
    let nonzero = probe_output_shim(&shims, "nonzero", b"git version 2.44.0\n", 3, false)?;
    assert_eq!(
        HostGit::from_program(nonzero).probe(),
        Err(PackStagingError::HostGitUnavailable)
    );
    let stderr_only = probe_output_shim(&shims, "stderr-only", b"git version 2.44.0\n", 0, true)?;
    assert_eq!(
        HostGit::from_program(stderr_only).probe(),
        Err(PackStagingError::HostGitUnavailable)
    );

    let too_old = probe_output_shim(&shims, "too-old", b"git version 2.43.9\n", 0, false)?;
    let host = HostGit::from_program(too_old);
    assert_eq!(
        host.probe()?,
        HostGitVersion {
            major: 2,
            minor: 43,
            patch: 9
        }
    );
    assert_eq!(
        PackStager::new(
            &environment.root,
            GatewayLimits::default(),
            host,
            Duration::from_secs(5)
        )
        .map(|_| ()),
        Err(PackStagingError::HostGitVersionTooOld {
            found: HostGitVersion {
                major: 2,
                minor: 43,
                patch: 9
            }
        })
    );
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn host_git_probe_timeout_kills_child_within_bound() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let shims = environment.temporary_path.join("shims");
    fs::create_dir(&shims)?;
    let marker = environment.temporary_path.join("probe-pid");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$$\" > {marker}\nexec sleep 30\n",
        marker = shell_quote(&marker)?,
    );
    let shim = write_executable_script(&shims.join("sleeping-probe"), &script)?;
    let started = Instant::now();
    assert_eq!(
        HostGit::from_program(shim).probe(),
        Err(PackStagingError::HostGitUnavailable)
    );
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(8), "probe took {elapsed:?}");
    let pid = wait_for_marker(&marker)?;
    wait_process_gone(&pid)?;
    assert_staging_root_empty(&environment.root)?;

    let parent_marker = environment
        .temporary_path
        .join("probe-descendant-parent-pid");
    let child_marker = environment
        .temporary_path
        .join("probe-descendant-child-pid");
    let descendant_script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$$\" > {parent}\n\
         sleep 30 &\n\
         child=$!\n\
         printf '%s\\n' \"$child\" > {child}\n\
         wait \"$child\"\n",
        parent = shell_quote(&parent_marker)?,
        child = shell_quote(&child_marker)?,
    );
    let descendant_shim =
        write_executable_script(&shims.join("sleeping-descendant-probe"), &descendant_script)?;
    let descendant_started = Instant::now();
    assert_eq!(
        HostGit::from_program(descendant_shim).probe(),
        Err(PackStagingError::HostGitUnavailable)
    );
    let descendant_elapsed = descendant_started.elapsed();
    assert!(
        descendant_elapsed >= Duration::from_secs(4) && descendant_elapsed < Duration::from_secs(8),
        "descendant probe took {descendant_elapsed:?}"
    );
    let descendant_parent_pid = wait_for_marker(&parent_marker)?;
    let descendant_child_pid = wait_for_marker(&child_marker)?;
    wait_process_gone(&descendant_parent_pid)?;
    wait_process_gone(&descendant_child_pid)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn valid_pack_stages_handle_accounting_permissions_and_cleanup() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let pack = build_pack(
        &[blob(b"hello world"), blob(b""), blob(b"second object")],
        CompressionMode::Default,
    )?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.organization_id(), ORGANIZATION_ID_ONE);
    assert!(handle.directory().starts_with(&environment.root));
    let relative_components: Vec<String> = handle
        .directory()
        .strip_prefix(&environment.root)?
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    assert_eq!(relative_components.len(), 2);
    assert_eq!(relative_components[0], ORGANIZATION_ID_ONE);
    assert!(is_canonical_uuid_v7(&relative_components[1]));
    assert_eq!(
        handle.pack_path(),
        handle.directory().join("objects/pack/incoming.pack")
    );
    assert_eq!(
        handle.index_path(),
        handle.directory().join("objects/pack/incoming.idx")
    );
    assert!(handle.pack_path().is_file());
    assert!(handle.index_path().is_file());
    let pack_bytes = fs::read(handle.pack_path())?;
    assert_eq!(pack_bytes, pack.bytes);
    assert_eq!(handle.pack_checksum().len(), 40);
    assert!(
        handle
            .pack_checksum()
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "pack checksum is not lowercase hex"
    );
    assert_eq!(handle.pack_checksum(), hex_bytes(&pack.trailer));
    let accounting = handle.accounting();
    assert_eq!(accounting.pack_bytes, pack.bytes.len() as u64);
    assert_eq!(accounting.object_count, 3);
    assert_eq!(accounting.unpacked_bytes, 24);
    assert_eq!(accounting.largest_inflated_stream_bytes, 13);
    assert_eq!(accounting.largest_unpacked_object_bytes, 13);
    assert_eq!(accounting.max_delta_depth, 0);
    let index_bytes = fs::read(handle.index_path())?;
    assert_index_v2_matches(&index_bytes, 3, &pack.trailer, &pack.entry_offsets)?;
    let measured_staging = pack.bytes.len() as u64 + index_bytes.len() as u64;
    assert_eq!(accounting.staging_bytes, measured_staging);
    assert_eq!(
        fs::metadata(handle.directory())?.permissions().mode() & 0o777,
        0o700
    );
    let organization_directory = handle
        .directory()
        .parent()
        .ok_or_else(|| test_error("staging directory has no parent"))?;
    assert_eq!(
        fs::metadata(organization_directory)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(handle.pack_path())?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(handle.directory().join("home/.gitconfig"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(handle.directory().join("home/.gitconfig"))?.len(),
        0
    );
    assert_no_symlinks_and_single_links(handle.directory())?;
    assert!(
        !format!("{handle:?}").contains(&environment.root.to_string_lossy().to_string()),
        "handle Debug leaked staging root"
    );
    let staged_directory = handle.directory().to_path_buf();
    let staged_organization_directory = organization_directory.to_path_buf();
    drop(handle);
    assert!(!staged_directory.exists());
    assert!(!staged_organization_directory.exists());
    assert_staging_root_empty(&environment.root)?;

    let zero_blob_pack = build_pack(&[blob(b"")], CompressionMode::Default)?;
    let zero_handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &zero_blob_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(zero_handle.accounting().unpacked_bytes, 0);
    assert_eq!(zero_handle.accounting().largest_unpacked_object_bytes, 0);
    drop(zero_handle);
    let empty_pack = build_pack(&[], CompressionMode::Default)?;
    let empty_handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &empty_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(empty_handle.accounting().object_count, 0);
    assert_eq!(empty_handle.accounting().pack_bytes, 32);
    assert_eq!(empty_handle.accounting().unpacked_bytes, 0);
    assert_eq!(empty_handle.accounting().max_delta_depth, 0);
    drop(empty_handle);
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn pack_stream_handoff_accounts_raw_pack_bytes_with_shared_counter() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let pack = build_pack(
        &[
            blob(b"stream base"),
            ofs_delta(0, b"stream target"),
            reference_delta(1, b"stream final"),
        ],
        CompressionMode::Default,
    )?;
    let stream_bytes = receive_pack_stream(&config, &pack.bytes)?;
    let header_length = stream_bytes.len() - pack.bytes.len();
    let (counting_reader, counter) = SharedCountingReader::new(Cursor::new(stream_bytes.clone()));
    let admitted = admit_pack(counting_reader, &config)?;
    assert_eq!(admitted.header_bytes(), header_length);
    let after_admission = counter.load(Ordering::SeqCst);
    assert_eq!(after_admission, header_length as u64);
    let handle = stager.stage_pack_stream(
        ORGANIZATION_ID_ONE,
        admitted.into_pack_stream(),
        &StagingCancellation::new(),
    )?;
    let after_staging = counter.load(Ordering::SeqCst);
    assert_eq!(
        after_staging - after_admission,
        pack.bytes.len() as u64,
        "staging must read only raw pack bytes"
    );
    assert_eq!(handle.accounting().pack_bytes, pack.bytes.len() as u64);
    assert_eq!(handle.accounting().object_count, 3);
    assert_eq!(
        handle.accounting().unpacked_bytes,
        pack.entry_final_sizes.iter().sum::<u64>()
    );
    assert!(handle.accounting().max_delta_depth >= 1);
    let stream_accounting = *handle.accounting();
    let stream_checksum = handle.pack_checksum().to_string();
    drop(handle);
    assert_staging_root_empty(&environment.root)?;

    let bytes_handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(
        bytes_handle.accounting().pack_bytes,
        pack.bytes.len() as u64
    );
    assert_eq!(
        bytes_handle.accounting().unpacked_bytes,
        stream_accounting.unpacked_bytes
    );
    assert_eq!(
        bytes_handle.accounting().object_count,
        stream_accounting.object_count
    );
    assert_eq!(bytes_handle.pack_checksum(), stream_checksum);
    drop(bytes_handle);
    assert_staging_root_empty(&environment.root)?;

    let bad_payload = format!("{ZERO_OID} {NEW_OID} refs/heads/other\0 report-status\n");
    let mut bad_stream = pkt_frame(bad_payload.as_bytes());
    bad_stream.extend_from_slice(b"0000");
    bad_stream.extend_from_slice(&pack.bytes);
    let advertised = CapabilitySet::gateway_default();
    let rejection = admit_receive_pack(
        Cursor::new(bad_stream),
        &config.expected_refname,
        &advertised,
        &PktLineLimits::default(),
    );
    assert!(rejection.is_err());
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn max_pack_mb_boundary_counts_all_raw_bytes_and_caps_source_reads() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_pack_mb: 1,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;
    let exact_limit = MIB_BYTES;
    let exact_pack = craft_blob_pack_exact_total(exact_limit)?;
    assert_eq!(exact_pack.bytes.len() as u64, exact_limit);
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &exact_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().pack_bytes, exact_limit);
    assert_eq!(handle.accounting().object_count, 1);
    drop(handle);
    assert_staging_root_empty(&environment.root)?;

    let mut trailing = exact_pack.bytes.clone();
    trailing.push(b'x');
    expect_rejection(
        stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &trailing, &StagingCancellation::new()),
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let over_valid_pack = craft_blob_pack_exact_total(exact_limit + 1)?;
    assert_eq!(over_valid_pack.bytes.len() as u64, exact_limit + 1);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_valid_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let exact_stream = receive_pack_stream(&config, &exact_pack.bytes)?;
    let header_length = exact_stream.len() - exact_pack.bytes.len();
    let (counting_reader, counter) = SharedCountingReader::new(Cursor::new(exact_stream));
    let admitted = admit_pack(counting_reader, &config)?;
    let after_admission = counter.load(Ordering::SeqCst);
    let handle = stager.stage_pack_stream(
        ORGANIZATION_ID_ONE,
        admitted.into_pack_stream(),
        &StagingCancellation::new(),
    )?;
    let after_staging = counter.load(Ordering::SeqCst);
    assert_eq!(after_staging - after_admission, exact_limit);
    assert_eq!(handle.accounting().pack_bytes, exact_limit);
    drop(handle);

    let mut two_trailing = exact_pack.bytes.clone();
    two_trailing.extend_from_slice(b"xy");
    let over_stream = receive_pack_stream(&config, &two_trailing)?;
    let (counting_reader, counter) = SharedCountingReader::new(Cursor::new(over_stream));
    let admitted = admit_pack(counting_reader, &config)?;
    let after_admission = counter.load(Ordering::SeqCst);
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    let after_staging = counter.load(Ordering::SeqCst);
    assert_eq!(after_staging - after_admission, exact_limit + 1);
    assert!(header_length > 0);
    assert_staging_root_empty(&environment.root)?;

    let small_trailing_pack = build_pack(&[blob(b"hello")], CompressionMode::Default)?;
    let mut small_trailing = small_trailing_pack.bytes.clone();
    small_trailing.push(b't');
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &small_trailing,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let zero_limits = GatewayLimits {
        max_pack_mb: 0,
        ..GatewayLimits::default()
    };
    let zero_stager = environment.stager(zero_limits)?;
    expect_rejection(
        zero_stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &[], &StagingCancellation::new()),
        PackRejectionKind::TruncatedPack,
    )?;
    expect_rejection(
        zero_stager.stage_pack_bytes(ORGANIZATION_ID_ONE, b"P", &StagingCancellation::new()),
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    expect_rejection(
        zero_stager.stage_pack_bytes(ORGANIZATION_ID_ONE, b"XY", &StagingCancellation::new()),
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn max_objects_boundary_header_precedence_and_no_pack_file() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_objects: 1,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;
    let one_object = build_pack(&[blob(b"one")], CompressionMode::Default)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &one_object.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().object_count, 1);
    drop(handle);
    let two_objects = build_pack(&[blob(b"one"), blob(b"two")], CompressionMode::Default)?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &two_objects.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let default_stager = environment.stager(GatewayLimits::default())?;
    let truncated_body = valid_pack_header(2, DEFAULT_MAX_OBJECTS);
    expect_rejection(
        default_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &truncated_body,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    let over_count = valid_pack_header(2, DEFAULT_MAX_OBJECTS + 1);
    expect_rejection(
        default_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_count,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    let max_count = valid_pack_header(2, u32::MAX);
    expect_rejection(
        default_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &max_count,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let shims = environment.temporary_path.join("shims");
    fs::create_dir(&shims)?;
    let marker = environment.temporary_path.join("spawn-marker");
    let shim = spawning_git_shim(&shims, "spawn-recorder", &marker)?;
    let marker_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(shim),
    )?;
    expect_rejection(
        marker_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_count,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    assert!(!marker.exists(), "child spawned for over-count header");
    assert_staging_root_empty(&environment.root)?;

    let precedence_limits = GatewayLimits {
        max_staging_mb: 0,
        ..GatewayLimits::default()
    };
    let precedence_stager = environment.stager(precedence_limits)?;
    let bad_magic = pack_header_bytes(b"NOPE", 2, 0);
    expect_rejection(
        precedence_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &bad_magic,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::InvalidHeader,
    )?;
    for version in [1_u32, 4_u32] {
        let bad_version = valid_pack_header(version, 0);
        expect_rejection(
            precedence_stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &bad_version,
                &StagingCancellation::new(),
            ),
            PackRejectionKind::UnsupportedPackVersion,
        )?;
    }
    expect_rejection(
        precedence_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_count,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    let valid_empty_header = valid_pack_header(2, 0);
    expect_rejection(
        precedence_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &valid_empty_header,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
    )?;
    let combined = GatewayLimits {
        max_objects: 1,
        max_staging_mb: 0,
        ..GatewayLimits::default()
    };
    let combined_stager = environment.stager(combined)?;
    let two_count_header = valid_pack_header(2, 2);
    expect_rejection(
        combined_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &two_count_header,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    for truncated_length in [0_usize, 11_usize] {
        expect_rejection(
            precedence_stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &valid_pack_header(2, 0)[..truncated_length],
                &StagingCancellation::new(),
            ),
            PackRejectionKind::TruncatedPack,
        )?;
    }
    assert_staging_root_empty(&environment.root)?;

    let zero_objects_limits = GatewayLimits {
        max_objects: 0,
        ..GatewayLimits::default()
    };
    let zero_objects_stager = environment.stager(zero_objects_limits)?;
    let empty_pack = build_pack(&[], CompressionMode::Default)?;
    let empty_handle = zero_objects_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &empty_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(empty_handle.accounting().object_count, 0);
    drop(empty_handle);
    expect_rejection(
        zero_objects_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &one_object.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn max_object_mb_boundary_and_streaming_rejection() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_object_mb: 1,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;
    let exact_content = vec![b'a'; MIB_BYTES as usize];
    let exact_blob = build_pack(&[blob(exact_content)], CompressionMode::Default)?;
    assert!(exact_blob.bytes.len() < 100_000);
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &exact_blob.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().unpacked_bytes, MIB_BYTES);
    assert_eq!(handle.accounting().largest_unpacked_object_bytes, MIB_BYTES);
    assert_eq!(handle.accounting().largest_inflated_stream_bytes, MIB_BYTES);
    drop(handle);

    let over_content = vec![b'a'; (MIB_BYTES + 1) as usize];
    let over_blob = build_pack(&[blob(over_content)], CompressionMode::Default)?;
    assert!(over_blob.bytes.len() < 100_000);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_blob.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let mut declared_huge = valid_pack_header(2, 1);
    declared_huge.extend_from_slice(&encode_entry_header(3, MIB_BYTES + 1));
    declared_huge.push(0);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &declared_huge,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let result_over_stream = {
        let mut stream = encode_delta_varint(0);
        stream.extend_from_slice(&encode_delta_varint(MIB_BYTES + 1));
        stream
    };
    let result_over = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x11; 20]),
            target: b"ignored".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(result_over_stream.clone()),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    assert!(result_over.bytes.len() < 1_000);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &result_over.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let declared_delta = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x22; 20]),
            target: b"target".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(result_over_stream),
            declared_size_override: Some(MIB_BYTES + 1),
        })],
        CompressionMode::Default,
    )?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &declared_delta.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let combined_limits = GatewayLimits {
        max_object_mb: 1,
        max_unpacked_mb: 1,
        ..GatewayLimits::default()
    };
    let combined_stager = environment.stager(combined_limits)?;
    expect_rejection(
        combined_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &result_over.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let declared_mismatch_oversized_result_stream = vec![0x00, 0x81, 0x80, 0x40];
    let declared_mismatch_oversized_result = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: b"ignored".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(declared_mismatch_oversized_result_stream),
            declared_size_override: Some(1),
        })],
        CompressionMode::Default,
    )?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &declared_mismatch_oversized_result.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let malformed_delta_stream = vec![0x80_u8; 11];
    let malformed_delta = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x33; 20]),
            target: b"target".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(malformed_delta_stream),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &malformed_delta.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let zero_object_limits = GatewayLimits {
        max_object_mb: 0,
        ..GatewayLimits::default()
    };
    let zero_object_stager = environment.stager(zero_object_limits)?;
    let zero_blob = build_pack(&[blob(b"")], CompressionMode::Default)?;
    let zero_handle = zero_object_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &zero_blob.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(zero_handle.accounting().largest_unpacked_object_bytes, 0);
    drop(zero_handle);
    let one_byte_blob = build_pack(&[blob(b"x")], CompressionMode::Default)?;
    expect_rejection(
        zero_object_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &one_byte_blob.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn max_unpacked_mb_boundary_expansion_bomb_and_delta_accounting() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_unpacked_mb: 1,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;
    let half = (MIB_BYTES / 2) as usize;
    let exact_entries = [
        blob(vec![0_u8; half]),
        blob(vec![b'b'; (MIB_BYTES as usize) - half]),
    ];
    let exact_pack = build_pack(&exact_entries, CompressionMode::Default)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &exact_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().unpacked_bytes, MIB_BYTES);
    assert_eq!(
        handle.accounting().largest_unpacked_object_bytes,
        MIB_BYTES - half as u64
    );
    drop(handle);

    let over_entries = [
        blob(vec![0_u8; half]),
        blob(vec![b'b'; (MIB_BYTES as usize) - half + 1]),
    ];
    let over_pack = build_pack(&over_entries, CompressionMode::Default)?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let bomb_content = vec![0_u8; (MIB_BYTES + 1) as usize];
    let bomb_pack = build_pack(&[blob(bomb_content)], CompressionMode::Default)?;
    assert!(bomb_pack.bytes.len() < 20_000);
    let started = Instant::now();
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &bomb_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_staging_root_empty(&environment.root)?;

    let base_content = vec![0_u8; 600_000];
    let target_exact = vec![0_u8; (MIB_BYTES as usize) - 600_000];
    let delta_exact = build_pack(
        &[blob(base_content.clone()), reference_delta(0, target_exact)],
        CompressionMode::Default,
    )?;
    let delta_handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &delta_exact.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(delta_handle.accounting().unpacked_bytes, MIB_BYTES);
    assert_eq!(delta_handle.accounting().max_delta_depth, 1);
    assert_eq!(
        delta_handle.accounting().largest_unpacked_object_bytes,
        600_000
    );
    drop(delta_handle);

    let target_over = vec![0_u8; (MIB_BYTES as usize) - 600_000 + 1];
    let delta_over = build_pack(
        &[blob(base_content), reference_delta(0, target_over)],
        CompressionMode::Default,
    )?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &delta_over.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let bomb_limits = GatewayLimits {
        max_unpacked_mb: 1,
        max_object_mb: 1,
        ..GatewayLimits::default()
    };
    let bomb_stager = environment.stager(bomb_limits)?;
    let mut lying_delta_stream = vec![0_u8; MIB_BYTES as usize];
    lying_delta_stream[0] = 0;
    lying_delta_stream[1] = 0;
    let lying_entries = vec![
        EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: Vec::new(),
            base_size_override: Some(0),
            stream_override: Some(lying_delta_stream.clone()),
            declared_size_override: None,
        }),
        EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: Vec::new(),
            base_size_override: Some(0),
            stream_override: Some(lying_delta_stream.clone()),
            declared_size_override: None,
        }),
        EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: Vec::new(),
            base_size_override: Some(0),
            stream_override: Some(lying_delta_stream.clone()),
            declared_size_override: None,
        }),
        EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: Vec::new(),
            base_size_override: Some(0),
            stream_override: Some(lying_delta_stream),
            declared_size_override: None,
        }),
    ];
    let lying_delta_bomb = build_pack(&lying_entries, CompressionMode::Default)?;
    assert!(lying_delta_bomb.bytes.len() < 20_000);
    let bomb_started = Instant::now();
    expect_rejection(
        bomb_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &lying_delta_bomb.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    assert!(bomb_started.elapsed() < Duration::from_secs(5));
    assert_staging_root_empty(&environment.root)?;

    let large_delta_limits = GatewayLimits {
        max_unpacked_mb: 2,
        max_object_mb: 4,
        ..GatewayLimits::default()
    };
    let large_delta_stager = environment.stager(large_delta_limits)?;
    let large_delta_base = b"delta-base".to_vec();
    let large_delta_target = vec![0_u8; (2 * MIB_BYTES) as usize - large_delta_base.len()];
    let large_delta_pack = build_pack(
        &[
            blob(large_delta_base),
            reference_delta(0, large_delta_target),
        ],
        CompressionMode::Default,
    )?;
    let large_delta_handle = large_delta_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &large_delta_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(
        large_delta_handle.accounting().unpacked_bytes,
        2 * MIB_BYTES
    );
    assert!(
        large_delta_handle
            .accounting()
            .largest_inflated_stream_bytes
            > 2 * MIB_BYTES,
        "valid delta stream did not exceed final unpacked bytes"
    );
    assert_eq!(large_delta_handle.accounting().max_delta_depth, 1);
    drop(large_delta_handle);
    assert_staging_root_empty(&environment.root)?;

    let zero_unpacked_limits = GatewayLimits {
        max_unpacked_mb: 0,
        ..GatewayLimits::default()
    };
    let zero_unpacked_stager = environment.stager(zero_unpacked_limits)?;
    let zero_blob = build_pack(&[blob(b"")], CompressionMode::Default)?;
    let zero_handle = zero_unpacked_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &zero_blob.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(zero_handle.accounting().unpacked_bytes, 0);
    drop(zero_handle);
    let one_byte_blob = build_pack(&[blob(b"x")], CompressionMode::Default)?;
    expect_rejection(
        zero_unpacked_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &one_byte_blob.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn zlib_read_ahead_chunked_readers_and_offsets() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let pack = build_pack(
        &[
            blob(b"root-object"),
            ofs_delta(0, b"root-child-object"),
            reference_delta(1, b"root-grandchild-object"),
            blob(b"other-object"),
        ],
        CompressionMode::Default,
    )?;
    assert!(pack.bytes.len() < 8_192);
    let stream_bytes = receive_pack_stream(&config, &pack.bytes)?;
    let header_length = stream_bytes.len() - pack.bytes.len();

    let chunked = ChunkedReader::new(stream_bytes.clone());
    let admitted = admit_pack(chunked, &config)?;
    let chunked_handle = stager.stage_pack_stream(
        ORGANIZATION_ID_ONE,
        admitted.into_pack_stream(),
        &StagingCancellation::new(),
    )?;
    assert_eq!(
        chunked_handle.accounting().pack_bytes,
        pack.bytes.len() as u64
    );
    assert_eq!(
        chunked_handle.accounting().unpacked_bytes,
        pack.entry_final_sizes.iter().sum::<u64>()
    );
    assert_eq!(chunked_handle.accounting().max_delta_depth, 2);
    let chunked_accounting = *chunked_handle.accounting();
    let chunked_checksum = chunked_handle.pack_checksum().to_string();
    drop(chunked_handle);
    assert_staging_root_empty(&environment.root)?;

    let single_read_handle = {
        let admitted = admit_pack(Cursor::new(stream_bytes.clone()), &config)?;
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        )?
    };
    assert_eq!(*single_read_handle.accounting(), chunked_accounting);
    assert_eq!(single_read_handle.pack_checksum(), chunked_checksum);
    drop(single_read_handle);
    let bytes_handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(*bytes_handle.accounting(), chunked_accounting);
    assert_eq!(bytes_handle.pack_checksum(), chunked_checksum);
    drop(bytes_handle);
    assert_staging_root_empty(&environment.root)?;

    let mut trailing_stream = receive_pack_stream(&config, &pack.bytes)?;
    trailing_stream.push(b'z');
    let admitted = admit_pack(ChunkedReader::new(trailing_stream), &config)?;
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let mut truncated_zlib = stream_bytes.clone();
    truncated_zlib.truncate(header_length + pack.bytes.len() - 23);
    let admitted = admit_pack(ChunkedReader::new(truncated_zlib), &config)?;
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let mut truncated_trailer = stream_bytes;
    truncated_trailer.truncate(header_length + pack.bytes.len() - 5);
    let admitted = admit_pack(ChunkedReader::new(truncated_trailer), &config)?;
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

fn check_depth_timing(
    environment: &StagingEnvironment,
    limits: GatewayLimits,
    pack: &BuiltPack,
    expect_spawn: bool,
) -> TestResult {
    let case_directory = environment
        .temporary_path
        .join(format!("depth-shim-{}", Uuid::now_v7()));
    fs::create_dir(&case_directory)?;
    let marker = case_directory.join("pid-marker");
    let shim = spawning_git_shim(&case_directory, "spawn-git", &marker)?;
    let stager = environment.stager_with_host_git(
        limits,
        Duration::from_secs(10),
        HostGit::from_program(shim),
    )?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
    )?;
    if expect_spawn {
        let pid = wait_for_marker(&marker)?;
        wait_process_gone(&pid)?;
    } else {
        assert!(!marker.exists(), "child spawned for ingest depth rejection");
    }
    assert_staging_root_empty(&environment.root)?;
    Ok(())
}

#[test]
fn max_delta_depth_boundary_mixed_chains_and_timing() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_delta_depth: 2,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;

    let pure_ofs_two = build_chain_pack(2, &[DeltaKind::OfsDelta])?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pure_ofs_two.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().max_delta_depth, 2);
    drop(handle);
    let pure_ofs_three = build_chain_pack(3, &[DeltaKind::OfsDelta])?;
    check_depth_timing(&environment, limits, &pure_ofs_three, false)?;

    let pure_ref_two = build_chain_pack(2, &[DeltaKind::RefDelta])?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pure_ref_two.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().max_delta_depth, 2);
    drop(handle);
    let pure_ref_three = build_chain_pack(3, &[DeltaKind::RefDelta])?;
    check_depth_timing(&environment, limits, &pure_ref_three, true)?;

    for chain_kinds in [
        &[DeltaKind::RefDelta, DeltaKind::OfsDelta][..],
        &[DeltaKind::OfsDelta, DeltaKind::RefDelta][..],
        &[
            DeltaKind::RefDelta,
            DeltaKind::OfsDelta,
            DeltaKind::RefDelta,
        ][..],
    ] {
        let two = build_chain_pack(2, chain_kinds)?;
        let handle = stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &two.bytes,
            &StagingCancellation::new(),
        )?;
        assert_eq!(handle.accounting().max_delta_depth, 2);
        drop(handle);
        let three = build_chain_pack(3, chain_kinds)?;
        check_depth_timing(&environment, limits, &three, true)?;
    }

    let default_limits = GatewayLimits::default();
    let default_stager = environment.stager(default_limits)?;
    let default_ofs_50 = build_chain_pack(50, &[DeltaKind::OfsDelta])?;
    let handle = default_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &default_ofs_50.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().max_delta_depth, 50);
    drop(handle);
    let default_ofs_51 = build_chain_pack(51, &[DeltaKind::OfsDelta])?;
    check_depth_timing(&environment, default_limits, &default_ofs_51, false)?;
    let default_mixed_50 = build_chain_pack(50, &[DeltaKind::RefDelta, DeltaKind::OfsDelta])?;
    let handle = default_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &default_mixed_50.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().max_delta_depth, 50);
    drop(handle);
    let default_mixed_51 = build_chain_pack(51, &[DeltaKind::RefDelta, DeltaKind::OfsDelta])?;
    check_depth_timing(&environment, default_limits, &default_mixed_51, true)?;
    let default_ref_51 = build_chain_pack(51, &[DeltaKind::RefDelta])?;
    check_depth_timing(&environment, default_limits, &default_ref_51, true)?;

    let zero_depth_limits = GatewayLimits {
        max_delta_depth: 0,
        ..GatewayLimits::default()
    };
    let zero_stager = environment.stager(zero_depth_limits)?;
    let base_only = build_pack(&[blob(b"base-only")], CompressionMode::Default)?;
    let base_handle = zero_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &base_only.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(base_handle.accounting().max_delta_depth, 0);
    drop(base_handle);
    let ofs_depth_one = build_chain_pack(1, &[DeltaKind::OfsDelta])?;
    check_depth_timing(&environment, zero_depth_limits, &ofs_depth_one, false)?;
    let ref_depth_one = build_chain_pack(1, &[DeltaKind::RefDelta])?;
    check_depth_timing(&environment, zero_depth_limits, &ref_depth_one, true)?;

    let real_stager = environment.stager(GatewayLimits::default())?;
    let zero_distance = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.push(0);
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &zero_distance,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    let underflow_distance = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.extend_from_slice(&encode_ofs_distance(100));
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &underflow_distance,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    let base_pack = build_pack(&[blob(b"first-entry-content")], CompressionMode::Default)?;
    let base_entry_bytes = &base_pack.bytes[12..base_pack.bytes.len() - 20];
    let second_entry_offset = 12 + base_entry_bytes.len() as u64;
    let mid_entry_distance = second_entry_offset - 13;
    let mid_entry = {
        let mut bytes = valid_pack_header(2, 2);
        bytes.extend_from_slice(base_entry_bytes);
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.extend_from_slice(&encode_ofs_distance(mid_entry_distance));
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &mid_entry, &StagingCancellation::new()),
        PackRejectionKind::BadDelta,
    )?;
    let missing_earlier_base = {
        let mut bytes = valid_pack_header(2, 2);
        bytes.extend_from_slice(base_entry_bytes);
        let base_offset = 11_u64;
        let distance = (12 + base_entry_bytes.len() as u64) - base_offset;
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.extend_from_slice(&encode_ofs_distance(distance));
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &missing_earlier_base,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    let malformed_ofs = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.extend_from_slice(&[0x80_u8; 10]);
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &malformed_ofs,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    let truncated_ofs = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(6, 0));
        bytes.push(0x80);
        bytes
    };
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &truncated_ofs,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let missing_result_varint = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x44; 20]),
            target: b"x".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(vec![0x01]),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &missing_result_varint.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let invalid_instruction = build_pack(
        &[
            blob(b"abcd"),
            EntrySpec::Delta(DeltaSpec {
                kind: DeltaKind::RefDelta,
                base_entry: Some(0),
                base_oid: None,
                target: b"xxxx".to_vec(),
                base_size_override: None,
                stream_override: Some({
                    let mut stream = encode_delta_varint(4);
                    stream.extend_from_slice(&encode_delta_varint(4));
                    stream.push(0x00);
                    stream
                }),
                declared_size_override: None,
            }),
        ],
        CompressionMode::Default,
    )?;
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &invalid_instruction.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    let base_size_mismatch = build_pack(
        &[
            blob(b"abcd"),
            EntrySpec::Delta(DeltaSpec {
                kind: DeltaKind::RefDelta,
                base_entry: Some(0),
                base_oid: None,
                target: b"wxyz".to_vec(),
                base_size_override: None,
                stream_override: Some({
                    let mut stream = encode_delta_varint(5);
                    stream.extend_from_slice(&encode_delta_varint(4));
                    stream.push(4);
                    stream.extend_from_slice(b"wxyz");
                    stream
                }),
                declared_size_override: None,
            }),
        ],
        CompressionMode::Default,
    )?;
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &base_size_mismatch.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    let missing_reference_base = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x66; 20]),
            target: b"wxyz".to_vec(),
            base_size_override: Some(4),
            stream_override: Some(build_delta_stream(4, b"wxyz")),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &missing_reference_base.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    let target_zero = b"aaaa".to_vec();
    let target_one = b"bbbb".to_vec();
    let oid_zero = git_object_oid(3, &target_zero);
    let oid_one = git_object_oid(3, &target_one);
    let reference_cycle = build_pack(
        &[
            EntrySpec::Delta(DeltaSpec {
                kind: DeltaKind::RefDelta,
                base_entry: None,
                base_oid: Some(oid_one),
                target: target_zero.clone(),
                base_size_override: Some(4),
                stream_override: Some(build_delta_stream(4, &target_zero)),
                declared_size_override: None,
            }),
            EntrySpec::Delta(DeltaSpec {
                kind: DeltaKind::RefDelta,
                base_entry: None,
                base_oid: Some(oid_zero),
                target: target_one.clone(),
                base_size_override: Some(4),
                stream_override: Some(build_delta_stream(4, &target_one)),
                declared_size_override: None,
            }),
        ],
        CompressionMode::Default,
    )?;
    expect_rejection(
        real_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &reference_cycle.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let graph_case_directory = environment
        .temporary_path
        .join(format!("graph-shim-{}", Uuid::now_v7()));
    fs::create_dir(&graph_case_directory)?;
    let missing_reference_pack = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some([0x77; 20]),
            target: b"wxyz".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(build_delta_stream(0, b"wxyz")),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    let target_oid = git_object_oid(3, b"wxyz");
    let missing_index_bytes = build_index_bytes_for_entries(
        &[(target_oid, missing_reference_pack.entry_offsets[0])],
        &missing_reference_pack.trailer,
    )?;
    let missing_index_path = graph_case_directory.join("missing.idx");
    fs::write(&missing_index_path, &missing_index_bytes)?;
    let missing_shim = zero_exit_index_shim(
        &graph_case_directory,
        "missing-base-shim",
        &missing_index_path,
    )?;
    let missing_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(missing_shim),
    )?;
    expect_rejection(
        missing_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &missing_reference_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let cycle_oid = [0x88_u8; 20];
    let cycle_pack = build_pack(
        &[EntrySpec::Delta(DeltaSpec {
            kind: DeltaKind::RefDelta,
            base_entry: None,
            base_oid: Some(cycle_oid),
            target: b"wxyz".to_vec(),
            base_size_override: Some(0),
            stream_override: Some(build_delta_stream(0, b"wxyz")),
            declared_size_override: None,
        })],
        CompressionMode::Default,
    )?;
    let cycle_index_bytes = build_index_bytes_for_entries(
        &[(cycle_oid, cycle_pack.entry_offsets[0])],
        &cycle_pack.trailer,
    )?;
    let cycle_index_path = graph_case_directory.join("cycle.idx");
    fs::write(&cycle_index_path, &cycle_index_bytes)?;
    let cycle_shim = zero_exit_index_shim(&graph_case_directory, "cycle-shim", &cycle_index_path)?;
    let cycle_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(cycle_shim),
    )?;
    expect_rejection(
        cycle_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &cycle_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::BadDelta,
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn max_staging_mb_boundary_child_quota_and_measurement() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let limits = GatewayLimits {
        max_staging_mb: 1,
        ..GatewayLimits::default()
    };
    let stager = environment.stager(limits)?;
    let index_length_for_one_object = 1_100_u64;
    let exact_pack = craft_blob_pack_exact_total(MIB_BYTES - index_length_for_one_object)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &exact_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(handle.accounting().staging_bytes, MIB_BYTES);
    let actual_index_length = fs::metadata(handle.index_path())?.len();
    assert_eq!(actual_index_length, index_length_for_one_object);
    assert_eq!(
        handle.accounting().staging_bytes,
        exact_pack.bytes.len() as u64 + actual_index_length
    );
    drop(handle);
    assert_staging_root_empty(&environment.root)?;

    let over_pack = craft_blob_pack_exact_total(MIB_BYTES + 1 - index_length_for_one_object)?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &over_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let ingest_over = craft_blob_pack_exact_total(MIB_BYTES + 1)?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &ingest_over.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
    )?;
    assert_staging_root_empty(&environment.root)?;

    let shims = environment.temporary_path.join("staging-shims");
    fs::create_dir(&shims)?;
    let small_pack = build_pack(&[blob(b"small")], CompressionMode::Default)?;
    let payload_path = environment.temporary_path.join("quota-payload.bin");
    fs::write(&payload_path, vec![b'z'; (MIB_BYTES + 1) as usize])?;
    let quota_marker = environment.temporary_path.join("quota-pid");
    let quota_shim = quota_writing_shim(&shims, "quota-shim", &quota_marker, &payload_path)?;
    let quota_stager = environment.stager_with_host_git(
        limits,
        Duration::from_secs(10),
        HostGit::from_program(quota_shim),
    )?;
    let started = Instant::now();
    expect_rejection(
        quota_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &small_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
    )?;
    assert!(started.elapsed() < Duration::from_secs(5));
    let quota_pid = wait_for_marker(&quota_marker)?;
    wait_process_gone(&quota_pid)?;
    assert_staging_root_empty(&environment.root)?;

    let temp_shim = temp_file_index_shim(&shims, "temp-file-shim", b"temp")?;
    let temp_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(temp_shim),
    )?;
    let temp_handle = temp_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &small_pack.bytes,
        &StagingCancellation::new(),
    )?;
    let index_length = fs::metadata(temp_handle.index_path())?.len();
    assert_eq!(
        temp_handle.accounting().staging_bytes,
        small_pack.bytes.len() as u64 + index_length + 4
    );
    assert_eq!(
        fs::read(temp_handle.directory().join("tmp/extra-file"))?,
        b"temp"
    );
    drop(temp_handle);
    assert_staging_root_empty(&environment.root)?;

    let symlink_marker = environment.temporary_path.join("symlink-pid");
    let symlink_shim = symlink_writing_shim(&shims, "symlink-shim", &symlink_marker)?;
    let symlink_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(symlink_shim),
    )?;
    expect_error(
        symlink_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &small_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackStagingError::Io("measure staging directory"),
    )?;
    let symlink_pid = wait_for_marker(&symlink_marker)?;
    wait_process_gone(&symlink_pid)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn timeout_cancellation_and_child_kill_reap() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let small_pack = build_pack(&[blob(b"timeout-pack")], CompressionMode::Default)?;
    let stream_bytes = receive_pack_stream(&config, &small_pack.bytes)?;
    let header_length = stream_bytes.len() - small_pack.bytes.len();

    let pre_cancelled = StagingCancellation::new();
    pre_cancelled.cancel();
    expect_rejection(
        stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &small_pack.bytes, &pre_cancelled),
        PackRejectionKind::Aborted,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let (reader, started, release) = GatedReader::new(stream_bytes.clone(), header_length, false);
    let admitted = admit_pack(reader, &config)?;
    let cancellation = StagingCancellation::new();
    let helper_cancellation = cancellation.clone();
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            helper_cancellation.cancel();
        }
        let _ = release.send(());
    });
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &cancellation,
        ),
        PackRejectionKind::Aborted,
    )?;
    if helper.join().is_err() {
        return Err(test_error("cancel helper thread panicked"));
    }
    assert_staging_root_empty(&environment.root)?;

    let short_stager =
        environment.stager_with_timeout(GatewayLimits::default(), Duration::from_millis(40))?;
    let (reader, started, release) = GatedReader::new(stream_bytes.clone(), header_length, false);
    let admitted = admit_pack(reader, &config)?;
    let cancellation = StagingCancellation::new();
    let helper_cancellation = cancellation.clone();
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            thread::sleep(Duration::from_millis(80));
            helper_cancellation.cancel();
        }
        let _ = release.send(());
    });
    expect_rejection(
        short_stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &cancellation,
        ),
        PackRejectionKind::Aborted,
    )?;
    if helper.join().is_err() {
        return Err(test_error("cancel deadline helper thread panicked"));
    }
    assert_staging_root_empty(&environment.root)?;

    let (reader, started, release) = GatedReader::new(stream_bytes.clone(), header_length, false);
    let admitted = admit_pack(reader, &config)?;
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            thread::sleep(Duration::from_millis(80));
        }
        let _ = release.send(());
    });
    expect_rejection(
        short_stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TimedOut,
    )?;
    if helper.join().is_err() {
        return Err(test_error("timeout helper thread panicked"));
    }
    assert_staging_root_empty(&environment.root)?;

    let (reader, started, release) = GatedReader::new(stream_bytes.clone(), header_length, true);
    let admitted = admit_pack(reader, &config)?;
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            thread::sleep(Duration::from_millis(80));
        }
        let _ = release.send(());
    });
    expect_rejection(
        short_stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TimedOut,
    )?;
    if helper.join().is_err() {
        return Err(test_error("timeout error helper thread panicked"));
    }
    assert_staging_root_empty(&environment.root)?;

    let (reader, started, release) = GatedReader::new(stream_bytes.clone(), header_length, true);
    let admitted = admit_pack(reader, &config)?;
    let cancellation = StagingCancellation::new();
    let helper_cancellation = cancellation.clone();
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            helper_cancellation.cancel();
        }
        let _ = release.send(());
    });
    expect_rejection(
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &cancellation,
        ),
        PackRejectionKind::Aborted,
    )?;
    if helper.join().is_err() {
        return Err(test_error("cancel error helper thread panicked"));
    }
    assert_staging_root_empty(&environment.root)?;

    let slow_reader = SlowAfterReader {
        data: stream_bytes.clone(),
        position: 0,
        slow_at: header_length,
        chunk_size: 1,
        delay: Duration::from_millis(30),
    };
    let admitted = admit_pack(slow_reader, &config)?;
    let activity_stager =
        environment.stager_with_timeout(GatewayLimits::default(), Duration::from_millis(60))?;
    let started = Instant::now();
    expect_rejection(
        activity_stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TimedOut,
    )?;
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_staging_root_empty(&environment.root)?;

    let shims = environment.temporary_path.join("timeout-shims");
    fs::create_dir(&shims)?;
    let timeout_marker = environment.temporary_path.join("sleeping-timeout-pid");
    let timeout_shim = sleeping_index_pack_shim(&shims, "sleep-timeout", &timeout_marker)?;
    let timeout_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_millis(80),
        HostGit::from_program(timeout_shim),
    )?;
    let started = Instant::now();
    expect_rejection(
        timeout_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &small_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TimedOut,
    )?;
    assert!(started.elapsed() < Duration::from_secs(3));
    let timeout_pid = wait_for_marker(&timeout_marker)?;
    wait_process_gone(&timeout_pid)?;
    assert_staging_root_empty(&environment.root)?;

    let cancel_marker = environment.temporary_path.join("sleeping-cancel-pid");
    let cancel_shim = sleeping_index_pack_shim(&shims, "sleep-cancel", &cancel_marker)?;
    let cancel_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(cancel_shim),
    )?;
    let cancellation = StagingCancellation::new();
    let helper_cancellation = cancellation.clone();
    let helper_marker = cancel_marker.clone();
    let helper = thread::spawn(move || -> Result<(), TestError> {
        let _pid = wait_for_marker(&helper_marker)?;
        helper_cancellation.cancel();
        Ok(())
    });
    expect_rejection(
        cancel_stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &small_pack.bytes, &cancellation),
        PackRejectionKind::Aborted,
    )?;
    match helper.join() {
        Ok(result) => result?,
        Err(_) => return Err(test_error("child cancel helper thread panicked")),
    }
    let cancel_pid = wait_for_marker(&cancel_marker)?;
    wait_process_gone(&cancel_pid)?;
    assert_staging_root_empty(&environment.root)?;

    let descendant_parent_marker = environment
        .temporary_path
        .join("descendant-timeout-parent-pid");
    let descendant_child_marker = environment
        .temporary_path
        .join("descendant-timeout-child-pid");
    let descendant_shim = descendant_index_pack_shim(
        &shims,
        "sleep-descendant-timeout",
        &descendant_parent_marker,
        &descendant_child_marker,
    )?;
    let descendant_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_millis(250),
        HostGit::from_program(descendant_shim),
    )?;
    let descendant_started = Instant::now();
    expect_rejection(
        descendant_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &small_pack.bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TimedOut,
    )?;
    assert!(descendant_started.elapsed() < Duration::from_secs(3));
    let descendant_parent_pid = wait_for_marker(&descendant_parent_marker)?;
    let descendant_child_pid = wait_for_marker(&descendant_child_marker)?;
    wait_process_gone(&descendant_parent_pid)?;
    wait_process_gone(&descendant_child_pid)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn underlying_reader_io_error_maps_to_io_token_without_audit() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let pack = build_pack(&[blob(b"reader-pack")], CompressionMode::Default)?;
    let stream_bytes = receive_pack_stream(&config, &pack.bytes)?;
    let header_length = stream_bytes.len() - pack.bytes.len();

    let failing_offsets = [
        header_length,
        header_length + 5,
        header_length + 12 + 2,
        stream_bytes.len(),
    ];
    for fail_at in failing_offsets {
        let failing = FailingAtReader::new(stream_bytes.clone(), fail_at, ErrorKind::Other);
        let admitted = admit_pack(failing, &config)?;
        expect_error(
            stager.stage_pack_stream(
                ORGANIZATION_ID_ONE,
                admitted.into_pack_stream(),
                &StagingCancellation::new(),
            ),
            PackStagingError::Io("read pack stream"),
        )?;
        assert_staging_root_empty(&environment.root)?;
    }

    for (interrupts, should_succeed) in [(1_usize, true), (64, true), (65, false)] {
        let interrupting = InterruptingReader::new(stream_bytes.clone(), header_length, interrupts);
        let admitted = admit_pack(interrupting, &config)?;
        let result = stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        );
        if should_succeed {
            let handle = result?;
            drop(handle);
        } else {
            expect_error(result, PackStagingError::Io("read pack stream"))?;
        }
        assert_staging_root_empty(&environment.root)?;
    }

    let hook = RecordingHook::default();
    let failing = FailingAtReader::new(stream_bytes.clone(), header_length, ErrorKind::Other);
    let admitted = admit_pack(failing, &config)?;
    let result = config.stage_admitted_pack(admitted, &stager, &StagingCancellation::new(), &hook);
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::Io("read pack stream")),
    )?;
    assert!(hook.events()?.is_empty());
    assert_staging_root_empty(&environment.root)?;

    let (counting_reader, counter) = SharedCountingReader::new(Cursor::new(stream_bytes.clone()));
    let admitted = admit_pack(counting_reader, &config)?;
    let after_admission = counter.load(Ordering::SeqCst);
    let mut invalid_config = config.clone();
    invalid_config.expected_refname = "refs/heads/not-expected".to_string();
    let hook = RecordingHook::default();
    let result =
        invalid_config.stage_admitted_pack(admitted, &stager, &StagingCancellation::new(), &hook);
    match result {
        Err(GitError::InvalidConfig(_)) => {}
        Err(other) => return Err(test_error(format!("expected InvalidConfig, got {other:?}"))),
        Ok(_handle) => return Err(test_error("invalid config unexpectedly staged a pack")),
    }
    assert_eq!(counter.load(Ordering::SeqCst), after_admission);
    assert!(hook.events()?.is_empty());
    assert_staging_root_empty(&environment.root)?;

    let shims = environment.temporary_path.join("io-shims");
    fs::create_dir(&shims)?;
    let probe_shim = probe_output_shim(&shims, "removed-git", b"git version 2.44.0\n", 0, false)?;
    let removed_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(probe_shim.clone()),
    )?;
    fs::remove_file(&probe_shim)?;
    let admitted = admit_pack(Cursor::new(stream_bytes.clone()), &config)?;
    let hook = RecordingHook::default();
    let result = config.stage_admitted_pack(
        admitted,
        &removed_stager,
        &StagingCancellation::new(),
        &hook,
    );
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::Io("spawn index-pack")),
    )?;
    assert!(hook.events()?.is_empty());
    assert_staging_root_empty(&environment.root)?;

    let symlink_marker = environment.temporary_path.join("io-symlink-pid");
    let symlink_shim = symlink_writing_shim(&shims, "io-symlink", &symlink_marker)?;
    let symlink_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(symlink_shim),
    )?;
    let admitted = admit_pack(Cursor::new(stream_bytes.clone()), &config)?;
    let hook = RecordingHook::default();
    let result = config.stage_admitted_pack(
        admitted,
        &symlink_stager,
        &StagingCancellation::new(),
        &hook,
    );
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::Io("measure staging directory")),
    )?;
    assert!(hook.events()?.is_empty());
    let symlink_pid = wait_for_marker(&symlink_marker)?;
    wait_process_gone(&symlink_pid)?;
    assert_staging_root_empty(&environment.root)?;

    let failing_hook = FailingHook::new();
    let zero_pack_stager = environment.stager(GatewayLimits {
        max_pack_mb: 0,
        ..GatewayLimits::default()
    })?;
    let admitted = admit_pack(Cursor::new(stream_bytes.clone()), &config)?;
    let result = config.stage_admitted_pack(
        admitted,
        &zero_pack_stager,
        &StagingCancellation::new(),
        &failing_hook,
    );
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::PackRejected(
            PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
        )),
    )?;
    let attempts = failing_hook.attempts()?;
    assert_eq!(attempts.len(), 1);
    assert_pack_reject_event(&attempts[0], &config)?;
    assert_staging_root_empty(&environment.root)?;

    let valid_hook = FailingHook::new();
    let admitted = admit_pack(Cursor::new(stream_bytes.clone()), &config)?;
    let handle =
        config.stage_admitted_pack(admitted, &stager, &StagingCancellation::new(), &valid_hook)?;
    assert!(valid_hook.attempts()?.is_empty());
    drop(handle);
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn strict_validation_rejects_fsck_warning_pack_and_corrupt_trailer() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let fsck_invalid_pack = build_fsck_invalid_pack(&environment.temporary_path)?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &fsck_invalid_pack,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let control_directory = environment.temporary_path.join("plain-index-pack");
    fs::create_dir(&control_directory)?;
    fs::write(control_directory.join("incoming.pack"), &fsck_invalid_pack)?;
    let plain_output = Command::new("git")
        .current_dir(&control_directory)
        .args([
            "-c",
            "pack.writeReverseIndex=false",
            "index-pack",
            "incoming.pack",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null())
        .output()?;
    if !plain_output.status.success() {
        return Err(test_error(format!(
            "plain index-pack control failed: {}",
            String::from_utf8_lossy(&plain_output.stderr)
        )));
    }

    let valid_pack = build_pack(&[blob(b"strict-valid")], CompressionMode::Default)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &valid_pack.bytes,
        &StagingCancellation::new(),
    )?;
    drop(handle);
    let mut corrupt_trailer = valid_pack.bytes.clone();
    let last_index = corrupt_trailer
        .len()
        .checked_sub(1)
        .ok_or_else(|| test_error("pack is empty"))?;
    corrupt_trailer[last_index] ^= 0xff;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &corrupt_trailer,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let ancestor_temporary = tempfile::tempdir()?;
    let ancestor_worktree = ancestor_temporary.path().join("ancestor-worktree");
    let ancestor_root = ancestor_worktree.join("staging-root");
    fs::create_dir_all(&ancestor_root)?;
    let ancestor_git_directory = ancestor_worktree.join(".git");
    fs::create_dir_all(ancestor_git_directory.join("objects"))?;
    fs::create_dir_all(ancestor_git_directory.join("refs/heads"))?;
    fs::write(
        ancestor_git_directory.join("HEAD"),
        b"ref: refs/heads/main\n",
    )?;
    fs::write(
        ancestor_git_directory.join("config"),
        b"[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n[fsck]\n\tmissingTree = ignore\n\tbadDate = ignore\n",
    )?;
    let ancestor_stager = PackStager::new(
        &ancestor_root,
        GatewayLimits::default(),
        HostGit::system(),
        Duration::from_secs(30),
    )?;
    let ancestor_valid_pack =
        build_pack(&[blob(b"ancestor-config-valid")], CompressionMode::Default)?;
    let ancestor_handle = ancestor_stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &ancestor_valid_pack.bytes,
        &StagingCancellation::new(),
    )?;
    assert_eq!(
        ancestor_handle.pack_checksum(),
        hex_bytes(&ancestor_valid_pack.trailer)
    );
    drop(ancestor_handle);
    assert_staging_root_empty(&ancestor_root)?;
    expect_rejection(
        ancestor_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &fsck_invalid_pack,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&ancestor_root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn strict_child_arguments_environment_and_cwd_are_sanitized() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let shims = environment.temporary_path.join("capture-shims");
    fs::create_dir(&shims)?;
    let probe_environment_path = environment.temporary_path.join("probe-env.txt");
    let index_environment_path = environment.temporary_path.join("index-env.txt");
    let index_arguments_path = environment.temporary_path.join("index-args.txt");
    let index_directory_path = environment.temporary_path.join("index-cwd.txt");
    let index_stdio_path = environment.temporary_path.join("index-stdio.txt");
    let shim = capture_shim(
        &shims,
        "capture-git",
        b"git version 2.44.0\n",
        &CapturePaths {
            probe_environment: &probe_environment_path,
            index_environment: &index_environment_path,
            index_arguments: &index_arguments_path,
            index_directory: &index_directory_path,
            index_stdio: &index_stdio_path,
        },
    )?;
    let stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(10),
        HostGit::from_program(shim),
    )?;
    let pack = build_pack(&[blob(b"capture-pack")], CompressionMode::Default)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;

    let expected_path = match std::env::var("PATH") {
        Ok(value) if !value.is_empty() => value,
        _ => "/usr/bin:/bin".to_string(),
    };
    let probe_environment = parse_env_file(&probe_environment_path)?;
    let allowed_probe_keys = [
        "PATH",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_TERMINAL_PROMPT",
        "LC_ALL",
        "LANG",
    ];
    for key in probe_environment.keys() {
        if is_shell_managed_key(key) {
            continue;
        }
        if !allowed_probe_keys.contains(&key.as_str()) {
            return Err(test_error(format!(
                "unexpected probe environment key {key}"
            )));
        }
    }
    assert_eq!(
        probe_environment.get("PATH").map(String::as_str),
        Some(expected_path.as_str())
    );
    assert_eq!(
        probe_environment
            .get("GIT_CONFIG_NOSYSTEM")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        probe_environment
            .get("GIT_TERMINAL_PROMPT")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        probe_environment.get("LC_ALL").map(String::as_str),
        Some("C")
    );
    assert_eq!(probe_environment.get("LANG").map(String::as_str), Some("C"));
    assert!(!probe_environment.contains_key("HOME"));
    assert!(!probe_environment.contains_key("TMPDIR"));
    assert!(!probe_environment.contains_key("XDG_CONFIG_HOME"));

    let index_environment = parse_env_file(&index_environment_path)?;
    let allowed_index_keys = [
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_CEILING_DIRECTORIES",
        "GIT_TERMINAL_PROMPT",
        "GIT_OPTIONAL_LOCKS",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LC_ALL",
        "LANG",
    ];
    for key in index_environment.keys() {
        if is_shell_managed_key(key) {
            continue;
        }
        if !allowed_index_keys.contains(&key.as_str()) {
            return Err(test_error(format!(
                "unexpected index-pack environment key {key}"
            )));
        }
    }
    let home = handle
        .directory()
        .join("home")
        .to_string_lossy()
        .into_owned();
    let global_config = handle
        .directory()
        .join("home/.gitconfig")
        .to_string_lossy()
        .into_owned();
    let xdg_config = handle
        .directory()
        .join("home/.config")
        .to_string_lossy()
        .into_owned();
    let temporary = handle
        .directory()
        .join("tmp")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        index_environment.get("PATH").map(String::as_str),
        Some(expected_path.as_str())
    );
    assert_eq!(
        index_environment.get("HOME").map(String::as_str),
        Some(home.as_str())
    );
    assert_eq!(
        index_environment.get("XDG_CONFIG_HOME").map(String::as_str),
        Some(xdg_config.as_str())
    );
    assert_eq!(
        index_environment
            .get("GIT_CONFIG_GLOBAL")
            .map(String::as_str),
        Some(global_config.as_str())
    );
    assert_eq!(
        index_environment
            .get("GIT_CONFIG_NOSYSTEM")
            .map(String::as_str),
        Some("1")
    );
    let expected_ceiling = handle
        .directory()
        .parent()
        .ok_or_else(|| test_error("staging directory has no parent"))?;
    let captured_ceiling = index_environment
        .get("GIT_CEILING_DIRECTORIES")
        .ok_or_else(|| test_error("index-pack environment missing GIT_CEILING_DIRECTORIES"))?;
    assert_eq!(
        fs::canonicalize(captured_ceiling)?,
        fs::canonicalize(expected_ceiling)?
    );
    assert_eq!(
        index_environment
            .get("GIT_TERMINAL_PROMPT")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        index_environment
            .get("GIT_OPTIONAL_LOCKS")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        index_environment.get("TMPDIR").map(String::as_str),
        Some(temporary.as_str())
    );
    assert_eq!(
        index_environment.get("TMP").map(String::as_str),
        Some(temporary.as_str())
    );
    assert_eq!(
        index_environment.get("TEMP").map(String::as_str),
        Some(temporary.as_str())
    );
    assert_eq!(
        index_environment.get("LC_ALL").map(String::as_str),
        Some("C")
    );
    assert_eq!(index_environment.get("LANG").map(String::as_str), Some("C"));

    let arguments_text = fs::read_to_string(&index_arguments_path)?;
    let arguments: Vec<&str> = arguments_text.lines().collect();
    assert_eq!(arguments.as_slice(), &INDEX_PACK_EXPECTED_ARGUMENTS[..]);
    let captured_directory = fs::read_to_string(&index_directory_path)?;
    assert_eq!(
        fs::canonicalize(captured_directory.trim())?,
        fs::canonicalize(handle.directory())?
    );
    assert_stdio_suppressed(&index_stdio_path)?;
    drop(handle);
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

fn hostile_marker_present() -> bool {
    std::env::var_os(HOSTILE_ENV_MARKER).is_some()
}

#[test]
fn hostile_parent_environment_is_cleared_child() -> TestResult {
    if !hostile_marker_present() {
        return Ok(());
    }
    let temporary = tempfile::Builder::new().tempdir_in("/tmp")?;
    let root = temporary.path().join("staging-root");
    fs::create_dir(&root)?;
    let shims = temporary.path().join("shims");
    fs::create_dir(&shims)?;
    let probe_environment_path = temporary.path().join("probe-env.txt");
    let index_environment_path = temporary.path().join("index-env.txt");
    let index_arguments_path = temporary.path().join("index-args.txt");
    let index_directory_path = temporary.path().join("index-cwd.txt");
    let index_stdio_path = temporary.path().join("index-stdio.txt");
    let shim = capture_shim(
        &shims,
        "capture-git",
        b"git version 2.44.0\n",
        &CapturePaths {
            probe_environment: &probe_environment_path,
            index_environment: &index_environment_path,
            index_arguments: &index_arguments_path,
            index_directory: &index_directory_path,
            index_stdio: &index_stdio_path,
        },
    )?;
    let stager = PackStager::new(
        &root,
        GatewayLimits::default(),
        HostGit::from_program(shim),
        Duration::from_secs(10),
    )?;
    let pack = build_pack(&[blob(b"hostile-pack")], CompressionMode::Default)?;
    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;

    let probe_environment = parse_env_file(&probe_environment_path)?;
    let probe_forbidden = [
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CONFIG_HOME",
        "GIT_DIR",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "LFS_SKIP_SMUDGE",
        "SSH_AUTH_SOCK",
        "PACK_STAGING_SECRET_CANARY",
    ];
    for key in probe_forbidden {
        assert!(
            !probe_environment.contains_key(key),
            "probe environment leaked {key}"
        );
    }
    assert_eq!(
        probe_environment
            .get("GIT_CONFIG_NOSYSTEM")
            .map(String::as_str),
        Some("1")
    );
    for value in probe_environment.values() {
        assert!(!value.contains("hostile"), "probe leaked hostile value");
        assert!(!value.contains(SECRET_CANARY), "probe leaked secret");
    }

    let index_environment = parse_env_file(&index_environment_path)?;
    let index_forbidden = [
        "GIT_DIR",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "LFS_SKIP_SMUDGE",
        "SSH_AUTH_SOCK",
        "PACK_STAGING_SECRET_CANARY",
    ];
    for key in index_forbidden {
        assert!(
            !index_environment.contains_key(key),
            "index-pack environment leaked {key}"
        );
    }
    let home = handle
        .directory()
        .join("home")
        .to_string_lossy()
        .into_owned();
    let global_config = handle
        .directory()
        .join("home/.gitconfig")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        index_environment.get("HOME").map(String::as_str),
        Some(home.as_str())
    );
    assert_eq!(
        index_environment
            .get("GIT_CONFIG_GLOBAL")
            .map(String::as_str),
        Some(global_config.as_str())
    );
    assert_eq!(
        index_environment
            .get("GIT_CONFIG_NOSYSTEM")
            .map(String::as_str),
        Some("1")
    );
    for value in index_environment.values() {
        assert!(
            !value.contains("hostile"),
            "index-pack leaked hostile value"
        );
        assert!(!value.contains(SECRET_CANARY), "index-pack leaked secret");
    }
    assert_stdio_suppressed(&index_stdio_path)?;
    drop(handle);
    assert_staging_root_empty(&root)?;

    let fsck_invalid_pack = build_fsck_invalid_pack(temporary.path())?;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &fsck_invalid_pack,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&root)?;
    if let Some(marker_file) = std::env::var_os(HOSTILE_ENV_MARKER_FILE) {
        fs::write(marker_file, b"passed")?;
    }
    Ok(())
}

#[test]
fn hostile_parent_environment_does_not_disable_strict_validation() -> TestResult {
    let executable = std::env::current_exe()?;
    let marker_directory = tempfile::tempdir()?;
    let marker_path = marker_directory.path().join("child-result-marker");
    let output = Command::new(executable)
        .args([
            "--exact",
            "hostile_parent_environment_is_cleared_child",
            "--nocapture",
        ])
        .env(HOSTILE_ENV_MARKER, "1")
        .env(HOSTILE_ENV_MARKER_FILE, &marker_path)
        .env("HOME", "/hostile/home")
        .env("GIT_DIR", "/hostile/git-dir")
        .env("GIT_CONFIG_GLOBAL", "/hostile/gitconfig")
        .env("GIT_CONFIG_NOSYSTEM", "0")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "fsck.missingTree")
        .env("GIT_CONFIG_VALUE_0", "ignore")
        .env("LFS_SKIP_SMUDGE", "1")
        .env("SSH_AUTH_SOCK", "/hostile/ssh.sock")
        .env("TMPDIR", "/hostile/tmp")
        .env("XDG_CONFIG_HOME", "/hostile/xdg")
        .env("PACK_STAGING_SECRET_CANARY", SECRET_CANARY)
        .output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "hostile child failed with status {}: stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let child_stdout = String::from_utf8_lossy(&output.stdout);
    if !child_stdout.contains("1 passed") {
        return Err(test_error(format!(
            "hostile child did not report one executed test: stdout={child_stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    match fs::read(&marker_path) {
        Ok(bytes) if bytes == b"passed" => {}
        other => {
            return Err(test_error(format!(
                "hostile child result marker missing or invalid: {other:?}"
            )));
        }
    }
    Ok(())
}

#[test]
fn cleanup_panic_and_crash_sweep() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let pack = build_pack(&[blob(b"cleanup-pack")], CompressionMode::Default)?;
    let stream_bytes = receive_pack_stream(&config, &pack.bytes)?;
    let header_length = stream_bytes.len() - pack.bytes.len();

    let panic_reader = PanicAfterReader {
        data: stream_bytes,
        position: 0,
        panic_at: header_length + 12 + 1,
    };
    let admitted = admit_pack(panic_reader, &config)?;
    let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stager.stage_pack_stream(
            ORGANIZATION_ID_ONE,
            admitted.into_pack_stream(),
            &StagingCancellation::new(),
        )
    }));
    if panic_result.is_ok() {
        return Err(test_error("panic reader did not panic"));
    }
    assert_staging_root_empty(&environment.root)?;

    let handle = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    let staging_directory = handle.directory().to_path_buf();
    let organization_directory = staging_directory
        .parent()
        .ok_or_else(|| test_error("staging directory has no parent"))?
        .to_path_buf();
    std::mem::forget(handle);
    assert!(staging_directory.exists());
    let older_than = Duration::from_secs(60);
    let future = SystemTime::now() + older_than + Duration::from_secs(1);
    let report = stager.cleanup_stale(older_than, future)?;
    assert_eq!(
        report,
        StagingCleanupReport {
            removed_staging_directories: 1,
            removed_organization_directories: 1
        }
    );
    assert!(!staging_directory.exists());
    assert!(!organization_directory.exists());
    assert_staging_root_empty(&environment.root)?;

    let boundary_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000010");
    let boundary_staging = boundary_organization.join("0190a000-0000-7000-8000-000000000020");
    fs::create_dir_all(&boundary_staging)?;
    let modified = fs::metadata(&boundary_staging)?.modified()?;
    let before_modified = stager.cleanup_stale(older_than, modified - Duration::from_secs(1))?;
    assert_eq!(before_modified, StagingCleanupReport::default());
    assert!(boundary_staging.exists());
    let just_below =
        stager.cleanup_stale(older_than, modified + older_than - Duration::from_secs(1))?;
    assert_eq!(just_below, StagingCleanupReport::default());
    assert!(boundary_staging.exists());
    let zero_age = stager.cleanup_stale(older_than, modified)?;
    assert_eq!(zero_age, StagingCleanupReport::default());
    assert!(boundary_staging.exists());
    let exact_age = stager.cleanup_stale(older_than, modified + older_than)?;
    assert_eq!(
        exact_age,
        StagingCleanupReport {
            removed_staging_directories: 1,
            removed_organization_directories: 1
        }
    );
    assert!(!boundary_staging.exists());
    assert!(!boundary_organization.exists());

    let young_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000011");
    let young_staging = young_organization.join("0190a000-0000-7000-8000-000000000021");
    fs::create_dir_all(&young_staging)?;
    let young_modified = fs::metadata(&young_staging)?.modified()?;
    let young_report = stager.cleanup_stale(older_than, young_modified)?;
    assert_eq!(young_report, StagingCleanupReport::default());
    assert!(young_staging.exists());
    fs::remove_dir_all(&young_organization)?;

    let non_canonical = environment.root.join("not-a-uuid");
    fs::create_dir(&non_canonical)?;
    fs::write(non_canonical.join("keep"), b"keep")?;
    let stray_file = environment.root.join("stray-file");
    fs::write(&stray_file, b"stray")?;
    let non_empty_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000012");
    let stale_inside = non_empty_organization.join("0190a000-0000-7000-8000-000000000022");
    fs::create_dir_all(&stale_inside)?;
    fs::write(non_empty_organization.join("keep.txt"), b"keep")?;
    let unknown_child_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000013");
    fs::create_dir_all(unknown_child_organization.join("unknown-child"))?;
    let symlink_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000014");
    fs::create_dir(&symlink_organization)?;
    let staged_symlink = symlink_organization.join("0190a000-0000-7000-8000-000000000023");
    std::os::unix::fs::symlink(&environment.cache, &staged_symlink)?;
    let nested_symlink_organization = environment
        .root
        .join("0190a000-0000-7000-8000-000000000015");
    let nested_symlink_staging =
        nested_symlink_organization.join("0190a000-0000-7000-8000-000000000025");
    fs::create_dir_all(&nested_symlink_staging)?;
    std::os::unix::fs::symlink(
        &environment.cache,
        nested_symlink_staging.join("cache-link"),
    )?;

    let sweep_time = SystemTime::now() + older_than + Duration::from_secs(1);
    let sweep_report = stager.cleanup_stale(older_than, sweep_time)?;
    assert_eq!(sweep_report.removed_staging_directories, 2);
    assert_eq!(sweep_report.removed_organization_directories, 1);
    assert!(!stale_inside.exists());
    assert!(!nested_symlink_staging.exists());
    assert!(!nested_symlink_organization.exists());
    assert!(non_empty_organization.join("keep.txt").exists());
    assert!(non_canonical.join("keep").exists());
    assert!(stray_file.exists());
    assert!(unknown_child_organization.join("unknown-child").exists());
    assert!(staged_symlink.symlink_metadata().is_ok());
    let repeated_report = stager.cleanup_stale(older_than, sweep_time)?;
    assert_eq!(repeated_report, StagingCleanupReport::default());
    assert!(non_canonical.join("keep").exists());
    assert!(staged_symlink.symlink_metadata().is_ok());
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn organization_isolation_no_hardlinks_and_pre_existing_symlink_rejected() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let pack = build_pack(&[blob(b"isolation-pack")], CompressionMode::Default)?;
    let invalid_ids = [
        "",
        "../escape",
        "not-a-uuid",
        "0190A000-0000-7000-8000-000000000001",
        "0190a000-0000-4000-8000-000000000001",
        "0190a000-0000-7000-0000-000000000001",
        "0190a000-0000-7000-8000-00000000000",
        "0190a000-0000-7000-8000-0000000000001",
    ];
    let cancelled = StagingCancellation::new();
    cancelled.cancel();
    for invalid_id in invalid_ids {
        expect_error(
            stager.stage_pack_bytes(invalid_id, &pack.bytes, &cancelled),
            PackStagingError::InvalidConfiguration("invalid organization_id"),
        )?;
    }
    assert_staging_root_empty(&environment.root)?;

    let handle_one = stager.stage_pack_bytes(
        ORGANIZATION_ID_ONE,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    let handle_two = stager.stage_pack_bytes(
        ORGANIZATION_ID_TWO,
        &pack.bytes,
        &StagingCancellation::new(),
    )?;
    let directory_one = handle_one.directory().to_path_buf();
    let directory_two = handle_two.directory().to_path_buf();
    assert_ne!(directory_one, directory_two);
    assert_eq!(
        directory_one
            .parent()
            .and_then(|parent| parent.file_name())
            .map(|name| name.to_string_lossy().into_owned()),
        Some(ORGANIZATION_ID_ONE.to_string())
    );
    assert_eq!(
        directory_two
            .parent()
            .and_then(|parent| parent.file_name())
            .map(|name| name.to_string_lossy().into_owned()),
        Some(ORGANIZATION_ID_TWO.to_string())
    );
    assert_no_symlinks_and_single_links(&directory_one)?;
    assert_no_symlinks_and_single_links(&directory_two)?;
    drop(handle_one);
    assert!(!directory_one.exists());
    assert!(directory_two.exists());
    drop(handle_two);
    assert!(!directory_two.exists());
    assert_staging_root_empty(&environment.root)?;

    let (joined_one, joined_two) = thread::scope(|scope| {
        let first = scope.spawn(|| {
            stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &pack.bytes,
                &StagingCancellation::new(),
            )
        });
        let second = scope.spawn(|| {
            stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &pack.bytes,
                &StagingCancellation::new(),
            )
        });
        (first.join(), second.join())
    });
    let first_handle = match joined_one {
        Ok(result) => result?,
        Err(_) => return Err(test_error("first concurrent staging thread panicked")),
    };
    let second_handle = match joined_two {
        Ok(result) => result?,
        Err(_) => return Err(test_error("second concurrent staging thread panicked")),
    };
    assert_ne!(first_handle.directory(), second_handle.directory());
    assert!(first_handle.pack_path().is_file());
    assert!(second_handle.pack_path().is_file());
    let first_directory = first_handle.directory().to_path_buf();
    let second_directory = second_handle.directory().to_path_buf();
    let shared_organization = environment.root.join(ORGANIZATION_ID_ONE);
    drop(first_handle);
    assert!(!first_directory.exists());
    assert!(second_directory.exists());
    assert!(shared_organization.exists());
    drop(second_handle);
    assert!(!second_directory.exists());
    assert!(!shared_organization.exists());
    assert_staging_root_empty(&environment.root)?;

    fs::write(&shared_organization, b"pre-existing file")?;
    expect_error(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &pack.bytes,
            &StagingCancellation::new(),
        ),
        PackStagingError::Io("staging directory"),
    )?;
    assert_eq!(fs::read(&shared_organization)?, b"pre-existing file");
    fs::remove_file(&shared_organization)?;
    std::os::unix::fs::symlink(&environment.cache, &shared_organization)?;
    expect_error(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &pack.bytes,
            &StagingCancellation::new(),
        ),
        PackStagingError::Io("staging directory"),
    )?;
    assert!(
        shared_organization
            .symlink_metadata()?
            .file_type()
            .is_symlink()
    );
    fs::remove_file(&shared_organization)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn gateway_wrapper_audit_metadata_failure_policy_and_no_event_paths() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let config = gateway_config(ORGANIZATION_ID_ONE, 0)?;
    let default_stager = environment.stager(GatewayLimits::default())?;
    let valid_pack = build_pack(&[blob(b"wrapper-valid")], CompressionMode::Default)?;

    let hook = RecordingHook::default();
    let stream = receive_pack_stream(&config, &valid_pack.bytes)?;
    let admitted = admit_pack(Cursor::new(stream), &config)?;
    let handle = config.stage_admitted_pack(
        admitted,
        &default_stager,
        &StagingCancellation::new(),
        &hook,
    )?;
    assert!(hook.events()?.is_empty());
    drop(handle);
    assert_staging_root_empty(&environment.root)?;

    let one_object_pack = build_pack(&[blob(b"one")], CompressionMode::Default)?;
    let max_pack_stager = environment.stager(GatewayLimits {
        max_pack_mb: 0,
        ..GatewayLimits::default()
    })?;
    run_wrapper_rejection(
        &environment,
        &config,
        &max_pack_stager,
        b"X",
        PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
    )?;
    let max_objects_stager = environment.stager(GatewayLimits {
        max_objects: 0,
        ..GatewayLimits::default()
    })?;
    run_wrapper_rejection(
        &environment,
        &config,
        &max_objects_stager,
        &one_object_pack.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
    )?;
    let max_unpacked_stager = environment.stager(GatewayLimits {
        max_unpacked_mb: 0,
        ..GatewayLimits::default()
    })?;
    run_wrapper_rejection(
        &environment,
        &config,
        &max_unpacked_stager,
        &one_object_pack.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
    )?;
    let max_object_stager = environment.stager(GatewayLimits {
        max_object_mb: 0,
        ..GatewayLimits::default()
    })?;
    run_wrapper_rejection(
        &environment,
        &config,
        &max_object_stager,
        &one_object_pack.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
    )?;
    let max_staging_stager = environment.stager(GatewayLimits {
        max_staging_mb: 0,
        ..GatewayLimits::default()
    })?;
    run_wrapper_rejection(
        &environment,
        &config,
        &max_staging_stager,
        &one_object_pack.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
    )?;

    let zero_depth_stager = environment.stager(GatewayLimits {
        max_delta_depth: 0,
        ..GatewayLimits::default()
    })?;
    let ofs_chain = build_chain_pack(1, &[DeltaKind::OfsDelta])?;
    run_wrapper_rejection(
        &environment,
        &config,
        &zero_depth_stager,
        &ofs_chain.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
    )?;
    let ref_chain = build_chain_pack(1, &[DeltaKind::RefDelta])?;
    run_wrapper_rejection(
        &environment,
        &config,
        &zero_depth_stager,
        &ref_chain.bytes,
        PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
    )?;

    let mut corrupt_trailer = one_object_pack.bytes.clone();
    let last_index = corrupt_trailer
        .len()
        .checked_sub(1)
        .ok_or_else(|| test_error("pack is empty"))?;
    corrupt_trailer[last_index] ^= 0xff;
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &corrupt_trailer,
        PackRejectionKind::StrictValidationFailed,
    )?;
    let mut trailing = one_object_pack.bytes.clone();
    trailing.push(b't');
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &trailing,
        PackRejectionKind::MalformedPack,
    )?;
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &one_object_pack.bytes[..5],
        PackRejectionKind::TruncatedPack,
    )?;
    let bad_magic = pack_header_bytes(b"NOPE", 2, 0);
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &bad_magic,
        PackRejectionKind::InvalidHeader,
    )?;
    let mut invalid_type = valid_pack_header(2, 1);
    invalid_type.push(0x00);
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &invalid_type,
        PackRejectionKind::InvalidObjectType,
    )?;
    let mut bad_delta = valid_pack_header(2, 1);
    bad_delta.extend_from_slice(&encode_entry_header(6, 0));
    bad_delta.push(0x00);
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &bad_delta,
        PackRejectionKind::BadDelta,
    )?;

    let unsupported_version = valid_pack_header(1, 0);
    run_wrapper_rejection(
        &environment,
        &config,
        &default_stager,
        &unsupported_version,
        PackRejectionKind::UnsupportedPackVersion,
    )?;

    let attempt_one_config = gateway_config(ORGANIZATION_ID_ONE, 1)?;
    run_wrapper_rejection(
        &environment,
        &attempt_one_config,
        &default_stager,
        &bad_magic,
        PackRejectionKind::InvalidHeader,
    )?;

    let short_stager =
        environment.stager_with_timeout(GatewayLimits::default(), Duration::from_millis(40))?;
    let stream = receive_pack_stream(&config, &valid_pack.bytes)?;
    let header_length = stream.len() - valid_pack.bytes.len();
    let (reader, started, release) = GatedReader::new(stream, header_length, false);
    let admitted = admit_pack(reader, &config)?;
    let timeout_hook = RecordingHook::default();
    let helper = thread::spawn(move || {
        if started.recv().is_ok() {
            thread::sleep(Duration::from_millis(80));
        }
        let _ = release.send(());
    });
    let result = config.stage_admitted_pack(
        admitted,
        &short_stager,
        &StagingCancellation::new(),
        &timeout_hook,
    );
    if helper.join().is_err() {
        return Err(test_error("wrapper timeout helper thread panicked"));
    }
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::PackRejected(PackRejectionKind::TimedOut)),
    )?;
    let timeout_events = timeout_hook.events()?;
    assert_eq!(timeout_events.len(), 1);
    assert_pack_reject_event(&timeout_events[0], &config)?;
    assert_staging_root_empty(&environment.root)?;

    let stream = receive_pack_stream(&config, &valid_pack.bytes)?;
    let admitted = admit_pack(Cursor::new(stream), &config)?;
    let cancellation = StagingCancellation::new();
    cancellation.cancel();
    let abort_hook = RecordingHook::default();
    let result = config.stage_admitted_pack(admitted, &default_stager, &cancellation, &abort_hook);
    expect_git_error(
        result,
        GitError::PackStaging(PackStagingError::PackRejected(PackRejectionKind::Aborted)),
    )?;
    let abort_events = abort_hook.events()?;
    assert_eq!(abort_events.len(), 1);
    assert_pack_reject_event(&abort_events[0], &config)?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}

#[test]
fn rejection_matrix_combination_and_determinism() -> TestResult {
    let environment = StagingEnvironment::new()?;
    let stager = environment.stager(GatewayLimits::default())?;
    let valid_pack = build_pack(&[blob(b"matrix")], CompressionMode::Default)?;
    let valid_bytes = valid_pack.bytes.clone();

    let empty_input: Vec<u8> = Vec::new();
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &empty_input,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    let header_only_eleven = &valid_pack_header(2, 0)[..11];
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            header_only_eleven,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    let header_only_twelve = valid_pack_header(2, 0);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &header_only_twelve,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;
    let bad_magic = pack_header_bytes(b"NOPE", 2, 0);
    expect_rejection(
        stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &bad_magic, &StagingCancellation::new()),
        PackRejectionKind::InvalidHeader,
    )?;
    expect_rejection(
        stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &bad_magic, &StagingCancellation::new()),
        PackRejectionKind::InvalidHeader,
    )?;
    for version in [0_u32, 1, 4] {
        let bad_version = valid_pack_header(version, 0);
        expect_rejection(
            stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &bad_version,
                &StagingCancellation::new(),
            ),
            PackRejectionKind::UnsupportedPackVersion,
        )?;
    }
    for first_byte in [0x00_u8, 0x50] {
        let mut invalid_type = valid_pack_header(2, 1);
        invalid_type.push(first_byte);
        expect_rejection(
            stager.stage_pack_bytes(
                ORGANIZATION_ID_ONE,
                &invalid_type,
                &StagingCancellation::new(),
            ),
            PackRejectionKind::InvalidObjectType,
        )?;
    }
    let mut malformed_entry_header = valid_pack_header(2, 1);
    malformed_entry_header
        .extend_from_slice(&[0xb0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &malformed_entry_header,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    let mut overflowing_entry_header = valid_pack_header(2, 1);
    overflowing_entry_header.push(0xb0);
    overflowing_entry_header.extend_from_slice(&[0xff; 8]);
    overflowing_entry_header.push(0x7f);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &overflowing_entry_header,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    let mut truncated_entry_header = valid_pack_header(2, 1);
    truncated_entry_header.push(0xb0);
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &truncated_entry_header,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::TruncatedPack,
    )?;

    let declared_larger = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(3, 4));
        bytes.extend_from_slice(&zlib_compress(b"hello", CompressionMode::Default)?);
        finish_with_trailer(bytes)
    };
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &declared_larger,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    let declared_smaller = {
        let mut bytes = valid_pack_header(2, 1);
        bytes.extend_from_slice(&encode_entry_header(3, 6));
        bytes.extend_from_slice(&zlib_compress(b"hello", CompressionMode::Default)?);
        finish_with_trailer(bytes)
    };
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &declared_smaller,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;

    let compressed_start = 13_usize;
    let compressed_end = valid_bytes.len() - 20;
    assert!(compressed_end > compressed_start + 5);
    let mut adler_corruption = valid_bytes.clone();
    adler_corruption[compressed_end - 1] ^= 0xff;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &adler_corruption,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    let mut data_corruption = valid_bytes.clone();
    data_corruption[compressed_start + 4] ^= 0xff;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &data_corruption,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::MalformedPack,
    )?;
    let mut trailer_corruption = valid_bytes.clone();
    let trailer_byte = valid_bytes.len() - 1;
    trailer_corruption[trailer_byte] ^= 0xff;
    expect_rejection(
        stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &trailer_corruption,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    let mut trailing = valid_bytes.clone();
    trailing.push(0x00);
    expect_rejection(
        stager.stage_pack_bytes(ORGANIZATION_ID_ONE, &trailing, &StagingCancellation::new()),
        PackRejectionKind::MalformedPack,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let shims = environment.temporary_path.join("matrix-shims");
    fs::create_dir(&shims)?;
    let missing_index_shim = failing_index_pack_shim(&shims, "zero-exit-no-index", 0)?;
    let missing_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(missing_index_shim),
    )?;
    expect_rejection(
        missing_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &valid_bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let garbage_index_path = environment.temporary_path.join("garbage.idx");
    fs::write(&garbage_index_path, b"not an index")?;
    let garbage_shim = zero_exit_index_shim(&shims, "zero-exit-garbage", &garbage_index_path)?;
    let garbage_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(garbage_shim),
    )?;
    expect_rejection(
        garbage_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &valid_bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let target_oid = git_object_oid(3, b"matrix");
    let offset_mismatch_bytes =
        build_index_bytes_for_entries(&[(target_oid, 99)], &valid_pack.trailer)?;
    let offset_mismatch_path = environment.temporary_path.join("offset-mismatch.idx");
    fs::write(&offset_mismatch_path, offset_mismatch_bytes)?;
    let offset_mismatch_shim =
        zero_exit_index_shim(&shims, "zero-exit-offset", &offset_mismatch_path)?;
    let offset_mismatch_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(offset_mismatch_shim),
    )?;
    expect_rejection(
        offset_mismatch_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &valid_bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;

    let valid_index_bytes = build_index_bytes_for_entries(
        &[(target_oid, valid_pack.entry_offsets[0])],
        &valid_pack.trailer,
    )?;
    let mut checksum_mismatch_bytes = valid_index_bytes.clone();
    let pack_checksum_field = checksum_mismatch_bytes.len() - 40;
    checksum_mismatch_bytes[pack_checksum_field] ^= 0xff;
    let checksum_mismatch_path = environment.temporary_path.join("checksum-mismatch.idx");
    fs::write(&checksum_mismatch_path, checksum_mismatch_bytes)?;
    let checksum_mismatch_shim =
        zero_exit_index_shim(&shims, "zero-exit-checksum", &checksum_mismatch_path)?;
    let checksum_mismatch_stager = environment.stager_with_host_git(
        GatewayLimits::default(),
        Duration::from_secs(5),
        HostGit::from_program(checksum_mismatch_shim),
    )?;
    expect_rejection(
        checksum_mismatch_stager.stage_pack_bytes(
            ORGANIZATION_ID_ONE,
            &valid_bytes,
            &StagingCancellation::new(),
        ),
        PackRejectionKind::StrictValidationFailed,
    )?;
    assert_staging_root_empty(&environment.root)?;
    environment.assert_cache_unchanged()?;
    Ok(())
}
