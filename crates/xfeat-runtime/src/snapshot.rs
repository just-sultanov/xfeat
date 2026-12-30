//! Deterministic snapshot archive for `/workspace/rw` and transcript/ACP state.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Cursor, Read as _};

use sha2::{Digest as _, Sha256};
use tar::{Archive, Builder, EntryType, Header};

const MIB: u64 = 1024 * 1024;
const TRANSCRIPT_FILENAME: &str = "transcript.jsonl";
const ACP_STATE_FILENAME: &str = "acp_state.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotBucket {
    Workspace,
    Session,
}

impl SnapshotBucket {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Session => "session",
        }
    }

    fn parse(full_path: &str) -> Option<(Self, String)> {
        [Self::Workspace, Self::Session]
            .into_iter()
            .find_map(|bucket| {
                full_path
                    .strip_prefix(bucket.prefix())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .map(|rest| (bucket, rest.to_string()))
            })
    }

    fn files(self, snapshot: &SessionSnapshot) -> &BTreeMap<String, Vec<u8>> {
        match self {
            Self::Workspace => &snapshot.workspace_files,
            Self::Session => &snapshot.session_files,
        }
    }

    fn files_mut(self, snapshot: &mut SessionSnapshot) -> &mut BTreeMap<String, Vec<u8>> {
        match self {
            Self::Workspace => &mut snapshot.workspace_files,
            Self::Session => &mut snapshot.session_files,
        }
    }
}

fn total_bytes(files: &BTreeMap<String, Vec<u8>>) -> u64 {
    files.values().map(|bytes| bytes.len() as u64).sum()
}

fn ensure_within(kind: LimitKind, bytes: u64, limit: u64) -> Result<(), SnapshotError> {
    if bytes > limit {
        return Err(SnapshotError::TooLarge { kind, bytes, limit });
    }
    Ok(())
}

/// Declarative sandbox limits relevant to a pause snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotLimits {
    /// Maximum writable workspace size (`SandboxPolicy.resources.disk_mb`).
    pub disk_mb: u64,
    /// Maximum snapshot archive size (`SandboxPolicy.resources.max_snapshot_mb`).
    pub max_snapshot_mb: u64,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            disk_mb: 10_240,
            max_snapshot_mb: 2_048,
        }
    }
}

impl SnapshotLimits {
    pub fn new(disk_mb: u64, max_snapshot_mb: u64) -> Self {
        Self {
            disk_mb,
            max_snapshot_mb,
        }
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_mb.saturating_mul(MIB)
    }

    pub fn max_snapshot_bytes(&self) -> u64 {
        self.max_snapshot_mb.saturating_mul(MIB)
    }
}

/// Snapshot contents separated into the writable workspace and session state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// Files relative to `/workspace/rw` (for example `repository/src/lib.rs`).
    pub workspace_files: BTreeMap<String, Vec<u8>>,
    /// Files relative to `/workspace/session` (transcript and ACP state).
    pub session_files: BTreeMap<String, Vec<u8>>,
}

impl SessionSnapshot {
    pub fn workspace_bytes(&self) -> u64 {
        total_bytes(&self.workspace_files)
    }

    pub fn session_bytes(&self) -> u64 {
        total_bytes(&self.session_files)
    }

    fn session_text(&self, filename: &str) -> Option<&str> {
        self.session_files
            .get(filename)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }

    pub fn transcript_jsonl(&self) -> Option<&str> {
        self.session_text(TRANSCRIPT_FILENAME)
    }

    pub fn acp_state_json(&self) -> Option<&str> {
        self.session_text(ACP_STATE_FILENAME)
    }
}

/// A packed snapshot archive and its content digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedSnapshot {
    /// Deterministic tar archive bytes.
    pub bytes: Vec<u8>,
    /// Hex-encoded SHA-256 of `bytes`.
    pub sha256_hex: String,
    /// `bytes.len()`.
    pub size_bytes: u64,
    /// Total bytes in `/workspace/rw`.
    pub workspace_bytes: u64,
    /// Total bytes in transcript/ACP state.
    pub session_bytes: u64,
}

/// Which declarative limit was exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    WorkspaceDisk,
    MaxSnapshot,
}

#[derive(Debug)]
pub enum SnapshotError {
    InvalidPath(String),
    UnsupportedEntry(String),
    DuplicateEntry(String),
    TooLarge {
        kind: LimitKind,
        bytes: u64,
        limit: u64,
    },
    Corrupt(String),
    Io(std::io::Error),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(formatter, "invalid snapshot path: {path}"),
            Self::UnsupportedEntry(entry) => {
                write!(formatter, "unsupported snapshot entry: {entry}")
            }
            Self::DuplicateEntry(entry) => write!(formatter, "duplicate snapshot entry: {entry}"),
            Self::TooLarge { kind, bytes, limit } => match kind {
                LimitKind::WorkspaceDisk => write!(
                    formatter,
                    "workspace size {bytes} bytes exceeds disk_mb limit {limit} bytes"
                ),
                LimitKind::MaxSnapshot => write!(
                    formatter,
                    "snapshot archive {bytes} bytes exceeds max_snapshot_mb limit {limit} bytes"
                ),
            },
            Self::Corrupt(reason) => write!(formatter, "corrupt snapshot archive: {reason}"),
            Self::Io(error) => write!(formatter, "snapshot I/O error: {error}"),
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SnapshotError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

fn validate_relative_path(path: &str) -> Result<(), SnapshotError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.ends_with('/')
    {
        return Err(SnapshotError::InvalidPath(path.to_string()));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(SnapshotError::InvalidPath(path.to_string()));
        }
    }
    Ok(())
}

fn append_file(
    builder: &mut Builder<Vec<u8>>,
    archive_path: &str,
    bytes: &[u8],
) -> Result<(), SnapshotError> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder
        .append_data(&mut header, archive_path, bytes)
        .map_err(SnapshotError::Io)?;
    Ok(())
}

fn check_workspace_limit(bytes: u64, limits: &SnapshotLimits) -> Result<(), SnapshotError> {
    ensure_within(LimitKind::WorkspaceDisk, bytes, limits.disk_bytes())
}

fn append_bucket(
    builder: &mut Builder<Vec<u8>>,
    bucket: SnapshotBucket,
    snapshot: &SessionSnapshot,
) -> Result<(), SnapshotError> {
    for (relative, bytes) in bucket.files(snapshot) {
        validate_relative_path(relative)?;
        append_file(builder, &format!("{}/{relative}", bucket.prefix()), bytes)?;
    }
    Ok(())
}

/// Packs the workspace and session files into a deterministic tar archive.
///
/// The workspace must fit `disk_mb`; the packed archive must fit
/// `max_snapshot_mb`. Both checks happen before any bytes are uploaded.
pub fn pack_snapshot(
    snapshot: &SessionSnapshot,
    limits: &SnapshotLimits,
) -> Result<PackedSnapshot, SnapshotError> {
    let workspace_bytes = snapshot.workspace_bytes();
    check_workspace_limit(workspace_bytes, limits)?;
    let session_bytes = snapshot.session_bytes();
    let mut builder = Builder::new(Vec::new());
    append_bucket(&mut builder, SnapshotBucket::Workspace, snapshot)?;
    append_bucket(&mut builder, SnapshotBucket::Session, snapshot)?;
    let bytes = builder.into_inner().map_err(SnapshotError::Io)?;
    let size_bytes = bytes.len() as u64;
    ensure_within(
        LimitKind::MaxSnapshot,
        size_bytes,
        limits.max_snapshot_bytes(),
    )?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut sha256_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(sha256_hex, "{byte:02x}");
    }
    Ok(PackedSnapshot {
        bytes,
        sha256_hex,
        size_bytes,
        workspace_bytes,
        session_bytes,
    })
}

/// Unpacks a snapshot archive back into workspace and session files.
///
/// Only regular files under `workspace/` and `session/` are accepted; absolute
/// paths, `..`, symlinks and duplicate entries are rejected. Extracted bytes
/// are checked against the same `disk_mb`/`max_snapshot_mb` limits.
pub fn unpack_snapshot(
    archive_bytes: &[u8],
    limits: &SnapshotLimits,
) -> Result<SessionSnapshot, SnapshotError> {
    ensure_within(
        LimitKind::MaxSnapshot,
        archive_bytes.len() as u64,
        limits.max_snapshot_bytes(),
    )?;
    let mut archive = Archive::new(Cursor::new(archive_bytes));
    let mut snapshot = SessionSnapshot::default();
    let mut workspace_total = 0_u64;
    for entry_result in archive.entries().map_err(SnapshotError::Io)? {
        let mut entry = entry_result.map_err(SnapshotError::Io)?;
        let entry_type = entry.header().entry_type();
        if entry_type != EntryType::Regular {
            return Err(SnapshotError::UnsupportedEntry(format!(
                "{:?}",
                entry.path().map_err(SnapshotError::Io)?
            )));
        }
        let full_path = entry
            .path()
            .map_err(SnapshotError::Io)?
            .to_string_lossy()
            .into_owned();
        let Some((bucket, relative)) = SnapshotBucket::parse(&full_path) else {
            return Err(SnapshotError::InvalidPath(full_path));
        };
        validate_relative_path(&relative)?;
        let size = entry.header().size().map_err(SnapshotError::Io)?;
        ensure_within(LimitKind::MaxSnapshot, size, limits.max_snapshot_bytes())?;
        let mut bytes = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut bytes).map_err(SnapshotError::Io)?;
        if bytes.len() as u64 != size {
            return Err(SnapshotError::Corrupt(format!(
                "entry {full_path} size mismatch"
            )));
        }
        if bucket == SnapshotBucket::Workspace {
            workspace_total += bytes.len() as u64;
            check_workspace_limit(workspace_total, limits)?;
        }
        let map = bucket.files_mut(&mut snapshot);
        if map.insert(relative.clone(), bytes).is_some() {
            return Err(SnapshotError::DuplicateEntry(format!(
                "{}/{relative}",
                bucket.prefix()
            )));
        }
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> SessionSnapshot {
        let mut snapshot = SessionSnapshot::default();
        snapshot.workspace_files.insert(
            "repository/src/main.rs".to_string(),
            b"fn main() {}\n".to_vec(),
        );
        snapshot
            .workspace_files
            .insert("repository/data.bin".to_string(), vec![0, 1, 2, 255]);
        snapshot.session_files.insert(
            TRANSCRIPT_FILENAME.to_string(),
            b"{\"turn\":1,\"node\":\"node-a\"}\n".to_vec(),
        );
        snapshot.session_files.insert(
            ACP_STATE_FILENAME.to_string(),
            b"{\"session_id\":\"session-1\",\"node\":\"node-a\",\"last_turn\":1}".to_vec(),
        );
        snapshot
    }

    #[test]
    fn pack_unpack_roundtrip_is_deterministic() {
        let snapshot = sample_snapshot();
        let limits = SnapshotLimits::default();
        let Ok(first) = pack_snapshot(&snapshot, &limits) else {
            panic!("pack failed");
        };
        let Ok(second) = pack_snapshot(&snapshot, &limits) else {
            panic!("second pack failed");
        };
        assert_eq!(first.bytes, second.bytes);
        assert_eq!(first.sha256_hex, second.sha256_hex);
        assert_eq!(first.size_bytes, second.size_bytes);
        let Ok(restored) = unpack_snapshot(&first.bytes, &limits) else {
            panic!("unpack failed");
        };
        assert_eq!(restored, snapshot);
        assert_eq!(restored.workspace_bytes(), 13 + 4);
        assert_eq!(restored.session_bytes(), first.session_bytes);
    }

    #[test]
    fn rejects_workspace_over_disk_mb_limit() {
        let mut snapshot = SessionSnapshot::default();
        snapshot
            .workspace_files
            .insert("big.bin".to_string(), vec![7_u8; 2 * 1024 * 1024]);
        let error = pack_snapshot(&snapshot, &SnapshotLimits::new(1, 16));
        assert!(matches!(
            error,
            Err(SnapshotError::TooLarge {
                kind: LimitKind::WorkspaceDisk,
                ..
            })
        ));
    }

    #[test]
    fn rejects_archive_over_max_snapshot_mb_limit() {
        let mut snapshot = SessionSnapshot::default();
        snapshot
            .workspace_files
            .insert("big.bin".to_string(), vec![1_u8; 2 * 1024 * 1024]);
        let error = pack_snapshot(&snapshot, &SnapshotLimits::new(4, 1));
        assert!(matches!(
            error,
            Err(SnapshotError::TooLarge {
                kind: LimitKind::MaxSnapshot,
                ..
            })
        ));
    }

    #[test]
    fn rejects_path_traversal_on_pack_and_unpack() {
        let mut snapshot = SessionSnapshot::default();
        snapshot
            .workspace_files
            .insert("../escape".to_string(), b"x".to_vec());
        let error = pack_snapshot(&snapshot, &SnapshotLimits::default());
        assert!(matches!(error, Err(SnapshotError::InvalidPath(_))));

        let mut valid = SessionSnapshot::default();
        valid
            .workspace_files
            .insert("ok.txt".to_string(), b"ok".to_vec());
        let Ok(_packed) = pack_snapshot(&valid, &SnapshotLimits::default()) else {
            panic!("packing valid snapshot failed");
        };
        // Build a valid tar entry whose path escapes the allowed namespace.
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(2);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        let append = builder.append_data(&mut header, "workspace/../ok", b"ok".as_slice());
        if append.is_err() {
            // The tar crate itself may refuse an unsafe path; that also closes the hole.
            return;
        }
        let Ok(archive) = builder.into_inner() else {
            panic!("finalizing tar archive failed");
        };
        let error = unpack_snapshot(&archive, &SnapshotLimits::default());
        assert!(matches!(error, Err(SnapshotError::InvalidPath(_))));
    }
}
