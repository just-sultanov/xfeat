//! Isolated per-push pack staging, streaming pack limits and strict validation.
//!
//! This module implements `XF-197` (parent `XF-27`). It stages one admitted
//! raw pack stream in a private organization-scoped temporary object store
//! below the host-operator-provided staging root:
//! `<staging_root>/<organization_id>/<staging_uuid_v7>/`. Path components are
//! canonical lowercase UUIDv7 strings; directories are created atomically with
//! Unix mode `0700` and files with `create_new` mode `0600`. No API in this
//! module accepts a mirror-cache path, creates hardlinks/reflinks/symlinks or
//! writes anywhere outside the private staging directory.
//!
//! # Limits and accounting (`ADR-0025`)
//!
//! [`GatewayLimits`] owns the six host-operator limits, all measured in MiB
//! (`MIB_BYTES = 1_048_576`, never decimal megabytes) and owned by host
//! configuration (`#199` wires the operator configuration and startup sweep;
//! guest, repository and policy snapshots cannot override them):
//!
//! - `max_pack_mb` default `256` (`268_435_456` bytes): raw compressed pack
//!   bytes consumed after `#195` pkt-line deframing, counting the 12-byte
//!   header, all entries, the 20-byte trailer and any trailing byte. The byte
//!   at one-based position `max_pack_bytes + 1` triggers
//!   [`PackLimit::MaxPackMb`]; the exact limit is accepted.
//! - `max_objects` default `100_000`: big-endian object count from the PACK
//!   header, checked before any object inflate or pack-file creation.
//! - `max_unpacked_mb` default `512` (`536_870_912` bytes): sum over every
//!   pack entry of its final reconstructed object size (base content size or
//!   delta result size), each entry counted once. Independently of that final
//!   object sum, cumulative inflated entry-stream bytes (base contents plus
//!   delta instruction streams) are bounded by the checked internal ceiling
//!   `2 * max_unpacked_bytes + max_object_bytes` (saturating at `u64::MAX`),
//!   derived only from these host limits. Valid delta instruction streams add
//!   header/opcode overhead beyond the reconstructed result size, so the
//!   factor-of-two plus one-object allowance covers valid deltas while
//!   rejecting a lying delta header that would otherwise force decompression
//!   far beyond `max_unpacked_mb`; exceeding the ceiling rejects with
//!   [`PackRejectionKind::LimitExceeded`] and [`PackLimit::MaxUnpackedMb`]
//!   before draining an over-budget entry stream.
//! - `max_object_mb` default `64` (`67_108_864` bytes): per-object limit on
//!   the declared inflated entry-stream size before inflate and on the
//!   inflated delta result-size varint as soon as it completes.
//! - `max_delta_depth` default `50`: base entry depth `0`; delta depth is
//!   `base + 1`. Depth `51` is rejected; the exact limit is accepted.
//! - `max_staging_mb` default `1024` (`1_073_741_824` bytes): total size of
//!   all regular files recursively below the private staging directory
//!   (pack, index, `home/.gitconfig`, `tmp` entries and any temporary files).
//!
//! [`PackAccounting`] records the completed staging measurements. Staging has
//! an absolute per-push timeout ([`DEFAULT_STAGING_TIMEOUT`] = 120 s), a
//! cloneable cancellation token ([`StagingCancellation`]) and RAII cleanup on
//! success handle drop, every rejection, timeout/abort and panic unwind;
//! [`PackStager::cleanup_stale`] removes stale canonical UUIDv7 directories
//! for crash recovery (`#199` invokes it at startup with an operator age
//! greater than the staging timeout).
//!
//! # Strict validation
//!
//! Every staged pack is validated by host Git `git >= 2.44.0` using literal
//! `index-pack --strict --index-version=2` with a sanitized environment and
//! fixed argument list. `--strict` is always on and is not configurable via
//! [`GatewayLimits`], environment, guest input, repository configuration or
//! policy snapshots. The strict child runs with `GIT_CEILING_DIRECTORIES` set
//! to the canonical parent of the private staging directory, so upward
//! repository discovery cannot reach an ancestor `.git` configuration
//! (repository-local `fsck.*` or `extensions.objectFormat` settings). Host Git
//! is probed at [`PackStager::new`]; a missing or malformed probe fails closed
//! with [`PackStagingError::HostGitUnavailable`] and a syntactically valid
//! version below `2.44.0` fails closed with
//! [`PackStagingError::HostGitVersionTooOld`]. No `gix` implementation is
//! used. Verification across Linux/macOS/Windows host Git builds and hosted CI
//! remains `[REQUIRES VERIFICATION]`; `#199` wires runtime startup and the
//! promotion/cache boundary belongs to `#198`/`#34`.
//!
//! Workspace MSRV is Rust `1.100.1` (`rust-version = "1.100.1"`, edition
//! `2024`); this module contains no `unsafe` code.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use flate2::{Decompress, FlushDecompress, Status};
use uuid::Uuid;

use crate::branch::is_canonical_uuid_v7;
use crate::pkt_line::PackStream;

/// Number of bytes in one mebibyte for all pack/staging limits.
pub const MIB_BYTES: u64 = 1_048_576;
/// Default `max_pack_mb` limit in MiB (`256` MiB).
pub const DEFAULT_MAX_PACK_MB: u64 = 256;
/// Default `max_objects` limit (`100_000` objects).
pub const DEFAULT_MAX_OBJECTS: u32 = 100_000;
/// Default `max_unpacked_mb` limit in MiB (`512` MiB).
pub const DEFAULT_MAX_UNPACKED_MB: u64 = 512;
/// Default `max_object_mb` limit in MiB (`64` MiB).
pub const DEFAULT_MAX_OBJECT_MB: u64 = 64;
/// Default `max_delta_depth` limit (`50`).
pub const DEFAULT_MAX_DELTA_DEPTH: u32 = 50;
/// Default `max_staging_mb` limit in MiB (`1024` MiB).
pub const DEFAULT_MAX_STAGING_MB: u64 = 1024;
/// Default absolute per-push staging timeout (`120` seconds).
pub const DEFAULT_STAGING_TIMEOUT: Duration = Duration::from_secs(120);
/// Absolute timeout for the host Git version probe (`5` seconds).
pub const HOST_GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Length of the PACK file header in bytes.
pub const PACK_HEADER_BYTES: usize = 12;
/// Length of the PACK trailer (SHA-1 checksum) in bytes.
pub const PACK_TRAILER_BYTES: usize = 20;
/// Length of the PACK index v2 header (magic + version) in bytes.
pub const PACK_INDEX_V2_HEADER_BYTES: usize = 8;
/// Length of the PACK index v2 fanout table in bytes.
pub const PACK_INDEX_V2_FANOUT_BYTES: usize = 1_024;

/// Maximum accepted stdout length of the host Git version probe in bytes.
const HOST_GIT_VERSION_MAX_BYTES: usize = 256;
/// Maximum bounded probe output read (one byte over the accepted maximum).
const MAX_PROBE_OUTPUT_BYTES: usize = 256;
/// Maximum consecutive `Interrupted` retries per logical source read.
const MAX_INTERRUPTED_RETRIES_PER_READ: usize = 64;
/// Fixed size of the persistent pack cursor read-ahead buffer in bytes.
const PACK_CURSOR_BUFFER_BYTES: usize = 8_192;
/// Maximum staging-directory UUID collision retries.
const STAGING_COLLISION_RETRIES: usize = 8;
/// Polling interval while waiting for the strict validation child.
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Polling interval while waiting for the version probe child.
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(1);
/// Fixed decompression output buffer size in bytes.
const INFLATE_OUTPUT_BUFFER_BYTES: usize = 16_384;
/// Maximum entry type/size header bytes accepted for one pack entry.
const MAX_ENTRY_HEADER_BYTES: u8 = 10;
/// Maximum Git negative-offset varint bytes accepted for one OFS delta.
const MAX_OFS_OFFSET_BYTES: u8 = 10;
/// Maximum delta instruction-stream header varint bytes accepted.
const MAX_DELTA_VARINT_BYTES: u8 = 10;
/// Fixed sanitized `git index-pack` argument list; `--strict` is literal.
const INDEX_PACK_ARGUMENTS: [&str; 20] = [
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

/// Parsed host Git version (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostGitVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl HostGitVersion {
    /// Minimum supported host Git version (`2.44.0`).
    pub const MINIMUM: Self = Self {
        major: 2,
        minor: 44,
        patch: 0,
    };

    /// Returns true when this version is greater than or equal to `2.44.0`.
    pub fn is_supported(self) -> bool {
        self >= Self::MINIMUM
    }
}

/// Host-operator limits for isolated pack staging (`ADR-0025`).
///
/// All MiB values use [`MIB_BYTES`] (`1_048_576`). Defaults are
/// `max_pack_mb = 256`, `max_objects = 100_000`, `max_unpacked_mb = 512`,
/// `max_object_mb = 64`, `max_delta_depth = 50` and `max_staging_mb = 1024`.
/// These values are host configuration (`#199` wires operator configuration);
/// no guest, repository or policy input can override them. Zero is a valid
/// operator setting with deterministic behavior per limit: `max_pack_mb = 0`
/// rejects the first consumed byte with [`PackLimit::MaxPackMb`], `max_objects
/// = 0` accepts object count `0` only, `max_object_mb = 0` accepts only size
/// `0`, `max_unpacked_mb = 0` accepts only zero final bytes, `max_delta_depth
/// = 0` accepts base depth `0` and rejects depth `1`, and `max_staging_mb = 0`
/// rejects the 12-byte header write with [`PackLimit::MaxStagingMb`] before
/// pack-file creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayLimits {
    pub max_pack_mb: u64,
    pub max_objects: u32,
    pub max_unpacked_mb: u64,
    pub max_object_mb: u64,
    pub max_delta_depth: u32,
    pub max_staging_mb: u64,
}

impl Default for GatewayLimits {
    fn default() -> Self {
        Self {
            max_pack_mb: DEFAULT_MAX_PACK_MB,
            max_objects: DEFAULT_MAX_OBJECTS,
            max_unpacked_mb: DEFAULT_MAX_UNPACKED_MB,
            max_object_mb: DEFAULT_MAX_OBJECT_MB,
            max_delta_depth: DEFAULT_MAX_DELTA_DEPTH,
            max_staging_mb: DEFAULT_MAX_STAGING_MB,
        }
    }
}

impl GatewayLimits {
    /// Rejects overflow when converting MiB fields to bytes; all values
    /// including zero are otherwise valid host-operator settings.
    pub fn validate(&self) -> Result<(), PackStagingError> {
        self.max_pack_bytes()?;
        self.max_unpacked_bytes()?;
        self.max_object_bytes()?;
        self.max_staging_bytes()?;
        Ok(())
    }

    /// Converts `max_pack_mb` to bytes using [`MIB_BYTES`].
    pub fn max_pack_bytes(&self) -> Result<u64, PackStagingError> {
        self.max_pack_mb
            .checked_mul(MIB_BYTES)
            .ok_or(PackStagingError::InvalidConfiguration(
                "pack limit overflow",
            ))
    }

    /// Converts `max_unpacked_mb` to bytes using [`MIB_BYTES`].
    pub fn max_unpacked_bytes(&self) -> Result<u64, PackStagingError> {
        self.max_unpacked_mb
            .checked_mul(MIB_BYTES)
            .ok_or(PackStagingError::InvalidConfiguration(
                "pack limit overflow",
            ))
    }

    /// Converts `max_object_mb` to bytes using [`MIB_BYTES`].
    pub fn max_object_bytes(&self) -> Result<u64, PackStagingError> {
        self.max_object_mb
            .checked_mul(MIB_BYTES)
            .ok_or(PackStagingError::InvalidConfiguration(
                "pack limit overflow",
            ))
    }

    /// Converts `max_staging_mb` to bytes using [`MIB_BYTES`].
    pub fn max_staging_bytes(&self) -> Result<u64, PackStagingError> {
        self.max_staging_mb
            .checked_mul(MIB_BYTES)
            .ok_or(PackStagingError::InvalidConfiguration(
                "pack limit overflow",
            ))
    }
}

/// Exact token for each of the six pack/staging limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackLimit {
    MaxPackMb,
    MaxObjects,
    MaxUnpackedMb,
    MaxObjectMb,
    MaxDeltaDepth,
    MaxStagingMb,
}

impl PackLimit {
    /// Returns the canonical snake_case limit token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxPackMb => "max_pack_mb",
            Self::MaxObjects => "max_objects",
            Self::MaxUnpackedMb => "max_unpacked_mb",
            Self::MaxObjectMb => "max_object_mb",
            Self::MaxDeltaDepth => "max_delta_depth",
            Self::MaxStagingMb => "max_staging_mb",
        }
    }
}

/// Exact push-rejection classification for an invalid pack stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackRejectionKind {
    InvalidHeader,
    UnsupportedPackVersion,
    TruncatedPack,
    MalformedPack,
    InvalidObjectType,
    BadDelta,
    LimitExceeded(PackLimit),
    StrictValidationFailed,
    TimedOut,
    Aborted,
}

impl PackRejectionKind {
    /// Returns the canonical rejection token; a limit uses its limit token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHeader => "invalid_header",
            Self::UnsupportedPackVersion => "unsupported_pack_version",
            Self::TruncatedPack => "truncated_pack",
            Self::MalformedPack => "malformed_pack",
            Self::InvalidObjectType => "invalid_object_type",
            Self::BadDelta => "bad_delta",
            Self::LimitExceeded(limit) => limit.as_str(),
            Self::StrictValidationFailed => "strict_validation_failed",
            Self::TimedOut => "timed_out",
            Self::Aborted => "aborted",
        }
    }

    /// Returns true for every pack rejection kind (audited as `pack_rejected`).
    pub fn is_push_rejection(self) -> bool {
        true
    }
}

impl fmt::Display for PackRejectionKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Static error categories for isolated pack staging.
///
/// No variant contains host paths, pack bytes or Git stdout/stderr. Only
/// [`PackStagingError::PackRejected`] is a push rejection audited by the
/// gateway wrapper as `git_gateway.push_reject` / `pack_rejected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackStagingError {
    /// Static reason token only. Tokens: `"pack limit overflow"`,
    /// `"staging root"`, `"staging timeout"`, `"invalid organization_id"`.
    InvalidConfiguration(&'static str),
    HostGitUnavailable,
    HostGitVersionTooOld {
        found: HostGitVersion,
    },
    /// Static operation token only. Tokens: `"create staging directory"`,
    /// `"staging directory"`, `"write pack"`, `"read pack stream"`,
    /// `"spawn index-pack"`, `"wait index-pack"`, `"terminate index-pack"`,
    /// `"read pack index"`, `"measure staging directory"`,
    /// `"clean up stale staging"`.
    Io(&'static str),
    PackRejected(PackRejectionKind),
}

impl PackStagingError {
    /// True only for [`PackStagingError::PackRejected`]; these emit the
    /// best-effort deny audit event `git_gateway.push_reject` /
    /// `pack_rejected` in the gateway wrapper.
    pub fn is_push_rejection(&self) -> bool {
        matches!(self, Self::PackRejected(_))
    }

    /// Returns the rejection kind for a `PackRejected` error.
    pub fn rejection_kind(&self) -> Option<PackRejectionKind> {
        match self {
            Self::PackRejected(kind) => Some(*kind),
            _ => None,
        }
    }
}

impl fmt::Display for PackStagingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(reason) => {
                write!(formatter, "invalid pack staging configuration: {reason}")
            }
            Self::HostGitUnavailable => formatter.write_str("host git unavailable"),
            Self::HostGitVersionTooOld { found } => write!(
                formatter,
                "host git version {}.{}.{} is below 2.44.0",
                found.major, found.minor, found.patch
            ),
            Self::Io(token) => write!(formatter, "pack staging io error: {token}"),
            Self::PackRejected(kind) => write!(formatter, "pack rejected: {kind}"),
        }
    }
}

impl std::error::Error for PackStagingError {}

/// Host `git` program reference used for probe and strict validation.
#[derive(Clone, PartialEq, Eq)]
pub struct HostGit {
    program: PathBuf,
}

impl fmt::Debug for HostGit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostGit")
            .field("program", &"<redacted>")
            .finish()
    }
}

impl HostGit {
    /// Uses `git` resolved through the inherited host `PATH`.
    pub fn system() -> Self {
        Self {
            program: PathBuf::from("git"),
        }
    }

    /// Uses a host-operator or test-provided program path.
    pub fn from_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Returns the configured host Git program path (redacted in `Debug`).
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Runs `program --version` with the sanitized probe environment and the
    /// absolute 5-second [`HOST_GIT_PROBE_TIMEOUT`], parses the exact grammar
    /// `git version <major>.<minor>.<patch>[suffix][ending]` and returns
    /// `Ok(version)` for any syntactically valid version, including versions
    /// below [`HostGitVersion::MINIMUM`] ([`PackStager::new`] applies
    /// [`HostGitVersion::is_supported`]). Missing, non-zero, malformed,
    /// oversized (> 256 bytes), timed-out or I/O-failing probes return
    /// [`PackStagingError::HostGitUnavailable`].
    ///
    /// The probe child receives a cleared environment with only inherited
    /// `PATH` (or platform default), `GIT_CONFIG_NOSYSTEM=1`,
    /// `GIT_TERMINAL_PROMPT=0`, `LC_ALL=C` and `LANG=C`; no `HOME`, `TMPDIR`,
    /// `XDG_*` or inherited `GIT_*`/`LFS_*`/`SSH_*` variables survive. On
    /// Unix the probe child is started in its own process group and timeout or
    /// error termination kills the whole group (including descendants); the
    /// bounded stdout reader is joined only after its result is received and
    /// is detached on timeout so a descendant holding the pipe cannot block
    /// past [`HOST_GIT_PROBE_TIMEOUT`].
    pub fn probe(&self) -> Result<HostGitVersion, PackStagingError> {
        let mut command = Command::new(&self.program);
        command.arg("--version");
        configure_minimal_environment(&mut command);
        configure_child_process_group(&mut command);
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GIT_TERMINAL_PROMPT", "0");
        command.env("LC_ALL", "C");
        command.env("LANG", "C");
        command.stdin(Stdio::null());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::null());

        let mut child = command
            .spawn()
            .map_err(|_| PackStagingError::HostGitUnavailable)?;
        let Some(mut stdout) = child.stdout.take() else {
            kill_child_process_group(&mut child);
            let _ = child.wait();
            return Err(PackStagingError::HostGitUnavailable);
        };
        let (sender, receiver) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut output = Vec::new();
            let limit = (HOST_GIT_VERSION_MAX_BYTES + 1) as u64;
            let result = stdout
                .by_ref()
                .take(limit)
                .read_to_end(&mut output)
                .map(|_| output);
            let _ = sender.send(result);
        });

        let deadline = Instant::now() + HOST_GIT_PROBE_TIMEOUT;
        let mut reader_result: Option<io::Result<Vec<u8>>> = None;
        let mut exit_status: Option<ExitStatus> = None;
        let mut reader_handle = Some(reader);
        loop {
            if reader_result.is_none() {
                match receiver.try_recv() {
                    Ok(result) => {
                        let rejected = match &result {
                            Ok(bytes) => bytes.len() > MAX_PROBE_OUTPUT_BYTES,
                            Err(_) => true,
                        };
                        if rejected {
                            kill_child_process_group(&mut child);
                            let _ = child.wait();
                            if let Some(handle) = reader_handle.take() {
                                let _ = handle.join();
                            }
                            return Err(PackStagingError::HostGitUnavailable);
                        }
                        reader_result = Some(result);
                        if let Some(handle) = reader_handle.take() {
                            let _ = handle.join();
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        kill_child_process_group(&mut child);
                        let _ = child.wait();
                        if let Some(handle) = reader_handle.take() {
                            let _ = handle.join();
                        }
                        return Err(PackStagingError::HostGitUnavailable);
                    }
                }
            }
            if exit_status.is_none() {
                match child.try_wait() {
                    Ok(Some(status)) => exit_status = Some(status),
                    Ok(None) => {}
                    Err(_) => {
                        kill_child_process_group(&mut child);
                        let _ = child.wait();
                        drop(reader_handle.take());
                        return Err(PackStagingError::HostGitUnavailable);
                    }
                }
            }
            if reader_result.is_some() && exit_status.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                signal_child_process_group(&child);
                if exit_status.is_none() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                drop(reader_handle.take());
                return Err(PackStagingError::HostGitUnavailable);
            }
            thread::sleep(PROBE_POLL_INTERVAL);
        }

        let Some(status) = exit_status else {
            return Err(PackStagingError::HostGitUnavailable);
        };
        if !status.success() {
            return Err(PackStagingError::HostGitUnavailable);
        }
        let Some(Ok(output)) = reader_result else {
            return Err(PackStagingError::HostGitUnavailable);
        };
        parse_host_git_version(&output).ok_or(PackStagingError::HostGitUnavailable)
    }
}

/// Cloneable cancellation token shared across push tasks.
#[derive(Debug, Clone, Default)]
pub struct StagingCancellation {
    cancelled: Arc<AtomicBool>,
}

impl StagingCancellation {
    /// Creates a fresh non-cancelled token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Marks the token cancelled; clones observe the cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns true once [`StagingCancellation::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Completed staging measurements (`ADR-0025` accounting points).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackAccounting {
    /// Raw pack bytes consumed and written to the pack file: the 12-byte
    /// header, all entries and the 20-byte trailer; equals the final pack-file
    /// length. On success it equals the underlying source bytes read during
    /// staging (including through [`PackStream`]); pkt-line bytes are not
    /// counted.
    pub pack_bytes: u64,
    /// Object count from the PACK header.
    pub object_count: u32,
    /// Sum of final reconstructed object sizes (base content size or delta
    /// result size), each entry counted once.
    pub unpacked_bytes: u64,
    /// Maximum declared and verified inflated entry-stream size.
    pub largest_inflated_stream_bytes: u64,
    /// Maximum final reconstructed object size.
    pub largest_unpacked_object_bytes: u64,
    /// Post-index maximum delta depth (`0` when there are no deltas).
    pub max_delta_depth: u32,
    /// Final recursively measured regular-file bytes in the staging directory.
    pub staging_bytes: u64,
}

/// Crash-recovery cleanup report returned by [`PackStager::cleanup_stale`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StagingCleanupReport {
    pub removed_staging_directories: usize,
    pub removed_organization_directories: usize,
}

/// Isolated pack stager configured by the host operator.
pub struct PackStager {
    staging_root: PathBuf,
    limits: GatewayLimits,
    host_git: HostGit,
    timeout: Duration,
    host_git_version: HostGitVersion,
}

impl fmt::Debug for PackStager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PackStager")
            .field("limits", &self.limits)
            .field("host_git_version", &self.host_git_version)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl PackStager {
    /// Creates a stager with host Git probe fail-closed validation.
    ///
    /// Validation order: limits overflow ([`PackStagingError::
    /// InvalidConfiguration`] `"pack limit overflow"`) -> staging root exists
    /// and is a directory (host-root symlink is followed, the root is never
    /// created; failure is `InvalidConfiguration("staging root")`) -> timeout
    /// is non-zero and `Instant::now().checked_add(timeout)` succeeds
    /// (`InvalidConfiguration("staging timeout")`) -> [`HostGit::probe`]
    /// (`HostGitUnavailable`) -> version supported
    /// (`HostGitVersionTooOld { found }`).
    pub fn new(
        staging_root: impl Into<PathBuf>,
        limits: GatewayLimits,
        host_git: HostGit,
        timeout: Duration,
    ) -> Result<Self, PackStagingError> {
        limits.validate()?;
        let staging_root = staging_root.into();
        let root_metadata = fs::metadata(&staging_root)
            .map_err(|_| PackStagingError::InvalidConfiguration("staging root"))?;
        if !root_metadata.is_dir() {
            return Err(PackStagingError::InvalidConfiguration("staging root"));
        }
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(PackStagingError::InvalidConfiguration("staging timeout"));
        }
        let host_git_version = host_git.probe()?;
        if !host_git_version.is_supported() {
            return Err(PackStagingError::HostGitVersionTooOld {
                found: host_git_version,
            });
        }
        Ok(Self {
            staging_root,
            limits,
            host_git,
            timeout,
            host_git_version,
        })
    }

    /// Creates a stager with [`DEFAULT_STAGING_TIMEOUT`] (`120` seconds).
    pub fn with_default_timeout(
        staging_root: impl Into<PathBuf>,
        limits: GatewayLimits,
        host_git: HostGit,
    ) -> Result<Self, PackStagingError> {
        Self::new(staging_root, limits, host_git, DEFAULT_STAGING_TIMEOUT)
    }

    /// Returns the configured limits.
    pub fn limits(&self) -> GatewayLimits {
        self.limits
    }

    /// Returns the probed host Git version.
    pub fn host_git_version(&self) -> HostGitVersion {
        self.host_git_version
    }

    /// Returns the configured per-push staging timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Stages and strictly validates one admitted `#195` pack stream.
    ///
    /// Consumes [`PackStream`] by value without changing `pkt_line.rs`; the
    /// stream must be positioned at the first raw pack byte after the
    /// command-list flush. Raw pack bytes after deframing are counted against
    /// `max_pack_mb`; pkt-line bytes are never counted.
    pub fn stage_pack_stream<R: Read>(
        &self,
        organization_id: &str,
        pack_stream: PackStream<R>,
        cancellation: &StagingCancellation,
    ) -> Result<ValidatedPackStaging, PackStagingError> {
        self.stage_pack(organization_id, pack_stream, cancellation)
    }

    /// Stages and strictly validates accepted raw pack bytes (no pkt-line
    /// framing). This never yields reader I/O errors.
    pub fn stage_pack_bytes(
        &self,
        organization_id: &str,
        pack_bytes: &[u8],
        cancellation: &StagingCancellation,
    ) -> Result<ValidatedPackStaging, PackStagingError> {
        self.stage_pack(organization_id, pack_bytes, cancellation)
    }

    /// Crash recovery: removes canonical UUIDv7 organization/staging
    /// directories whose mtime age is `>= older_than` relative to `now`.
    ///
    /// Symlinks, non-directories, non-canonical names and young staging
    /// directories are preserved. After removing at least one stale staging
    /// directory, the organization directory is removed only when empty.
    pub fn cleanup_stale(
        &self,
        older_than: Duration,
        now: SystemTime,
    ) -> Result<StagingCleanupReport, PackStagingError> {
        let mut report = StagingCleanupReport::default();
        let organization_entries = fs::read_dir(&self.staging_root)
            .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
        for organization_entry in organization_entries {
            let organization_entry =
                organization_entry.map_err(|_| PackStagingError::Io("clean up stale staging"))?;
            let Some(organization_name) =
                organization_entry.file_name().to_str().map(str::to_owned)
            else {
                continue;
            };
            if !is_canonical_staging_component(&organization_name) {
                continue;
            }
            let organization_path = organization_entry.path();
            let organization_metadata = fs::symlink_metadata(&organization_path)
                .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
            if organization_metadata.file_type().is_symlink() || !organization_metadata.is_dir() {
                continue;
            }
            let staging_entries = fs::read_dir(&organization_path)
                .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
            let mut removed_from_organization = false;
            for staging_entry in staging_entries {
                let staging_entry =
                    staging_entry.map_err(|_| PackStagingError::Io("clean up stale staging"))?;
                let Some(staging_name) = staging_entry.file_name().to_str().map(str::to_owned)
                else {
                    continue;
                };
                if !is_canonical_staging_component(&staging_name) {
                    continue;
                }
                let staging_path = staging_entry.path();
                let staged_metadata = fs::symlink_metadata(&staging_path)
                    .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
                let staged_type = staged_metadata.file_type();
                if staged_type.is_symlink() || !staged_type.is_dir() {
                    continue;
                }
                let modified = staged_metadata
                    .modified()
                    .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
                if !staging_is_stale(now, modified, older_than) {
                    continue;
                }
                fs::remove_dir_all(&staging_path)
                    .map_err(|_| PackStagingError::Io("clean up stale staging"))?;
                report.removed_staging_directories += 1;
                removed_from_organization = true;
            }
            if removed_from_organization {
                match fs::remove_dir(&organization_path) {
                    Ok(()) => report.removed_organization_directories += 1,
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound
                            || error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                    Err(_) => return Err(PackStagingError::Io("clean up stale staging")),
                }
            }
        }
        Ok(report)
    }

    fn stage_pack<R: Read>(
        &self,
        organization_id: &str,
        source: R,
        cancellation: &StagingCancellation,
    ) -> Result<ValidatedPackStaging, PackStagingError> {
        if !is_canonical_uuid_v7(organization_id) {
            return Err(PackStagingError::InvalidConfiguration(
                "invalid organization_id",
            ));
        }
        if cancellation.is_cancelled() {
            return Err(PackStagingError::PackRejected(PackRejectionKind::Aborted));
        }
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(PackStagingError::InvalidConfiguration("staging timeout"))?;
        check_cancel_deadline(cancellation, deadline)?;

        let max_pack_bytes = self.limits.max_pack_bytes()?;
        let max_unpacked_bytes = self.limits.max_unpacked_bytes()?;
        let max_object_bytes = self.limits.max_object_bytes()?;
        let max_staging_bytes = self.limits.max_staging_bytes()?;
        let max_inflated_stream_bytes =
            max_inflated_stream_bytes(max_unpacked_bytes, max_object_bytes);

        let organization_directory = self.staging_root.join(organization_id);
        let (staging_directory, guard) =
            create_guarded_staging_directory(&organization_directory, |_attempt| {
                Uuid::now_v7().to_string()
            })?;

        let objects_directory = staging_directory.join("objects");
        let pack_directory = objects_directory.join("pack");
        let home_directory = staging_directory.join("home");
        let temporary_directory = staging_directory.join("tmp");
        for directory in [
            &objects_directory,
            &pack_directory,
            &home_directory,
            &temporary_directory,
        ] {
            create_private_directory(directory)
                .map_err(|_| PackStagingError::Io("staging directory"))?;
        }
        let empty_configuration = create_private_file(&home_directory.join(".gitconfig"))
            .map_err(|_| PackStagingError::Io("staging directory"))?;
        drop(empty_configuration);

        let mut cursor = PackCursor::new(
            source,
            max_pack_bytes,
            max_staging_bytes,
            deadline,
            cancellation,
        );
        let header = cursor.read_pack_header()?;
        if &header[0..4] != b"PACK" {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::InvalidHeader,
            ));
        }
        let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if version != 2 && version != 3 {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::UnsupportedPackVersion,
            ));
        }
        let object_count = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        if object_count > self.limits.max_objects {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
            ));
        }
        if PACK_HEADER_BYTES as u64 > max_staging_bytes {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
            ));
        }
        let pack_path = pack_directory.join("incoming.pack");
        let mut pack_file =
            open_private_new_file(&pack_path).map_err(|_| PackStagingError::Io("write pack"))?;
        pack_file
            .write_all(&header)
            .map_err(|_| PackStagingError::Io("write pack"))?;
        cursor.attach_pack_file(pack_file);

        let mut entries: Vec<EntryRecord> = Vec::new();
        let mut offset_to_index: HashMap<u64, usize> = HashMap::new();
        let mut unpacked_bytes: u64 = 0;
        let mut inflated_stream_bytes: u64 = 0;
        let mut largest_inflated_stream_bytes: u64 = 0;
        let mut largest_unpacked_object_bytes: u64 = 0;

        for _entry in 0..object_count {
            check_cancel_deadline(cancellation, deadline)?;
            let entry_offset = cursor.consumed_bytes();
            let (object_type, declared_size) = parse_entry_header(&mut cursor)?;
            if declared_size > max_object_bytes {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
                ));
            }
            let (base, depth_ingest, is_delta) = match object_type {
                1..=4 => (None, Some(0_u32), false),
                6 => {
                    let distance = parse_ofs_offset(&mut cursor)?;
                    if distance == 0 {
                        return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                    }
                    let base_offset = entry_offset
                        .checked_sub(distance)
                        .ok_or({ PackStagingError::PackRejected(PackRejectionKind::BadDelta) })?;
                    let base_index = *offset_to_index
                        .get(&base_offset)
                        .ok_or({ PackStagingError::PackRejected(PackRejectionKind::BadDelta) })?;
                    let depth = match entries[base_index].depth_ingest {
                        Some(base_depth) => {
                            let depth = base_depth.checked_add(1).ok_or({
                                PackStagingError::PackRejected(PackRejectionKind::LimitExceeded(
                                    PackLimit::MaxDeltaDepth,
                                ))
                            })?;
                            if depth > self.limits.max_delta_depth {
                                return Err(PackStagingError::PackRejected(
                                    PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
                                ));
                            }
                            Some(depth)
                        }
                        None => None,
                    };
                    (Some(EntryBase::Offset(base_offset)), depth, true)
                }
                7 => {
                    let base_oid = read_fixed_bytes::<20, R>(&mut cursor)?;
                    (Some(EntryBase::Oid(base_oid)), None, true)
                }
                _ => {
                    return Err(PackStagingError::PackRejected(
                        PackRejectionKind::InvalidObjectType,
                    ));
                }
            };
            inflated_stream_bytes = add_inflated_stream_bytes(
                inflated_stream_bytes,
                declared_size,
                max_inflated_stream_bytes,
            )?;
            if !is_delta {
                add_unpacked_bytes(unpacked_bytes, declared_size, max_unpacked_bytes)?;
            }
            let final_size = inflate_entry(
                &mut cursor,
                declared_size,
                is_delta,
                max_object_bytes,
                unpacked_bytes,
                max_unpacked_bytes,
            )?;
            unpacked_bytes = add_unpacked_bytes(unpacked_bytes, final_size, max_unpacked_bytes)?;
            largest_inflated_stream_bytes = largest_inflated_stream_bytes.max(declared_size);
            largest_unpacked_object_bytes = largest_unpacked_object_bytes.max(final_size);
            let entry_index = entries.len();
            offset_to_index.insert(entry_offset, entry_index);
            entries.push(EntryRecord {
                offset: entry_offset,
                base,
                depth_ingest,
            });
        }

        let pack_trailer = read_fixed_bytes::<PACK_TRAILER_BYTES, R>(&mut cursor)?;
        cursor.probe_trailing()?;
        cursor.finish_pack_file()?;
        let pack_bytes = cursor.consumed_bytes();
        drop(cursor);

        check_cancel_deadline(cancellation, deadline)?;
        run_strict_index_pack(
            &self.host_git,
            &staging_directory,
            &home_directory,
            &temporary_directory,
            max_staging_bytes,
            cancellation,
            deadline,
        )?;

        let index_path = pack_directory.join("incoming.idx");
        check_cancel_deadline(cancellation, deadline)?;
        let parsed_index =
            read_and_parse_index(&index_path, &pack_trailer, self.limits.max_objects)?;
        check_cancel_deadline(cancellation, deadline)?;
        let max_delta_depth =
            resolve_pack_index_graph(&entries, &parsed_index, self.limits.max_delta_depth)?;
        check_cancel_deadline(cancellation, deadline)?;
        let staging_bytes = match measure_staging_directory(&staging_directory, max_staging_bytes) {
            Ok(total) => total,
            Err(MeasurementError::OverLimit) => {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
                ));
            }
            Err(MeasurementError::Io) => {
                return Err(PackStagingError::Io("measure staging directory"));
            }
        };
        check_cancel_deadline(cancellation, deadline)?;

        let pack_checksum = hex_encode(&pack_trailer);
        let accounting = PackAccounting {
            pack_bytes,
            object_count,
            unpacked_bytes,
            largest_inflated_stream_bytes,
            largest_unpacked_object_bytes,
            max_delta_depth,
            staging_bytes,
        };
        let handle = ValidatedPackStaging {
            directory: staging_directory,
            organization_directory,
            organization_id: organization_id.to_string(),
            pack_path,
            index_path,
            pack_checksum,
            accounting,
        };
        guard.disarm();
        Ok(handle)
    }
}

/// Validated staging handle returned only after strict validation succeeds.
///
/// This is the `#198`/`#199` promotion seam: it exposes read-only paths inside
/// the private staging directory and the completed [`PackAccounting`]. Dropping
/// the handle removes the staging directory and then attempts to remove the
/// now-empty organization directory (errors ignored). `Debug` shows only the
/// organization ID and accounting, never host paths. No cache/promotion method
/// is defined or implemented in `#197`.
pub struct ValidatedPackStaging {
    directory: PathBuf,
    organization_directory: PathBuf,
    organization_id: String,
    pack_path: PathBuf,
    index_path: PathBuf,
    pack_checksum: String,
    accounting: PackAccounting,
}

impl ValidatedPackStaging {
    /// Returns the canonical organization UUIDv7 that owns this staging.
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }

    /// Returns the private staging directory path.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns the staged pack file path (`objects/pack/incoming.pack`).
    pub fn pack_path(&self) -> &Path {
        &self.pack_path
    }

    /// Returns the validated index path (`objects/pack/incoming.idx`).
    pub fn index_path(&self) -> &Path {
        &self.index_path
    }

    /// Returns the 40-character lowercase hex pack trailer checksum.
    pub fn pack_checksum(&self) -> &str {
        &self.pack_checksum
    }

    /// Returns the completed accounting measurements.
    pub fn accounting(&self) -> &PackAccounting {
        &self.accounting
    }
}

impl Drop for ValidatedPackStaging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
        let _ = fs::remove_dir(&self.organization_directory);
    }
}

impl fmt::Debug for ValidatedPackStaging {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedPackStaging")
            .field("organization_id", &self.organization_id)
            .field("accounting", &self.accounting)
            .finish()
    }
}

struct StagingGuard {
    staging_directory: Option<PathBuf>,
    organization_directory: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(organization_directory: PathBuf, staging_directory: Option<PathBuf>) -> Self {
        Self {
            staging_directory,
            organization_directory,
            armed: true,
        }
    }

    fn set_staging_directory(&mut self, staging_directory: PathBuf) {
        self.staging_directory = Some(staging_directory);
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some(staging_directory) = &self.staging_directory {
                let _ = fs::remove_dir_all(staging_directory);
            }
            let _ = fs::remove_dir(&self.organization_directory);
        }
    }
}

fn check_cancel_deadline(
    cancellation: &StagingCancellation,
    deadline: Instant,
) -> Result<(), PackStagingError> {
    if cancellation.is_cancelled() {
        return Err(PackStagingError::PackRejected(PackRejectionKind::Aborted));
    }
    if Instant::now() >= deadline {
        return Err(PackStagingError::PackRejected(PackRejectionKind::TimedOut));
    }
    Ok(())
}

fn is_canonical_staging_component(name: &str) -> bool {
    is_canonical_uuid_v7(name)
}

fn staging_is_stale(now: SystemTime, modified: SystemTime, older_than: Duration) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age >= older_than,
        Err(_) => false,
    }
}

fn add_unpacked_bytes(
    total: u64,
    final_size: u64,
    max_unpacked_bytes: u64,
) -> Result<u64, PackStagingError> {
    let next_total = total.checked_add(final_size).ok_or({
        PackStagingError::PackRejected(PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb))
    })?;
    if next_total > max_unpacked_bytes {
        return Err(PackStagingError::PackRejected(
            PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
        ));
    }
    Ok(next_total)
}

fn max_inflated_stream_bytes(max_unpacked_bytes: u64, max_object_bytes: u64) -> u64 {
    max_unpacked_bytes
        .saturating_mul(2)
        .saturating_add(max_object_bytes)
}

fn add_inflated_stream_bytes(
    total: u64,
    declared_size: u64,
    max_inflated_stream_bytes: u64,
) -> Result<u64, PackStagingError> {
    let next_total = total.checked_add(declared_size).ok_or({
        PackStagingError::PackRejected(PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb))
    })?;
    if next_total > max_inflated_stream_bytes {
        return Err(PackStagingError::PackRejected(
            PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
        ));
    }
    Ok(next_total)
}

fn create_guarded_staging_directory(
    organization_directory: &Path,
    next_candidate: impl FnMut(usize) -> String,
) -> Result<(PathBuf, StagingGuard), PackStagingError> {
    let mut guard = StagingGuard::new(organization_directory.to_path_buf(), None);
    let staging_directory = create_staging_directory_with(organization_directory, next_candidate)?;
    guard.set_staging_directory(staging_directory.clone());
    Ok((staging_directory, guard))
}

fn ensure_directory_exists(directory: &Path) -> Result<(), PackStagingError> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(PackStagingError::Io("staging directory"));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_private_directory(directory) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(directory)
                        .map_err(|_| PackStagingError::Io("staging directory"))?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(PackStagingError::Io("staging directory"));
                    }
                    Ok(())
                }
                Err(_) => Err(PackStagingError::Io("create staging directory")),
            }
        }
        Err(_) => Err(PackStagingError::Io("staging directory")),
    }
}

fn create_staging_directory_with(
    organization_directory: &Path,
    mut next_candidate: impl FnMut(usize) -> String,
) -> Result<PathBuf, PackStagingError> {
    for attempt in 0..STAGING_COLLISION_RETRIES {
        ensure_directory_exists(organization_directory)?;
        let candidate = organization_directory.join(next_candidate(attempt));
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(PackStagingError::Io("staging directory"));
                }
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(PackStagingError::Io("staging directory")),
        }
        match create_private_directory(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                        return Err(PackStagingError::Io("staging directory"));
                    }
                    _ => continue,
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return Err(PackStagingError::Io("create staging directory")),
        }
    }
    Err(PackStagingError::Io("create staging directory"))
}

#[cfg(unix)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(directory)
}

#[cfg(not(unix))]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir(directory)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    open_private_new_file(path)
}

fn open_private_new_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn configure_minimal_environment(command: &mut Command) {
    command.env_clear();
    match std::env::var_os("PATH") {
        Some(path) if !path.is_empty() => {
            command.env("PATH", path);
        }
        _ => {
            command.env("PATH", default_path());
        }
    }
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "WINDIR", "PATHEXT", "ComSpec"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
    }
}

fn configure_child_process_group(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = command;
    }
}

fn default_path() -> OsString {
    #[cfg(windows)]
    {
        OsString::from("C:\\Windows\\System32;C:\\Windows")
    }
    #[cfg(not(windows))]
    {
        OsString::from("/usr/bin:/bin")
    }
}

fn parse_decimal_component(input: &[u8]) -> Option<(u64, &[u8])> {
    let length = input
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if length == 0 {
        return None;
    }
    let digits = &input[..length];
    if length > 1 && digits[0] == b'0' {
        return None;
    }
    let text = std::str::from_utf8(digits).ok()?;
    let value = text.parse::<u64>().ok()?;
    Some((value, &input[length..]))
}

fn parse_host_git_version(output: &[u8]) -> Option<HostGitVersion> {
    if output.len() > MAX_PROBE_OUTPUT_BYTES {
        return None;
    }
    let mut bytes = output;
    if let Some(without_newline) = bytes.strip_suffix(b"\n") {
        bytes = without_newline;
        if let Some(without_carriage_return) = bytes.strip_suffix(b"\r") {
            bytes = without_carriage_return;
        }
    }
    let core = bytes.strip_prefix(b"git version ")?;
    let (major, rest) = parse_decimal_component(core)?;
    let rest = rest.strip_prefix(b".")?;
    let (minor, rest) = parse_decimal_component(rest)?;
    let rest = rest.strip_prefix(b".")?;
    let (patch, suffix) = parse_decimal_component(rest)?;
    if !suffix.is_empty() {
        if suffix[0] != b'.' && suffix[0] != b'-' {
            return None;
        }
        let body = &suffix[1..];
        if body.is_empty() {
            return None;
        }
        for segment in body.split(|byte| *byte == b'.') {
            if segment.is_empty() || !segment.iter().all(u8::is_ascii_alphanumeric) {
                return None;
            }
        }
    }
    Some(HostGitVersion {
        major,
        minor,
        patch,
    })
}

fn read_source_some<R: Read>(
    source: &mut R,
    target: &mut [u8],
    cancellation: &StagingCancellation,
    deadline: Instant,
) -> Result<usize, PackStagingError> {
    let mut interrupted_retries = 0_usize;
    loop {
        check_cancel_deadline(cancellation, deadline)?;
        match source.read(target) {
            Ok(count) => {
                check_cancel_deadline(cancellation, deadline)?;
                return Ok(count);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                check_cancel_deadline(cancellation, deadline)?;
                if interrupted_retries >= MAX_INTERRUPTED_RETRIES_PER_READ {
                    return Err(PackStagingError::Io("read pack stream"));
                }
                interrupted_retries += 1;
            }
            Err(_) => {
                check_cancel_deadline(cancellation, deadline)?;
                return Err(PackStagingError::Io("read pack stream"));
            }
        }
    }
}

struct PackCursor<R> {
    source: R,
    buffer: Vec<u8>,
    start: usize,
    end: usize,
    source_eof: bool,
    source_bytes_read: u64,
    consumed_bytes: u64,
    max_pack_bytes: u64,
    max_staging_bytes: u64,
    deadline: Instant,
    cancellation: StagingCancellation,
    pack_file: Option<File>,
    pack_file_len: u64,
}

impl<R: Read> PackCursor<R> {
    fn new(
        source: R,
        max_pack_bytes: u64,
        max_staging_bytes: u64,
        deadline: Instant,
        cancellation: &StagingCancellation,
    ) -> Self {
        Self {
            source,
            buffer: vec![0_u8; PACK_CURSOR_BUFFER_BYTES],
            start: 0,
            end: 0,
            source_eof: false,
            source_bytes_read: 0,
            consumed_bytes: 0,
            max_pack_bytes,
            max_staging_bytes,
            deadline,
            cancellation: cancellation.clone(),
            pack_file: None,
            pack_file_len: 0,
        }
    }

    fn consumed_bytes(&self) -> u64 {
        self.consumed_bytes
    }

    fn attach_pack_file(&mut self, pack_file: File) {
        self.pack_file = Some(pack_file);
        self.pack_file_len = PACK_HEADER_BYTES as u64;
    }

    fn read_pack_header(&mut self) -> Result<[u8; PACK_HEADER_BYTES], PackStagingError> {
        let mut header = [0_u8; PACK_HEADER_BYTES];
        let mut filled = 0_usize;
        while filled < PACK_HEADER_BYTES {
            check_cancel_deadline(&self.cancellation, self.deadline)?;
            let cap = self
                .max_pack_bytes
                .saturating_add(1)
                .saturating_sub(self.source_bytes_read);
            let remaining = (PACK_HEADER_BYTES - filled) as u64;
            let request = remaining.min(cap) as usize;
            if request == 0 {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
                ));
            }
            let count = read_source_some(
                &mut self.source,
                &mut header[filled..filled + request],
                &self.cancellation,
                self.deadline,
            )?;
            if count == 0 {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::TruncatedPack,
                ));
            }
            self.source_bytes_read = self.source_bytes_read.saturating_add(count as u64);
            filled += count;
            if (filled as u64) > self.max_pack_bytes {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
                ));
            }
        }
        self.consumed_bytes = PACK_HEADER_BYTES as u64;
        Ok(header)
    }

    fn fill_buffer(&mut self) -> Result<bool, PackStagingError> {
        if self.start < self.end {
            return Ok(true);
        }
        self.start = 0;
        self.end = 0;
        if self.source_eof {
            return Ok(false);
        }
        let cap = self
            .max_pack_bytes
            .saturating_add(1)
            .saturating_sub(self.source_bytes_read);
        if cap == 0 {
            self.source_eof = true;
            return Ok(false);
        }
        let request = (self.buffer.len() as u64).min(cap) as usize;
        let count = {
            let source = &mut self.source;
            let buffer = &mut self.buffer[..request];
            read_source_some(source, buffer, &self.cancellation, self.deadline)?
        };
        if count == 0 {
            self.source_eof = true;
            return Ok(false);
        }
        self.source_bytes_read = self.source_bytes_read.saturating_add(count as u64);
        self.end = count;
        Ok(true)
    }

    fn peek_input_slice(&mut self) -> Result<Option<&[u8]>, PackStagingError> {
        if !self.fill_buffer()? {
            return Ok(None);
        }
        Ok(Some(&self.buffer[self.start..self.end]))
    }

    fn consume_slice(&mut self, count: usize) -> Result<(), PackStagingError> {
        let available = self.end - self.start;
        if count > available {
            return Err(PackStagingError::Io("read pack stream"));
        }
        check_cancel_deadline(&self.cancellation, self.deadline)?;
        if count > 0 {
            let count_bytes = count as u64;
            let next_consumed = self.consumed_bytes.checked_add(count_bytes).ok_or({
                PackStagingError::PackRejected(PackRejectionKind::LimitExceeded(
                    PackLimit::MaxPackMb,
                ))
            })?;
            if next_consumed > self.max_pack_bytes {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
                ));
            }
            if self.pack_file.is_some() {
                let next_file_len = self.pack_file_len.checked_add(count_bytes).ok_or({
                    PackStagingError::PackRejected(PackRejectionKind::LimitExceeded(
                        PackLimit::MaxStagingMb,
                    ))
                })?;
                if next_file_len > self.max_staging_bytes {
                    return Err(PackStagingError::PackRejected(
                        PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
                    ));
                }
                let slice = &self.buffer[self.start..self.start + count];
                if let Some(pack_file) = self.pack_file.as_mut() {
                    pack_file
                        .write_all(slice)
                        .map_err(|_| PackStagingError::Io("write pack"))?;
                }
                self.pack_file_len = next_file_len;
            }
            self.consumed_bytes = next_consumed;
        }
        self.start += count;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        Ok(())
    }

    fn read_required_byte(&mut self) -> Result<u8, PackStagingError> {
        if !self.fill_buffer()? {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::TruncatedPack,
            ));
        }
        let byte = self.buffer[self.start];
        self.consume_slice(1)?;
        Ok(byte)
    }

    fn probe_trailing(&mut self) -> Result<(), PackStagingError> {
        check_cancel_deadline(&self.cancellation, self.deadline)?;
        if !self.fill_buffer()? {
            return Ok(());
        }
        if self.consumed_bytes >= self.max_pack_bytes {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
            ));
        }
        Err(PackStagingError::PackRejected(
            PackRejectionKind::MalformedPack,
        ))
    }

    fn finish_pack_file(&mut self) -> Result<(), PackStagingError> {
        if let Some(mut pack_file) = self.pack_file.take() {
            pack_file
                .flush()
                .map_err(|_| PackStagingError::Io("write pack"))?;
        }
        Ok(())
    }
}

fn parse_entry_header<R: Read>(cursor: &mut PackCursor<R>) -> Result<(u8, u64), PackStagingError> {
    let first = cursor.read_required_byte()?;
    let object_type = (first >> 4) & 0x07;
    if object_type == 0 || object_type == 5 {
        return Err(PackStagingError::PackRejected(
            PackRejectionKind::InvalidObjectType,
        ));
    }
    let mut size = u64::from(first & 0x0f);
    let mut shift = 4_u32;
    let mut byte = first;
    let mut header_bytes = 1_u8;
    while byte & 0x80 != 0 {
        if header_bytes >= MAX_ENTRY_HEADER_BYTES {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack,
            ));
        }
        byte = cursor.read_required_byte()?;
        header_bytes += 1;
        let payload = u64::from(byte & 0x7f);
        if shift > 57 && payload >> (64 - shift) != 0 {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack,
            ));
        }
        let shifted = payload
            .checked_shl(shift)
            .ok_or(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack,
            ))?;
        size = size
            .checked_add(shifted)
            .ok_or(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack,
            ))?;
        shift += 7;
    }
    Ok((object_type, size))
}

fn parse_ofs_offset<R: Read>(cursor: &mut PackCursor<R>) -> Result<u64, PackStagingError> {
    let mut byte = cursor.read_required_byte()?;
    let mut bytes_read = 1_u8;
    let mut value = u64::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        if bytes_read >= MAX_OFS_OFFSET_BYTES {
            return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
        }
        byte = cursor.read_required_byte()?;
        bytes_read += 1;
        value = value
            .checked_add(1)
            .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?;
        value = value
            .checked_mul(128)
            .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?;
        value = value
            .checked_add(u64::from(byte & 0x7f))
            .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?;
    }
    Ok(value)
}

fn read_fixed_bytes<const N: usize, R: Read>(
    cursor: &mut PackCursor<R>,
) -> Result<[u8; N], PackStagingError> {
    let mut output = [0_u8; N];
    for byte in &mut output {
        *byte = cursor.read_required_byte()?;
    }
    Ok(output)
}

struct DeltaHeaderParser {
    base_size: u64,
    result_size: Option<u64>,
    parsing_result: bool,
    value: u64,
    shift: u32,
    bytes_in_varint: u8,
}

impl DeltaHeaderParser {
    fn new() -> Self {
        Self {
            base_size: 0,
            result_size: None,
            parsing_result: false,
            value: 0,
            shift: 0,
            bytes_in_varint: 0,
        }
    }

    fn feed(
        &mut self,
        bytes: &[u8],
        max_object_bytes: u64,
        unpacked_bytes: u64,
        max_unpacked_bytes: u64,
    ) -> Result<(), PackStagingError> {
        if self.result_size.is_some() {
            return Ok(());
        }
        for &byte in bytes {
            if self.bytes_in_varint >= MAX_DELTA_VARINT_BYTES {
                return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
            }
            let payload = u64::from(byte & 0x7f);
            if self.shift > 57 && payload >> (64 - self.shift) != 0 {
                return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
            }
            let shifted = payload
                .checked_shl(self.shift)
                .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?;
            self.value = self
                .value
                .checked_add(shifted)
                .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?;
            self.bytes_in_varint += 1;
            if byte & 0x80 == 0 {
                if !self.parsing_result {
                    self.base_size = self.value;
                    self.value = 0;
                    self.shift = 0;
                    self.bytes_in_varint = 0;
                    self.parsing_result = true;
                } else {
                    let result_size = self.value;
                    self.result_size = Some(result_size);
                    if result_size > max_object_bytes {
                        return Err(PackStagingError::PackRejected(
                            PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
                        ));
                    }
                    add_unpacked_bytes(unpacked_bytes, result_size, max_unpacked_bytes)?;
                    return Ok(());
                }
            } else {
                self.shift += 7;
            }
        }
        Ok(())
    }

    fn result_size(&self) -> Option<u64> {
        self.result_size
    }

    fn is_complete(&self) -> bool {
        self.result_size.is_some()
    }
}

fn inflate_entry<R: Read>(
    cursor: &mut PackCursor<R>,
    declared_size: u64,
    is_delta: bool,
    max_object_bytes: u64,
    unpacked_bytes: u64,
    max_unpacked_bytes: u64,
) -> Result<u64, PackStagingError> {
    let mut decompressor = Decompress::new(true);
    let mut delta_parser = if is_delta {
        Some(DeltaHeaderParser::new())
    } else {
        None
    };
    let mut output_buffer = [0_u8; INFLATE_OUTPUT_BUFFER_BYTES];
    loop {
        check_cancel_deadline(&cursor.cancellation, cursor.deadline)?;
        let previous_input = decompressor.total_in();
        let previous_output = decompressor.total_out();
        let status = {
            let Some(input) = cursor.peek_input_slice()? else {
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::TruncatedPack,
                ));
            };
            decompressor
                .decompress(input, &mut output_buffer, FlushDecompress::None)
                .map_err(|_| PackStagingError::PackRejected(PackRejectionKind::MalformedPack))?
        };
        let used_input = decompressor.total_in() - previous_input;
        cursor.consume_slice(used_input as usize)?;
        let produced_output = (decompressor.total_out() - previous_output) as usize;
        let total_output = decompressor.total_out();
        if let Some(parser) = delta_parser.as_mut() {
            parser.feed(
                &output_buffer[..produced_output],
                max_object_bytes,
                unpacked_bytes,
                max_unpacked_bytes,
            )?;
        }
        if total_output > declared_size {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack,
            ));
        }
        match status {
            Status::StreamEnd => {
                if total_output != declared_size {
                    return Err(PackStagingError::PackRejected(
                        PackRejectionKind::MalformedPack,
                    ));
                }
                if let Some(parser) = delta_parser.as_ref() {
                    let Some(result_size) = parser.result_size() else {
                        return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                    };
                    if !parser.is_complete() {
                        return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                    }
                    return Ok(result_size);
                }
                return Ok(declared_size);
            }
            Status::Ok | Status::BufError => {
                if used_input == 0 && produced_output == 0 {
                    return Err(PackStagingError::PackRejected(
                        PackRejectionKind::MalformedPack,
                    ));
                }
            }
        }
    }
}

fn run_strict_index_pack(
    host_git: &HostGit,
    staging_directory: &Path,
    home_directory: &Path,
    temporary_directory: &Path,
    max_staging_bytes: u64,
    cancellation: &StagingCancellation,
    deadline: Instant,
) -> Result<(), PackStagingError> {
    check_cancel_deadline(cancellation, deadline)?;
    let canonical_staging = fs::canonicalize(staging_directory)
        .map_err(|_| PackStagingError::Io("spawn index-pack"))?;
    let ceiling_directory = canonical_staging
        .parent()
        .ok_or(PackStagingError::Io("spawn index-pack"))?;
    let ceiling_value = std::env::join_paths([ceiling_directory.as_os_str()])
        .map_err(|_| PackStagingError::Io("spawn index-pack"))?;
    let mut command = Command::new(host_git.program());
    command.args(INDEX_PACK_ARGUMENTS);
    command.current_dir(staging_directory);
    configure_child_process_group(&mut command);
    command.stdin(Stdio::null());
    command.stdout(Stdio::null());
    command.stderr(Stdio::null());
    configure_minimal_environment(&mut command);
    command.env("HOME", home_directory);
    command.env("XDG_CONFIG_HOME", home_directory.join(".config"));
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", home_directory.join(".gitconfig"));
    command.env("GIT_CEILING_DIRECTORIES", ceiling_value);
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.env("GIT_OPTIONAL_LOCKS", "0");
    command.env("TMPDIR", temporary_directory);
    command.env("TMP", temporary_directory);
    command.env("TEMP", temporary_directory);
    command.env("LC_ALL", "C");
    command.env("LANG", "C");

    let mut child = command
        .spawn()
        .map_err(|_| PackStagingError::Io("spawn index-pack"))?;

    let status = loop {
        if cancellation.is_cancelled() {
            terminate_child(&mut child)?;
            return Err(PackStagingError::PackRejected(PackRejectionKind::Aborted));
        }
        if Instant::now() >= deadline {
            terminate_child(&mut child)?;
            return Err(PackStagingError::PackRejected(PackRejectionKind::TimedOut));
        }
        match measure_staging_directory(staging_directory, max_staging_bytes) {
            Ok(_) => {}
            Err(MeasurementError::OverLimit) => {
                terminate_child(&mut child)?;
                return Err(PackStagingError::PackRejected(
                    PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
                ));
            }
            Err(MeasurementError::Io) => {
                terminate_child(&mut child)?;
                return Err(PackStagingError::Io("measure staging directory"));
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(CHILD_POLL_INTERVAL),
            Err(_) => {
                let termination = terminate_child(&mut child);
                return Err(match termination {
                    Ok(()) => PackStagingError::Io("wait index-pack"),
                    Err(error) => error,
                });
            }
        }
    };

    if cancellation.is_cancelled() {
        return Err(PackStagingError::PackRejected(PackRejectionKind::Aborted));
    }
    if Instant::now() >= deadline {
        return Err(PackStagingError::PackRejected(PackRejectionKind::TimedOut));
    }
    match measure_staging_directory(staging_directory, max_staging_bytes) {
        Ok(_) => {}
        Err(MeasurementError::OverLimit) => {
            return Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
            ));
        }
        Err(MeasurementError::Io) => {
            return Err(PackStagingError::Io("measure staging directory"));
        }
    }
    if !status.success() {
        return Err(PackStagingError::PackRejected(
            PackRejectionKind::StrictValidationFailed,
        ));
    }
    Ok(())
}

fn signal_child_process_group(child: &Child) {
    #[cfg(unix)]
    {
        let process_group = format!("-{}", child.id());
        let mut signaled = false;
        for program in ["/bin/kill", "/usr/bin/kill"] {
            if Path::new(program).exists() {
                let _ = Command::new(program)
                    .args(["-KILL", &process_group])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                signaled = true;
                break;
            }
        }
        if !signaled {
            let _ = Command::new("kill")
                .args(["-KILL", &process_group])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child;
    }
}

fn kill_child_process_group(child: &mut Child) {
    signal_child_process_group(child);
    let _ = child.kill();
}

fn terminate_child(child: &mut Child) -> Result<(), PackStagingError> {
    kill_child_process_group(child);
    child
        .wait()
        .map(|_| ())
        .map_err(|_| PackStagingError::Io("terminate index-pack"))
}

enum MeasurementError {
    OverLimit,
    Io,
}

fn measure_staging_directory(
    directory: &Path,
    max_staging_bytes: u64,
) -> Result<u64, MeasurementError> {
    let mut pending = vec![directory.to_path_buf()];
    let mut total: u64 = 0;
    while let Some(current) = pending.pop() {
        let entries = fs::read_dir(&current).map_err(|_| MeasurementError::Io)?;
        for entry in entries {
            let entry = entry.map_err(|_| MeasurementError::Io)?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).map_err(|_| MeasurementError::Io)?;
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(MeasurementError::Io);
            }
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            if !file_type.is_file() {
                return Err(MeasurementError::Io);
            }
            total = total
                .checked_add(metadata.len())
                .ok_or(MeasurementError::OverLimit)?;
            if total > max_staging_bytes {
                return Err(MeasurementError::OverLimit);
            }
        }
    }
    Ok(total)
}

fn strict_failure() -> PackStagingError {
    PackStagingError::PackRejected(PackRejectionKind::StrictValidationFailed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryBase {
    Offset(u64),
    Oid([u8; 20]),
}

#[derive(Debug, Clone)]
struct EntryRecord {
    offset: u64,
    base: Option<EntryBase>,
    depth_ingest: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedIndexEntry {
    oid: [u8; 20],
    offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedPackIndex {
    entries: Vec<ParsedIndexEntry>,
}

impl ParsedPackIndex {
    fn offset_for_oid(&self, oid: &[u8; 20]) -> Option<u64> {
        self.entries
            .binary_search_by(|entry| entry.oid.cmp(oid))
            .ok()
            .map(|index| self.entries[index].offset)
    }
}

fn parse_pack_index_v2(
    bytes: &[u8],
    pack_trailer: &[u8; PACK_TRAILER_BYTES],
    max_objects: u32,
) -> Result<ParsedPackIndex, PackStagingError> {
    let minimum_without_checksums = PACK_INDEX_V2_HEADER_BYTES
        .checked_add(PACK_INDEX_V2_FANOUT_BYTES)
        .and_then(|value| value.checked_add(40))
        .ok_or_else(strict_failure)?;
    if bytes.len() < minimum_without_checksums {
        return Err(strict_failure());
    }
    if bytes[0..4] != [0xff, 0x74, 0x4f, 0x63] {
        return Err(strict_failure());
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != 2 {
        return Err(strict_failure());
    }
    let mut position = PACK_INDEX_V2_HEADER_BYTES;
    let mut fanout = [0_u32; 256];
    let mut previous_fanout = 0_u32;
    for bucket in &mut fanout {
        let value = u32::from_be_bytes([
            bytes[position],
            bytes[position + 1],
            bytes[position + 2],
            bytes[position + 3],
        ]);
        if value < previous_fanout {
            return Err(strict_failure());
        }
        *bucket = value;
        previous_fanout = value;
        position += 4;
    }
    let object_count = fanout[255];
    if object_count > max_objects {
        return Err(strict_failure());
    }
    let object_count_usize = object_count as usize;
    let minimum_length = position
        .checked_add(
            object_count_usize
                .checked_mul(28)
                .ok_or_else(strict_failure)?,
        )
        .and_then(|value| value.checked_add(40))
        .ok_or_else(strict_failure)?;
    if bytes.len() < minimum_length {
        return Err(strict_failure());
    }
    let mut entries = Vec::with_capacity(object_count_usize);
    let mut bucket_counts = [0_u32; 256];
    let mut previous_oid: Option<[u8; 20]> = None;
    for _object in 0..object_count_usize {
        let mut oid = [0_u8; 20];
        oid.copy_from_slice(&bytes[position..position + 20]);
        if let Some(previous) = previous_oid
            && oid <= previous
        {
            return Err(strict_failure());
        }
        let bucket = &mut bucket_counts[usize::from(oid[0])];
        *bucket = bucket.checked_add(1).ok_or_else(strict_failure)?;
        previous_oid = Some(oid);
        entries.push(ParsedIndexEntry { oid, offset: 0 });
        position += 20;
    }
    let mut running = 0_u32;
    for bucket in 0..256 {
        running = running
            .checked_add(bucket_counts[bucket])
            .ok_or_else(strict_failure)?;
        if fanout[bucket] != running {
            return Err(strict_failure());
        }
    }
    let crc_bytes = object_count_usize
        .checked_mul(4)
        .ok_or_else(strict_failure)?;
    position = position.checked_add(crc_bytes).ok_or_else(strict_failure)?;
    if position > bytes.len() {
        return Err(strict_failure());
    }
    let offset_table_start = position;
    let mut raw_offsets = Vec::with_capacity(object_count_usize);
    let mut large_count = 0_u32;
    for index in 0..object_count_usize {
        let base = offset_table_start
            .checked_add(index.checked_mul(4).ok_or_else(strict_failure)?)
            .ok_or_else(strict_failure)?;
        if base + 4 > bytes.len() {
            return Err(strict_failure());
        }
        let raw = u32::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        if raw & 0x8000_0000 != 0 {
            large_count = large_count.checked_add(1).ok_or_else(strict_failure)?;
        }
        raw_offsets.push(raw);
    }
    position = offset_table_start
        .checked_add(
            object_count_usize
                .checked_mul(4)
                .ok_or_else(strict_failure)?,
        )
        .ok_or_else(strict_failure)?;
    let large_bytes = (large_count as usize)
        .checked_mul(8)
        .ok_or_else(strict_failure)?;
    let expected_length = position
        .checked_add(large_bytes)
        .and_then(|value| value.checked_add(40))
        .ok_or_else(strict_failure)?;
    if bytes.len() != expected_length {
        return Err(strict_failure());
    }
    let large_table_start = position;
    let pack_checksum_start = large_table_start
        .checked_add(large_bytes)
        .ok_or_else(strict_failure)?;
    let pack_checksum_end = pack_checksum_start
        .checked_add(PACK_TRAILER_BYTES)
        .ok_or_else(strict_failure)?;
    if bytes[pack_checksum_start..pack_checksum_end] != pack_trailer[..] {
        return Err(strict_failure());
    }
    let mut large_used = vec![false; large_count as usize];
    let mut seen_offsets = HashSet::with_capacity(object_count_usize);
    for (index, raw) in raw_offsets.iter().enumerate() {
        let offset = if raw & 0x8000_0000 != 0 {
            let large_index = (raw & 0x7fff_ffff) as usize;
            if large_index >= large_count as usize || large_used[large_index] {
                return Err(strict_failure());
            }
            large_used[large_index] = true;
            let base = large_table_start
                .checked_add(large_index.checked_mul(8).ok_or_else(strict_failure)?)
                .ok_or_else(strict_failure)?;
            let mut field = [0_u8; 8];
            field.copy_from_slice(&bytes[base..base + 8]);
            u64::from_be_bytes(field)
        } else {
            u64::from(*raw)
        };
        if !seen_offsets.insert(offset) {
            return Err(strict_failure());
        }
        entries[index].offset = offset;
    }
    if large_used.iter().any(|used| !*used) {
        return Err(strict_failure());
    }
    Ok(ParsedPackIndex { entries })
}

fn read_and_parse_index(
    index_path: &Path,
    pack_trailer: &[u8; PACK_TRAILER_BYTES],
    max_objects: u32,
) -> Result<ParsedPackIndex, PackStagingError> {
    match fs::symlink_metadata(index_path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(strict_failure());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(strict_failure()),
        Err(_) => return Err(PackStagingError::Io("read pack index")),
    }
    let bytes = fs::read(index_path).map_err(|_| PackStagingError::Io("read pack index"))?;
    parse_pack_index_v2(&bytes, pack_trailer, max_objects)
}

fn resolve_pack_index_graph(
    entries: &[EntryRecord],
    index: &ParsedPackIndex,
    max_delta_depth: u32,
) -> Result<u32, PackStagingError> {
    let entry_count = entries.len();
    if index.entries.len() != entry_count {
        return Err(strict_failure());
    }
    let mut offset_to_index: HashMap<u64, usize> = HashMap::with_capacity(entry_count);
    for (entry_index, entry) in entries.iter().enumerate() {
        if offset_to_index.insert(entry.offset, entry_index).is_some() {
            return Err(strict_failure());
        }
    }
    let mut seen = vec![false; entry_count];
    for index_entry in &index.entries {
        let Some(&entry_index) = offset_to_index.get(&index_entry.offset) else {
            return Err(strict_failure());
        };
        if seen[entry_index] {
            return Err(strict_failure());
        }
        seen[entry_index] = true;
    }
    if seen.iter().any(|seen_entry| !*seen_entry) {
        return Err(strict_failure());
    }

    let mut parents: Vec<Option<usize>> = vec![None; entry_count];
    for (entry_index, entry) in entries.iter().enumerate() {
        match entry.base {
            None => {
                parents[entry_index] = None;
            }
            Some(EntryBase::Offset(offset)) => {
                let Some(&base_index) = offset_to_index.get(&offset) else {
                    return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                };
                parents[entry_index] = Some(base_index);
            }
            Some(EntryBase::Oid(oid)) => {
                let Some(base_offset) = index.offset_for_oid(&oid) else {
                    return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                };
                let Some(&base_index) = offset_to_index.get(&base_offset) else {
                    return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
                };
                parents[entry_index] = Some(base_index);
            }
        }
    }

    let mut state = vec![0_u8; entry_count];
    for start in 0..entry_count {
        if state[start] != 0 {
            continue;
        }
        let mut path = Vec::new();
        let mut node = start;
        loop {
            if state[node] == 0 {
                state[node] = 1;
                path.push(node);
                match parents[node] {
                    Some(parent) => {
                        if state[parent] == 1 {
                            return Err(PackStagingError::PackRejected(
                                PackRejectionKind::BadDelta,
                            ));
                        }
                        if state[parent] == 2 {
                            break;
                        }
                        node = parent;
                    }
                    None => break,
                }
            } else if state[node] == 1 {
                return Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta));
            } else {
                break;
            }
        }
        for visited in path {
            state[visited] = 2;
        }
    }

    let mut depths: Vec<Option<u32>> = vec![None; entry_count];
    for start in 0..entry_count {
        if depths[start].is_some() {
            continue;
        }
        let mut stack = Vec::new();
        let mut node = start;
        while depths[node].is_none() {
            stack.push(node);
            match parents[node] {
                Some(parent) => node = parent,
                None => break,
            }
        }
        while let Some(current) = stack.pop() {
            let depth = match parents[current] {
                None => 0_u32,
                Some(parent) => depths[parent]
                    .ok_or(PackStagingError::PackRejected(PackRejectionKind::BadDelta))?
                    .checked_add(1)
                    .ok_or(PackStagingError::PackRejected(
                        PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
                    ))?,
            };
            depths[current] = Some(depth);
        }
    }
    let mut max_depth = 0_u32;
    for depth in depths.into_iter().flatten() {
        max_depth = max_depth.max(depth);
    }
    if max_depth > max_delta_depth {
        return Err(PackStagingError::PackRejected(
            PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
        ));
    }
    Ok(max_depth)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error + Send + Sync>;
    type TestResult = Result<(), TestError>;

    const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";

    fn assert_send_sync<T: Send + Sync>() {}

    fn test_cursor(input: &[u8]) -> PackCursor<&[u8]> {
        PackCursor::new(
            input,
            1_048_576,
            1_048_576,
            Instant::now() + Duration::from_secs(60),
            &StagingCancellation::new(),
        )
    }

    fn oid_for_index(index: usize) -> [u8; 20] {
        let mut oid = [0_u8; 20];
        oid[0] = index as u8;
        oid[19] = 1;
        oid
    }

    fn build_index_bytes(
        entries: &[([u8; 20], u64)],
        pack_trailer: &[u8; 20],
        max_objects: u32,
    ) -> Result<Vec<u8>, TestError> {
        if entries.len() > u32::MAX as usize {
            return Err(Box::new(io::Error::other("too many entries")));
        }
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
                if large_index >= 0x8000_0000 {
                    return Err(Box::new(io::Error::other("too many large offsets")));
                }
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
        let _ = max_objects;
        Ok(bytes)
    }

    #[test]
    fn gateway_limits_defaults_and_conversions_are_exact() -> TestResult {
        let limits = GatewayLimits::default();
        assert_eq!(limits.max_pack_mb, DEFAULT_MAX_PACK_MB);
        assert_eq!(limits.max_objects, DEFAULT_MAX_OBJECTS);
        assert_eq!(limits.max_unpacked_mb, DEFAULT_MAX_UNPACKED_MB);
        assert_eq!(limits.max_object_mb, DEFAULT_MAX_OBJECT_MB);
        assert_eq!(limits.max_delta_depth, DEFAULT_MAX_DELTA_DEPTH);
        assert_eq!(limits.max_staging_mb, DEFAULT_MAX_STAGING_MB);
        assert_eq!(MIB_BYTES, 1_048_576);
        assert_eq!(DEFAULT_MAX_PACK_MB, 256);
        assert_eq!(DEFAULT_MAX_OBJECTS, 100_000);
        assert_eq!(DEFAULT_MAX_UNPACKED_MB, 512);
        assert_eq!(DEFAULT_MAX_OBJECT_MB, 64);
        assert_eq!(DEFAULT_MAX_DELTA_DEPTH, 50);
        assert_eq!(DEFAULT_MAX_STAGING_MB, 1024);
        assert_eq!(DEFAULT_STAGING_TIMEOUT, Duration::from_secs(120));
        assert_eq!(HOST_GIT_PROBE_TIMEOUT, Duration::from_secs(5));
        assert_eq!(PACK_HEADER_BYTES, 12);
        assert_eq!(PACK_TRAILER_BYTES, 20);
        assert_eq!(PACK_INDEX_V2_HEADER_BYTES, 8);
        assert_eq!(PACK_INDEX_V2_FANOUT_BYTES, 1024);
        assert_eq!(limits.max_pack_bytes()?, 268_435_456);
        assert_eq!(limits.max_unpacked_bytes()?, 536_870_912);
        assert_eq!(limits.max_object_bytes()?, 67_108_864);
        assert_eq!(limits.max_staging_bytes()?, 1_073_741_824);
        assert!(limits.validate().is_ok());
        Ok(())
    }

    #[test]
    fn gateway_limits_zero_values_are_valid_and_convert_to_zero() -> TestResult {
        let zero = GatewayLimits {
            max_pack_mb: 0,
            max_objects: 0,
            max_unpacked_mb: 0,
            max_object_mb: 0,
            max_delta_depth: 0,
            max_staging_mb: 0,
        };
        assert!(zero.validate().is_ok());
        assert_eq!(zero.max_pack_bytes()?, 0);
        assert_eq!(zero.max_unpacked_bytes()?, 0);
        assert_eq!(zero.max_object_bytes()?, 0);
        assert_eq!(zero.max_staging_bytes()?, 0);
        Ok(())
    }

    #[test]
    fn gateway_limits_reject_overflow_for_each_mebibyte_field() {
        let overflow = u64::MAX / MIB_BYTES + 1;
        let mismatch = PackStagingError::InvalidConfiguration("pack limit overflow");
        let cases = [
            GatewayLimits {
                max_pack_mb: u64::MAX,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_pack_mb: overflow,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_unpacked_mb: u64::MAX,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_unpacked_mb: overflow,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_object_mb: u64::MAX,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_object_mb: overflow,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_staging_mb: u64::MAX,
                ..GatewayLimits::default()
            },
            GatewayLimits {
                max_staging_mb: overflow,
                ..GatewayLimits::default()
            },
        ];
        for limits in cases {
            assert_eq!(limits.validate(), Err(mismatch.clone()));
        }
    }

    #[test]
    fn host_git_version_ordering_and_minimum() {
        assert_eq!(
            HostGitVersion::MINIMUM,
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 0
            }
        );
        let below = HostGitVersion {
            major: 2,
            minor: 43,
            patch: 9,
        };
        assert!(!below.is_supported());
        assert!(HostGitVersion::MINIMUM.is_supported());
        assert!(
            HostGitVersion {
                major: 2,
                minor: 44,
                patch: 1
            }
            .is_supported()
        );
        assert!(
            HostGitVersion {
                major: 2,
                minor: 45,
                patch: 0
            }
            .is_supported()
        );
        assert!(
            HostGitVersion {
                major: 3,
                minor: 0,
                patch: 0
            }
            .is_supported()
        );
        assert!(below < HostGitVersion::MINIMUM);
    }

    #[test]
    fn host_git_probe_grammar_accepts_exact_table() {
        let cases: [(&[u8], HostGitVersion); 12] = [
            (
                b"git version 2.44.0\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.0",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.0\r\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.1\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 1,
                },
            ),
            (
                b"git version 2.45.0\n",
                HostGitVersion {
                    major: 2,
                    minor: 45,
                    patch: 0,
                },
            ),
            (
                b"git version 3.0.0\n",
                HostGitVersion {
                    major: 3,
                    minor: 0,
                    patch: 0,
                },
            ),
            (
                b"git version 2.98.0-Darwin\n",
                HostGitVersion {
                    major: 2,
                    minor: 98,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.0.windows.1\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.0.rc0.123.gabcdef\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.44.0.1\n",
                HostGitVersion {
                    major: 2,
                    minor: 44,
                    patch: 0,
                },
            ),
            (
                b"git version 2.43.9\n",
                HostGitVersion {
                    major: 2,
                    minor: 43,
                    patch: 9,
                },
            ),
            (
                b"git version 0.0.0\n",
                HostGitVersion {
                    major: 0,
                    minor: 0,
                    patch: 0,
                },
            ),
        ];
        for (output, expected) in cases {
            assert_eq!(parse_host_git_version(output), Some(expected));
        }
        assert!(
            !parse_host_git_version(b"git version 2.43.9\n")
                .is_some_and(HostGitVersion::is_supported)
        );
    }

    #[test]
    fn host_git_probe_grammar_rejects_malformed_table() {
        let invalid: [&[u8]; 24] = [
            b"git version 2.44.0rc1\n",
            b"git version 2.44.0foo\n",
            b"git version 2.44.0-\n",
            b"git version 2.44.0.\n",
            b"git version 2.44.0..1\n",
            b"git version 2.44\n",
            b"git version\n",
            b"version 2.44.0\n",
            b"",
            b"git version 2.44.0 (Apple Git-154)\n",
            b"git version 02.44.0\n",
            b"git version 2.44.00\n",
            b"git version 2.044.0\n",
            b"git version 2.44.0\n2.99.0\n",
            b"git version 2.44.0\n\n",
            b" git version 2.44.0\n",
            b"git version 2.44.0 \n",
            b"git version 2.44.0\r",
            b"git version 18446744073709551616.0.0\n",
            b"git version 99999999999999999999.0.0\n",
            b"git version 2.44.0\0\n",
            b"git version 2.44.0\xff\n",
            b"git version 2.44.0-\n-x",
            b"GIT VERSION 2.44.0\n",
        ];
        for output in invalid {
            assert_eq!(parse_host_git_version(output), None, "input {output:?}");
        }
        let mut too_long = b"git version 2.44.0-".to_vec();
        while too_long.len() < 257 {
            too_long.push(b'a');
        }
        assert_eq!(too_long.len(), 257);
        assert_eq!(parse_host_git_version(&too_long), None);
        let mut maximum = b"git version 2.44.0-".to_vec();
        while maximum.len() < 256 {
            maximum.push(b'a');
        }
        assert_eq!(maximum.len(), 256);
        assert!(parse_host_git_version(&maximum).is_some());
    }

    #[test]
    fn pack_rejection_tokens_display_and_errors_are_static() {
        let kinds = [
            (PackRejectionKind::InvalidHeader, "invalid_header"),
            (
                PackRejectionKind::UnsupportedPackVersion,
                "unsupported_pack_version",
            ),
            (PackRejectionKind::TruncatedPack, "truncated_pack"),
            (PackRejectionKind::MalformedPack, "malformed_pack"),
            (PackRejectionKind::InvalidObjectType, "invalid_object_type"),
            (PackRejectionKind::BadDelta, "bad_delta"),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxPackMb),
                "max_pack_mb",
            ),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxObjects),
                "max_objects",
            ),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb),
                "max_unpacked_mb",
            ),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb),
                "max_object_mb",
            ),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth),
                "max_delta_depth",
            ),
            (
                PackRejectionKind::LimitExceeded(PackLimit::MaxStagingMb),
                "max_staging_mb",
            ),
            (
                PackRejectionKind::StrictValidationFailed,
                "strict_validation_failed",
            ),
            (PackRejectionKind::TimedOut, "timed_out"),
            (PackRejectionKind::Aborted, "aborted"),
        ];
        for (kind, token) in kinds {
            assert_eq!(kind.as_str(), token);
            assert_eq!(kind.to_string(), token);
            assert!(kind.is_push_rejection());
            let error = PackStagingError::PackRejected(kind);
            assert!(error.is_push_rejection());
            assert_eq!(error.rejection_kind(), Some(kind));
            assert_eq!(error.to_string(), format!("pack rejected: {token}"));
        }
        assert_eq!(
            PackStagingError::InvalidConfiguration("staging root").to_string(),
            "invalid pack staging configuration: staging root"
        );
        assert_eq!(
            PackStagingError::HostGitUnavailable.to_string(),
            "host git unavailable"
        );
        let too_old = PackStagingError::HostGitVersionTooOld {
            found: HostGitVersion {
                major: 2,
                minor: 43,
                patch: 9,
            },
        };
        assert_eq!(
            too_old.to_string(),
            "host git version 2.43.9 is below 2.44.0"
        );
        assert!(!too_old.is_push_rejection());
        assert_eq!(too_old.rejection_kind(), None);
        let io_error = PackStagingError::Io("read pack stream");
        assert_eq!(
            io_error.to_string(),
            "pack staging io error: read pack stream"
        );
        assert!(!io_error.is_push_rejection());
        let converted: crate::GitError = io_error.clone().into();
        assert_eq!(converted, crate::GitError::PackStaging(io_error));
        assert_eq!(
            converted.to_string(),
            "pack staging failed: pack staging io error: read pack stream"
        );
        assert!(!converted.to_string().contains('/'));
    }

    #[test]
    fn debug_representations_redact_host_paths() -> TestResult {
        let host_git = HostGit::from_program("/secret/host/git");
        let host_debug = format!("{host_git:?}");
        assert_eq!(host_debug, "HostGit { program: \"<redacted>\" }");
        assert!(!host_debug.contains("/secret"));

        let stager = PackStager {
            staging_root: PathBuf::from("/secret/staging/root"),
            limits: GatewayLimits::default(),
            host_git: HostGit::from_program("/secret/host/git"),
            timeout: DEFAULT_STAGING_TIMEOUT,
            host_git_version: HostGitVersion::MINIMUM,
        };
        let stager_debug = format!("{stager:?}");
        assert!(!stager_debug.contains("/secret"));
        assert!(stager_debug.contains("limits"));
        assert!(stager_debug.contains("host_git_version"));
        assert!(stager_debug.contains("timeout"));

        let staged = ValidatedPackStaging {
            directory: PathBuf::from("/secret/staging/root/organization/staging"),
            organization_directory: PathBuf::from("/secret/staging/root/organization"),
            organization_id: ORGANIZATION_ID.to_string(),
            pack_path: PathBuf::from("/secret/staging/incoming.pack"),
            index_path: PathBuf::from("/secret/staging/incoming.idx"),
            pack_checksum: "0".repeat(40),
            accounting: PackAccounting::default(),
        };
        let staged_debug = format!("{staged:?}");
        assert!(!staged_debug.contains("/secret"));
        assert!(staged_debug.contains(ORGANIZATION_ID));
        assert!(staged_debug.contains("accounting"));
        Ok(())
    }

    #[test]
    fn staging_cancellation_is_shared_and_types_are_send_sync() {
        assert_send_sync::<PackStager>();
        assert_send_sync::<StagingCancellation>();
        assert_send_sync::<HostGit>();
        assert_send_sync::<ValidatedPackStaging>();
        let cancellation = StagingCancellation::new();
        let clone = cancellation.clone();
        assert!(!cancellation.is_cancelled());
        assert!(!clone.is_cancelled());
        cancellation.cancel();
        assert!(cancellation.is_cancelled());
        assert!(clone.is_cancelled());
    }

    #[test]
    fn cleanup_names_and_staleness_boundaries() -> TestResult {
        assert!(is_canonical_staging_component(ORGANIZATION_ID));
        assert!(!is_canonical_staging_component("../escape"));
        assert!(!is_canonical_staging_component(
            "0190A000-0000-7000-8000-000000000001"
        ));
        assert!(!is_canonical_staging_component(""));
        assert!(!is_canonical_staging_component(
            "0190a000-0000-7000-8000-000000000001/"
        ));
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let older_than = Duration::from_secs(60);
        let exact = base + older_than;
        assert!(staging_is_stale(exact, base, older_than));
        assert!(!staging_is_stale(
            exact - Duration::from_nanos(1),
            base,
            older_than
        ));
        assert!(!staging_is_stale(
            base - Duration::from_secs(1),
            base,
            older_than
        ));
        assert!(staging_is_stale(base, base, Duration::ZERO));
        Ok(())
    }

    #[test]
    fn unpacked_accounting_exact_limit_and_overflow() -> TestResult {
        assert_eq!(add_unpacked_bytes(0, 0, 0)?, 0);
        assert_eq!(add_unpacked_bytes(4, 6, 10)?, 10);
        assert_eq!(
            add_unpacked_bytes(10, 1, 10),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb)
            ))
        );
        assert_eq!(
            add_unpacked_bytes(u64::MAX, 1, u64::MAX),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb)
            ))
        );
        let accounting = PackAccounting::default();
        assert_eq!(accounting.pack_bytes, 0);
        assert_eq!(accounting.object_count, 0);
        assert_eq!(accounting.unpacked_bytes, 0);
        assert_eq!(accounting.largest_inflated_stream_bytes, 0);
        assert_eq!(accounting.largest_unpacked_object_bytes, 0);
        assert_eq!(accounting.max_delta_depth, 0);
        assert_eq!(accounting.staging_bytes, 0);
        assert_eq!(max_inflated_stream_bytes(0, 0), 0);
        assert_eq!(max_inflated_stream_bytes(10, 5), 25);
        assert_eq!(max_inflated_stream_bytes(u64::MAX, 1), u64::MAX);
        assert_eq!(add_inflated_stream_bytes(0, 3, 3)?, 3);
        assert_eq!(
            add_inflated_stream_bytes(3, 1, 3),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb)
            ))
        );
        assert_eq!(
            add_inflated_stream_bytes(u64::MAX, 1, u64::MAX),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb)
            ))
        );
        let trailer = [
            0x00, 0x0f, 0x10, 0x1f, 0xa0, 0xaf, 0xb0, 0xbf, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
            0xde, 0xf0, 0x01, 0x23, 0x45, 0x67,
        ];
        assert_eq!(
            hex_encode(&trailer),
            "000f101fa0afb0bf123456789abcdef001234567"
        );
        Ok(())
    }

    #[test]
    fn entry_header_parses_types_sizes_and_rejects_bad_input() -> TestResult {
        let mut cursor = test_cursor(&[0x35]);
        assert_eq!(parse_entry_header(&mut cursor)?, (3, 5));
        let mut cursor = test_cursor(&[0xb0, 0x01]);
        assert_eq!(parse_entry_header(&mut cursor)?, (3, 16));
        let mut cursor = test_cursor(&[0x60]);
        assert_eq!(parse_entry_header(&mut cursor)?, (6, 0));
        let mut cursor = test_cursor(&[0x70]);
        assert_eq!(parse_entry_header(&mut cursor)?, (7, 0));

        let mut cursor = test_cursor(&[0x80]);
        assert_eq!(
            parse_entry_header(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::InvalidObjectType
            ))
        );
        let mut cursor = test_cursor(&[0x50]);
        assert_eq!(
            parse_entry_header(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::InvalidObjectType
            ))
        );
        let mut cursor = test_cursor(&[0xb0]);
        assert_eq!(
            parse_entry_header(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::TruncatedPack
            ))
        );
        let malformed_ten = [0xb0u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
        let mut cursor = test_cursor(&malformed_ten);
        assert_eq!(
            parse_entry_header(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack
            ))
        );
        let mut overflow_bytes = vec![0xb0u8];
        overflow_bytes.extend_from_slice(&[0xff; 8]);
        overflow_bytes.push(0x7f);
        let mut cursor = test_cursor(&overflow_bytes);
        assert_eq!(
            parse_entry_header(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::MalformedPack
            ))
        );
        Ok(())
    }

    #[test]
    fn ofs_offset_varint_parses_and_rejects_malformed_or_truncated() -> TestResult {
        let mut cursor = test_cursor(&[0x01]);
        assert_eq!(parse_ofs_offset(&mut cursor)?, 1);
        let mut cursor = test_cursor(&[0x7f]);
        assert_eq!(parse_ofs_offset(&mut cursor)?, 127);
        let mut cursor = test_cursor(&[0x80, 0x00]);
        assert_eq!(parse_ofs_offset(&mut cursor)?, 128);
        let mut cursor = test_cursor(&[0xff, 0x7f]);
        assert_eq!(parse_ofs_offset(&mut cursor)?, 16_511);
        let mut cursor = test_cursor(&[0x80]);
        assert_eq!(
            parse_ofs_offset(&mut cursor),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::TruncatedPack
            ))
        );
        let mut cursor = test_cursor(&[0x80; 10]);
        assert_eq!(
            parse_ofs_offset(&mut cursor),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );
        Ok(())
    }

    #[test]
    fn delta_header_parser_checks_completion_and_result_limit() -> TestResult {
        let mut parser = DeltaHeaderParser::new();
        parser.feed(&[0x03, 0x05], 100, 0, 100)?;
        assert_eq!(parser.base_size, 3);
        assert_eq!(parser.result_size(), Some(5));
        assert!(parser.is_complete());

        let mut parser = DeltaHeaderParser::new();
        parser.feed(&[0x01, 0x80, 0x01], 200, 0, 200)?;
        assert_eq!(parser.base_size, 1);
        assert_eq!(parser.result_size(), Some(128));

        let mut parser = DeltaHeaderParser::new();
        assert_eq!(
            parser.feed(&[0x01, 0x64], 10, 0, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb)
            ))
        );

        let mut parser = DeltaHeaderParser::new();
        assert_eq!(
            parser.feed(&[0x01, 0x64], 100, 50, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxUnpackedMb)
            ))
        );

        let mut parser = DeltaHeaderParser::new();
        assert_eq!(
            parser.feed(&[0x01, 0x64], 10, 0, 0),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxObjectMb)
            ))
        );

        let mut parser = DeltaHeaderParser::new();
        parser.feed(&[0x01, 0x80], 100, 0, 100)?;
        assert!(!parser.is_complete());
        assert_eq!(parser.result_size(), None);

        let mut parser = DeltaHeaderParser::new();
        assert_eq!(
            parser.feed(&[0x80; 11], 100, 0, 100),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );

        let mut parser = DeltaHeaderParser::new();
        let mut overflow = vec![0x80u8; 9];
        overflow.push(0x02);
        assert_eq!(
            parser.feed(&overflow, 100, 0, 100),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );
        Ok(())
    }

    #[test]
    fn index_v2_parser_reads_valid_large_offset_and_rejects_mismatches() -> TestResult {
        let trailer = [0x11_u8; 20];
        let oid_one = oid_for_index(1);
        let entries = [(oid_one, 12_u64)];
        let bytes = build_index_bytes(&entries, &trailer, 100)?;
        let parsed = parse_pack_index_v2(&bytes, &trailer, 100)?;
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].oid, oid_one);
        assert_eq!(parsed.entries[0].offset, 12);
        assert_eq!(parsed.offset_for_oid(&oid_one), Some(12));

        let large_offset = u64::from(u32::MAX) + 100;
        let large_entries = [(oid_one, large_offset)];
        let large_bytes = build_index_bytes(&large_entries, &trailer, 100)?;
        let parsed_large = parse_pack_index_v2(&large_bytes, &trailer, 100)?;
        assert_eq!(parsed_large.entries[0].offset, large_offset);

        let two_entries = [(oid_for_index(1), 12_u64), (oid_for_index(2), 30_u64)];
        let two_bytes = build_index_bytes(&two_entries, &trailer, 100)?;
        assert_eq!(
            parse_pack_index_v2(&two_bytes, &trailer, 1),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut bad_magic = two_bytes.clone();
        bad_magic[0] = 0;
        assert_eq!(
            parse_pack_index_v2(&bad_magic, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut bad_version = two_bytes.clone();
        bad_version[7] = 1;
        assert_eq!(
            parse_pack_index_v2(&bad_version, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut bad_fanout = two_bytes.clone();
        bad_fanout[8] = 5;
        assert_eq!(
            parse_pack_index_v2(&bad_fanout, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut swapped_oids = two_bytes.clone();
        swapped_oids.swap(8 + 1024, 8 + 1024 + 20);
        assert_eq!(
            parse_pack_index_v2(&swapped_oids, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut bad_pack_checksum = two_bytes.clone();
        let pack_checksum_position = two_bytes.len() - 40;
        bad_pack_checksum[pack_checksum_position] ^= 0xff;
        assert_eq!(
            parse_pack_index_v2(&bad_pack_checksum, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut truncated = two_bytes.clone();
        truncated.pop();
        assert_eq!(
            parse_pack_index_v2(&truncated, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut trailing = two_bytes.clone();
        trailing.push(0);
        assert_eq!(
            parse_pack_index_v2(&trailing, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let duplicate_entries = [(oid_for_index(1), 12_u64), (oid_for_index(2), 12_u64)];
        let duplicate_bytes = build_index_bytes(&duplicate_entries, &trailer, 100)?;
        assert_eq!(
            parse_pack_index_v2(&duplicate_bytes, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        let mut bad_large_index = large_bytes.clone();
        let offset_table = 8 + 1024 + 20 + 4;
        bad_large_index[offset_table..offset_table + 4]
            .copy_from_slice(&0x8000_0005u32.to_be_bytes());
        assert_eq!(
            parse_pack_index_v2(&bad_large_index, &trailer, 100),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        Ok(())
    }

    fn index_for_entries(
        entries: &[EntryRecord],
        trailer: &[u8; 20],
    ) -> Result<ParsedPackIndex, TestError> {
        let index_entries: Vec<([u8; 20], u64)> = entries
            .iter()
            .enumerate()
            .map(|(position, entry)| (oid_for_index(position), entry.offset))
            .collect();
        let bytes = build_index_bytes(&index_entries, trailer, 100)?;
        Ok(parse_pack_index_v2(&bytes, trailer, 100)?)
    }

    #[test]
    fn index_graph_resolves_mixed_depth_and_rejects_missing_bases_and_cycles() -> TestResult {
        let trailer = [0x22_u8; 20];
        let base_only = [EntryRecord {
            offset: 12,
            base: None,
            depth_ingest: Some(0),
        }];
        let index = index_for_entries(&base_only, &trailer)?;
        assert_eq!(resolve_pack_index_graph(&base_only, &index, 0)?, 0);

        let missing_reference = [EntryRecord {
            offset: 12,
            base: Some(EntryBase::Oid([0x99; 20])),
            depth_ingest: None,
        }];
        let index = index_for_entries(&missing_reference, &trailer)?;
        assert_eq!(
            resolve_pack_index_graph(&missing_reference, &index, 50),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );

        let missing_offset = [EntryRecord {
            offset: 12,
            base: Some(EntryBase::Offset(11)),
            depth_ingest: None,
        }];
        let index = index_for_entries(&missing_offset, &trailer)?;
        assert_eq!(
            resolve_pack_index_graph(&missing_offset, &index, 50),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );

        let self_cycle = [EntryRecord {
            offset: 12,
            base: Some(EntryBase::Oid(oid_for_index(0))),
            depth_ingest: None,
        }];
        let index = index_for_entries(&self_cycle, &trailer)?;
        assert_eq!(
            resolve_pack_index_graph(&self_cycle, &index, 50),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );

        let two_cycle = [
            EntryRecord {
                offset: 12,
                base: Some(EntryBase::Oid(oid_for_index(1))),
                depth_ingest: None,
            },
            EntryRecord {
                offset: 30,
                base: Some(EntryBase::Oid(oid_for_index(0))),
                depth_ingest: None,
            },
        ];
        let index = index_for_entries(&two_cycle, &trailer)?;
        assert_eq!(
            resolve_pack_index_graph(&two_cycle, &index, 50),
            Err(PackStagingError::PackRejected(PackRejectionKind::BadDelta))
        );

        let mixed = [
            EntryRecord {
                offset: 12,
                base: None,
                depth_ingest: Some(0),
            },
            EntryRecord {
                offset: 30,
                base: Some(EntryBase::Oid(oid_for_index(0))),
                depth_ingest: None,
            },
            EntryRecord {
                offset: 50,
                base: Some(EntryBase::Offset(30)),
                depth_ingest: None,
            },
            EntryRecord {
                offset: 70,
                base: Some(EntryBase::Oid(oid_for_index(2))),
                depth_ingest: None,
            },
        ];
        let index = index_for_entries(&mixed, &trailer)?;
        assert_eq!(resolve_pack_index_graph(&mixed, &index, 3)?, 3);
        assert_eq!(
            resolve_pack_index_graph(&mixed, &index, 2),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::LimitExceeded(PackLimit::MaxDeltaDepth)
            ))
        );

        let mismatched = [EntryRecord {
            offset: 12,
            base: None,
            depth_ingest: Some(0),
        }];
        let mismatched_index = ParsedPackIndex {
            entries: vec![ParsedIndexEntry {
                oid: oid_for_index(0),
                offset: 13,
            }],
        };
        assert_eq!(
            resolve_pack_index_graph(&mismatched, &mismatched_index, 50),
            Err(PackStagingError::PackRejected(
                PackRejectionKind::StrictValidationFailed
            ))
        );
        Ok(())
    }

    #[test]
    fn staging_component_rejects_pre_existing_file_candidate() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let organization_directory = temporary.path().join(ORGANIZATION_ID);
        fs::create_dir(&organization_directory)?;
        let candidate_name = "0190a000-0000-7000-8000-0000000000aa";
        let candidate = organization_directory.join(candidate_name);
        fs::write(&candidate, b"pre-existing file")?;
        let result = create_guarded_staging_directory(&organization_directory, |_attempt| {
            candidate_name.to_string()
        });
        assert_eq!(
            result.err(),
            Some(PackStagingError::Io("staging directory"))
        );
        assert_eq!(fs::read(&candidate)?, b"pre-existing file");
        fs::remove_file(&candidate)?;
        let (staging_directory, guard) =
            create_guarded_staging_directory(&organization_directory, |_attempt| {
                candidate_name.to_string()
            })?;
        assert_eq!(staging_directory, candidate);
        assert!(staging_directory.is_dir());
        drop(guard);
        assert!(!staging_directory.exists());
        assert!(!organization_directory.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn staging_component_rejects_pre_existing_symlink_candidate() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let organization_directory = temporary.path().join(ORGANIZATION_ID);
        fs::create_dir(&organization_directory)?;
        let candidate_name = "0190a000-0000-7000-8000-0000000000ab";
        let candidate = organization_directory.join(candidate_name);
        let target = temporary.path().join("symlink-target");
        fs::create_dir(&target)?;
        std::os::unix::fs::symlink(&target, &candidate)?;
        let result = create_guarded_staging_directory(&organization_directory, |_attempt| {
            candidate_name.to_string()
        });
        assert_eq!(
            result.err(),
            Some(PackStagingError::Io("staging directory"))
        );
        assert!(candidate.symlink_metadata()?.file_type().is_symlink());
        assert!(target.is_dir());
        Ok(())
    }

    #[test]
    fn staging_component_collision_retry_exhausts_after_eight_attempts() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let organization_directory = temporary.path().join(ORGANIZATION_ID);
        fs::create_dir(&organization_directory)?;
        for attempt in 0..STAGING_COLLISION_RETRIES {
            fs::create_dir(organization_directory.join(format!("collision-{attempt}")))?;
        }
        let mut attempts = 0_usize;
        let result = create_guarded_staging_directory(&organization_directory, |attempt| {
            attempts += 1;
            format!("collision-{attempt}")
        });
        assert_eq!(
            result.err(),
            Some(PackStagingError::Io("create staging directory"))
        );
        assert_eq!(attempts, STAGING_COLLISION_RETRIES);
        for attempt in 0..STAGING_COLLISION_RETRIES {
            assert!(
                organization_directory
                    .join(format!("collision-{attempt}"))
                    .is_dir()
            );
        }
        Ok(())
    }

    #[test]
    fn staging_creation_failure_removes_newly_created_organization_directory() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let organization_directory = temporary.path().join(ORGANIZATION_ID);
        let result = create_guarded_staging_directory(&organization_directory, |_attempt| {
            "missing/nested/candidate".to_string()
        });
        assert_eq!(
            result.err(),
            Some(PackStagingError::Io("create staging directory"))
        );
        assert!(!organization_directory.exists());
        Ok(())
    }

    #[test]
    fn concurrent_organization_directory_removal_retries_without_failure() -> TestResult {
        use std::sync::Barrier;

        let temporary = tempfile::tempdir()?;
        let organization_directory = temporary.path().join(ORGANIZATION_ID);
        fs::create_dir(&organization_directory)?;
        let candidate_name = "0190a000-0000-7000-8000-0000000000ac";
        let barrier = Barrier::new(2);
        let (staging_directory, guard) =
            thread::scope(|scope| -> Result<(PathBuf, StagingGuard), TestError> {
                let remover = scope.spawn(|| -> Result<(), io::Error> {
                    barrier.wait();
                    match fs::remove_dir(&organization_directory) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                    barrier.wait();
                    Ok(())
                });
                let created =
                    create_guarded_staging_directory(&organization_directory, |attempt| {
                        if attempt == 0 {
                            barrier.wait();
                            barrier.wait();
                        }
                        candidate_name.to_string()
                    });
                remover
                    .join()
                    .map_err(|_| io::Error::other("remover thread panicked"))??;
                Ok(created?)
            })?;
        assert_eq!(
            staging_directory,
            organization_directory.join(candidate_name)
        );
        assert!(staging_directory.is_dir());
        assert!(organization_directory.is_dir());
        drop(guard);
        assert!(!staging_directory.exists());
        assert!(!organization_directory.exists());
        Ok(())
    }
}
