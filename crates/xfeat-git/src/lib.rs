#![forbid(unsafe_code)]

//! Host-side Git primitives for the `XF-7` spike.
//!
//! - [`materialize`] hydrates a repository snapshot without host `git checkout`,
//!   external filters/hooks, or path traversal through symlinks.
//! - [`branch`] implements the strict expected-refname rules.
//! - [`gateway`] validates `git-receive-pack` updates and publishes with
//!   `--force-with-lease`.
//! - [`lfs`] applies the LFS `href` SSRF policy and strips credentials on
//!   third-party hosts.
//! - [`pkt_line`] parses the bounded `git-receive-pack` advertisement and
//!   command list and rejects protocol-phase violations before pack reading.
//! - [`pack_staging`] stages admitted pack streams in an isolated
//!   organization-scoped temporary object store with streaming limits, host
//!   `git index-pack --strict` validation and cleanup.

use std::fmt;

use crate::pkt_line::ProtocolRejection;

pub mod branch;
pub mod gateway;
pub mod lfs;
pub mod materialize;
pub mod pack_staging;
pub mod pkt_line;

/// Unified error category for the `xfeat-git` spike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitError {
    InvalidBranchInput,
    InvalidRefname(String),
    ProtectedRef(String),
    RefMappingMismatch { expected: String, actual: String },
    PushOptionsRejected,
    DeletionRejected,
    BindingMismatch(&'static str),
    NonFastForward(String),
    CommitIdentityRejected(String),
    SignatureRequired(String),
    SignatureInvalid(String),
    UpstreamPushFailed(String),
    PushLockBusy,
    MaterializeDestinationNotEmpty,
    ArchiveTooLarge,
    UnsafeArchiveEntry(String),
    SymlinkEscapesRoot(String),
    DuplicateArchiveEntry(String),
    UnsupportedArchiveEntry(String),
    GitCommandFailed { program: String, message: String },
    Io(String),
    InvalidLfsHref(String),
    LfsSsrfBlocked(String),
    LfsRedirectBlocked(u16),
    InvalidConfig(String),
    ProtocolViolation(ProtocolRejection),
    PackStaging(crate::pack_staging::PackStagingError),
}

impl fmt::Display for GitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBranchInput => formatter.write_str("invalid branch input"),
            Self::InvalidRefname(refname) => write!(formatter, "invalid refname: {refname}"),
            Self::ProtectedRef(refname) => {
                write!(formatter, "protected or forbidden ref: {refname}")
            }
            Self::RefMappingMismatch { expected, actual } => {
                write!(
                    formatter,
                    "ref mapping mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PushOptionsRejected => formatter.write_str("git push options are rejected"),
            Self::DeletionRejected => formatter.write_str("branch deletion is rejected"),
            Self::BindingMismatch(field) => write!(formatter, "gateway binding mismatch: {field}"),
            Self::NonFastForward(reason) => write!(formatter, "non-fast-forward push: {reason}"),
            Self::CommitIdentityRejected(reason) => {
                write!(formatter, "commit identity rejected: {reason}")
            }
            Self::SignatureRequired(oid) => write!(formatter, "commit {oid} is not signed"),
            Self::SignatureInvalid(oid) => {
                write!(formatter, "commit {oid} has an invalid signature")
            }
            Self::UpstreamPushFailed(reason) => write!(formatter, "upstream push failed: {reason}"),
            Self::PushLockBusy => formatter.write_str("push lock is busy"),
            Self::MaterializeDestinationNotEmpty => {
                formatter.write_str("materialization destination is not empty")
            }
            Self::ArchiveTooLarge => formatter.write_str("git archive exceeds limits"),
            Self::UnsafeArchiveEntry(reason) => write!(formatter, "unsafe archive entry: {reason}"),
            Self::SymlinkEscapesRoot(target) => {
                write!(formatter, "symlink escapes workspace root: {target}")
            }
            Self::DuplicateArchiveEntry(path) => {
                write!(formatter, "duplicate archive entry: {path}")
            }
            Self::UnsupportedArchiveEntry(reason) => {
                write!(formatter, "unsupported archive entry: {reason}")
            }
            Self::GitCommandFailed { program, message } => {
                write!(formatter, "{program} failed: {message}")
            }
            Self::Io(reason) => write!(formatter, "io error: {reason}"),
            Self::InvalidLfsHref(reason) => write!(formatter, "invalid LFS href: {reason}"),
            Self::LfsSsrfBlocked(reason) => write!(formatter, "LFS SSRF blocked: {reason}"),
            Self::LfsRedirectBlocked(status) => {
                write!(formatter, "LFS redirect blocked: status {status}")
            }
            Self::InvalidConfig(reason) => write!(formatter, "invalid gateway config: {reason}"),
            Self::ProtocolViolation(rejection) => write!(
                formatter,
                "receive-pack protocol violation: {}",
                rejection.kind().as_str()
            ),
            Self::PackStaging(error) => write!(formatter, "pack staging failed: {error}"),
        }
    }
}

impl std::error::Error for GitError {}

impl From<std::io::Error> for GitError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<ProtocolRejection> for GitError {
    fn from(rejection: ProtocolRejection) -> Self {
        Self::ProtocolViolation(rejection)
    }
}

impl From<crate::pack_staging::PackStagingError> for GitError {
    fn from(error: crate::pack_staging::PackStagingError) -> Self {
        Self::PackStaging(error)
    }
}
