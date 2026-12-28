#![forbid(unsafe_code)]

//! Runtime session snapshot primitives for the XF-8 pause/resume spike.
//!
//! The spike models an agent session as the writable workspace
//! `/workspace/rw` plus serialized transcript/ACP state. The snapshot is a
//! deterministic tar archive with strict path and size validation; the worker
//! encrypts the archive with the subject DEK before uploading it to S3.

pub mod snapshot;

pub use snapshot::{
    LimitKind, PackedSnapshot, SessionSnapshot, SnapshotError, SnapshotLimits, pack_snapshot,
    unpack_snapshot,
};
