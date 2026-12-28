#![forbid(unsafe_code)]

//! XFeat Control Plane library core.
//!
//! `XF-17` provides the idempotent `WormAuditExporter` and its signed segment /
//! hash-chain verifier. Scheduling under `leader_leases` and the other
//! background loops are wired by `XF-18`.

pub mod worm_audit;

pub use worm_audit::{
    AUDIT_CHAIN_SCHEMA_VERSION, AUDIT_GENESIS_HASH, AUDIT_SEGMENT_MAX_EVENTS, AUDIT_WORM_BUCKET,
    AuditChainEvent, AuditChainRecord, AuditError, AuditExportPass, AuditExportReport,
    AuditKeyRing, AuditSegmentManifest, AuditSegmentManifestPayload, SegmentExport,
    VerifiedAuditChain, VerifiedAuditSegment, WORM_AUDIT_EXPORT_INTERVAL, WormAuditExporter,
    audit_manifest_key, audit_segment_key, verify_chain_segments, verify_exported_chain,
    verify_segment,
};
