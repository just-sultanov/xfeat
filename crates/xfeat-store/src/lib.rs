#![forbid(unsafe_code)]

pub mod blobs;
pub mod s3;
pub mod tenant_context;
pub mod worm;

pub use blobs::{
    decrypt_blob, encrypt_blob, generate_subject_dek, unwrap_subject_dek, wrap_subject_dek,
};
pub use s3::{
    ListObjectsResult, ObjectLockConfiguration, ObjectRetention, S3Client, S3Config, S3Error,
    S3Response,
};
pub use tenant_context::{TenantContext, TenantContextSigner};
pub use worm::{
    ErasureLedger, LedgerEvent, LedgerEventPayload, LedgerReceipt, LedgerStage,
    SignedSegmentManifest, VerifyError,
};
