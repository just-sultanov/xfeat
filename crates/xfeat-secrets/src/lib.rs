#![forbid(unsafe_code)]

//! Production host-side Secretless Egress Proxy and `SecretRedactor`
//! primitives implemented by `XF-26` on top of the `XF-6` spike design.
//!
//! ADR-0012 requires a host-side Egress Proxy with one listener per
//! `(run_id, binding_id)`, bound to `(run_id, binding_id, fencing_token, peer identity)`.
//! The guest never receives a raw secret: it sends a request through its own
//! listener, the proxy strips guest-supplied authorization headers, resolves
//! DNS itself, rejects any non-global address, pins the verified IP, opens TLS
//! with the configured upstream host name (`SNI`/`Host`/certificate check),
//! injects the secret header, and refuses `3xx` redirects.

pub mod dns;
pub mod git_audit;
pub mod git_commit;
pub mod hooks;
pub mod listener;
pub mod mitm;
pub mod proxy;
pub mod redactor;
pub mod secret_backend;
pub mod ssh_bot_keys;
pub mod ssh_signing;
pub mod tls;
pub mod transport;

use std::fmt;

pub use dns::{
    DestinationPolicy, IpResolver, SystemIpResolver, is_global_ip, resolve_and_pin,
    resolve_and_pin_with_policy,
};
pub use git_audit::{
    GitAuditAction, GitAuditAlgorithm, GitAuditDecision, GitAuditDestinationClass, GitAuditError,
    GitAuditEvent, GitAuditHook, GitAuditKeyStatus, GitAuditMetadata, GitAuditReasonCode,
    GitAuditResourceType, MAX_REFNAME_BYTES, NoopGitAuditHook,
};
pub use git_commit::{
    CommitPerson, CommitSignatureHeader, CommitTimestamp, GIT_COMMIT_SHA1_OID_HEX_LEN, GitCommit,
    GitCommitError, GitCommitSignatureError, MAX_COMMIT_OBJECT_BYTES, UnknownCommitHeader,
    parse_git_commit, verify_git_commit_signature,
};
pub use hooks::{EgressRequestHooks, NoopEgressHooks, RequestMetadata, ResponseMetadata};
pub use listener::{
    ListenerError, ListenerKey, ListenerManager, ProxyFrontend, RunBindingConfig, RunBindingPlan,
    RunProxyConfig, RunProxyRuntime, SecretProxyMode,
};
pub use mitm::{
    CA_BUNDLE_ENV_VARS, CA_BUNDLE_FILE_NAME, CA_BUNDLE_MOUNT_PATH, CaBundleFile, EphemeralCaMitm,
    RunCaAuthority, materialize_ca_bundle,
};
pub use proxy::{
    ListenerBinding, PeerIdentity, SecretHeader, SecretValue, SecretlessProxy, SocketDialer,
    SystemSocketDialer, TransportPeer, UpstreamTarget,
};
pub use redactor::{
    DEFAULT_JWT_MIN_HEADER_BYTES, DEFAULT_JWT_MIN_PAYLOAD_BYTES, DEFAULT_JWT_MIN_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_BYTES, DEFAULT_MAX_PEM_HEADER_BYTES, DEFAULT_MIN_TOKEN_SUFFIX_BYTES,
    RedactingStream, RedactingWriter, RedactorError, SECRET_REDACTION_MARKER, SecretRedactor,
    SecretRedactorConfig,
};
pub use secret_backend::{
    AES_256_KEY_BYTES, EncryptedSecret, GCM_NONCE_BYTES, GCM_TAG_BYTES, PgEnvelopeSecretBackend,
    PlaintextSecret, SecretAad, SecretBackend, SecretBackendError, WRAPPED_DEK_BYTES, generate_dek,
    key_version_from_i32, open_self_contained_bytes, seal_self_contained_bytes,
    unwrap_subject_s3_key, wrap_subject_s3_key,
};
pub use ssh_bot_keys::{
    BotKeyRing, BotKeyRotationClaim, BotKeyRotationOutcome, BotKeyRotationRequest, BotKeyStore,
    BotKeyStoreSnapshot, BotKeyStoreTransition, DEFAULT_BOT_KEY_OVERLAP_DAYS, InMemoryBotKeyStore,
    KEY_ALGORITHM_ED25519, MAX_BOT_KEY_OVERLAP_DAYS, MIN_BOT_KEY_OVERLAP_DAYS, SSHSIG_HASH_SHA512,
    SshBotKeyAlgorithm, SshBotKeyError, SshBotKeyHashAlgorithm, SshBotKeyRecord,
    SshBotKeyRejection, SshBotKeySigningHandle, SshBotKeySigningKey, SshBotKeyStatus,
    SshBotKeyStoreError, SshBotKeyVerificationError, SshBotKeyVerificationSet,
};
pub use ssh_signing::{
    BotSigningKey, ChangeSetState, CommitIdentity, ParsedCommit, SIGN_ERROR_MAGIC,
    SIGN_REQUEST_MAGIC, SIGN_RESPONSE_MAGIC, SignedSignature, SigningBinding, SigningPolicy,
    SigningRequest, SshSigningError, SshSigningProxy, armor_sshsig, base64_decode, base64_encode,
    decode_signature_response, decode_sshsig_armor, encode_signing_request,
    parse_commit_for_signing, sshsig_embedded_public_key_blob, verify_ssh_git_signature,
    verify_ssh_git_signature_with_key_set,
};
pub use tls::TlsClient;
#[cfg(unix)]
pub use transport::UnixGatewayListener;
pub use transport::{
    AcceptedConnection, GATEWAY_TOKEN_PREFIX, ProxyStream, TransportError, TransportKind,
    TransportListener, TransportPeerObservation, authorize_unix_gateway_uid, authorize_vsock_peer,
    bind_transport,
};

/// Prefix reserved for Secretless Proxy placeholders (`docs/architecture/api-contracts.md`).
pub const SECRET_REFERENCE_PLACEHOLDER_PREFIX: &str = "__XFEAT_SECRET_REFERENCE_";
/// Environment variable used by Anthropic/Claude Code clients for `base_url_rewrite`.
pub const ANTHROPIC_BASE_URL_ENV: &str = "ANTHROPIC_BASE_URL";
/// Environment variable used by OpenAI-compatible clients for `base_url_rewrite`.
pub const OPENAI_BASE_URL_ENV: &str = "OPENAI_BASE_URL";

/// Stable, secret-free error categories for the egress proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressError {
    InvalidRequest(&'static str),
    BindingMismatch(&'static str),
    MethodNotAllowed,
    PathNotAllowed,
    InvalidUpstream(&'static str),
    ResolveFailed(String),
    NoGlobalAddress,
    NonGlobalAddress(String),
    PlatformDeniedAddress(String),
    RequestDenied,
    ConnectFailed(String),
    Tls(String),
    InvalidUpstreamResponse(&'static str),
    RedirectBlocked(u16),
    SecretLeakBlocked,
    ResponseTooLarge,
    Io(String),
}

impl fmt::Display for EgressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(reason) => write!(formatter, "invalid request: {reason}"),
            Self::BindingMismatch(field) => write!(formatter, "binding mismatch: {field}"),
            Self::MethodNotAllowed => formatter.write_str("method not allowed"),
            Self::PathNotAllowed => formatter.write_str("path not allowed"),
            Self::InvalidUpstream(reason) => write!(formatter, "invalid upstream: {reason}"),
            Self::ResolveFailed(reason) => write!(formatter, "resolve failed: {reason}"),
            Self::NoGlobalAddress => formatter.write_str("no global address"),
            Self::NonGlobalAddress(address) => {
                write!(formatter, "non-global address blocked: {address}")
            }
            Self::PlatformDeniedAddress(address) => {
                write!(formatter, "platform-denied address blocked: {address}")
            }
            Self::RequestDenied => formatter.write_str("request denied by egress hook"),
            Self::ConnectFailed(reason) => write!(formatter, "connect failed: {reason}"),
            Self::Tls(reason) => write!(formatter, "tls failed: {reason}"),
            Self::InvalidUpstreamResponse(reason) => {
                write!(formatter, "invalid upstream response: {reason}")
            }
            Self::RedirectBlocked(status) => {
                write!(formatter, "upstream redirect blocked: status {status}")
            }
            Self::SecretLeakBlocked => formatter.write_str("upstream response contained a secret"),
            Self::ResponseTooLarge => formatter.write_str("upstream response too large"),
            Self::Io(reason) => write!(formatter, "io error: {reason}"),
        }
    }
}

impl std::error::Error for EgressError {}

impl From<std::io::Error> for EgressError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}
