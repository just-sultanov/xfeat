//! Signing-only SSH proxy for Git commit signing (`XF-7` spike).
//!
//! The guest runs a `gpg.ssh.program` stub that forwards the raw Git commit
//! object over a host transport (`vsock` or the gVisor host Unix gateway).
//! The host proxy holds the bot key, checks the transport peer and fencing
//! epoch, parses the raw commit, enforces the trusted author/committer,
//! parent, target-reference and `ChangeSet` policy, and only then computes a
//! `SSHSIG` signature in the `git` namespace. The key never enters the guest.

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::git_audit::{
    GitAuditAction, GitAuditAlgorithm, GitAuditDecision, GitAuditEvent, GitAuditHook,
    GitAuditKeyStatus, GitAuditMetadata, GitAuditReasonCode, GitAuditResourceType,
    is_canonical_uuid_v7,
};
use crate::git_commit::parse_git_commit;
use crate::proxy::{PeerIdentity, TransportPeer};
use crate::ssh_bot_keys::{
    SshBotKeyRecord, SshBotKeySigningHandle, SshBotKeySigningKey, SshBotKeyStatus,
    SshBotKeyVerificationError, SshBotKeyVerificationSet,
};

/// Only the `git` `SSHSIG` namespace is supported.
pub const SSH_SIGNATURE_NAMESPACE_GIT: &str = "git";
/// Magic prefix of every binary `SSHSIG` blob and signed preimage.
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
/// Extra framing bytes read past the commit and target-reference limits.
const SIGN_REQUEST_FRAMING_SLACK: usize = 8;
/// Magic prefix of the signing-only guest request.
pub const SIGN_REQUEST_MAGIC: &[u8] = b"XFSIGN1\n";
/// Magic prefix of a successful signature response.
pub const SIGN_RESPONSE_MAGIC: &[u8] = b"XFSIG1\n";
/// Magic prefix of an error response.
pub const SIGN_ERROR_MAGIC: &[u8] = b"XFERR1\n";
pub use crate::git_commit::MAX_COMMIT_OBJECT_BYTES;
/// Upper bound for the target reference carried in a signing request.
pub const MAX_TARGET_REFERENCE_BYTES: usize = 512;
/// The all-zero Git object ID, rejected for commit tree/parent OIDs and expected parents.
const ZERO_OID: &str = "0000000000000000000000000000000000000000";
/// Static fail-closed error text when the audit hook is absent or refuses the allow event.
const AUDIT_SINK_UNAVAILABLE: &str = "audit sink unavailable";

/// Errors returned by the SSH signing proxy and its SSHSIG helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshSigningError {
    BindingMismatch(&'static str),
    InvalidPolicy(&'static str),
    UnsupportedOperation(&'static str),
    InvalidRequest(&'static str),
    RequestTooLarge,
    NotCommitObject,
    ExistingSignature,
    InvalidCommit(&'static str),
    ParentMismatch,
    TargetReferenceMismatch,
    IdentityMismatch(&'static str),
    ChangeSetNotOpen,
    SignatureInvalid,
    RandomSourceFailed,
    Io(String),
}

impl fmt::Display for SshSigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindingMismatch(reason) => write!(formatter, "binding mismatch: {reason}"),
            Self::InvalidPolicy(reason) => write!(formatter, "invalid signing policy: {reason}"),
            Self::UnsupportedOperation(reason) => {
                write!(formatter, "unsupported operation: {reason}")
            }
            Self::InvalidRequest(reason) => write!(formatter, "invalid signing request: {reason}"),
            Self::RequestTooLarge => formatter.write_str("signing request too large"),
            Self::NotCommitObject => formatter.write_str("only Git commit objects can be signed"),
            Self::ExistingSignature => formatter.write_str("commit already carries a signature"),
            Self::InvalidCommit(reason) => write!(formatter, "invalid commit object: {reason}"),
            Self::ParentMismatch => formatter.write_str("commit parent does not match policy"),
            Self::TargetReferenceMismatch => {
                formatter.write_str("target reference does not match policy")
            }
            Self::IdentityMismatch(role) => {
                write!(formatter, "{role} identity does not match trusted policy")
            }
            Self::ChangeSetNotOpen => formatter.write_str("ChangeSet is not open for signing"),
            Self::SignatureInvalid => formatter.write_str("SSHSIG signature verification failed"),
            Self::RandomSourceFailed => formatter.write_str("OS CSPRNG failed"),
            Self::Io(reason) => write!(formatter, "io error: {reason}"),
        }
    }
}

impl std::error::Error for SshSigningError {}

impl From<std::io::Error> for SshSigningError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// Trusted Git author/committer identity derived host-side from the verified user/bot and policy.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitIdentity {
    pub name: String,
    pub email: String,
}

impl fmt::Debug for CommitIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CommitIdentity(<redacted>)")
    }
}

impl CommitIdentity {
    pub fn new(name: impl Into<String>, email: impl Into<String>) -> Result<Self, SshSigningError> {
        let name = name.into();
        let email = email.into();
        let forbidden = |value: &str| {
            value
                .chars()
                .any(|character| matches!(character, '<' | '>' | '\n' | '\r' | '\0'))
        };
        if name.is_empty() || forbidden(&name) {
            return Err(SshSigningError::InvalidPolicy("invalid identity name"));
        }
        if email.is_empty() || forbidden(&email) {
            return Err(SshSigningError::InvalidPolicy("invalid identity email"));
        }
        Ok(Self { name, email })
    }
}

/// State of the `ChangeSet` linked to the run. Only an open change set may sign/publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSetState {
    Open,
    Closed,
    Superseded,
}

/// Host-side signing policy for one run/binding.
#[derive(Clone)]
pub struct SigningPolicy {
    pub organization_id: String,
    pub repository_id: String,
    pub run_id: String,
    /// Zero-based `run_queue.attempt` (`0` on first attempt).
    pub attempt: u32,
    pub expected_refname: String,
    /// Exact ordered parent OIDs expected for the commit (empty for a root commit).
    pub expected_parents: Vec<String>,
    pub trusted_author_identity: CommitIdentity,
    pub trusted_committer_identity: CommitIdentity,
    pub change_set_id: String,
    pub change_set_state: ChangeSetState,
}

impl fmt::Debug for SigningPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningPolicy(<redacted>)")
    }
}

impl SigningPolicy {
    pub fn validate(&self) -> Result<(), SshSigningError> {
        if !is_canonical_uuid_v7(&self.organization_id) {
            return Err(SshSigningError::InvalidPolicy("invalid organization_id"));
        }
        if !is_canonical_uuid_v7(&self.repository_id) {
            return Err(SshSigningError::InvalidPolicy("invalid repository_id"));
        }
        if !is_canonical_uuid_v7(&self.run_id) {
            return Err(SshSigningError::InvalidPolicy("invalid run_id"));
        }
        if !is_canonical_uuid_v7(&self.change_set_id) {
            return Err(SshSigningError::InvalidPolicy("invalid change_set_id"));
        }
        if !is_canonical_expected_refname(&self.expected_refname, &self.run_id, self.attempt) {
            return Err(SshSigningError::InvalidPolicy("invalid expected_refname"));
        }
        if CommitIdentity::new(
            self.trusted_author_identity.name.clone(),
            self.trusted_author_identity.email.clone(),
        )
        .is_err()
        {
            return Err(SshSigningError::InvalidPolicy(
                "invalid trusted author identity",
            ));
        }
        if CommitIdentity::new(
            self.trusted_committer_identity.name.clone(),
            self.trusted_committer_identity.email.clone(),
        )
        .is_err()
        {
            return Err(SshSigningError::InvalidPolicy(
                "invalid trusted committer identity",
            ));
        }
        for oid in &self.expected_parents {
            if !is_git_oid_hex(oid) || oid == ZERO_OID {
                return Err(SshSigningError::InvalidPolicy(
                    "invalid expected parent OID",
                ));
            }
        }
        Ok(())
    }
}

/// Transport binding for one signing-only proxy listener.
#[derive(Clone)]
pub struct SigningBinding {
    pub run_id: String,
    pub expected_refname: String,
    /// Non-negative fencing epoch; peer tokens must match its canonical decimal form.
    pub fencing_token: i64,
    pub peer_identity: PeerIdentity,
    pub policy: SigningPolicy,
}

impl fmt::Debug for SigningBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningBinding(<redacted>)")
    }
}

impl SigningBinding {
    pub fn allows(&self, peer: &TransportPeer) -> Result<(), SshSigningError> {
        if peer.identity != self.peer_identity {
            return Err(SshSigningError::BindingMismatch("peer identity"));
        }
        if peer.fencing_token != self.fencing_token.to_string() {
            return Err(SshSigningError::BindingMismatch("fencing token"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), SshSigningError> {
        if !is_canonical_uuid_v7(&self.run_id) {
            return Err(SshSigningError::InvalidPolicy("invalid run_id"));
        }
        if self.fencing_token < 0 {
            return Err(SshSigningError::InvalidPolicy("invalid fencing token"));
        }
        if self.policy.run_id != self.run_id
            || self.policy.expected_refname != self.expected_refname
        {
            return Err(SshSigningError::InvalidPolicy(
                "policy does not match transport binding",
            ));
        }
        self.policy.validate()
    }
}

fn is_canonical_attempt(value: &str) -> bool {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if value.len() > 1 && value.starts_with('0') {
        return false;
    }
    value.parse::<u32>().is_ok()
}

fn is_valid_refname_component(component: &str) -> bool {
    !component.is_empty()
        && !component.starts_with('.')
        && !component.ends_with('.')
        && !component.ends_with(".lock")
        && !component.contains("..")
        && !component.contains("@{")
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn is_canonical_expected_refname(value: &str, run_id: &str, attempt: u32) -> bool {
    if value.len() > crate::git_audit::MAX_REFNAME_BYTES || !value.is_ascii() {
        return false;
    }
    let components: Vec<&str> = value.split('/').collect();
    if components.len() != 7
        || components[0] != "refs"
        || components[1] != "heads"
        || components[2] != "agent"
    {
        return false;
    }
    if !is_canonical_uuid_v7(components[3]) || !is_canonical_uuid_v7(components[4]) {
        return false;
    }
    if components[4] != run_id {
        return false;
    }
    if !is_canonical_attempt(components[5]) {
        return false;
    }
    if components[5].parse::<u32>().ok() != Some(attempt) {
        return false;
    }
    is_valid_refname_component(components[6])
}

/// Bounded safe `allowed_signers` principal matching the key-ring email rule.
pub(crate) fn is_safe_allowed_signers_principal(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'@' | b'+' | b'-'
            )
        })
}

/// Host-side Ed25519 bot key. It is used only for `SSHSIG` signatures in the `git` namespace.
pub struct BotSigningKey {
    identity: String,
    key_id: Uuid,
    signing: SshBotKeySigningKey,
}

impl fmt::Debug for BotSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BotSigningKey")
            .field("identity", &"<redacted>")
            .field("signing_key", &self.signing)
            .finish()
    }
}

impl BotSigningKey {
    /// Loads a bot key from a 32-byte Ed25519 seed that stays on the host.
    pub fn from_seed(identity: impl Into<String>, seed: [u8; 32]) -> Result<Self, SshSigningError> {
        // Keep the local seed copy inside `Zeroizing` so every return path
        // (including an invalid signer identity) wipes it before the frame exits.
        let seed = Zeroizing::new(seed);
        let identity = identity.into();
        if !is_safe_allowed_signers_principal(&identity) {
            return Err(SshSigningError::InvalidPolicy("invalid signer identity"));
        }
        let signing = SshBotKeySigningKey::from_seed(*seed)
            .map_err(|_| SshSigningError::InvalidPolicy("invalid signer key material"))?;
        Ok(Self {
            identity,
            key_id: Uuid::now_v7(),
            signing,
        })
    }

    /// Generates a fresh random key on the host from the OS CSPRNG.
    pub fn generate(identity: impl Into<String>) -> Result<Self, SshSigningError> {
        let identity = identity.into();
        if !is_safe_allowed_signers_principal(&identity) {
            return Err(SshSigningError::InvalidPolicy("invalid signer identity"));
        }
        let signing =
            SshBotKeySigningKey::generate().map_err(|_| SshSigningError::RandomSourceFailed)?;
        Ok(Self {
            identity,
            key_id: Uuid::now_v7(),
            signing,
        })
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Canonical UUIDv7 identifier used only in records and audit metadata.
    pub fn key_id(&self) -> Uuid {
        self.key_id
    }

    pub fn public_key_blob(&self) -> Vec<u8> {
        self.signing.public_key_blob()
    }

    pub fn public_key_base64(&self) -> String {
        base64_encode(&self.public_key_blob())
    }

    /// Returns an `allowed_signers` line restricted to the `git` namespace.
    pub fn allowed_signers_line(&self) -> String {
        format!(
            "{} namespaces=\"{}\" ssh-ed25519 {}\n",
            self.identity,
            SSH_SIGNATURE_NAMESPACE_GIT,
            self.public_key_base64()
        )
    }

    /// Signs an `SSHSIG` payload in the `git` namespace.
    pub fn sign_sshsig(&self, payload: &[u8]) -> Vec<u8> {
        self.signing.sign_sshsig(payload)
    }

    pub fn sign_git_payload(&self, payload: &[u8]) -> SignedSignature {
        self.signing.sign_git_payload(payload)
    }
}

/// Serialized signature returned to the guest stub.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedSignature {
    pub binary: Vec<u8>,
    pub armor: String,
}

impl fmt::Debug for SignedSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedSignature")
            .field("binary_bytes", &self.binary.len())
            .field("armor_bytes", &self.armor.len())
            .finish()
    }
}

fn sshsig_signed_data(payload: &[u8]) -> Vec<u8> {
    let digest = Sha512::digest(payload);
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(SSHSIG_MAGIC);
    ssh_string(&mut signed_data, SSH_SIGNATURE_NAMESPACE_GIT.as_bytes());
    ssh_string(&mut signed_data, b"");
    ssh_string(&mut signed_data, b"sha512");
    ssh_string(&mut signed_data, &digest);
    signed_data
}

pub(crate) fn ed25519_public_key_blob(verifying_key: &VerifyingKey) -> Vec<u8> {
    let verifying = verifying_key.to_bytes();
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &verifying);
    blob
}

pub(crate) fn sign_sshsig_blob(signing_key: &SigningKey, payload: &[u8]) -> Vec<u8> {
    let signed_data = sshsig_signed_data(payload);
    let signature: Signature = signing_key.sign(&signed_data);
    let mut signature_blob = Vec::new();
    ssh_string(&mut signature_blob, b"ssh-ed25519");
    ssh_string(&mut signature_blob, &signature.to_bytes());

    let public_key_blob = ed25519_public_key_blob(&signing_key.verifying_key());
    let mut output = Vec::new();
    output.extend_from_slice(SSHSIG_MAGIC);
    output.extend_from_slice(&1_u32.to_be_bytes());
    ssh_string(&mut output, &public_key_blob);
    ssh_string(&mut output, SSH_SIGNATURE_NAMESPACE_GIT.as_bytes());
    ssh_string(&mut output, b"");
    ssh_string(&mut output, b"sha512");
    ssh_string(&mut output, &signature_blob);
    output
}

fn verify_sshsig_parts(
    embedded_public_key: &[u8],
    signature_wrapper: &[u8],
    payload: &[u8],
) -> Result<(), SshSigningError> {
    let signature_bytes = decode_ed25519_signature(signature_wrapper)?;
    let verifying_bytes = decode_ed25519_public_key(embedded_public_key)?;
    let verifying = VerifyingKey::from_bytes(&verifying_bytes)
        .map_err(|_| SshSigningError::SignatureInvalid)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let signed_data = sshsig_signed_data(payload);
    verifying
        .verify_strict(&signed_data, &signature)
        .map_err(|_| SshSigningError::SignatureInvalid)
}

/// Verifies an `SSHSIG` blob in the `git` namespace against a host bot public key blob.
pub fn verify_ssh_git_signature(
    public_key_blob: &[u8],
    payload: &[u8],
    signature_blob: &[u8],
) -> Result<(), SshSigningError> {
    let (embedded_public_key, signature_wrapper) = decode_sshsig_envelope_parts(signature_blob)?;
    if embedded_public_key != public_key_blob {
        return Err(SshSigningError::SignatureInvalid);
    }
    verify_sshsig_parts(embedded_public_key, signature_wrapper, payload)
}

/// Verifies an `SSHSIG` blob against the allowed keys in a verification set,
/// selecting the key by public key blob and returning its record.
pub fn verify_ssh_git_signature_with_key_set(
    verification_keys: &SshBotKeyVerificationSet,
    payload: &[u8],
    signature_blob: &[u8],
) -> Result<SshBotKeyRecord, SshBotKeyVerificationError> {
    let (embedded_public_key, signature_wrapper) = decode_sshsig_envelope_parts(signature_blob)
        .map_err(|_| SshBotKeyVerificationError::SignatureInvalid)?;
    let record = verification_keys
        .get_by_public_key_blob(embedded_public_key)
        .ok_or(SshBotKeyVerificationError::KeyNotAllowed)?;
    verify_sshsig_parts(embedded_public_key, signature_wrapper, payload)
        .map_err(|_| SshBotKeyVerificationError::SignatureInvalid)?;
    Ok(record.clone())
}

/// Returns the embedded canonical public key blob from an `SSHSIG` envelope.
pub fn sshsig_embedded_public_key_blob(signature_blob: &[u8]) -> Result<&[u8], SshSigningError> {
    decode_sshsig_envelope_parts(signature_blob).map(|(embedded_public_key, _)| embedded_public_key)
}

fn decode_sshsig_envelope_parts(signature_blob: &[u8]) -> Result<(&[u8], &[u8]), SshSigningError> {
    let Some(mut cursor) = signature_blob.strip_prefix(SSHSIG_MAGIC) else {
        return Err(SshSigningError::SignatureInvalid);
    };
    let version = read_u32(&mut cursor)?;
    if version != 1 {
        return Err(SshSigningError::SignatureInvalid);
    }
    let embedded_pubkey = read_ssh_string(&mut cursor)?;
    let namespace = read_ssh_string(&mut cursor)?;
    let reserved = read_ssh_string(&mut cursor)?;
    let hash_algorithm = read_ssh_string(&mut cursor)?;
    let signature_wrapper = read_ssh_string(&mut cursor)?;
    if !cursor.is_empty()
        || !reserved.is_empty()
        || namespace != SSH_SIGNATURE_NAMESPACE_GIT.as_bytes()
        || hash_algorithm != b"sha512"
    {
        return Err(SshSigningError::SignatureInvalid);
    }
    Ok((embedded_pubkey, signature_wrapper))
}

fn decode_ed25519_signature(signature_wrapper: &[u8]) -> Result<[u8; 64], SshSigningError> {
    let mut signature_cursor = signature_wrapper;
    let signature_algorithm = read_ssh_string(&mut signature_cursor)?;
    let signature_bytes = read_ssh_string(&mut signature_cursor)?;
    if signature_algorithm != b"ssh-ed25519"
        || !signature_cursor.is_empty()
        || signature_bytes.len() != 64
    {
        return Err(SshSigningError::SignatureInvalid);
    }
    let mut decoded = [0_u8; 64];
    decoded.copy_from_slice(signature_bytes);
    Ok(decoded)
}

pub(crate) fn decode_ed25519_public_key(
    public_key_blob: &[u8],
) -> Result<[u8; 32], SshSigningError> {
    let mut public_key_cursor = public_key_blob;
    let public_key_algorithm = read_ssh_string(&mut public_key_cursor)?;
    let public_key_bytes = read_ssh_string(&mut public_key_cursor)?;
    if public_key_algorithm != b"ssh-ed25519"
        || !public_key_cursor.is_empty()
        || public_key_bytes.len() != 32
    {
        return Err(SshSigningError::SignatureInvalid);
    }
    let mut decoded = [0_u8; 32];
    decoded.copy_from_slice(public_key_bytes);
    Ok(decoded)
}

/// Guest-to-host signing request. `target_reference` is verified against the trusted binding.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningRequest {
    pub target_reference: String,
    pub raw_commit: Vec<u8>,
}

impl fmt::Debug for SigningRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningRequest")
            .field("target_reference_bytes", &self.target_reference.len())
            .field("raw_commit_bytes", &self.raw_commit.len())
            .finish()
    }
}

/// Parsed raw Git commit header relevant to signing policy.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: CommitIdentity,
    pub committer: CommitIdentity,
    pub has_signature: bool,
}

impl fmt::Debug for ParsedCommit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedCommit")
            .field("tree_present", &true)
            .field("parent_count", &self.parents.len())
            .field("author", &"redacted")
            .field("committer", &"redacted")
            .field("has_signature", &self.has_signature)
            .finish()
    }
}

/// Parses and validates a raw Git commit object for signing through the canonical parser.
pub fn parse_commit_for_signing(raw: &[u8]) -> Result<ParsedCommit, SshSigningError> {
    let commit = parse_git_commit(raw).map_err(map_signing_parse_error)?;
    if commit.has_existing_signature() {
        return Err(SshSigningError::ExistingSignature);
    }
    Ok(ParsedCommit {
        tree: commit.tree,
        parents: commit.parents,
        author: commit.author.identity,
        committer: commit.committer.identity,
        has_signature: false,
    })
}

fn map_signing_parse_error(error: crate::git_commit::GitCommitError) -> SshSigningError {
    use crate::git_commit::GitCommitError as Error;
    match error {
        Error::NonUtf8 => SshSigningError::InvalidCommit("not UTF-8"),
        Error::MissingHeaderSeparator => SshSigningError::InvalidCommit("missing header separator"),
        Error::NotCommitObject | Error::MissingTree => SshSigningError::NotCommitObject,
        Error::DuplicateTree | Error::InvalidTreeOid => {
            SshSigningError::InvalidCommit("invalid tree OID")
        }
        Error::UnsupportedObjectFormat => {
            SshSigningError::InvalidCommit("unsupported object format")
        }
        Error::InvalidParentOid => SshSigningError::InvalidCommit("invalid parent OID"),
        Error::MissingAuthor => SshSigningError::InvalidCommit("missing author"),
        Error::DuplicateAuthor => SshSigningError::InvalidCommit("duplicate author"),
        Error::MalformedIdentity(role)
        | Error::InvalidTimestamp(role)
        | Error::InvalidTimezone(role) => SshSigningError::InvalidCommit(role),
        Error::InvalidIdentityPolicy(role, _) => SshSigningError::InvalidCommit(role),
        Error::MissingCommitter => SshSigningError::InvalidCommit("missing committer"),
        Error::DuplicateCommitter => SshSigningError::InvalidCommit("duplicate committer"),
        Error::DuplicateEncoding => SshSigningError::InvalidCommit("duplicate encoding"),
        Error::UnsupportedEncoding => SshSigningError::InvalidCommit("unsupported encoding"),
        Error::MalformedMergetag(_) => SshSigningError::InvalidCommit("malformed mergetag"),
        Error::UnexpectedContinuation => SshSigningError::InvalidCommit("unexpected continuation"),
        Error::InvalidHeader(_) => SshSigningError::InvalidCommit("invalid header"),
    }
}

fn is_git_oid_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

enum ProxySigningKey {
    Legacy(BotSigningKey),
    Ring(SshBotKeySigningHandle),
}

impl ProxySigningKey {
    fn key_id(&self) -> Uuid {
        match self {
            Self::Legacy(key) => key.key_id(),
            Self::Ring(handle) => handle.key_id(),
        }
    }

    fn public_key_blob(&self) -> Vec<u8> {
        match self {
            Self::Legacy(key) => key.public_key_blob(),
            Self::Ring(handle) => handle.public_key_blob().to_vec(),
        }
    }

    fn sign_git_payload(&self, payload: &[u8]) -> SignedSignature {
        match self {
            Self::Legacy(key) => key.sign_git_payload(payload),
            Self::Ring(handle) => handle.sign_git_payload(payload),
        }
    }
}

/// Host-side signing-only SSH proxy for one `(run_id, binding_id)` listener.
pub struct SshSigningProxy {
    binding: SigningBinding,
    key: ProxySigningKey,
    audit_hook: Option<Arc<dyn GitAuditHook>>,
}

impl fmt::Debug for SshSigningProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("SshSigningProxy");
        debug.field("binding", &"<redacted>");
        match &self.key {
            ProxySigningKey::Legacy(key) => debug.field("key", key),
            ProxySigningKey::Ring(_) => debug.field("key", &"<redacted>"),
        };
        debug.finish()
    }
}

fn refuse_reason_for_error(error: &SshSigningError) -> Option<GitAuditReasonCode> {
    match error {
        SshSigningError::BindingMismatch(_) => Some(GitAuditReasonCode::BindingMismatch),
        SshSigningError::ChangeSetNotOpen
        | SshSigningError::TargetReferenceMismatch
        | SshSigningError::ParentMismatch
        | SshSigningError::InvalidPolicy(_) => Some(GitAuditReasonCode::PolicyMismatch),
        SshSigningError::IdentityMismatch(_) => Some(GitAuditReasonCode::IdentityMismatch),
        SshSigningError::ExistingSignature => Some(GitAuditReasonCode::CommitAlreadySigned),
        SshSigningError::NotCommitObject
        | SshSigningError::InvalidCommit(_)
        | SshSigningError::UnsupportedOperation(_)
        | SshSigningError::InvalidRequest(_) => Some(GitAuditReasonCode::MalformedCommit),
        SshSigningError::RequestTooLarge => Some(GitAuditReasonCode::CommitTooLarge),
        SshSigningError::RandomSourceFailed | SshSigningError::Io(_) => {
            Some(GitAuditReasonCode::SigningFailed)
        }
        SshSigningError::SignatureInvalid => None,
    }
}

fn stream_read_refusal_reason(error: &SshSigningError) -> GitAuditReasonCode {
    match error {
        SshSigningError::RequestTooLarge => GitAuditReasonCode::CommitTooLarge,
        _ => GitAuditReasonCode::MalformedCommit,
    }
}

impl SshSigningProxy {
    pub fn new(binding: SigningBinding, key: BotSigningKey) -> Result<Self, SshSigningError> {
        binding.validate()?;
        Ok(Self {
            binding,
            key: ProxySigningKey::Legacy(key),
            audit_hook: None,
        })
    }

    /// Builds a proxy from a validated active ring key handle.
    pub fn from_ring_handle(
        binding: SigningBinding,
        handle: SshBotKeySigningHandle,
    ) -> Result<Self, SshSigningError> {
        binding.validate()?;
        let record = handle.record();
        if record.validate().is_err() {
            return Err(SshSigningError::InvalidPolicy("invalid signing key record"));
        }
        if record.status != SshBotKeyStatus::Active {
            return Err(SshSigningError::InvalidPolicy("signing key is not active"));
        }
        if record.organization_id.to_string() != binding.policy.organization_id {
            return Err(SshSigningError::InvalidPolicy(
                "signing key organization mismatch",
            ));
        }
        if handle.organization_id() != record.organization_id || handle.key_id() != record.key_id {
            return Err(SshSigningError::InvalidPolicy("invalid signing key handle"));
        }
        Ok(Self {
            binding,
            key: ProxySigningKey::Ring(handle),
            audit_hook: None,
        })
    }

    pub fn with_audit_hook(mut self, audit_hook: Arc<dyn GitAuditHook>) -> Self {
        self.audit_hook = Some(audit_hook);
        self
    }

    pub fn binding(&self) -> &SigningBinding {
        &self.binding
    }

    pub fn key(&self) -> Option<&BotSigningKey> {
        match &self.key {
            ProxySigningKey::Legacy(key) => Some(key),
            ProxySigningKey::Ring(_) => None,
        }
    }

    pub fn public_key_blob(&self) -> Vec<u8> {
        self.key.public_key_blob()
    }

    pub fn key_id(&self) -> Uuid {
        self.key.key_id()
    }

    fn audit_base_metadata(&self) -> GitAuditMetadata {
        GitAuditMetadata {
            repository_id: Some(self.binding.policy.repository_id.clone()),
            run_id: Some(self.binding.policy.run_id.clone()),
            attempt: Some(self.binding.policy.attempt),
            fencing_token: Some(self.binding.fencing_token),
            change_set_id: Some(self.binding.policy.change_set_id.clone()),
            expected_refname: Some(self.binding.policy.expected_refname.clone()),
            ..GitAuditMetadata::default()
        }
    }

    fn sign_event(&self) -> GitAuditEvent {
        let mut metadata = self.audit_base_metadata();
        metadata.key_id = Some(self.key_id().to_string());
        metadata.algorithm = Some(GitAuditAlgorithm::Ed25519Sha512);
        metadata.key_status = Some(GitAuditKeyStatus::Active);
        GitAuditEvent {
            organization_id: self.binding.policy.organization_id.clone(),
            action: GitAuditAction::SshSigningSign,
            decision: GitAuditDecision::Allow,
            resource_type: GitAuditResourceType::Run,
            resource_id: self.binding.policy.run_id.clone(),
            metadata,
        }
    }

    fn refuse_event(&self, reason_code: GitAuditReasonCode) -> GitAuditEvent {
        let mut metadata = self.audit_base_metadata();
        metadata.reason_code = Some(reason_code);
        metadata.key_id = Some(self.key_id().to_string());
        metadata.key_status = Some(GitAuditKeyStatus::Active);
        GitAuditEvent {
            organization_id: self.binding.policy.organization_id.clone(),
            action: GitAuditAction::SshSigningRefuse,
            decision: GitAuditDecision::Deny,
            resource_type: GitAuditResourceType::Run,
            resource_id: self.binding.policy.run_id.clone(),
            metadata,
        }
    }

    fn emit_refuse_best_effort(&self, reason_code: GitAuditReasonCode) {
        if let Some(hook) = &self.audit_hook {
            let event = self.refuse_event(reason_code);
            if event.validate().is_ok() {
                let _ = hook.emit(&event);
            }
        }
    }

    fn emit_sign_allow_fail_closed(&self) -> Result<(), SshSigningError> {
        let Some(hook) = &self.audit_hook else {
            return Err(SshSigningError::Io(AUDIT_SINK_UNAVAILABLE.to_string()));
        };
        let event = self.sign_event();
        event
            .validate()
            .map_err(|_| SshSigningError::Io(AUDIT_SINK_UNAVAILABLE.to_string()))?;
        hook.emit(&event)
            .map_err(|_| SshSigningError::Io(AUDIT_SINK_UNAVAILABLE.to_string()))?;
        Ok(())
    }

    /// Validates and signs a raw commit object. No key operation happens before every check passes.
    pub fn sign_commit(
        &self,
        peer: &TransportPeer,
        request: &SigningRequest,
    ) -> Result<SignedSignature, SshSigningError> {
        if let Err(error) = self.check_signing_request(peer, request) {
            if let Some(reason_code) = refuse_reason_for_error(&error) {
                self.emit_refuse_best_effort(reason_code);
            }
            return Err(error);
        }
        self.emit_sign_allow_fail_closed()?;
        Ok(self.key.sign_git_payload(&request.raw_commit))
    }

    fn check_signing_request(
        &self,
        peer: &TransportPeer,
        request: &SigningRequest,
    ) -> Result<(), SshSigningError> {
        self.binding.allows(peer)?;
        if self.binding.policy.change_set_state != ChangeSetState::Open {
            return Err(SshSigningError::ChangeSetNotOpen);
        }
        if request.target_reference != self.binding.expected_refname {
            return Err(SshSigningError::TargetReferenceMismatch);
        }
        if request.raw_commit.len() > MAX_COMMIT_OBJECT_BYTES {
            return Err(SshSigningError::RequestTooLarge);
        }
        let parsed = parse_commit_for_signing(&request.raw_commit)?;
        if parsed.author != self.binding.policy.trusted_author_identity {
            return Err(SshSigningError::IdentityMismatch("author"));
        }
        if parsed.committer != self.binding.policy.trusted_committer_identity {
            return Err(SshSigningError::IdentityMismatch("committer"));
        }
        if parsed.parents != self.binding.policy.expected_parents {
            return Err(SshSigningError::ParentMismatch);
        }
        Ok(())
    }

    /// Handles one guest transport stream. All non-commit/signing requests (including SSH auth) fail.
    pub fn handle_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        peer: &TransportPeer,
    ) -> Result<SignedSignature, SshSigningError> {
        let outcome = self.process_stream(stream, peer);
        if let Err(error) = &outcome {
            write_error_frame(stream, error);
        }
        outcome
    }

    fn process_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        peer: &TransportPeer,
    ) -> Result<SignedSignature, SshSigningError> {
        let request = match read_signing_request(stream) {
            Ok(request) => request,
            Err(error) => {
                self.emit_refuse_best_effort(stream_read_refusal_reason(&error));
                return Err(error);
            }
        };
        let signed = self.sign_commit(peer, &request)?;
        stream
            .write_all(SIGN_RESPONSE_MAGIC)
            .map_err(|_| SshSigningError::Io("failed to write signing response".to_string()))?;
        stream
            .write_all(&signed.binary)
            .map_err(|_| SshSigningError::Io("failed to write signing response".to_string()))?;
        stream
            .flush()
            .map_err(|_| SshSigningError::Io("failed to write signing response".to_string()))?;
        Ok(signed)
    }
}

fn write_error_frame<S: Write>(stream: &mut S, error: &SshSigningError) {
    // Write and flush results are intentionally discarded: the original signing
    // error is still returned, and the guest stub treats a malformed or
    // truncated error frame as a rejection.
    let _ = stream.write_all(SIGN_ERROR_MAGIC);
    let _ = stream.write_all(error.to_string().as_bytes());
    let _ = stream.flush();
}

fn read_signing_request<S: Read>(stream: &mut S) -> Result<SigningRequest, SshSigningError> {
    let mut magic = [0_u8; SIGN_REQUEST_MAGIC.len()];
    stream
        .read_exact(&mut magic)
        .map_err(|_| SshSigningError::UnsupportedOperation("non-signing or SSH auth request"))?;
    if magic != SIGN_REQUEST_MAGIC {
        return Err(SshSigningError::UnsupportedOperation(
            "SSH userauth and non-signing requests are blocked",
        ));
    }
    let mut buffer = Vec::new();
    stream
        .take(
            (MAX_COMMIT_OBJECT_BYTES + MAX_TARGET_REFERENCE_BYTES + SIGN_REQUEST_FRAMING_SLACK)
                as u64,
        )
        .read_to_end(&mut buffer)
        .map_err(|_| SshSigningError::Io("failed to read signing request".to_string()))?;
    if buffer.len() > MAX_COMMIT_OBJECT_BYTES + MAX_TARGET_REFERENCE_BYTES {
        return Err(SshSigningError::RequestTooLarge);
    }
    let newline =
        buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or(SshSigningError::InvalidRequest(
                "missing target reference separator",
            ))?;
    let target_reference = std::str::from_utf8(&buffer[..newline])
        .map_err(|_| SshSigningError::InvalidRequest("target reference is not UTF-8"))?
        .to_string();
    if target_reference.is_empty() || target_reference.len() > MAX_TARGET_REFERENCE_BYTES {
        return Err(SshSigningError::InvalidRequest("invalid target reference"));
    }
    let raw_commit = buffer[newline + 1..].to_vec();
    if raw_commit.is_empty() {
        return Err(SshSigningError::InvalidRequest("empty commit object"));
    }
    Ok(SigningRequest {
        target_reference,
        raw_commit,
    })
}

/// Writes a signing request frame for the guest stub / tests.
pub fn encode_signing_request(request: &SigningRequest) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(SIGN_REQUEST_MAGIC);
    output.extend_from_slice(request.target_reference.as_bytes());
    output.push(b'\n');
    output.extend_from_slice(&request.raw_commit);
    output
}

/// Decodes a signature response frame returned by the host proxy.
pub fn decode_signature_response(response: &[u8]) -> Result<Vec<u8>, SshSigningError> {
    if let Some(rest) = response.strip_prefix(SIGN_RESPONSE_MAGIC) {
        Ok(rest.to_vec())
    } else if response.starts_with(SIGN_ERROR_MAGIC) {
        Err(SshSigningError::UnsupportedOperation(
            "host proxy rejected signing request",
        ))
    } else {
        Err(SshSigningError::InvalidRequest("truncated proxy response"))
    }
}

fn ssh_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

fn read_u32(input: &mut &[u8]) -> Result<u32, SshSigningError> {
    let Some((head, rest)) = input.split_at_checked(4) else {
        return Err(SshSigningError::SignatureInvalid);
    };
    let bytes = <[u8; 4]>::try_from(head).map_err(|_| SshSigningError::SignatureInvalid)?;
    *input = rest;
    Ok(u32::from_be_bytes(bytes))
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], SshSigningError> {
    let length =
        usize::try_from(read_u32(input)?).map_err(|_| SshSigningError::SignatureInvalid)?;
    let Some((value, rest)) = input.split_at_checked(length) else {
        return Err(SshSigningError::SignatureInvalid);
    };
    *input = rest;
    Ok(value)
}

/// Encodes bytes with standard base64 and padding.
pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    let mut index = 0;
    while index < input.len() {
        let b0 = input[index];
        let b1 = if index + 1 < input.len() {
            input[index + 1]
        } else {
            0
        };
        let b2 = if index + 2 < input.len() {
            input[index + 2]
        } else {
            0
        };
        output.push(ALPHABET[(b0 >> 2) as usize] as char);
        output.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if index + 1 < input.len() {
            output.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if index + 2 < input.len() {
            output.push(ALPHABET[(b2 & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
        index += 3;
    }
    output
}

/// Decodes standard base64 with padding.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, SshSigningError> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(SshSigningError::InvalidRequest("invalid base64 length"));
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut values = [0_u8; 4];
        let mut padding = 0_usize;
        for (index, byte) in chunk.iter().enumerate() {
            values[index] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if index >= 2 => {
                    padding += 1;
                    0
                }
                _ => return Err(SshSigningError::InvalidRequest("invalid base64 character")),
            };
        }
        if padding > 2 {
            return Err(SshSigningError::InvalidRequest("invalid base64 padding"));
        }
        output.push((values[0] << 2) | (values[1] >> 4));
        if padding < 2 {
            output.push((values[1] << 4) | (values[2] >> 2));
        }
        if padding == 0 {
            output.push((values[2] << 6) | values[3]);
        }
    }
    Ok(output)
}

/// Unwraps OpenSSH ASCII armor for an `SSHSIG` signature.
pub fn decode_sshsig_armor(armor: &str) -> Result<Vec<u8>, SshSigningError> {
    let trimmed = armor.trim();
    let body = trimmed
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|rest| rest.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or(SshSigningError::SignatureInvalid)?;
    base64_decode(body)
}

/// Wraps a binary `SSHSIG` blob in OpenSSH ASCII armor.
pub fn armor_sshsig(binary: &[u8]) -> String {
    let encoded = base64_encode(binary);
    let mut output = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in encoded.as_bytes().chunks(70) {
        if let Ok(text) = std::str::from_utf8(chunk) {
            output.push_str(text);
            output.push('\n');
        }
    }
    output.push_str("-----END SSH SIGNATURE-----\n");
    output
}

#[cfg(test)]
mod tests {
    use super::{
        BotSigningKey, ChangeSetState, CommitIdentity, ParsedCommit, SIGN_ERROR_MAGIC,
        SIGN_REQUEST_MAGIC, SIGN_RESPONSE_MAGIC, SSHSIG_MAGIC, SigningBinding, SigningPolicy,
        SigningRequest, SshSigningError, SshSigningProxy, base64_encode, decode_ed25519_public_key,
        decode_sshsig_armor, encode_signing_request, parse_commit_for_signing, read_ssh_string,
        read_u32, refuse_reason_for_error, ssh_string, sshsig_embedded_public_key_blob,
        verify_ssh_git_signature,
    };
    use crate::proxy::{PeerIdentity, TransportPeer};

    use chrono::{DateTime, Duration, Utc};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    use crate::git_audit::{
        GitAuditAction, GitAuditAlgorithm, GitAuditDecision, GitAuditError, GitAuditEvent,
        GitAuditHook, GitAuditKeyStatus, GitAuditReasonCode, GitAuditResourceType,
        NoopGitAuditHook,
    };
    use crate::git_commit::{
        GitCommitError, GitCommitSignatureError, parse_git_commit, verify_git_commit_signature,
    };
    use crate::ssh_bot_keys::{
        BotKeyRing, BotKeyRotationRequest, InMemoryBotKeyStore, SshBotKeyAlgorithm,
        SshBotKeyHashAlgorithm, SshBotKeyRecord, SshBotKeyRejection, SshBotKeySigningKey,
        SshBotKeyStatus, SshBotKeyVerificationError, SshBotKeyVerificationSet,
    };

    type KeyTestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
    const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
    const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
    const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
    const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
    const EXPECTED_REFNAME: &str = "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository";

    fn identity() -> Result<CommitIdentity, SshSigningError> {
        CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")
    }

    fn root_commit(author: &str, committer: &str) -> Vec<u8> {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author {author} 1700000000 +0000\n\
             committer {committer} 1700000000 +0000\n\n\
             test commit\n"
        )
        .into_bytes()
    }

    fn binding() -> Result<SigningBinding, SshSigningError> {
        let trusted = identity()?;
        let policy = SigningPolicy {
            organization_id: ORGANIZATION_ID.to_string(),
            repository_id: REPOSITORY_ID.to_string(),
            run_id: RUN_ID.to_string(),
            attempt: 0,
            expected_refname: EXPECTED_REFNAME.to_string(),
            expected_parents: Vec::new(),
            trusted_author_identity: trusted.clone(),
            trusted_committer_identity: trusted,
            change_set_id: CHANGE_SET_ID.to_string(),
            change_set_state: ChangeSetState::Open,
        };
        Ok(SigningBinding {
            run_id: RUN_ID.to_string(),
            expected_refname: EXPECTED_REFNAME.to_string(),
            fencing_token: 7,
            peer_identity: PeerIdentity::VsockGuestCid(42),
            policy,
        })
    }

    fn peer() -> TransportPeer {
        TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "7".to_string(),
        }
    }

    fn proxy() -> Result<SshSigningProxy, SshSigningError> {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        Ok(SshSigningProxy::new(binding()?, key)?.with_audit_hook(Arc::new(NoopGitAuditHook)))
    }

    const ZERO_OID: &str = "0000000000000000000000000000000000000000";
    const KEY_ID_ONE: &str = "0190a000-0000-7000-8000-000000000006";

    #[derive(Default)]
    struct RecordingHook {
        events: Mutex<Vec<GitAuditEvent>>,
    }

    impl RecordingHook {
        fn events(&self) -> Result<Vec<GitAuditEvent>, std::io::Error> {
            let guard = self
                .events
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?;
            Ok(guard.clone())
        }
    }

    impl GitAuditHook for RecordingHook {
        fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
            let mut guard = self.events.lock().map_err(|_| GitAuditError {
                code: "poisoned".to_string(),
            })?;
            guard.push(event.clone());
            Ok(())
        }
    }

    struct FailingRecordingHook {
        attempts: Mutex<Vec<GitAuditEvent>>,
    }

    impl FailingRecordingHook {
        fn new() -> Self {
            Self {
                attempts: Mutex::new(Vec::new()),
            }
        }

        fn attempts(&self) -> Result<Vec<GitAuditEvent>, std::io::Error> {
            let guard = self
                .attempts
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?;
            Ok(guard.clone())
        }
    }

    impl GitAuditHook for FailingRecordingHook {
        fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
            let mut guard = self.attempts.lock().map_err(|_| GitAuditError {
                code: "poisoned".to_string(),
            })?;
            guard.push(event.clone());
            Err(GitAuditError {
                code: "audit_sink_unavailable".to_string(),
            })
        }
    }

    fn recording_proxy(hook: Arc<RecordingHook>) -> Result<SshSigningProxy, SshSigningError> {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        Ok(SshSigningProxy::new(binding()?, key)?.with_audit_hook(hook))
    }

    fn embed_signature(unsigned: &[u8], armor: &str) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(unsigned) else {
            return Vec::new();
        };
        let Some(separator) = text.find("\n\n") else {
            return Vec::new();
        };
        let headers = &text[..separator];
        let body = &text[separator + 2..];
        let mut signed = String::new();
        signed.push_str(headers);
        signed.push('\n');
        for (index, line) in armor.trim_end().lines().enumerate() {
            if index == 0 {
                signed.push_str("gpgsig ");
                signed.push_str(line);
            } else {
                signed.push(' ');
                signed.push_str(line);
            }
            signed.push('\n');
        }
        signed.push('\n');
        signed.push_str(body);
        signed.into_bytes()
    }

    fn request(raw_commit: Vec<u8>) -> SigningRequest {
        SigningRequest {
            target_reference: EXPECTED_REFNAME.to_string(),
            raw_commit,
        }
    }

    fn stream_result(
        proxy: &SshSigningProxy,
        peer: &TransportPeer,
        request_bytes: Vec<u8>,
    ) -> (Result<super::SignedSignature, SshSigningError>, Vec<u8>) {
        let mut input = std::io::Cursor::new(request_bytes);
        let mut output = Vec::new();
        let result = proxy.handle_stream(&mut Duplex::new(&mut input, &mut output), peer);
        (result, output)
    }

    #[test]
    fn policy_requires_exact_trusted_author_committer_pair() -> KeyTestResult {
        assert!(EXPECTED_REFNAME.contains(TASK_ID));
        let author = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
        let committer = CommitIdentity::new("XFeat Agent", "agent@xfeat.invalid")?;
        let author_text = "XFeat Bot <bot@xfeat.invalid>";
        let committer_text = "XFeat Agent <agent@xfeat.invalid>";
        let mut distinct = binding()?;
        distinct.policy.trusted_author_identity = author.clone();
        distinct.policy.trusted_committer_identity = committer.clone();
        let hook = Arc::new(RecordingHook::default());
        let distinct_proxy =
            SshSigningProxy::new(distinct, BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?)?
                .with_audit_hook(hook.clone());
        let matching = root_commit(author_text, committer_text);
        assert!(
            !distinct_proxy
                .sign_commit(&peer(), &request(matching))?
                .binary
                .is_empty()
        );
        let swapped = root_commit(committer_text, author_text);
        assert_eq!(
            distinct_proxy.sign_commit(&peer(), &request(swapped)),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        let both_author = root_commit(author_text, author_text);
        assert_eq!(
            distinct_proxy.sign_commit(&peer(), &request(both_author)),
            Err(SshSigningError::IdentityMismatch("committer"))
        );
        assert_eq!(
            distinct_proxy.sign_commit(
                &peer(),
                &request(root_commit("Eve <eve@evil.invalid>", committer_text))
            ),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        assert_eq!(
            distinct_proxy.sign_commit(
                &peer(),
                &request(root_commit(author_text, "Eve <eve@evil.invalid>"))
            ),
            Err(SshSigningError::IdentityMismatch("committer"))
        );
        assert_eq!(hook.events()?.len(), 5);

        let mut invalid_policies = Vec::new();
        let mut change = binding()?.policy;
        change.organization_id = "organization-xf7".to_string();
        invalid_policies.push(change);
        let mut change = binding()?.policy;
        change.repository_id = "repository-xf7".to_string();
        invalid_policies.push(change);
        let mut change = binding()?.policy;
        change.run_id = "run-xf7".to_string();
        invalid_policies.push(change);
        let mut change = binding()?.policy;
        change.change_set_id = "change_set-xf7".to_string();
        invalid_policies.push(change);
        let mut wrong_attempt = binding()?.policy;
        wrong_attempt.expected_refname =
            "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/1/repository".to_string();
        invalid_policies.push(wrong_attempt);
        let mut wrong_prefix = binding()?.policy;
        wrong_prefix.expected_refname = "refs/tags/v1".to_string();
        invalid_policies.push(wrong_prefix);
        let mut uppercase = binding()?.policy;
        uppercase.expected_refname =
            "refs/heads/agent/0190A000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository".to_string();
        invalid_policies.push(uppercase);
        let mut zero_parent = binding()?.policy;
        zero_parent.expected_parents = vec![ZERO_OID.to_string()];
        invalid_policies.push(zero_parent);
        let mut empty_author = binding()?.policy;
        empty_author.trusted_author_identity = CommitIdentity {
            name: String::new(),
            email: "bot@xfeat.invalid".to_string(),
        };
        invalid_policies.push(empty_author);
        let mut empty_committer = binding()?.policy;
        empty_committer.trusted_committer_identity = CommitIdentity {
            name: "XFeat Bot".to_string(),
            email: String::new(),
        };
        invalid_policies.push(empty_committer);
        for policy in invalid_policies {
            let mut candidate = binding()?;
            candidate.run_id = policy.run_id.clone();
            candidate.expected_refname = policy.expected_refname.clone();
            candidate.policy = policy;
            assert!(
                SshSigningProxy::new(
                    candidate,
                    BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
                )
                .is_err()
            );
        }
        let mut negative_fence = binding()?;
        negative_fence.fencing_token = -1;
        assert_eq!(
            SshSigningProxy::new(
                negative_fence,
                BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
            )
            .err(),
            Some(SshSigningError::InvalidPolicy("invalid fencing token"))
        );
        let mut binding_mismatch = binding()?;
        binding_mismatch.expected_refname =
            "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/1/repository".to_string();
        assert!(
            SshSigningProxy::new(
                binding_mismatch,
                BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
            )
            .is_err()
        );
        let good = request(root_commit(author_text, committer_text));
        for bad_token in ["07", "7 ", " 7", "-1", "6", "7x"] {
            let bad_peer = TransportPeer {
                identity: PeerIdentity::VsockGuestCid(42),
                fencing_token: bad_token.to_string(),
            };
            assert_eq!(
                distinct_proxy.sign_commit(&bad_peer, &good),
                Err(SshSigningError::BindingMismatch("fencing token"))
            );
        }
        Ok(())
    }

    #[test]
    fn policy_rejects_zero_oid_expected_parents() -> KeyTestResult {
        let mut zero_parent = binding()?;
        zero_parent.policy.expected_parents = vec![ZERO_OID.to_string()];
        assert_eq!(
            SshSigningProxy::new(
                zero_parent,
                BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
            )
            .err(),
            Some(SshSigningError::InvalidPolicy(
                "invalid expected parent OID"
            ))
        );
        for bad in [
            ZERO_OID.to_string(),
            "111111111111111111111111111111111111111A".to_string(),
            "1111".to_string(),
            "a".repeat(64),
            ZERO_OID.to_uppercase(),
        ] {
            let mut candidate = binding()?;
            candidate.policy.expected_parents = vec![bad.clone()];
            assert_eq!(
                SshSigningProxy::new(
                    candidate,
                    BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
                )
                .err(),
                Some(SshSigningError::InvalidPolicy(
                    "invalid expected parent OID"
                )),
                "{bad}"
            );
        }
        let mut valid_root = binding()?;
        assert!(valid_root.policy.expected_parents.is_empty());
        assert!(valid_root.validate().is_ok());
        valid_root.policy.expected_parents =
            vec!["1111111111111111111111111111111111111111".to_string()];
        assert!(valid_root.validate().is_ok());
        let proxy = proxy()?;
        let zero_parent_commit = commit_with_parent(ZERO_OID);
        assert_eq!(
            parse_commit_for_signing(&zero_parent_commit),
            Err(SshSigningError::InvalidCommit("invalid parent OID"))
        );
        assert_eq!(
            proxy.sign_commit(&peer(), &request(zero_parent_commit)),
            Err(SshSigningError::InvalidCommit("invalid parent OID"))
        );
        let zero_tree = format!(
            "tree {ZERO_OID}\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n"
        )
        .into_bytes();
        assert_eq!(
            proxy.sign_commit(&peer(), &request(zero_tree)),
            Err(SshSigningError::InvalidCommit("invalid tree OID"))
        );
        Ok(())
    }

    fn commit_with_parent(parent: &str) -> Vec<u8> {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent {parent}\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n"
        )
        .into_bytes()
    }

    fn commit_with_extra_header(header: &str) -> Vec<u8> {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n{header}\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n"
        )
        .into_bytes()
    }

    #[test]
    fn signing_refuses_gpgsig_value_folded_and_variant_before_key_use() -> KeyTestResult {
        let hook = Arc::new(RecordingHook::default());
        let proxy = recording_proxy(hook.clone())?;
        let unsigned = root_commit(
            "XFeat Bot <bot@xfeat.invalid>",
            "XFeat Bot <bot@xfeat.invalid>",
        );
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        let signed = embed_signature(&unsigned, &key.sign_git_payload(&unsigned).armor);
        let cases = vec![
            signed.clone(),
            commit_with_extra_header("gpgsig fake-value"),
            commit_with_extra_header("gpgsig"),
            commit_with_extra_header("gpgsig "),
            commit_with_extra_header("gpgsig-sha256 fake"),
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ngpgsig fake\ngpgsig-sha256 fake\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n"
                .to_vec(),
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ngpgsig fake\ngpgsig fake2\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n"
                .to_vec(),
        ];
        for raw in &cases {
            assert_eq!(
                parse_commit_for_signing(raw),
                Err(SshSigningError::ExistingSignature)
            );
            assert_eq!(
                proxy.sign_commit(&peer(), &request(raw.clone())),
                Err(SshSigningError::ExistingSignature)
            );
            let (result, output) = stream_result(
                &proxy,
                &peer(),
                encode_signing_request(&request(raw.clone())),
            );
            assert_eq!(result.err(), Some(SshSigningError::ExistingSignature));
            assert!(output.starts_with(SIGN_ERROR_MAGIC));
            assert!(
                !output
                    .windows(SIGN_RESPONSE_MAGIC.len())
                    .any(|window| window == SIGN_RESPONSE_MAGIC)
            );
        }
        let events = hook.events()?;
        assert_eq!(events.len(), cases.len() * 2);
        for event in events {
            event.validate()?;
            assert_eq!(event.action, GitAuditAction::SshSigningRefuse);
            assert_eq!(
                event.metadata.reason_code,
                Some(GitAuditReasonCode::CommitAlreadySigned)
            );
        }
        Ok(())
    }

    #[test]
    fn signing_checks_change_set_reference_fence_parent_before_signature() -> KeyTestResult {
        let hook = Arc::new(RecordingHook::default());
        let proxy = recording_proxy(hook.clone())?;
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let valid = root_commit(trusted, trusted);
        let stale_peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "6".to_string(),
        };
        let mut closed_binding = binding()?;
        closed_binding.policy.change_set_state = ChangeSetState::Closed;
        let closed_proxy = SshSigningProxy::new(
            closed_binding,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?
        .with_audit_hook(hook.clone());
        assert_eq!(
            closed_proxy.sign_commit(&stale_peer, &request(valid.clone())),
            Err(SshSigningError::BindingMismatch("fencing token"))
        );
        let wrong_reference = SigningRequest {
            target_reference: "refs/heads/main".to_string(),
            raw_commit: b"not a commit".to_vec(),
        };
        assert_eq!(
            closed_proxy.sign_commit(&peer(), &wrong_reference),
            Err(SshSigningError::ChangeSetNotOpen)
        );
        let mut superseded = binding()?;
        superseded.policy.change_set_state = ChangeSetState::Superseded;
        let superseded_proxy = SshSigningProxy::new(
            superseded,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?
        .with_audit_hook(hook.clone());
        assert_eq!(
            superseded_proxy.sign_commit(&peer(), &request(valid.clone())),
            Err(SshSigningError::ChangeSetNotOpen)
        );
        assert_eq!(
            proxy.sign_commit(&peer(), &wrong_reference),
            Err(SshSigningError::TargetReferenceMismatch)
        );
        let oversized = vec![b'a'; super::MAX_COMMIT_OBJECT_BYTES + 1];
        assert_eq!(
            proxy.sign_commit(&peer(), &request(oversized)),
            Err(SshSigningError::RequestTooLarge)
        );
        let tag =
            b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmessage\n"
                .to_vec();
        assert_eq!(
            proxy.sign_commit(&peer(), &request(tag)),
            Err(SshSigningError::NotCommitObject)
        );
        let malformed_forged = root_commit("Eve <eve@evil.invalid>", "Eve <eve@evil.invalid>");
        assert_eq!(
            proxy.sign_commit(
                &peer(),
                &request(
                    b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor malformed\n\nbody\n"
                        .to_vec()
                )
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            proxy.sign_commit(&peer(), &request(malformed_forged)),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        let wrong_parent = commit_with_parent("1111111111111111111111111111111111111111");
        assert_eq!(
            proxy.sign_commit(&peer(), &request(wrong_parent)),
            Err(SshSigningError::ParentMismatch)
        );
        let existing_forged = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ngpgsig fake\nauthor Eve <eve@evil.invalid> 1700000000 +0000\ncommitter Eve <eve@evil.invalid> 1700000000 +0000\n\nbody\n".to_vec();
        assert_eq!(
            proxy.sign_commit(&peer(), &request(existing_forged)),
            Err(SshSigningError::ExistingSignature)
        );

        let exact_max = {
            let header = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n";
            let mut raw = header.as_bytes().to_vec();
            raw.resize(super::MAX_COMMIT_OBJECT_BYTES, b'a');
            raw
        };
        let signed = proxy.sign_commit(&peer(), &request(exact_max))?;
        assert!(!signed.binary.is_empty());
        let (result, output) = stream_result(
            &proxy,
            &peer(),
            encode_signing_request(&request(root_commit(trusted, trusted))),
        );
        assert!(result.is_ok());
        assert!(output.starts_with(SIGN_RESPONSE_MAGIC));

        let reasons: Vec<Option<GitAuditReasonCode>> = hook
            .events()?
            .iter()
            .map(|event| event.metadata.reason_code)
            .collect();
        assert_eq!(
            reasons,
            vec![
                Some(GitAuditReasonCode::BindingMismatch),
                Some(GitAuditReasonCode::PolicyMismatch),
                Some(GitAuditReasonCode::PolicyMismatch),
                Some(GitAuditReasonCode::PolicyMismatch),
                Some(GitAuditReasonCode::CommitTooLarge),
                Some(GitAuditReasonCode::MalformedCommit),
                Some(GitAuditReasonCode::MalformedCommit),
                Some(GitAuditReasonCode::IdentityMismatch),
                Some(GitAuditReasonCode::PolicyMismatch),
                Some(GitAuditReasonCode::CommitAlreadySigned),
                None,
                None,
            ]
        );
        Ok(())
    }

    #[test]
    fn parse_commit_for_signing_wrapper_uses_canonical_parser() -> KeyTestResult {
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let unsigned = root_commit(trusted, trusted);
        let parsed_git = parse_git_commit(&unsigned)?;
        let wrapped = parse_commit_for_signing(&unsigned)?;
        assert_eq!(wrapped.tree, parsed_git.tree);
        assert_eq!(wrapped.parents, parsed_git.parents);
        assert_eq!(wrapped.author, parsed_git.author.identity);
        assert_eq!(wrapped.committer, parsed_git.committer.identity);
        assert!(!wrapped.has_signature);
        let multi = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 1111111111111111111111111111111111111111\nx-custom value\n continuation\nencoding UTF-8\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n"
        )
        .into_bytes();
        assert!(parse_git_commit(&multi).is_ok());
        let wrapped_multi = parse_commit_for_signing(&multi)?;
        assert_eq!(wrapped_multi.parents.len(), 1);
        assert_eq!(wrapped_multi.author.email, "bot@xfeat.invalid");
        let cases: Vec<(Vec<u8>, Result<ParsedCommit, SshSigningError>)> = vec![
            (
                b"tree \xff\nbody".to_vec(),
                Err(SshSigningError::InvalidCommit("not UTF-8")),
            ),
            (
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n".to_vec(),
                Err(SshSigningError::InvalidCommit("missing header separator")),
            ),
            (
                b"type commit\n\nmessage\n".to_vec(),
                Err(SshSigningError::NotCommitObject),
            ),
            (
                commit_with_extra_header("gpgsig fake"),
                Err(SshSigningError::ExistingSignature),
            ),
            (
                commit_with_extra_header("gpgsig-sha256 fake"),
                Err(SshSigningError::ExistingSignature),
            ),
            (
                commit_with_parent(&"a".repeat(64)),
                Err(SshSigningError::InvalidCommit("unsupported object format")),
            ),
            (
                commit_with_parent(ZERO_OID),
                Err(SshSigningError::InvalidCommit("invalid parent OID")),
            ),
            (
                commit_with_parent("not-an-oid"),
                Err(SshSigningError::InvalidCommit("invalid parent OID")),
            ),
            (
                format!(
                    "tree {}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n",
                    "b".repeat(64)
                )
                .into_bytes(),
                Err(SshSigningError::InvalidCommit("unsupported object format")),
            ),
            (
                format!(
                    "tree {ZERO_OID}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n"
                )
                .into_bytes(),
                Err(SshSigningError::InvalidCommit("invalid tree OID")),
            ),
            (
                format!(
                    "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nencoding ISO-8859-1\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n"
                )
                .into_bytes(),
                Err(SshSigningError::InvalidCommit("unsupported encoding")),
            ),
            (
                format!(
                    "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nmergetag bad\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n"
                )
                .into_bytes(),
                Err(SshSigningError::InvalidCommit("malformed mergetag")),
            ),
            (
                format!(
                    "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n"
                )
                .into_bytes(),
                Err(SshSigningError::InvalidCommit("missing header separator")),
            ),
            (
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor malformed\n\nbody\n".to_vec(),
                Err(SshSigningError::InvalidCommit("author")),
            ),
            (
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n".to_vec(),
                Err(SshSigningError::InvalidCommit("missing committer")),
            ),
            (
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n".to_vec(),
                Err(SshSigningError::InvalidCommit("missing author")),
            ),
            (
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nbody\n".to_vec(),
                Err(SshSigningError::InvalidCommit("duplicate author")),
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(parse_commit_for_signing(&raw), expected);
            match parse_git_commit(&raw) {
                Ok(commit) => {
                    if expected.is_err() {
                        // The only Ok parse in this list is a signed commit, which the wrapper refuses.
                        assert!(commit.has_existing_signature());
                    }
                }
                Err(_) => {
                    assert!(expected.is_err());
                }
            }
        }
        assert_eq!(
            parse_commit_for_signing(b"type commit\n\nmessage\n"),
            Err(SshSigningError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(b"type commit\n\nmessage\n").err(),
            Some(GitCommitError::NotCommitObject)
        );
        Ok(())
    }

    #[test]
    fn gateway_signed_commit_verification_core_checks_reserved_field_and_key_selection()
    -> KeyTestResult {
        let organization_id = Uuid::parse_str(ORGANIZATION_ID)?;
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")?.with_timezone(&Utc);
        let signing_key = SshBotKeySigningKey::from_seed([7_u8; 32])?;
        let record = SshBotKeyRecord {
            organization_id,
            key_id: Uuid::parse_str(KEY_ID_ONE)?,
            signing_identity: identity()?,
            public_key_blob: signing_key.public_key_blob(),
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status: SshBotKeyStatus::Active,
            verify_until: None,
            created_at: now,
            updated_at: now,
        };
        let set = SshBotKeyVerificationSet::from_records(organization_id, now, [record.clone()])?;
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let unsigned = root_commit(trusted, trusted);
        let signed = signing_key.sign_git_payload(&unsigned);
        let raw_signed = embed_signature(&unsigned, &signed.armor);
        let commit = parse_git_commit(&raw_signed)?;
        let verified = verify_git_commit_signature(&commit, &set)?;
        assert_eq!(verified.key_id, record.key_id);
        assert_eq!(verified.public_key_blob, record.public_key_blob);
        let key_id_text = record.key_id.to_string();
        assert!(
            !signed
                .binary
                .windows(key_id_text.len())
                .any(|window| window == key_id_text.as_bytes())
        );
        let unsigned_commit = parse_git_commit(&unsigned)?;
        assert_eq!(
            verify_git_commit_signature(&unsigned_commit, &set),
            Err(GitCommitSignatureError::MissingSignature)
        );
        let variant = parse_git_commit(&commit_with_extra_header("gpgsig-sha256 fake"))?;
        assert_eq!(
            verify_git_commit_signature(&variant, &set),
            Err(GitCommitSignatureError::UnsupportedSignatureHeader)
        );
        let multiple = parse_git_commit(
            format!(
                "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ngpgsig one\ngpgsig two\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nbody\n"
            )
            .as_bytes(),
        )?;
        assert_eq!(
            verify_git_commit_signature(&multiple, &set),
            Err(GitCommitSignatureError::UnsupportedSignatureHeader)
        );
        let malformed = parse_git_commit(&commit_with_extra_header("gpgsig not-an-armor"))?;
        assert!(matches!(
            verify_git_commit_signature(&malformed, &set),
            Err(GitCommitSignatureError::InvalidArmor(_))
        ));
        let mut tampered = raw_signed.clone();
        if let Some(last) = tampered.last_mut() {
            *last = b'X';
        }
        let tampered_commit = parse_git_commit(&tampered)?;
        assert_eq!(
            verify_git_commit_signature(&tampered_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        let other_key = SshBotKeySigningKey::from_seed([9_u8; 32])?;
        let other_signed = other_key.sign_git_payload(&unsigned);
        let wrong_key_commit = parse_git_commit(&embed_signature(&unsigned, &other_signed.armor))?;
        assert_eq!(
            verify_git_commit_signature(&wrong_key_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::KeyNotAllowed
            ))
        );
        let envelope_blob = decode_sshsig_armor(&signed.armor)?;
        assert_eq!(
            sshsig_embedded_public_key_blob(&envelope_blob)?,
            record.public_key_blob.as_slice()
        );
        let wrapper = signature_wrapper_from_signed(&envelope_blob)?;
        let mut cursor = wrapper.as_slice();
        let _algorithm = read_ssh_string(&mut cursor)?;
        let signature_bytes = read_ssh_string(&mut cursor)?;
        let reserved_envelope = sshsig_envelope_with_reserved(
            &record.public_key_blob,
            b"git",
            b"reserved",
            b"sha512",
            &wrapper,
        );
        let reserved_signed = embed_signature(&unsigned, &super::armor_sshsig(&reserved_envelope));
        let reserved_commit = parse_git_commit(&reserved_signed)?;
        assert_eq!(
            verify_git_commit_signature(&reserved_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        let wrong_namespace = sshsig_envelope(&record.public_key_blob, b"ssh", b"sha512", &wrapper);
        let wrong_namespace_commit = parse_git_commit(&embed_signature(
            &unsigned,
            &super::armor_sshsig(&wrong_namespace),
        ))?;
        assert_eq!(
            verify_git_commit_signature(&wrong_namespace_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        let wrong_hash = sshsig_envelope(&record.public_key_blob, b"git", b"sha256", &wrapper);
        let wrong_hash_commit = parse_git_commit(&embed_signature(
            &unsigned,
            &super::armor_sshsig(&wrong_hash),
        ))?;
        assert_eq!(
            verify_git_commit_signature(&wrong_hash_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        let mut wrong_algorithm_wrapper = Vec::new();
        ssh_string(&mut wrong_algorithm_wrapper, b"ssh-rsa");
        ssh_string(&mut wrong_algorithm_wrapper, signature_bytes);
        let wrong_algorithm = sshsig_envelope(
            &record.public_key_blob,
            b"git",
            b"sha512",
            &wrong_algorithm_wrapper,
        );
        let wrong_algorithm_commit = parse_git_commit(&embed_signature(
            &unsigned,
            &super::armor_sshsig(&wrong_algorithm),
        ))?;
        assert_eq!(
            verify_git_commit_signature(&wrong_algorithm_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        let mut trailing = envelope_blob.clone();
        trailing.push(0);
        let trailing_commit =
            parse_git_commit(&embed_signature(&unsigned, &super::armor_sshsig(&trailing)))?;
        assert_eq!(
            verify_git_commit_signature(&trailing_commit, &set),
            Err(GitCommitSignatureError::Verification(
                SshBotKeyVerificationError::SignatureInvalid
            ))
        );
        Ok(())
    }

    #[test]
    fn compat_commit_debug_and_signing_errors_are_redacted() -> KeyTestResult {
        let canary_name = "CANARY_NAME_7f3a";
        let canary_email = "canary@xfeat.invalid";
        let canary_body = "CANARY_BODY_91c2";
        let canary_armor = "CANARY_ARMOR_55";
        let canary_seed = [0xAB_u8; 32];
        let canary_identity = CommitIdentity::new(canary_name, canary_email)?;
        let hook = Arc::new(RecordingHook::default());
        let canary_commit = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor {canary_name} <{canary_email}> 1700000000 +0000\ncommitter {canary_name} <{canary_email}> 1700000000 +0000\n\n{canary_body}"
        )
        .into_bytes();
        let parsed = parse_commit_for_signing(&canary_commit)?;
        let signing_request = SigningRequest {
            target_reference: EXPECTED_REFNAME.to_string(),
            raw_commit: canary_commit.clone(),
        };
        let key = BotSigningKey::from_seed("bot@xfeat", canary_seed)?;
        let signature = key.sign_git_payload(&canary_commit);
        let proxy = SshSigningProxy::new(
            binding()?,
            BotSigningKey::from_seed("bot@xfeat", canary_seed)?,
        )?
        .with_audit_hook(hook.clone());
        let rendered = format!(
            "{parsed:?} {signing_request:?} {signature:?} {canary_identity:?} {proxy:?} {key:?} {:?}",
            proxy.binding()
        );
        let seed_hex = hex(&canary_seed);
        let seed_base64 = base64_encode(&canary_seed);
        for canary in [
            canary_name,
            canary_email,
            canary_body,
            canary_armor,
            seed_hex.as_str(),
            seed_base64.as_str(),
            "bot@xfeat",
        ] {
            assert!(!rendered.contains(canary), "{rendered}");
        }
        let ring_store = Arc::new(InMemoryBotKeyStore::new());
        let ring = BotKeyRing::new(ring_store, Arc::new(NoopGitAuditHook));
        let organization_id = Uuid::parse_str(ORGANIZATION_ID)?;
        let now = ring_now()?;
        ring.generate(organization_id, identity()?, now)?;
        let handle = ring.active_signing_key(organization_id)?;
        let handle_debug = format!("{handle:?}");
        let handle_canaries = [
            seed_hex.clone(),
            seed_base64.clone(),
            "bot@xfeat".to_string(),
            canary_body.to_string(),
            canary_armor.to_string(),
        ];
        for canary in handle_canaries {
            assert!(!handle_debug.contains(&canary), "{handle_debug}");
        }

        let errors = vec![
            SshSigningError::BindingMismatch("peer identity"),
            SshSigningError::InvalidPolicy("invalid expected_refname"),
            SshSigningError::UnsupportedOperation(
                "SSH userauth and non-signing requests are blocked",
            ),
            SshSigningError::InvalidRequest("invalid target reference"),
            SshSigningError::RequestTooLarge,
            SshSigningError::NotCommitObject,
            SshSigningError::ExistingSignature,
            SshSigningError::InvalidCommit("not UTF-8"),
            SshSigningError::ParentMismatch,
            SshSigningError::TargetReferenceMismatch,
            SshSigningError::IdentityMismatch("author"),
            SshSigningError::ChangeSetNotOpen,
            SshSigningError::SignatureInvalid,
            SshSigningError::RandomSourceFailed,
            SshSigningError::Io("audit sink unavailable".to_string()),
        ];
        for error in errors {
            let text = format!("{error:?} {error}");
            for canary in [canary_name, canary_email, canary_body, canary_armor] {
                assert!(!text.contains(canary), "{text}");
            }
        }
        let mut frame_cases: Vec<(Vec<u8>, TransportPeer)> = vec![
            (
                encode_signing_request(&request(canary_commit.clone())),
                peer(),
            ),
            (
                encode_signing_request(&request(commit_with_extra_header(
                    "gpgsig CANARY_ARMOR_55",
                ))),
                peer(),
            ),
            (
                encode_signing_request(&SigningRequest {
                    target_reference: "refs/heads/main".to_string(),
                    raw_commit: canary_commit.clone(),
                }),
                peer(),
            ),
            (b"SSH-2.0-OpenSSH\r\n".to_vec(), peer()),
            (
                encode_signing_request(&request(vec![b'a'; super::MAX_COMMIT_OBJECT_BYTES + 1])),
                peer(),
            ),
        ];
        let oversized_request = {
            let mut bytes = SIGN_REQUEST_MAGIC.to_vec();
            bytes.extend_from_slice(EXPECTED_REFNAME.as_bytes());
            bytes.push(b'\n');
            bytes.resize(
                super::MAX_COMMIT_OBJECT_BYTES + super::MAX_TARGET_REFERENCE_BYTES + 32,
                b'a',
            );
            bytes
        };
        frame_cases.push((oversized_request, peer()));
        for (bytes, peer) in frame_cases {
            let (result, output) = stream_result(&proxy, &peer, bytes);
            if result.is_ok() {
                return Err("canary framing unexpectedly signed".into());
            }
            assert!(output.starts_with(SIGN_ERROR_MAGIC));
            assert!(
                !output
                    .windows(SIGN_RESPONSE_MAGIC.len())
                    .any(|window| window == SIGN_RESPONSE_MAGIC)
            );
            let frame_text = String::from_utf8_lossy(&output);
            let frame_canaries = [
                seed_hex.as_str(),
                seed_base64.as_str(),
                canary_name,
                canary_email,
                canary_body,
                canary_armor,
            ];
            for canary in frame_canaries {
                assert!(!frame_text.contains(canary), "{frame_text}");
            }
        }
        for event in hook.events()? {
            event.validate()?;
            let json = serde_json::to_string(&event)?;
            let event_canaries = [
                seed_hex.as_str(),
                seed_base64.as_str(),
                canary_name,
                canary_email,
                canary_body,
                canary_armor,
            ];
            for canary in event_canaries {
                assert!(!json.contains(canary), "{json}");
            }
        }
        Ok(())
    }

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            output.push_str(&format!("{byte:02x}"));
        }
        output
    }

    #[test]
    fn signing_audit_fail_closed_allow_and_best_effort_deny() -> KeyTestResult {
        let hook = Arc::new(RecordingHook::default());
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        let proxy = SshSigningProxy::new(binding()?, key)?.with_audit_hook(hook.clone());
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let valid = root_commit(trusted, trusted);
        let signed = proxy.sign_commit(&peer(), &request(valid.clone()))?;
        assert!(!signed.binary.is_empty());
        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        event.validate()?;
        assert_eq!(event.organization_id, ORGANIZATION_ID);
        assert_eq!(event.action, GitAuditAction::SshSigningSign);
        assert_eq!(event.decision, GitAuditDecision::Allow);
        assert_eq!(event.resource_type, GitAuditResourceType::Run);
        assert_eq!(event.resource_id, RUN_ID);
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
            event.metadata.key_id.as_deref(),
            Some(proxy.key_id().to_string().as_str())
        );
        assert_eq!(
            event.metadata.algorithm,
            Some(GitAuditAlgorithm::Ed25519Sha512)
        );
        assert_eq!(event.metadata.key_status, Some(GitAuditKeyStatus::Active));
        assert_eq!(event.metadata.reason_code, None);
        assert_eq!(event.metadata.verify_until, None);
        assert_eq!(event.metadata.commit_oid, None);
        assert_eq!(event.metadata.submitted_refname, None);
        assert_eq!(event.metadata.destination_class, None);
        let json = serde_json::to_string(event)?;
        assert!(!json.contains("commit_oid"));
        assert!(!json.contains("reason_code"));
        assert!(!json.contains("verify_until"));

        let no_hook_proxy = SshSigningProxy::new(
            binding()?,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?;
        assert_eq!(
            no_hook_proxy.sign_commit(&peer(), &request(valid.clone())),
            Err(SshSigningError::Io("audit sink unavailable".to_string()))
        );
        let (result, output) = stream_result(
            &no_hook_proxy,
            &peer(),
            encode_signing_request(&request(valid.clone())),
        );
        assert_eq!(
            result.err(),
            Some(SshSigningError::Io("audit sink unavailable".to_string()))
        );
        assert!(output.starts_with(SIGN_ERROR_MAGIC));
        assert!(
            !output
                .windows(SIGN_RESPONSE_MAGIC.len())
                .any(|window| window == SIGN_RESPONSE_MAGIC)
        );

        let failing_hook = Arc::new(FailingRecordingHook::new());
        let failing_proxy = SshSigningProxy::new(
            binding()?,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?
        .with_audit_hook(failing_hook.clone());
        assert_eq!(
            failing_proxy.sign_commit(&peer(), &request(valid.clone())),
            Err(SshSigningError::Io("audit sink unavailable".to_string()))
        );
        let attempts = failing_hook.attempts()?;
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].action, GitAuditAction::SshSigningSign);
        assert_eq!(
            failing_proxy.sign_commit(
                &peer(),
                &request(root_commit("Eve <eve@evil.invalid>", trusted))
            ),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        let attempts = failing_hook.attempts()?;
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[1].action, GitAuditAction::SshSigningRefuse);
        assert_eq!(
            attempts[1].metadata.reason_code,
            Some(GitAuditReasonCode::IdentityMismatch)
        );
        let (result, output) = stream_result(
            &failing_proxy,
            &peer(),
            encode_signing_request(&request(root_commit("Eve <eve@evil.invalid>", trusted))),
        );
        assert_eq!(
            result.err(),
            Some(SshSigningError::IdentityMismatch("author"))
        );
        assert!(output.starts_with(SIGN_ERROR_MAGIC));

        // Reachable refusal reasons and exact metadata optional pair.
        let refusal_hook = Arc::new(RecordingHook::default());
        let refusal_proxy = recording_proxy(refusal_hook.clone())?;
        let mut closed = binding()?;
        closed.policy.change_set_state = ChangeSetState::Closed;
        let closed_proxy =
            SshSigningProxy::new(closed, BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?)?
                .with_audit_hook(refusal_hook.clone());
        let mut parent_binding = binding()?;
        parent_binding.policy.expected_parents =
            vec!["1111111111111111111111111111111111111111".to_string()];
        let parent_proxy = SshSigningProxy::new(
            parent_binding,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?
        .with_audit_hook(refusal_hook.clone());
        let stale_peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "6".to_string(),
        };
        let wrong_target = SigningRequest {
            target_reference: "refs/heads/main".to_string(),
            raw_commit: valid.clone(),
        };
        let refusals = [
            refusal_proxy.sign_commit(&stale_peer, &request(valid.clone())),
            closed_proxy.sign_commit(&peer(), &request(valid.clone())),
            refusal_proxy.sign_commit(&peer(), &wrong_target),
            parent_proxy.sign_commit(&peer(), &request(valid.clone())),
            refusal_proxy.sign_commit(
                &peer(),
                &request(root_commit("Eve <eve@evil.invalid>", trusted)),
            ),
            refusal_proxy.sign_commit(
                &peer(),
                &request(commit_with_extra_header("gpgsig <value>")),
            ),
            refusal_proxy.sign_commit(&peer(), &request(b"not-commit".to_vec())),
            refusal_proxy.sign_commit(
                &peer(),
                &request(vec![b'a'; super::MAX_COMMIT_OBJECT_BYTES + 1]),
            ),
        ];
        assert_eq!(
            refusals[0],
            Err(SshSigningError::BindingMismatch("fencing token"))
        );
        assert_eq!(refusals[1], Err(SshSigningError::ChangeSetNotOpen));
        assert_eq!(refusals[2], Err(SshSigningError::TargetReferenceMismatch));
        assert_eq!(refusals[3], Err(SshSigningError::ParentMismatch));
        assert_eq!(
            refusals[4],
            Err(SshSigningError::IdentityMismatch("author"))
        );
        assert_eq!(refusals[5], Err(SshSigningError::ExistingSignature));
        assert_eq!(
            refusals[6],
            Err(SshSigningError::InvalidCommit("missing header separator"))
        );
        assert_eq!(refusals[7], Err(SshSigningError::RequestTooLarge));
        let refusal_events = refusal_hook.events()?;
        let expected_reasons = vec![
            GitAuditReasonCode::BindingMismatch,
            GitAuditReasonCode::PolicyMismatch,
            GitAuditReasonCode::PolicyMismatch,
            GitAuditReasonCode::PolicyMismatch,
            GitAuditReasonCode::IdentityMismatch,
            GitAuditReasonCode::CommitAlreadySigned,
            GitAuditReasonCode::MalformedCommit,
            GitAuditReasonCode::CommitTooLarge,
        ];
        for event in &refusal_events {
            event.validate()?;
            assert_eq!(event.action, GitAuditAction::SshSigningRefuse);
            assert_eq!(event.decision, GitAuditDecision::Deny);
            assert_eq!(event.resource_type, GitAuditResourceType::Run);
            assert!(event.metadata.key_id.is_some());
            assert!(
                event
                    .metadata
                    .key_id
                    .as_deref()
                    .is_some_and(|value| { Uuid::parse_str(value).is_ok() })
            );
            assert_eq!(event.metadata.key_status, Some(GitAuditKeyStatus::Active));
            assert_eq!(event.metadata.verify_until, None);
            assert_eq!(event.metadata.commit_oid, None);
        }
        let reasons: Vec<GitAuditReasonCode> = refusal_events
            .iter()
            .filter_map(|event| event.metadata.reason_code)
            .collect();
        assert_eq!(reasons, expected_reasons);

        // Stream-level framing/read refusals emit once and never double-emit.
        let stream_hook = Arc::new(RecordingHook::default());
        let stream_proxy = recording_proxy(stream_hook.clone())?;
        let (_, _) = stream_result(&stream_proxy, &peer(), b"SSH-2.0-OpenSSH\r\n".to_vec());
        let (_, _) = stream_result(
            &stream_proxy,
            &peer(),
            encode_signing_request(&SigningRequest {
                target_reference: String::new(),
                raw_commit: valid.clone(),
            }),
        );
        let oversized_request = {
            let mut bytes = SIGN_REQUEST_MAGIC.to_vec();
            bytes.extend_from_slice(EXPECTED_REFNAME.as_bytes());
            bytes.push(b'\n');
            bytes.resize(
                super::MAX_COMMIT_OBJECT_BYTES + super::MAX_TARGET_REFERENCE_BYTES + 32,
                b'a',
            );
            bytes
        };
        let (_, _) = stream_result(&stream_proxy, &peer(), oversized_request);
        let stream_events = stream_hook.events()?;
        let stream_reasons: Vec<GitAuditReasonCode> = stream_events
            .iter()
            .filter_map(|event| event.metadata.reason_code)
            .collect();
        assert_eq!(
            stream_reasons,
            vec![
                GitAuditReasonCode::MalformedCommit,
                GitAuditReasonCode::MalformedCommit,
                GitAuditReasonCode::CommitTooLarge,
            ]
        );
        for event in &stream_events {
            event.validate()?;
        }

        // Exhaustive closed reason mapping includes reserved codes and no SignatureInvalid emission.
        assert_eq!(
            refuse_reason_for_error(&SshSigningError::SignatureInvalid),
            None
        );
        assert_eq!(
            refuse_reason_for_error(&SshSigningError::RandomSourceFailed),
            Some(GitAuditReasonCode::SigningFailed)
        );
        assert_eq!(
            refuse_reason_for_error(&SshSigningError::Io("audit sink unavailable".to_string())),
            Some(GitAuditReasonCode::SigningFailed)
        );
        assert_eq!(
            refuse_reason_for_error(&SshSigningError::InvalidPolicy("x")),
            Some(GitAuditReasonCode::PolicyMismatch)
        );
        assert_eq!(
            refuse_reason_for_error(&SshSigningError::UnsupportedOperation("x")),
            Some(GitAuditReasonCode::MalformedCommit)
        );
        for reserved in [
            GitAuditReasonCode::KeyUnavailable,
            GitAuditReasonCode::SigningFailed,
        ] {
            let event = proxy.refuse_event(reserved);
            event.validate()?;
            assert_eq!(event.metadata.reason_code, Some(reserved));
        }
        for event in refusal_events.iter().chain(stream_events.iter()) {
            assert_ne!(
                event.metadata.reason_code,
                Some(GitAuditReasonCode::KeyUnavailable)
            );
            assert_ne!(
                event.metadata.reason_code,
                Some(GitAuditReasonCode::SigningFailed)
            );
        }
        Ok(())
    }

    #[test]
    fn signing_ring_handle_key_metadata_is_audited() -> KeyTestResult {
        let store = Arc::new(InMemoryBotKeyStore::new());
        let ring_hook: Arc<dyn GitAuditHook> = Arc::new(NoopGitAuditHook);
        let ring = BotKeyRing::new(store, ring_hook);
        let organization_id = Uuid::parse_str(ORGANIZATION_ID)?;
        let now = ring_now()?;
        let record = ring.generate(organization_id, identity()?, now)?;
        let handle = ring.active_signing_key(organization_id)?;
        let mut ring_binding = binding()?;
        ring_binding.policy.organization_id = organization_id.to_string();
        ring_binding.policy.run_id = RUN_ID.to_string();
        ring_binding.policy.expected_refname = EXPECTED_REFNAME.to_string();
        ring_binding.policy.trusted_author_identity = record.signing_identity.clone();
        ring_binding.policy.trusted_committer_identity = record.signing_identity.clone();
        let proxy_hook = Arc::new(RecordingHook::default());
        let proxy = SshSigningProxy::from_ring_handle(ring_binding, handle)?
            .with_audit_hook(proxy_hook.clone());
        assert_eq!(proxy.key_id(), record.key_id);
        assert_eq!(proxy.public_key_blob(), record.public_key_blob);
        assert!(proxy.key().is_none());
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let signed = proxy.sign_commit(&peer(), &request(root_commit(trusted, trusted)))?;
        assert!(!signed.binary.is_empty());
        let events = proxy_hook.events()?;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        event.validate()?;
        assert_eq!(event.action, GitAuditAction::SshSigningSign);
        assert_eq!(
            event.metadata.key_id.as_deref(),
            Some(record.key_id.to_string().as_str())
        );
        assert_eq!(
            event.metadata.algorithm,
            Some(GitAuditAlgorithm::Ed25519Sha512)
        );
        assert_eq!(event.metadata.key_status, Some(GitAuditKeyStatus::Active));
        assert_eq!(event.metadata.attempt, Some(0));
        assert_eq!(event.metadata.fencing_token, Some(7));
        assert_eq!(event.organization_id, ORGANIZATION_ID);

        // Mismatched organization is rejected at construction.
        let mut mismatched = binding()?;
        mismatched.policy.organization_id =
            Uuid::from_u128(0x0190_a000_0000_7000_8000_0000_0000_00ff).to_string();
        let other_handle = ring.active_signing_key(organization_id)?;
        assert_eq!(
            SshSigningProxy::from_ring_handle(mismatched, other_handle).err(),
            Some(SshSigningError::InvalidPolicy(
                "signing key organization mismatch"
            ))
        );
        Ok(())
    }

    #[test]
    fn sshsig_roundtrip_and_namespace_are_verified() -> Result<(), SshSigningError> {
        let key = BotSigningKey::from_seed("bot@xfeat", [9_u8; 32])?;
        let payload = b"git commit payload";
        let signed = key.sign_git_payload(payload);
        verify_ssh_git_signature(&key.public_key_blob(), payload, &signed.binary)?;
        let mut tampered = signed.binary.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 1;
        }
        assert_eq!(
            verify_ssh_git_signature(&key.public_key_blob(), payload, &tampered),
            Err(SshSigningError::SignatureInvalid)
        );
        Ok(())
    }

    #[test]
    fn only_commit_objects_are_parsed_and_signed() -> Result<(), SshSigningError> {
        let author = "XFeat Bot <bot@xfeat.invalid>";
        let raw = root_commit(author, author);
        let parsed = parse_commit_for_signing(&raw)?;
        assert_eq!(parsed.parents, Vec::<String>::new());
        assert_eq!(parsed.author.email, "bot@xfeat.invalid");
        let tag =
            b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmessage\n";
        assert_eq!(
            parse_commit_for_signing(tag),
            Err(SshSigningError::NotCommitObject)
        );
        let proxy = proxy()?;
        let request = SigningRequest {
            target_reference: "refs/tags/v1".to_string(),
            raw_commit: tag.to_vec(),
        };
        assert_eq!(
            proxy.sign_commit(&peer(), &request),
            Err(SshSigningError::TargetReferenceMismatch)
        );
        Ok(())
    }

    #[test]
    fn forged_author_and_committer_are_rejected_before_signing() -> Result<(), SshSigningError> {
        let proxy = proxy()?;
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let forged = "Eve <eve@evil.invalid>";
        let target_reference = EXPECTED_REFNAME.to_string();
        let forged_author = SigningRequest {
            target_reference: target_reference.clone(),
            raw_commit: root_commit(forged, trusted),
        };
        assert_eq!(
            proxy.sign_commit(&peer(), &forged_author),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        let forged_committer = SigningRequest {
            target_reference,
            raw_commit: root_commit(trusted, forged),
        };
        assert_eq!(
            proxy.sign_commit(&peer(), &forged_committer),
            Err(SshSigningError::IdentityMismatch("committer"))
        );

        let other = CommitIdentity::new("Eve", "eve@evil.invalid")?;
        let trusted_identity = identity()?;
        let mut committer_rejected_binding = binding()?;
        committer_rejected_binding.policy.trusted_author_identity = trusted_identity.clone();
        committer_rejected_binding.policy.trusted_committer_identity = other.clone();
        let committer_rejected_proxy = SshSigningProxy::new(
            committer_rejected_binding,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?;
        let matching_author_commit = SigningRequest {
            target_reference: EXPECTED_REFNAME.to_string(),
            raw_commit: root_commit(trusted, trusted),
        };
        assert_eq!(
            committer_rejected_proxy.sign_commit(&peer(), &matching_author_commit),
            Err(SshSigningError::IdentityMismatch("committer"))
        );

        let mut author_rejected_binding = binding()?;
        author_rejected_binding.policy.trusted_author_identity = other;
        author_rejected_binding.policy.trusted_committer_identity = trusted_identity;
        let author_rejected_proxy = SshSigningProxy::new(
            author_rejected_binding,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?;
        assert_eq!(
            author_rejected_proxy.sign_commit(&peer(), &matching_author_commit),
            Err(SshSigningError::IdentityMismatch("author"))
        );
        Ok(())
    }

    #[test]
    fn wrong_parent_reference_fence_and_closed_change_set_rejected() -> Result<(), SshSigningError>
    {
        let proxy = proxy()?;
        let trusted = "XFeat Bot <bot@xfeat.invalid>";
        let good_reference = EXPECTED_REFNAME;
        let mut wrong_reference = SigningRequest {
            target_reference: "refs/heads/main".to_string(),
            raw_commit: root_commit(trusted, trusted),
        };
        assert_eq!(
            proxy.sign_commit(&peer(), &wrong_reference),
            Err(SshSigningError::TargetReferenceMismatch)
        );
        wrong_reference.target_reference = good_reference.to_string();

        let wrong_parent_raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 1111111111111111111111111111111111111111\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n".to_vec();
        let wrong_parent = SigningRequest {
            target_reference: good_reference.to_string(),
            raw_commit: wrong_parent_raw,
        };
        assert_eq!(
            proxy.sign_commit(&peer(), &wrong_parent),
            Err(SshSigningError::ParentMismatch)
        );

        let stale_peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "6".to_string(),
        };
        let good = SigningRequest {
            target_reference: good_reference.to_string(),
            raw_commit: root_commit(trusted, trusted),
        };
        assert_eq!(
            proxy.sign_commit(&stale_peer, &good),
            Err(SshSigningError::BindingMismatch("fencing token"))
        );

        let mut closed_binding = binding()?;
        closed_binding.policy.change_set_state = ChangeSetState::Closed;
        let closed_proxy = SshSigningProxy::new(
            closed_binding,
            BotSigningKey::from_seed("bot@xfeat", [7; 32])?,
        )?;
        assert_eq!(
            closed_proxy.sign_commit(&peer(), &good),
            Err(SshSigningError::ChangeSetNotOpen)
        );
        Ok(())
    }

    #[test]
    fn ssh_userauth_attempt_on_signing_stream_is_blocked() -> Result<(), Box<dyn std::error::Error>>
    {
        let proxy = proxy()?;
        let mut auth_input = std::io::Cursor::new(
            b"SSH-2.0-OpenSSH_9.6\r\n\x00\x00\x00\x1c\x05\x00\x00\x00\x00".to_vec(),
        );
        let mut auth_output = Vec::new();
        let expected_error = SshSigningError::UnsupportedOperation(
            "SSH userauth and non-signing requests are blocked",
        );
        assert_eq!(
            proxy.handle_stream(&mut Duplex::new(&mut auth_input, &mut auth_output), &peer()),
            Err(expected_error.clone())
        );
        let mut expected_frame = SIGN_ERROR_MAGIC.to_vec();
        expected_frame.extend_from_slice(expected_error.to_string().as_bytes());
        assert_eq!(auth_output, expected_frame);

        // Ensure the typed request path still works.
        let mut request_bytes = Vec::new();
        request_bytes.extend_from_slice(SIGN_REQUEST_MAGIC);
        request_bytes.extend_from_slice(EXPECTED_REFNAME.as_bytes());
        request_bytes.push(b'\n');
        request_bytes.extend_from_slice(&root_commit(
            "XFeat Bot <bot@xfeat.invalid>",
            "XFeat Bot <bot@xfeat.invalid>",
        ));
        let mut input = std::io::Cursor::new(request_bytes);
        let mut output = Vec::new();
        let signed = proxy.handle_stream(&mut Duplex::new(&mut input, &mut output), &peer())?;
        assert!(!signed.binary.is_empty());
        Ok(())
    }

    struct Duplex<'a> {
        input: &'a mut std::io::Cursor<Vec<u8>>,
        output: &'a mut Vec<u8>,
    }

    impl<'a> Duplex<'a> {
        fn new(input: &'a mut std::io::Cursor<Vec<u8>>, output: &'a mut Vec<u8>) -> Self {
            Self { input, output }
        }
    }

    impl std::io::Read for Duplex<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl std::io::Write for Duplex<'_> {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.output.write(buffer)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parsed_commit_struct_is_exposed() -> Result<(), SshSigningError> {
        let parsed: ParsedCommit = parse_commit_for_signing(&root_commit(
            "XFeat Bot <bot@xfeat.invalid>",
            "XFeat Bot <bot@xfeat.invalid>",
        ))?;
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert!(!parsed.has_signature);
        Ok(())
    }

    fn sshsig_envelope(
        embedded_public_key: &[u8],
        namespace: &[u8],
        hash_algorithm: &[u8],
        signature_wrapper: &[u8],
    ) -> Vec<u8> {
        sshsig_envelope_with_reserved(
            embedded_public_key,
            namespace,
            b"",
            hash_algorithm,
            signature_wrapper,
        )
    }

    fn sshsig_envelope_with_reserved(
        embedded_public_key: &[u8],
        namespace: &[u8],
        reserved: &[u8],
        hash_algorithm: &[u8],
        signature_wrapper: &[u8],
    ) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(SSHSIG_MAGIC);
        blob.extend_from_slice(&1_u32.to_be_bytes());
        ssh_string(&mut blob, embedded_public_key);
        ssh_string(&mut blob, namespace);
        ssh_string(&mut blob, reserved);
        ssh_string(&mut blob, hash_algorithm);
        ssh_string(&mut blob, signature_wrapper);
        blob
    }

    fn ed25519_public_key_blob(algorithm: &[u8], key_bytes: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        ssh_string(&mut blob, algorithm);
        ssh_string(&mut blob, key_bytes);
        blob
    }

    fn signature_wrapper_from_signed(signed_blob: &[u8]) -> Result<Vec<u8>, SshSigningError> {
        let Some(mut cursor) = signed_blob.strip_prefix(SSHSIG_MAGIC) else {
            return Err(SshSigningError::SignatureInvalid);
        };
        if read_u32(&mut cursor)? != 1 {
            return Err(SshSigningError::SignatureInvalid);
        }
        let _embedded_public_key = read_ssh_string(&mut cursor)?;
        let _namespace = read_ssh_string(&mut cursor)?;
        let _reserved = read_ssh_string(&mut cursor)?;
        let _hash_algorithm = read_ssh_string(&mut cursor)?;
        let signature_wrapper = read_ssh_string(&mut cursor)?;
        Ok(signature_wrapper.to_vec())
    }

    #[test]
    fn malformed_sshsig_envelopes_are_rejected() -> Result<(), SshSigningError> {
        let key = BotSigningKey::from_seed("bot@xfeat", [9_u8; 32])?;
        let payload = b"git commit payload";
        let signed = key.sign_git_payload(payload);
        let public_key_blob = key.public_key_blob();

        let mut wrong_version = signed.binary.clone();
        let Some(version_last_byte) = wrong_version.get_mut(9) else {
            panic!("signed blob is missing the version field");
        };
        *version_last_byte = 2;
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &wrong_version),
            Err(SshSigningError::SignatureInvalid)
        );

        let namespace_field = b"\x00\x00\x00\x03git";
        let mut wrong_namespace = signed.binary.clone();
        let Some(namespace_offset) = wrong_namespace
            .windows(namespace_field.len())
            .position(|window| window == namespace_field)
        else {
            panic!("signed blob is missing the git namespace field");
        };
        let namespace_value_start = namespace_offset + 4;
        let Some(namespace_value) =
            wrong_namespace.get_mut(namespace_value_start..namespace_value_start + 3)
        else {
            panic!("signed blob namespace field is truncated");
        };
        namespace_value.copy_from_slice(b"giz");
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &wrong_namespace),
            Err(SshSigningError::SignatureInvalid)
        );

        let signature_wrapper = signature_wrapper_from_signed(&signed.binary)?;
        let mut public_key_with_trailing = public_key_blob.clone();
        public_key_with_trailing.push(0);
        let trailing_public_key_envelope = sshsig_envelope(
            &public_key_with_trailing,
            b"git",
            b"sha512",
            &signature_wrapper,
        );
        assert_eq!(
            verify_ssh_git_signature(
                &public_key_with_trailing,
                payload,
                &trailing_public_key_envelope
            ),
            Err(SshSigningError::SignatureInvalid)
        );

        let key_bytes = decode_ed25519_public_key(&key.public_key_blob())?;
        let wrong_algorithm_public_key = ed25519_public_key_blob(b"ssh-rsa", &key_bytes);
        let wrong_algorithm_envelope = sshsig_envelope(
            &wrong_algorithm_public_key,
            b"git",
            b"sha512",
            &signature_wrapper,
        );
        assert_eq!(
            verify_ssh_git_signature(
                &wrong_algorithm_public_key,
                payload,
                &wrong_algorithm_envelope
            ),
            Err(SshSigningError::SignatureInvalid)
        );

        let Some(short_key_bytes) = key_bytes.get(..31) else {
            panic!("ed25519 public key is shorter than 31 bytes");
        };
        let wrong_length_public_key = ed25519_public_key_blob(b"ssh-ed25519", short_key_bytes);
        let wrong_length_envelope = sshsig_envelope(
            &wrong_length_public_key,
            b"git",
            b"sha512",
            &signature_wrapper,
        );
        assert_eq!(
            verify_ssh_git_signature(&wrong_length_public_key, payload, &wrong_length_envelope),
            Err(SshSigningError::SignatureInvalid)
        );

        let other_key = BotSigningKey::from_seed("other@xfeat", [11_u8; 32])?;
        let wrong_embedded_envelope = sshsig_envelope(
            &other_key.public_key_blob(),
            b"git",
            b"sha512",
            &signature_wrapper,
        );
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &wrong_embedded_envelope),
            Err(SshSigningError::SignatureInvalid)
        );

        let wrong_hash_algorithm_envelope =
            sshsig_envelope(&public_key_blob, b"git", b"sha256", &signature_wrapper);
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &wrong_hash_algorithm_envelope),
            Err(SshSigningError::SignatureInvalid)
        );

        let non_empty_reserved_envelope = sshsig_envelope_with_reserved(
            &public_key_blob,
            b"git",
            b"reserved",
            b"sha512",
            &signature_wrapper,
        );
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &non_empty_reserved_envelope),
            Err(SshSigningError::SignatureInvalid)
        );

        let mut trailing_byte = signed.binary.clone();
        trailing_byte.push(0);
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &trailing_byte),
            Err(SshSigningError::SignatureInvalid)
        );

        let mut truncated = signed.binary.clone();
        let _ = truncated.pop();
        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, &truncated),
            Err(SshSigningError::SignatureInvalid)
        );

        assert_eq!(
            verify_ssh_git_signature(&public_key_blob, payload, b"SSHSIG"),
            Err(SshSigningError::SignatureInvalid)
        );
        Ok(())
    }

    #[test]
    fn legacy_bot_signing_key_rejects_unsafe_principals() {
        for invalid in [
            "",
            "bot @xfeat",
            "bot@xfeat\nattacker",
            "bot@xfeat,attacker@evil",
            "bot@xfeat;attacker",
            "bot@xfeat\"attacker",
            "bot@xfeat'attacker",
            "bot@xfeat*",
            "bot@xfeat?",
            "ünicode@xfeat",
            &format!("{}@xfeat", "a".repeat(251)),
        ] {
            assert_eq!(
                BotSigningKey::from_seed(invalid, [9_u8; 32]).err(),
                Some(SshSigningError::InvalidPolicy("invalid signer identity")),
                "{invalid:?}"
            );
            assert_eq!(
                BotSigningKey::generate(invalid).err(),
                Some(SshSigningError::InvalidPolicy("invalid signer identity")),
                "{invalid:?}"
            );
        }
        let valid = BotSigningKey::from_seed("bot+ci_1@xfeat.invalid", [9_u8; 32]);
        assert!(valid.is_ok());
    }

    #[test]
    fn legacy_bot_signing_key_and_proxy_debug_are_redacted() -> Result<(), SshSigningError> {
        let canary = [0xAB_u8; 32];
        let key = BotSigningKey::from_seed("bot@xfeat", canary)?;
        let key_debug = format!("{key:?}");
        assert!(key_debug.contains("<redacted>"));
        assert!(key_debug.contains("SshBotKeySigningKey(<redacted>)"));
        let proxy = SshSigningProxy::new(binding()?, key)?;
        let proxy_debug = format!("{proxy:?}");
        assert!(proxy_debug.contains("<redacted>"));
        assert!(proxy_debug.contains("SshBotKeySigningKey(<redacted>)"));
        let canary_hex = "ab".repeat(32);
        let canary_base64 = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
        for rendered in [&key_debug, &proxy_debug] {
            assert!(!rendered.contains("171"));
            assert!(!rendered.contains(&canary_hex));
            assert!(!rendered.contains("ABABAB"));
            assert!(!rendered.contains(canary_base64));
            assert!(!rendered.contains("bot@xfeat"));
        }
        Ok(())
    }

    #[test]
    fn malformed_commit_objects_are_rejected() -> Result<(), SshSigningError> {
        assert_eq!(
            parse_commit_for_signing(&[0xff, 0xfe]),
            Err(SshSigningError::InvalidCommit("not UTF-8"))
        );
        assert_eq!(
            parse_commit_for_signing(b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"),
            Err(SshSigningError::InvalidCommit("missing header separator"))
        );
        assert_eq!(
            parse_commit_for_signing(b"type commit\n\nmessage\n"),
            Err(SshSigningError::NotCommitObject)
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  gpgsig\n\nmessage\n"
            ),
            Err(SshSigningError::ExistingSignature)
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  gpgsig-sha256 fake\n\nmessage\n"
            ),
            Err(SshSigningError::ExistingSignature)
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("missing committer"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("missing author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("duplicate author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot bot@xfeat.invalid 1700000000 +0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +00000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author  <bot@xfeat.invalid> 1700000000 +0000\n\
                  committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("author"))
        );
        assert_eq!(
            parse_commit_for_signing(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                  author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
                  committer XFeat Bot <> 1700000000 +0000\n\nmessage\n"
            ),
            Err(SshSigningError::InvalidCommit("committer"))
        );
        Ok(())
    }

    fn ring_uuid(value: u128) -> Uuid {
        Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0000 | value)
    }

    fn ring_now() -> Result<DateTime<Utc>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(DateTime::parse_from_rfc3339("2027-01-02T03:04:05.123456789Z")?.with_timezone(&Utc))
    }

    type RingFixture = (Arc<BotKeyRing>, CommitIdentity, DateTime<Utc>, Uuid);

    fn ring_fixture() -> Result<RingFixture, Box<dyn std::error::Error + Send + Sync>> {
        let store = Arc::new(InMemoryBotKeyStore::new());
        let hook: Arc<dyn crate::git_audit::GitAuditHook> = Arc::new(NoopGitAuditHook);
        Ok((
            Arc::new(BotKeyRing::new(store, hook)),
            CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?,
            ring_now()?,
            ring_uuid(1),
        ))
    }

    #[test]
    fn verify_ssh_git_signature_with_key_set_accepts_allowed_and_rejects_others() -> KeyTestResult {
        let (ring, identity, now, organization_id) = ring_fixture()?;
        let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nkey-set payload\n";
        let first = ring.generate(organization_id, identity.clone(), now)?;
        let handle_a = ring.active_signing_key(organization_id)?;
        let signed_a = handle_a.sign_git_payload(payload);
        let set_now = ring.verification_key_set(organization_id, now)?;
        assert_eq!(set_now.organization_id(), organization_id);
        assert_eq!(set_now.evaluated_at(), now);
        assert_eq!(set_now.keys().count(), 1);
        let record = set_now.verify_ssh_git_signature(payload, &signed_a.binary)?;
        assert_eq!(record.key_id, first.key_id);
        assert_eq!(record.status, SshBotKeyStatus::Active);
        assert_eq!(record.organization_id, organization_id);
        verify_ssh_git_signature(&first.public_key_blob, payload, &signed_a.binary)?;
        assert_eq!(set_now.get(&first.key_id), Some(&first));
        assert_eq!(
            set_now.get_by_public_key_blob(&first.public_key_blob),
            Some(&first)
        );
        assert_eq!(
            set_now
                .verify_ssh_git_signature(payload, &signed_a.binary)?
                .key_id,
            first.key_id
        );

        let outcome = ring.rotate(
            BotKeyRotationRequest::new(organization_id, ring_uuid(0x100)).with_overlap_days(30),
            now,
        )?;
        let second = outcome.new_active_key.clone();
        let deadline = outcome.previous_verify_until;
        let handle_b = ring.active_signing_key(organization_id)?;
        let signed_b = handle_b.sign_git_payload(payload);
        let set_both = ring.verification_key_set(organization_id, now)?;
        assert_eq!(set_both.keys().count(), 2);
        let key_ids: Vec<Uuid> = set_both.keys().map(|record| record.key_id).collect();
        let mut sorted = key_ids.clone();
        sorted.sort();
        assert_eq!(key_ids, sorted);
        let verified_a = set_both.verify_ssh_git_signature(payload, &signed_a.binary)?;
        assert_eq!(verified_a.key_id, first.key_id);
        assert_eq!(verified_a.status, SshBotKeyStatus::VerifyOnly);
        assert_eq!(verified_a.verify_until, Some(deadline));
        let verified_b = set_both.verify_ssh_git_signature(payload, &signed_b.binary)?;
        assert_eq!(verified_b.key_id, second.key_id);
        assert_eq!(verified_b.status, SshBotKeyStatus::Active);
        assert_eq!(set_both.get(&second.key_id), Some(&second));
        assert_eq!(
            set_both.get_by_public_key_blob(&second.public_key_blob),
            Some(&second)
        );

        let set_at_deadline = ring.verification_key_set(organization_id, deadline)?;
        assert_eq!(
            set_at_deadline
                .verify_ssh_git_signature(payload, &signed_a.binary)?
                .key_id,
            first.key_id
        );
        let set_after =
            ring.verification_key_set(organization_id, deadline + Duration::nanoseconds(1))?;
        assert_eq!(
            set_after.verify_ssh_git_signature(payload, &signed_a.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );
        assert_eq!(
            ring.resolve_verification_key(
                organization_id,
                &first.public_key_blob,
                deadline + Duration::nanoseconds(1)
            ),
            Err(crate::ssh_bot_keys::SshBotKeyError::KeyRejected(
                SshBotKeyRejection::Expired
            ))
        );

        let empty_set = ring.verification_key_set(ring_uuid(99), now)?;
        assert_eq!(
            empty_set.verify_ssh_git_signature(payload, &signed_a.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );

        let other_key = crate::ssh_bot_keys::SshBotKeySigningKey::from_seed([9_u8; 32])?;
        let unknown_signed = other_key.sign_git_payload(payload);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &unknown_signed.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );

        let mut tampered = signed_b.binary.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 1;
        }
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &tampered),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        assert_eq!(
            set_both.verify_ssh_git_signature(b"different payload", &signed_b.binary),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );

        let wrapper_b = signature_wrapper_from_signed(&signed_b.binary)?;
        let wrong_namespace =
            sshsig_envelope(&second.public_key_blob, b"ssh", b"sha512", &wrapper_b);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &wrong_namespace),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let wrong_hash = sshsig_envelope(&second.public_key_blob, b"git", b"sha256", &wrapper_b);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &wrong_hash),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let non_empty_reserved = sshsig_envelope_with_reserved(
            &second.public_key_blob,
            b"git",
            b"reserved",
            b"sha512",
            &wrapper_b,
        );
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &non_empty_reserved),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let wrong_embedded = sshsig_envelope(&first.public_key_blob, b"git", b"sha512", &wrapper_b);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &wrong_embedded),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let wrapper_a = signature_wrapper_from_signed(&signed_a.binary)?;
        let mixed = sshsig_envelope(&second.public_key_blob, b"git", b"sha512", &wrapper_a);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &mixed),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );

        let mut cursor = wrapper_b.as_slice();
        let _algorithm = read_ssh_string(&mut cursor)?;
        let signature_bytes = read_ssh_string(&mut cursor)?;
        let mut wrong_algorithm_wrapper = Vec::new();
        ssh_string(&mut wrong_algorithm_wrapper, b"ssh-rsa");
        ssh_string(&mut wrong_algorithm_wrapper, signature_bytes);
        let wrong_algorithm_envelope = sshsig_envelope(
            &second.public_key_blob,
            b"git",
            b"sha512",
            &wrong_algorithm_wrapper,
        );
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &wrong_algorithm_envelope),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        if signature_bytes.len() != 64 {
            return Err("expected 64-byte ed25519 signature".into());
        }
        let mut short_wrapper = Vec::new();
        ssh_string(&mut short_wrapper, b"ssh-ed25519");
        ssh_string(&mut short_wrapper, &signature_bytes[..63]);
        let short_envelope =
            sshsig_envelope(&second.public_key_blob, b"git", b"sha512", &short_wrapper);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &short_envelope),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );

        let mut trailing = signed_b.binary.clone();
        trailing.push(0);
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &trailing),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let mut truncated = signed_b.binary.clone();
        let _ = truncated.pop();
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &truncated),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        let mut wrong_version = signed_b.binary.clone();
        if let Some(version_byte) = wrong_version.get_mut(9) {
            *version_byte = 2;
        }
        assert_eq!(
            set_both.verify_ssh_git_signature(payload, &wrong_version),
            Err(SshBotKeyVerificationError::SignatureInvalid)
        );
        Ok(())
    }

    #[test]
    fn verify_ssh_git_signature_with_key_set_rejects_retired_and_revoked() -> KeyTestResult {
        let (ring, identity, now, organization_id) = ring_fixture()?;
        let payload = b"retired-revoked payload";
        let generated = ring.generate(organization_id, identity, now)?;
        let signed = ring
            .active_signing_key(organization_id)?
            .sign_git_payload(payload);
        let set = ring.verification_key_set(organization_id, now)?;
        assert!(
            set.verify_ssh_git_signature(payload, &signed.binary)
                .is_ok()
        );
        ring.retire(organization_id, generated.key_id, now)?;
        let retired_set = ring.verification_key_set(organization_id, now)?;
        assert_eq!(retired_set.keys().count(), 0);
        assert_eq!(
            retired_set.verify_ssh_git_signature(payload, &signed.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );
        assert_eq!(
            ring.resolve_verification_key_by_id(organization_id, generated.key_id, now),
            Err(crate::ssh_bot_keys::SshBotKeyError::KeyRejected(
                SshBotKeyRejection::Retired
            ))
        );

        let (ring_revoked, identity_revoked, now_revoked, organization_revoked) = ring_fixture()?;
        let generated_revoked =
            ring_revoked.generate(organization_revoked, identity_revoked, now_revoked)?;
        let signed_revoked = ring_revoked
            .active_signing_key(organization_revoked)?
            .sign_git_payload(payload);
        assert!(
            ring_revoked
                .verification_key_set(organization_revoked, now_revoked)?
                .verify_ssh_git_signature(payload, &signed_revoked.binary)
                .is_ok()
        );
        ring_revoked.revoke(organization_revoked, generated_revoked.key_id, now_revoked)?;
        let revoked_set = ring_revoked.verification_key_set(organization_revoked, now_revoked)?;
        assert_eq!(revoked_set.keys().count(), 0);
        assert_eq!(
            revoked_set.verify_ssh_git_signature(payload, &signed_revoked.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );
        assert_eq!(
            ring_revoked.resolve_verification_key_by_id(
                organization_revoked,
                generated_revoked.key_id,
                now_revoked
            ),
            Err(crate::ssh_bot_keys::SshBotKeyError::KeyRejected(
                SshBotKeyRejection::Revoked
            ))
        );
        Ok(())
    }
}
