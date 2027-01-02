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

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::proxy::{PeerIdentity, TransportPeer};
use crate::ssh_bot_keys::{
    SshBotKeyRecord, SshBotKeySigningKey, SshBotKeyVerificationError, SshBotKeyVerificationSet,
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
/// Upper bound for one raw commit object accepted by the proxy.
pub const MAX_COMMIT_OBJECT_BYTES: usize = 1024 * 1024;
/// Upper bound for the target reference carried in a signing request.
pub const MAX_TARGET_REFERENCE_BYTES: usize = 512;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitIdentity {
    pub name: String,
    pub email: String,
}

impl CommitIdentity {
    pub fn new(name: impl Into<String>, email: impl Into<String>) -> Result<Self, SshSigningError> {
        let name = name.into();
        let email = email.into();
        if name.is_empty() || name.contains('<') || name.contains('>') || name.contains('\n') {
            return Err(SshSigningError::InvalidPolicy("invalid identity name"));
        }
        if email.is_empty() || email.contains('<') || email.contains('>') || email.contains('\n') {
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
#[derive(Debug, Clone)]
pub struct SigningPolicy {
    pub run_id: String,
    pub expected_branch: String,
    /// Exact ordered parent OIDs expected for the commit (empty for a root commit).
    pub expected_parents: Vec<String>,
    pub allowed_authors: Vec<CommitIdentity>,
    pub allowed_committers: Vec<CommitIdentity>,
    pub change_set_id: String,
    pub change_set_state: ChangeSetState,
}

impl SigningPolicy {
    fn validate(&self) -> Result<(), SshSigningError> {
        if self.run_id.is_empty() {
            return Err(SshSigningError::InvalidPolicy("empty run_id"));
        }
        if self.expected_branch.is_empty() || self.expected_branch.contains('\n') {
            return Err(SshSigningError::InvalidPolicy("invalid expected_branch"));
        }
        if self.change_set_id.is_empty() {
            return Err(SshSigningError::InvalidPolicy("empty change_set_id"));
        }
        if self.allowed_authors.is_empty() || self.allowed_committers.is_empty() {
            return Err(SshSigningError::InvalidPolicy(
                "empty author or committer allowlist",
            ));
        }
        for oid in &self.expected_parents {
            if !is_git_oid_hex(oid) {
                return Err(SshSigningError::InvalidPolicy(
                    "invalid expected parent OID",
                ));
            }
        }
        Ok(())
    }
}

/// Transport binding for one signing-only proxy listener.
#[derive(Debug, Clone)]
pub struct SigningBinding {
    pub run_id: String,
    pub expected_branch: String,
    pub fencing_token: String,
    pub peer_identity: PeerIdentity,
    pub policy: SigningPolicy,
}

impl SigningBinding {
    pub fn allows(&self, peer: &TransportPeer) -> Result<(), SshSigningError> {
        if peer.identity != self.peer_identity {
            return Err(SshSigningError::BindingMismatch("peer identity"));
        }
        if peer.fencing_token != self.fencing_token {
            return Err(SshSigningError::BindingMismatch("fencing token"));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), SshSigningError> {
        if self.run_id.is_empty() || self.expected_branch.is_empty() {
            return Err(SshSigningError::InvalidPolicy(
                "empty run_id or expected_branch",
            ));
        }
        if self.fencing_token.is_empty() {
            return Err(SshSigningError::InvalidPolicy("empty fencing token"));
        }
        if self.policy.run_id != self.run_id || self.policy.expected_branch != self.expected_branch
        {
            return Err(SshSigningError::InvalidPolicy(
                "policy does not match transport binding",
            ));
        }
        self.policy.validate()
    }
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
        Ok(Self { identity, signing })
    }

    /// Generates a fresh random key on the host from the OS CSPRNG.
    pub fn generate(identity: impl Into<String>) -> Result<Self, SshSigningError> {
        let identity = identity.into();
        if !is_safe_allowed_signers_principal(&identity) {
            return Err(SshSigningError::InvalidPolicy("invalid signer identity"));
        }
        let signing =
            SshBotKeySigningKey::generate().map_err(|_| SshSigningError::RandomSourceFailed)?;
        Ok(Self { identity, signing })
    }

    pub fn identity(&self) -> &str {
        &self.identity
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSignature {
    pub binary: Vec<u8>,
    pub armor: String,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRequest {
    pub target_reference: String,
    pub raw_commit: Vec<u8>,
}

/// Parsed raw Git commit header relevant to signing policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: CommitIdentity,
    pub committer: CommitIdentity,
    pub has_signature: bool,
}

/// Parses and validates a raw Git commit object for signing.
pub fn parse_commit_for_signing(raw: &[u8]) -> Result<ParsedCommit, SshSigningError> {
    let text = std::str::from_utf8(raw).map_err(|_| SshSigningError::InvalidCommit("not UTF-8"))?;
    if text.starts_with("object ") || text.starts_with("tag ") {
        return Err(SshSigningError::NotCommitObject);
    }
    let Some(header_end) = text.find("\n\n") else {
        return Err(SshSigningError::InvalidCommit("missing header separator"));
    };
    let headers = &text[..header_end];
    let mut lines = headers.split('\n');
    let Some(first) = lines.next() else {
        return Err(SshSigningError::InvalidCommit("empty object"));
    };
    let Some(tree) = first.strip_prefix("tree ") else {
        return Err(SshSigningError::NotCommitObject);
    };
    if !is_git_oid_hex(tree) {
        return Err(SshSigningError::InvalidCommit("invalid tree OID"));
    }
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    for line in lines {
        if line.starts_with(' ') {
            // Continuation line (for example `gpgsig` or encoding); ignored.
            continue;
        }
        if line == "gpgsig" || line.starts_with("gpgsig-") {
            return Err(SshSigningError::ExistingSignature);
        }
        if let Some(value) = line.strip_prefix("parent ") {
            if !is_git_oid_hex(value) {
                return Err(SshSigningError::InvalidCommit("invalid parent OID"));
            }
            parents.push(value.to_string());
        } else if let Some(value) = line.strip_prefix("author ") {
            if author.is_some() {
                return Err(SshSigningError::InvalidCommit("duplicate author"));
            }
            author = Some(parse_identity_line(value, "author")?);
        } else if let Some(value) = line.strip_prefix("committer ") {
            if committer.is_some() {
                return Err(SshSigningError::InvalidCommit("duplicate committer"));
            }
            committer = Some(parse_identity_line(value, "committer")?);
        }
    }
    let Some(author) = author else {
        return Err(SshSigningError::InvalidCommit("missing author"));
    };
    let Some(committer) = committer else {
        return Err(SshSigningError::InvalidCommit("missing committer"));
    };
    Ok(ParsedCommit {
        tree: tree.to_string(),
        parents,
        author,
        committer,
        // Any `gpgsig`/`gpgsig-` header is rejected earlier in the header loop.
        has_signature: false,
    })
}

fn parse_identity_line(value: &str, role: &'static str) -> Result<CommitIdentity, SshSigningError> {
    let Some((name, rest)) = value.split_once(" <") else {
        return Err(SshSigningError::InvalidCommit(role));
    };
    let Some((email, tail)) = rest.split_once("> ") else {
        return Err(SshSigningError::InvalidCommit(role));
    };
    let mut tail_parts = tail.split(' ');
    let (Some(timestamp), Some(timezone)) = (tail_parts.next(), tail_parts.next()) else {
        return Err(SshSigningError::InvalidCommit(role));
    };
    if tail_parts.next().is_some()
        || timestamp.is_empty()
        || !timestamp.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SshSigningError::InvalidCommit(role));
    }
    let Some(offset_digits) = timezone
        .strip_prefix('+')
        .or_else(|| timezone.strip_prefix('-'))
    else {
        return Err(SshSigningError::InvalidCommit(role));
    };
    if offset_digits.len() != 4 || !offset_digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SshSigningError::InvalidCommit(role));
    }
    CommitIdentity::new(name, email).map_err(|_| SshSigningError::InvalidCommit(role))
}

fn is_git_oid_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityRole {
    Author,
    Committer,
}

impl IdentityRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Author => "author",
            Self::Committer => "committer",
        }
    }
}

fn authorize_identity(
    role: IdentityRole,
    allowed_identities: &[CommitIdentity],
    identity: &CommitIdentity,
) -> Result<(), SshSigningError> {
    if allowed_identities.iter().any(|allowed| allowed == identity) {
        Ok(())
    } else {
        Err(SshSigningError::IdentityMismatch(role.as_str()))
    }
}

/// Host-side signing-only SSH proxy for one `(run_id, binding_id)` listener.
pub struct SshSigningProxy {
    binding: SigningBinding,
    key: BotSigningKey,
}

impl fmt::Debug for SshSigningProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshSigningProxy")
            .field("binding", &"<redacted>")
            .field("key", &self.key)
            .finish()
    }
}

impl SshSigningProxy {
    pub fn new(binding: SigningBinding, key: BotSigningKey) -> Result<Self, SshSigningError> {
        binding.validate()?;
        Ok(Self { binding, key })
    }

    pub fn binding(&self) -> &SigningBinding {
        &self.binding
    }

    pub fn key(&self) -> &BotSigningKey {
        &self.key
    }

    /// Validates and signs a raw commit object. No key operation happens before every check passes.
    pub fn sign_commit(
        &self,
        peer: &TransportPeer,
        request: &SigningRequest,
    ) -> Result<SignedSignature, SshSigningError> {
        self.binding.allows(peer)?;
        if self.binding.policy.change_set_state != ChangeSetState::Open {
            return Err(SshSigningError::ChangeSetNotOpen);
        }
        if request.target_reference != self.binding.expected_branch {
            return Err(SshSigningError::TargetReferenceMismatch);
        }
        if request.raw_commit.len() > MAX_COMMIT_OBJECT_BYTES {
            return Err(SshSigningError::RequestTooLarge);
        }
        let parsed = parse_commit_for_signing(&request.raw_commit)?;
        authorize_identity(
            IdentityRole::Author,
            &self.binding.policy.allowed_authors,
            &parsed.author,
        )?;
        authorize_identity(
            IdentityRole::Committer,
            &self.binding.policy.allowed_committers,
            &parsed.committer,
        )?;
        if parsed.parents != self.binding.policy.expected_parents {
            return Err(SshSigningError::ParentMismatch);
        }
        Ok(self.key.sign_git_payload(&request.raw_commit))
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
        let request = read_signing_request(stream)?;
        let signed = self.sign_commit(peer, &request)?;
        stream.write_all(SIGN_RESPONSE_MAGIC)?;
        stream.write_all(&signed.binary)?;
        stream.flush()?;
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
        .read_to_end(&mut buffer)?;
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
        SIGN_REQUEST_MAGIC, SSHSIG_MAGIC, SigningBinding, SigningPolicy, SigningRequest,
        SshSigningError, SshSigningProxy, decode_ed25519_public_key, parse_commit_for_signing,
        read_ssh_string, read_u32, ssh_string, verify_ssh_git_signature,
    };
    use crate::proxy::{PeerIdentity, TransportPeer};

    use chrono::{DateTime, Duration, Utc};
    use std::sync::Arc;
    use uuid::Uuid;

    use crate::git_audit::NoopGitAuditHook;
    use crate::ssh_bot_keys::{
        BotKeyRing, BotKeyRotationRequest, InMemoryBotKeyStore, SshBotKeyRejection,
        SshBotKeyStatus, SshBotKeyVerificationError,
    };

    type KeyTestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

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
            run_id: "run-xf7".to_string(),
            expected_branch: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
            expected_parents: Vec::new(),
            allowed_authors: vec![trusted.clone()],
            allowed_committers: vec![trusted],
            change_set_id: "change_set-xf7".to_string(),
            change_set_state: ChangeSetState::Open,
        };
        Ok(SigningBinding {
            run_id: "run-xf7".to_string(),
            expected_branch: policy.expected_branch.clone(),
            fencing_token: "fence-7".to_string(),
            peer_identity: PeerIdentity::VsockGuestCid(42),
            policy,
        })
    }

    fn peer() -> TransportPeer {
        TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "fence-7".to_string(),
        }
    }

    fn proxy() -> Result<SshSigningProxy, SshSigningError> {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        SshSigningProxy::new(binding()?, key)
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
        let target_reference = "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string();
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
        committer_rejected_binding.policy.allowed_authors = vec![trusted_identity.clone()];
        committer_rejected_binding.policy.allowed_committers = vec![other.clone()];
        let committer_rejected_proxy = SshSigningProxy::new(
            committer_rejected_binding,
            BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
        )?;
        let matching_author_commit = SigningRequest {
            target_reference: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
            raw_commit: root_commit(trusted, trusted),
        };
        assert_eq!(
            committer_rejected_proxy.sign_commit(&peer(), &matching_author_commit),
            Err(SshSigningError::IdentityMismatch("committer"))
        );

        let mut author_rejected_binding = binding()?;
        author_rejected_binding.policy.allowed_authors = vec![other];
        author_rejected_binding.policy.allowed_committers = vec![trusted_identity];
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
        let good_reference = "refs/heads/agent/task-xf7/run-xf7/1/repository";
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
            fencing_token: "fence-6".to_string(),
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
        request_bytes.extend_from_slice(b"refs/heads/agent/task-xf7/run-xf7/1/repository\n");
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
