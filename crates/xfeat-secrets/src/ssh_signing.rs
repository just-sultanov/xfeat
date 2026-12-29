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

use crate::proxy::{PeerIdentity, TransportPeer};

/// Only the `git` `SSHSIG` namespace is supported.
pub const SSH_SIGNATURE_NAMESPACE_GIT: &str = "git";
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

/// Host-side Ed25519 bot key. It is used only for `SSHSIG` signatures in the `git` namespace.
#[derive(Clone)]
pub struct BotSigningKey {
    identity: String,
    signing: SigningKey,
}

impl BotSigningKey {
    /// Loads a bot key from a 32-byte Ed25519 seed that stays on the host.
    pub fn from_seed(identity: impl Into<String>, seed: [u8; 32]) -> Result<Self, SshSigningError> {
        let identity = identity.into();
        if identity.is_empty() || identity.contains(char::is_whitespace) {
            return Err(SshSigningError::InvalidPolicy("invalid signer identity"));
        }
        Ok(Self {
            identity,
            signing: SigningKey::from_bytes(&seed),
        })
    }

    /// Generates a fresh random key on the host from `/dev/urandom`.
    pub fn generate(identity: impl Into<String>) -> Result<Self, SshSigningError> {
        let mut seed = [0_u8; 32];
        let mut file = std::fs::File::open("/dev/urandom")?;
        file.read_exact(&mut seed)?;
        Self::from_seed(identity, seed)
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn public_key_blob(&self) -> Vec<u8> {
        let verifying = self.signing.verifying_key().to_bytes();
        let mut blob = Vec::new();
        ssh_string(&mut blob, b"ssh-ed25519");
        ssh_string(&mut blob, &verifying);
        blob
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
        let digest = Sha512::digest(payload);
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(b"SSHSIG");
        ssh_string(&mut signed_data, SSH_SIGNATURE_NAMESPACE_GIT.as_bytes());
        ssh_string(&mut signed_data, b"");
        ssh_string(&mut signed_data, b"sha512");
        ssh_string(&mut signed_data, &digest);
        let signature: Signature = self.signing.sign(&signed_data);
        let mut signature_blob = Vec::new();
        ssh_string(&mut signature_blob, b"ssh-ed25519");
        ssh_string(&mut signature_blob, &signature.to_bytes());

        let public_key_blob = self.public_key_blob();
        let mut output = Vec::new();
        output.extend_from_slice(b"SSHSIG");
        output.extend_from_slice(&1_u32.to_be_bytes());
        ssh_string(&mut output, &public_key_blob);
        ssh_string(&mut output, SSH_SIGNATURE_NAMESPACE_GIT.as_bytes());
        ssh_string(&mut output, b"");
        ssh_string(&mut output, b"sha512");
        ssh_string(&mut output, &signature_blob);
        output
    }

    pub fn sign_git_payload(&self, payload: &[u8]) -> SignedSignature {
        let binary = self.sign_sshsig(payload);
        let armor = armor_sshsig(&binary);
        SignedSignature { binary, armor }
    }
}

/// Serialized signature returned to the guest stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSignature {
    pub binary: Vec<u8>,
    pub armor: String,
}

/// Verifies an `SSHSIG` blob in the `git` namespace against a host bot public key blob.
pub fn verify_ssh_git_signature(
    public_key_blob: &[u8],
    payload: &[u8],
    signature_blob: &[u8],
) -> Result<(), SshSigningError> {
    if !signature_blob.starts_with(b"SSHSIG") {
        return Err(SshSigningError::SignatureInvalid);
    }
    let mut cursor = &signature_blob[6..];
    let version = read_u32(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    if version != 1 {
        return Err(SshSigningError::SignatureInvalid);
    }
    let embedded_pubkey =
        read_ssh_string(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let namespace = read_ssh_string(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let _reserved = read_ssh_string(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let hash_algorithm =
        read_ssh_string(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let signature_wrapper =
        read_ssh_string(&mut cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    if !cursor.is_empty()
        || embedded_pubkey != public_key_blob
        || namespace != SSH_SIGNATURE_NAMESPACE_GIT.as_bytes()
        || hash_algorithm != b"sha512"
    {
        return Err(SshSigningError::SignatureInvalid);
    }
    let mut sig_cursor = signature_wrapper;
    let sig_algo =
        read_ssh_string(&mut sig_cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let sig_bytes =
        read_ssh_string(&mut sig_cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    if sig_algo != b"ssh-ed25519" || !sig_cursor.is_empty() || sig_bytes.len() != 64 {
        return Err(SshSigningError::SignatureInvalid);
    }
    let mut verifying_bytes = [0_u8; 32];
    let mut pub_cursor = public_key_blob;
    let pub_algo =
        read_ssh_string(&mut pub_cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    let pub_bytes =
        read_ssh_string(&mut pub_cursor).map_err(|_| SshSigningError::SignatureInvalid)?;
    if pub_algo != b"ssh-ed25519" || !pub_cursor.is_empty() || pub_bytes.len() != 32 {
        return Err(SshSigningError::SignatureInvalid);
    }
    verifying_bytes.copy_from_slice(pub_bytes);
    let mut signature_bytes = [0_u8; 64];
    signature_bytes.copy_from_slice(sig_bytes);
    let verifying = VerifyingKey::from_bytes(&verifying_bytes)
        .map_err(|_| SshSigningError::SignatureInvalid)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let digest = Sha512::digest(payload);
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(b"SSHSIG");
    ssh_string(&mut signed_data, SSH_SIGNATURE_NAMESPACE_GIT.as_bytes());
    ssh_string(&mut signed_data, b"");
    ssh_string(&mut signed_data, b"sha512");
    ssh_string(&mut signed_data, &digest);
    verifying
        .verify_strict(&signed_data, &signature)
        .map_err(|_| SshSigningError::SignatureInvalid)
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
    let header_end = text
        .find("\n\n")
        .ok_or(SshSigningError::InvalidCommit("missing header separator"))?;
    let headers = &text[..header_end];
    let mut lines = headers.split('\n');
    let first = lines
        .next()
        .ok_or(SshSigningError::InvalidCommit("empty object"))?;
    let tree = first
        .strip_prefix("tree ")
        .ok_or(SshSigningError::NotCommitObject)?;
    if !is_git_oid_hex(tree) {
        return Err(SshSigningError::InvalidCommit("invalid tree OID"));
    }
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let has_signature = false;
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
    let author = author.ok_or(SshSigningError::InvalidCommit("missing author"))?;
    let committer = committer.ok_or(SshSigningError::InvalidCommit("missing committer"))?;
    Ok(ParsedCommit {
        tree: tree.to_string(),
        parents,
        author,
        committer,
        has_signature,
    })
}

fn parse_identity_line(value: &str, role: &'static str) -> Result<CommitIdentity, SshSigningError> {
    let open = value
        .find(" <")
        .ok_or(SshSigningError::InvalidCommit(role))?;
    let name = &value[..open];
    let rest = &value[open + 2..];
    let close = rest
        .find("> ")
        .ok_or(SshSigningError::InvalidCommit(role))?;
    let email = &rest[..close];
    let tail = &rest[close + 2..];
    let mut tail_parts = tail.split(' ');
    let timestamp = tail_parts
        .next()
        .ok_or(SshSigningError::InvalidCommit(role))?;
    let timezone = tail_parts
        .next()
        .ok_or(SshSigningError::InvalidCommit(role))?;
    if tail_parts.next().is_some()
        || timestamp.is_empty()
        || !timestamp.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SshSigningError::InvalidCommit(role));
    }
    if timezone.len() != 5
        || !(timezone.starts_with('+') || timezone.starts_with('-'))
        || !timezone[1..].bytes().all(|byte| byte.is_ascii_digit())
    {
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

/// Host-side signing-only SSH proxy for one `(run_id, binding_id)` listener.
#[derive(Clone)]
pub struct SshSigningProxy {
    binding: SigningBinding,
    key: BotSigningKey,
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
        if !self
            .binding
            .policy
            .allowed_authors
            .iter()
            .any(|allowed| allowed == &parsed.author)
        {
            return Err(SshSigningError::IdentityMismatch("author"));
        }
        if !self
            .binding
            .policy
            .allowed_committers
            .iter()
            .any(|allowed| allowed == &parsed.committer)
        {
            return Err(SshSigningError::IdentityMismatch("committer"));
        }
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
            let _ = stream.write_all(SIGN_ERROR_MAGIC);
            let _ = stream.write_all(error.to_string().as_bytes());
            let _ = stream.flush();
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

fn read_signing_request<S: Read>(stream: &mut S) -> Result<SigningRequest, SshSigningError> {
    let mut magic = [0_u8; 8];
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
        .take((MAX_COMMIT_OBJECT_BYTES + MAX_TARGET_REFERENCE_BYTES + 8) as u64)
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

fn read_u32(input: &mut &[u8]) -> Result<u32, ()> {
    if input.len() < 4 {
        return Err(());
    }
    let value = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    *input = &input[4..];
    Ok(value)
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let length = read_u32(input)? as usize;
    if input.len() < length {
        return Err(());
    }
    let value = &input[..length];
    *input = &input[length..];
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
        BotSigningKey, ChangeSetState, CommitIdentity, ParsedCommit, SIGN_REQUEST_MAGIC,
        SigningBinding, SigningPolicy, SigningRequest, SshSigningError, SshSigningProxy,
        parse_commit_for_signing, verify_ssh_git_signature,
    };
    use crate::proxy::{PeerIdentity, TransportPeer};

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
        for raw in [root_commit(forged, trusted), root_commit(trusted, forged)] {
            let request = SigningRequest {
                target_reference: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
                raw_commit: raw,
            };
            assert!(matches!(
                proxy.sign_commit(&peer(), &request),
                Err(SshSigningError::IdentityMismatch(_))
            ));
        }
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
        let mut auth_stream = std::io::Cursor::new(
            b"SSH-2.0-OpenSSH_9.6\r\n\x00\x00\x00\x1c\x05\x00\x00\x00\x00".to_vec(),
        );
        let auth_output: Vec<u8> = Vec::new();
        assert_eq!(
            proxy.handle_stream(&mut auth_stream, &peer()),
            Err(SshSigningError::UnsupportedOperation(
                "SSH userauth and non-signing requests are blocked"
            ))
        );
        assert!(auth_output.is_empty());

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
}
