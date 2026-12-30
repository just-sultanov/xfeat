//! Host-side Git gateway prototype (`XF-7`).
//!
//! The gateway validates `git-receive-pack` updates: strict expected refname,
//! no push options/tags/notes/deletes, fast-forward only, trusted commit
//! identities and signatures, an open `ChangeSet`, and an active fencing
//! epoch. It then publishes with an authenticated `--force-with-lease` push
//! to the upstream remote, serialized by a per-repository lock.
//!
//! The spike wires the validation into a real `git receive-pack` `pre-receive`
//! hook so integration tests exercise actual `git push` commands.

use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use xfeat_secrets::{
    ChangeSetState, CommitIdentity, PeerIdentity, TransportPeer, base64_decode, base64_encode,
    decode_sshsig_armor, verify_ssh_git_signature,
};

use crate::GitError;
use crate::branch::{is_forbidden_namespace, is_strict_refname, matches_expected_refname};

/// The all-zero Git object ID used for branch creation and deletion.
pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";
/// Gateway config file name read by the hook when no explicit path is supplied.
pub const GATEWAY_CONFIG_FILE: &str = "xf7-gateway.conf";
/// Serialized lock directory used to order upstream pushes.
const PUSH_LOCK_DIR: &str = "xf7-push.lock";
const PUSH_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Host-trusted configuration for one gateway binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    pub organization_id: String,
    pub repository_id: String,
    pub run_id: String,
    /// Full expected refname (`refs/heads/agent/...`).
    pub expected_refname: String,
    /// Base commit of the task branch used for ancestry and pushed-commit validation.
    pub base_oid: String,
    /// Upstream OID observed before the push; used as the `--force-with-lease` value.
    pub expected_upstream_oid: String,
    /// Upstream bare repository path/URL used by the host-only publishing push.
    pub upstream_path: String,
    pub allowed_authors: Vec<CommitIdentity>,
    pub allowed_committers: Vec<CommitIdentity>,
    /// Public key blob of the run bot key; private key remains host-side.
    pub bot_public_key_blob: Vec<u8>,
    pub require_signed_commits: bool,
    pub change_set_id: String,
    pub change_set_state: ChangeSetState,
    pub fencing_token: String,
    pub peer_identity: PeerIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKey {
    Version,
    OrganizationId,
    RepositoryId,
    RunId,
    ExpectedRefname,
    BaseOid,
    ExpectedUpstreamOid,
    UpstreamPath,
    RequireSignedCommits,
    ChangeSetId,
    ChangeSetState,
    FencingToken,
    PeerIdentity,
    BotPublicKeyBlob,
    Author,
    Committer,
}

impl ConfigKey {
    fn parse(key: &str) -> Option<Self> {
        match key {
            "version" => Some(Self::Version),
            "organization_id" => Some(Self::OrganizationId),
            "repository_id" => Some(Self::RepositoryId),
            "run_id" => Some(Self::RunId),
            "expected_refname" => Some(Self::ExpectedRefname),
            "base_oid" => Some(Self::BaseOid),
            "expected_upstream_oid" => Some(Self::ExpectedUpstreamOid),
            "upstream_path" => Some(Self::UpstreamPath),
            "require_signed_commits" => Some(Self::RequireSignedCommits),
            "change_set_id" => Some(Self::ChangeSetId),
            "change_set_state" => Some(Self::ChangeSetState),
            "fencing_token" => Some(Self::FencingToken),
            "peer_identity" => Some(Self::PeerIdentity),
            "bot_public_key_blob" => Some(Self::BotPublicKeyBlob),
            "author" => Some(Self::Author),
            "committer" => Some(Self::Committer),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::OrganizationId => "organization_id",
            Self::RepositoryId => "repository_id",
            Self::RunId => "run_id",
            Self::ExpectedRefname => "expected_refname",
            Self::BaseOid => "base_oid",
            Self::ExpectedUpstreamOid => "expected_upstream_oid",
            Self::UpstreamPath => "upstream_path",
            Self::RequireSignedCommits => "require_signed_commits",
            Self::ChangeSetId => "change_set_id",
            Self::ChangeSetState => "change_set_state",
            Self::FencingToken => "fencing_token",
            Self::PeerIdentity => "peer_identity",
            Self::BotPublicKeyBlob => "bot_public_key_blob",
            Self::Author => "author",
            Self::Committer => "committer",
        }
    }
}

#[derive(Default)]
struct ConfigFields {
    version: Option<String>,
    organization_id: Option<String>,
    repository_id: Option<String>,
    run_id: Option<String>,
    expected_refname: Option<String>,
    base_oid: Option<String>,
    expected_upstream_oid: Option<String>,
    upstream_path: Option<String>,
    require_signed_commits: Option<bool>,
    change_set_id: Option<String>,
    change_set_state: Option<ChangeSetState>,
    fencing_token: Option<String>,
    peer_identity: Option<PeerIdentity>,
    bot_public_key_blob: Option<Vec<u8>>,
    allowed_authors: Vec<CommitIdentity>,
    allowed_committers: Vec<CommitIdentity>,
}

impl ConfigFields {
    fn apply(&mut self, key: ConfigKey, value: &str) -> Result<(), GitError> {
        match key {
            ConfigKey::Version => self.version = Some(value.to_string()),
            ConfigKey::OrganizationId => self.organization_id = Some(value.to_string()),
            ConfigKey::RepositoryId => self.repository_id = Some(value.to_string()),
            ConfigKey::RunId => self.run_id = Some(value.to_string()),
            ConfigKey::ExpectedRefname => self.expected_refname = Some(value.to_string()),
            ConfigKey::BaseOid => self.base_oid = Some(value.to_string()),
            ConfigKey::ExpectedUpstreamOid => {
                self.expected_upstream_oid = Some(value.to_string());
            }
            ConfigKey::UpstreamPath => self.upstream_path = Some(value.to_string()),
            ConfigKey::RequireSignedCommits => {
                self.require_signed_commits = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(GitError::InvalidConfig(
                            "invalid require_signed_commits".to_string(),
                        ));
                    }
                });
            }
            ConfigKey::ChangeSetId => self.change_set_id = Some(value.to_string()),
            ConfigKey::ChangeSetState => {
                self.change_set_state = Some(parse_change_set_state(value)?);
            }
            ConfigKey::FencingToken => self.fencing_token = Some(value.to_string()),
            ConfigKey::PeerIdentity => {
                self.peer_identity = Some(parse_peer_identity(value)?);
            }
            ConfigKey::BotPublicKeyBlob => {
                self.bot_public_key_blob = Some(
                    base64_decode(value)
                        .map_err(|error| GitError::InvalidConfig(error.to_string()))?,
                );
            }
            ConfigKey::Author => self.allowed_authors.push(parse_identity_value(value)?),
            ConfigKey::Committer => self.allowed_committers.push(parse_identity_value(value)?),
        }
        Ok(())
    }
}

impl GatewayConfig {
    pub fn validate(&self) -> Result<(), GitError> {
        if self.organization_id.is_empty()
            || self.repository_id.is_empty()
            || self.run_id.is_empty()
            || self.change_set_id.is_empty()
            || self.fencing_token.is_empty()
        {
            return Err(GitError::InvalidConfig(
                "empty organization/repository/run/change_set/fencing field".to_string(),
            ));
        }
        if !is_strict_refname(&self.expected_refname)
            || is_forbidden_namespace(&self.expected_refname)
        {
            return Err(GitError::InvalidConfig(format!(
                "invalid expected refname: {}",
                self.expected_refname
            )));
        }
        if !is_git_oid(&self.base_oid) {
            return Err(GitError::InvalidConfig("invalid base OID".to_string()));
        }
        if !is_git_oid(&self.expected_upstream_oid) {
            return Err(GitError::InvalidConfig(
                "invalid expected upstream OID".to_string(),
            ));
        }
        if self.upstream_path.is_empty() {
            return Err(GitError::InvalidConfig("empty upstream path".to_string()));
        }
        if self.allowed_authors.is_empty() || self.allowed_committers.is_empty() {
            return Err(GitError::InvalidConfig(
                "empty identity allowlist".to_string(),
            ));
        }
        if self.bot_public_key_blob.is_empty() {
            return Err(GitError::InvalidConfig(
                "empty bot public key blob".to_string(),
            ));
        }
        Ok(())
    }

    /// Checks the authenticated transport peer and fencing epoch before any push handling.
    pub fn allows_peer(&self, peer: &TransportPeer) -> Result<(), GitError> {
        if peer.identity != self.peer_identity {
            return Err(GitError::BindingMismatch("peer identity"));
        }
        if peer.fencing_token != self.fencing_token {
            return Err(GitError::BindingMismatch("fencing token"));
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let fields = [
            (ConfigKey::Version, "1".to_string()),
            (ConfigKey::OrganizationId, self.organization_id.clone()),
            (ConfigKey::RepositoryId, self.repository_id.clone()),
            (ConfigKey::RunId, self.run_id.clone()),
            (ConfigKey::ExpectedRefname, self.expected_refname.clone()),
            (ConfigKey::BaseOid, self.base_oid.clone()),
            (
                ConfigKey::ExpectedUpstreamOid,
                self.expected_upstream_oid.clone(),
            ),
            (ConfigKey::UpstreamPath, self.upstream_path.clone()),
            (
                ConfigKey::RequireSignedCommits,
                if self.require_signed_commits {
                    "true".to_string()
                } else {
                    "false".to_string()
                },
            ),
            (ConfigKey::ChangeSetId, self.change_set_id.clone()),
            (
                ConfigKey::ChangeSetState,
                format_change_set_state(self.change_set_state).to_string(),
            ),
            (ConfigKey::FencingToken, self.fencing_token.clone()),
            (
                ConfigKey::PeerIdentity,
                format_peer_identity(&self.peer_identity),
            ),
            (
                ConfigKey::BotPublicKeyBlob,
                base64_encode(&self.bot_public_key_blob),
            ),
        ];
        let mut output = String::new();
        for (key, value) in fields {
            output.push_str(key.name());
            output.push('=');
            output.push_str(&value);
            output.push('\n');
        }
        for author in &self.allowed_authors {
            output.push_str(ConfigKey::Author.name());
            output.push('=');
            output.push_str(&author.name);
            output.push('|');
            output.push_str(&author.email);
            output.push('\n');
        }
        for committer in &self.allowed_committers {
            output.push_str(ConfigKey::Committer.name());
            output.push('=');
            output.push_str(&committer.name);
            output.push('|');
            output.push_str(&committer.email);
            output.push('\n');
        }
        output
    }

    pub fn from_text(text: &str) -> Result<Self, GitError> {
        let mut fields = ConfigFields::default();
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (key_text, value) = line
                .split_once('=')
                .ok_or_else(|| GitError::InvalidConfig(format!("missing '=' in line: {line}")))?;
            let key = ConfigKey::parse(key_text).ok_or_else(|| {
                GitError::InvalidConfig(format!("unknown config key: {key_text}"))
            })?;
            fields.apply(key, value)?;
        }
        if fields.version.as_deref() != Some("1") {
            return Err(GitError::InvalidConfig(
                "unsupported config version".to_string(),
            ));
        }
        let config = Self {
            organization_id: required(fields.organization_id, "organization_id")?,
            repository_id: required(fields.repository_id, "repository_id")?,
            run_id: required(fields.run_id, "run_id")?,
            expected_refname: required(fields.expected_refname, "expected_refname")?,
            base_oid: required(fields.base_oid, "base_oid")?,
            expected_upstream_oid: required(fields.expected_upstream_oid, "expected_upstream_oid")?,
            upstream_path: required(fields.upstream_path, "upstream_path")?,
            allowed_authors: fields.allowed_authors,
            allowed_committers: fields.allowed_committers,
            bot_public_key_blob: required(fields.bot_public_key_blob, "bot_public_key_blob")?,
            require_signed_commits: required(
                fields.require_signed_commits,
                "require_signed_commits",
            )?,
            change_set_id: required(fields.change_set_id, "change_set_id")?,
            change_set_state: required(fields.change_set_state, "change_set_state")?,
            fencing_token: required(fields.fencing_token, "fencing_token")?,
            peer_identity: required(fields.peer_identity, "peer_identity")?,
        };
        config.validate()?;
        Ok(config)
    }
}

fn parse_change_set_state(value: &str) -> Result<ChangeSetState, GitError> {
    match value {
        "open" => Ok(ChangeSetState::Open),
        "closed" => Ok(ChangeSetState::Closed),
        "superseded" => Ok(ChangeSetState::Superseded),
        _ => Err(GitError::InvalidConfig(
            "invalid change_set_state".to_string(),
        )),
    }
}

fn format_change_set_state(state: ChangeSetState) -> &'static str {
    match state {
        ChangeSetState::Open => "open",
        ChangeSetState::Closed => "closed",
        ChangeSetState::Superseded => "superseded",
    }
}

fn parse_peer_identity(value: &str) -> Result<PeerIdentity, GitError> {
    if let Some(guest_cid) = value.strip_prefix("vsock:") {
        let parsed = guest_cid
            .parse::<u32>()
            .map_err(|_| GitError::InvalidConfig("invalid vsock peer CID".to_string()))?;
        Ok(PeerIdentity::VsockGuestCid(parsed))
    } else if let Some(gateway_uid) = value.strip_prefix("unix-uid:") {
        let parsed = gateway_uid
            .parse::<u32>()
            .map_err(|_| GitError::InvalidConfig("invalid unix peer UID".to_string()))?;
        Ok(PeerIdentity::UnixGatewayUid(parsed))
    } else if let Some(token) = value.strip_prefix("token:") {
        if token.is_empty() {
            return Err(GitError::InvalidConfig("empty gateway token".to_string()));
        }
        Ok(PeerIdentity::IsolatedGatewayToken(token.to_string()))
    } else {
        Err(GitError::InvalidConfig(
            "invalid peer_identity encoding".to_string(),
        ))
    }
}

fn format_peer_identity(peer_identity: &PeerIdentity) -> String {
    match peer_identity {
        PeerIdentity::VsockGuestCid(guest_cid) => format!("vsock:{guest_cid}"),
        PeerIdentity::UnixGatewayUid(gateway_uid) => format!("unix-uid:{gateway_uid}"),
        PeerIdentity::IsolatedGatewayToken(token) => format!("token:{token}"),
    }
}

fn required<T>(value: Option<T>, key: &str) -> Result<T, GitError> {
    value.ok_or_else(|| GitError::InvalidConfig(format!("missing config key: {key}")))
}

fn parse_identity_value(value: &str) -> Result<CommitIdentity, GitError> {
    let (name, email) = value
        .split_once('|')
        .ok_or_else(|| GitError::InvalidConfig("identity must be name|email".to_string()))?;
    CommitIdentity::new(name, email).map_err(|error| GitError::InvalidConfig(error.to_string()))
}

/// Parses one `pre-receive` line: `old-oid new-oid refname`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub old_oid: String,
    pub new_oid: String,
    pub refname: String,
}

pub fn parse_ref_update_line(line: &str) -> Result<RefUpdate, GitError> {
    let mut parts = line.split_whitespace();
    let old_oid = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing old OID".to_string()))?;
    let new_oid = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing new OID".to_string()))?;
    let refname = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing refname".to_string()))?;
    if parts.next().is_some() || !is_git_oid(old_oid) || !is_git_oid(new_oid) {
        return Err(GitError::InvalidRefname(format!(
            "malformed receive-pack line: {line}"
        )));
    }
    Ok(RefUpdate {
        old_oid: old_oid.to_string(),
        new_oid: new_oid.to_string(),
        refname: refname.to_string(),
    })
}

fn validate_publication_preconditions(
    config: &GatewayConfig,
    push_options: &[String],
) -> Result<(), GitError> {
    config.validate()?;
    if config.change_set_state != ChangeSetState::Open {
        return Err(GitError::ProtectedRef(
            "ChangeSet is not open for publication".to_string(),
        ));
    }
    if !push_options.is_empty() {
        return Err(GitError::PushOptionsRejected);
    }
    Ok(())
}

fn update_base<'a>(config: &'a GatewayConfig, update: &'a RefUpdate) -> &'a str {
    if update.old_oid == ZERO_OID {
        config.base_oid.as_str()
    } else {
        update.old_oid.as_str()
    }
}

/// Validates a push update without touching refs. Performs fast-forward checks with Git.
pub fn validate_push_update(
    repository: &Path,
    config: &GatewayConfig,
    update: &RefUpdate,
    push_options: &[String],
) -> Result<(), GitError> {
    validate_publication_preconditions(config, push_options)?;
    if is_forbidden_namespace(&update.refname) || !is_strict_refname(&update.refname) {
        return Err(GitError::ProtectedRef(update.refname.clone()));
    }
    if !matches_expected_refname(
        &update.refname,
        &config.expected_refname["refs/heads/".len()..],
    ) {
        return Err(GitError::RefMappingMismatch {
            expected: config.expected_refname.clone(),
            actual: update.refname.clone(),
        });
    }
    if update.new_oid == ZERO_OID {
        return Err(GitError::DeletionRejected);
    }
    if update.old_oid == update.new_oid {
        return Err(GitError::NonFastForward("empty update".to_string()));
    }
    let base = update_base(config, update);
    if !run_git_ok(
        repository,
        &["merge-base", "--is-ancestor", base, &update.new_oid],
    )? {
        return Err(GitError::NonFastForward(format!(
            "{base} is not an ancestor of {}",
            update.new_oid
        )));
    }
    if update.new_oid == base {
        return Err(GitError::NonFastForward(
            "no new commit above task base".to_string(),
        ));
    }
    Ok(())
}

/// Validates every commit in the pushed range for trusted identity and bot signature.
pub fn validate_pushed_commits(
    repository: &Path,
    config: &GatewayConfig,
    update: &RefUpdate,
) -> Result<Vec<String>, GitError> {
    let base = update_base(config, update);
    let range = format!("{base}..{}", update.new_oid);
    let output = run_git(repository, &["rev-list", "--reverse", &range])?;
    let mut oids = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        if !is_git_oid(line) {
            return Err(GitError::InvalidRefname(format!(
                "invalid commit OID from rev-list: {line}"
            )));
        }
        oids.push(line.to_string());
    }
    if oids.is_empty() {
        return Err(GitError::NonFastForward(
            "push range contains no commits".to_string(),
        ));
    }
    for oid in &oids {
        let raw = run_git_bytes(repository, &["cat-file", "commit", oid])?;
        validate_commit_object(config, oid, &raw)?;
    }
    Ok(oids)
}

/// Parsed raw commit used by the gateway (signature is optional and extracted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: CommitIdentity,
    pub committer: CommitIdentity,
    pub unsigned_payload: Vec<u8>,
    pub signature_binary: Option<Vec<u8>>,
}

fn collect_folded_lines(
    first_line: &str,
    header_lines: &[&str],
    start_index: usize,
) -> (Vec<String>, usize) {
    let mut lines = vec![first_line.to_string()];
    let mut index = start_index + 1;
    while let Some(line) = header_lines.get(index) {
        if let Some(continuation) = line.strip_prefix(' ') {
            lines.push(continuation.to_string());
            index += 1;
        } else {
            break;
        }
    }
    (lines, index)
}

/// Parses a raw commit object and extracts its `gpgsig` SSH signature if present.
pub fn parse_gateway_commit(raw: &[u8]) -> Result<GatewayCommit, GitError> {
    let split = raw
        .windows(2)
        .position(|window| window == b"\n\n")
        .ok_or_else(|| GitError::CommitIdentityRejected("missing header separator".to_string()))?;
    let header_text = std::str::from_utf8(&raw[..split])
        .map_err(|_| GitError::CommitIdentityRejected("non-UTF-8 header".to_string()))?;
    let body = &raw[split + 2..];
    let header_lines: Vec<&str> = header_text.split('\n').collect();
    let mut tree = None;
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let mut signature_lines: Option<Vec<String>> = None;
    let mut unsigned_lines = Vec::new();
    let mut index = 0;
    while index < header_lines.len() {
        let line = header_lines[index];
        if let Some(value) = line.strip_prefix("gpgsig ") {
            if signature_lines.is_some() {
                return Err(GitError::CommitIdentityRejected(
                    "duplicate gpgsig".to_string(),
                ));
            }
            let (lines, next_index) = collect_folded_lines(value, &header_lines, index);
            signature_lines = Some(lines);
            index = next_index;
            continue;
        }
        if line.starts_with(' ') {
            unsigned_lines.push(line);
            index += 1;
            continue;
        }
        if let Some(value) = line.strip_prefix("tree ") {
            if tree.is_some() || !is_git_oid(value) {
                return Err(GitError::CommitIdentityRejected(
                    "invalid tree header".to_string(),
                ));
            }
            tree = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("parent ") {
            if !is_git_oid(value) {
                return Err(GitError::CommitIdentityRejected(
                    "invalid parent header".to_string(),
                ));
            }
            parents.push(value.to_string());
        } else if let Some(value) = line.strip_prefix("author ") {
            if author.is_some() {
                return Err(GitError::CommitIdentityRejected(
                    "duplicate author".to_string(),
                ));
            }
            author = Some(parse_identity_header(value)?);
        } else if let Some(value) = line.strip_prefix("committer ") {
            if committer.is_some() {
                return Err(GitError::CommitIdentityRejected(
                    "duplicate committer".to_string(),
                ));
            }
            committer = Some(parse_identity_header(value)?);
        }
        unsigned_lines.push(line);
        index += 1;
    }
    let tree = tree.ok_or_else(|| GitError::CommitIdentityRejected("missing tree".to_string()))?;
    let author =
        author.ok_or_else(|| GitError::CommitIdentityRejected("missing author".to_string()))?;
    let committer = committer
        .ok_or_else(|| GitError::CommitIdentityRejected("missing committer".to_string()))?;
    let mut unsigned_payload = unsigned_lines.join("\n").into_bytes();
    unsigned_payload.extend_from_slice(b"\n\n");
    unsigned_payload.extend_from_slice(body);
    let signature_binary = match signature_lines {
        Some(lines) => {
            let armor = format!("{}\n", lines.join("\n"));
            Some(
                decode_sshsig_armor(&armor)
                    .map_err(|error| GitError::SignatureInvalid(error.to_string()))?,
            )
        }
        None => None,
    };
    Ok(GatewayCommit {
        tree,
        parents,
        author,
        committer,
        unsigned_payload,
        signature_binary,
    })
}

fn parse_identity_header(value: &str) -> Result<CommitIdentity, GitError> {
    let open = value
        .find(" <")
        .ok_or_else(|| GitError::CommitIdentityRejected("malformed identity".to_string()))?;
    let name = &value[..open];
    let rest = &value[open + 2..];
    let close = rest
        .find("> ")
        .ok_or_else(|| GitError::CommitIdentityRejected("malformed identity".to_string()))?;
    let email = &rest[..close];
    CommitIdentity::new(name, email)
        .map_err(|error| GitError::CommitIdentityRejected(error.to_string()))
}

fn validate_commit_object(config: &GatewayConfig, oid: &str, raw: &[u8]) -> Result<(), GitError> {
    let commit = parse_gateway_commit(raw)?;
    if !config
        .allowed_authors
        .iter()
        .any(|allowed| allowed == &commit.author)
    {
        return Err(GitError::CommitIdentityRejected(format!(
            "commit {oid} author {} <{}>",
            commit.author.name, commit.author.email
        )));
    }
    if !config
        .allowed_committers
        .iter()
        .any(|allowed| allowed == &commit.committer)
    {
        return Err(GitError::CommitIdentityRejected(format!(
            "commit {oid} committer {} <{}>",
            commit.committer.name, commit.committer.email
        )));
    }
    if config.require_signed_commits {
        let signature = commit
            .signature_binary
            .as_ref()
            .ok_or_else(|| GitError::SignatureRequired(oid.to_string()))?;
        verify_ssh_git_signature(
            &config.bot_public_key_blob,
            &commit.unsigned_payload,
            signature,
        )
        .map_err(|_| GitError::SignatureInvalid(oid.to_string()))?;
    }
    Ok(())
}

/// Validates all receive-pack updates and publishes a single accepted update upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushOutcome {
    pub refname: String,
    pub new_oid: String,
    pub validated_commits: Vec<String>,
}

/// Validates the authenticated peer/fencing epoch and then runs the receive-pack hook.
pub fn run_pre_receive_hook_for_peer(
    repository: &Path,
    config: &GatewayConfig,
    peer: &TransportPeer,
    update_lines: &[String],
    push_options: &[String],
) -> Result<PushOutcome, GitError> {
    config.allows_peer(peer)?;
    run_pre_receive_hook(repository, config, update_lines, push_options)
}

pub fn run_pre_receive_hook(
    repository: &Path,
    config: &GatewayConfig,
    update_lines: &[String],
    push_options: &[String],
) -> Result<PushOutcome, GitError> {
    validate_publication_preconditions(config, push_options)?;
    if update_lines.len() != 1 {
        return Err(GitError::ProtectedRef(
            "exactly one expected branch update is allowed".to_string(),
        ));
    }
    let update = parse_ref_update_line(&update_lines[0])?;
    validate_push_update(repository, config, &update, push_options)?;
    let commits = validate_pushed_commits(repository, config, &update)?;

    let _lock = PushLock::acquire(repository)?;
    publish_upstream(config, &update)?;
    Ok(PushOutcome {
        refname: update.refname,
        new_oid: update.new_oid,
        validated_commits: commits,
    })
}

fn publish_upstream(config: &GatewayConfig, update: &RefUpdate) -> Result<(), GitError> {
    let lease = format!(
        "--force-with-lease={}:{}",
        update.refname, config.expected_upstream_oid
    );
    let refspec = format!("{}:{}", update.new_oid, update.refname);
    let output = Command::new("git")
        .args([
            "push",
            "--no-verify",
            &lease,
            &config.upstream_path,
            &refspec,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_QUARANTINE_PATH")
        .output()?;
    if !output.status.success() {
        return Err(GitError::UpstreamPushFailed(format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

struct PushLock {
    path: PathBuf,
}

impl PushLock {
    fn acquire(repository: &Path) -> Result<Self, GitError> {
        let path = repository.join(PUSH_LOCK_DIR);
        let deadline = Instant::now() + PUSH_LOCK_TIMEOUT;
        loop {
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return Err(GitError::PushLockBusy);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for PushLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

fn read_update_lines(mut reader: impl Read) -> Result<Vec<String>, GitError> {
    let mut input = String::new();
    reader.read_to_string(&mut input)?;
    Ok(input
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect())
}

fn parse_push_options(count: Option<&str>, lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let push_option_count = count
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut push_options = Vec::new();
    for index in 0..push_option_count {
        if let Some(value) = lookup(&format!("GIT_PUSH_OPTION_{index}")) {
            push_options.push(value);
        }
    }
    push_options
}

/// Reads `pre-receive` lines and push options from a hook's stdin/environment and runs the gateway.
pub fn run_pre_receive_hook_from_env(config_path: &Path) -> Result<PushOutcome, GitError> {
    let config_text = fs::read_to_string(config_path)?;
    let config = GatewayConfig::from_text(&config_text)?;
    let update_lines = read_update_lines(std::io::stdin().lock())?;
    let push_option_count = std::env::var("GIT_PUSH_OPTION_COUNT").ok();
    let push_options = parse_push_options(push_option_count.as_deref(), |name| {
        std::env::var(name).ok()
    });
    let repository = std::env::current_dir()?;
    let outcome = run_pre_receive_hook(&repository, &config, &update_lines, &push_options)?;
    let mut stdout = std::io::stdout();
    let _ = writeln!(
        stdout,
        "xf7-gateway: accepted {} -> {} commits={}",
        outcome.refname,
        outcome.new_oid,
        outcome.validated_commits.len()
    );
    Ok(outcome)
}

fn git_output(repository: &Path, args: &[&str]) -> Result<Output, GitError> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    Ok(output)
}

fn ensure_git_succeeded(args: &[&str], output: &Output) -> Result<(), GitError> {
    if output.status.success() {
        return Ok(());
    }
    Err(GitError::GitCommandFailed {
        program: format!("git {}", args.join(" ")),
        message: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn run_git(repository: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = git_output(repository, args)?;
    ensure_git_succeeded(args, &output)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_bytes(repository: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let output = git_output(repository, args)?;
    ensure_git_succeeded(args, &output)?;
    Ok(output.stdout)
}

fn run_git_ok(repository: &Path, args: &[&str]) -> Result<bool, GitError> {
    let output = git_output(repository, args)?;
    Ok(output.status.success())
}

fn is_git_oid(value: &str) -> bool {
    (value.len() == 40 || value == ZERO_OID)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Hook entry point helper reading config from an explicit path or the current repository default.
pub fn resolve_config_path(args: &[String]) -> PathBuf {
    if let Some(path) = args.first() {
        return PathBuf::from(path);
    }
    if let Ok(path) = std::env::var("XFEAT_XF7_GATEWAY_CONFIG") {
        return PathBuf::from(path);
    }
    PathBuf::from(GATEWAY_CONFIG_FILE)
}

#[cfg(test)]
mod tests {
    use super::{
        GATEWAY_CONFIG_FILE, GatewayConfig, RefUpdate, ZERO_OID, parse_gateway_commit,
        parse_push_options, parse_ref_update_line, read_update_lines, run_pre_receive_hook,
        validate_push_update,
    };
    use crate::GitError;
    use std::cell::RefCell;
    use std::io::Cursor;
    use xfeat_secrets::{
        BotSigningKey, ChangeSetState, CommitIdentity, PeerIdentity, TransportPeer,
    };

    fn config() -> Result<GatewayConfig, GitError> {
        let identity = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")
            .map_err(|error| GitError::InvalidConfig(error.to_string()))?;
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])
            .map_err(|error| GitError::InvalidConfig(error.to_string()))?;
        Ok(GatewayConfig {
            organization_id: "organization-xf7".to_string(),
            repository_id: "repository-xf7".to_string(),
            run_id: "run-xf7".to_string(),
            expected_refname: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
            base_oid: "1111111111111111111111111111111111111111".to_string(),
            expected_upstream_oid: ZERO_OID.to_string(),
            upstream_path: "/tmp/upstream.git".to_string(),
            allowed_authors: vec![identity.clone()],
            allowed_committers: vec![identity],
            bot_public_key_blob: key.public_key_blob(),
            require_signed_commits: true,
            change_set_id: "change_set-xf7".to_string(),
            change_set_state: ChangeSetState::Open,
            fencing_token: "fence-7".to_string(),
            peer_identity: PeerIdentity::VsockGuestCid(42),
        })
    }

    fn identity(name: &str, email: &str) -> Result<CommitIdentity, GitError> {
        CommitIdentity::new(name, email).map_err(|error| GitError::InvalidConfig(error.to_string()))
    }

    fn codec_config(
        change_set_state: ChangeSetState,
        peer_identity: PeerIdentity,
    ) -> Result<GatewayConfig, GitError> {
        Ok(GatewayConfig {
            organization_id: "organization-xf7".to_string(),
            repository_id: "repository-xf7".to_string(),
            run_id: "run-xf7".to_string(),
            expected_refname: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
            base_oid: "1111111111111111111111111111111111111111".to_string(),
            expected_upstream_oid: ZERO_OID.to_string(),
            upstream_path: "/tmp/upstream.git".to_string(),
            allowed_authors: vec![
                identity("Alice", "alice@xfeat.invalid")?,
                identity("Bob", "bob@xfeat.invalid")?,
            ],
            allowed_committers: vec![
                identity("Carol", "carol@xfeat.invalid")?,
                identity("Dave", "dave@xfeat.invalid")?,
            ],
            bot_public_key_blob: b"keyblob".to_vec(),
            require_signed_commits: false,
            change_set_id: "change_set-xf7".to_string(),
            change_set_state,
            fencing_token: "fence-7".to_string(),
            peer_identity,
        })
    }

    fn expected_codec_text(peer_line: &str, change_set_state: &str) -> String {
        format!(
            "version=1\n\
             organization_id=organization-xf7\n\
             repository_id=repository-xf7\n\
             run_id=run-xf7\n\
             expected_refname=refs/heads/agent/task-xf7/run-xf7/1/repository\n\
             base_oid=1111111111111111111111111111111111111111\n\
             expected_upstream_oid=0000000000000000000000000000000000000000\n\
             upstream_path=/tmp/upstream.git\n\
             require_signed_commits=false\n\
             change_set_id=change_set-xf7\n\
             change_set_state={change_set_state}\n\
             fencing_token=fence-7\n\
             peer_identity={peer_line}\n\
             bot_public_key_blob=a2V5YmxvYg==\n\
             author=Alice|alice@xfeat.invalid\n\
             author=Bob|bob@xfeat.invalid\n\
             committer=Carol|carol@xfeat.invalid\n\
             committer=Dave|dave@xfeat.invalid\n"
        )
    }

    fn text_without_line(text: &str, key: &str) -> String {
        let prefix = format!("{key}=");
        text.lines()
            .filter(|line| !line.starts_with(&prefix))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    const TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const PARENT_OID_ONE: &str = "1111111111111111111111111111111111111111";
    const PARENT_OID_TWO: &str = "2222222222222222222222222222222222222222";
    const IDENTITY_LINE: &str = "XFeat Bot <bot@xfeat.invalid> 1700000000 +0000";

    #[test]
    fn config_round_trip_and_peer_binding() -> Result<(), GitError> {
        let config = config()?;
        let text = config.to_text();
        assert!(text.contains(GATEWAY_CONFIG_FILE) || !text.is_empty());
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed, config);
        let peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "fence-7".to_string(),
        };
        config.allows_peer(&peer)?;
        let stale = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "fence-6".to_string(),
        };
        assert_eq!(
            config.allows_peer(&stale),
            Err(GitError::BindingMismatch("fencing token"))
        );
        let neighbor = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(43),
            fencing_token: "fence-7".to_string(),
        };
        assert_eq!(
            config.allows_peer(&neighbor),
            Err(GitError::BindingMismatch("peer identity"))
        );
        Ok(())
    }

    #[test]
    fn ref_update_parser_and_protected_ref_rules() -> Result<(), GitError> {
        let line = format!(
            "{ZERO_OID} 1111111111111111111111111111111111111111 refs/heads/agent/task-xf7/run-xf7/1/repository"
        );
        let update = parse_ref_update_line(&line)?;
        assert_eq!(
            update.refname,
            "refs/heads/agent/task-xf7/run-xf7/1/repository"
        );
        assert!(matches!(
            parse_ref_update_line("bad line"),
            Err(GitError::InvalidRefname(_))
        ));
        let config = config()?;
        let main = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: "2222222222222222222222222222222222222222".to_string(),
            refname: "refs/heads/main".to_string(),
        };
        let temp = tempfile::tempdir()?;
        assert_eq!(
            validate_push_update(temp.path(), &config, &main, &[]),
            Err(GitError::RefMappingMismatch {
                expected: config.expected_refname.clone(),
                actual: "refs/heads/main".to_string(),
            })
        );
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::PushOptionsRejected)
        );
        let deletion = RefUpdate {
            old_oid: "1111111111111111111111111111111111111111".to_string(),
            new_oid: ZERO_OID.to_string(),
            refname: config.expected_refname.clone(),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &deletion, &[]),
            Err(GitError::DeletionRejected)
        );
        Ok(())
    }

    #[test]
    fn signed_commit_parser_extracts_ssh_signature() -> Result<(), Box<dyn std::error::Error>> {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        let unsigned = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n";
        let signed = key.sign_git_payload(unsigned);
        let indented = signed
            .armor
            .trim_end()
            .lines()
            .enumerate()
            .map(|(index, line)| {
                if index == 0 {
                    format!("gpgsig {line}")
                } else {
                    format!(" {line}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let raw = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n{indented}\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\nmessage\n"
        );
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, unsigned);
        assert!(parsed.signature_binary.is_some());
        Ok(())
    }

    #[test]
    fn hook_rejects_closed_change_set_and_multiple_refs() -> Result<(), GitError> {
        let mut config = config()?;
        config.change_set_state = ChangeSetState::Closed;
        let temp = tempfile::tempdir()?;
        let line = format!(
            "{ZERO_OID} 1111111111111111111111111111111111111111 refs/heads/agent/task-xf7/run-xf7/1/repository"
        );
        assert!(matches!(
            run_pre_receive_hook(temp.path(), &config, std::slice::from_ref(&line), &[]),
            Err(GitError::ProtectedRef(_))
        ));
        config.change_set_state = ChangeSetState::Open;
        assert!(matches!(
            run_pre_receive_hook(temp.path(), &config, &[line.clone(), line], &[]),
            Err(GitError::ProtectedRef(_))
        ));
        Ok(())
    }

    #[test]
    fn config_to_text_exact_bytes_all_peer_variants() -> Result<(), GitError> {
        let vsock = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        assert_eq!(vsock.to_text(), expected_codec_text("vsock:42", "open"));
        let unix = codec_config(ChangeSetState::Closed, PeerIdentity::UnixGatewayUid(1000))?;
        assert_eq!(
            unix.to_text(),
            expected_codec_text("unix-uid:1000", "closed")
        );
        let token = codec_config(
            ChangeSetState::Superseded,
            PeerIdentity::IsolatedGatewayToken("gateway-secret".to_string()),
        )?;
        assert_eq!(
            token.to_text(),
            expected_codec_text("token:gateway-secret", "superseded")
        );
        Ok(())
    }

    #[test]
    fn config_codec_round_trips_all_peer_variants() -> Result<(), GitError> {
        let variants = [
            codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?,
            codec_config(ChangeSetState::Closed, PeerIdentity::UnixGatewayUid(1000))?,
            codec_config(
                ChangeSetState::Superseded,
                PeerIdentity::IsolatedGatewayToken("gateway-secret".to_string()),
            )?,
        ];
        for variant in variants {
            let text = variant.to_text();
            assert_eq!(GatewayConfig::from_text(&text)?, variant);
        }
        Ok(())
    }

    #[test]
    fn config_from_text_ignores_comments_and_blank_lines() -> Result<(), GitError> {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let text = format!("# gateway config\n\n   \n{}", config.to_text());
        assert_eq!(GatewayConfig::from_text(&text)?, config);
        Ok(())
    }

    #[test]
    fn config_from_text_last_scalar_wins_and_identities_append_in_order() -> Result<(), GitError> {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let mut text = config.to_text();
        text.push_str("fencing_token=fence-8\n");
        text.push_str("require_signed_commits=true\n");
        text.push_str("author=Extra|extra@xfeat.invalid\n");
        text.push_str("committer=Extra|extra@xfeat.invalid\n");
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed.fencing_token, "fence-8");
        assert!(parsed.require_signed_commits);
        assert_eq!(parsed.allowed_authors.len(), 3);
        assert_eq!(
            parsed
                .allowed_authors
                .last()
                .map(|identity| identity.name.as_str()),
            Some("Extra")
        );
        assert_eq!(parsed.allowed_committers.len(), 3);
        assert_eq!(
            parsed
                .allowed_committers
                .last()
                .map(|identity| identity.name.as_str()),
            Some("Extra")
        );
        let early_version = format!("version=2\n{}", config.to_text());
        assert_eq!(GatewayConfig::from_text(&early_version)?, config);
        Ok(())
    }

    #[test]
    fn config_from_text_reports_exact_parse_errors() -> Result<(), GitError> {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        assert_eq!(
            GatewayConfig::from_text("version\n"),
            Err(GitError::InvalidConfig(
                "missing '=' in line: version".to_string()
            ))
        );
        let invalid_lines = [
            (
                "require_signed_commits=maybe",
                "invalid require_signed_commits",
            ),
            ("change_set_state=archived", "invalid change_set_state"),
            ("peer_identity=vsock:not-a-number", "invalid vsock peer CID"),
            (
                "peer_identity=unix-uid:not-a-number",
                "invalid unix peer UID",
            ),
            ("peer_identity=token:", "empty gateway token"),
            ("peer_identity=bogus", "invalid peer_identity encoding"),
            ("mystery=value", "unknown config key: mystery"),
            ("author=NoPipe", "identity must be name|email"),
            (
                "bot_public_key_blob=notbase64!!!",
                "invalid signing request: invalid base64 character",
            ),
        ];
        for (line, message) in invalid_lines {
            let text = format!("{valid}{line}\n");
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(message.to_string()))
            );
        }
        Ok(())
    }

    #[test]
    fn config_from_text_checks_unknown_key_and_version_before_required_fields()
    -> Result<(), GitError> {
        assert_eq!(
            GatewayConfig::from_text("version=2\n"),
            Err(GitError::InvalidConfig(
                "unsupported config version".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text("organization_id=organization-xf7\n"),
            Err(GitError::InvalidConfig(
                "unsupported config version".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text("mystery=value\nversion=2\n"),
            Err(GitError::InvalidConfig(
                "unknown config key: mystery".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text("version=1\n"),
            Err(GitError::InvalidConfig(
                "missing config key: organization_id".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn config_from_text_reports_missing_required_keys() -> Result<(), GitError> {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        for key in [
            "organization_id",
            "repository_id",
            "run_id",
            "expected_refname",
            "base_oid",
            "expected_upstream_oid",
            "upstream_path",
            "bot_public_key_blob",
            "require_signed_commits",
            "change_set_id",
            "change_set_state",
            "fencing_token",
            "peer_identity",
        ] {
            let text = text_without_line(&valid, key);
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(format!(
                    "missing config key: {key}"
                )))
            );
        }
        Ok(())
    }

    #[test]
    fn config_from_text_runs_validation_after_required_fields() -> Result<(), GitError> {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        let empty_organization = valid.replacen(
            "organization_id=organization-xf7\n",
            "organization_id=\n",
            1,
        );
        assert_eq!(
            GatewayConfig::from_text(&empty_organization),
            Err(GitError::InvalidConfig(
                "empty organization/repository/run/change_set/fencing field".to_string()
            ))
        );
        let invalid_refname = format!(
            "{}expected_refname=refs/tags/v1\n",
            text_without_line(&valid, "expected_refname")
        );
        assert_eq!(
            GatewayConfig::from_text(&invalid_refname),
            Err(GitError::InvalidConfig(
                "invalid expected refname: refs/tags/v1".to_string()
            ))
        );
        let invalid_base = format!(
            "{}base_oid=not-an-oid\n",
            text_without_line(&valid, "base_oid")
        );
        assert_eq!(
            GatewayConfig::from_text(&invalid_base),
            Err(GitError::InvalidConfig("invalid base OID".to_string()))
        );
        let invalid_upstream = format!(
            "{}expected_upstream_oid=not-an-oid\n",
            text_without_line(&valid, "expected_upstream_oid")
        );
        assert_eq!(
            GatewayConfig::from_text(&invalid_upstream),
            Err(GitError::InvalidConfig(
                "invalid expected upstream OID".to_string()
            ))
        );
        let empty_upstream = format!(
            "{}upstream_path=\n",
            text_without_line(&valid, "upstream_path")
        );
        assert_eq!(
            GatewayConfig::from_text(&empty_upstream),
            Err(GitError::InvalidConfig("empty upstream path".to_string()))
        );
        let no_authors = text_without_line(&valid, "author");
        assert_eq!(
            GatewayConfig::from_text(&no_authors),
            Err(GitError::InvalidConfig(
                "empty identity allowlist".to_string()
            ))
        );
        Ok(())
    }

    fn commit_raw(header_lines: &[String], body: &str) -> String {
        format!("{}\n\n{body}", header_lines.join("\n"))
    }

    fn basic_commit_headers() -> Vec<String> {
        vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ]
    }

    #[test]
    fn commit_parser_unsigned_preserves_fields_and_body() -> Result<(), GitError> {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                format!("parent {PARENT_OID_TWO}"),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body line\n\nwith trailing\n\n",
        );
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.tree, TREE_OID);
        assert_eq!(
            parsed.parents,
            vec![PARENT_OID_ONE.to_string(), PARENT_OID_TWO.to_string()]
        );
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert_eq!(parsed.author.email, "bot@xfeat.invalid");
        assert_eq!(parsed.committer, parsed.author);
        assert_eq!(parsed.unsigned_payload, raw.as_bytes());
        assert_eq!(parsed.signature_binary, None);
        Ok(())
    }

    #[test]
    fn commit_parser_preserves_unknown_and_continuation_headers() -> Result<(), GitError> {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "x-custom value".to_string(),
                "  indented continuation  ".to_string(),
                format!("author {IDENTITY_LINE}"),
                "x-second".to_string(),
                " continuation".to_string(),
                format!("committer {IDENTITY_LINE}"),
            ],
            "\nleading blank\n\n",
        );
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, raw.as_bytes());
        assert_eq!(parsed.tree, TREE_OID);
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert_eq!(parsed.committer.email, "bot@xfeat.invalid");
        assert_eq!(parsed.signature_binary, None);
        Ok(())
    }

    #[test]
    fn commit_parser_folds_gpgsig_continuations_and_excludes_them_from_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        let unsigned = format!(
            "tree {TREE_OID}\nauthor {IDENTITY_LINE}\nx-custom value\ncommitter {IDENTITY_LINE}\n\nsigned message\n"
        );
        let signed = key.sign_git_payload(unsigned.as_bytes());
        let armor_lines = signed.armor.trim_end().lines().collect::<Vec<_>>();
        let mut header_lines = vec![format!("tree {TREE_OID}")];
        for (line_index, armor_line) in armor_lines.iter().enumerate() {
            if line_index == 0 {
                header_lines.push(format!("gpgsig {armor_line}"));
            } else if line_index % 2 == 0 {
                header_lines.push(format!("  {armor_line}"));
            } else {
                header_lines.push(format!(" {armor_line}"));
            }
        }
        header_lines.push(format!("author {IDENTITY_LINE}"));
        header_lines.push("x-custom value".to_string());
        header_lines.push(format!("committer {IDENTITY_LINE}"));
        let raw = commit_raw(&header_lines, "signed message\n");
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, unsigned.as_bytes());
        assert_eq!(parsed.signature_binary.as_ref(), Some(&signed.binary));
        Ok(())
    }

    #[test]
    fn commit_parser_rejects_duplicates() {
        let mut duplicate_gpgsig = basic_commit_headers();
        duplicate_gpgsig.insert(1, "gpgsig one".to_string());
        duplicate_gpgsig.insert(2, "gpgsig two".to_string());
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_gpgsig, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate gpgsig".to_string()
            ))
        );
        let duplicate_tree = vec![
            format!("tree {TREE_OID}"),
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let duplicate_author = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "author malformed".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate author".to_string()
            ))
        );
        let duplicate_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
            "committer malformed".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate committer".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_rejects_invalid_tree_parent_and_identities() {
        let invalid_tree = vec![
            "tree not-an-oid".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&invalid_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let uppercase_tree = vec![
            format!("tree {}", TREE_OID.to_uppercase()),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&uppercase_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let invalid_parent = vec![
            format!("tree {TREE_OID}"),
            "parent not-an-oid".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&invalid_parent, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid parent header".to_string()
            ))
        );
        let malformed_author = vec![
            format!("tree {TREE_OID}"),
            "author no angle brackets 1700 +0000".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let malformed_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "committer no angle brackets 1700 +0000".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let empty_author_name = vec![
            format!("tree {TREE_OID}"),
            "author  <bot@xfeat.invalid> 1700 +0000".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&empty_author_name, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid signing policy: invalid identity name".to_string()
            ))
        );
        let empty_committer_email = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "committer XFeat Bot <> 1700 +0000".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&empty_committer_email, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid signing policy: invalid identity email".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_reports_missing_headers_and_separator_in_order() {
        assert_eq!(
            parse_gateway_commit(format!("tree {TREE_OID}\nauthor {IDENTITY_LINE}").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing header separator".to_string()
            ))
        );
        let missing_tree = vec![
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected("missing tree".to_string()))
        );
        let missing_author = vec![
            format!("tree {TREE_OID}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing author".to_string()
            ))
        );
        let missing_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing committer".to_string()
            ))
        );
        let malformed_before_missing = vec![
            "author malformed".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_before_missing, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_rejects_non_utf8_header() {
        let raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor \xff\n\nbody";
        assert_eq!(
            parse_gateway_commit(raw),
            Err(GitError::CommitIdentityRejected(
                "non-UTF-8 header".to_string()
            ))
        );
        let no_separator = b"tree \xff\nbody";
        assert_eq!(
            parse_gateway_commit(no_separator),
            Err(GitError::CommitIdentityRejected(
                "missing header separator".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_maps_malformed_armor_to_signature_invalid() {
        let mut malformed = vec![
            format!("tree {TREE_OID}"),
            "gpgsig not-an-armor".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed, "body\n").as_bytes()),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        malformed[1] = "gpgsig -----BEGIN SSH SIGNATURE-----".to_string();
        malformed.insert(2, " !!!!".to_string());
        malformed.insert(3, " -----END SSH SIGNATURE-----".to_string());
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed, "body\n").as_bytes()),
            Err(GitError::SignatureInvalid(
                "invalid signing request: invalid base64 character".to_string()
            ))
        );
    }

    #[test]
    fn publication_preconditions_precede_ref_and_hook_checks() -> Result<(), GitError> {
        let mut config = config()?;
        config.change_set_state = ChangeSetState::Closed;
        let temp = tempfile::tempdir()?;
        let update = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: "2222222222222222222222222222222222222222".to_string(),
            refname: "refs/heads/main".to_string(),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::ProtectedRef(
                "ChangeSet is not open for publication".to_string()
            ))
        );
        assert_eq!(
            run_pre_receive_hook(temp.path(), &config, &[], &["ci.skip".to_string()]),
            Err(GitError::ProtectedRef(
                "ChangeSet is not open for publication".to_string()
            ))
        );
        config.change_set_state = ChangeSetState::Open;
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::PushOptionsRejected)
        );
        assert_eq!(
            run_pre_receive_hook(temp.path(), &config, &[], &["ci.skip".to_string()]),
            Err(GitError::PushOptionsRejected)
        );
        assert_eq!(
            run_pre_receive_hook(temp.path(), &config, &[], &[]),
            Err(GitError::ProtectedRef(
                "exactly one expected branch update is allowed".to_string()
            ))
        );
        config.organization_id.clear();
        config.change_set_state = ChangeSetState::Closed;
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::InvalidConfig(
                "empty organization/repository/run/change_set/fencing field".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn hook_input_reader_splits_lines_and_skips_blank_lines() -> Result<(), GitError> {
        let input: &[u8] = b"line one\r\n\n   \nline two\nline three";
        let lines = read_update_lines(Cursor::new(input))?;
        assert_eq!(lines, vec!["line one", "line two", "line three"]);
        let blank: &[u8] = b"\n  \n\t\r\n";
        let empty = read_update_lines(Cursor::new(blank))?;
        assert!(empty.is_empty());
        Ok(())
    }

    #[test]
    fn push_options_parser_uses_count_and_exact_indexed_names() {
        fn lookup(name: &str) -> Option<String> {
            match name {
                "GIT_PUSH_OPTION_0" => Some("first".to_string()),
                "GIT_PUSH_OPTION_2" => Some("third".to_string()),
                _ => None,
            }
        }
        assert!(parse_push_options(None, lookup).is_empty());
        assert!(parse_push_options(Some("not-a-number"), lookup).is_empty());
        assert!(parse_push_options(Some("-1"), lookup).is_empty());
        assert!(parse_push_options(Some("0"), lookup).is_empty());
        assert_eq!(
            parse_push_options(Some("3"), lookup),
            vec!["first".to_string(), "third".to_string()]
        );
        let requested = RefCell::new(Vec::new());
        let recording_lookup = |name: &str| {
            requested.borrow_mut().push(name.to_string());
            None
        };
        assert!(parse_push_options(Some("2"), recording_lookup).is_empty());
        assert_eq!(
            requested.into_inner(),
            vec![
                "GIT_PUSH_OPTION_0".to_string(),
                "GIT_PUSH_OPTION_1".to_string()
            ]
        );
    }
}
