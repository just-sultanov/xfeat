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
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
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
        let change_set_state = match self.change_set_state {
            ChangeSetState::Open => "open",
            ChangeSetState::Closed => "closed",
            ChangeSetState::Superseded => "superseded",
        };
        let peer_identity = match &self.peer_identity {
            PeerIdentity::VsockGuestCid(cid) => format!("vsock:{cid}"),
            PeerIdentity::UnixGatewayUid(uid) => format!("unix-uid:{uid}"),
            PeerIdentity::IsolatedGatewayToken(token) => format!("token:{token}"),
        };
        let mut output = String::new();
        let fields = [
            ("version", "1".to_string()),
            ("organization_id", self.organization_id.clone()),
            ("repository_id", self.repository_id.clone()),
            ("run_id", self.run_id.clone()),
            ("expected_refname", self.expected_refname.clone()),
            ("base_oid", self.base_oid.clone()),
            ("expected_upstream_oid", self.expected_upstream_oid.clone()),
            ("upstream_path", self.upstream_path.clone()),
            (
                "require_signed_commits",
                if self.require_signed_commits {
                    "true".to_string()
                } else {
                    "false".to_string()
                },
            ),
            ("change_set_id", self.change_set_id.clone()),
            ("change_set_state", change_set_state.to_string()),
            ("fencing_token", self.fencing_token.clone()),
            ("peer_identity", peer_identity),
            (
                "bot_public_key_blob",
                base64_encode(&self.bot_public_key_blob),
            ),
        ];
        for (key, value) in fields {
            output.push_str(&format!("{key}={value}\n"));
        }
        for author in &self.allowed_authors {
            output.push_str(&format!("author={}|{}\n", author.name, author.email));
        }
        for committer in &self.allowed_committers {
            output.push_str(&format!(
                "committer={}|{}\n",
                committer.name, committer.email
            ));
        }
        output
    }

    pub fn from_text(text: &str) -> Result<Self, GitError> {
        let mut version = None;
        let mut organization_id = None;
        let mut repository_id = None;
        let mut run_id = None;
        let mut expected_refname = None;
        let mut base_oid = None;
        let mut expected_upstream_oid = None;
        let mut upstream_path = None;
        let mut require_signed_commits = None;
        let mut change_set_id = None;
        let mut change_set_state = None;
        let mut fencing_token = None;
        let mut peer_identity = None;
        let mut bot_public_key_blob = None;
        let mut allowed_authors = Vec::new();
        let mut allowed_committers = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| GitError::InvalidConfig(format!("missing '=' in line: {line}")))?;
            match key {
                "version" => version = Some(value.to_string()),
                "organization_id" => organization_id = Some(value.to_string()),
                "repository_id" => repository_id = Some(value.to_string()),
                "run_id" => run_id = Some(value.to_string()),
                "expected_refname" => expected_refname = Some(value.to_string()),
                "base_oid" => base_oid = Some(value.to_string()),
                "expected_upstream_oid" => expected_upstream_oid = Some(value.to_string()),
                "upstream_path" => upstream_path = Some(value.to_string()),
                "require_signed_commits" => {
                    require_signed_commits = Some(match value {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(GitError::InvalidConfig(
                                "invalid require_signed_commits".to_string(),
                            ));
                        }
                    });
                }
                "change_set_id" => change_set_id = Some(value.to_string()),
                "change_set_state" => {
                    change_set_state = Some(match value {
                        "open" => ChangeSetState::Open,
                        "closed" => ChangeSetState::Closed,
                        "superseded" => ChangeSetState::Superseded,
                        _ => {
                            return Err(GitError::InvalidConfig(
                                "invalid change_set_state".to_string(),
                            ));
                        }
                    });
                }
                "fencing_token" => fencing_token = Some(value.to_string()),
                "peer_identity" => {
                    peer_identity = Some(if let Some(cid) = value.strip_prefix("vsock:") {
                        let parsed = cid.parse::<u32>().map_err(|_| {
                            GitError::InvalidConfig("invalid vsock peer CID".to_string())
                        })?;
                        PeerIdentity::VsockGuestCid(parsed)
                    } else if let Some(uid) = value.strip_prefix("unix-uid:") {
                        let parsed = uid.parse::<u32>().map_err(|_| {
                            GitError::InvalidConfig("invalid unix peer UID".to_string())
                        })?;
                        PeerIdentity::UnixGatewayUid(parsed)
                    } else if let Some(token) = value.strip_prefix("token:") {
                        if token.is_empty() {
                            return Err(GitError::InvalidConfig("empty gateway token".to_string()));
                        }
                        PeerIdentity::IsolatedGatewayToken(token.to_string())
                    } else {
                        return Err(GitError::InvalidConfig(
                            "invalid peer_identity encoding".to_string(),
                        ));
                    });
                }
                "bot_public_key_blob" => {
                    bot_public_key_blob = Some(
                        base64_decode(value)
                            .map_err(|error| GitError::InvalidConfig(error.to_string()))?,
                    );
                }
                "author" => allowed_authors.push(parse_identity_value(value)?),
                "committer" => allowed_committers.push(parse_identity_value(value)?),
                other => {
                    return Err(GitError::InvalidConfig(format!(
                        "unknown config key: {other}"
                    )));
                }
            }
        }
        if version.as_deref() != Some("1") {
            return Err(GitError::InvalidConfig(
                "unsupported config version".to_string(),
            ));
        }
        let config = Self {
            organization_id: required(organization_id, "organization_id")?,
            repository_id: required(repository_id, "repository_id")?,
            run_id: required(run_id, "run_id")?,
            expected_refname: required(expected_refname, "expected_refname")?,
            base_oid: required(base_oid, "base_oid")?,
            expected_upstream_oid: required(expected_upstream_oid, "expected_upstream_oid")?,
            upstream_path: required(upstream_path, "upstream_path")?,
            allowed_authors,
            allowed_committers,
            bot_public_key_blob: required(bot_public_key_blob, "bot_public_key_blob")?,
            require_signed_commits: required(require_signed_commits, "require_signed_commits")?,
            change_set_id: required(change_set_id, "change_set_id")?,
            change_set_state: required(change_set_state, "change_set_state")?,
            fencing_token: required(fencing_token, "fencing_token")?,
            peer_identity: required(peer_identity, "peer_identity")?,
        };
        config.validate()?;
        Ok(config)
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

/// Validates a push update without touching refs. Performs fast-forward checks with Git.
pub fn validate_push_update(
    repository: &Path,
    config: &GatewayConfig,
    update: &RefUpdate,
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
    let base = if update.old_oid == ZERO_OID {
        config.base_oid.as_str()
    } else {
        update.old_oid.as_str()
    };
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
    let base = if update.old_oid == ZERO_OID {
        config.base_oid.as_str()
    } else {
        update.old_oid.as_str()
    };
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
            let mut lines = vec![value.to_string()];
            index += 1;
            while index < header_lines.len() && header_lines[index].starts_with(' ') {
                lines.push(header_lines[index][1..].to_string());
                index += 1;
            }
            signature_lines = Some(lines);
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
    config.validate()?;
    if config.change_set_state != ChangeSetState::Open {
        return Err(GitError::ProtectedRef(
            "ChangeSet is not open for publication".to_string(),
        ));
    }
    if !push_options.is_empty() {
        return Err(GitError::PushOptionsRejected);
    }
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

/// Reads `pre-receive` lines and push options from a hook's stdin/environment and runs the gateway.
pub fn run_pre_receive_hook_from_env(config_path: &Path) -> Result<PushOutcome, GitError> {
    let config_text = fs::read_to_string(config_path)?;
    let config = GatewayConfig::from_text(&config_text)?;
    let mut stdin = String::new();
    std::io::stdin().read_to_string(&mut stdin)?;
    let update_lines: Vec<String> = stdin
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect();
    let push_option_count = std::env::var("GIT_PUSH_OPTION_COUNT")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut push_options = Vec::new();
    for index in 0..push_option_count {
        if let Ok(value) = std::env::var(format!("GIT_PUSH_OPTION_{index}")) {
            push_options.push(value);
        }
    }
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

fn run_git(repository: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            program: format!("git {}", args.join(" ")),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_bytes(repository: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            program: format!("git {}", args.join(" ")),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(output.stdout)
}

fn run_git_ok(repository: &Path, args: &[&str]) -> Result<bool, GitError> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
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
        parse_ref_update_line, run_pre_receive_hook, validate_push_update,
    };
    use crate::GitError;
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
}
