#![cfg(unix)]

use std::env::current_exe;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;
use xfeat_git::gateway::{
    GatewayConfig, ZERO_OID, run_pre_receive_hook_for_peer, validate_commit_object,
};
use xfeat_git::pkt_line::{CapabilitySet, PktLineLimits, ProtocolViolationKind};
use xfeat_secrets::{
    BotKeyRing, BotSigningKey, ChangeSetState, CommitIdentity, InMemoryBotKeyStore,
    NoopGitAuditHook, PeerIdentity, SshBotKeyAlgorithm, SshBotKeyHashAlgorithm, SshBotKeyRecord,
    SshBotKeySigningHandle, SshBotKeySigningKey, SshBotKeyStatus, SshBotKeyVerificationSet,
    TransportPeer,
};
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
const KEY_ID_ONE: &str = "0190a000-0000-7000-8000-000000000006";
const VERIFICATION_TIME_TEXT: &str = "2026-01-01T00:00:00Z";

fn fixture_metadata(
    upstream_path: &str,
    base_oid: &str,
    attempt: u32,
    slug: &str,
    branch_repository_token: &str,
) -> FixtureRepositoryMetadata {
    FixtureRepositoryMetadata {
        task_id: TASK_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt,
        repository_id: REPOSITORY_ID.to_string(),
        slug: slug.to_string(),
        branch_repository_token: branch_repository_token.to_string(),
        base_oid: base_oid.to_string(),
        upstream_url: upstream_path.to_string(),
    }
}

fn derive_branch(
    upstream_path: &str,
    base_oid: &str,
    attempt: u32,
    slug: &str,
    branch_repository_token: &str,
) -> Result<xfeat_git::branch::ResolvedExpectedBranch, TestError> {
    Ok(BranchResolver::new().resolve(&fixture_metadata(
        upstream_path,
        base_oid,
        attempt,
        slug,
        branch_repository_token,
    ))?)
}

fn config_fixture_metadata(
    config: &GatewayConfig,
    upstream_path: &str,
    base_oid: &str,
) -> FixtureRepositoryMetadata {
    FixtureRepositoryMetadata {
        task_id: config.task_id.clone(),
        run_id: config.run_id.clone(),
        attempt: config.attempt,
        repository_id: config.repository_id.clone(),
        slug: config.slug.clone(),
        branch_repository_token: config.branch_repository_token.clone(),
        base_oid: base_oid.to_string(),
        upstream_url: upstream_path.to_string(),
    }
}

fn apply_resolved_metadata(
    config: &GatewayConfig,
    upstream_path: &str,
    base_oid: &str,
) -> Result<GatewayConfig, TestError> {
    let metadata = config_fixture_metadata(config, upstream_path, base_oid);
    let resolved = BranchResolver::new().resolve(&metadata)?;
    let mut adjusted = config.clone();
    adjusted.upstream_path = upstream_path.to_string();
    adjusted.base_oid = base_oid.to_string();
    adjusted.expected_branch_name = resolved.expected_branch_name;
    adjusted.expected_refname = resolved.expected_refname;
    Ok(adjusted)
}

fn expected_refname_for_config(config: &GatewayConfig) -> Result<String, TestError> {
    let metadata = config_fixture_metadata(config, &config.upstream_path, &config.base_oid);
    Ok(BranchResolver::new().resolve(&metadata)?.expected_refname)
}

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn verification_time() -> Result<DateTime<Utc>, TestError> {
    Ok(DateTime::parse_from_rfc3339(VERIFICATION_TIME_TEXT)?.with_timezone(&Utc))
}

fn identity(name: &str, email: &str) -> Result<CommitIdentity, TestError> {
    Ok(CommitIdentity::new(name, email)?)
}

fn organization_uuid() -> Result<Uuid, TestError> {
    Ok(Uuid::parse_str(ORGANIZATION_ID)?)
}

fn key_record(
    key_id: &str,
    seed: [u8; 32],
    signing_identity: CommitIdentity,
    status: SshBotKeyStatus,
    verify_until: Option<DateTime<Utc>>,
    time: DateTime<Utc>,
) -> Result<SshBotKeyRecord, TestError> {
    Ok(SshBotKeyRecord {
        organization_id: organization_uuid()?,
        key_id: Uuid::parse_str(key_id)?,
        signing_identity,
        public_key_blob: SshBotKeySigningKey::from_seed(seed)?.public_key_blob(),
        algorithm: SshBotKeyAlgorithm::Ed25519,
        sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
        status,
        verify_until,
        created_at: time,
        updated_at: time,
    })
}

fn gateway_config(
    upstream_path: &str,
    base_oid: &str,
    require_signed_commits: bool,
    verification_time: DateTime<Utc>,
    verification_keys: SshBotKeyVerificationSet,
    rejected_verification_keys: Vec<SshBotKeyRecord>,
) -> Result<GatewayConfig, TestError> {
    let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
    let metadata = fixture_metadata(upstream_path, base_oid, 0, "repository", "repository");
    let resolved = BranchResolver::new().resolve(&metadata)?;
    Ok(GatewayConfig {
        organization_id: ORGANIZATION_ID.to_string(),
        repository_id: REPOSITORY_ID.to_string(),
        task_id: metadata.task_id,
        run_id: metadata.run_id,
        slug: metadata.slug,
        branch_repository_token: metadata.branch_repository_token,
        attempt: metadata.attempt,
        expected_branch_name: resolved.expected_branch_name,
        expected_refname: resolved.expected_refname,
        base_oid: base_oid.to_string(),
        expected_upstream_oid: ZERO_OID.to_string(),
        upstream_path: upstream_path.to_string(),
        require_signed_commits,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state: ChangeSetState::Open,
        fencing_token: 7,
        peer_identity: PeerIdentity::VsockGuestCid(42),
        trusted_author_identity: trusted.clone(),
        trusted_committer_identity: trusted,
        verification_time,
        verification_keys,
        rejected_verification_keys,
    })
}

fn default_config(
    upstream_path: &str,
    base_oid: &str,
    require_signed_commits: bool,
) -> Result<GatewayConfig, TestError> {
    let time = verification_time()?;
    let record = key_record(
        KEY_ID_ONE,
        [7_u8; 32],
        identity("XFeat Bot", "bot@xfeat.invalid")?,
        SshBotKeyStatus::Active,
        None,
        time,
    )?;
    let set = SshBotKeyVerificationSet::from_records(organization_uuid()?, time, [record])?;
    gateway_config(
        upstream_path,
        base_oid,
        require_signed_commits,
        time,
        set,
        Vec::new(),
    )
}

fn ring_config_at(
    ring: &BotKeyRing,
    organization_id: Uuid,
    upstream_path: &str,
    base_oid: &str,
    at: DateTime<Utc>,
) -> Result<GatewayConfig, TestError> {
    let records = ring.records(organization_id)?;
    let mut allowed = Vec::new();
    let mut rejected = Vec::new();
    for record in records {
        if record.status.is_allowed(record.verify_until, at) {
            allowed.push(record);
        } else {
            rejected.push(record);
        }
    }
    rejected.sort_by_key(|record| record.key_id.to_string());
    let keys = SshBotKeyVerificationSet::from_records(organization_id, at, allowed)?;
    gateway_config(upstream_path, base_oid, true, at, keys, rejected)
}

fn gateway_hook_binary() -> Result<PathBuf, TestError> {
    let compile_time_path = PathBuf::from(env!("CARGO_BIN_EXE_xf7-git-gateway-hook"));
    if compile_time_path.is_file() {
        return Ok(compile_time_path);
    }
    let executable = current_exe()?;
    let parent = executable
        .parent()
        .ok_or_else(|| test_error("test executable has no parent directory"))?;
    let sibling_path = parent.join("xf7-git-gateway-hook");
    if sibling_path.is_file() {
        return Ok(sibling_path);
    }
    Err(test_error(format!(
        "xf7-git-gateway-hook not found at {} or {}",
        compile_time_path.display(),
        sibling_path.display()
    )))
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, TestError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git {} failed: stdout={} stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn run_git_status(dir: &Path, args: &[&str]) -> Result<(bool, String), TestError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    Ok((
        output.status.success(),
        format!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    ))
}

fn run_git_input(dir: &Path, args: &[&str], stdin: &[u8]) -> Result<String, TestError> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(stdin)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git {} failed: stdout={} stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn unsigned_commit(
    tree: &str,
    parent: Option<&str>,
    author: &str,
    committer: &str,
    message: &str,
) -> String {
    let mut raw = format!("tree {tree}\n");
    if let Some(parent) = parent {
        raw.push_str(&format!("parent {parent}\n"));
    }
    raw.push_str(&format!("author {author} 1700000000 +0000\n"));
    raw.push_str(&format!("committer {committer} 1700000000 +0000\n\n"));
    raw.push_str(message);
    raw.push('\n');
    raw
}

fn signed_commit(unsigned: &str, key: &BotSigningKey) -> Result<String, TestError> {
    let signature = key.sign_git_payload(unsigned.as_bytes());
    let split = unsigned
        .find("\n\n")
        .ok_or_else(|| test_error("missing header separator"))?;
    let header_lines: Vec<&str> = unsigned[..split].lines().collect();
    let committer_index = header_lines
        .iter()
        .position(|line| line.starts_with("committer "))
        .ok_or_else(|| test_error("missing committer header"))?;
    let mut signed = String::new();
    for line in &header_lines[..=committer_index] {
        signed.push_str(line);
        signed.push('\n');
    }
    for (index, line) in signature.armor.lines().enumerate() {
        if index == 0 {
            signed.push_str("gpgsig ");
            signed.push_str(line);
            signed.push('\n');
        } else {
            signed.push(' ');
            signed.push_str(line);
            signed.push('\n');
        }
    }
    for line in &header_lines[committer_index + 1..] {
        signed.push_str(line);
        signed.push('\n');
    }
    signed.push('\n');
    signed.push_str(&unsigned[split + 2..]);
    Ok(signed)
}

fn signed_commit_with_handle(
    unsigned: &str,
    handle: &SshBotKeySigningHandle,
) -> Result<String, TestError> {
    let signature = handle.sign_git_payload(unsigned.as_bytes());
    let split = unsigned
        .find("\n\n")
        .ok_or_else(|| test_error("missing header separator"))?;
    let header_lines: Vec<&str> = unsigned[..split].lines().collect();
    let committer_index = header_lines
        .iter()
        .position(|line| line.starts_with("committer "))
        .ok_or_else(|| test_error("missing committer header"))?;
    let mut signed = String::new();
    for line in &header_lines[..=committer_index] {
        signed.push_str(line);
        signed.push('\n');
    }
    for (index, line) in signature.armor.lines().enumerate() {
        if index == 0 {
            signed.push_str("gpgsig ");
            signed.push_str(line);
            signed.push('\n');
        } else {
            signed.push(' ');
            signed.push_str(line);
            signed.push('\n');
        }
    }
    for line in &header_lines[committer_index + 1..] {
        signed.push_str(line);
        signed.push('\n');
    }
    signed.push('\n');
    signed.push_str(&unsigned[split + 2..]);
    Ok(signed)
}

fn create_object(repository: &Path, raw: &str) -> Result<String, TestError> {
    run_git_input(
        repository,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        raw.as_bytes(),
    )
}

fn push_attempt(
    repository: &Path,
    gateway: &Path,
    refspecs: &[&str],
    extra: &[&str],
) -> Result<(bool, String), TestError> {
    let mut args = vec!["push"];
    args.extend_from_slice(extra);
    args.push(gateway.to_str().unwrap_or(""));
    args.extend_from_slice(refspecs);
    run_git_status(repository, &args)
}

struct PushFixture {
    _temp: tempfile::TempDir,
    upstream_bare: PathBuf,
    gateway_bare: PathBuf,
    guest: PathBuf,
    base_oid: String,
    tree: String,
    config_path: PathBuf,
    upstream_path: String,
    metadata: FixtureRepositoryMetadata,
    expected_branch_name: String,
    expected_refname: String,
}

impl PushFixture {
    fn new(config: &GatewayConfig) -> Result<Self, TestError> {
        let temp = tempfile::tempdir()?;
        let upstream_bare = temp.path().join("upstream.git");
        let upstream_work = temp.path().join("upstream-work");
        let gateway_bare = temp.path().join("gateway.git");
        let guest = temp.path().join("guest");
        fs::create_dir_all(&upstream_bare)?;
        run_git(&upstream_bare, &["init", "-q", "--bare"])?;
        fs::create_dir_all(&upstream_work)?;
        run_git(&upstream_work, &["init", "-q", "-b", "main"])?;
        run_git(&upstream_work, &["config", "user.name", "XFeat Bot"])?;
        run_git(
            &upstream_work,
            &["config", "user.email", "bot@xfeat.invalid"],
        )?;
        fs::write(upstream_work.join("base.txt"), "base\n")?;
        run_git(&upstream_work, &["add", "base.txt"])?;
        run_git(&upstream_work, &["commit", "-q", "-m", "base"])?;
        let base_oid = run_git(&upstream_work, &["rev-parse", "HEAD"])?;
        run_git(
            &upstream_work,
            &[
                "push",
                "-q",
                upstream_bare.to_str().unwrap_or(""),
                "HEAD:refs/heads/main",
            ],
        )?;
        run_git(
            temp.path(),
            &[
                "clone",
                "-q",
                "--bare",
                upstream_bare.to_str().unwrap_or(""),
                gateway_bare.to_str().unwrap_or(""),
            ],
        )?;
        run_git(
            &gateway_bare,
            &["config", "receive.advertisePushOptions", "true"],
        )?;
        let metadata = config_fixture_metadata(config, &upstream_bare.to_string_lossy(), &base_oid);
        let initial = apply_resolved_metadata(config, &upstream_bare.to_string_lossy(), &base_oid)?;
        let config_path = gateway_bare.join("xf7-gateway.conf");
        fs::write(&config_path, initial.to_text())?;
        let hook_bin = gateway_hook_binary()?;
        let hooks_dir = gateway_bare.join("hooks");
        fs::create_dir_all(&hooks_dir)?;
        let hook_path = hooks_dir.join("pre-receive");
        fs::write(
            &hook_path,
            format!(
                "#!/bin/sh\nexec {} {}\n",
                shell_quote(&hook_bin.to_string_lossy()),
                shell_quote(&config_path.to_string_lossy())
            ),
        )?;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))?;
        run_git(
            temp.path(),
            &[
                "clone",
                "-q",
                upstream_bare.to_str().unwrap_or(""),
                guest.to_str().unwrap_or(""),
            ],
        )?;
        run_git(&guest, &["config", "user.name", "XFeat Bot"])?;
        run_git(&guest, &["config", "user.email", "bot@xfeat.invalid"])?;
        run_git(&guest, &["config", "maintenance.auto", "false"])?;
        run_git(
            &guest,
            &[
                "checkout",
                "-q",
                "-b",
                &initial.expected_branch_name,
                &base_oid,
            ],
        )?;
        let tree = run_git(&guest, &["rev-parse", &format!("{base_oid}^{{tree}}")])?;
        Ok(Self {
            _temp: temp,
            upstream_bare,
            gateway_bare,
            guest,
            base_oid,
            tree,
            config_path,
            upstream_path: initial.upstream_path,
            metadata,
            expected_branch_name: initial.expected_branch_name,
            expected_refname: initial.expected_refname,
        })
    }

    fn write_config(&self, config: &GatewayConfig) -> Result<(), TestError> {
        let mut adjusted = apply_resolved_metadata(config, &self.upstream_path, &self.base_oid)?;
        adjusted.expected_upstream_oid =
            self.upstream_oid()?.unwrap_or_else(|| ZERO_OID.to_string());
        fs::write(&self.config_path, adjusted.to_text())?;
        Ok(())
    }

    fn push_raw(&self, raw_commit: &str) -> Result<(bool, String, String), TestError> {
        self.push_raw_to_ref(raw_commit, &self.expected_refname)
    }

    fn push_raw_to_ref(
        &self,
        raw_commit: &str,
        refname: &str,
    ) -> Result<(bool, String, String), TestError> {
        let oid = create_object(&self.guest, raw_commit)?;
        run_git(&self.guest, &["update-ref", refname, &oid])?;
        let refspec = format!("{oid}:{refname}");
        let (ok, output) = push_attempt(&self.guest, &self.gateway_bare, &[&refspec], &[])?;
        Ok((ok, output, oid))
    }

    fn upstream_oid(&self) -> Result<Option<String>, TestError> {
        self.upstream_oid_for_ref(&self.expected_refname)
    }

    fn upstream_oid_for_ref(&self, refname: &str) -> Result<Option<String>, TestError> {
        let (ok, output) =
            run_git_status(&self.upstream_bare, &["rev-parse", "--verify", refname])?;
        if !ok {
            return Ok(None);
        }
        let stdout = output
            .strip_prefix("stdout=")
            .and_then(|rest| rest.split(" stderr=").next())
            .unwrap_or("")
            .trim()
            .to_string();
        if stdout.is_empty() {
            Ok(None)
        } else {
            Ok(Some(stdout))
        }
    }
}

#[test]
fn gateway_accepts_signed_fast_forward_and_blocks_bypass_and_publication_attacks() -> TestResult {
    let temp = tempfile::tempdir()?;
    let upstream_bare = temp.path().join("upstream.git");
    let upstream_work = temp.path().join("upstream-work");
    let gateway_bare = temp.path().join("gateway.git");
    let guest = temp.path().join("guest");

    fs::create_dir_all(&upstream_bare)?;
    run_git(&upstream_bare, &["init", "-q", "--bare"])?;
    fs::create_dir_all(&upstream_work)?;
    run_git(&upstream_work, &["init", "-q", "-b", "main"])?;
    run_git(&upstream_work, &["config", "user.name", "XFeat Bot"])?;
    run_git(
        &upstream_work,
        &["config", "user.email", "bot@xfeat.invalid"],
    )?;
    fs::write(upstream_work.join("base.txt"), "base\n")?;
    run_git(&upstream_work, &["add", "base.txt"])?;
    run_git(&upstream_work, &["commit", "-q", "-m", "base"])?;
    let base_oid = run_git(&upstream_work, &["rev-parse", "HEAD"])?;
    run_git(
        &upstream_work,
        &[
            "push",
            "-q",
            upstream_bare.to_str().unwrap_or(""),
            "HEAD:refs/heads/main",
        ],
    )?;

    run_git(
        temp.path(),
        &[
            "clone",
            "-q",
            "--bare",
            upstream_bare.to_str().unwrap_or(""),
            gateway_bare.to_str().unwrap_or(""),
        ],
    )?;
    run_git(
        &gateway_bare,
        &["config", "receive.advertisePushOptions", "true"],
    )?;

    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let config = default_config(&upstream_bare.to_string_lossy(), &base_oid, true)?;
    assert!(config.expected_refname.contains(TASK_ID));
    assert_eq!(
        config.expected_refname,
        expected_refname_for_config(&config)?
    );
    let expected_reference = config.expected_refname.clone();
    let config_path = gateway_bare.join("xf7-gateway.conf");
    fs::write(&config_path, config.to_text())?;
    let hook_bin = gateway_hook_binary()?;
    let hooks_dir = gateway_bare.join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook_path = hooks_dir.join("pre-receive");
    fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\nexec {} {}\n",
            shell_quote(&hook_bin.to_string_lossy()),
            shell_quote(&config_path.to_string_lossy())
        ),
    )?;
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))?;

    run_git(
        temp.path(),
        &[
            "clone",
            "-q",
            upstream_bare.to_str().unwrap_or(""),
            guest.to_str().unwrap_or(""),
        ],
    )?;
    run_git(&guest, &["config", "user.name", "XFeat Bot"])?;
    run_git(&guest, &["config", "user.email", "bot@xfeat.invalid"])?;
    run_git(&guest, &["config", "maintenance.auto", "false"])?;
    run_git(
        &guest,
        &[
            "checkout",
            "-q",
            "-b",
            &config.expected_branch_name,
            &base_oid,
        ],
    )?;
    fs::write(guest.join("base.txt"), "changed by signed commit\n")?;
    run_git(&guest, &["add", "base.txt"])?;
    let tree = run_git(&guest, &["write-tree"])?;
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let unsigned = unsigned_commit(&tree, Some(&base_oid), trusted, trusted, "signed change");
    let signed_raw = signed_commit(&unsigned, &key)?;
    let new_oid = create_object(&guest, &signed_raw)?;
    run_git(&guest, &["update-ref", &expected_reference, &new_oid])?;

    // Blocked: push to main.
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{new_oid}:refs/heads/main")],
        &[],
    )?;
    if ok {
        return Err(test_error("push to main unexpectedly succeeded"));
    }
    if !output.contains("ref mapping mismatch") {
        return Err(test_error(format!("unexpected main rejection: {output}")));
    }

    // Blocked: tag push.
    run_git(&guest, &["tag", "v1", &new_oid])?;
    let (ok, output) = push_attempt(&guest, &gateway_bare, &["refs/tags/v1"], &[])?;
    if ok {
        return Err(test_error("tag push unexpectedly succeeded"));
    }
    if !output.contains("protected or forbidden ref") {
        return Err(test_error(format!("unexpected tag rejection: {output}")));
    }

    // Blocked: notes push.
    run_git(&guest, &["notes", "add", "-m", "note", &new_oid])?;
    let (ok, output) = push_attempt(&guest, &gateway_bare, &["refs/notes/commits"], &[])?;
    if ok {
        return Err(test_error("notes push unexpectedly succeeded"));
    }
    if !output.contains("protected or forbidden ref") {
        return Err(test_error(format!("unexpected notes rejection: {output}")));
    }

    // Blocked: push-option (`-o`).
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{new_oid}:{expected_reference}")],
        &["-o", "ci.skip"],
    )?;
    if ok {
        return Err(test_error("push-option unexpectedly succeeded"));
    }
    if !output.contains("git push options are rejected") {
        return Err(test_error(format!(
            "unexpected push-option rejection: {output}"
        )));
    }

    // Blocked: forged identity even with a valid bot signature.
    let forged_raw = signed_commit(
        &unsigned_commit(
            &tree,
            Some(&base_oid),
            "Eve <eve@evil.invalid>",
            "Eve <eve@evil.invalid>",
            "forged",
        ),
        &key,
    )?;
    let forged_oid = create_object(&guest, &forged_raw)?;
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{forged_oid}:{expected_reference}")],
        &[],
    )?;
    if ok {
        return Err(test_error("forged identity push unexpectedly succeeded"));
    }
    if !output.contains("commit identity rejected") {
        return Err(test_error(format!("unexpected forged rejection: {output}")));
    }

    // Blocked: wrong parent (orphan commit not descending from task base).
    let orphan_raw = signed_commit(
        &unsigned_commit(&tree, None, trusted, trusted, "wrong parent"),
        &key,
    )?;
    let orphan_oid = create_object(&guest, &orphan_raw)?;
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{orphan_oid}:{expected_reference}")],
        &[],
    )?;
    if ok {
        return Err(test_error("wrong-parent push unexpectedly succeeded"));
    }
    if !output.contains("non-fast-forward") {
        return Err(test_error(format!(
            "unexpected wrong-parent rejection: {output}"
        )));
    }

    // Blocked: stale fencing epoch in publication binding.
    let stale_peer = TransportPeer {
        identity: PeerIdentity::VsockGuestCid(42),
        fencing_token: "6".to_string(),
    };
    let line = format!("{ZERO_OID} {new_oid} {expected_reference}");
    let stale_result = run_pre_receive_hook_for_peer(
        &gateway_bare,
        &config,
        &stale_peer,
        &[line],
        &[],
        &NoopGitAuditHook,
    );
    if !matches!(stale_result, Err(xfeat_git::GitError::BindingMismatch(_))) {
        return Err(test_error(format!(
            "stale fencing epoch was not rejected: {stale_result:?}"
        )));
    }
    let upstream_after = run_git(
        &upstream_bare,
        &[
            "rev-parse",
            "--verify",
            &format!("{expected_reference}^{{commit}}"),
        ],
    );
    if upstream_after.is_ok() {
        return Err(test_error("stale fencing push published upstream branch"));
    }

    // Accepted: valid signed fast-forward push to expected branch.
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{new_oid}:{expected_reference}")],
        &[],
    )?;
    if !ok {
        return Err(test_error(format!("valid push failed: {output}")));
    }
    if !output.contains("xf7-gateway: accepted") && !output.contains("->") {
        // capture of stdout/stderr in `git push`; success plus upstream check below is authoritative.
    }
    let upstream_oid = run_git(
        &upstream_bare,
        &[
            "rev-parse",
            "--verify",
            &format!("{expected_reference}^{{commit}}"),
        ],
    )?;
    if upstream_oid != new_oid {
        return Err(test_error(format!(
            "upstream branch is {upstream_oid}, expected {new_oid}"
        )));
    }
    let shown = run_git(
        &upstream_bare,
        &["show", &format!("{expected_reference}:base.txt")],
    )?;
    if shown != "changed by signed commit" {
        return Err(test_error(format!(
            "unexpected upstream file content: {shown}"
        )));
    }

    // Blocked: deleting the expected branch after publication.
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!(":{expected_reference}")],
        &[],
    )?;
    if ok {
        return Err(test_error("branch deletion unexpectedly succeeded"));
    }
    if !output.contains("branch deletion is rejected") {
        return Err(test_error(format!(
            "unexpected deletion rejection: {output}"
        )));
    }
    let upstream_oid_after_delete = run_git(
        &upstream_bare,
        &[
            "rev-parse",
            "--verify",
            &format!("{expected_reference}^{{commit}}"),
        ],
    )?;
    if upstream_oid_after_delete != new_oid {
        return Err(test_error("deletion attempt changed upstream branch"));
    }

    // Blocked: `--force-with-lease` rejects an upstream branch that moved past the expected OID.
    let second_raw = signed_commit(
        &unsigned_commit(
            &tree,
            Some(&new_oid),
            trusted,
            trusted,
            "second signed change",
        ),
        &key,
    )?;
    let second_oid = create_object(&guest, &second_raw)?;
    run_git(
        &guest,
        &["update-ref", &expected_reference, &second_oid, &new_oid],
    )?;
    let mut moved_upstream = config.clone();
    moved_upstream.expected_upstream_oid = base_oid.clone();
    fs::write(&config_path, moved_upstream.to_text())?;
    let (ok, output) = push_attempt(
        &guest,
        &gateway_bare,
        &[&format!("{second_oid}:{expected_reference}")],
        &[],
    )?;
    if ok {
        return Err(test_error("stale-lease push unexpectedly succeeded"));
    }
    if !output.contains("upstream push failed") {
        return Err(test_error(format!("unexpected lease rejection: {output}")));
    }
    let upstream_oid_after_lease = run_git(
        &upstream_bare,
        &[
            "rev-parse",
            "--verify",
            &format!("{expected_reference}^{{commit}}"),
        ],
    )?;
    if upstream_oid_after_lease != new_oid {
        return Err(test_error(format!(
            "stale lease push changed upstream to {upstream_oid_after_lease}"
        )));
    }

    println!(
        "xf7: gateway accepted signed fast-forward push OID={new_oid}; blocked main/tags/notes/push-option/forged/wrong-parent/stale-fence/deletion/stale-lease"
    );
    Ok(())
}

#[test]
fn gateway_allows_unsigned_commits_only_when_policy_off_after_identity_checks() -> TestResult {
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let config = default_config("/tmp/unused-upstream.git", PARENT_OID_PLACEHOLDER, true)?;
    let fixture = PushFixture::new(&config)?;
    let unsigned = unsigned_commit(
        &fixture.tree,
        Some(&fixture.base_oid),
        trusted,
        trusted,
        "unsigned change",
    );
    let (ok, output, _oid) = fixture.push_raw(&unsigned)?;
    if ok {
        return Err(test_error("unsigned commit accepted under policy on"));
    }
    if !output.contains("is not signed") {
        return Err(test_error(format!(
            "unexpected unsigned rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.is_some() {
        return Err(test_error("rejected unsigned push published upstream"));
    }

    let mut policy_off = config.clone();
    policy_off.require_signed_commits = false;
    fixture.write_config(&policy_off)?;
    let (ok, output, oid) = fixture.push_raw(&unsigned)?;
    if !ok {
        return Err(test_error(format!(
            "unsigned commit rejected under policy off: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid.as_str()) {
        return Err(test_error(
            "policy-off unsigned push did not publish exact oid",
        ));
    }

    let forged = unsigned_commit(
        &fixture.tree,
        Some(&oid),
        "Eve <eve@evil.invalid>",
        "Eve <eve@evil.invalid>",
        "forged unsigned",
    );
    let (ok, output, _) = fixture.push_raw(&forged)?;
    if ok {
        return Err(test_error(
            "forged unsigned commit accepted under policy off",
        ));
    }
    if !output.contains("commit identity rejected") {
        return Err(test_error(format!(
            "unexpected policy-off forged rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid.as_str()) {
        return Err(test_error("forged push changed upstream branch"));
    }
    Ok(())
}

const PARENT_OID_PLACEHOLDER: &str = "1111111111111111111111111111111111111111";

#[test]
fn gateway_validates_multi_commit_range_and_rejects_tampered_or_wrong_key_signatures() -> TestResult
{
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let config = default_config("/tmp/unused-upstream.git", PARENT_OID_PLACEHOLDER, true)?;
    let fixture = PushFixture::new(&config)?;
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let wrong_key = BotSigningKey::from_seed("bot@xfeat", [9_u8; 32])?;
    let unsigned_one = unsigned_commit(
        &fixture.tree,
        Some(&fixture.base_oid),
        trusted,
        trusted,
        "first change",
    );
    let first_raw = signed_commit(&unsigned_one, &key)?;
    let first_oid = create_object(&fixture.guest, &first_raw)?;
    let unsigned_two = unsigned_commit(
        &fixture.tree,
        Some(&first_oid),
        trusted,
        trusted,
        "second change",
    );
    let second_raw = signed_commit(&unsigned_two, &key)?;
    let (ok, output, second_oid) = fixture.push_raw(&second_raw)?;
    if !ok {
        return Err(test_error(format!(
            "valid multi-commit push failed: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(second_oid.as_str()) {
        return Err(test_error("multi-commit push did not publish head oid"));
    }

    let unsigned_three = unsigned_commit(
        &fixture.tree,
        Some(&second_oid),
        trusted,
        trusted,
        "third change",
    );
    let tampered =
        signed_commit(&unsigned_three, &key)?.replacen("third change", "THIRD change", 1);
    let (ok, output, _) = fixture.push_raw(&tampered)?;
    if ok {
        return Err(test_error("tampered commit push unexpectedly succeeded"));
    }
    if !output.contains("invalid signature") {
        return Err(test_error(format!(
            "unexpected tampered rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(second_oid.as_str()) {
        return Err(test_error("tampered push changed upstream branch"));
    }

    let unsigned_four = unsigned_commit(
        &fixture.tree,
        Some(&second_oid),
        trusted,
        trusted,
        "wrong key change",
    );
    let wrong_key_raw = signed_commit(&unsigned_four, &wrong_key)?;
    let (ok, output, _) = fixture.push_raw(&wrong_key_raw)?;
    if ok {
        return Err(test_error("wrong-key commit push unexpectedly succeeded"));
    }
    if !output.contains("invalid signature") {
        return Err(test_error(format!(
            "unexpected wrong-key rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(second_oid.as_str()) {
        return Err(test_error("wrong-key push changed upstream branch"));
    }
    Ok(())
}

#[test]
fn gateway_accepts_rotated_key_overlap_and_rejects_revoked_expired_retired_keys() -> TestResult {
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let time = verification_time()?;
    let store = Arc::new(InMemoryBotKeyStore::new());
    let ring = BotKeyRing::new(store, Arc::new(NoopGitAuditHook));
    let organization_id = organization_uuid()?;
    let signing_identity = identity("XFeat Bot", "bot@xfeat.invalid")?;
    let key_a = ring.generate(organization_id, signing_identity.clone(), time)?;
    let handle_a = ring.active_signing_key(organization_id)?;
    let initial_config = ring_config_at(
        &ring,
        organization_id,
        "/tmp/unused-upstream.git",
        PARENT_OID_PLACEHOLDER,
        time,
    )?;
    let fixture = PushFixture::new(&initial_config)?;
    let unsigned_one = unsigned_commit(
        &fixture.tree,
        Some(&fixture.base_oid),
        trusted,
        trusted,
        "initial active key",
    );
    let raw_one = signed_commit_with_handle(&unsigned_one, &handle_a)?;
    let (ok, output, oid_one) = fixture.push_raw(&raw_one)?;
    if !ok {
        return Err(test_error(format!(
            "initial active key push failed: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_one.as_str()) {
        return Err(test_error("initial push did not publish"));
    }

    let rotate_at = time + Duration::days(1);
    let outcome = ring.rotate(
        xfeat_secrets::BotKeyRotationRequest::new(
            organization_id,
            Uuid::parse_str("0190a000-0000-7000-8000-0000000000f1")?,
        )
        .with_overlap_days(7),
        rotate_at,
    )?;
    let deadline = outcome.previous_verify_until;
    assert_eq!(deadline, rotate_at + Duration::days(7));
    let key_b = outcome.new_active_key.clone();
    let handle_b = ring.active_signing_key(organization_id)?;
    assert_ne!(key_a.key_id, key_b.key_id);

    let overlap_config = ring_config_at(
        &ring,
        organization_id,
        &fixture.upstream_path,
        &fixture.base_oid,
        rotate_at,
    )?;
    fixture.write_config(&overlap_config)?;
    let unsigned_two = unsigned_commit(
        &fixture.tree,
        Some(&oid_one),
        trusted,
        trusted,
        "old verify_only key during overlap",
    );
    let raw_two = signed_commit_with_handle(&unsigned_two, &handle_a)?;
    let (ok, output, oid_two) = fixture.push_raw(&raw_two)?;
    if !ok {
        return Err(test_error(format!(
            "verify_only overlap push failed: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_two.as_str()) {
        return Err(test_error("overlap push did not publish"));
    }

    let deadline_config = ring_config_at(
        &ring,
        organization_id,
        &fixture.upstream_path,
        &fixture.base_oid,
        deadline,
    )?;
    fixture.write_config(&deadline_config)?;
    let unsigned_three = unsigned_commit(
        &fixture.tree,
        Some(&oid_two),
        trusted,
        trusted,
        "at deadline inclusive",
    );
    let raw_three = signed_commit_with_handle(&unsigned_three, &handle_a)?;
    let (ok, output, oid_three) = fixture.push_raw(&raw_three)?;
    if !ok {
        return Err(test_error(format!(
            "deadline-inclusive verify_only push failed: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_three.as_str()) {
        return Err(test_error("deadline push did not publish"));
    }

    let after_deadline = deadline + Duration::nanoseconds(1);
    let expired_config = ring_config_at(
        &ring,
        organization_id,
        &fixture.upstream_path,
        &fixture.base_oid,
        after_deadline,
    )?;
    fixture.write_config(&expired_config)?;
    let unsigned_four = unsigned_commit(
        &fixture.tree,
        Some(&oid_three),
        trusted,
        trusted,
        "expired verify_only key",
    );
    let raw_four = signed_commit_with_handle(&unsigned_four, &handle_a)?;
    let (ok, output, _) = fixture.push_raw(&raw_four)?;
    if ok {
        return Err(test_error(
            "expired verify_only push unexpectedly succeeded",
        ));
    }
    if !output.contains("invalid signature") {
        return Err(test_error(format!(
            "unexpected expired rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_three.as_str()) {
        return Err(test_error("expired push changed upstream branch"));
    }

    ring.retire(organization_id, key_b.key_id, after_deadline)?;
    let retired_config = ring_config_at(
        &ring,
        organization_id,
        &fixture.upstream_path,
        &fixture.base_oid,
        after_deadline,
    )?;
    fixture.write_config(&retired_config)?;
    let unsigned_five = unsigned_commit(
        &fixture.tree,
        Some(&oid_three),
        trusted,
        trusted,
        "retired key",
    );
    let raw_five = signed_commit_with_handle(&unsigned_five, &handle_b)?;
    let (ok, output, _) = fixture.push_raw(&raw_five)?;
    if ok {
        return Err(test_error("retired key push unexpectedly succeeded"));
    }
    if !output.contains("invalid signature") {
        return Err(test_error(format!(
            "unexpected retired rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_three.as_str()) {
        return Err(test_error("retired push changed upstream branch"));
    }

    let key_c = ring.generate(organization_id, signing_identity, after_deadline)?;
    let handle_c = ring.active_signing_key(organization_id)?;
    let unsigned_six = unsigned_commit(
        &fixture.tree,
        Some(&oid_three),
        trusted,
        trusted,
        "revoked key",
    );
    let raw_six = signed_commit_with_handle(&unsigned_six, &handle_c)?;
    ring.revoke(organization_id, key_c.key_id, after_deadline)?;
    let revoked_config = ring_config_at(
        &ring,
        organization_id,
        &fixture.upstream_path,
        &fixture.base_oid,
        after_deadline,
    )?;
    fixture.write_config(&revoked_config)?;
    let (ok, output, _) = fixture.push_raw(&raw_six)?;
    if ok {
        return Err(test_error("revoked key push unexpectedly succeeded"));
    }
    if !output.contains("invalid signature") {
        return Err(test_error(format!(
            "unexpected revoked rejection: {output}"
        )));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid_three.as_str()) {
        return Err(test_error("revoked push changed upstream branch"));
    }
    Ok(())
}

#[test]
fn gateway_rejects_malformed_commit_gpgsig_variant_and_sha256_oid() -> TestResult {
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let config = default_config("/tmp/unused-upstream.git", PARENT_OID_PLACEHOLDER, true)?;
    let fixture = PushFixture::new(&config)?;
    let malformed_cases = [
        format!(
            "tree {}\nparent {}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\ngpgsig not-an-armor\n\nbad armor\n",
            fixture.tree, fixture.base_oid
        ),
        format!(
            "tree {}\nparent {}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\ngpgsig-sha256 fake\n\nvariant\n",
            fixture.tree, fixture.base_oid
        ),
        format!(
            "tree {}\nparent {}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\ngpgsig one\ngpgsig two\n\nmultiple\n",
            fixture.tree, fixture.base_oid
        ),
    ];
    for raw in malformed_cases {
        let (ok, output, _) = fixture.push_raw(&raw)?;
        if ok {
            return Err(test_error(
                "malformed signature push unexpectedly succeeded",
            ));
        }
        if !output.contains("invalid signature") {
            return Err(test_error(format!(
                "unexpected malformed rejection: {output}"
            )));
        }
        if fixture.upstream_oid()?.is_some() {
            return Err(test_error("malformed push published upstream branch"));
        }
    }
    let hook = NoopGitAuditHook;
    let sha256_tree = format!(
        "tree {}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nsha256\n",
        "a".repeat(64)
    );
    let sha256_error = validate_commit_object(
        &config,
        "0123456789abcdef0123456789abcdef01234567",
        sha256_tree.as_bytes(),
        &hook,
    );
    if !matches!(
        sha256_error,
        Err(xfeat_git::GitError::CommitIdentityRejected(_))
    ) {
        return Err(test_error(format!(
            "sha256 object not rejected: {sha256_error:?}"
        )));
    }
    let zero_tree = format!(
        "tree {ZERO_OID}\nauthor {trusted} 1700000000 +0000\ncommitter {trusted} 1700000000 +0000\n\nzero\n"
    );
    let zero_error = validate_commit_object(
        &config,
        "0123456789abcdef0123456789abcdef01234567",
        zero_tree.as_bytes(),
        &hook,
    );
    if !matches!(
        zero_error,
        Err(xfeat_git::GitError::CommitIdentityRejected(_))
    ) {
        return Err(test_error(format!(
            "zero tree not rejected: {zero_error:?}"
        )));
    }
    let zero_oid_error = validate_commit_object(
        &config,
        ZERO_OID,
        unsigned_commit(
            &fixture.tree,
            Some(&fixture.base_oid),
            trusted,
            trusted,
            "zero oid",
        )
        .as_bytes(),
        &hook,
    );
    if zero_oid_error.is_ok() {
        return Err(test_error("zero commit oid unexpectedly accepted"));
    }
    Ok(())
}

#[test]
fn gateway_attempt_sensitivity_rejects_old_attempt_and_accepts_current_attempt() -> TestResult {
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let base_config = default_config("/tmp/unused-upstream.git", PARENT_OID_PLACEHOLDER, true)?;
    let zero = derive_branch(
        "/tmp/unused-upstream.git",
        PARENT_OID_PLACEHOLDER,
        0,
        "repository",
        "repository",
    )?;
    let one = derive_branch(
        "/tmp/unused-upstream.git",
        PARENT_OID_PLACEHOLDER,
        1,
        "repository",
        "repository",
    )?;
    let two = derive_branch(
        "/tmp/unused-upstream.git",
        PARENT_OID_PLACEHOLDER,
        2,
        "repository",
        "repository",
    )?;
    assert_ne!(zero.expected_refname, one.expected_refname);
    assert_ne!(one.expected_refname, two.expected_refname);
    assert!(one.expected_refname.ends_with("/1/repository"));

    let mut attempt_one = base_config;
    attempt_one.attempt = 1;
    let attempt_one = apply_resolved_metadata(
        &attempt_one,
        "/tmp/unused-upstream.git",
        PARENT_OID_PLACEHOLDER,
    )?;
    let fixture = PushFixture::new(&attempt_one)?;
    assert_eq!(fixture.expected_refname, one.expected_refname);
    assert_eq!(fixture.expected_branch_name, one.expected_branch_name);
    let old_ref = derive_branch(
        &fixture.upstream_path,
        &fixture.base_oid,
        0,
        &fixture.metadata.slug,
        &fixture.metadata.branch_repository_token,
    )?
    .expected_refname;
    assert!(old_ref.ends_with("/0/repository"));

    let old_attempt_payload = format!(
        "{ZERO_OID} {} {old_ref}\n",
        "0123456789abcdef0123456789abcdef01234567"
    );
    let mut old_attempt_frame = format!("{:04x}", old_attempt_payload.len() + 4).into_bytes();
    old_attempt_frame.extend_from_slice(old_attempt_payload.as_bytes());
    let admission = attempt_one.admit_receive_pack(
        std::io::Cursor::new(old_attempt_frame),
        &CapabilitySet::gateway_default(),
        &PktLineLimits::default(),
        &NoopGitAuditHook,
    );
    match admission {
        Err(xfeat_git::GitError::ProtocolViolation(rejection)) => {
            assert_eq!(rejection.kind(), ProtocolViolationKind::UnexpectedRefname);
            assert_eq!(rejection.audit_submitted_refname(), Some(old_ref.as_str()));
        }
        Err(other) => {
            return Err(test_error(format!(
                "old attempt admission expected UnexpectedRefname, got {other:?}"
            )));
        }
        Ok(_) => return Err(test_error("old attempt admission unexpectedly accepted")),
    }

    let old_unsigned = unsigned_commit(
        &fixture.tree,
        Some(&fixture.base_oid),
        trusted,
        trusted,
        "old attempt",
    );
    let old_signed = signed_commit(&old_unsigned, &key)?;
    let (ok, output, _) = fixture.push_raw_to_ref(&old_signed, &old_ref)?;
    if ok {
        return Err(test_error("old attempt push unexpectedly succeeded"));
    }
    if !output.contains("ref mapping mismatch") {
        return Err(test_error(format!(
            "unexpected old attempt rejection: {output}"
        )));
    }
    if fixture.upstream_oid_for_ref(&old_ref)?.is_some() {
        return Err(test_error("old attempt push changed upstream"));
    }
    if fixture.upstream_oid()?.is_some() {
        return Err(test_error("old attempt push changed current branch"));
    }

    let current_unsigned = unsigned_commit(
        &fixture.tree,
        Some(&fixture.base_oid),
        trusted,
        trusted,
        "attempt one",
    );
    let current_signed = signed_commit(&current_unsigned, &key)?;
    let (ok, output, oid) = fixture.push_raw(&current_signed)?;
    if !ok {
        return Err(test_error(format!("current attempt push failed: {output}")));
    }
    if fixture.upstream_oid()?.as_deref() != Some(oid.as_str()) {
        return Err(test_error("current attempt push did not publish"));
    }
    if fixture.upstream_oid_for_ref(&old_ref)?.is_some() {
        return Err(test_error("current attempt push created old attempt ref"));
    }
    Ok(())
}

#[test]
fn gateway_config_fails_closed_on_wrong_token_slug_and_missing_metadata() -> TestResult {
    let config = default_config("/tmp/unused-upstream.git", PARENT_OID_PLACEHOLDER, true)?;
    let mut wrong_slug = config.clone();
    wrong_slug.slug = "..".to_string();
    assert_eq!(
        wrong_slug.validate(),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid slug".to_string()
        ))
    );
    assert_eq!(
        GatewayConfig::from_text(&wrong_slug.to_text()),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid slug".to_string()
        ))
    );

    let mut wrong_token = config.clone();
    wrong_token.branch_repository_token = "wrong-token".to_string();
    assert_eq!(
        wrong_token.validate(),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid branch_repository_token".to_string()
        ))
    );
    assert_eq!(
        GatewayConfig::from_text(&wrong_token.to_text()),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid branch_repository_token".to_string()
        ))
    );

    let mut empty_task = config.clone();
    empty_task.task_id = String::new();
    assert_eq!(
        empty_task.validate(),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid task_id".to_string()
        ))
    );
    assert_eq!(
        GatewayConfig::from_text(&empty_task.to_text()),
        Err(xfeat_git::GitError::InvalidConfig(
            "invalid task_id".to_string()
        ))
    );

    let text = config.to_text();
    for key in ["task_id", "slug", "branch_repository_token", "attempt"] {
        let missing: String = text
            .lines()
            .filter(|line| !line.starts_with(&format!("{key}=")))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(
            GatewayConfig::from_text(&missing),
            Err(xfeat_git::GitError::InvalidConfig(format!(
                "missing config key: {key}"
            ))),
            "{key}"
        );
    }
    Ok(())
}
