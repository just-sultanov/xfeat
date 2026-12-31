#![cfg(unix)]

use std::env::current_exe;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use xfeat_git::gateway::{GatewayConfig, ZERO_OID, run_pre_receive_hook_for_peer};
use xfeat_secrets::{BotSigningKey, ChangeSetState, CommitIdentity, PeerIdentity, TransportPeer};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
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
    if let Some(input) = child.stdin.as_mut() {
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
    let trusted_identity = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
    let branch = "agent/task-xf7/run-xf7/1/repository";
    let expected_reference = format!("refs/heads/{branch}");
    let config = GatewayConfig {
        organization_id: "organization-xf7".to_string(),
        repository_id: "repository-xf7".to_string(),
        run_id: "run-xf7".to_string(),
        expected_refname: expected_reference.clone(),
        base_oid: base_oid.clone(),
        expected_upstream_oid: ZERO_OID.to_string(),
        upstream_path: upstream_bare.to_string_lossy().into_owned(),
        allowed_authors: vec![trusted_identity.clone()],
        allowed_committers: vec![trusted_identity],
        bot_public_key_blob: key.public_key_blob(),
        require_signed_commits: true,
        change_set_id: "change_set-xf7".to_string(),
        change_set_state: ChangeSetState::Open,
        fencing_token: "fence-7".to_string(),
        peer_identity: PeerIdentity::VsockGuestCid(42),
    };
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
    run_git(&guest, &["checkout", "-q", "-b", branch, &base_oid])?;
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
        fencing_token: "fence-6".to_string(),
    };
    let line = format!("{ZERO_OID} {new_oid} {expected_reference}");
    let stale_result =
        run_pre_receive_hook_for_peer(&gateway_bare, &config, &stale_peer, &[line], &[]);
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
