#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::thread;

use chrono::{DateTime, Duration, Utc};
use std::path::Path;
use std::sync::{Arc, Mutex};
use xfeat_secrets::{
    BotKeyRing, BotKeyRotationRequest, GitAuditAction, GitAuditError, GitAuditEvent, GitAuditHook,
    GitAuditReasonCode, InMemoryBotKeyStore, NoopGitAuditHook, SshBotKeyError, SshBotKeyRejection,
    SshBotKeySigningKey, SshBotKeyStatus, SshBotKeyVerificationError, base64_decode, base64_encode,
    parse_git_commit, verify_git_commit_signature,
};
use xfeat_secrets::{
    BotSigningKey, ChangeSetState, CommitIdentity, PeerIdentity, SIGN_ERROR_MAGIC,
    SIGN_RESPONSE_MAGIC, SigningBinding, SigningPolicy, SigningRequest, SshSigningError,
    SshSigningProxy, TransportPeer, decode_signature_response, encode_signing_request,
    verify_ssh_git_signature,
};
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn identity() -> Result<CommitIdentity, TestError> {
    Ok(CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?)
}

fn fixture_metadata(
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
        base_oid: "1111111111111111111111111111111111111111".to_string(),
        upstream_url: "/tmp/upstream.git".to_string(),
    }
}

fn expected_refname_for(
    attempt: u32,
    slug: &str,
    branch_repository_token: &str,
) -> Result<String, TestError> {
    let resolved =
        BranchResolver::new().resolve(&fixture_metadata(attempt, slug, branch_repository_token))?;
    Ok(resolved.expected_refname)
}

fn expected_branch_name_for(
    attempt: u32,
    slug: &str,
    branch_repository_token: &str,
) -> Result<String, TestError> {
    let resolved =
        BranchResolver::new().resolve(&fixture_metadata(attempt, slug, branch_repository_token))?;
    Ok(resolved.expected_branch_name)
}

fn expected_refname() -> Result<String, TestError> {
    expected_refname_for(0, "repository", "repository")
}

fn expected_branch_name() -> Result<String, TestError> {
    expected_branch_name_for(0, "repository", "repository")
}

fn binding_for(
    organization_id: &str,
    attempt: u32,
    slug: &str,
    branch_repository_token: &str,
) -> Result<SigningBinding, TestError> {
    let trusted = identity()?;
    let expected_refname = expected_refname_for(attempt, slug, branch_repository_token)?;
    let policy = SigningPolicy {
        organization_id: organization_id.to_string(),
        repository_id: REPOSITORY_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt,
        expected_refname: expected_refname.clone(),
        expected_parents: Vec::new(),
        trusted_author_identity: trusted.clone(),
        trusted_committer_identity: trusted,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state: ChangeSetState::Open,
    };
    Ok(SigningBinding {
        run_id: RUN_ID.to_string(),
        expected_refname,
        fencing_token: 7,
        peer_identity: PeerIdentity::UnixGatewayUid(1000),
        policy,
    })
}

fn binding(organization_id: &str) -> Result<SigningBinding, TestError> {
    binding_for(organization_id, 0, "repository", "repository")
}

fn build_proxy() -> Result<SshSigningProxy, TestError> {
    assert!(expected_refname()?.contains(TASK_ID));
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    Ok(SshSigningProxy::new(binding(ORGANIZATION_ID)?, key)?
        .with_audit_hook(Arc::new(NoopGitAuditHook)))
}

#[derive(Default)]
struct RecordingHook {
    events: Mutex<Vec<GitAuditEvent>>,
}

impl RecordingHook {
    fn events(&self) -> Result<Vec<GitAuditEvent>, TestError> {
        Ok(self
            .events
            .lock()
            .map_err(|_| test_error("recording hook lock poisoned"))?
            .clone())
    }
}

impl GitAuditHook for RecordingHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        self.events
            .lock()
            .map_err(|_| GitAuditError {
                code: "lock_poisoned".to_string(),
            })?
            .push(event.clone());
        Ok(())
    }
}

#[test]
fn sshsig_is_accepted_by_openssh_verify() -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n\
signed by the host bot key\n";
    let signed = key.sign_git_payload(payload);
    verify_ssh_git_signature(&key.public_key_blob(), payload, &signed.binary)?;

    let payload_path = temp.path().join("payload");
    let signature_path = temp.path().join("payload.sig");
    let allowed_path = temp.path().join("allowed_signers");
    fs::write(&payload_path, payload)?;
    fs::write(&signature_path, &signed.armor)?;
    fs::write(&allowed_path, key.allowed_signers_line())?;

    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_path)
        .args(["-I", "bot@xfeat", "-n", "git", "-s"])
        .arg(&signature_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "ssh-keygen verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

fn run_git(repository: &std::path::Path, args: &[&str], envs: &[(&str, &str)]) -> TestResult {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repository)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git {} failed: stdout={} stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

struct UnixSigningServer {
    handle: thread::JoinHandle<Result<xfeat_secrets::SignedSignature, String>>,
}

fn start_unix_server_with(
    socket_path: &std::path::Path,
    proxy: Arc<SshSigningProxy>,
) -> Result<UnixSigningServer, TestError> {
    let listener = UnixListener::bind(socket_path)?;
    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return Err("accept failed".to_string());
        };
        let peer = TransportPeer {
            identity: PeerIdentity::UnixGatewayUid(1000),
            fencing_token: "7".to_string(),
        };
        proxy
            .handle_stream(&mut stream, &peer)
            .map_err(|error| error.to_string())
    });
    Ok(UnixSigningServer { handle })
}

fn start_unix_server(socket_path: &std::path::Path) -> Result<UnixSigningServer, TestError> {
    let proxy = Arc::new(build_proxy()?);
    start_unix_server_with(socket_path, proxy)
}

fn join_server(server: UnixSigningServer, label: &str) -> TestResult {
    match server.handle.join() {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(test_error(format!("{label}: server rejected: {error}"))),
        Err(_) => Err(test_error(format!("{label}: server thread panicked"))),
    }
}

fn git_commit_env<'a>(
    socket_path: &'a str,
    stub_path: &'a str,
    target_reference: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("GIT_AUTHOR_NAME", "XFeat Bot"),
        ("GIT_AUTHOR_EMAIL", "bot@xfeat.invalid"),
        ("GIT_COMMITTER_NAME", "XFeat Bot"),
        ("GIT_COMMITTER_EMAIL", "bot@xfeat.invalid"),
        ("XFEAT_SSH_PROXY_SOCKET", socket_path),
        ("XFEAT_TARGET_REFERENCE", target_reference),
        ("XFEAT_GPG_STUB", stub_path),
    ]
}

#[test]
fn git_commit_uses_gpg_ssh_program_stub_over_host_unix_gateway() -> TestResult {
    let temp = tempfile::tempdir()?;
    let repository = temp.path().join("repository");
    fs::create_dir_all(&repository)?;
    let branch = expected_branch_name()?;
    run_git(&repository, &["init", "-q", "-b", &branch], &[])?;
    run_git(&repository, &["config", "user.name", "XFeat Bot"], &[])?;
    run_git(
        &repository,
        &["config", "user.email", "bot@xfeat.invalid"],
        &[],
    )?;
    run_git(&repository, &["config", "commit.gpgsign", "true"], &[])?;
    run_git(&repository, &["config", "gpg.format", "ssh"], &[])?;
    run_git(&repository, &["config", "maintenance.auto", "false"], &[])?;
    let stub = env!("CARGO_BIN_EXE_xf7-gpg-ssh-stub");
    run_git(&repository, &["config", "gpg.ssh.program", stub], &[])?;
    let fake_key = temp.path().join("botkey.pub");
    fs::write(&fake_key, "ssh-ed25519 AAAA guest-placeholder\n")?;
    run_git(
        &repository,
        &["config", "user.signingkey", fake_key.to_str().unwrap_or("")],
        &[],
    )?;
    fs::write(repository.join("file.txt"), "hello\n")?;
    run_git(&repository, &["add", "file.txt"], &[])?;

    let store = Arc::new(InMemoryBotKeyStore::new());
    let ring_hook: Arc<dyn GitAuditHook> = Arc::new(NoopGitAuditHook);
    let ring = BotKeyRing::new(store, ring_hook);
    let organization_id = uuid::Uuid::parse_str(ORGANIZATION_ID)?;
    let now = ring_test_now()?;
    let record = ring.generate(organization_id, identity()?, now)?;
    let handle = ring.active_signing_key(organization_id)?;
    let proxy_hook = Arc::new(RecordingHook::default());
    let proxy = SshSigningProxy::from_ring_handle(binding(ORGANIZATION_ID)?, handle)?
        .with_audit_hook(proxy_hook.clone());
    let socket_path = temp.path().join("ssh.sock");
    let server = start_unix_server_with(&socket_path, Arc::new(proxy))?;
    let socket_text = socket_path.to_string_lossy().into_owned();
    let target_reference = expected_refname()?;
    let envs = git_commit_env(&socket_text, stub, &target_reference);
    let output = Command::new("git")
        .arg("-C")
        .arg(&repository)
        .args(["commit", "-q", "-S", "-m", "signed commit"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .envs(envs.iter().copied())
        .output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git commit -S failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    join_server(server, "commit")?;

    let raw = Command::new("git")
        .arg("-C")
        .arg(&repository)
        .args(["cat-file", "commit", "HEAD"])
        .output()?;
    let raw_text = String::from_utf8_lossy(&raw.stdout);
    if !raw_text.contains("gpgsig -----BEGIN SSH SIGNATURE-----") {
        return Err(test_error("signed commit does not contain gpgsig armor"));
    }
    let commit = parse_git_commit(&raw.stdout)?;
    let unsigned_payload = commit.unsigned_payload.clone();
    if commit.signatures.len() != 1 || !commit.has_existing_signature() {
        return Err(test_error("signed commit did not parse one signature"));
    }
    let verification_set = ring.verification_key_set(organization_id, now)?;
    let verified = verify_git_commit_signature(&commit, &verification_set)?;
    if verified.key_id != record.key_id {
        return Err(test_error("verified record key_id differs"));
    }
    if raw_text.contains(&record.key_id.to_string()) {
        return Err(test_error("git commit wire content contains key_id"));
    }
    if unsigned_payload.is_empty() {
        return Err(test_error("canonical unsigned payload is empty"));
    }
    let events = proxy_hook.events()?;
    if events.len() != 1
        || events[0].action != GitAuditAction::SshSigningSign
        || events[0].metadata.key_id.as_deref() != Some(record.key_id.to_string().as_str())
    {
        return Err(test_error("ring signing audit event metadata mismatch"));
    }
    events[0].validate()?;
    Ok(())
}

#[test]
fn host_proxy_stream_rejects_gpgsig_value_and_writes_secret_free_error_frame() -> TestResult {
    let hook = Arc::new(RecordingHook::default());
    let proxy = SshSigningProxy::new(
        binding(ORGANIZATION_ID)?,
        BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
    )?
    .with_audit_hook(hook.clone());
    let canary_body = "CANARY_BODY_91c2";
    let raw = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ngpgsig <value>\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n{canary_body}"
    )
    .into_bytes();
    let request = encode_signing_request(&xfeat_secrets::SigningRequest {
        target_reference: expected_refname()?,
        raw_commit: raw,
    });
    let peer = TransportPeer {
        identity: PeerIdentity::UnixGatewayUid(1000),
        fencing_token: "7".to_string(),
    };
    let mut input = std::io::Cursor::new(request);
    let mut output = Vec::new();
    struct Duplex<'a> {
        input: &'a mut std::io::Cursor<Vec<u8>>,
        output: &'a mut Vec<u8>,
    }
    impl std::io::Read for Duplex<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(self.input, buffer)
        }
    }
    impl std::io::Write for Duplex<'_> {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(self.output, buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut duplex = Duplex {
        input: &mut input,
        output: &mut output,
    };
    let error = proxy
        .handle_stream(&mut duplex, &peer)
        .err()
        .ok_or_else(|| test_error("gpgsig value commit unexpectedly signed"))?;
    if error.to_string() != "commit already carries a signature" {
        return Err(test_error(format!("unexpected refusal: {error}")));
    }
    if !output.starts_with(SIGN_ERROR_MAGIC) {
        return Err(test_error("missing error frame magic"));
    }
    if output
        .windows(SIGN_RESPONSE_MAGIC.len())
        .any(|window| window == SIGN_RESPONSE_MAGIC)
    {
        return Err(test_error("error frame contains success magic"));
    }
    let frame_text = String::from_utf8_lossy(&output);
    if frame_text.contains(canary_body) {
        return Err(test_error("error frame leaked commit body"));
    }
    let events = hook.events()?;
    if events.len() != 1 || events[0].action != GitAuditAction::SshSigningRefuse {
        return Err(test_error("missing signing refusal audit event"));
    }
    events[0].validate()?;
    if events[0].metadata.reason_code != Some(GitAuditReasonCode::CommitAlreadySigned) {
        return Err(test_error("unexpected refusal reason code"));
    }
    Ok(())
}

#[test]
fn forged_identity_and_tag_signing_are_rejected_by_host_proxy() -> TestResult {
    let temp = tempfile::tempdir()?;
    let stub = env!("CARGO_BIN_EXE_xf7-gpg-ssh-stub");

    // Forged author/committer: commit must fail and produce no HEAD.
    let repository = temp.path().join("repository-forged");
    fs::create_dir_all(&repository)?;
    let branch = expected_branch_name()?;
    run_git(&repository, &["init", "-q", "-b", &branch], &[])?;
    run_git(&repository, &["config", "user.name", "XFeat Bot"], &[])?;
    run_git(
        &repository,
        &["config", "user.email", "bot@xfeat.invalid"],
        &[],
    )?;
    run_git(&repository, &["config", "gpg.format", "ssh"], &[])?;
    run_git(&repository, &["config", "maintenance.auto", "false"], &[])?;
    run_git(&repository, &["config", "gpg.ssh.program", stub], &[])?;
    run_git(&repository, &["config", "commit.gpgsign", "true"], &[])?;
    let fake_key = temp.path().join("botkey.pub");
    fs::write(&fake_key, "ssh-ed25519 AAAA guest-placeholder\n")?;
    run_git(
        &repository,
        &["config", "user.signingkey", fake_key.to_str().unwrap_or("")],
        &[],
    )?;
    fs::write(repository.join("file.txt"), "hello\n")?;
    run_git(&repository, &["add", "file.txt"], &[])?;

    let socket_path = temp.path().join("ssh-forged.sock");
    let server = start_unix_server(&socket_path)?;
    let socket_text = socket_path.to_string_lossy().into_owned();
    let target_reference = expected_refname()?;
    let envs = git_commit_env(&socket_text, stub, &target_reference);
    let output = Command::new("git")
        .arg("-C")
        .arg(&repository)
        .args(["commit", "-q", "-S", "-m", "forged"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .envs(envs.iter().copied())
        .env("GIT_AUTHOR_NAME", "Eve")
        .env("GIT_AUTHOR_EMAIL", "eve@evil.invalid")
        .env("GIT_COMMITTER_NAME", "Eve")
        .env("GIT_COMMITTER_EMAIL", "eve@evil.invalid")
        .output()?;
    if output.status.success() {
        return Err(test_error("forged identity commit unexpectedly succeeded"));
    }
    let server_result = server.handle.join();
    if !matches!(server_result, Ok(Err(_))) {
        return Err(test_error(format!(
            "forged commit should be rejected by host proxy; git stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let head = Command::new("git")
        .arg("-C")
        .arg(&repository)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()?;
    if head.status.success() {
        return Err(test_error("forged commit left a HEAD behind"));
    }

    // Tag signing: same stub namespace, but object is not a commit.
    let tag_repository = temp.path().join("repository-tag");
    fs::create_dir_all(&tag_repository)?;
    run_git(&tag_repository, &["init", "-q", "-b", &branch], &[])?;
    run_git(&tag_repository, &["config", "user.name", "XFeat Bot"], &[])?;
    run_git(
        &tag_repository,
        &["config", "user.email", "bot@xfeat.invalid"],
        &[],
    )?;
    run_git(&tag_repository, &["config", "gpg.format", "ssh"], &[])?;
    run_git(
        &tag_repository,
        &["config", "maintenance.auto", "false"],
        &[],
    )?;
    run_git(&tag_repository, &["config", "gpg.ssh.program", stub], &[])?;
    run_git(
        &tag_repository,
        &["config", "user.signingkey", fake_key.to_str().unwrap_or("")],
        &[],
    )?;
    fs::write(tag_repository.join("file.txt"), "hello\n")?;
    run_git(&tag_repository, &["add", "file.txt"], &[])?;
    run_git(
        &tag_repository,
        &["commit", "-q", "-m", "unsigned base"],
        &[],
    )?;
    let socket_path = temp.path().join("ssh-tag.sock");
    let server = start_unix_server(&socket_path)?;
    let socket_text = socket_path.to_string_lossy().into_owned();
    let envs = git_commit_env(&socket_text, stub, &target_reference);
    let output = Command::new("git")
        .arg("-C")
        .arg(&tag_repository)
        .args(["tag", "-s", "v1", "-m", "tag"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .envs(envs.iter().copied())
        .output()?;
    let server_result = server.handle.join();
    if !matches!(server_result, Ok(Err(_))) {
        return Err(test_error(format!(
            "signed tag should be rejected by host proxy; git stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    if !String::from_utf8_lossy(&output.stderr).contains("only Git commit objects can be signed") {
        return Err(test_error(format!(
            "signed tag rejection did not come from commit-only policy: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    // Git 2.34 may leave an unsigned tag behind after the signing program fails;
    // the security property is that no signed tag object was produced.
    let tag_object = Command::new("git")
        .arg("-C")
        .arg(&tag_repository)
        .args(["cat-file", "-p", "refs/tags/v1"])
        .output()?;
    if tag_object.status.success()
        && String::from_utf8_lossy(&tag_object.stdout).contains("-----BEGIN SSH SIGNATURE-----")
    {
        return Err(test_error(
            "signed tag unexpectedly carries an SSH signature",
        ));
    }
    Ok(())
}

#[test]
fn guest_request_frame_round_trips_through_proxy_handle_stream() -> TestResult {
    let proxy = build_proxy()?;
    let raw_commit = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n\
message\n";
    let request = encode_signing_request(&xfeat_secrets::SigningRequest {
        target_reference: expected_refname()?,
        raw_commit: raw_commit.to_vec(),
    });
    let peer = TransportPeer {
        identity: PeerIdentity::UnixGatewayUid(1000),
        fencing_token: "7".to_string(),
    };
    let mut input = std::io::Cursor::new(request);
    let mut output = Vec::new();
    struct Duplex<'a> {
        input: &'a mut std::io::Cursor<Vec<u8>>,
        output: &'a mut Vec<u8>,
    }
    impl std::io::Read for Duplex<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(self.input, buffer)
        }
    }
    impl std::io::Write for Duplex<'_> {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(self.output, buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut duplex = Duplex {
        input: &mut input,
        output: &mut output,
    };
    let signed = proxy.handle_stream(&mut duplex, &peer)?;
    let response = decode_signature_response(&output)?;
    if response != signed.binary {
        return Err(test_error("decoded signature response differs"));
    }
    verify_ssh_git_signature(&proxy.public_key_blob(), raw_commit, &response)?;
    Ok(())
}

fn ring_test_uuid(value: u128) -> uuid::Uuid {
    uuid::Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0000 | value)
}

fn ring_test_now() -> Result<DateTime<Utc>, TestError> {
    Ok(
        DateTime::parse_from_rfc3339("2027-01-02T03:04:05.123456789Z")
            .map_err(|error| test_error(error.to_string()))?
            .with_timezone(&Utc),
    )
}

fn ring_test_fixture(
    organization_value: u128,
) -> Result<(Arc<BotKeyRing>, CommitIdentity, DateTime<Utc>, uuid::Uuid), TestError> {
    let store = Arc::new(InMemoryBotKeyStore::new());
    let hook: Arc<dyn GitAuditHook> = Arc::new(NoopGitAuditHook);
    let identity = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
    let organization_id = ring_test_uuid(organization_value);
    Ok((
        Arc::new(BotKeyRing::new(store, hook)),
        identity,
        ring_test_now()?,
        organization_id,
    ))
}

fn ssh_keygen_verify_output(
    allowed_signers: &Path,
    signature: &Path,
    identity: &str,
    namespace: &str,
    payload: &[u8],
) -> Result<std::process::Output, TestError> {
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", identity, "-n", namespace, "-s"])
        .arg(signature)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(payload)?;
    }
    Ok(child.wait_with_output()?)
}

fn require_ssh_keygen_ok(
    allowed_signers: &Path,
    signature: &Path,
    identity: &str,
    namespace: &str,
    payload: &[u8],
) -> TestResult {
    let output =
        ssh_keygen_verify_output(allowed_signers, signature, identity, namespace, payload)?;
    if !output.status.success() {
        return Err(test_error(format!(
            "ssh-keygen verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

#[test]
fn ring_allowed_signers_passes_openssh_verify_and_wire_keeps_no_key_id() -> TestResult {
    let temp = tempfile::tempdir()?;
    let (ring, identity, now, organization_id) = ring_test_fixture(1)?;
    let record = ring.generate(organization_id, identity, now)?;
    assert_eq!(record.status, SshBotKeyStatus::Active);
    let handle = ring.active_signing_key(organization_id)?;
    let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nring signing payload\n";
    let signed = handle.sign_git_payload(payload);
    verify_ssh_git_signature(&record.public_key_blob, payload, &signed.binary)?;
    let verification = ring.verification_key_set(organization_id, now)?;
    let verified = verification.verify_ssh_git_signature(payload, &signed.binary)?;
    assert_eq!(verified.key_id, record.key_id);
    assert_eq!(verified.status, SshBotKeyStatus::Active);
    assert_eq!(
        verification
            .verify_ssh_git_signature(payload, &signed.binary)?
            .key_id,
        record.key_id
    );

    let allowed = ring.allowed_signers(organization_id, now)?;
    let expected_prefix = "bot@xfeat.invalid namespaces=\"git\" ssh-ed25519 ";
    let line = allowed
        .strip_prefix(expected_prefix)
        .and_then(|value| value.strip_suffix('\n'))
        .ok_or_else(|| test_error(format!("unexpected allowed_signers line: {allowed:?}")))?;
    assert_eq!(allowed.lines().count(), 1);
    assert_eq!(base64_decode(line)?, record.public_key_blob);
    let key_id_text = record.key_id.to_string();
    assert!(!allowed.contains(&key_id_text));
    assert!(
        !signed
            .binary
            .windows(key_id_text.len())
            .any(|window| window == key_id_text.as_bytes())
    );
    assert!(signed.binary.starts_with(b"SSHSIG"));

    let payload_path = temp.path().join("payload");
    let signature_path = temp.path().join("payload.sig");
    let allowed_path = temp.path().join("allowed_signers");
    fs::write(&payload_path, payload)?;
    fs::write(&signature_path, &signed.armor)?;
    fs::write(&allowed_path, &allowed)?;
    require_ssh_keygen_ok(
        &allowed_path,
        &signature_path,
        "bot@xfeat.invalid",
        "git",
        payload,
    )?;
    let wrong_namespace = ssh_keygen_verify_output(
        &allowed_path,
        &signature_path,
        "bot@xfeat.invalid",
        "ssh",
        payload,
    )?;
    if wrong_namespace.status.success() {
        return Err(test_error("ssh-keygen accepted a non-git namespace"));
    }
    let wrong_identity =
        ssh_keygen_verify_output(&allowed_path, &signature_path, "XFeat Bot", "git", payload)?;
    if wrong_identity.status.success() {
        return Err(test_error(
            "ssh-keygen accepted the identity name as principal",
        ));
    }
    Ok(())
}

#[test]
fn ring_rotation_overlap_openssh_and_fresh_ring_rechecks_retire_revoke_expiry() -> TestResult {
    let temp = tempfile::tempdir()?;
    let (ring, identity, now, organization_id) = ring_test_fixture(1)?;
    let payload_a = b"payload signed by key A";
    let payload_b = b"payload signed by key B";
    let payload_c = b"payload signed by key C";
    let payload_d = b"payload signed by key D";

    let key_a = ring.generate(organization_id, identity.clone(), now)?;
    let handle_a = ring.active_signing_key(organization_id)?;
    let signed_a = handle_a.sign_git_payload(payload_a);

    let rotate_default_at = now + Duration::days(1);
    let outcome_a = ring.rotate(
        BotKeyRotationRequest::new(organization_id, ring_test_uuid(0x100)),
        rotate_default_at,
    )?;
    let deadline_a = outcome_a.previous_verify_until;
    assert_eq!(deadline_a, rotate_default_at + Duration::days(30));
    let key_b = outcome_a.new_active_key.clone();
    let handle_b = ring.active_signing_key(organization_id)?;
    let signed_b = handle_b.sign_git_payload(payload_b);

    let rotate_custom_at = rotate_default_at + Duration::hours(1);
    let outcome_b = ring.rotate(
        BotKeyRotationRequest::new(organization_id, ring_test_uuid(0x101)).with_overlap_days(7),
        rotate_custom_at,
    )?;
    let deadline_b = outcome_b.previous_verify_until;
    assert_eq!(deadline_b, rotate_custom_at + Duration::days(7));
    let key_c = outcome_b.new_active_key.clone();
    let handle_c = ring.active_signing_key(organization_id)?;
    let signed_c = handle_c.sign_git_payload(payload_c);

    let records = ring.records(organization_id)?;
    assert_eq!(records.len(), 3);
    let record_a = records
        .iter()
        .find(|record| record.key_id == key_a.key_id)
        .ok_or("missing key A")?;
    assert_eq!(record_a.status, SshBotKeyStatus::VerifyOnly);
    assert_eq!(record_a.verify_until, Some(deadline_a));
    let record_b = records
        .iter()
        .find(|record| record.key_id == key_b.key_id)
        .ok_or("missing key B")?;
    assert_eq!(record_b.status, SshBotKeyStatus::VerifyOnly);
    assert_eq!(record_b.verify_until, Some(deadline_b));

    let combined_allowed = ring.allowed_signers(organization_id, rotate_custom_at)?;
    assert_eq!(combined_allowed.lines().count(), 3);
    assert!(!combined_allowed.contains(&key_a.key_id.to_string()));
    assert!(!combined_allowed.contains(&key_b.key_id.to_string()));
    assert!(!combined_allowed.contains(&key_c.key_id.to_string()));
    let combined_path = temp.path().join("allowed-all");
    fs::write(&combined_path, &combined_allowed)?;
    let sig_a_path = temp.path().join("a.sig");
    let sig_b_path = temp.path().join("b.sig");
    let sig_c_path = temp.path().join("c.sig");
    fs::write(&sig_a_path, &signed_a.armor)?;
    fs::write(&sig_b_path, &signed_b.armor)?;
    fs::write(&sig_c_path, &signed_c.armor)?;
    require_ssh_keygen_ok(
        &combined_path,
        &sig_a_path,
        "bot@xfeat.invalid",
        "git",
        payload_a,
    )?;
    require_ssh_keygen_ok(
        &combined_path,
        &sig_b_path,
        "bot@xfeat.invalid",
        "git",
        payload_b,
    )?;
    require_ssh_keygen_ok(
        &combined_path,
        &sig_c_path,
        "bot@xfeat.invalid",
        "git",
        payload_c,
    )?;

    let set_at_deadline_b = ring.verification_key_set(organization_id, deadline_b)?;
    assert_eq!(set_at_deadline_b.keys().count(), 3);
    assert_eq!(
        set_at_deadline_b
            .verify_ssh_git_signature(payload_b, &signed_b.binary)?
            .key_id,
        key_b.key_id
    );
    require_ssh_keygen_ok(
        &combined_path,
        &sig_b_path,
        "bot@xfeat.invalid",
        "git",
        payload_b,
    )?;

    let after_deadline_b = deadline_b + Duration::nanoseconds(1);
    let allowed_after_b = ring.allowed_signers(organization_id, after_deadline_b)?;
    assert_eq!(allowed_after_b.lines().count(), 2);
    let allowed_after_b_path = temp.path().join("allowed-after-b");
    fs::write(&allowed_after_b_path, &allowed_after_b)?;
    require_ssh_keygen_ok(
        &allowed_after_b_path,
        &sig_a_path,
        "bot@xfeat.invalid",
        "git",
        payload_a,
    )?;
    require_ssh_keygen_ok(
        &allowed_after_b_path,
        &sig_c_path,
        "bot@xfeat.invalid",
        "git",
        payload_c,
    )?;
    let set_after_b = ring.verification_key_set(organization_id, after_deadline_b)?;
    assert_eq!(
        set_after_b.verify_ssh_git_signature(payload_b, &signed_b.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );
    assert_eq!(
        ring.resolve_verification_key(organization_id, &key_b.public_key_blob, after_deadline_b),
        Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Expired))
    );
    // The earlier generated allowed_signers file is a static artifact and
    // still lists A/B/C; host trust must call the fresh ring methods above.
    assert_eq!(combined_allowed.lines().count(), 3);

    let retire_at = rotate_custom_at + Duration::hours(1);
    let retired = ring.retire(organization_id, key_c.key_id, retire_at)?;
    assert_eq!(retired.status, SshBotKeyStatus::Retired);
    let allowed_after_retire = ring.allowed_signers(organization_id, retire_at)?;
    assert_eq!(allowed_after_retire.lines().count(), 2);
    let allowed_after_retire_path = temp.path().join("allowed-after-retire");
    fs::write(&allowed_after_retire_path, &allowed_after_retire)?;
    let retired_verify = ssh_keygen_verify_output(
        &allowed_after_retire_path,
        &sig_c_path,
        "bot@xfeat.invalid",
        "git",
        payload_c,
    )?;
    if retired_verify.status.success() {
        return Err(test_error("allowed_signers accepted a retired key"));
    }
    assert_eq!(
        ring.verification_key_set(organization_id, retire_at)?
            .verify_ssh_git_signature(payload_c, &signed_c.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );
    assert_eq!(
        ring.resolve_verification_key_by_id(organization_id, key_c.key_id, retire_at),
        Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Retired))
    );

    let key_d = ring.generate(organization_id, identity.clone(), retire_at)?;
    let handle_d = ring.active_signing_key(organization_id)?;
    let signed_d = handle_d.sign_git_payload(payload_d);
    let revoked_d = ring.revoke(organization_id, key_d.key_id, retire_at)?;
    assert_eq!(revoked_d.status, SshBotKeyStatus::Revoked);
    let allowed_after_revoke = ring.allowed_signers(organization_id, retire_at)?;
    assert_eq!(allowed_after_revoke.lines().count(), 2);
    assert_eq!(
        ring.verification_key_set(organization_id, retire_at)?
            .verify_ssh_git_signature(payload_d, &signed_d.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );
    assert_eq!(
        ring.resolve_verification_key_by_id(organization_id, key_d.key_id, retire_at),
        Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Revoked))
    );

    let after_deadline_a = deadline_a + Duration::nanoseconds(1);
    let allowed_empty = ring.allowed_signers(organization_id, after_deadline_a)?;
    assert_eq!(allowed_empty, "");
    let set_empty = ring.verification_key_set(organization_id, after_deadline_a)?;
    assert_eq!(set_empty.keys().count(), 0);
    assert_eq!(
        set_empty.verify_ssh_git_signature(payload_a, &signed_a.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );
    assert_eq!(
        ring.resolve_verification_key(organization_id, &key_a.public_key_blob, after_deadline_a),
        Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Expired))
    );

    let unknown_key = SshBotKeySigningKey::from_seed([9_u8; 32])?;
    let unknown_signed = unknown_key.sign_git_payload(payload_a);
    assert_eq!(
        ring.verification_key_set(organization_id, rotate_custom_at)?
            .verify_ssh_git_signature(payload_a, &unknown_signed.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );

    let (other_ring, other_identity, other_now, other_organization) = ring_test_fixture(2)?;
    let other_record = other_ring.generate(other_organization, other_identity, other_now)?;
    let other_signed = other_ring
        .active_signing_key(other_organization)?
        .sign_git_payload(payload_a);
    let main_set = ring.verification_key_set(organization_id, rotate_custom_at)?;
    assert_eq!(
        main_set.verify_ssh_git_signature(payload_a, &other_signed.binary),
        Err(SshBotKeyVerificationError::KeyNotAllowed)
    );
    assert!(
        !ring
            .allowed_signers(organization_id, rotate_custom_at)?
            .contains(&base64_encode(&other_record.public_key_blob))
    );
    assert_eq!(
        ring.resolve_verification_key(
            organization_id,
            &other_record.public_key_blob,
            rotate_custom_at
        ),
        Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::UnknownKey))
    );
    for record in [&key_a, &key_b, &key_c] {
        let key_id_text = record.key_id.to_string();
        assert!(
            !signed_a
                .binary
                .windows(key_id_text.len())
                .any(|window| window == key_id_text.as_bytes())
        );
    }
    Ok(())
}

#[test]
fn signing_proxy_attempt_sensitivity_rejects_old_attempt_and_wrong_token() -> TestResult {
    let peer = TransportPeer {
        identity: PeerIdentity::UnixGatewayUid(1000),
        fencing_token: "7".to_string(),
    };
    let raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n\
attempt one commit\n"
        .to_vec();
    let valid_ref = expected_refname_for(1, "repository", "repository")?;
    let old_ref = expected_refname_for(0, "repository", "repository")?;
    let wrong_token_ref = valid_ref
        .strip_suffix("/repository")
        .map(|prefix| format!("{prefix}/other-token"))
        .ok_or_else(|| test_error("valid ref is missing token suffix"))?;
    let attempt_two_ref = expected_refname_for(2, "repository", "repository")?;
    assert_ne!(old_ref, valid_ref);
    assert_ne!(valid_ref, attempt_two_ref);
    assert_ne!(valid_ref, wrong_token_ref);
    assert!(valid_ref.ends_with("/1/repository"));

    let hook = Arc::new(RecordingHook::default());
    let proxy = SshSigningProxy::new(
        binding_for(ORGANIZATION_ID, 1, "repository", "repository")?,
        BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
    )?
    .with_audit_hook(hook.clone());

    for target in [
        old_ref,
        wrong_token_ref,
        "refs/heads/main".to_string(),
        "refs/tags/v1".to_string(),
        "refs/notes/commits".to_string(),
    ] {
        let encoded = encode_signing_request(&SigningRequest {
            target_reference: target.clone(),
            raw_commit: raw.clone(),
        });
        let mut input = std::io::Cursor::new(encoded);
        let mut output = Vec::new();
        struct Duplex<'a> {
            input: &'a mut std::io::Cursor<Vec<u8>>,
            output: &'a mut Vec<u8>,
        }
        impl std::io::Read for Duplex<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                std::io::Read::read(self.input, buffer)
            }
        }
        impl std::io::Write for Duplex<'_> {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                std::io::Write::write(self.output, buffer)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut duplex = Duplex {
            input: &mut input,
            output: &mut output,
        };
        assert_eq!(
            proxy.handle_stream(&mut duplex, &peer),
            Err(SshSigningError::TargetReferenceMismatch),
            "{target}"
        );
        assert!(output.starts_with(SIGN_ERROR_MAGIC));
        assert!(
            !output
                .windows(SIGN_RESPONSE_MAGIC.len())
                .any(|window| window == SIGN_RESPONSE_MAGIC),
            "{target}"
        );
    }
    let refusal_events = hook.events()?;
    assert!(
        refusal_events
            .iter()
            .all(|event| event.action != GitAuditAction::SshSigningSign)
    );
    for event in refusal_events {
        event.validate()?;
    }

    let signed = proxy.sign_commit(
        &peer,
        &SigningRequest {
            target_reference: valid_ref.clone(),
            raw_commit: raw.clone(),
        },
    )?;
    verify_ssh_git_signature(&proxy.public_key_blob(), &raw, &signed.binary)?;

    let attempt_zero_proxy = SshSigningProxy::new(
        binding_for(ORGANIZATION_ID, 0, "repository", "repository")?,
        BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?,
    )?
    .with_audit_hook(Arc::new(NoopGitAuditHook));
    attempt_zero_proxy.sign_commit(
        &peer,
        &SigningRequest {
            target_reference: expected_refname_for(0, "repository", "repository")?,
            raw_commit: raw,
        },
    )?;
    Ok(())
}
