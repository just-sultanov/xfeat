#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::thread;

use xfeat_secrets::{
    BotSigningKey, ChangeSetState, CommitIdentity, PeerIdentity, SigningBinding, SigningPolicy,
    SshSigningProxy, TransportPeer, decode_signature_response, encode_signing_request,
    verify_ssh_git_signature,
};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn identity() -> Result<CommitIdentity, TestError> {
    Ok(CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?)
}

fn build_proxy() -> Result<SshSigningProxy, TestError> {
    let trusted = identity()?;
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let policy = SigningPolicy {
        run_id: "run-xf7".to_string(),
        expected_branch: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
        expected_parents: Vec::new(),
        allowed_authors: vec![trusted.clone()],
        allowed_committers: vec![trusted],
        change_set_id: "change_set-xf7".to_string(),
        change_set_state: ChangeSetState::Open,
    };
    let binding = SigningBinding {
        run_id: "run-xf7".to_string(),
        expected_branch: policy.expected_branch.clone(),
        fencing_token: "fence-7".to_string(),
        peer_identity: PeerIdentity::UnixGatewayUid(1000),
        policy,
    };
    Ok(SshSigningProxy::new(binding, key)?)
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

fn start_unix_server(socket_path: &std::path::Path) -> Result<UnixSigningServer, TestError> {
    let listener = UnixListener::bind(socket_path)?;
    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return Err("accept failed".to_string());
        };
        let proxy = match build_proxy() {
            Ok(proxy) => proxy,
            Err(error) => return Err(error.to_string()),
        };
        let peer = TransportPeer {
            identity: PeerIdentity::UnixGatewayUid(1000),
            fencing_token: "fence-7".to_string(),
        };
        proxy
            .handle_stream(&mut stream, &peer)
            .map_err(|error| error.to_string())
    });
    Ok(UnixSigningServer { handle })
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
    run_git(
        &repository,
        &["init", "-q", "-b", "agent/task-xf7/run-xf7/1/repository"],
        &[],
    )?;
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

    let socket_path = temp.path().join("ssh.sock");
    let server = start_unix_server(&socket_path)?;
    let socket_text = socket_path.to_string_lossy().into_owned();
    let target_reference = "refs/heads/agent/task-xf7/run-xf7/1/repository";
    let envs = git_commit_env(&socket_text, stub, target_reference);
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
    Ok(())
}

#[test]
fn forged_identity_and_tag_signing_are_rejected_by_host_proxy() -> TestResult {
    let temp = tempfile::tempdir()?;
    let stub = env!("CARGO_BIN_EXE_xf7-gpg-ssh-stub");

    // Forged author/committer: commit must fail and produce no HEAD.
    let repository = temp.path().join("repository-forged");
    fs::create_dir_all(&repository)?;
    run_git(
        &repository,
        &["init", "-q", "-b", "agent/task-xf7/run-xf7/1/repository"],
        &[],
    )?;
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
    let target_reference = "refs/heads/agent/task-xf7/run-xf7/1/repository";
    let envs = git_commit_env(&socket_text, stub, target_reference);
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
    run_git(
        &tag_repository,
        &["init", "-q", "-b", "agent/task-xf7/run-xf7/1/repository"],
        &[],
    )?;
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
    let envs = git_commit_env(&socket_text, stub, target_reference);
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
        target_reference: "refs/heads/agent/task-xf7/run-xf7/1/repository".to_string(),
        raw_commit: raw_commit.to_vec(),
    });
    let peer = TransportPeer {
        identity: PeerIdentity::UnixGatewayUid(1000),
        fencing_token: "fence-7".to_string(),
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
    verify_ssh_git_signature(&proxy.key().public_key_blob(), raw_commit, &response)?;
    Ok(())
}
