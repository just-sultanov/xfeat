//! Guest-side sandbox test for the `XF-7` spike.
//!
//! Runs inside Kata Containers and gVisor: exercises real `git` with the
//! `gpg.ssh.program` stub over the host transport, proves tag signing is
//! blocked, and then runs the compiled `cargo test` binaries for the
//! host-side `xfeat-git` library and gateway integration tests.

use std::env;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn run_git(repository: &Path, args: &[&str]) -> Result<std::process::Output, TestError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    Ok(output)
}

fn require_git(repository: &Path, args: &[&str]) -> TestResult {
    let output = run_git(repository, args)?;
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

fn main() {
    if let Err(error) = run() {
        eprintln!("xf7-sandbox-test: {error}");
        std::process::exit(1);
    }
}

fn run() -> TestResult {
    let version = Command::new("git").arg("--version").output()?;
    if !version.status.success() {
        return Err(test_error("git --version failed"));
    }
    let version_text = String::from_utf8_lossy(&version.stdout).trim().to_string();

    let repository = Path::new("/workspace/xf7-sandbox-repository");
    if repository.exists() {
        fs::remove_dir_all(repository)?;
    }
    fs::create_dir_all(repository)?;
    let branch = "agent/task-xf7/run-xf7/1/repository";
    let target_reference = format!("refs/heads/{branch}");
    require_git(repository, &["init", "-q", "-b", branch])?;
    require_git(repository, &["config", "user.name", "XFeat Bot"])?;
    require_git(repository, &["config", "user.email", "bot@xfeat.invalid"])?;
    require_git(repository, &["config", "gpg.format", "ssh"])?;
    require_git(
        repository,
        &["config", "gpg.ssh.program", "/xf7-gpg-ssh-stub"],
    )?;
    require_git(repository, &["config", "user.signingkey", "/botkey.pub"])?;
    require_git(repository, &["config", "commit.gpgsign", "true"])?;
    require_git(repository, &["config", "maintenance.auto", "false"])?;
    fs::write(repository.join("file.txt"), "signed in sandbox\n")?;
    require_git(repository, &["add", "file.txt"])?;
    let commit = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["commit", "-q", "-S", "-m", "sandbox signed commit"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("XFEAT_TARGET_REFERENCE", &target_reference)
        .output()?;
    if !commit.status.success() {
        return Err(test_error(format!(
            "sandbox git commit -S failed: stdout={} stderr={}",
            String::from_utf8_lossy(&commit.stdout),
            String::from_utf8_lossy(&commit.stderr)
        )));
    }
    let oid_output = run_git(repository, &["rev-parse", "HEAD"])?;
    if !oid_output.status.success() {
        return Err(test_error("rev-parse HEAD failed"));
    }
    let oid = String::from_utf8_lossy(&oid_output.stdout)
        .trim()
        .to_string();
    let raw_output = run_git(repository, &["cat-file", "commit", "HEAD"])?;
    let raw_text = String::from_utf8_lossy(&raw_output.stdout);
    if !raw_text.contains("gpgsig -----BEGIN SSH SIGNATURE-----") {
        return Err(test_error("sandbox signed commit has no gpgsig"));
    }
    println!("xf7: sandbox git_version={version_text} signed_commit={oid} gpgsig=true");

    let tag = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["tag", "-s", "v7", "-m", "tag attempt"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("XFEAT_TARGET_REFERENCE", &target_reference)
        .stdin(Stdio::null())
        .output()?;
    let tag_lookup = run_git(repository, &["rev-parse", "--verify", "refs/tags/v7"]);
    let tag_object = if tag_lookup
        .as_ref()
        .is_ok_and(|output| output.status.success())
    {
        let raw = run_git(repository, &["cat-file", "-p", "refs/tags/v7"])?;
        String::from_utf8_lossy(&raw.stdout).into_owned()
    } else {
        String::new()
    };
    if tag_object.contains("-----BEGIN SSH SIGNATURE-----") {
        return Err(test_error("sandbox signed tag carries an SSHSIG signature"));
    }
    let tag_exit = tag.status.code().unwrap_or(-1);
    println!("xf7: sandbox tag_signing_blocked=true signed_tag=false tag_exit={tag_exit}");

    for binary in ["/xf7-xfeat-git-lib-tests", "/xf7-xfeat-git-gateway-tests"] {
        if !Path::new(binary).is_file() {
            return Err(test_error(format!("missing compiled test binary {binary}")));
        }
        let status = Command::new(binary)
            .args(["--test-threads=1", "--nocapture"])
            .env("XFEAT_XF7_GATEWAY_HOOK", "/xf7-git-gateway-hook")
            .env(
                "PATH",
                env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string()),
            )
            .status()?;
        if !status.success() {
            return Err(test_error(format!(
                "compiled cargo test binary {binary} failed with {status}"
            )));
        }
    }
    println!("xf7: sandbox cargo_tests_passed=true");
    Ok(())
}
