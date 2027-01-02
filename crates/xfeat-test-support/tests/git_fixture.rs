use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

use xfeat_test_support::git_fixture::{
    BranchResolver, FixtureRepositoryMetadata, GitFixtureError, GitFixtureRepository,
};
use xfeat_test_support::test_error;

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const CHILD_MARKER: &str = "XF196_FIXTURE_CHILD";
const MISSING_GIT_TEST: &str = "missing_host_git_returns_static_error";
const FAILING_GIT_TEST: &str = "failing_host_git_returns_static_error";
const INVALID_INPUT_TEST: &str = "invalid_inputs_fail_closed_before_host_git";
const INHERITED_ENVIRONMENT_TEST: &str = "inherited_git_environment_overrides_are_cleared";

fn host_git(directory: &Path, arguments: &[&str]) -> Result<String, TestError> {
    let mut command = Command::new("git");
    command
        .current_dir(directory)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    for (key, _) in std::env::vars_os() {
        let key_text = key.to_string_lossy();
        if matches!(
            key_text.as_ref(),
            "GIT_DIR"
                | "GIT_WORK_TREE"
                | "GIT_INDEX_FILE"
                | "GIT_OBJECT_DIRECTORY"
                | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                | "GIT_CONFIG_COUNT"
                | "GIT_CONFIG_PARAMETERS"
        ) || key_text.starts_with("GIT_CONFIG_KEY_")
            || key_text.starts_with("GIT_CONFIG_VALUE_")
        {
            command.env_remove(&key);
        }
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "host git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_child_exact(test_name: &str, environment: &[(&str, String)]) -> Result<(), TestError> {
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_MARKER, "1");
    for (key, value) in environment {
        command.env(key, value);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "child test {test_name} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

#[test]
fn create_builds_local_bare_upstream_with_base_commit_on_main() -> TestResult {
    let repository = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository")?;
    let metadata = repository.metadata();
    assert_eq!(metadata.task_id, TASK_ID);
    assert_eq!(metadata.run_id, RUN_ID);
    assert_eq!(metadata.attempt, 0);
    assert_eq!(metadata.repository_id, REPOSITORY_ID);
    assert_eq!(metadata.slug, "repository");
    assert_eq!(metadata.branch_repository_token, "repository");
    assert_eq!(repository.upstream_url(), metadata.upstream_url);
    assert_eq!(repository.base_oid(), metadata.base_oid);
    assert_eq!(
        metadata.upstream_url,
        repository.upstream_path().to_string_lossy()
    );
    assert_eq!(repository.base_oid().len(), 40);
    assert_ne!(repository.base_oid(), xfeat_git_zero_oid());
    assert!(repository.upstream_path().exists());
    assert!(repository.upstream_path().ends_with("upstream.git"));

    let resolved = repository.resolved()?;
    assert_eq!(
        resolved.expected_branch_name,
        "agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
    );
    assert_eq!(
        resolved.expected_refname,
        "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
    );
    assert_eq!(resolved.base_oid, repository.base_oid());
    assert_eq!(repository.resolver(), BranchResolver::new());

    let main_oid = host_git(
        repository.upstream_path(),
        &["rev-parse", "--verify", "refs/heads/main"],
    )?;
    assert_eq!(main_oid.trim(), repository.base_oid());
    let bare = host_git(
        repository.upstream_path(),
        &["rev-parse", "--is-bare-repository"],
    )?;
    assert_eq!(bare.trim(), "true");
    let commit = host_git(
        repository.upstream_path(),
        &["cat-file", "-p", repository.base_oid()],
    )?;
    assert!(commit.contains("author XFeat Fixture <fixture@xfeat.invalid> "));
    assert!(commit.contains("committer XFeat Fixture <fixture@xfeat.invalid> "));
    Ok(())
}

fn xfeat_git_zero_oid() -> &'static str {
    "0000000000000000000000000000000000000000"
}

#[test]
fn create_derives_token_from_slash_slug_and_attempts_are_distinct() -> TestResult {
    let repository =
        GitFixtureRepository::create(TASK_ID, RUN_ID, 1, REPOSITORY_ID, "acme/endpoint-protocol")?;
    assert_eq!(
        repository.metadata().branch_repository_token,
        "acme--endpoint-protocol"
    );
    let resolved = repository.resolved()?;
    assert!(
        resolved
            .expected_branch_name
            .contains("/1/acme--endpoint-protocol")
    );
    let attempt_zero = repository
        .resolver()
        .resolve_for_attempt(repository.metadata(), 0)?;
    let attempt_two = repository
        .resolver()
        .resolve_for_attempt(repository.metadata(), 2)?;
    assert_ne!(attempt_zero.expected_refname, resolved.expected_refname);
    assert_ne!(resolved.expected_refname, attempt_two.expected_refname);
    Ok(())
}

#[test]
fn repeated_creates_are_independent_and_drop_cleans_up() -> TestResult {
    let first = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository")?;
    let second = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository")?;
    let first_path = first.upstream_path().to_path_buf();
    let second_path = second.upstream_path().to_path_buf();
    assert_ne!(first_path, second_path);
    assert!(first_path.exists());
    assert!(second_path.exists());
    drop(first);
    assert!(!first_path.exists());
    assert!(second_path.exists());
    let main_oid = host_git(&second_path, &["rev-parse", "--verify", "refs/heads/main"])?;
    assert_eq!(main_oid.trim(), second.base_oid());
    drop(second);
    assert!(!second_path.exists());
    Ok(())
}

#[test]
fn invalid_inputs_fail_closed_with_exact_metadata_errors() -> TestResult {
    let cases = [
        (
            "task-1",
            RUN_ID,
            REPOSITORY_ID,
            "repository",
            xfeat_git::branch::BranchMetadataRejection::InvalidTaskId,
        ),
        (
            TASK_ID,
            "run-1",
            REPOSITORY_ID,
            "repository",
            xfeat_git::branch::BranchMetadataRejection::InvalidRunId,
        ),
        (
            TASK_ID,
            RUN_ID,
            "repository-1",
            "repository",
            xfeat_git::branch::BranchMetadataRejection::InvalidRepositoryId,
        ),
        (
            TASK_ID,
            RUN_ID,
            REPOSITORY_ID,
            "..",
            xfeat_git::branch::BranchMetadataRejection::InvalidSlug,
        ),
    ];
    for (task_id, run_id, repository_id, slug, rejection) in cases {
        assert_eq!(
            GitFixtureRepository::create(task_id, run_id, 0, repository_id, slug).err(),
            Some(GitFixtureError::InvalidMetadata(rejection))
        );
    }
    Ok(())
}

#[test]
fn missing_host_git_returns_static_error() -> TestResult {
    if std::env::var_os(CHILD_MARKER).is_some() {
        let result = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository");
        let error = match result {
            Err(error) => error,
            Ok(_) => return Err(test_error("missing git unexpectedly succeeded")),
        };
        assert!(matches!(
            error,
            GitFixtureError::Io(_) | GitFixtureError::GitCommandFailed(_)
        ));
        let display = format!("{error}");
        assert!(!display.contains("/"));
        return Ok(());
    }
    let empty_path = tempfile::tempdir()?;
    let path_value = empty_path.path().to_string_lossy().into_owned();
    run_child_exact(MISSING_GIT_TEST, &[("PATH", path_value)])
}

#[cfg(unix)]
#[test]
fn failing_host_git_returns_static_error() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var_os(CHILD_MARKER).is_some() {
        let result = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository");
        let error = match result {
            Err(error) => error,
            Ok(_) => return Err(test_error("failing git unexpectedly succeeded")),
        };
        assert!(matches!(error, GitFixtureError::GitCommandFailed(_)));
        let display = format!("{error}");
        assert!(!display.contains("/"));
        return Ok(());
    }
    let fake_bin = tempfile::tempdir()?;
    let script = fake_bin.path().join("git");
    fs::write(&script, "#!/bin/sh\nexit 1\n")?;
    let mut permissions = fs::metadata(&script)?.permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&script, permissions)?;
    let path_value = fake_bin.path().to_string_lossy().into_owned();
    run_child_exact(FAILING_GIT_TEST, &[("PATH", path_value)])
}

#[test]
fn invalid_inputs_fail_closed_before_host_git() -> TestResult {
    if std::env::var_os(CHILD_MARKER).is_some() {
        let result = GitFixtureRepository::create("task-1", RUN_ID, 0, REPOSITORY_ID, "repository");
        assert_eq!(
            result.err(),
            Some(GitFixtureError::InvalidMetadata(
                xfeat_git::branch::BranchMetadataRejection::InvalidTaskId
            ))
        );
        return Ok(());
    }
    let empty_path = tempfile::tempdir()?;
    let path_value = empty_path.path().to_string_lossy().into_owned();
    run_child_exact(INVALID_INPUT_TEST, &[("PATH", path_value)])
}

#[test]
fn inherited_git_environment_overrides_are_cleared() -> TestResult {
    if std::env::var_os(CHILD_MARKER).is_some() {
        let repository =
            GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository")?;
        assert_eq!(repository.base_oid().len(), 40);
        let commit = host_git(
            repository.upstream_path(),
            &["cat-file", "-p", repository.base_oid()],
        )?;
        assert!(commit.contains("author XFeat Fixture <fixture@xfeat.invalid> "));
        assert!(commit.contains("committer XFeat Fixture <fixture@xfeat.invalid> "));
        return Ok(());
    }
    let bogus = tempfile::tempdir()?;
    let bogus_path = bogus
        .path()
        .join("not-a-repository.git")
        .to_string_lossy()
        .into_owned();
    run_child_exact(
        INHERITED_ENVIRONMENT_TEST,
        &[
            ("GIT_DIR", bogus_path.clone()),
            ("GIT_WORK_TREE", bogus_path.clone()),
            ("GIT_INDEX_FILE", bogus_path.clone()),
            ("GIT_OBJECT_DIRECTORY", bogus_path.clone()),
            ("GIT_ALTERNATE_OBJECT_DIRECTORIES", bogus_path.clone()),
            ("GIT_CONFIG_COUNT", "1".to_string()),
            ("GIT_CONFIG_KEY_0", "core.bare".to_string()),
            ("GIT_CONFIG_VALUE_0", "true".to_string()),
            ("GIT_CONFIG_PARAMETERS", "'core.bare=true'".to_string()),
            ("GIT_AUTHOR_NAME", "Inherited Author".to_string()),
            ("GIT_AUTHOR_EMAIL", "inherited@example.invalid".to_string()),
            ("GIT_COMMITTER_NAME", "Inherited Committer".to_string()),
            (
                "GIT_COMMITTER_EMAIL",
                "inherited@example.invalid".to_string(),
            ),
        ],
    )
}

#[test]
fn metadata_to_branch_metadata_round_trips_for_created_repository() -> TestResult {
    let repository = GitFixtureRepository::create(TASK_ID, RUN_ID, 0, REPOSITORY_ID, "repository")?;
    let metadata: &FixtureRepositoryMetadata = repository.metadata();
    let branch_metadata = metadata.to_branch_metadata();
    assert_eq!(branch_metadata.base_oid, repository.base_oid());
    assert_eq!(branch_metadata.upstream_url, repository.upstream_url());
    metadata.validate()?;
    Ok(())
}
