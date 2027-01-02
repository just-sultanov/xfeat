//! Test-only Git fixture metadata, branch resolver and local bare upstream.
//!
//! These helpers are fixture-only: they are not production catalog data and not
//! production wiring. Real `run_queue.attempt` and `workspace_repositories`
//! integration remains `[REQUIRES VERIFICATION]` for XF-34 and #32.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use xfeat_git::branch::{
    BranchMetadataRejection, RepositoryBranchMetadata, ResolvedExpectedBranch,
    branch_repository_token, resolve_repository_branch,
};

const FIXTURE_IDENTITY_NAME: &str = "XFeat Fixture";
const FIXTURE_IDENTITY_EMAIL: &str = "fixture@xfeat.invalid";
const FIXTURE_DATE: &str = "2000-01-01T00:00:00Z";

/// Typed fixture repository metadata used to derive the expected branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureRepositoryMetadata {
    pub task_id: String,
    pub run_id: String,
    /// Zero-based `run_queue.attempt` (`0` on first attempt).
    pub attempt: u32,
    pub repository_id: String,
    pub slug: String,
    pub branch_repository_token: String,
    pub base_oid: String,
    pub upstream_url: String,
}

impl FixtureRepositoryMetadata {
    /// Converts this fixture metadata into canonical branch metadata.
    pub fn to_branch_metadata(&self) -> RepositoryBranchMetadata {
        RepositoryBranchMetadata {
            task_id: self.task_id.clone(),
            run_id: self.run_id.clone(),
            attempt: self.attempt,
            repository_id: self.repository_id.clone(),
            slug: self.slug.clone(),
            branch_repository_token: self.branch_repository_token.clone(),
            base_oid: self.base_oid.clone(),
            upstream_url: self.upstream_url.clone(),
        }
    }

    /// Validates metadata through the canonical branch resolver.
    pub fn validate(&self) -> Result<(), GitFixtureError> {
        BranchResolver::new().resolve(self).map(|_| ())
    }
}

/// Resolver seam delegating to the canonical branch derivation in `xfeat-git`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BranchResolver;

impl BranchResolver {
    /// Creates a fixture branch resolver.
    pub fn new() -> Self {
        Self
    }

    /// Resolves metadata into the expected branch name, refname and base OID.
    pub fn resolve(
        &self,
        metadata: &FixtureRepositoryMetadata,
    ) -> Result<ResolvedExpectedBranch, GitFixtureError> {
        resolve_repository_branch(&metadata.to_branch_metadata())
            .map_err(GitFixtureError::InvalidMetadata)
    }

    /// Resolves metadata with only the derivation attempt overridden.
    pub fn resolve_for_attempt(
        &self,
        metadata: &FixtureRepositoryMetadata,
        attempt: u32,
    ) -> Result<ResolvedExpectedBranch, GitFixtureError> {
        let mut branch_metadata = metadata.to_branch_metadata();
        branch_metadata.attempt = attempt;
        resolve_repository_branch(&branch_metadata).map_err(GitFixtureError::InvalidMetadata)
    }
}

/// Static fixture error that never echoes metadata values or host paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitFixtureError {
    InvalidMetadata(BranchMetadataRejection),
    GitCommandFailed(&'static str),
    Io(&'static str),
}

impl fmt::Display for GitFixtureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata(rejection) => {
                write!(formatter, "invalid fixture metadata: {rejection}")
            }
            Self::GitCommandFailed(detail) => {
                write!(formatter, "fixture git command failed: {detail}")
            }
            Self::Io(detail) => write!(formatter, "fixture io error: {detail}"),
        }
    }
}

impl std::error::Error for GitFixtureError {}

impl From<BranchMetadataRejection> for GitFixtureError {
    fn from(rejection: BranchMetadataRejection) -> Self {
        Self::InvalidMetadata(rejection)
    }
}

/// Local bare upstream repository plus its derived fixture metadata.
#[derive(Debug)]
pub struct GitFixtureRepository {
    _directory: tempfile::TempDir,
    upstream_path: PathBuf,
    metadata: FixtureRepositoryMetadata,
}

impl GitFixtureRepository {
    /// Creates a local bare `upstream.git` with a base commit on `refs/heads/main`.
    pub fn create(
        task_id: &str,
        run_id: &str,
        attempt: u32,
        repository_id: &str,
        slug: &str,
    ) -> Result<Self, GitFixtureError> {
        let derived_token = branch_repository_token(slug, repository_id);
        let mut metadata = FixtureRepositoryMetadata {
            task_id: task_id.to_string(),
            run_id: run_id.to_string(),
            attempt,
            repository_id: repository_id.to_string(),
            slug: slug.to_string(),
            branch_repository_token: derived_token,
            base_oid: xfeat_git::gateway::ZERO_OID.to_string(),
            upstream_url: "fixture-placeholder".to_string(),
        };
        metadata.validate()?;

        let directory =
            tempfile::TempDir::new().map_err(|_| GitFixtureError::Io("create temp directory"))?;
        let upstream_path = directory.path().join("upstream.git");
        run_fixture_git(
            directory.path(),
            "git init",
            &["init", "--bare", "-q", "upstream.git"],
        )?;
        let tree_oid = run_fixture_git(&upstream_path, "git mktree", &["mktree"])?;
        let tree_oid = tree_oid.trim();
        if tree_oid.is_empty() {
            return Err(GitFixtureError::GitCommandFailed("empty tree OID"));
        }
        let commit_oid = run_fixture_git(
            &upstream_path,
            "git commit-tree",
            &["commit-tree", tree_oid, "-m", "fixture base"],
        )?;
        let commit_oid = commit_oid.trim();
        if commit_oid.is_empty() {
            return Err(GitFixtureError::GitCommandFailed("empty commit OID"));
        }
        run_fixture_git(
            &upstream_path,
            "git update-ref",
            &["update-ref", "refs/heads/main", commit_oid],
        )?;
        let base_oid = run_fixture_git(
            &upstream_path,
            "git rev-parse",
            &["rev-parse", "--verify", "refs/heads/main"],
        )?;
        let base_oid = base_oid.trim().to_string();
        if base_oid == xfeat_git::gateway::ZERO_OID || base_oid.is_empty() {
            return Err(GitFixtureError::GitCommandFailed("zero base commit OID"));
        }
        let upstream_url = upstream_path
            .to_str()
            .ok_or(GitFixtureError::Io("upstream path is not UTF-8"))?
            .to_string();
        metadata.base_oid = base_oid;
        metadata.upstream_url = upstream_url;
        metadata.validate()?;
        Ok(Self {
            _directory: directory,
            upstream_path,
            metadata,
        })
    }

    /// Returns the fixture metadata for this repository.
    pub fn metadata(&self) -> &FixtureRepositoryMetadata {
        &self.metadata
    }

    /// Returns the fixture branch resolver.
    pub fn resolver(&self) -> BranchResolver {
        BranchResolver::new()
    }

    /// Resolves the expected branch from this repository's metadata.
    pub fn resolved(&self) -> Result<ResolvedExpectedBranch, GitFixtureError> {
        self.resolver().resolve(&self.metadata)
    }

    /// Returns the local bare upstream repository path.
    pub fn upstream_path(&self) -> &Path {
        &self.upstream_path
    }

    /// Returns the local upstream path string stored in fixture metadata.
    pub fn upstream_url(&self) -> &str {
        &self.metadata.upstream_url
    }

    /// Returns the real base commit OID on `refs/heads/main`.
    pub fn base_oid(&self) -> &str {
        &self.metadata.base_oid
    }
}

const INHERITED_GIT_ENVIRONMENT: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
];

fn fixture_git_command(directory: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .current_dir(directory)
        .arg("-c")
        .arg(format!("user.name={FIXTURE_IDENTITY_NAME}"))
        .arg("-c")
        .arg(format!("user.email={FIXTURE_IDENTITY_EMAIL}"))
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_DATE", FIXTURE_DATE)
        .env("GIT_COMMITTER_DATE", FIXTURE_DATE)
        .stdin(Stdio::null());
    for (key, _) in std::env::vars_os() {
        let key_text = key.to_string_lossy();
        if INHERITED_GIT_ENVIRONMENT.contains(&key_text.as_ref())
            || key_text.starts_with("GIT_CONFIG_KEY_")
            || key_text.starts_with("GIT_CONFIG_VALUE_")
        {
            command.env_remove(&key);
        }
    }
    command
}

fn run_fixture_git(
    directory: &Path,
    label: &'static str,
    arguments: &[&str],
) -> Result<String, GitFixtureError> {
    let output = fixture_git_command(directory, arguments)
        .output()
        .map_err(|_| GitFixtureError::Io("spawn host git"))?;
    if !output.status.success() {
        return Err(GitFixtureError::GitCommandFailed(label));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| GitFixtureError::GitCommandFailed("non-UTF-8 git output"))
}

#[cfg(test)]
mod tests {
    use super::{BranchResolver, FixtureRepositoryMetadata, GitFixtureError};
    use xfeat_git::branch::{
        BranchMetadataRejection, RepositoryBranchMetadata, branch_repository_token,
        resolve_repository_branch,
    };

    const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
    const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
    const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
    const BASE_OID: &str = "1111111111111111111111111111111111111111";

    fn metadata() -> FixtureRepositoryMetadata {
        FixtureRepositoryMetadata {
            task_id: TASK_ID.to_string(),
            run_id: RUN_ID.to_string(),
            attempt: 0,
            repository_id: REPOSITORY_ID.to_string(),
            slug: "repository".to_string(),
            branch_repository_token: "repository".to_string(),
            base_oid: BASE_OID.to_string(),
            upstream_url: "/tmp/upstream.git".to_string(),
        }
    }

    #[test]
    fn metadata_fields_clone_debug_eq_and_to_branch_metadata_are_lossless() {
        let original = metadata();
        let cloned = original.clone();
        assert_eq!(original, cloned);
        assert!(format!("{original:?}").contains("FixtureRepositoryMetadata"));
        let branch_metadata: RepositoryBranchMetadata = original.to_branch_metadata();
        assert_eq!(branch_metadata.task_id, original.task_id);
        assert_eq!(branch_metadata.run_id, original.run_id);
        assert_eq!(branch_metadata.attempt, original.attempt);
        assert_eq!(branch_metadata.repository_id, original.repository_id);
        assert_eq!(branch_metadata.slug, original.slug);
        assert_eq!(
            branch_metadata.branch_repository_token,
            original.branch_repository_token
        );
        assert_eq!(branch_metadata.base_oid, original.base_oid);
        assert_eq!(branch_metadata.upstream_url, original.upstream_url);
        let other = FixtureRepositoryMetadata {
            attempt: 1,
            ..original.clone()
        };
        assert_ne!(original, other);
    }

    #[test]
    fn metadata_validate_maps_exact_rejections_and_reasons() {
        assert_eq!(metadata().validate(), Ok(()));
        let cases = [
            (
                FixtureRepositoryMetadata {
                    task_id: "task-1".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidTaskId,
                "invalid task_id",
            ),
            (
                FixtureRepositoryMetadata {
                    run_id: "run-1".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidRunId,
                "invalid run_id",
            ),
            (
                FixtureRepositoryMetadata {
                    repository_id: "repository-1".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidRepositoryId,
                "invalid repository_id",
            ),
            (
                FixtureRepositoryMetadata {
                    slug: "..".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidSlug,
                "invalid slug",
            ),
            (
                FixtureRepositoryMetadata {
                    branch_repository_token: "wrong-token".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidBranchRepositoryToken,
                "invalid branch_repository_token",
            ),
            (
                FixtureRepositoryMetadata {
                    base_oid: "not-an-oid".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidBaseOid,
                "invalid base OID",
            ),
            (
                FixtureRepositoryMetadata {
                    upstream_url: " /tmp/upstream.git".to_string(),
                    ..metadata()
                },
                BranchMetadataRejection::InvalidUpstreamUrl,
                "invalid upstream URL",
            ),
        ];
        for (candidate, rejection, reason) in cases {
            let error = match candidate.validate() {
                Err(error) => error,
                Ok(()) => panic!("invalid metadata unexpectedly accepted"),
            };
            assert_eq!(error, GitFixtureError::InvalidMetadata(rejection));
            assert_eq!(rejection.reason(), reason);
            assert!(format!("{error}").contains(reason));
        }
    }

    #[test]
    fn branch_resolver_worked_literal_attempts_and_base_oid() {
        let resolver = BranchResolver::new();
        let resolved = match resolver.resolve(&metadata()) {
            Ok(resolved) => resolved,
            Err(error) => panic!("valid fixture metadata rejected: {error}"),
        };
        assert_eq!(
            resolved.expected_branch_name,
            "agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
        );
        assert_eq!(
            resolved.expected_refname,
            "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
        );
        assert_eq!(resolved.base_oid, BASE_OID);

        let zero = match resolver.resolve_for_attempt(&metadata(), 0) {
            Ok(value) => value,
            Err(error) => panic!("attempt 0 rejected: {error}"),
        };
        let one = match resolver.resolve_for_attempt(&metadata(), 1) {
            Ok(value) => value,
            Err(error) => panic!("attempt 1 rejected: {error}"),
        };
        let two = match resolver.resolve_for_attempt(&metadata(), 2) {
            Ok(value) => value,
            Err(error) => panic!("attempt 2 rejected: {error}"),
        };
        let max = match resolver.resolve_for_attempt(&metadata(), u32::MAX) {
            Ok(value) => value,
            Err(error) => panic!("max attempt rejected: {error}"),
        };
        assert_eq!(zero.expected_refname, resolved.expected_refname);
        assert_ne!(zero.expected_refname, one.expected_refname);
        assert_ne!(one.expected_refname, two.expected_refname);
        assert!(zero.expected_refname.contains("/0/repository"));
        assert!(one.expected_refname.contains("/1/repository"));
        assert!(two.expected_refname.contains("/2/repository"));
        assert!(max.expected_refname.contains("/4294967295/repository"));
    }

    #[test]
    fn resolve_for_attempt_overrides_only_attempt_and_validates_other_fields() {
        let resolver = BranchResolver::new();
        let base = metadata();
        let overridden = match resolver.resolve_for_attempt(&base, 2) {
            Ok(value) => value,
            Err(error) => panic!("override rejected: {error}"),
        };
        let explicit = metadata_with_attempt(&base, 2);
        let expected = match resolver.resolve(&explicit) {
            Ok(value) => value,
            Err(error) => panic!("explicit attempt rejected: {error}"),
        };
        assert_eq!(overridden, expected);
        let invalid = FixtureRepositoryMetadata {
            task_id: "CANARY_TASK".to_string(),
            ..base.clone()
        };
        assert_eq!(
            resolver.resolve_for_attempt(&invalid, 1),
            Err(GitFixtureError::InvalidMetadata(
                BranchMetadataRejection::InvalidTaskId
            ))
        );
        let invalid_token = FixtureRepositoryMetadata {
            slug: "acme/endpoint-protocol".to_string(),
            ..base
        };
        assert_eq!(
            resolver.resolve_for_attempt(&invalid_token, 1),
            Err(GitFixtureError::InvalidMetadata(
                BranchMetadataRejection::InvalidBranchRepositoryToken
            ))
        );
    }

    fn metadata_with_attempt(
        base: &FixtureRepositoryMetadata,
        attempt: u32,
    ) -> FixtureRepositoryMetadata {
        FixtureRepositoryMetadata {
            attempt,
            ..base.clone()
        }
    }

    #[test]
    fn branch_resolver_default_equals_new_and_delegates_to_canonical_resolver() {
        fn default_value<T: Default>() -> T {
            T::default()
        }
        assert_eq!(default_value::<BranchResolver>(), BranchResolver::new());
        let resolver = BranchResolver::new();
        let fixture = metadata();
        let delegated = resolver.resolve(&fixture);
        let canonical = resolve_repository_branch(&fixture.to_branch_metadata());
        match (delegated, canonical) {
            (Ok(left), Ok(right)) => assert_eq!(left, right),
            (Err(left), Err(right)) => {
                assert_eq!(left, GitFixtureError::InvalidMetadata(right));
            }
            (left, right) => panic!("delegation mismatch: {left:?} vs {right:?}"),
        }
        let invalid = FixtureRepositoryMetadata {
            branch_repository_token: branch_repository_token("other", REPOSITORY_ID),
            ..fixture
        };
        assert_eq!(
            resolver.resolve(&invalid),
            Err(GitFixtureError::InvalidMetadata(
                BranchMetadataRejection::InvalidBranchRepositoryToken
            ))
        );
    }

    #[test]
    fn git_fixture_error_display_and_debug_are_static_and_value_free() {
        let errors = [
            GitFixtureError::InvalidMetadata(BranchMetadataRejection::InvalidTaskId),
            GitFixtureError::GitCommandFailed("git init"),
            GitFixtureError::Io("spawn host git"),
        ];
        for error in errors {
            let display = format!("{error}");
            let debug = format!("{error:?}");
            assert!(!display.contains("CANARY"));
            assert!(!display.contains("/tmp/"));
            assert!(!display.is_empty());
            assert!(!debug.is_empty());
        }
        let converted: GitFixtureError = BranchMetadataRejection::InvalidSlug.into();
        assert_eq!(
            converted,
            GitFixtureError::InvalidMetadata(BranchMetadataRejection::InvalidSlug)
        );
    }
}
