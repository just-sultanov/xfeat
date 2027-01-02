//! Strict branch/refname rules for the `XF-7` host-side Git gateway spike.

use std::fmt;

use uuid::Uuid;

use crate::GitError;

/// Max length of a full refname accepted by the strict gateway policy.
pub const MAX_REFNAME_BYTES: usize = 255;
/// Prefix for branch refnames managed by the gateway.
pub(crate) const REFS_HEADS_PREFIX: &str = "refs/heads/";
/// Forbidden namespace prefixes (matches `refs/stash` and anything under it).
const FORBIDDEN_NAMESPACE_PREFIXES: &[&str] = &[
    "refs/tags/",
    "refs/notes/",
    "refs/pull/",
    "refs/merge-requests/",
    "refs/remotes/",
    "refs/stash",
];
/// Forbidden namespaces rejected only as exact refnames.
const FORBIDDEN_NAMESPACE_EXACT: &[&str] = &["refs/tags", "refs/notes"];
/// Max length of a branch repository token before suffix truncation.
pub const BRANCH_TOKEN_MAX_LENGTH: usize = 48;
/// Suffix length derived from `repository_id` when truncating a branch token.
pub const BRANCH_TOKEN_SUFFIX_LENGTH: usize = 8;

/// Computes the branch repository token from a repository slug and UUIDv7 ID.
pub fn branch_repository_token(slug: &str, repository_id: &str) -> String {
    let slug_token = slug.replace('/', "--");
    if slug_token.len() > BRANCH_TOKEN_MAX_LENGTH {
        let suffix: String = repository_id
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .take(BRANCH_TOKEN_SUFFIX_LENGTH)
            .collect();
        let mut truncated: String = slug_token.chars().take(BRANCH_TOKEN_MAX_LENGTH).collect();
        truncated.push('-');
        truncated.push_str(&suffix);
        truncated
    } else {
        slug_token
    }
}

/// Returns true when `value` is a canonical lowercase UUIDv7 string.
pub fn is_canonical_uuid_v7(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !matches!(*byte, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    if bytes[14] != b'7' || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b') {
        return false;
    }
    Uuid::parse_str(value)
        .is_ok_and(|uuid| uuid.to_string() == value && uuid.get_version_num() == 7)
}

fn is_valid_refname_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.starts_with('.')
        && !component.ends_with('.')
        && !component.ends_with(".lock")
        && !component.contains("..")
        && !component.contains("@{")
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Returns true when `slug` is a valid repository slug grammar for branch derivation.
pub fn is_valid_repository_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 || !slug.is_ascii() {
        return false;
    }
    slug.split('/').all(is_valid_refname_component)
}

/// Returns true when `branch_repository_token` is a single valid refname component.
pub(crate) fn is_valid_branch_repository_token_syntax(branch_repository_token: &str) -> bool {
    !branch_repository_token.contains('/') && is_valid_refname_component(branch_repository_token)
}

/// Returns true when `branch_repository_token` equals the canonical derivation for `slug`/`repository_id`.
pub fn is_canonical_branch_repository_token(
    slug: &str,
    repository_id: &str,
    branch_repository_token: &str,
) -> bool {
    is_valid_repository_slug(slug)
        && is_canonical_uuid_v7(repository_id)
        && is_valid_branch_repository_token_syntax(branch_repository_token)
        && branch_repository_token == crate::branch::branch_repository_token(slug, repository_id)
}

/// Computes the short per-attempt expected branch name without the `refs/heads/` prefix.
pub fn expected_branch_name(
    task_id: &str,
    run_id: &str,
    attempt: u32,
    branch_repository_token: &str,
) -> Result<String, GitError> {
    if !is_canonical_uuid_v7(task_id)
        || !is_canonical_uuid_v7(run_id)
        || !is_valid_branch_repository_token_syntax(branch_repository_token)
    {
        return Err(GitError::InvalidBranchInput);
    }
    let branch = format!("agent/{task_id}/{run_id}/{attempt}/{branch_repository_token}");
    let refname = format!("{REFS_HEADS_PREFIX}{branch}");
    if !is_strict_refname(&refname) || is_forbidden_namespace(&refname) {
        return Err(GitError::InvalidBranchInput);
    }
    Ok(branch)
}

/// Computes the full expected refname `refs/heads/agent/...`.
pub fn expected_refname(
    task_id: &str,
    run_id: &str,
    attempt: u32,
    branch_repository_token: &str,
) -> Result<String, GitError> {
    Ok(format!(
        "{REFS_HEADS_PREFIX}{}",
        expected_branch_name(task_id, run_id, attempt, branch_repository_token)?
    ))
}

/// Strict regex-equivalent refname validation for the gateway.
///
/// Allows only ASCII `[A-Za-z0-9._/-]` in `refs/heads/...`, rejects `..`,
/// `@{`, `//`, `.lock`, leading/trailing dots or slashes, component `@`,
/// tags, notes, and control/shell metacharacters.
pub fn is_strict_refname(refname: &str) -> bool {
    if refname.is_empty()
        || refname.len() > MAX_REFNAME_BYTES
        || !refname.starts_with(REFS_HEADS_PREFIX)
    {
        return false;
    }
    if !refname
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
    {
        return false;
    }
    if refname.contains("..")
        || refname.contains("@{")
        || refname.contains("//")
        || refname.ends_with('/')
        || refname.ends_with('.')
    {
        return false;
    }
    for component in refname[REFS_HEADS_PREFIX.len()..].split('/') {
        if component.is_empty()
            || component == "@"
            || component == "."
            || component == ".."
            || component.starts_with('.')
            || component.ends_with('.')
            || component.ends_with(".lock")
        {
            return false;
        }
    }
    true
}

/// Returns true if the refname uses a forbidden namespace (`refs/tags`, `refs/notes`, etc.).
pub fn is_forbidden_namespace(refname: &str) -> bool {
    FORBIDDEN_NAMESPACE_PREFIXES
        .iter()
        .any(|prefix| refname.starts_with(prefix))
        || FORBIDDEN_NAMESPACE_EXACT.contains(&refname)
}

/// Exact gateway branch check: `refname == "refs/heads/" + expected_branch_name`.
pub fn matches_expected_refname(refname: &str, expected_branch_name: &str) -> bool {
    let expected = format!("{REFS_HEADS_PREFIX}{expected_branch_name}");
    is_strict_refname(&expected) && refname == expected && !is_forbidden_namespace(refname)
}

/// Static reason for a rejected repository branch metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchMetadataRejection {
    InvalidTaskId,
    InvalidRunId,
    InvalidRepositoryId,
    InvalidSlug,
    InvalidBranchRepositoryToken,
    InvalidBaseOid,
    InvalidUpstreamUrl,
}

impl BranchMetadataRejection {
    /// Returns the fixed value-free reason string for this rejection.
    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidTaskId => "invalid task_id",
            Self::InvalidRunId => "invalid run_id",
            Self::InvalidRepositoryId => "invalid repository_id",
            Self::InvalidSlug => "invalid slug",
            Self::InvalidBranchRepositoryToken => "invalid branch_repository_token",
            Self::InvalidBaseOid => "invalid base OID",
            Self::InvalidUpstreamUrl => "invalid upstream URL",
        }
    }
}

impl fmt::Display for BranchMetadataRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for BranchMetadataRejection {}

/// Typed repository metadata used to derive one expected branch reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryBranchMetadata {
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

/// Expected branch reference derived from validated repository branch metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExpectedBranch {
    pub expected_branch_name: String,
    pub expected_refname: String,
    pub base_oid: String,
}

/// Returns true when `value` is a 40-character lowercase hexadecimal Git object ID.
pub(crate) fn is_git_oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_valid_upstream_url(value: &str) -> bool {
    !value.is_empty()
        && !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        && value.trim() == value
}

/// Validates repository metadata and derives the expected branch and refname.
pub fn resolve_repository_branch(
    metadata: &RepositoryBranchMetadata,
) -> Result<ResolvedExpectedBranch, BranchMetadataRejection> {
    if !is_canonical_uuid_v7(&metadata.task_id) {
        return Err(BranchMetadataRejection::InvalidTaskId);
    }
    if !is_canonical_uuid_v7(&metadata.run_id) {
        return Err(BranchMetadataRejection::InvalidRunId);
    }
    if !is_canonical_uuid_v7(&metadata.repository_id) {
        return Err(BranchMetadataRejection::InvalidRepositoryId);
    }
    if !is_valid_repository_slug(&metadata.slug) {
        return Err(BranchMetadataRejection::InvalidSlug);
    }
    if !is_valid_branch_repository_token_syntax(&metadata.branch_repository_token) {
        return Err(BranchMetadataRejection::InvalidBranchRepositoryToken);
    }
    if metadata.branch_repository_token
        != branch_repository_token(&metadata.slug, &metadata.repository_id)
    {
        return Err(BranchMetadataRejection::InvalidBranchRepositoryToken);
    }
    if !is_git_oid(&metadata.base_oid) {
        return Err(BranchMetadataRejection::InvalidBaseOid);
    }
    if !is_valid_upstream_url(&metadata.upstream_url) {
        return Err(BranchMetadataRejection::InvalidUpstreamUrl);
    }
    // Defensive fallback: for metadata passing checks 1-8 this cannot fail,
    // because the maximum derived refname is 159 bytes.
    let expected_branch_name = expected_branch_name(
        &metadata.task_id,
        &metadata.run_id,
        metadata.attempt,
        &metadata.branch_repository_token,
    )
    .map_err(|_| BranchMetadataRejection::InvalidBranchRepositoryToken)?;
    let expected_refname = expected_refname(
        &metadata.task_id,
        &metadata.run_id,
        metadata.attempt,
        &metadata.branch_repository_token,
    )
    .map_err(|_| BranchMetadataRejection::InvalidBranchRepositoryToken)?;
    if !is_strict_refname(&expected_refname) || is_forbidden_namespace(&expected_refname) {
        return Err(BranchMetadataRejection::InvalidBranchRepositoryToken);
    }
    Ok(ResolvedExpectedBranch {
        expected_branch_name,
        expected_refname,
        base_oid: metadata.base_oid.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        BranchMetadataRejection, MAX_REFNAME_BYTES, RepositoryBranchMetadata,
        branch_repository_token, expected_branch_name, expected_refname,
        is_canonical_branch_repository_token, is_canonical_uuid_v7, is_forbidden_namespace,
        is_strict_refname, is_valid_repository_slug, matches_expected_refname,
        resolve_repository_branch,
    };
    use crate::GitError;

    const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
    const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
    const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
    const BASE_OID: &str = "1111111111111111111111111111111111111111";
    const ZERO_OID: &str = "0000000000000000000000000000000000000000";

    fn metadata() -> RepositoryBranchMetadata {
        RepositoryBranchMetadata {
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
    fn computes_expected_branch_and_validates_refname() -> Result<(), GitError> {
        let token = branch_repository_token("team/app", REPOSITORY_ID);
        assert_eq!(token, "team--app");
        let branch = expected_branch_name(TASK_ID, RUN_ID, 2, &token)?;
        assert_eq!(branch, format!("agent/{TASK_ID}/{RUN_ID}/2/team--app"));
        let refname = expected_refname(TASK_ID, RUN_ID, 2, &token)?;
        assert_eq!(
            refname,
            format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/2/team--app")
        );
        assert!(is_strict_refname(&refname));
        assert!(matches_expected_refname(&refname, &branch));
        Ok(())
    }

    #[test]
    fn worked_literals_use_zero_based_attempt_and_distinguish_attempts() -> Result<(), GitError> {
        let branch = expected_branch_name(TASK_ID, RUN_ID, 0, "repository")?;
        assert_eq!(
            branch,
            "agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
        );
        let refname = expected_refname(TASK_ID, RUN_ID, 0, "repository")?;
        assert_eq!(
            refname,
            "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository"
        );
        let attempt_zero = expected_refname(TASK_ID, RUN_ID, 0, "repository")?;
        let attempt_one = expected_refname(TASK_ID, RUN_ID, 1, "repository")?;
        let attempt_two = expected_refname(TASK_ID, RUN_ID, 2, "repository")?;
        assert_ne!(attempt_zero, attempt_one);
        assert_ne!(attempt_one, attempt_two);
        let max_attempt = expected_refname(TASK_ID, RUN_ID, u32::MAX, "repository")?;
        assert!(max_attempt.contains("/4294967295/repository"));
        assert!(is_strict_refname(&max_attempt));
        let mut single_attempt = metadata();
        single_attempt.attempt = 0;
        let resolved_zero =
            resolve_repository_branch(&single_attempt).map_err(|_| GitError::InvalidBranchInput)?;
        assert_eq!(resolved_zero.expected_refname, attempt_zero);
        single_attempt.attempt = 1;
        let resolved_one =
            resolve_repository_branch(&single_attempt).map_err(|_| GitError::InvalidBranchInput)?;
        assert_eq!(resolved_one.expected_refname, attempt_one);
        single_attempt.attempt = 2;
        let resolved_two =
            resolve_repository_branch(&single_attempt).map_err(|_| GitError::InvalidBranchInput)?;
        assert_eq!(resolved_two.expected_refname, attempt_two);
        assert!(matches_expected_refname(&refname, &branch));
        assert!(!matches_expected_refname(&attempt_one, &branch));
        assert!(!matches_expected_refname("refs/heads/main", &branch));
        assert!(!matches_expected_refname("refs/tags/v1", &branch));
        assert!(!matches_expected_refname("refs/notes/commits", &branch));
        let wrong_token = expected_branch_name(TASK_ID, RUN_ID, 0, "other-token")?;
        assert!(!matches_expected_refname(&refname, &wrong_token));
        let wrong_task = expected_branch_name(
            "0190a000-0000-7000-8000-000000000099",
            RUN_ID,
            0,
            "repository",
        )?;
        assert!(!matches_expected_refname(&refname, &wrong_task));
        let wrong_run = expected_branch_name(
            TASK_ID,
            "0190a000-0000-7000-8000-000000000099",
            0,
            "repository",
        )?;
        assert!(!matches_expected_refname(&refname, &wrong_run));
        Ok(())
    }

    #[test]
    fn rejects_forbidden_refnames_and_namespaces() -> Result<(), GitError> {
        for bad in [
            "refs/tags/v1",
            "refs/notes/commits",
            "refs/heads/agent/../escape",
            "refs/heads/agent/@{1}/x",
            "refs/heads/agent/x.lock",
            "refs/heads/agent//x",
            "refs/heads/agent/x ",
            "refs/heads/agent/x~1",
            "refs/heads/agent/x:y",
            "refs/heads/agent/x?query",
            "refs/heads/agent/x*",
            "refs/heads/agent/x[0]",
            "refs/heads/.hidden/x",
            "refs/heads/agent/x.",
        ] {
            assert!(!is_strict_refname(bad), "should reject {bad}");
        }
        assert!(is_forbidden_namespace("refs/tags/v1"));
        assert!(is_forbidden_namespace("refs/notes/commits"));
        assert!(!matches_expected_refname(
            "refs/heads/main",
            "agent/task/run/1/token"
        ));
        Ok(())
    }

    #[test]
    fn truncates_long_branch_token_with_repository_suffix() {
        let slug = "a".repeat(60);
        let token = branch_repository_token(&slug, REPOSITORY_ID);
        assert_eq!(token.len(), 48 + 1 + 8);
        assert!(token.ends_with("-0190a000"));
        assert!(token.len() <= 57);
    }

    #[test]
    fn validates_uuidv7_slug_and_token_grammars() {
        assert!(is_canonical_uuid_v7(TASK_ID));
        for bad in [
            "",
            "task-1",
            "0190a000-0000-7000-8000-0000000000030",
            "0190A000-0000-7000-8000-000000000003",
            "0190a000-0000-4000-8000-000000000003",
            "0190a000-0000-7000-0000-000000000003",
            "0190a000-0000-7000-c000-000000000003",
            "0190a00000000700080000000000000003",
            "0190a000-0000-7000-8000-00000000000g",
        ] {
            assert!(!is_canonical_uuid_v7(bad), "should reject {bad}");
        }
        assert!(is_valid_repository_slug("acme/endpoint-protocol"));
        let max_slug = "a".repeat(255);
        assert!(is_valid_repository_slug(&max_slug));
        assert!(is_valid_repository_slug("a.b_c-d"));
        for bad in [
            "",
            ".",
            "..",
            "a/../b",
            "/leading",
            "trailing/",
            "double//slash",
            ".hidden",
            "trailing.",
            "component.lock",
            "space here",
            "control\u{7f}",
            "non-ascii-é",
            "user@host",
            "bad@{name",
        ] {
            assert!(!is_valid_repository_slug(bad), "should reject slug {bad:?}");
        }
        assert!(!is_valid_repository_slug(&"a".repeat(256)));
        assert_eq!(
            branch_repository_token("acme/endpoint-protocol", REPOSITORY_ID),
            "acme--endpoint-protocol"
        );
        assert!(is_canonical_branch_repository_token(
            "acme/endpoint-protocol",
            REPOSITORY_ID,
            "acme--endpoint-protocol"
        ));
        assert!(!is_canonical_branch_repository_token(
            "acme/endpoint-protocol",
            REPOSITORY_ID,
            "repository"
        ));
        let long_slug = "a".repeat(60);
        let long_token = branch_repository_token(&long_slug, REPOSITORY_ID);
        assert_eq!(long_token.len(), 57);
        assert!(is_canonical_branch_repository_token(
            &long_slug,
            REPOSITORY_ID,
            &long_token
        ));
    }

    #[test]
    fn validates_metadata_reasons_and_precedence() {
        assert_eq!(
            BranchMetadataRejection::InvalidTaskId.reason(),
            "invalid task_id"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidRunId.reason(),
            "invalid run_id"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidRepositoryId.reason(),
            "invalid repository_id"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidSlug.reason(),
            "invalid slug"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidBranchRepositoryToken.reason(),
            "invalid branch_repository_token"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidBaseOid.reason(),
            "invalid base OID"
        );
        assert_eq!(
            BranchMetadataRejection::InvalidUpstreamUrl.reason(),
            "invalid upstream URL"
        );
        let rejection = BranchMetadataRejection::InvalidTaskId;
        assert_eq!(format!("{rejection:?}"), "InvalidTaskId");
        assert_eq!(format!("{rejection}"), "invalid task_id");

        let mut invalid = metadata();
        invalid.task_id = "CANARY_TASK".to_string();
        invalid.run_id = "bad".to_string();
        invalid.repository_id = "bad".to_string();
        invalid.slug = "..".to_string();
        invalid.branch_repository_token = "bad/token".to_string();
        invalid.base_oid = "bad".to_string();
        invalid.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&invalid),
            Err(BranchMetadataRejection::InvalidTaskId)
        );
        let debug = format!("{:?}", resolve_repository_branch(&invalid));
        assert!(!debug.contains("CANARY_TASK"));

        let mut fault = metadata();
        fault.run_id = "bad".to_string();
        fault.repository_id = "bad".to_string();
        fault.slug = "..".to_string();
        fault.branch_repository_token = "bad/token".to_string();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidRunId)
        );

        let mut fault = metadata();
        fault.repository_id = "bad".to_string();
        fault.slug = "..".to_string();
        fault.branch_repository_token = "bad/token".to_string();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidRepositoryId)
        );

        let mut fault = metadata();
        fault.slug = "..".to_string();
        fault.branch_repository_token = "bad/token".to_string();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidSlug)
        );

        let mut fault = metadata();
        fault.branch_repository_token = "bad/token".to_string();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidBranchRepositoryToken)
        );

        let mut fault = metadata();
        fault.branch_repository_token = "wrong-token".to_string();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidBranchRepositoryToken)
        );

        let mut fault = metadata();
        fault.base_oid = "bad".to_string();
        fault.upstream_url = String::new();
        assert_eq!(
            resolve_repository_branch(&fault),
            Err(BranchMetadataRejection::InvalidBaseOid)
        );

        for bad_upstream in [
            String::new(),
            "bad\u{1}path".to_string(),
            "bad\u{7f}path".to_string(),
            " /tmp/upstream.git".to_string(),
            "/tmp/upstream.git ".to_string(),
            "/tmp/upstream.git\n".to_string(),
        ] {
            let mut fault = metadata();
            fault.upstream_url = bad_upstream;
            assert_eq!(
                resolve_repository_branch(&fault),
                Err(BranchMetadataRejection::InvalidUpstreamUrl)
            );
        }
        let mut zero_base = metadata();
        zero_base.base_oid = ZERO_OID.to_string();
        assert!(resolve_repository_branch(&zero_base).is_ok());
        let mut utf8_upstream = metadata();
        utf8_upstream.upstream_url = "https://example.invalid/é/path".to_string();
        assert!(resolve_repository_branch(&utf8_upstream).is_ok());
    }

    #[test]
    fn validates_metadata_field_grammars() {
        let valid = resolve_repository_branch(&metadata());
        assert!(valid.is_ok());
        let resolved = match valid {
            Ok(resolved) => resolved,
            Err(error) => panic!("valid metadata rejected: {error}"),
        };
        assert_eq!(resolved.base_oid, BASE_OID);
        assert_eq!(
            resolved.expected_branch_name,
            expected_branch_name(TASK_ID, RUN_ID, 0, "repository").unwrap_or_default()
        );

        for bad_task in ["", "task-1", "0190A000-0000-7000-8000-000000000003"] {
            let mut candidate = metadata();
            candidate.task_id = bad_task.to_string();
            assert_eq!(
                resolve_repository_branch(&candidate),
                Err(BranchMetadataRejection::InvalidTaskId)
            );
        }
        for bad_run in ["", "run-1", "0190a000-0000-7000-8000-00000000000z"] {
            let mut candidate = metadata();
            candidate.run_id = bad_run.to_string();
            assert_eq!(
                resolve_repository_branch(&candidate),
                Err(BranchMetadataRejection::InvalidRunId)
            );
        }
        for bad_repository in ["", "repository-1", "0190a000-0000-4000-8000-000000000002"] {
            let mut candidate = metadata();
            candidate.repository_id = bad_repository.to_string();
            candidate.branch_repository_token =
                branch_repository_token(&candidate.slug, &candidate.repository_id);
            assert_eq!(
                resolve_repository_branch(&candidate),
                Err(BranchMetadataRejection::InvalidRepositoryId)
            );
        }
        for bad_token in [
            "",
            "bad/token",
            "bad..token",
            "bad.token.lock",
            ".leading",
            "trailing.",
            "bad@token",
            "bad token",
        ] {
            let mut candidate = metadata();
            candidate.branch_repository_token = bad_token.to_string();
            assert_eq!(
                resolve_repository_branch(&candidate),
                Err(BranchMetadataRejection::InvalidBranchRepositoryToken)
            );
        }
        let mut mismatch = metadata();
        mismatch.slug = "acme/endpoint-protocol".to_string();
        assert_eq!(
            resolve_repository_branch(&mismatch),
            Err(BranchMetadataRejection::InvalidBranchRepositoryToken)
        );
        let mut token_changed = metadata();
        token_changed.repository_id = "abcdef00-0000-7000-8000-000000000000".to_string();
        token_changed.slug = "a".repeat(60);
        token_changed.branch_repository_token =
            branch_repository_token(&"a".repeat(60), REPOSITORY_ID);
        assert_eq!(
            resolve_repository_branch(&token_changed),
            Err(BranchMetadataRejection::InvalidBranchRepositoryToken)
        );
        for bad_base in [
            "",
            "111111111111111111111111111111111111111",
            "11111111111111111111111111111111111111111",
            "111111111111111111111111111111111111111g",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ] {
            let mut candidate = metadata();
            candidate.base_oid = bad_base.to_string();
            assert_eq!(
                resolve_repository_branch(&candidate),
                Err(BranchMetadataRejection::InvalidBaseOid)
            );
        }
    }

    #[test]
    fn expected_branch_helpers_reject_invalid_inputs_and_long_refnames() {
        assert_eq!(
            expected_branch_name("task-1", RUN_ID, 0, "repository"),
            Err(GitError::InvalidBranchInput)
        );
        assert_eq!(
            expected_branch_name(TASK_ID, "run-1", 0, "repository"),
            Err(GitError::InvalidBranchInput)
        );
        assert_eq!(
            expected_branch_name(TASK_ID, RUN_ID, 0, "bad/token"),
            Err(GitError::InvalidBranchInput)
        );
        assert_eq!(
            expected_refname(TASK_ID, RUN_ID, 0, "bad/token"),
            Err(GitError::InvalidBranchInput)
        );
        let long_token = "a".repeat(250);
        assert_eq!(
            expected_branch_name(TASK_ID, RUN_ID, 0, &long_token),
            Err(GitError::InvalidBranchInput)
        );
        assert_eq!(MAX_REFNAME_BYTES, 255);
        let max_branch = expected_branch_name(TASK_ID, RUN_ID, u32::MAX, "a".repeat(57).as_str());
        assert!(max_branch.is_ok());
        if let Ok(branch) = max_branch {
            let refname = format!("refs/heads/{branch}");
            assert_eq!(refname.len(), 159);
        }
    }
}
