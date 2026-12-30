//! Strict branch/refname rules for the `XF-7` host-side Git gateway spike.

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

/// Computes the per-attempt branch without the `refs/heads/` prefix.
pub fn expected_branch(
    task_id: &str,
    run_id: &str,
    attempt: u32,
    branch_repository_token: &str,
) -> Result<String, GitError> {
    if task_id.is_empty() || run_id.is_empty() || branch_repository_token.is_empty() || attempt == 0
    {
        return Err(GitError::InvalidBranchInput);
    }
    let branch = format!("agent/{task_id}/{run_id}/{attempt}/{branch_repository_token}");
    let refname = format!("{REFS_HEADS_PREFIX}{branch}");
    if !is_strict_refname(&refname) {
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
        expected_branch(task_id, run_id, attempt, branch_repository_token)?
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

/// Exact gateway branch check: `refname == "refs/heads/" + expected_branch`.
pub fn matches_expected_refname(refname: &str, expected_branch: &str) -> bool {
    let expected = format!("{REFS_HEADS_PREFIX}{expected_branch}");
    is_strict_refname(&expected) && refname == expected && !is_forbidden_namespace(refname)
}

#[cfg(test)]
mod tests {
    use super::{
        branch_repository_token, expected_branch, expected_refname, is_forbidden_namespace,
        is_strict_refname, matches_expected_refname,
    };

    #[test]
    fn computes_expected_branch_and_validates_refname() -> Result<(), crate::GitError> {
        let token = branch_repository_token("team/app", "12345678-aaaa-bbbb-cccc-ddddeeeeffff");
        assert_eq!(token, "team--app");
        let branch = expected_branch("task-1", "run-1", 2, &token)?;
        assert_eq!(branch, "agent/task-1/run-1/2/team--app");
        let refname = expected_refname("task-1", "run-1", 2, &token)?;
        assert_eq!(refname, "refs/heads/agent/task-1/run-1/2/team--app");
        assert!(is_strict_refname(&refname));
        assert!(matches_expected_refname(&refname, &branch));
        Ok(())
    }

    #[test]
    fn rejects_forbidden_refnames_and_namespaces() -> Result<(), crate::GitError> {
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
        let token = branch_repository_token(&slug, "12345678-aaaa");
        assert_eq!(token.len(), 48 + 1 + 8);
        assert!(token.ends_with("-12345678"));
    }
}
