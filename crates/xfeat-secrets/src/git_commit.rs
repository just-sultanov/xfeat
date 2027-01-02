//! Canonical SHA-1/UTF-8 Git commit parser, canonicalizer and SSHSIG verifier (`XF-194`).
//!
//! This module is the single commit-header parser shared by the host-side SSH
//! signing proxy and the host-side Git gateway. It parses raw commit objects
//! strictly, preserves the exact unsigned payload for SSHSIG verification,
//! and redacts every commit-content type from `Debug` and error surfaces.

use std::fmt;

use crate::ssh_bot_keys::{SshBotKeyRecord, SshBotKeyVerificationSet};
use crate::ssh_signing::{
    CommitIdentity, SshSigningError, decode_sshsig_armor, verify_ssh_git_signature_with_key_set,
};

/// Upper bound for one raw commit object accepted by the signing proxy.
pub const MAX_COMMIT_OBJECT_BYTES: usize = 1024 * 1024;

/// Length of a SHA-1 Git object ID in lowercase hexadecimal characters.
pub const GIT_COMMIT_SHA1_OID_HEX_LEN: usize = 40;

/// The all-zero Git object ID, allowed only at receive-pack range boundaries.
const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Parsed author/committer timestamp.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommitTimestamp {
    pub seconds: i64,
    pub timezone_offset_minutes: i32,
}

impl fmt::Debug for CommitTimestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CommitTimestamp(<redacted>)")
    }
}

/// Parsed author/committer identity plus timestamp.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitPerson {
    pub identity: CommitIdentity,
    pub timestamp: CommitTimestamp,
}

impl fmt::Debug for CommitPerson {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CommitPerson(<redacted>)")
    }
}

/// A recognized top-level signature header.
#[derive(Clone, PartialEq, Eq)]
pub enum CommitSignatureHeader {
    /// Top-level `gpgsig` header, value and continuation lines unfolded as raw armor lines.
    Gpgsig { armored_lines: Vec<String> },
    /// Any top-level `gpgsig-*` header (for example `gpgsig-sha256`).
    GpgsigVariant { header_name: String },
}

impl CommitSignatureHeader {
    pub fn is_primary_gpgsig(&self) -> bool {
        matches!(self, Self::Gpgsig { .. })
    }

    pub fn header_name(&self) -> &str {
        match self {
            Self::Gpgsig { .. } => "gpgsig",
            Self::GpgsigVariant { header_name } => header_name,
        }
    }
}

impl fmt::Debug for CommitSignatureHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, lines) = match self {
            Self::Gpgsig { armored_lines } => ("gpgsig", armored_lines.len()),
            Self::GpgsigVariant { .. } => ("gpgsig_variant", 0),
        };
        formatter
            .debug_struct("CommitSignatureHeader")
            .field("kind", &kind)
            .field("lines", &lines)
            .finish()
    }
}

/// Any non-typed, non-signature header with its continuation lines.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownCommitHeader {
    pub name: String,
    pub value_lines: Vec<String>,
}

impl fmt::Debug for UnknownCommitHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnknownCommitHeader")
            .field("value_line_count", &self.value_lines.len())
            .finish()
    }
}

/// Canonical parsed Git commit with exact unsigned payload.
#[derive(Clone, PartialEq, Eq)]
pub struct GitCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: CommitPerson,
    pub committer: CommitPerson,
    pub encoding: Option<String>,
    pub unknown_headers: Vec<UnknownCommitHeader>,
    pub signatures: Vec<CommitSignatureHeader>,
    pub body: Vec<u8>,
    pub unsigned_payload: Vec<u8>,
}

impl fmt::Debug for GitCommit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitCommit")
            .field("tree_present", &true)
            .field("parent_count", &self.parents.len())
            .field("signature_count", &self.signatures.len())
            .field("has_unknown_headers", &!self.unknown_headers.is_empty())
            .field("body_bytes", &self.body.len())
            .field("unsigned_payload_bytes", &self.unsigned_payload.len())
            .finish()
    }
}

impl GitCommit {
    pub fn has_existing_signature(&self) -> bool {
        !self.signatures.is_empty()
    }

    pub fn has_multiple_signatures(&self) -> bool {
        self.signatures.len() > 1
    }

    /// Returns the folded armor of the single supported `gpgsig` header, if any.
    pub fn primary_gpgsig_armor(&self) -> Option<String> {
        if self.signatures.len() != 1 {
            return None;
        }
        match &self.signatures[0] {
            CommitSignatureHeader::Gpgsig { armored_lines } => {
                Some(format!("{}\n", armored_lines.join("\n")))
            }
            CommitSignatureHeader::GpgsigVariant { .. } => None,
        }
    }
}

/// Strict, secret-free commit parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitCommitError {
    NonUtf8,
    MissingHeaderSeparator,
    NotCommitObject,
    MissingTree,
    DuplicateTree,
    InvalidTreeOid,
    UnsupportedObjectFormat,
    InvalidParentOid,
    MissingAuthor,
    DuplicateAuthor,
    MalformedIdentity(&'static str),
    InvalidIdentityPolicy(&'static str, &'static str),
    InvalidTimestamp(&'static str),
    InvalidTimezone(&'static str),
    MissingCommitter,
    DuplicateCommitter,
    DuplicateEncoding,
    UnsupportedEncoding,
    MalformedMergetag(&'static str),
    UnexpectedContinuation,
    InvalidHeader(&'static str),
}

impl fmt::Display for GitCommitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonUtf8 => formatter.write_str("commit object is not valid UTF-8"),
            Self::MissingHeaderSeparator => formatter.write_str("missing commit header separator"),
            Self::NotCommitObject => formatter.write_str("object is not a Git commit"),
            Self::MissingTree => formatter.write_str("missing tree header"),
            Self::DuplicateTree => formatter.write_str("duplicate tree header"),
            Self::InvalidTreeOid => formatter.write_str("invalid tree OID"),
            Self::UnsupportedObjectFormat => formatter.write_str("unsupported Git object format"),
            Self::InvalidParentOid => formatter.write_str("invalid parent OID"),
            Self::MissingAuthor => formatter.write_str("missing author header"),
            Self::DuplicateAuthor => formatter.write_str("duplicate author header"),
            Self::MalformedIdentity(role) => write!(formatter, "malformed {role} identity"),
            Self::InvalidIdentityPolicy(_, reason) => {
                write!(formatter, "invalid identity: {reason}")
            }
            Self::InvalidTimestamp(role) => write!(formatter, "invalid {role} timestamp"),
            Self::InvalidTimezone(role) => write!(formatter, "invalid {role} timezone"),
            Self::MissingCommitter => formatter.write_str("missing committer header"),
            Self::DuplicateCommitter => formatter.write_str("duplicate committer header"),
            Self::DuplicateEncoding => formatter.write_str("duplicate encoding header"),
            Self::UnsupportedEncoding => formatter.write_str("unsupported encoding header"),
            Self::MalformedMergetag(reason) => write!(formatter, "malformed mergetag: {reason}"),
            Self::UnexpectedContinuation => formatter.write_str("unexpected continuation line"),
            Self::InvalidHeader(reason) => write!(formatter, "invalid header: {reason}"),
        }
    }
}

impl std::error::Error for GitCommitError {}

/// Signature verification errors over a parsed commit.
#[derive(Clone, PartialEq, Eq)]
pub enum GitCommitSignatureError {
    MissingSignature,
    UnsupportedSignatureHeader,
    InvalidArmor(SshSigningError),
    Verification(crate::ssh_bot_keys::SshBotKeyVerificationError),
}

impl fmt::Display for GitCommitSignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => formatter.write_str("missing commit signature"),
            Self::UnsupportedSignatureHeader => {
                formatter.write_str("unsupported commit signature header")
            }
            Self::InvalidArmor(_) => formatter.write_str("invalid SSHSIG armor"),
            Self::Verification(error) => {
                write!(formatter, "commit signature verification failed: {error}")
            }
        }
    }
}

impl fmt::Debug for GitCommitSignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => formatter.write_str("MissingSignature"),
            Self::UnsupportedSignatureHeader => formatter.write_str("UnsupportedSignatureHeader"),
            Self::InvalidArmor(_) => formatter.write_str("InvalidArmor(<redacted>)"),
            Self::Verification(error) => write!(formatter, "Verification({error})"),
        }
    }
}

impl std::error::Error for GitCommitSignatureError {}

fn is_lowercase_hex_40(value: &str) -> bool {
    value.len() == GIT_COMMIT_SHA1_OID_HEX_LEN
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_lowercase_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn split_header_line(line: &str) -> Result<(&str, Option<&str>), GitCommitError> {
    if line.is_empty() {
        return Err(GitCommitError::InvalidHeader("empty header line"));
    }
    let (name, value) = match line.split_once(' ') {
        Some((name, value)) => (name, Some(value)),
        None => (line, None),
    };
    if name.is_empty() {
        return Err(GitCommitError::InvalidHeader("empty header name"));
    }
    if name.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(GitCommitError::InvalidHeader("invalid header name"));
    }
    Ok((name, value))
}

fn value_lines(value: Option<&str>, continuations: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(value) = value {
        lines.push(value.to_string());
    }
    lines.extend(continuations.iter().cloned());
    lines
}

fn parse_identity(value: &str, role: &'static str) -> Result<CommitPerson, GitCommitError> {
    let Some((name, rest)) = value.split_once(" <") else {
        return Err(GitCommitError::MalformedIdentity(role));
    };
    let Some((email, tail)) = rest.split_once("> ") else {
        return Err(GitCommitError::MalformedIdentity(role));
    };
    let mut tail_parts = tail.split(' ');
    let (Some(timestamp), Some(timezone)) = (tail_parts.next(), tail_parts.next()) else {
        return Err(GitCommitError::MalformedIdentity(role));
    };
    if tail_parts.next().is_some() {
        return Err(GitCommitError::MalformedIdentity(role));
    }
    if timestamp.is_empty() || !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GitCommitError::InvalidTimestamp(role));
    }
    let seconds = timestamp
        .parse::<i64>()
        .map_err(|_| GitCommitError::InvalidTimestamp(role))?;
    let (sign, offset_digits) = if let Some(rest) = timezone.strip_prefix('+') {
        (1_i32, rest)
    } else if let Some(rest) = timezone.strip_prefix('-') {
        (-1_i32, rest)
    } else {
        return Err(GitCommitError::InvalidTimezone(role));
    };
    if offset_digits.len() != 4 || !offset_digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GitCommitError::InvalidTimezone(role));
    }
    let bytes = offset_digits.as_bytes();
    let hours = i32::from(bytes[0] - b'0') * 10 + i32::from(bytes[1] - b'0');
    let minutes = i32::from(bytes[2] - b'0') * 10 + i32::from(bytes[3] - b'0');
    if hours > 23 || minutes > 59 {
        return Err(GitCommitError::InvalidTimezone(role));
    }
    let timezone_offset_minutes = sign * (hours * 60 + minutes);
    let identity = CommitIdentity::new(name, email).map_err(|error| match error {
        SshSigningError::InvalidPolicy(reason) => {
            GitCommitError::InvalidIdentityPolicy(role, reason)
        }
        _ => GitCommitError::InvalidIdentityPolicy(role, "invalid identity"),
    })?;
    Ok(CommitPerson {
        identity,
        timestamp: CommitTimestamp {
            seconds,
            timezone_offset_minutes,
        },
    })
}

fn validate_tree_oid(value: &str) -> Result<(), GitCommitError> {
    if is_lowercase_hex_64(value) {
        return Err(GitCommitError::UnsupportedObjectFormat);
    }
    if !is_lowercase_hex_40(value) || value == ZERO_OID {
        return Err(GitCommitError::InvalidTreeOid);
    }
    Ok(())
}

fn validate_parent_oid(value: &str) -> Result<(), GitCommitError> {
    if is_lowercase_hex_64(value) {
        return Err(GitCommitError::UnsupportedObjectFormat);
    }
    if !is_lowercase_hex_40(value) || value == ZERO_OID {
        return Err(GitCommitError::InvalidParentOid);
    }
    Ok(())
}

/// Parses one raw Git commit object deterministically.
///
/// Precedence: whole-object UTF-8 validation, header/body separator lookup,
/// header-line grammar and typed validation in input order, then required
/// tree/author/committer presence checks.
pub fn parse_git_commit(raw: &[u8]) -> Result<GitCommit, GitCommitError> {
    let text = std::str::from_utf8(raw).map_err(|_| GitCommitError::NonUtf8)?;
    let Some(separator) = text.find("\n\n") else {
        return Err(GitCommitError::MissingHeaderSeparator);
    };
    let header_text = &text[..separator];
    let body = raw[separator + 2..].to_vec();
    if header_text.is_empty() {
        return Err(GitCommitError::NotCommitObject);
    }
    let header_lines: Vec<&str> = header_text.split('\n').collect();
    let mut tree: Option<String> = None;
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let mut encoding = None;
    let mut unknown_headers = Vec::new();
    let mut signatures = Vec::new();
    let mut unsigned_lines: Vec<&str> = Vec::new();
    let mut index = 0_usize;
    let mut header_count = 0_usize;
    while let Some(line) = header_lines.get(index) {
        if line.starts_with(' ') {
            return Err(GitCommitError::UnexpectedContinuation);
        }
        let (name, value) = split_header_line(line)?;
        let mut continuations = Vec::new();
        let mut next_index = index + 1;
        while let Some(continuation) = header_lines.get(next_index) {
            if let Some(stripped) = continuation.strip_prefix(' ') {
                continuations.push(stripped.to_string());
                next_index += 1;
            } else {
                break;
            }
        }
        let is_signature = name == "gpgsig" || name.starts_with("gpgsig-");
        let is_typed = matches!(
            name,
            "tree" | "parent" | "author" | "committer" | "encoding"
        );
        if is_typed && !continuations.is_empty() {
            return Err(GitCommitError::InvalidHeader(
                "unexpected continuation on typed header",
            ));
        }
        if header_count == 0 && matches!(name, "object" | "type" | "tag") {
            return Err(GitCommitError::NotCommitObject);
        }
        if !is_signature {
            for original in header_lines.get(index..next_index).unwrap_or(&[]).iter() {
                unsigned_lines.push(original);
            }
        }
        match name {
            "tree" => {
                if tree.is_some() {
                    return Err(GitCommitError::DuplicateTree);
                }
                if header_count != 0 {
                    return Err(GitCommitError::NotCommitObject);
                }
                let Some(value) = value else {
                    return Err(GitCommitError::InvalidTreeOid);
                };
                validate_tree_oid(value)?;
                tree = Some(value.to_string());
            }
            "parent" => {
                let Some(value) = value else {
                    return Err(GitCommitError::InvalidParentOid);
                };
                validate_parent_oid(value)?;
                parents.push(value.to_string());
            }
            "author" => {
                if author.is_some() {
                    return Err(GitCommitError::DuplicateAuthor);
                }
                let Some(value) = value else {
                    return Err(GitCommitError::MalformedIdentity("author"));
                };
                author = Some(parse_identity(value, "author")?);
            }
            "committer" => {
                if committer.is_some() {
                    return Err(GitCommitError::DuplicateCommitter);
                }
                let Some(value) = value else {
                    return Err(GitCommitError::MalformedIdentity("committer"));
                };
                committer = Some(parse_identity(value, "committer")?);
            }
            "encoding" => {
                if encoding.is_some() {
                    return Err(GitCommitError::DuplicateEncoding);
                }
                let Some(value) = value else {
                    return Err(GitCommitError::UnsupportedEncoding);
                };
                if value != "UTF-8" && value != "utf-8" {
                    return Err(GitCommitError::UnsupportedEncoding);
                }
                encoding = Some(value.to_string());
            }
            "gpgsig" => {
                signatures.push(CommitSignatureHeader::Gpgsig {
                    armored_lines: value_lines(value, &continuations),
                });
            }
            name if name.starts_with("gpgsig-") => {
                signatures.push(CommitSignatureHeader::GpgsigVariant {
                    header_name: name.to_string(),
                });
            }
            "mergetag" => {
                let Some(value) = value else {
                    return Err(GitCommitError::MalformedMergetag("missing mergetag object"));
                };
                let Some(oid) = value.strip_prefix("object ") else {
                    return Err(GitCommitError::MalformedMergetag("invalid mergetag object"));
                };
                if !is_lowercase_hex_40(oid) {
                    return Err(GitCommitError::MalformedMergetag("invalid mergetag OID"));
                }
                if continuations.is_empty() {
                    return Err(GitCommitError::MalformedMergetag(
                        "missing mergetag continuation",
                    ));
                }
                unknown_headers.push(UnknownCommitHeader {
                    name: "mergetag".to_string(),
                    value_lines: value_lines(Some(value), &continuations),
                });
            }
            _ => {
                unknown_headers.push(UnknownCommitHeader {
                    name: name.to_string(),
                    value_lines: value_lines(value, &continuations),
                });
            }
        }
        header_count += 1;
        index = next_index;
    }
    let Some(tree) = tree else {
        return Err(GitCommitError::MissingTree);
    };
    let Some(author) = author else {
        return Err(GitCommitError::MissingAuthor);
    };
    let Some(committer) = committer else {
        return Err(GitCommitError::MissingCommitter);
    };
    let mut unsigned_payload = unsigned_lines.join("\n").into_bytes();
    unsigned_payload.extend_from_slice(b"\n\n");
    unsigned_payload.extend_from_slice(&body);
    Ok(GitCommit {
        tree,
        parents,
        author,
        committer,
        encoding,
        unknown_headers,
        signatures,
        body,
        unsigned_payload,
    })
}

/// Verifies the single supported `gpgsig` signature over the canonical unsigned payload.
pub fn verify_git_commit_signature(
    commit: &GitCommit,
    verification_keys: &SshBotKeyVerificationSet,
) -> Result<SshBotKeyRecord, GitCommitSignatureError> {
    if commit.signatures.is_empty() {
        return Err(GitCommitSignatureError::MissingSignature);
    }
    if commit.signatures.len() > 1
        || commit
            .signatures
            .iter()
            .any(|signature| !signature.is_primary_gpgsig())
    {
        return Err(GitCommitSignatureError::UnsupportedSignatureHeader);
    }
    let Some(armor) = commit.primary_gpgsig_armor() else {
        return Err(GitCommitSignatureError::MissingSignature);
    };
    let binary = decode_sshsig_armor(&armor).map_err(GitCommitSignatureError::InvalidArmor)?;
    verify_ssh_git_signature_with_key_set(verification_keys, &commit.unsigned_payload, &binary)
        .map_err(GitCommitSignatureError::Verification)
}

#[cfg(test)]
mod tests {
    use super::{
        CommitPerson, CommitSignatureHeader, CommitTimestamp, GIT_COMMIT_SHA1_OID_HEX_LEN,
        GitCommit, GitCommitError, GitCommitSignatureError, UnknownCommitHeader, parse_git_commit,
    };
    use crate::ssh_signing::CommitIdentity;

    const TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const PARENT_OID_ONE: &str = "1111111111111111111111111111111111111111";
    const PARENT_OID_TWO: &str = "2222222222222222222222222222222222222222";
    const ZERO_OID: &str = "0000000000000000000000000000000000000000";
    const AUTHOR_LINE: &str = "author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000";
    const COMMITTER_LINE: &str = "committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000";

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    fn commit_raw(headers: &[String], body: &str) -> Vec<u8> {
        format!("{}\n\n{body}", headers.join("\n")).into_bytes()
    }

    fn base_headers() -> Vec<String> {
        vec![
            format!("tree {TREE_OID}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ]
    }

    #[test]
    fn parses_unsigned_commit_and_preserves_exact_payload() -> TestResult {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                format!("parent {PARENT_OID_TWO}"),
                AUTHOR_LINE.to_string(),
                COMMITTER_LINE.to_string(),
            ],
            "body line\n\nwith trailing\n",
        );
        let parsed = parse_git_commit(&raw)?;
        assert_eq!(GIT_COMMIT_SHA1_OID_HEX_LEN, 40);
        assert_eq!(parsed.tree, TREE_OID);
        assert_eq!(
            parsed.parents,
            vec![PARENT_OID_ONE.to_string(), PARENT_OID_TWO.to_string()]
        );
        assert_eq!(parsed.author.identity.name, "XFeat Bot");
        assert_eq!(parsed.author.identity.email, "bot@xfeat.invalid");
        assert_eq!(parsed.author.timestamp.seconds, 1_700_000_000);
        assert_eq!(parsed.author.timestamp.timezone_offset_minutes, 0);
        assert_eq!(parsed.committer, parsed.author);
        assert_eq!(parsed.encoding, None);
        assert!(parsed.unknown_headers.is_empty());
        assert!(!parsed.has_existing_signature());
        assert!(!parsed.has_multiple_signatures());
        assert_eq!(parsed.body, b"body line\n\nwith trailing\n".to_vec());
        assert_eq!(parsed.unsigned_payload, raw);
        assert_eq!(parsed.primary_gpgsig_armor(), None);
        let empty_body = commit_raw(&base_headers(), "");
        let parsed_empty = parse_git_commit(&empty_body)?;
        assert_eq!(parsed_empty.body, Vec::<u8>::new());
        assert_eq!(parsed_empty.unsigned_payload, empty_body);
        Ok(())
    }

    #[test]
    fn parses_typed_timestamps_timezones_and_multi_parents() -> TestResult {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                format!("parent {PARENT_OID_TWO}"),
                "author XFeat Bot <bot@xfeat.invalid> 0 +0000".to_string(),
                "committer XFeat Bot <bot@xfeat.invalid> 1700000000 -0530".to_string(),
            ],
            "line\n\nnul\u{0} and ütf8\n",
        );
        let parsed = parse_git_commit(&raw)?;
        assert_eq!(parsed.author.timestamp.seconds, 0);
        assert_eq!(parsed.author.timestamp.timezone_offset_minutes, 0);
        assert_eq!(
            parsed.committer.timestamp.timezone_offset_minutes,
            -(5 * 60 + 30)
        );
        let signed_timestamp = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                AUTHOR_LINE.to_string(),
                "committer XFeat Bot <bot@xfeat.invalid> -0530 -0530".to_string(),
            ],
            "body\n",
        );
        assert_eq!(
            parse_git_commit(&signed_timestamp),
            Err(GitCommitError::InvalidTimestamp("committer"))
        );
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                format!("parent {PARENT_OID_TWO}"),
                "author XFeat Bot <bot@xfeat.invalid> 9223372036854775807 +2359".to_string(),
                "committer XFeat Bot <bot@xfeat.invalid> 1700000000 -0530".to_string(),
            ],
            "line\n\nnul\u{0} and ütf8\n",
        );
        let parsed = parse_git_commit(&raw)?;
        assert_eq!(parsed.author.timestamp.seconds, i64::MAX);
        assert_eq!(
            parsed.author.timestamp.timezone_offset_minutes,
            23 * 60 + 59
        );
        assert_eq!(
            parsed.committer.timestamp.timezone_offset_minutes,
            -(5 * 60 + 30)
        );
        assert_eq!(parsed.parents.len(), 2);
        assert_eq!(
            parsed.body,
            "line\n\nnul\u{0} and ütf8\n".as_bytes().to_vec()
        );
        let root = commit_raw(&base_headers(), "root\n");
        let parsed_root = parse_git_commit(&root)?;
        assert!(parsed_root.parents.is_empty());
        assert_eq!(
            parse_git_commit(
                b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 9223372036854775808 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1 +0000\n\nbody\n"
            ),
            Err(GitCommitError::InvalidTimestamp("author"))
        );
        Ok(())
    }

    #[test]
    fn parses_unknown_headers_and_continuations_in_order() -> TestResult {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "x-custom value".to_string(),
                "  indented continuation  ".to_string(),
                AUTHOR_LINE.to_string(),
                "x-bare".to_string(),
                " continuation".to_string(),
                "x-empty ".to_string(),
                COMMITTER_LINE.to_string(),
            ],
            "body\n",
        );
        let parsed = parse_git_commit(&raw)?;
        assert_eq!(parsed.unknown_headers.len(), 3);
        assert_eq!(parsed.unknown_headers[0].name, "x-custom");
        assert_eq!(
            parsed.unknown_headers[0].value_lines,
            vec!["value".to_string(), " indented continuation  ".to_string()]
        );
        assert_eq!(parsed.unknown_headers[1].name, "x-bare");
        assert_eq!(
            parsed.unknown_headers[1].value_lines,
            vec!["continuation".to_string()]
        );
        assert_eq!(parsed.unknown_headers[2].name, "x-empty");
        assert_eq!(parsed.unknown_headers[2].value_lines, vec![String::new()]);
        assert_eq!(parsed.unsigned_payload, raw);
        assert_eq!(
            parse_git_commit(
                commit_raw(
                    &[
                        " orphan".to_string(),
                        format!("tree {TREE_OID}"),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string()
                    ],
                    "body\n"
                )
                .as_slice()
            ),
            Err(GitCommitError::UnexpectedContinuation)
        );
        assert_eq!(
            parse_git_commit(b"\n\nbody\n"),
            Err(GitCommitError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(
                commit_raw(
                    &[
                        format!("tree {TREE_OID}"),
                        "bad\tname value".to_string(),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string()
                    ],
                    "body\n"
                )
                .as_slice()
            ),
            Err(GitCommitError::InvalidHeader("invalid header name"))
        );
        Ok(())
    }

    #[test]
    fn detects_gpgsig_with_value_bare_variant_and_multiple_signatures() -> TestResult {
        let headers = |signature_headers: &[&str]| {
            let mut lines = vec![format!("tree {TREE_OID}")];
            lines.extend(signature_headers.iter().map(|line| (*line).to_string()));
            lines.push(AUTHOR_LINE.to_string());
            lines.push(COMMITTER_LINE.to_string());
            lines
        };
        let value = parse_git_commit(&commit_raw(
            &headers(&["gpgsig -----BEGIN SSH SIGNATURE-----", " abc"]),
            "body\n",
        ))?;
        assert_eq!(value.signatures.len(), 1);
        assert!(value.has_existing_signature());
        assert!(!value.has_multiple_signatures());
        assert_eq!(
            value.signatures[0],
            CommitSignatureHeader::Gpgsig {
                armored_lines: vec![
                    "-----BEGIN SSH SIGNATURE-----".to_string(),
                    "abc".to_string()
                ]
            }
        );
        assert_eq!(value.signatures[0].header_name(), "gpgsig");
        assert_eq!(
            value.primary_gpgsig_armor(),
            Some("-----BEGIN SSH SIGNATURE-----\nabc\n".to_string())
        );
        let bare = parse_git_commit(&commit_raw(&headers(&["gpgsig"]), "body\n"))?;
        assert_eq!(
            bare.signatures[0],
            CommitSignatureHeader::Gpgsig {
                armored_lines: Vec::new()
            }
        );
        assert_eq!(bare.primary_gpgsig_armor(), Some("\n".to_string()));
        let empty = parse_git_commit(&commit_raw(&headers(&["gpgsig "]), "body\n"))?;
        assert_eq!(
            empty.signatures[0],
            CommitSignatureHeader::Gpgsig {
                armored_lines: vec![String::new()]
            }
        );
        let variant = parse_git_commit(&commit_raw(
            &headers(&["gpgsig-sha256 value", " cont"]),
            "body\n",
        ))?;
        assert_eq!(
            variant.signatures[0],
            CommitSignatureHeader::GpgsigVariant {
                header_name: "gpgsig-sha256".to_string()
            }
        );
        assert_eq!(variant.signatures[0].header_name(), "gpgsig-sha256");
        assert_eq!(variant.primary_gpgsig_armor(), None);
        let mixed = parse_git_commit(&commit_raw(
            &headers(&["gpgsig one", "gpgsig-sha256 two"]),
            "body\n",
        ))?;
        assert!(mixed.has_multiple_signatures());
        assert_eq!(mixed.signatures.len(), 2);
        assert_eq!(mixed.primary_gpgsig_armor(), None);
        let two = parse_git_commit(&commit_raw(
            &headers(&["gpgsig one", "gpgsig two"]),
            "body\n",
        ))?;
        assert!(two.has_multiple_signatures());
        assert_eq!(two.signatures.len(), 2);
        Ok(())
    }

    #[test]
    fn extracts_exact_unsigned_payload_with_folded_gpgsig_anywhere() -> TestResult {
        let unsigned = format!(
            "tree {TREE_OID}\nparent {PARENT_OID_ONE}\nx-custom value\n  continuation\n{AUTHOR_LINE}\n{COMMITTER_LINE}\n\nbody\n"
        );
        let folded_headers = [
            format!("tree {TREE_OID}"),
            format!("parent {PARENT_OID_ONE}"),
            "x-custom value".to_string(),
            "  continuation".to_string(),
            AUTHOR_LINE.to_string(),
            "gpgsig -----BEGIN SSH SIGNATURE-----".to_string(),
            " abc".to_string(),
            " def".to_string(),
            COMMITTER_LINE.to_string(),
        ];
        let after_author = commit_raw(&folded_headers, "body\n");
        let parsed = parse_git_commit(&after_author)?;
        assert_eq!(
            String::from_utf8(parsed.unsigned_payload.clone())?,
            unsigned
        );
        let reparsed = parse_git_commit(&parsed.unsigned_payload)?;
        assert_eq!(reparsed.tree, parsed.tree);
        assert_eq!(reparsed.parents, parsed.parents);
        assert_eq!(reparsed.author, parsed.author);
        assert_eq!(reparsed.committer, parsed.committer);
        assert_eq!(reparsed.body, parsed.body);
        assert!(!reparsed.has_existing_signature());
        let variant_headers = [
            format!("tree {TREE_OID}"),
            format!("parent {PARENT_OID_ONE}"),
            AUTHOR_LINE.to_string(),
            "gpgsig-sha256 value".to_string(),
            " cont".to_string(),
            COMMITTER_LINE.to_string(),
            "x-custom value".to_string(),
            "  continuation".to_string(),
        ];
        let variant_raw = commit_raw(&variant_headers, "body\n");
        let variant = parse_git_commit(&variant_raw)?;
        assert!(!variant.signatures.is_empty());
        let variant_unsigned = String::from_utf8(variant.unsigned_payload)?;
        assert!(!variant_unsigned.contains("gpgsig"));
        assert!(variant_unsigned.contains("x-custom value\n  continuation"));
        assert_eq!(
            variant_unsigned,
            format!(
                "tree {TREE_OID}\nparent {PARENT_OID_ONE}\n{AUTHOR_LINE}\n{COMMITTER_LINE}\nx-custom value\n  continuation\n\nbody\n"
            )
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicate_single_valued_headers_and_orphan_continuations() -> TestResult {
        let duplicate_tree = vec![
            format!("tree {TREE_OID}"),
            format!("tree {TREE_OID}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&duplicate_tree, "body\n")),
            Err(GitCommitError::DuplicateTree)
        );
        let duplicate_author = vec![
            format!("tree {TREE_OID}"),
            AUTHOR_LINE.to_string(),
            "author malformed".to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&duplicate_author, "body\n")),
            Err(GitCommitError::DuplicateAuthor)
        );
        let duplicate_committer = vec![
            format!("tree {TREE_OID}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
            "committer malformed".to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&duplicate_committer, "body\n")),
            Err(GitCommitError::DuplicateCommitter)
        );
        let duplicate_encoding = vec![
            format!("tree {TREE_OID}"),
            "encoding UTF-8".to_string(),
            "encoding UTF-8".to_string(),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&duplicate_encoding, "body\n")),
            Err(GitCommitError::DuplicateEncoding)
        );
        let missing_tree = vec![AUTHOR_LINE.to_string(), COMMITTER_LINE.to_string()];
        assert_eq!(
            parse_git_commit(&commit_raw(&missing_tree, "body\n")),
            Err(GitCommitError::MissingTree)
        );
        let missing_author = vec![format!("tree {TREE_OID}"), COMMITTER_LINE.to_string()];
        assert_eq!(
            parse_git_commit(&commit_raw(&missing_author, "body\n")),
            Err(GitCommitError::MissingAuthor)
        );
        let missing_committer = vec![format!("tree {TREE_OID}"), AUTHOR_LINE.to_string()];
        assert_eq!(
            parse_git_commit(&commit_raw(&missing_committer, "body\n")),
            Err(GitCommitError::MissingCommitter)
        );
        assert_eq!(
            parse_git_commit(b" tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nbody"),
            Err(GitCommitError::UnexpectedContinuation)
        );
        let tree_after_author = vec![
            AUTHOR_LINE.to_string(),
            format!("tree {TREE_OID}"),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&tree_after_author, "body\n")),
            Err(GitCommitError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(
                format!("\ntree {TREE_OID}\n{AUTHOR_LINE}\n{COMMITTER_LINE}\n\nbody\n").as_bytes()
            ),
            Err(GitCommitError::InvalidHeader("empty header line"))
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_identities_timestamps_timezones_and_oids() -> TestResult {
        let with_identity = |identity: &str| {
            vec![
                format!("tree {TREE_OID}"),
                format!("author {identity}"),
                COMMITTER_LINE.to_string(),
            ]
        };
        for (line, expected) in [
            (
                "author no angle brackets 1700 +0000",
                GitCommitError::MalformedIdentity("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700",
                GitCommitError::MalformedIdentity("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700 +0000 extra",
                GitCommitError::MalformedIdentity("author"),
            ),
            (
                "author  <bot@xfeat.invalid> 1700 +0000",
                GitCommitError::InvalidIdentityPolicy("author", "invalid identity name"),
            ),
            (
                "author XFeat Bot <> 1700 +0000",
                GitCommitError::InvalidIdentityPolicy("author", "invalid identity email"),
            ),
            (
                "author XFeat\r Bot <bot@xfeat.invalid> 1700 +0000",
                GitCommitError::InvalidIdentityPolicy("author", "invalid identity name"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> abc +0000",
                GitCommitError::InvalidTimestamp("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700 0000",
                GitCommitError::InvalidTimezone("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700 +2400",
                GitCommitError::InvalidTimezone("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700 +0060",
                GitCommitError::InvalidTimezone("author"),
            ),
            (
                "author XFeat Bot <bot@xfeat.invalid> 1700 +000",
                GitCommitError::InvalidTimezone("author"),
            ),
        ] {
            let mut headers = with_identity(line);
            headers[1] = line.to_string();
            assert_eq!(
                parse_git_commit(&commit_raw(&headers, "body\n")),
                Err(expected),
                "{line}"
            );
        }
        let invalid_tree = vec![
            "tree not-an-oid".to_string(),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&invalid_tree, "body\n")),
            Err(GitCommitError::InvalidTreeOid)
        );
        let uppercase_tree = vec![
            format!("tree {}", TREE_OID.to_uppercase()),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&uppercase_tree, "body\n")),
            Err(GitCommitError::InvalidTreeOid)
        );
        let zero_tree = vec![
            format!("tree {ZERO_OID}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&zero_tree, "body\n")),
            Err(GitCommitError::InvalidTreeOid)
        );
        let invalid_parent = vec![
            format!("tree {TREE_OID}"),
            "parent not-an-oid".to_string(),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&invalid_parent, "body\n")),
            Err(GitCommitError::InvalidParentOid)
        );
        let zero_parent = vec![
            format!("tree {TREE_OID}"),
            format!("parent {ZERO_OID}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&zero_parent, "body\n")),
            Err(GitCommitError::InvalidParentOid)
        );
        let identity_ok = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
        assert!(CommitIdentity::new("Bad\rName", "bot@xfeat.invalid").is_err());
        assert!(CommitIdentity::new("Bad\0Name", "bot@xfeat.invalid").is_err());
        assert!(CommitIdentity::new("XFeat <Bot", "bot@xfeat.invalid").is_err());
        assert_eq!(identity_ok.email, "bot@xfeat.invalid");
        Ok(())
    }

    #[test]
    fn rejects_sha256_oid_format_and_non_commit_objects() -> TestResult {
        let sha256_oid = "a".repeat(64);
        let sha256_tree = vec![
            format!("tree {sha256_oid}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&sha256_tree, "body\n")),
            Err(GitCommitError::UnsupportedObjectFormat)
        );
        let sha256_parent = vec![
            format!("tree {TREE_OID}"),
            format!("parent {sha256_oid}"),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&sha256_parent, "body\n")),
            Err(GitCommitError::UnsupportedObjectFormat)
        );
        assert_eq!(
            parse_git_commit(b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmessage\n"),
            Err(GitCommitError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(b"type commit\n\nmessage\n"),
            Err(GitCommitError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(b"tag v1\n\nmessage\n"),
            Err(GitCommitError::NotCommitObject)
        );
        assert_eq!(
            parse_git_commit(b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"),
            Err(GitCommitError::MissingHeaderSeparator)
        );
        assert_eq!(
            parse_git_commit(b""),
            Err(GitCommitError::MissingHeaderSeparator)
        );
        assert_eq!(
            parse_git_commit(b"tree \xff\nbody"),
            Err(GitCommitError::NonUtf8)
        );
        let valid_headers = format!("tree {TREE_OID}\n{AUTHOR_LINE}\n{COMMITTER_LINE}\n\n");
        let mut non_utf8_body = valid_headers.into_bytes();
        non_utf8_body.push(0xff);
        assert_eq!(
            parse_git_commit(&non_utf8_body),
            Err(GitCommitError::NonUtf8)
        );
        let variant = parse_git_commit(
            format!(
                "tree {TREE_OID}\ngpgsig-sha256 fake\n{AUTHOR_LINE}\n{COMMITTER_LINE}\n\nbody\n"
            )
            .as_bytes(),
        )?;
        assert_eq!(
            variant.signatures,
            vec![CommitSignatureHeader::GpgsigVariant {
                header_name: "gpgsig-sha256".to_string()
            }]
        );
        Ok(())
    }

    #[test]
    fn handles_encoding_and_mergetag_strictly() -> TestResult {
        for encoding in ["UTF-8", "utf-8"] {
            let headers = vec![
                format!("tree {TREE_OID}"),
                format!("encoding {encoding}"),
                AUTHOR_LINE.to_string(),
                COMMITTER_LINE.to_string(),
            ];
            let raw = commit_raw(&headers, "body\n");
            let parsed = parse_git_commit(&raw)?;
            assert_eq!(parsed.encoding.as_deref(), Some(encoding));
            assert_eq!(parsed.unsigned_payload, raw);
        }
        for encoding in ["ISO-8859-1", "UTF8", "utf8", ""] {
            let headers = vec![
                format!("tree {TREE_OID}"),
                format!("encoding {encoding}"),
                AUTHOR_LINE.to_string(),
                COMMITTER_LINE.to_string(),
            ];
            assert_eq!(
                parse_git_commit(&commit_raw(&headers, "body\n")),
                Err(GitCommitError::UnsupportedEncoding),
                "{encoding:?}"
            );
        }
        let bare_encoding = vec![
            format!("tree {TREE_OID}"),
            "encoding".to_string(),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        assert_eq!(
            parse_git_commit(&commit_raw(&bare_encoding, "body\n")),
            Err(GitCommitError::UnsupportedEncoding)
        );
        let mergetag_headers = vec![
            format!("tree {TREE_OID}"),
            format!("mergetag object {PARENT_OID_ONE}"),
            " type commit".to_string(),
            " tag v1".to_string(),
            " gpgsig -----BEGIN SSH SIGNATURE-----".to_string(),
            AUTHOR_LINE.to_string(),
            format!("mergetag object {PARENT_OID_TWO}"),
            " type commit".to_string(),
            COMMITTER_LINE.to_string(),
        ];
        let raw = commit_raw(&mergetag_headers, "body\n");
        let parsed = parse_git_commit(&raw)?;
        assert_eq!(parsed.unknown_headers.len(), 2);
        assert_eq!(parsed.unknown_headers[0].name, "mergetag");
        assert_eq!(
            parsed.unknown_headers[0].value_lines,
            vec![
                format!("object {PARENT_OID_ONE}"),
                "type commit".to_string(),
                "tag v1".to_string(),
                "gpgsig -----BEGIN SSH SIGNATURE-----".to_string()
            ]
        );
        assert!(!parsed.has_existing_signature());
        assert_eq!(parsed.unsigned_payload, raw);
        let malformed_mergetags = [
            (
                vec!["mergetag".to_string(), " type commit".to_string()],
                GitCommitError::MalformedMergetag("missing mergetag object"),
            ),
            (
                vec![
                    "mergetag not-object".to_string(),
                    " type commit".to_string(),
                ],
                GitCommitError::MalformedMergetag("invalid mergetag object"),
            ),
            (
                vec![
                    format!("mergetag object {}", TREE_OID.to_uppercase()),
                    " type commit".to_string(),
                ],
                GitCommitError::MalformedMergetag("invalid mergetag OID"),
            ),
            (
                vec![format!("mergetag object {PARENT_OID_ONE}")],
                GitCommitError::MalformedMergetag("missing mergetag continuation"),
            ),
        ];
        for (mut extra, expected) in malformed_mergetags {
            let mut headers = base_headers();
            headers.splice(1..1, extra.drain(..));
            assert_eq!(
                parse_git_commit(&commit_raw(&headers, "body\n")),
                Err(expected)
            );
        }
        let mergetag_like = vec![
            format!("tree {TREE_OID}"),
            "mergetag-like value".to_string(),
            AUTHOR_LINE.to_string(),
            COMMITTER_LINE.to_string(),
        ];
        let parsed = parse_git_commit(&commit_raw(&mergetag_like, "body\n"))?;
        assert_eq!(parsed.unknown_headers[0].name, "mergetag-like");
        Ok(())
    }

    #[test]
    fn deterministic_property_corpus_parse_and_canonical_payload() -> TestResult {
        // Fixed LCG seed keeps the corpus deterministic without external fuzz dependencies.
        let mut state = 0x0190_a000_u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        let mut corpus: Vec<(String, Vec<u8>)> = vec![
            (
                "unsigned".to_string(),
                commit_raw(&base_headers(), "body\n"),
            ),
            (
                "gpgsig-value".to_string(),
                commit_raw(
                    &[
                        format!("tree {TREE_OID}"),
                        "gpgsig fake-value".to_string(),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string(),
                    ],
                    "body\n",
                ),
            ),
            ("non-utf8-body".to_string(), {
                let mut raw =
                    format!("tree {TREE_OID}\n{AUTHOR_LINE}\n{COMMITTER_LINE}\n\n").into_bytes();
                raw.push(0xff);
                raw
            }),
            (
                "duplicate-author".to_string(),
                commit_raw(
                    &[
                        format!("tree {TREE_OID}"),
                        AUTHOR_LINE.to_string(),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string(),
                    ],
                    "body\n",
                ),
            ),
            (
                "tag".to_string(),
                b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmsg\n"
                    .to_vec(),
            ),
            (
                "sha256-tree".to_string(),
                commit_raw(
                    &[
                        format!("tree {}", "b".repeat(64)),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string(),
                    ],
                    "body\n",
                ),
            ),
            (
                "zero-parent".to_string(),
                commit_raw(
                    &[
                        format!("tree {TREE_OID}"),
                        format!("parent {ZERO_OID}"),
                        AUTHOR_LINE.to_string(),
                        COMMITTER_LINE.to_string(),
                    ],
                    "body\n",
                ),
            ),
        ];
        for label in [
            "x-custom",
            "x-folded",
            "encoding",
            "mergetag",
            "body-bytes",
            "signature",
        ] {
            for case in 0..16_u64 {
                let value = next();
                let mut headers = base_headers();
                let body = match label {
                    "x-custom" => {
                        headers.insert(1, format!("x-custom value-{value}"));
                        label.to_string()
                    }
                    "x-folded" => {
                        headers.insert(1, format!("x-folded value-{value}"));
                        headers.insert(2, format!(" cont-{}", next()));
                        label.to_string()
                    }
                    "encoding" => {
                        headers.insert(1, "encoding utf-8".to_string());
                        label.to_string()
                    }
                    "mergetag" => {
                        headers.insert(1, format!("mergetag object {PARENT_OID_ONE}"));
                        headers.insert(2, " type commit".to_string());
                        label.to_string()
                    }
                    "body-bytes" => format!("body-{value}-ü\n\nline"),
                    _ => {
                        headers.insert(1, format!("gpgsig value-{value}"));
                        label.to_string()
                    }
                };
                corpus.push((format!("{label}-{case}"), commit_raw(&headers, &body)));
            }
        }
        for (label, raw) in corpus {
            let first = parse_git_commit(&raw);
            let second = parse_git_commit(&raw);
            assert_eq!(first, second, "{label}");
            if let Ok(parsed) = first {
                let reparsed = parse_git_commit(&parsed.unsigned_payload);
                let reparsed = reparsed.map_err(|error| format!("{label}: {error}"))?;
                assert_eq!(reparsed.tree, parsed.tree, "{label}");
                assert_eq!(reparsed.parents, parsed.parents, "{label}");
                assert_eq!(reparsed.author, parsed.author, "{label}");
                assert_eq!(reparsed.committer, parsed.committer, "{label}");
                assert_eq!(reparsed.body, parsed.body, "{label}");
                assert!(!reparsed.has_existing_signature(), "{label}");
                if !parsed.has_existing_signature() {
                    assert_eq!(parsed.unsigned_payload, raw, "{label}");
                } else {
                    assert!(
                        !parsed.unsigned_payload.windows(6).any(|w| w == b"gpgsig"),
                        "{label}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn redacted_debug_and_errors_do_not_leak_canaries() -> TestResult {
        let canary_name = "CANARY_NAME_7f3a";
        let canary_email = "canary@xfeat.invalid";
        let canary_body = "CANARY_BODY_91c2";
        let canary_armor = "CANARY_ARMOR_55";
        let canary_tree = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let canary_parent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let raw = commit_raw(
            &[
                format!("tree {canary_tree}"),
                format!("parent {canary_parent}"),
                format!("author {canary_name} <{canary_email}> 1700000000 +0000"),
                format!("committer {canary_name} <{canary_email}> 1700000000 +0000"),
                "x-canary value".to_string(),
                format!("gpgsig {canary_armor}"),
                " line".to_string(),
            ],
            canary_body,
        );
        let parsed: GitCommit = parse_git_commit(&raw)?;
        let person: CommitPerson = parsed.author.clone();
        let timestamp: CommitTimestamp = parsed.author.timestamp;
        let signature: CommitSignatureHeader = parsed.signatures[0].clone();
        let unknown: UnknownCommitHeader = UnknownCommitHeader {
            name: canary_name.to_string(),
            value_lines: vec![canary_body.to_string()],
        };
        let rendered = format!(
            "{:?} {:?} {:?} {:?} {:?} {:?}",
            parsed, person, timestamp, signature, unknown, parsed.signatures[0]
        );
        for canary in [
            canary_name,
            canary_email,
            canary_body,
            canary_armor,
            canary_tree,
            canary_parent,
        ] {
            assert!(!rendered.contains(canary), "{rendered}");
        }
        let identity = CommitIdentity::new(canary_name, canary_email)?;
        assert!(!format!("{identity:?}").contains(canary_name));
        assert!(!format!("{identity:?}").contains(canary_email));
        let errors = [
            GitCommitError::NonUtf8,
            GitCommitError::MissingHeaderSeparator,
            GitCommitError::NotCommitObject,
            GitCommitError::MissingTree,
            GitCommitError::DuplicateTree,
            GitCommitError::InvalidTreeOid,
            GitCommitError::UnsupportedObjectFormat,
            GitCommitError::InvalidParentOid,
            GitCommitError::MissingAuthor,
            GitCommitError::DuplicateAuthor,
            GitCommitError::MalformedIdentity("author"),
            GitCommitError::InvalidIdentityPolicy("author", "invalid identity name"),
            GitCommitError::InvalidTimestamp("author"),
            GitCommitError::InvalidTimezone("committer"),
            GitCommitError::MissingCommitter,
            GitCommitError::DuplicateCommitter,
            GitCommitError::DuplicateEncoding,
            GitCommitError::UnsupportedEncoding,
            GitCommitError::MalformedMergetag("invalid mergetag OID"),
            GitCommitError::UnexpectedContinuation,
            GitCommitError::InvalidHeader("invalid header name"),
        ];
        for error in errors {
            let text = format!("{error:?} {error} {error}");
            for canary in [
                canary_name,
                canary_email,
                canary_body,
                canary_armor,
                canary_tree,
                canary_parent,
            ] {
                assert!(!text.contains(canary), "{text}");
            }
        }
        let signature_errors = [
            GitCommitSignatureError::MissingSignature,
            GitCommitSignatureError::UnsupportedSignatureHeader,
            GitCommitSignatureError::InvalidArmor(
                crate::ssh_signing::SshSigningError::InvalidRequest("invalid base64 character"),
            ),
            GitCommitSignatureError::Verification(
                crate::ssh_bot_keys::SshBotKeyVerificationError::SignatureInvalid,
            ),
        ];
        for error in signature_errors {
            let text = format!("{error:?} {error}");
            assert!(!text.contains(canary_body), "{text}");
            assert!(!text.contains(canary_armor), "{text}");
        }
        Ok(())
    }
}
