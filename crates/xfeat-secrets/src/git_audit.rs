//! Shared Git gateway and SSH signing audit contract (`ADR-0026`).
//!
//! This module defines the closed action/metadata vocabulary, the single
//! validator seam and the synchronous emission hook used by host-side Git
//! gateway and SSH signing call sites. It does not persist audit events.

use serde::Serialize;
use serde::ser::{SerializeStruct, Serializer};
use uuid::Uuid;

/// Upper bound for `expected_refname` and `submitted_refname` in bytes.
pub const MAX_REFNAME_BYTES: usize = 256;

/// Closed audit action tokens (`ADR-0026` section 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditAction {
    GitGatewayPushAccept,
    GitGatewayPushReject,
    GitGatewayLeaseRefuse,
    GitGatewaySignatureRefuse,
    SshSigningSign,
    SshSigningRefuse,
    SshBotKeyGenerate,
    SshBotKeyRotate,
    SshBotKeyRetire,
    SshBotKeyRevoke,
    GitLfsBlock,
}

impl GitAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitGatewayPushAccept => "git_gateway.push_accept",
            Self::GitGatewayPushReject => "git_gateway.push_reject",
            Self::GitGatewayLeaseRefuse => "git_gateway.lease_refuse",
            Self::GitGatewaySignatureRefuse => "git_gateway.signature_refuse",
            Self::SshSigningSign => "ssh_signing.sign",
            Self::SshSigningRefuse => "ssh_signing.refuse",
            Self::SshBotKeyGenerate => "ssh_bot_key.generate",
            Self::SshBotKeyRotate => "ssh_bot_key.rotate",
            Self::SshBotKeyRetire => "ssh_bot_key.retire",
            Self::SshBotKeyRevoke => "ssh_bot_key.revoke",
            Self::GitLfsBlock => "git_lfs.block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditDecision {
    Allow,
    Deny,
}

impl GitAuditDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditResourceType {
    Repository,
    Run,
    SshBotKey,
}

impl GitAuditResourceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Run => "run",
            Self::SshBotKey => "ssh_bot_key",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditAlgorithm {
    Ed25519Sha512,
}

impl GitAuditAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519Sha512 => "ed25519-sha512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditKeyStatus {
    Active,
    VerifyOnly,
    Retired,
    Revoked,
}

impl GitAuditKeyStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyOnly => "verify_only",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditDestinationClass {
    RepositoryOrigin,
    SameOriginLfs,
    ThirdPartyLfs,
    InternalEgressAllowlist,
    FixtureLocal,
    Prohibited,
}

impl GitAuditDestinationClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RepositoryOrigin => "repository_origin",
            Self::SameOriginLfs => "same_origin_lfs",
            Self::ThirdPartyLfs => "third_party_lfs",
            Self::InternalEgressAllowlist => "internal_egress_allowlist",
            Self::FixtureLocal => "fixture_local",
            Self::Prohibited => "prohibited",
        }
    }
}

/// Closed union of the 35 exact per-action `reason_code` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditReasonCode {
    BindingMismatch,
    RefnameRejected,
    NonFastForward,
    MultipleReferencesRejected,
    PushOptionsRejected,
    ProtocolViolation,
    PackRejected,
    IdentityMismatch,
    CommitRejected,
    UpstreamPushFailed,
    LeaseExpired,
    FencingTokenChanged,
    AttemptChanged,
    ChangeSetClosed,
    RepositoryAccessRevoked,
    BotKeyRevoked,
    PolicyChanged,
    SnapshotStale,
    SignatureMissing,
    SignatureInvalid,
    KeyExpired,
    KeyRetired,
    KeyRevoked,
    KeyUnknown,
    PolicyMismatch,
    CommitAlreadySigned,
    MalformedCommit,
    CommitTooLarge,
    KeyUnavailable,
    SigningFailed,
    NonHttpsDestination,
    SsrfBlocked,
    RedirectBlocked,
    DestinationNotAllowed,
    CredentialPolicyViolation,
}

impl GitAuditReasonCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BindingMismatch => "binding_mismatch",
            Self::RefnameRejected => "refname_rejected",
            Self::NonFastForward => "non_fast_forward",
            Self::MultipleReferencesRejected => "multiple_references_rejected",
            Self::PushOptionsRejected => "push_options_rejected",
            Self::ProtocolViolation => "protocol_violation",
            Self::PackRejected => "pack_rejected",
            Self::IdentityMismatch => "identity_mismatch",
            Self::CommitRejected => "commit_rejected",
            Self::UpstreamPushFailed => "upstream_push_failed",
            Self::LeaseExpired => "lease_expired",
            Self::FencingTokenChanged => "fencing_token_changed",
            Self::AttemptChanged => "attempt_changed",
            Self::ChangeSetClosed => "change_set_closed",
            Self::RepositoryAccessRevoked => "repository_access_revoked",
            Self::BotKeyRevoked => "bot_key_revoked",
            Self::PolicyChanged => "policy_changed",
            Self::SnapshotStale => "snapshot_stale",
            Self::SignatureMissing => "signature_missing",
            Self::SignatureInvalid => "signature_invalid",
            Self::KeyExpired => "key_expired",
            Self::KeyRetired => "key_retired",
            Self::KeyRevoked => "key_revoked",
            Self::KeyUnknown => "key_unknown",
            Self::PolicyMismatch => "policy_mismatch",
            Self::CommitAlreadySigned => "commit_already_signed",
            Self::MalformedCommit => "malformed_commit",
            Self::CommitTooLarge => "commit_too_large",
            Self::KeyUnavailable => "key_unavailable",
            Self::SigningFailed => "signing_failed",
            Self::NonHttpsDestination => "non_https_destination",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::RedirectBlocked => "redirect_blocked",
            Self::DestinationNotAllowed => "destination_not_allowed",
            Self::CredentialPolicyViolation => "credential_policy_violation",
        }
    }

    /// Parses only the exact closed lowercase tokens from `ADR-0026`.
    pub fn parse(value: &str) -> Result<Self, GitAuditError> {
        let code = match value {
            "binding_mismatch" => Self::BindingMismatch,
            "refname_rejected" => Self::RefnameRejected,
            "non_fast_forward" => Self::NonFastForward,
            "multiple_references_rejected" => Self::MultipleReferencesRejected,
            "push_options_rejected" => Self::PushOptionsRejected,
            "protocol_violation" => Self::ProtocolViolation,
            "pack_rejected" => Self::PackRejected,
            "identity_mismatch" => Self::IdentityMismatch,
            "commit_rejected" => Self::CommitRejected,
            "upstream_push_failed" => Self::UpstreamPushFailed,
            "lease_expired" => Self::LeaseExpired,
            "fencing_token_changed" => Self::FencingTokenChanged,
            "attempt_changed" => Self::AttemptChanged,
            "change_set_closed" => Self::ChangeSetClosed,
            "repository_access_revoked" => Self::RepositoryAccessRevoked,
            "bot_key_revoked" => Self::BotKeyRevoked,
            "policy_changed" => Self::PolicyChanged,
            "snapshot_stale" => Self::SnapshotStale,
            "signature_missing" => Self::SignatureMissing,
            "signature_invalid" => Self::SignatureInvalid,
            "key_expired" => Self::KeyExpired,
            "key_retired" => Self::KeyRetired,
            "key_revoked" => Self::KeyRevoked,
            "key_unknown" => Self::KeyUnknown,
            "policy_mismatch" => Self::PolicyMismatch,
            "commit_already_signed" => Self::CommitAlreadySigned,
            "malformed_commit" => Self::MalformedCommit,
            "commit_too_large" => Self::CommitTooLarge,
            "key_unavailable" => Self::KeyUnavailable,
            "signing_failed" => Self::SigningFailed,
            "non_https_destination" => Self::NonHttpsDestination,
            "ssrf_blocked" => Self::SsrfBlocked,
            "redirect_blocked" => Self::RedirectBlocked,
            "destination_not_allowed" => Self::DestinationNotAllowed,
            "credential_policy_violation" => Self::CredentialPolicyViolation,
            _ => return Err(GitAuditError::new("invalid_reason_code")),
        };
        Ok(code)
    }
}

/// The fixed 14-field metadata allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitAuditMetadata {
    pub repository_id: Option<String>,
    pub run_id: Option<String>,
    pub attempt: Option<u32>,
    pub fencing_token: Option<i64>,
    pub change_set_id: Option<String>,
    pub expected_refname: Option<String>,
    pub submitted_refname: Option<String>,
    pub reason_code: Option<GitAuditReasonCode>,
    pub key_id: Option<String>,
    pub algorithm: Option<GitAuditAlgorithm>,
    pub key_status: Option<GitAuditKeyStatus>,
    pub verify_until: Option<String>,
    pub commit_oid: Option<String>,
    pub destination_class: Option<GitAuditDestinationClass>,
}

impl Serialize for GitAuditMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let present_count = [
            self.repository_id.is_some(),
            self.run_id.is_some(),
            self.attempt.is_some(),
            self.fencing_token.is_some(),
            self.change_set_id.is_some(),
            self.expected_refname.is_some(),
            self.submitted_refname.is_some(),
            self.reason_code.is_some(),
            self.key_id.is_some(),
            self.algorithm.is_some(),
            self.key_status.is_some(),
            self.verify_until.is_some(),
            self.commit_oid.is_some(),
            self.destination_class.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        let mut state = serializer.serialize_struct("GitAuditMetadata", present_count)?;
        if let Some(value) = &self.repository_id {
            state.serialize_field("repository_id", value)?;
        }
        if let Some(value) = &self.run_id {
            state.serialize_field("run_id", value)?;
        }
        if let Some(value) = &self.attempt {
            state.serialize_field("attempt", value)?;
        }
        if let Some(value) = &self.fencing_token {
            state.serialize_field("fencing_token", value)?;
        }
        if let Some(value) = &self.change_set_id {
            state.serialize_field("change_set_id", value)?;
        }
        if let Some(value) = &self.expected_refname {
            state.serialize_field("expected_refname", value)?;
        }
        if let Some(value) = &self.submitted_refname {
            state.serialize_field("submitted_refname", value)?;
        }
        if let Some(value) = self.reason_code {
            state.serialize_field("reason_code", value.as_str())?;
        }
        if let Some(value) = &self.key_id {
            state.serialize_field("key_id", value)?;
        }
        if let Some(value) = self.algorithm {
            state.serialize_field("algorithm", value.as_str())?;
        }
        if let Some(value) = self.key_status {
            state.serialize_field("key_status", value.as_str())?;
        }
        if let Some(value) = &self.verify_until {
            state.serialize_field("verify_until", value)?;
        }
        if let Some(value) = &self.commit_oid {
            state.serialize_field("commit_oid", value)?;
        }
        if let Some(value) = self.destination_class {
            state.serialize_field("destination_class", value.as_str())?;
        }
        state.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuditEvent {
    pub organization_id: String,
    pub action: GitAuditAction,
    pub decision: GitAuditDecision,
    pub resource_type: GitAuditResourceType,
    pub resource_id: String,
    pub metadata: GitAuditMetadata,
}

impl Serialize for GitAuditEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("GitAuditEvent", 6)?;
        state.serialize_field("organization_id", &self.organization_id)?;
        state.serialize_field("action", self.action.as_str())?;
        state.serialize_field("decision", self.decision.as_str())?;
        state.serialize_field("resource_type", self.resource_type.as_str())?;
        state.serialize_field("resource_id", &self.resource_id)?;
        state.serialize_field("metadata", &self.metadata)?;
        state.end()
    }
}

/// Stable, secret-free validation/emission error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuditError {
    pub code: String,
}

impl GitAuditError {
    pub(crate) fn new(code: &str) -> Self {
        Self {
            code: code.to_string(),
        }
    }
}

impl std::fmt::Display for GitAuditError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "git audit error: {}", self.code)
    }
}

impl std::error::Error for GitAuditError {}

/// Synchronous, secret-free audit emission seam shared by `xfeat-git` and
/// `xfeat-secrets`. `emit` returns `Ok(())` only when the sink accepted the event.
pub trait GitAuditHook: Send + Sync {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError>;
}

/// Test/fixture default only; never a production default.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGitAuditHook;

impl GitAuditHook for NoopGitAuditHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        let _ = event;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataField {
    RepositoryId,
    RunId,
    Attempt,
    FencingToken,
    ChangeSetId,
    ExpectedRefname,
    SubmittedRefname,
    ReasonCode,
    KeyId,
    Algorithm,
    KeyStatus,
    VerifyUntil,
    CommitOid,
    DestinationClass,
}

const ALL_METADATA_FIELDS: [MetadataField; 14] = [
    MetadataField::RepositoryId,
    MetadataField::RunId,
    MetadataField::Attempt,
    MetadataField::FencingToken,
    MetadataField::ChangeSetId,
    MetadataField::ExpectedRefname,
    MetadataField::SubmittedRefname,
    MetadataField::ReasonCode,
    MetadataField::KeyId,
    MetadataField::Algorithm,
    MetadataField::KeyStatus,
    MetadataField::VerifyUntil,
    MetadataField::CommitOid,
    MetadataField::DestinationClass,
];

impl MetadataField {
    fn is_present(self, metadata: &GitAuditMetadata) -> bool {
        match self {
            Self::RepositoryId => metadata.repository_id.is_some(),
            Self::RunId => metadata.run_id.is_some(),
            Self::Attempt => metadata.attempt.is_some(),
            Self::FencingToken => metadata.fencing_token.is_some(),
            Self::ChangeSetId => metadata.change_set_id.is_some(),
            Self::ExpectedRefname => metadata.expected_refname.is_some(),
            Self::SubmittedRefname => metadata.submitted_refname.is_some(),
            Self::ReasonCode => metadata.reason_code.is_some(),
            Self::KeyId => metadata.key_id.is_some(),
            Self::Algorithm => metadata.algorithm.is_some(),
            Self::KeyStatus => metadata.key_status.is_some(),
            Self::VerifyUntil => metadata.verify_until.is_some(),
            Self::CommitOid => metadata.commit_oid.is_some(),
            Self::DestinationClass => metadata.destination_class.is_some(),
        }
    }
}

impl GitAuditEvent {
    /// Validates the fixed decision/resource table, the exact per-action
    /// metadata subset, closed reason-code membership and all format/range
    /// bounds from `ADR-0026`.
    pub fn validate(&self) -> Result<(), GitAuditError> {
        if !is_canonical_uuid_v7(&self.organization_id) {
            return Err(GitAuditError::new("invalid_uuid_v7"));
        }
        if !is_canonical_uuid_v7(&self.resource_id) {
            return Err(GitAuditError::new("invalid_uuid_v7"));
        }

        let expected_decision = match self.action {
            GitAuditAction::GitGatewayPushAccept
            | GitAuditAction::SshSigningSign
            | GitAuditAction::SshBotKeyGenerate
            | GitAuditAction::SshBotKeyRotate
            | GitAuditAction::SshBotKeyRetire
            | GitAuditAction::SshBotKeyRevoke => GitAuditDecision::Allow,
            GitAuditAction::GitGatewayPushReject
            | GitAuditAction::GitGatewayLeaseRefuse
            | GitAuditAction::GitGatewaySignatureRefuse
            | GitAuditAction::SshSigningRefuse
            | GitAuditAction::GitLfsBlock => GitAuditDecision::Deny,
        };
        if self.decision != expected_decision {
            return Err(GitAuditError::new("invalid_decision"));
        }

        let expected_resource_type = match self.action {
            GitAuditAction::SshSigningSign | GitAuditAction::SshSigningRefuse => {
                GitAuditResourceType::Run
            }
            GitAuditAction::SshBotKeyGenerate
            | GitAuditAction::SshBotKeyRotate
            | GitAuditAction::SshBotKeyRetire
            | GitAuditAction::SshBotKeyRevoke => GitAuditResourceType::SshBotKey,
            GitAuditAction::GitGatewayPushAccept
            | GitAuditAction::GitGatewayPushReject
            | GitAuditAction::GitGatewayLeaseRefuse
            | GitAuditAction::GitGatewaySignatureRefuse
            | GitAuditAction::GitLfsBlock => GitAuditResourceType::Repository,
        };
        if self.resource_type != expected_resource_type {
            return Err(GitAuditError::new("invalid_resource_type"));
        }

        let expected_resource_id = match self.action {
            GitAuditAction::SshSigningSign | GitAuditAction::SshSigningRefuse => {
                self.metadata.run_id.as_deref()
            }
            GitAuditAction::SshBotKeyGenerate
            | GitAuditAction::SshBotKeyRotate
            | GitAuditAction::SshBotKeyRetire
            | GitAuditAction::SshBotKeyRevoke => self.metadata.key_id.as_deref(),
            GitAuditAction::GitGatewayPushAccept
            | GitAuditAction::GitGatewayPushReject
            | GitAuditAction::GitGatewayLeaseRefuse
            | GitAuditAction::GitGatewaySignatureRefuse
            | GitAuditAction::GitLfsBlock => self.metadata.repository_id.as_deref(),
        };
        if expected_resource_id != Some(self.resource_id.as_str()) {
            return Err(GitAuditError::new("invalid_resource_id"));
        }

        let metadata = &self.metadata;
        let (required, optional): (&[MetadataField], &[MetadataField]) = match self.action {
            GitAuditAction::GitGatewayPushAccept => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::CommitOid,
                ],
                &[],
            ),
            GitAuditAction::GitGatewayPushReject => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::ReasonCode,
                ],
                &[MetadataField::SubmittedRefname, MetadataField::CommitOid],
            ),
            GitAuditAction::GitGatewayLeaseRefuse => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::ReasonCode,
                ],
                &[],
            ),
            GitAuditAction::GitGatewaySignatureRefuse => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::CommitOid,
                    MetadataField::ReasonCode,
                ],
                &[
                    MetadataField::KeyId,
                    MetadataField::KeyStatus,
                    MetadataField::VerifyUntil,
                ],
            ),
            GitAuditAction::SshSigningSign => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::KeyId,
                    MetadataField::Algorithm,
                    MetadataField::KeyStatus,
                ],
                &[],
            ),
            GitAuditAction::SshSigningRefuse => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::ChangeSetId,
                    MetadataField::ExpectedRefname,
                    MetadataField::ReasonCode,
                ],
                &[
                    MetadataField::KeyId,
                    MetadataField::KeyStatus,
                    MetadataField::VerifyUntil,
                ],
            ),
            GitAuditAction::SshBotKeyGenerate
            | GitAuditAction::SshBotKeyRetire
            | GitAuditAction::SshBotKeyRevoke => (
                &[
                    MetadataField::KeyId,
                    MetadataField::Algorithm,
                    MetadataField::KeyStatus,
                ],
                &[],
            ),
            GitAuditAction::SshBotKeyRotate => (
                &[
                    MetadataField::KeyId,
                    MetadataField::Algorithm,
                    MetadataField::KeyStatus,
                    MetadataField::VerifyUntil,
                ],
                &[],
            ),
            GitAuditAction::GitLfsBlock => (
                &[
                    MetadataField::RepositoryId,
                    MetadataField::RunId,
                    MetadataField::Attempt,
                    MetadataField::FencingToken,
                    MetadataField::DestinationClass,
                    MetadataField::ReasonCode,
                ],
                &[],
            ),
        };

        for field in ALL_METADATA_FIELDS {
            let present = field.is_present(metadata);
            if required.contains(&field) {
                if !present {
                    return Err(GitAuditError::new("missing_metadata"));
                }
            } else if optional.contains(&field) {
                // Optional fields are validated by their per-action rules below.
            } else if present {
                return Err(GitAuditError::new("unexpected_metadata"));
            }
        }

        for value in [
            metadata.repository_id.as_deref(),
            metadata.run_id.as_deref(),
            metadata.change_set_id.as_deref(),
            metadata.key_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !is_canonical_uuid_v7(value) {
                return Err(GitAuditError::new("invalid_uuid_v7"));
            }
        }

        if let Some(reason_code) = metadata.reason_code
            && !reason_code_allowed(self.action, reason_code)
        {
            return Err(GitAuditError::new("invalid_reason_code"));
        }

        match self.action {
            GitAuditAction::GitGatewaySignatureRefuse | GitAuditAction::SshSigningRefuse => {
                if metadata.key_status.is_some() != metadata.key_id.is_some() {
                    return Err(GitAuditError::new("metadata_subset"));
                }
                match metadata.key_status {
                    Some(GitAuditKeyStatus::VerifyOnly) => {
                        if metadata.verify_until.is_none() {
                            return Err(GitAuditError::new("metadata_subset"));
                        }
                    }
                    Some(_) => {
                        if metadata.verify_until.is_some() {
                            return Err(GitAuditError::new("metadata_subset"));
                        }
                    }
                    None => {
                        if metadata.verify_until.is_some() {
                            return Err(GitAuditError::new("metadata_subset"));
                        }
                    }
                }
            }
            GitAuditAction::SshSigningSign => {
                if metadata.key_status != Some(GitAuditKeyStatus::Active) {
                    return Err(GitAuditError::new("invalid_key_status"));
                }
                if metadata.algorithm != Some(GitAuditAlgorithm::Ed25519Sha512) {
                    return Err(GitAuditError::new("invalid_algorithm"));
                }
            }
            GitAuditAction::SshBotKeyGenerate | GitAuditAction::SshBotKeyRotate => {
                if metadata.key_status != Some(GitAuditKeyStatus::Active) {
                    return Err(GitAuditError::new("invalid_key_status"));
                }
                if metadata.algorithm != Some(GitAuditAlgorithm::Ed25519Sha512) {
                    return Err(GitAuditError::new("invalid_algorithm"));
                }
            }
            GitAuditAction::SshBotKeyRetire => {
                if metadata.key_status != Some(GitAuditKeyStatus::Retired) {
                    return Err(GitAuditError::new("invalid_key_status"));
                }
                if metadata.algorithm != Some(GitAuditAlgorithm::Ed25519Sha512) {
                    return Err(GitAuditError::new("invalid_algorithm"));
                }
            }
            GitAuditAction::SshBotKeyRevoke => {
                if metadata.key_status != Some(GitAuditKeyStatus::Revoked) {
                    return Err(GitAuditError::new("invalid_key_status"));
                }
                if metadata.algorithm != Some(GitAuditAlgorithm::Ed25519Sha512) {
                    return Err(GitAuditError::new("invalid_algorithm"));
                }
            }
            GitAuditAction::GitGatewayPushAccept
            | GitAuditAction::GitGatewayPushReject
            | GitAuditAction::GitGatewayLeaseRefuse
            | GitAuditAction::GitLfsBlock => {}
        }

        if let Some(fencing_token) = metadata.fencing_token
            && fencing_token < 0
        {
            return Err(GitAuditError::new("invalid_fencing_token"));
        }

        if let Some(commit_oid) = &metadata.commit_oid
            && !is_valid_commit_oid(commit_oid)
        {
            return Err(GitAuditError::new("invalid_commit_oid"));
        }

        if let Some(verify_until) = &metadata.verify_until
            && !is_valid_verify_until(verify_until)
        {
            return Err(GitAuditError::new("invalid_verify_until"));
        }

        if let Some(expected_refname) = &metadata.expected_refname {
            if !is_valid_expected_refname(expected_refname) {
                return Err(GitAuditError::new("invalid_refname"));
            }
            let refname_attempt = expected_refname
                .split('/')
                .nth(5)
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or_else(|| GitAuditError::new("invalid_refname"))?;
            if metadata.attempt != Some(refname_attempt) {
                return Err(GitAuditError::new("attempt_mismatch"));
            }
        }

        if let Some(submitted_refname) = &metadata.submitted_refname
            && !is_valid_submitted_refname(submitted_refname)
        {
            return Err(GitAuditError::new("invalid_refname"));
        }

        Ok(())
    }
}

fn reason_code_allowed(action: GitAuditAction, reason: GitAuditReasonCode) -> bool {
    match action {
        GitAuditAction::GitGatewayPushReject => matches!(
            reason,
            GitAuditReasonCode::BindingMismatch
                | GitAuditReasonCode::RefnameRejected
                | GitAuditReasonCode::NonFastForward
                | GitAuditReasonCode::MultipleReferencesRejected
                | GitAuditReasonCode::PushOptionsRejected
                | GitAuditReasonCode::ProtocolViolation
                | GitAuditReasonCode::PackRejected
                | GitAuditReasonCode::IdentityMismatch
                | GitAuditReasonCode::CommitRejected
                | GitAuditReasonCode::UpstreamPushFailed
        ),
        GitAuditAction::GitGatewayLeaseRefuse => matches!(
            reason,
            GitAuditReasonCode::LeaseExpired
                | GitAuditReasonCode::FencingTokenChanged
                | GitAuditReasonCode::AttemptChanged
                | GitAuditReasonCode::ChangeSetClosed
                | GitAuditReasonCode::RepositoryAccessRevoked
                | GitAuditReasonCode::BotKeyRevoked
                | GitAuditReasonCode::PolicyChanged
                | GitAuditReasonCode::SnapshotStale
        ),
        GitAuditAction::GitGatewaySignatureRefuse => matches!(
            reason,
            GitAuditReasonCode::SignatureMissing
                | GitAuditReasonCode::SignatureInvalid
                | GitAuditReasonCode::KeyExpired
                | GitAuditReasonCode::KeyRetired
                | GitAuditReasonCode::KeyRevoked
                | GitAuditReasonCode::KeyUnknown
        ),
        GitAuditAction::SshSigningRefuse => matches!(
            reason,
            GitAuditReasonCode::BindingMismatch
                | GitAuditReasonCode::PolicyMismatch
                | GitAuditReasonCode::IdentityMismatch
                | GitAuditReasonCode::CommitAlreadySigned
                | GitAuditReasonCode::MalformedCommit
                | GitAuditReasonCode::CommitTooLarge
                | GitAuditReasonCode::KeyUnavailable
                | GitAuditReasonCode::SigningFailed
        ),
        GitAuditAction::GitLfsBlock => matches!(
            reason,
            GitAuditReasonCode::NonHttpsDestination
                | GitAuditReasonCode::SsrfBlocked
                | GitAuditReasonCode::RedirectBlocked
                | GitAuditReasonCode::DestinationNotAllowed
                | GitAuditReasonCode::CredentialPolicyViolation
        ),
        GitAuditAction::GitGatewayPushAccept
        | GitAuditAction::SshSigningSign
        | GitAuditAction::SshBotKeyGenerate
        | GitAuditAction::SshBotKeyRotate
        | GitAuditAction::SshBotKeyRetire
        | GitAuditAction::SshBotKeyRevoke => false,
    }
}

pub(crate) fn is_canonical_uuid_v7(value: &str) -> bool {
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
    match Uuid::parse_str(value) {
        Ok(uuid) => uuid.to_string() == value && uuid.get_version_num() == 7,
        Err(_) => false,
    }
}

fn is_valid_commit_oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_verify_until(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || !value.ends_with('Z') {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    for index in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[index].is_ascii_digit() {
            return false;
        }
    }
    if bytes.len() > 20 {
        if bytes[19] != b'.' {
            return false;
        }
        let fraction = &bytes[20..bytes.len() - 1];
        if fraction.is_empty()
            || fraction.len() > 9
            || !fraction.iter().all(|byte| byte.is_ascii_digit())
        {
            return false;
        }
    }
    let two_digits = |offset: usize| -> u32 {
        u32::from(bytes[offset] - b'0') * 10 + u32::from(bytes[offset + 1] - b'0')
    };
    if two_digits(11) > 23 || two_digits(14) > 59 || two_digits(17) > 59 {
        return false;
    }
    match chrono::DateTime::parse_from_rfc3339(value) {
        Ok(parsed) => parsed.offset().local_minus_utc() == 0,
        Err(_) => false,
    }
}

fn valid_refname_components(refname: &str) -> bool {
    if refname.is_empty() || refname.len() > MAX_REFNAME_BYTES || !refname.is_ascii() {
        return false;
    }
    for component in refname.split('/') {
        if component.is_empty()
            || component.starts_with('.')
            || component.ends_with('.')
            || component.ends_with(".lock")
            || component.contains("..")
            || component.contains("@{")
            || !component.bytes().all(|byte| {
                matches!(
                    byte,
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'
                )
            })
        {
            return false;
        }
    }
    true
}

fn is_valid_expected_refname(value: &str) -> bool {
    if value.len() > MAX_REFNAME_BYTES || !valid_refname_components(value) {
        return false;
    }
    let components: Vec<&str> = value.split('/').collect();
    if components.len() != 7 {
        return false;
    }
    if components[0] != "refs" || components[1] != "heads" || components[2] != "agent" {
        return false;
    }
    if !is_canonical_uuid_v7(components[3]) || !is_canonical_uuid_v7(components[4]) {
        return false;
    }
    is_canonical_attempt(components[5])
}

fn is_canonical_attempt(value: &str) -> bool {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if value.len() > 1 && value.starts_with('0') {
        return false;
    }
    value.parse::<u32>().is_ok()
}

fn is_valid_submitted_refname(value: &str) -> bool {
    value.starts_with("refs/") && valid_refname_components(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const ORGANIZATION_ID: &str = "0193f1a0-0000-7000-8000-000000000001";
    const REPOSITORY_ID: &str = "0193f1a0-0000-7000-8000-000000000002";
    const RUN_ID: &str = "0193f1a0-0000-7000-8000-000000000003";
    const CHANGE_SET_ID: &str = "0193f1a0-0000-7000-8000-000000000004";
    const KEY_ID: &str = "0193f1a0-0000-7000-8000-000000000005";
    const TASK_ID: &str = "0193f1a0-0000-7000-8000-000000000006";
    const EXPECTED_REFNAME: &str = "refs/heads/agent/0193f1a0-0000-7000-8000-000000000006/0193f1a0-0000-7000-8000-000000000003/0/repository";
    const COMMIT_OID: &str = "0123456789abcdef0123456789abcdef01234567";
    const VERIFY_UNTIL: &str = "2027-02-01T12:00:00.123456789Z";

    fn base_metadata() -> GitAuditMetadata {
        GitAuditMetadata {
            repository_id: Some(REPOSITORY_ID.to_string()),
            run_id: Some(RUN_ID.to_string()),
            attempt: Some(0),
            fencing_token: Some(0),
            change_set_id: Some(CHANGE_SET_ID.to_string()),
            expected_refname: Some(EXPECTED_REFNAME.to_string()),
            ..GitAuditMetadata::default()
        }
    }

    fn event(
        action: GitAuditAction,
        decision: GitAuditDecision,
        resource_type: GitAuditResourceType,
        resource_id: &str,
        metadata: GitAuditMetadata,
    ) -> GitAuditEvent {
        GitAuditEvent {
            organization_id: ORGANIZATION_ID.to_string(),
            action,
            decision,
            resource_type,
            resource_id: resource_id.to_string(),
            metadata,
        }
    }

    fn key_metadata(status: GitAuditKeyStatus) -> GitAuditMetadata {
        GitAuditMetadata {
            key_id: Some(KEY_ID.to_string()),
            algorithm: Some(GitAuditAlgorithm::Ed25519Sha512),
            key_status: Some(status),
            ..GitAuditMetadata::default()
        }
    }

    fn valid_events() -> Vec<GitAuditEvent> {
        let mut events = Vec::new();

        let mut metadata = base_metadata();
        metadata.commit_oid = Some(COMMIT_OID.to_string());
        events.push(event(
            GitAuditAction::GitGatewayPushAccept,
            GitAuditDecision::Allow,
            GitAuditResourceType::Repository,
            REPOSITORY_ID,
            metadata,
        ));

        let mut metadata = base_metadata();
        metadata.reason_code = Some(GitAuditReasonCode::NonFastForward);
        metadata.submitted_refname = Some("refs/heads/feature/x-1_2.3".to_string());
        metadata.commit_oid = Some(COMMIT_OID.to_string());
        events.push(event(
            GitAuditAction::GitGatewayPushReject,
            GitAuditDecision::Deny,
            GitAuditResourceType::Repository,
            REPOSITORY_ID,
            metadata,
        ));

        let mut metadata = base_metadata();
        metadata.reason_code = Some(GitAuditReasonCode::LeaseExpired);
        events.push(event(
            GitAuditAction::GitGatewayLeaseRefuse,
            GitAuditDecision::Deny,
            GitAuditResourceType::Repository,
            REPOSITORY_ID,
            metadata,
        ));

        let mut metadata = base_metadata();
        metadata.reason_code = Some(GitAuditReasonCode::KeyExpired);
        metadata.commit_oid = Some(COMMIT_OID.to_string());
        metadata.key_id = Some(KEY_ID.to_string());
        metadata.key_status = Some(GitAuditKeyStatus::VerifyOnly);
        metadata.verify_until = Some(VERIFY_UNTIL.to_string());
        events.push(event(
            GitAuditAction::GitGatewaySignatureRefuse,
            GitAuditDecision::Deny,
            GitAuditResourceType::Repository,
            REPOSITORY_ID,
            metadata,
        ));

        let mut metadata = base_metadata();
        metadata.key_id = Some(KEY_ID.to_string());
        metadata.algorithm = Some(GitAuditAlgorithm::Ed25519Sha512);
        metadata.key_status = Some(GitAuditKeyStatus::Active);
        events.push(event(
            GitAuditAction::SshSigningSign,
            GitAuditDecision::Allow,
            GitAuditResourceType::Run,
            RUN_ID,
            metadata,
        ));

        let mut metadata = base_metadata();
        metadata.reason_code = Some(GitAuditReasonCode::IdentityMismatch);
        metadata.key_id = Some(KEY_ID.to_string());
        metadata.key_status = Some(GitAuditKeyStatus::Active);
        events.push(event(
            GitAuditAction::SshSigningRefuse,
            GitAuditDecision::Deny,
            GitAuditResourceType::Run,
            RUN_ID,
            metadata,
        ));

        events.push(event(
            GitAuditAction::SshBotKeyGenerate,
            GitAuditDecision::Allow,
            GitAuditResourceType::SshBotKey,
            KEY_ID,
            key_metadata(GitAuditKeyStatus::Active),
        ));

        let mut metadata = key_metadata(GitAuditKeyStatus::Active);
        metadata.verify_until = Some(VERIFY_UNTIL.to_string());
        events.push(event(
            GitAuditAction::SshBotKeyRotate,
            GitAuditDecision::Allow,
            GitAuditResourceType::SshBotKey,
            KEY_ID,
            metadata,
        ));

        events.push(event(
            GitAuditAction::SshBotKeyRetire,
            GitAuditDecision::Allow,
            GitAuditResourceType::SshBotKey,
            KEY_ID,
            key_metadata(GitAuditKeyStatus::Retired),
        ));

        events.push(event(
            GitAuditAction::SshBotKeyRevoke,
            GitAuditDecision::Allow,
            GitAuditResourceType::SshBotKey,
            KEY_ID,
            key_metadata(GitAuditKeyStatus::Revoked),
        ));

        let metadata = GitAuditMetadata {
            repository_id: Some(REPOSITORY_ID.to_string()),
            run_id: Some(RUN_ID.to_string()),
            attempt: Some(0),
            fencing_token: Some(0),
            destination_class: Some(GitAuditDestinationClass::Prohibited),
            reason_code: Some(GitAuditReasonCode::SsrfBlocked),
            ..GitAuditMetadata::default()
        };
        events.push(event(
            GitAuditAction::GitLfsBlock,
            GitAuditDecision::Deny,
            GitAuditResourceType::Repository,
            REPOSITORY_ID,
            metadata,
        ));

        events
    }

    #[test]
    fn token_tables_are_exact() -> TestResult {
        let actions = [
            (
                GitAuditAction::GitGatewayPushAccept,
                "git_gateway.push_accept",
            ),
            (
                GitAuditAction::GitGatewayPushReject,
                "git_gateway.push_reject",
            ),
            (
                GitAuditAction::GitGatewayLeaseRefuse,
                "git_gateway.lease_refuse",
            ),
            (
                GitAuditAction::GitGatewaySignatureRefuse,
                "git_gateway.signature_refuse",
            ),
            (GitAuditAction::SshSigningSign, "ssh_signing.sign"),
            (GitAuditAction::SshSigningRefuse, "ssh_signing.refuse"),
            (GitAuditAction::SshBotKeyGenerate, "ssh_bot_key.generate"),
            (GitAuditAction::SshBotKeyRotate, "ssh_bot_key.rotate"),
            (GitAuditAction::SshBotKeyRetire, "ssh_bot_key.retire"),
            (GitAuditAction::SshBotKeyRevoke, "ssh_bot_key.revoke"),
            (GitAuditAction::GitLfsBlock, "git_lfs.block"),
        ];
        assert_eq!(actions.len(), 11);
        for (action, token) in actions {
            assert_eq!(action.as_str(), token);
        }
        assert_eq!(GitAuditDecision::Allow.as_str(), "allow");
        assert_eq!(GitAuditDecision::Deny.as_str(), "deny");
        assert_eq!(GitAuditResourceType::Repository.as_str(), "repository");
        assert_eq!(GitAuditResourceType::Run.as_str(), "run");
        assert_eq!(GitAuditResourceType::SshBotKey.as_str(), "ssh_bot_key");
        assert_eq!(GitAuditAlgorithm::Ed25519Sha512.as_str(), "ed25519-sha512");
        assert_eq!(GitAuditKeyStatus::Active.as_str(), "active");
        assert_eq!(GitAuditKeyStatus::VerifyOnly.as_str(), "verify_only");
        assert_eq!(GitAuditKeyStatus::Retired.as_str(), "retired");
        assert_eq!(GitAuditKeyStatus::Revoked.as_str(), "revoked");
        let destinations = [
            (
                GitAuditDestinationClass::RepositoryOrigin,
                "repository_origin",
            ),
            (GitAuditDestinationClass::SameOriginLfs, "same_origin_lfs"),
            (GitAuditDestinationClass::ThirdPartyLfs, "third_party_lfs"),
            (
                GitAuditDestinationClass::InternalEgressAllowlist,
                "internal_egress_allowlist",
            ),
            (GitAuditDestinationClass::FixtureLocal, "fixture_local"),
            (GitAuditDestinationClass::Prohibited, "prohibited"),
        ];
        assert_eq!(destinations.len(), 6);
        for (class, token) in destinations {
            assert_eq!(class.as_str(), token);
        }
        assert_eq!(MAX_REFNAME_BYTES, 256);
        Ok(())
    }

    #[test]
    fn all_actions_have_valid_minimal_events() -> TestResult {
        let events = valid_events();
        assert_eq!(events.len(), 11);
        for event in &events {
            event.validate()?;
        }
        Ok(())
    }

    #[test]
    fn metadata_serialization_uses_only_present_allowlisted_fields() -> TestResult {
        let empty = serde_json::to_value(GitAuditMetadata::default())?;
        assert_eq!(empty, serde_json::json!({}));

        let full = GitAuditMetadata {
            repository_id: Some(REPOSITORY_ID.to_string()),
            run_id: Some(RUN_ID.to_string()),
            attempt: Some(0),
            fencing_token: Some(42),
            change_set_id: Some(CHANGE_SET_ID.to_string()),
            expected_refname: Some(EXPECTED_REFNAME.to_string()),
            submitted_refname: Some("refs/heads/main".to_string()),
            reason_code: Some(GitAuditReasonCode::IdentityMismatch),
            key_id: Some(KEY_ID.to_string()),
            algorithm: Some(GitAuditAlgorithm::Ed25519Sha512),
            key_status: Some(GitAuditKeyStatus::VerifyOnly),
            verify_until: Some(VERIFY_UNTIL.to_string()),
            commit_oid: Some(COMMIT_OID.to_string()),
            destination_class: Some(GitAuditDestinationClass::FixtureLocal),
        };
        let value = serde_json::to_value(&full)?;
        let object = value
            .as_object()
            .ok_or("metadata must serialize as a JSON object")?;
        assert_eq!(object.len(), 14);
        assert_eq!(object.get("attempt"), Some(&Value::from(0)));
        assert_eq!(object.get("fencing_token"), Some(&Value::from(42)));
        assert_eq!(
            object.get("reason_code"),
            Some(&Value::from("identity_mismatch"))
        );
        assert_eq!(
            object.get("algorithm"),
            Some(&Value::from("ed25519-sha512"))
        );
        assert_eq!(object.get("key_status"), Some(&Value::from("verify_only")));
        assert_eq!(
            object.get("destination_class"),
            Some(&Value::from("fixture_local"))
        );
        for forbidden in [
            "actor_id",
            "client_ip_hmac",
            "timestamp",
            "signing_identity",
            "email",
            "public_key_blob",
        ] {
            assert!(!object.contains_key(forbidden));
        }
        for value in object.values() {
            assert!(!value.is_null());
        }

        let event = &valid_events()[0];
        let serialized = serde_json::to_value(event)?;
        assert_eq!(
            serialized.get("organization_id"),
            Some(&Value::from(ORGANIZATION_ID))
        );
        assert_eq!(
            serialized.get("action"),
            Some(&Value::from("git_gateway.push_accept"))
        );
        assert_eq!(serialized.get("decision"), Some(&Value::from("allow")));
        assert_eq!(
            serialized.get("resource_type"),
            Some(&Value::from("repository"))
        );
        assert_eq!(
            serialized.get("resource_id"),
            Some(&Value::from(REPOSITORY_ID))
        );
        assert!(serialized.get("metadata").is_some());
        Ok(())
    }

    #[test]
    fn decision_and_resource_mismatches_reject() {
        let mut events = valid_events();
        for event in &mut events {
            let mut wrong = event.clone();
            wrong.decision = match event.decision {
                GitAuditDecision::Allow => GitAuditDecision::Deny,
                GitAuditDecision::Deny => GitAuditDecision::Allow,
            };
            assert_eq!(
                wrong.validate(),
                Err(GitAuditError::new("invalid_decision"))
            );

            let mut wrong = event.clone();
            wrong.resource_type = match event.resource_type {
                GitAuditResourceType::Repository => GitAuditResourceType::Run,
                GitAuditResourceType::Run => GitAuditResourceType::SshBotKey,
                GitAuditResourceType::SshBotKey => GitAuditResourceType::Repository,
            };
            assert_eq!(
                wrong.validate(),
                Err(GitAuditError::new("invalid_resource_type"))
            );

            let mut wrong = event.clone();
            wrong.resource_id = KEY_ID.to_string();
            if wrong.resource_id != event.resource_id {
                assert_eq!(
                    wrong.validate(),
                    Err(GitAuditError::new("invalid_resource_id"))
                );
            }
        }
    }

    #[test]
    fn required_and_unexpected_metadata_reject() -> TestResult {
        let mut missing = valid_events()[0].clone();
        missing.metadata.commit_oid = None;
        assert_eq!(
            missing.validate(),
            Err(GitAuditError::new("missing_metadata"))
        );

        let mut extra = valid_events()[0].clone();
        extra.metadata.submitted_refname = Some("refs/heads/feature".to_string());
        assert_eq!(
            extra.validate(),
            Err(GitAuditError::new("unexpected_metadata"))
        );

        let mut extra = valid_events()[6].clone();
        extra.metadata.verify_until = Some(VERIFY_UNTIL.to_string());
        assert_eq!(
            extra.validate(),
            Err(GitAuditError::new("unexpected_metadata"))
        );

        let mut extra = valid_events()[0].clone();
        extra.metadata.reason_code = Some(GitAuditReasonCode::BindingMismatch);
        assert_eq!(
            extra.validate(),
            Err(GitAuditError::new("unexpected_metadata"))
        );
        Ok(())
    }

    #[test]
    fn key_pair_and_rotate_exception_rules_apply() -> TestResult {
        let signature_refuse = valid_events()[3].clone();
        let mut with_rejected_retired = signature_refuse.clone();
        with_rejected_retired.metadata.key_status = Some(GitAuditKeyStatus::Retired);
        assert_eq!(
            with_rejected_retired.validate(),
            Err(GitAuditError::new("metadata_subset"))
        );
        let mut retired_without_deadline = with_rejected_retired;
        retired_without_deadline.metadata.verify_until = None;
        retired_without_deadline.validate()?;

        let mut key_status_without_id = signature_refuse.clone();
        key_status_without_id.metadata.key_id = None;
        assert_eq!(
            key_status_without_id.validate(),
            Err(GitAuditError::new("metadata_subset"))
        );

        let mut verify_only_without_deadline = signature_refuse.clone();
        verify_only_without_deadline.metadata.verify_until = None;
        assert_eq!(
            verify_only_without_deadline.validate(),
            Err(GitAuditError::new("metadata_subset"))
        );

        let mut active_with_deadline = signature_refuse;
        active_with_deadline.metadata.key_status = Some(GitAuditKeyStatus::Active);
        assert_eq!(
            active_with_deadline.validate(),
            Err(GitAuditError::new("metadata_subset"))
        );

        let rotate = valid_events()[7].clone();
        rotate.validate()?;
        let mut rotate_missing_deadline = rotate.clone();
        rotate_missing_deadline.metadata.verify_until = None;
        assert_eq!(
            rotate_missing_deadline.validate(),
            Err(GitAuditError::new("missing_metadata"))
        );
        let mut rotate_verify_only = rotate;
        rotate_verify_only.metadata.key_status = Some(GitAuditKeyStatus::VerifyOnly);
        assert_eq!(
            rotate_verify_only.validate(),
            Err(GitAuditError::new("invalid_key_status"))
        );

        for index in [6usize, 8, 9] {
            let mut wrong = valid_events()[index].clone();
            wrong.metadata.key_status = Some(GitAuditKeyStatus::VerifyOnly);
            assert_eq!(
                wrong.validate(),
                Err(GitAuditError::new("invalid_key_status"))
            );
        }
        let mut sign_wrong_status = valid_events()[4].clone();
        sign_wrong_status.metadata.key_status = Some(GitAuditKeyStatus::VerifyOnly);
        assert_eq!(
            sign_wrong_status.validate(),
            Err(GitAuditError::new("invalid_key_status"))
        );
        Ok(())
    }

    #[test]
    fn reason_code_union_and_membership_are_closed() -> TestResult {
        let all_tokens = [
            "binding_mismatch",
            "refname_rejected",
            "non_fast_forward",
            "multiple_references_rejected",
            "push_options_rejected",
            "protocol_violation",
            "pack_rejected",
            "identity_mismatch",
            "commit_rejected",
            "upstream_push_failed",
            "lease_expired",
            "fencing_token_changed",
            "attempt_changed",
            "change_set_closed",
            "repository_access_revoked",
            "bot_key_revoked",
            "policy_changed",
            "snapshot_stale",
            "signature_missing",
            "signature_invalid",
            "key_expired",
            "key_retired",
            "key_revoked",
            "key_unknown",
            "policy_mismatch",
            "commit_already_signed",
            "malformed_commit",
            "commit_too_large",
            "key_unavailable",
            "signing_failed",
            "non_https_destination",
            "ssrf_blocked",
            "redirect_blocked",
            "destination_not_allowed",
            "credential_policy_violation",
        ];
        assert_eq!(all_tokens.len(), 35);
        let mut encoded = std::collections::BTreeSet::new();
        for token in all_tokens {
            let code = GitAuditReasonCode::parse(token)?;
            assert_eq!(code.as_str(), token);
            assert!(encoded.insert(code.as_str()));
        }
        assert_eq!(encoded.len(), 35);
        for invalid in [
            "",
            "BINDING_MISMATCH",
            "binding_mismatch ",
            " binding_mismatch",
            "free_form",
            "binding-mismatch",
        ] {
            assert_eq!(
                GitAuditReasonCode::parse(invalid),
                Err(GitAuditError::new("invalid_reason_code"))
            );
        }

        let push_reject_tokens = [
            "binding_mismatch",
            "refname_rejected",
            "non_fast_forward",
            "multiple_references_rejected",
            "push_options_rejected",
            "protocol_violation",
            "pack_rejected",
            "identity_mismatch",
            "commit_rejected",
            "upstream_push_failed",
        ];
        let lease_tokens = [
            "lease_expired",
            "fencing_token_changed",
            "attempt_changed",
            "change_set_closed",
            "repository_access_revoked",
            "bot_key_revoked",
            "policy_changed",
            "snapshot_stale",
        ];
        let signature_tokens = [
            "signature_missing",
            "signature_invalid",
            "key_expired",
            "key_retired",
            "key_revoked",
            "key_unknown",
        ];
        let ssh_refuse_tokens = [
            "binding_mismatch",
            "policy_mismatch",
            "identity_mismatch",
            "commit_already_signed",
            "malformed_commit",
            "commit_too_large",
            "key_unavailable",
            "signing_failed",
        ];
        let lfs_tokens = [
            "non_https_destination",
            "ssrf_blocked",
            "redirect_blocked",
            "destination_not_allowed",
            "credential_policy_violation",
        ];
        let mut memberships = 0;
        for token in all_tokens {
            let code = GitAuditReasonCode::parse(token)?;
            let in_push = push_reject_tokens.contains(&token);
            let in_lease = lease_tokens.contains(&token);
            let in_signature = signature_tokens.contains(&token);
            let in_ssh = ssh_refuse_tokens.contains(&token);
            let in_lfs = lfs_tokens.contains(&token);
            memberships += usize::from(in_push)
                + usize::from(in_lease)
                + usize::from(in_signature)
                + usize::from(in_ssh)
                + usize::from(in_lfs);

            for (action, allowed) in [
                (GitAuditAction::GitGatewayPushReject, in_push),
                (GitAuditAction::GitGatewayLeaseRefuse, in_lease),
                (GitAuditAction::GitGatewaySignatureRefuse, in_signature),
                (GitAuditAction::SshSigningRefuse, in_ssh),
                (GitAuditAction::GitLfsBlock, in_lfs),
            ] {
                let mut candidate = valid_events()
                    .into_iter()
                    .find(|event| event.action == action)
                    .ok_or("missing valid event for action")?;
                candidate.metadata.reason_code = Some(code);
                if action != GitAuditAction::GitGatewaySignatureRefuse {
                    candidate.metadata.key_id = None;
                    candidate.metadata.key_status = None;
                    candidate.metadata.verify_until = None;
                }
                if action == GitAuditAction::GitLfsBlock {
                    candidate.metadata.repository_id = Some(REPOSITORY_ID.to_string());
                }
                assert_eq!(
                    candidate.validate().is_ok(),
                    allowed,
                    "action {:?} reason {}",
                    action,
                    token
                );
            }
        }
        assert_eq!(memberships, 37);
        assert!(push_reject_tokens.contains(&"binding_mismatch"));
        assert!(ssh_refuse_tokens.contains(&"binding_mismatch"));
        assert!(push_reject_tokens.contains(&"identity_mismatch"));
        assert!(ssh_refuse_tokens.contains(&"identity_mismatch"));
        assert!(signature_tokens.contains(&"key_revoked"));
        assert!(lease_tokens.contains(&"bot_key_revoked"));
        Ok(())
    }

    #[test]
    fn uuid_v7_canonicality_is_strict() -> TestResult {
        let valid = [
            "0193f1a0-0000-7000-8000-000000000001",
            "0193f1a0-0000-7000-9000-000000000001",
            "0193f1a0-0000-7000-a000-000000000001",
            "0193f1a0-0000-7000-b000-000000000001",
        ];
        for value in valid {
            assert!(is_canonical_uuid_v7(value), "{value}");
        }
        let invalid = [
            "0193F1A0-0000-7000-8000-000000000001",
            "0193f1a0-0000-4000-8000-000000000001",
            "0193f1a0-0000-1000-8000-000000000001",
            "0193f1a0-0000-0000-8000-000000000001",
            "0193f1a0-0000-7000-c000-000000000001",
            "0193f1a0-0000-7000-7000-000000000001",
            "0193f1a0-0000-7000-f000-000000000001",
            "0193f1a00000-7000-8000-000000000001",
            "0193f1a0-0000-7000-8000-00000000000100",
            "",
            "00000000-0000-0000-0000-000000000000",
            "0193f1a0-0000-7000-8000-00000000000g",
        ];
        for value in invalid {
            assert!(!is_canonical_uuid_v7(value), "{value}");
        }

        let mut event = valid_events()[0].clone();
        event.organization_id = ORGANIZATION_ID.to_uppercase();
        assert_eq!(event.validate(), Err(GitAuditError::new("invalid_uuid_v7")));

        let mut event = valid_events()[0].clone();
        event.metadata.run_id = Some("00000000-0000-0000-0000-000000000000".to_string());
        assert_eq!(event.validate(), Err(GitAuditError::new("invalid_uuid_v7")));
        Ok(())
    }

    #[test]
    fn numeric_oid_and_timestamp_bounds_are_enforced() -> TestResult {
        let mut push = valid_events()[0].clone();
        push.metadata.attempt = Some(0);
        push.metadata.fencing_token = Some(0);
        push.validate()?;
        push.metadata.fencing_token = Some(-1);
        assert_eq!(
            push.validate(),
            Err(GitAuditError::new("invalid_fencing_token"))
        );

        let mut push = valid_events()[0].clone();
        let mut positive_fence = push.clone();
        positive_fence.metadata.fencing_token = Some(i64::MAX);
        positive_fence.validate()?;

        for invalid_oid in [
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef012345678",
            "0123456789ABCDEF0123456789abcdef01234567",
            "z123456789abcdef0123456789abcdef01234567",
            "",
        ] {
            push.metadata.commit_oid = Some(invalid_oid.to_string());
            assert_eq!(
                push.validate(),
                Err(GitAuditError::new("invalid_commit_oid"))
            );
        }
        for valid_oid in [
            "0000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffff",
        ] {
            push.metadata.commit_oid = Some(valid_oid.to_string());
            push.validate()?;
        }

        let mut sign = valid_events()[4].clone();
        sign.metadata.verify_until = Some("2027-02-01T12:00:00Z".to_string());
        let mut rotate = valid_events()[7].clone();
        for valid in [
            "2027-02-01T12:00:00Z",
            "2027-02-01T12:00:00.1Z",
            "2027-02-01T12:00:00.123456789Z",
            "1970-01-01T00:00:00Z",
            "2028-02-29T23:59:59Z",
        ] {
            *rotate
                .metadata
                .verify_until
                .as_mut()
                .ok_or("missing deadline")? = valid.to_string();
            rotate.validate()?;
        }
        for invalid in [
            "2027-02-01T12:00:00+00:00",
            "2027-02-01T12:00:00-00:00",
            "2027-02-01T12:00:00z",
            "2027-02-01t12:00:00Z",
            "2027-02-01 12:00:00Z",
            "2027-02-01T12:00:00",
            "2027-02-30T12:00:00Z",
            "2027-02-01T25:00:00Z",
            "2027-02-01T12:60:00Z",
            "2027-02-01T12:00:60Z",
            "2027-02-01",
            "",
            "2027-02-01T12:00:00Ztrailing",
        ] {
            *rotate
                .metadata
                .verify_until
                .as_mut()
                .ok_or("missing deadline")? = invalid.to_string();
            assert_eq!(
                rotate.validate(),
                Err(GitAuditError::new("invalid_verify_until")),
                "{invalid}"
            );
        }
        assert_eq!(
            sign.validate(),
            Err(GitAuditError::new("unexpected_metadata"))
        );
        Ok(())
    }

    #[test]
    fn attempt_must_match_expected_refname_component() -> TestResult {
        let mut accepted = valid_events()[0].clone();
        accepted.metadata.attempt = Some(5);
        accepted.metadata.expected_refname =
            Some(format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/5/token"));
        accepted.validate()?;

        for index in 0..6 {
            let mut mismatched = valid_events()[index].clone();
            mismatched.metadata.attempt = Some(1);
            assert_eq!(
                mismatched.validate(),
                Err(GitAuditError::new("attempt_mismatch")),
                "action index {index}"
            );
        }
        Ok(())
    }

    #[test]
    fn refname_grammar_and_bounds_are_enforced() -> TestResult {
        let mut accept = valid_events()[0].clone();
        let max_attempt = format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/{}/token", u32::MAX);
        accept.metadata.attempt = Some(u32::MAX);
        accept.metadata.expected_refname = Some(max_attempt);
        accept.validate()?;
        accept.metadata.attempt = Some(0);

        for invalid in [
            "refs/heads/main",
            "agent/0193f1a0-0000-7000-8000-000000000006/0193f1a0-0000-7000-8000-000000000003/0/repo",
            "refs/heads/agent/0193f1a0-0000-7000-8000-00000000000g/0193f1a0-0000-7000-8000-000000000003/0/repo",
            "refs/heads/agent/0193F1A0-0000-7000-8000-000000000006/0193f1a0-0000-7000-8000-000000000003/0/repo",
            "refs/heads/agent/0193f1a0-0000-4000-8000-000000000006/0193f1a0-0000-7000-8000-000000000003/0/repo",
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/00/token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/01/token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/+0/token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/-1/token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/4294967296/token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}//token"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a..b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a@{{b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/.hidden"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/token."),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/token.lock"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a~b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a^b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a:b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a?b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a*b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a[b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/a\\b"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/token\n"),
            &format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/é"),
        ] {
            accept.metadata.expected_refname = Some(invalid.to_string());
            assert_eq!(
                accept.validate(),
                Err(GitAuditError::new("invalid_refname")),
                "{invalid}"
            );
        }

        let oversize = format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/{}", "a".repeat(257));
        accept.metadata.expected_refname = Some(oversize);
        assert_eq!(
            accept.validate(),
            Err(GitAuditError::new("invalid_refname"))
        );
        let exact = format!(
            "refs/heads/agent/{TASK_ID}/{RUN_ID}/0/{}",
            "a".repeat(256 - (EXPECTED_REFNAME.len() - "repository".len()))
        );
        assert_eq!(exact.len(), 256);
        accept.metadata.expected_refname = Some(exact);
        accept.validate()?;

        let mut reject = valid_events()[1].clone();
        for valid in [
            "refs/heads/feature/x-1_2.3",
            "refs/notes/x",
            "refs/heads/main",
        ] {
            reject.metadata.submitted_refname = Some(valid.to_string());
            reject.validate()?;
        }
        for invalid in [
            "main",
            "/refs/heads/x",
            "refs",
            "refs/",
            "refs//heads/x",
            "refs/heads/x/",
            "refs/heads/.hidden",
            "refs/heads/a.",
            "refs/heads/token.lock",
            "refs/heads/a..b",
            "refs/heads/a@{b",
            "refs/heads/x@y",
            "refs/heads/x~y",
            "refs/heads/x^y",
            "refs/heads/x:y",
            "refs/heads/x?y",
            "refs/heads/x*y",
            "refs/heads/x[y",
            "refs/heads/x\\y",
            "refs/heads/x y",
            "refs/heads/x\ny",
            "refs/heads/\0x",
            "refs/heads/é",
            "",
        ] {
            reject.metadata.submitted_refname = Some(invalid.to_string());
            assert_eq!(
                reject.validate(),
                Err(GitAuditError::new("invalid_refname")),
                "{invalid:?}"
            );
        }
        let submitted_256 = format!("refs/heads/{}", "a".repeat(256 - "refs/heads/".len()));
        assert_eq!(submitted_256.len(), 256);
        reject.metadata.submitted_refname = Some(submitted_256);
        reject.validate()?;
        let submitted_257 = format!("refs/heads/{}", "a".repeat(257 - "refs/heads/".len()));
        reject.metadata.submitted_refname = Some(submitted_257);
        assert_eq!(
            reject.validate(),
            Err(GitAuditError::new("invalid_refname"))
        );
        Ok(())
    }

    #[test]
    fn errors_are_secret_free_and_hooks_behave_as_contract() -> TestResult {
        let mut invalid = valid_events()[0].clone();
        invalid.organization_id = "CANARY-secret-user@example.invalid".to_string();
        let error = match invalid.validate() {
            Ok(()) => return Err("expected validation error".into()),
            Err(error) => error,
        };
        assert_eq!(error.code, "invalid_uuid_v7");
        for rendered in [format!("{error:?}"), format!("{error}")] {
            assert!(!rendered.contains("CANARY"));
            assert!(!rendered.contains("user@example.invalid"));
        }
        let _: &dyn std::error::Error = &error;

        let mut bad_refname = valid_events()[0].clone();
        bad_refname.metadata.expected_refname =
            Some("refs/heads/CANARY-secret-user@example.invalid".to_string());
        let mut bad_submitted = valid_events()[1].clone();
        bad_submitted.metadata.submitted_refname =
            Some("refs/heads/CANARY-secret-user@example.invalid".to_string());
        let mut bad_oid = valid_events()[0].clone();
        bad_oid.metadata.commit_oid = Some("CANARY0123456789abcdef0123456789abcdef01".to_string());
        let mut bad_timestamp = valid_events()[7].clone();
        bad_timestamp.metadata.verify_until =
            Some("CANARY-secret-user@example.invalid".to_string());
        for (event, expected_code) in [
            (bad_refname, "invalid_refname"),
            (bad_submitted, "invalid_refname"),
            (bad_oid, "invalid_commit_oid"),
            (bad_timestamp, "invalid_verify_until"),
        ] {
            let error = match event.validate() {
                Ok(()) => return Err("expected validation error".into()),
                Err(error) => error,
            };
            assert_eq!(error.code, expected_code);
            for rendered in [format!("{error:?}"), format!("{error}")] {
                assert!(!rendered.contains("CANARY"));
                assert!(!rendered.contains("user@example.invalid"));
            }
        }

        let hook = NoopGitAuditHook;
        let event = &valid_events()[6];
        assert_eq!(hook.emit(event), Ok(()));
        assert_eq!(format!("{hook:?}"), "NoopGitAuditHook");
        let _copy = hook;
        let _cloned = hook;

        struct FailingHook;
        impl GitAuditHook for FailingHook {
            fn emit(&self, _event: &GitAuditEvent) -> Result<(), GitAuditError> {
                Err(GitAuditError::new("sink_unavailable"))
            }
        }
        let hook: std::sync::Arc<dyn GitAuditHook> = std::sync::Arc::new(FailingHook);
        assert_eq!(
            hook.emit(event),
            Err(GitAuditError::new("sink_unavailable"))
        );
        Ok(())
    }

    const METADATA_FIELD_NAMES: [&str; 14] = [
        "repository_id",
        "run_id",
        "attempt",
        "fencing_token",
        "change_set_id",
        "expected_refname",
        "submitted_refname",
        "reason_code",
        "key_id",
        "algorithm",
        "key_status",
        "verify_until",
        "commit_oid",
        "destination_class",
    ];

    fn present_field_names(metadata: &GitAuditMetadata) -> Vec<&'static str> {
        let mut present = Vec::new();
        if metadata.repository_id.is_some() {
            present.push("repository_id");
        }
        if metadata.run_id.is_some() {
            present.push("run_id");
        }
        if metadata.attempt.is_some() {
            present.push("attempt");
        }
        if metadata.fencing_token.is_some() {
            present.push("fencing_token");
        }
        if metadata.change_set_id.is_some() {
            present.push("change_set_id");
        }
        if metadata.expected_refname.is_some() {
            present.push("expected_refname");
        }
        if metadata.submitted_refname.is_some() {
            present.push("submitted_refname");
        }
        if metadata.reason_code.is_some() {
            present.push("reason_code");
        }
        if metadata.key_id.is_some() {
            present.push("key_id");
        }
        if metadata.algorithm.is_some() {
            present.push("algorithm");
        }
        if metadata.key_status.is_some() {
            present.push("key_status");
        }
        if metadata.verify_until.is_some() {
            present.push("verify_until");
        }
        if metadata.commit_oid.is_some() {
            present.push("commit_oid");
        }
        if metadata.destination_class.is_some() {
            present.push("destination_class");
        }
        present
    }

    fn clear_metadata_field(metadata: &mut GitAuditMetadata, field: &str) {
        match field {
            "repository_id" => metadata.repository_id = None,
            "run_id" => metadata.run_id = None,
            "attempt" => metadata.attempt = None,
            "fencing_token" => metadata.fencing_token = None,
            "change_set_id" => metadata.change_set_id = None,
            "expected_refname" => metadata.expected_refname = None,
            "submitted_refname" => metadata.submitted_refname = None,
            "reason_code" => metadata.reason_code = None,
            "key_id" => metadata.key_id = None,
            "algorithm" => metadata.algorithm = None,
            "key_status" => metadata.key_status = None,
            "verify_until" => metadata.verify_until = None,
            "commit_oid" => metadata.commit_oid = None,
            "destination_class" => metadata.destination_class = None,
            _ => {}
        }
    }

    fn set_metadata_field(metadata: &mut GitAuditMetadata, field: &str) {
        match field {
            "repository_id" => metadata.repository_id = Some(REPOSITORY_ID.to_string()),
            "run_id" => metadata.run_id = Some(RUN_ID.to_string()),
            "attempt" => metadata.attempt = Some(7),
            "fencing_token" => metadata.fencing_token = Some(7),
            "change_set_id" => metadata.change_set_id = Some(CHANGE_SET_ID.to_string()),
            "expected_refname" => metadata.expected_refname = Some(EXPECTED_REFNAME.to_string()),
            "submitted_refname" => {
                metadata.submitted_refname = Some("refs/heads/feature".to_string())
            }
            "reason_code" => metadata.reason_code = Some(GitAuditReasonCode::BindingMismatch),
            "key_id" => metadata.key_id = Some(KEY_ID.to_string()),
            "algorithm" => metadata.algorithm = Some(GitAuditAlgorithm::Ed25519Sha512),
            "key_status" => metadata.key_status = Some(GitAuditKeyStatus::Active),
            "verify_until" => metadata.verify_until = Some(VERIFY_UNTIL.to_string()),
            "commit_oid" => metadata.commit_oid = Some(COMMIT_OID.to_string()),
            "destination_class" => {
                metadata.destination_class = Some(GitAuditDestinationClass::Prohibited)
            }
            _ => {}
        }
    }

    #[test]
    fn per_action_metadata_subset_matrix_is_exact() -> TestResult {
        let rules: [(GitAuditAction, &[&str], &[&str]); 11] = [
            (
                GitAuditAction::GitGatewayPushAccept,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "commit_oid",
                ],
                &[],
            ),
            (
                GitAuditAction::GitGatewayPushReject,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "reason_code",
                ],
                &["submitted_refname", "commit_oid"],
            ),
            (
                GitAuditAction::GitGatewayLeaseRefuse,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "reason_code",
                ],
                &[],
            ),
            (
                GitAuditAction::GitGatewaySignatureRefuse,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "commit_oid",
                    "reason_code",
                ],
                &["key_id", "key_status", "verify_until"],
            ),
            (
                GitAuditAction::SshSigningSign,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "key_id",
                    "algorithm",
                    "key_status",
                ],
                &[],
            ),
            (
                GitAuditAction::SshSigningRefuse,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "change_set_id",
                    "expected_refname",
                    "reason_code",
                ],
                &["key_id", "key_status", "verify_until"],
            ),
            (
                GitAuditAction::SshBotKeyGenerate,
                &["key_id", "algorithm", "key_status"],
                &[],
            ),
            (
                GitAuditAction::SshBotKeyRotate,
                &["key_id", "algorithm", "key_status", "verify_until"],
                &[],
            ),
            (
                GitAuditAction::SshBotKeyRetire,
                &["key_id", "algorithm", "key_status"],
                &[],
            ),
            (
                GitAuditAction::SshBotKeyRevoke,
                &["key_id", "algorithm", "key_status"],
                &[],
            ),
            (
                GitAuditAction::GitLfsBlock,
                &[
                    "repository_id",
                    "run_id",
                    "attempt",
                    "fencing_token",
                    "destination_class",
                    "reason_code",
                ],
                &[],
            ),
        ];

        for (action, required, optional) in rules {
            let base = valid_events()
                .into_iter()
                .find(|event| event.action == action)
                .ok_or("missing valid event for action")?;
            base.validate()?;
            let present = present_field_names(&base.metadata);
            for field in required {
                assert!(present.contains(field), "{:?} missing {field}", action);
                let mut missing = base.clone();
                clear_metadata_field(&mut missing.metadata, field);
                assert!(
                    missing.validate().is_err(),
                    "{:?} accepted missing required {field}",
                    action
                );
            }
            for field in &present {
                assert!(
                    required.contains(field) || optional.contains(field),
                    "{:?} had unexpected {field}",
                    action
                );
            }
            for field in METADATA_FIELD_NAMES {
                if required.contains(&field) || optional.contains(&field) {
                    continue;
                }
                let mut extra = base.clone();
                set_metadata_field(&mut extra.metadata, field);
                assert!(
                    extra.validate().is_err(),
                    "{:?} accepted disallowed {field}",
                    action
                );
            }
        }
        Ok(())
    }
}
