//! Host-side Git gateway prototype (`XF-7`).
//!
//! The gateway validates `git-receive-pack` updates: strict expected refname,
//! no push options/tags/notes/deletes, fast-forward only, trusted commit
//! identities and signatures, an open `ChangeSet`, and an active fencing
//! epoch. It then publishes with an authenticated `--force-with-lease` push
//! to the upstream remote, serialized by a per-repository lock.
//!
//! The spike wires the validation into a real `git receive-pack` `pre-receive`
//! hook so integration tests exercise actual `git push` commands.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;
use xfeat_secrets::{
    ChangeSetState, CommitIdentity, CommitSignatureHeader, GitAuditAction, GitAuditDecision,
    GitAuditError, GitAuditEvent, GitAuditHook, GitAuditKeyStatus, GitAuditMetadata,
    GitAuditReasonCode, GitAuditResourceType, GitCommitError, GitCommitSignatureError,
    PeerIdentity, SshBotKeyAlgorithm, SshBotKeyHashAlgorithm, SshBotKeyRecord, SshBotKeyStatus,
    SshBotKeyVerificationError, SshBotKeyVerificationSet, TransportPeer, base64_decode,
    base64_encode, decode_sshsig_armor, parse_git_commit, sshsig_embedded_public_key_blob,
    verify_git_commit_signature,
};

use crate::GitError;
use crate::branch::{
    BranchMetadataRejection, RepositoryBranchMetadata, is_canonical_uuid_v7,
    is_forbidden_namespace, is_git_oid, is_strict_refname, is_valid_branch_repository_token_syntax,
    is_valid_repository_slug, resolve_repository_branch,
};
use crate::pack_staging::{PackStager, StagingCancellation, ValidatedPackStaging};
use crate::pkt_line::{AdmittedReceivePack, CapabilitySet, PktLineLimits, ProtocolRejection};

/// The all-zero Git object ID used for branch creation and deletion.
pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";
/// Gateway config file name read by the hook when no explicit path is supplied.
pub const GATEWAY_CONFIG_FILE: &str = "xf7-gateway.conf";
/// Serialized lock directory used to order upstream pushes.
const PUSH_LOCK_DIR: &str = "xf7-push.lock";
const PUSH_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Host-trusted configuration for one gateway binding.
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    pub organization_id: String,
    pub repository_id: String,
    pub task_id: String,
    pub run_id: String,
    pub slug: String,
    pub branch_repository_token: String,
    /// Zero-based `run_queue.attempt` (`0` on first attempt).
    pub attempt: u32,
    /// Short expected branch name (`agent/...`), derived from metadata.
    pub expected_branch_name: String,
    /// Full expected refname (`refs/heads/agent/...`), derived from metadata.
    pub expected_refname: String,
    /// Base commit of the task branch used for ancestry and pushed-commit validation.
    pub base_oid: String,
    /// Upstream OID observed before the push; used as the `--force-with-lease` value.
    pub expected_upstream_oid: String,
    /// Upstream bare repository path/URL used by the host-only publishing push.
    pub upstream_path: String,
    pub require_signed_commits: bool,
    pub change_set_id: String,
    pub change_set_state: ChangeSetState,
    /// Non-negative fencing epoch; peer tokens match its canonical decimal form.
    pub fencing_token: i64,
    pub peer_identity: PeerIdentity,
    pub trusted_author_identity: CommitIdentity,
    pub trusted_committer_identity: CommitIdentity,
    pub verification_time: DateTime<Utc>,
    pub verification_keys: SshBotKeyVerificationSet,
    pub rejected_verification_keys: Vec<SshBotKeyRecord>,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayConfig")
            .field("organization_id_present", &true)
            .field("repository_id_present", &true)
            .field("task_id_present", &true)
            .field("run_id_present", &true)
            .field("slug_present", &true)
            .field("branch_repository_token_present", &true)
            .field("attempt_present", &true)
            .field("expected_branch_name_present", &true)
            .field("expected_refname_present", &true)
            .field(
                "verification_key_count",
                &self.verification_keys.keys().count(),
            )
            .field("verification_time_present", &true)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKey {
    Version,
    OrganizationId,
    RepositoryId,
    TaskId,
    RunId,
    Slug,
    BranchRepositoryToken,
    Attempt,
    BaseOid,
    ExpectedUpstreamOid,
    UpstreamPath,
    RequireSignedCommits,
    ChangeSetId,
    ChangeSetState,
    FencingToken,
    PeerIdentity,
    TrustedAuthorIdentity,
    TrustedCommitterIdentity,
    VerificationTime,
    VerificationKey,
}

impl ConfigKey {
    fn parse(key: &str) -> Option<Self> {
        match key {
            "version" => Some(Self::Version),
            "organization_id" => Some(Self::OrganizationId),
            "repository_id" => Some(Self::RepositoryId),
            "task_id" => Some(Self::TaskId),
            "run_id" => Some(Self::RunId),
            "slug" => Some(Self::Slug),
            "branch_repository_token" => Some(Self::BranchRepositoryToken),
            "attempt" => Some(Self::Attempt),
            "base_oid" => Some(Self::BaseOid),
            "expected_upstream_oid" => Some(Self::ExpectedUpstreamOid),
            "upstream_path" => Some(Self::UpstreamPath),
            "require_signed_commits" => Some(Self::RequireSignedCommits),
            "change_set_id" => Some(Self::ChangeSetId),
            "change_set_state" => Some(Self::ChangeSetState),
            "fencing_token" => Some(Self::FencingToken),
            "peer_identity" => Some(Self::PeerIdentity),
            "trusted_author_identity" => Some(Self::TrustedAuthorIdentity),
            "trusted_committer_identity" => Some(Self::TrustedCommitterIdentity),
            "verification_time" => Some(Self::VerificationTime),
            "verification_key" => Some(Self::VerificationKey),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::OrganizationId => "organization_id",
            Self::RepositoryId => "repository_id",
            Self::TaskId => "task_id",
            Self::RunId => "run_id",
            Self::Slug => "slug",
            Self::BranchRepositoryToken => "branch_repository_token",
            Self::Attempt => "attempt",
            Self::BaseOid => "base_oid",
            Self::ExpectedUpstreamOid => "expected_upstream_oid",
            Self::UpstreamPath => "upstream_path",
            Self::RequireSignedCommits => "require_signed_commits",
            Self::ChangeSetId => "change_set_id",
            Self::ChangeSetState => "change_set_state",
            Self::FencingToken => "fencing_token",
            Self::PeerIdentity => "peer_identity",
            Self::TrustedAuthorIdentity => "trusted_author_identity",
            Self::TrustedCommitterIdentity => "trusted_committer_identity",
            Self::VerificationTime => "verification_time",
            Self::VerificationKey => "verification_key",
        }
    }
}

struct PendingVerificationKey {
    key_id: Uuid,
    signing_identity: CommitIdentity,
    public_key_blob: Vec<u8>,
    status: SshBotKeyStatus,
    verify_until: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct ConfigFields {
    version: Option<String>,
    organization_id: Option<String>,
    repository_id: Option<String>,
    task_id: Option<String>,
    run_id: Option<String>,
    slug: Option<String>,
    branch_repository_token: Option<String>,
    attempt: Option<u32>,
    base_oid: Option<String>,
    expected_upstream_oid: Option<String>,
    upstream_path: Option<String>,
    require_signed_commits: Option<bool>,
    change_set_id: Option<String>,
    change_set_state: Option<ChangeSetState>,
    fencing_token: Option<i64>,
    peer_identity: Option<PeerIdentity>,
    trusted_author_identity: Option<CommitIdentity>,
    trusted_committer_identity: Option<CommitIdentity>,
    verification_time: Option<DateTime<Utc>>,
    verification_keys: Vec<PendingVerificationKey>,
}

fn invalid_config(reason: &str) -> GitError {
    GitError::InvalidConfig(reason.to_string())
}

impl ConfigFields {
    fn apply(&mut self, key: ConfigKey, value: &str) -> Result<(), GitError> {
        match key {
            ConfigKey::Version => self.version = Some(value.to_string()),
            ConfigKey::OrganizationId => {
                if !is_canonical_uuid_v7(value) {
                    return Err(invalid_config("invalid organization_id"));
                }
                self.organization_id = Some(value.to_string());
            }
            ConfigKey::RepositoryId => {
                if !is_canonical_uuid_v7(value) {
                    return Err(invalid_config("invalid repository_id"));
                }
                self.repository_id = Some(value.to_string());
            }
            ConfigKey::TaskId => {
                if !is_canonical_uuid_v7(value) {
                    return Err(invalid_config("invalid task_id"));
                }
                self.task_id = Some(value.to_string());
            }
            ConfigKey::RunId => {
                if !is_canonical_uuid_v7(value) {
                    return Err(invalid_config("invalid run_id"));
                }
                self.run_id = Some(value.to_string());
            }
            ConfigKey::Slug => {
                if !is_valid_repository_slug(value) {
                    return Err(invalid_config("invalid slug"));
                }
                self.slug = Some(value.to_string());
            }
            ConfigKey::BranchRepositoryToken => {
                if !is_valid_branch_repository_token_syntax(value) {
                    return Err(invalid_config("invalid branch_repository_token"));
                }
                self.branch_repository_token = Some(value.to_string());
            }
            ConfigKey::Attempt => {
                self.attempt = Some(
                    parse_canonical_u32(value).ok_or_else(|| invalid_config("invalid attempt"))?,
                );
            }
            ConfigKey::BaseOid => {
                if !is_git_oid(value) {
                    return Err(invalid_config("invalid base OID"));
                }
                self.base_oid = Some(value.to_string());
            }
            ConfigKey::ExpectedUpstreamOid => {
                if !is_git_oid(value) {
                    return Err(invalid_config("invalid expected upstream OID"));
                }
                self.expected_upstream_oid = Some(value.to_string());
            }
            ConfigKey::UpstreamPath => {
                if value.is_empty() {
                    return Err(invalid_config("empty upstream path"));
                }
                self.upstream_path = Some(value.to_string());
            }
            ConfigKey::RequireSignedCommits => {
                self.require_signed_commits = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(invalid_config("invalid require_signed_commits")),
                });
            }
            ConfigKey::ChangeSetId => {
                if !is_canonical_uuid_v7(value) {
                    return Err(invalid_config("invalid change_set_id"));
                }
                self.change_set_id = Some(value.to_string());
            }
            ConfigKey::ChangeSetState => {
                self.change_set_state = Some(parse_change_set_state(value)?);
            }
            ConfigKey::FencingToken => {
                self.fencing_token = Some(
                    parse_canonical_nonnegative_i64(value)
                        .ok_or_else(|| invalid_config("invalid fencing_token"))?,
                );
            }
            ConfigKey::PeerIdentity => {
                self.peer_identity = Some(parse_peer_identity(value)?);
            }
            ConfigKey::TrustedAuthorIdentity => {
                self.trusted_author_identity = Some(parse_config_identity_value(
                    value,
                    "invalid trusted_author_identity",
                )?);
            }
            ConfigKey::TrustedCommitterIdentity => {
                self.trusted_committer_identity = Some(parse_config_identity_value(
                    value,
                    "invalid trusted_committer_identity",
                )?);
            }
            ConfigKey::VerificationTime => {
                self.verification_time = Some(
                    parse_rfc3339_utc_z(value)
                        .ok_or_else(|| invalid_config("invalid verification_time"))?,
                );
            }
            ConfigKey::VerificationKey => {
                self.verification_keys
                    .push(parse_pending_verification_key(value)?);
            }
        }
        Ok(())
    }
}

fn validate_gateway_identity(identity: &CommitIdentity) -> bool {
    is_config_safe_identity_part(&identity.name)
        && is_config_safe_identity_part(&identity.email)
        && CommitIdentity::new(identity.name.clone(), identity.email.clone()).is_ok()
}

fn validate_verification_keys(config: &GatewayConfig) -> Result<(), GitError> {
    let organization_id = parse_canonical_uuid_v7(&config.organization_id)
        .ok_or_else(|| invalid_config("invalid organization_id"))?;
    if config.verification_keys.organization_id() != organization_id {
        return Err(invalid_config(
            "verification_keys organization_id does not match",
        ));
    }
    if config.verification_keys.evaluated_at() != config.verification_time {
        return Err(invalid_config(
            "verification_keys evaluated_at does not match verification_time",
        ));
    }
    let mut key_ids = BTreeSet::new();
    let mut public_keys = BTreeSet::new();
    for record in config.verification_keys.keys() {
        record
            .validate()
            .map_err(|_| invalid_config("invalid verification_keys record"))?;
        if record.organization_id != organization_id {
            return Err(invalid_config(
                "verification_keys organization_id does not match",
            ));
        }
        if !record
            .status
            .is_allowed(record.verify_until, config.verification_time)
        {
            return Err(invalid_config(
                "verification_keys record is not allowed at verification_time",
            ));
        }
        if !key_ids.insert(record.key_id) || !public_keys.insert(record.public_key_blob.clone()) {
            return Err(invalid_config("duplicate verification_key"));
        }
    }
    let mut previous_key_id: Option<String> = None;
    for record in &config.rejected_verification_keys {
        record
            .validate()
            .map_err(|_| invalid_config("invalid rejected_verification_keys record"))?;
        if record.organization_id != organization_id {
            return Err(invalid_config(
                "rejected_verification_keys organization_id does not match",
            ));
        }
        if record
            .status
            .is_allowed(record.verify_until, config.verification_time)
        {
            return Err(invalid_config(
                "rejected_verification_keys record is allowed at verification_time",
            ));
        }
        if !key_ids.insert(record.key_id) || !public_keys.insert(record.public_key_blob.clone()) {
            return Err(invalid_config("duplicate verification_key"));
        }
        let current_key_id = record.key_id.to_string();
        if previous_key_id
            .as_deref()
            .is_some_and(|previous| previous >= current_key_id.as_str())
        {
            return Err(invalid_config(
                "rejected_verification_keys are not sorted by key_id",
            ));
        }
        previous_key_id = Some(current_key_id);
    }
    Ok(())
}

impl GatewayConfig {
    pub fn validate(&self) -> Result<(), GitError> {
        if self.organization_id.is_empty()
            || self.repository_id.is_empty()
            || self.run_id.is_empty()
            || self.change_set_id.is_empty()
        {
            return Err(GitError::InvalidConfig(
                "empty organization/repository/run/change_set/fencing field".to_string(),
            ));
        }
        if !is_canonical_uuid_v7(&self.organization_id) {
            return Err(invalid_config("invalid organization_id"));
        }
        if !is_canonical_uuid_v7(&self.repository_id) {
            return Err(invalid_config("invalid repository_id"));
        }
        if !is_canonical_uuid_v7(&self.run_id) {
            return Err(invalid_config("invalid run_id"));
        }
        if !is_canonical_uuid_v7(&self.change_set_id) {
            return Err(invalid_config("invalid change_set_id"));
        }
        if self.fencing_token < 0 {
            return Err(invalid_config("invalid fencing token"));
        }
        let metadata = RepositoryBranchMetadata {
            task_id: self.task_id.clone(),
            run_id: self.run_id.clone(),
            attempt: self.attempt,
            repository_id: self.repository_id.clone(),
            slug: self.slug.clone(),
            branch_repository_token: self.branch_repository_token.clone(),
            base_oid: self.base_oid.clone(),
            upstream_url: self.upstream_path.clone(),
        };
        let resolved = resolve_repository_branch(&metadata)
            .map_err(|rejection| map_branch_metadata_rejection(rejection, &self.upstream_path))?;
        if resolved.expected_branch_name != self.expected_branch_name
            || resolved.expected_refname != self.expected_refname
        {
            return Err(invalid_config("invalid expected_refname"));
        }
        if !is_git_oid(&self.expected_upstream_oid) {
            return Err(invalid_config("invalid expected upstream OID"));
        }
        if !validate_gateway_identity(&self.trusted_author_identity) {
            return Err(invalid_config("invalid trusted author identity"));
        }
        if !validate_gateway_identity(&self.trusted_committer_identity) {
            return Err(invalid_config("invalid trusted committer identity"));
        }
        validate_verification_keys(self)?;
        Ok(())
    }

    /// Admits one `git-receive-pack` command list and emits a best-effort
    /// `git_gateway.push_reject` audit event for every rejection.
    pub fn admit_receive_pack<R: Read>(
        &self,
        reader: R,
        advertised: &CapabilitySet,
        limits: &PktLineLimits,
        audit_hook: &dyn GitAuditHook,
    ) -> Result<AdmittedReceivePack<R>, GitError> {
        self.validate()?;
        match crate::pkt_line::admit_receive_pack(
            reader,
            &self.expected_refname,
            advertised,
            limits,
        ) {
            Ok(admitted) => Ok(admitted),
            Err(rejection) => {
                emit_protocol_push_reject(self, &rejection, audit_hook);
                Err(GitError::ProtocolViolation(rejection))
            }
        }
    }

    /// Consumes one #195 admitted command list and stages/validates its raw pack
    /// stream in an isolated organization-scoped temporary object store.
    ///
    /// Emits one best-effort `git_gateway.push_reject` with
    /// `reason_code = pack_rejected` for every `PackRejected` staging failure;
    /// returns `GitError::PackStaging(error)`. Configuration, host-Git,
    /// staging-I/O and pack-reader I/O errors emit no event.
    pub fn stage_admitted_pack<R: Read>(
        &self,
        admitted: AdmittedReceivePack<R>,
        stager: &PackStager,
        cancellation: &StagingCancellation,
        audit_hook: &dyn GitAuditHook,
    ) -> Result<ValidatedPackStaging, GitError> {
        self.validate()?;
        let pack_stream = admitted.into_pack_stream();
        match stager.stage_pack_stream(&self.organization_id, pack_stream, cancellation) {
            Ok(staged) => Ok(staged),
            Err(error) => {
                if error.is_push_rejection() {
                    emit_pack_push_reject(self, audit_hook);
                }
                Err(GitError::PackStaging(error))
            }
        }
    }

    /// Checks the authenticated transport peer and fencing epoch before any push handling.
    pub fn allows_peer(&self, peer: &TransportPeer) -> Result<(), GitError> {
        if peer.identity != self.peer_identity {
            return Err(GitError::BindingMismatch("peer identity"));
        }
        if peer.fencing_token != self.fencing_token.to_string() {
            return Err(GitError::BindingMismatch("fencing token"));
        }
        Ok(())
    }

    /// Serializes this configuration in deterministic v1 text form.
    ///
    /// `verification_key` lines do not encode `created_at`/`updated_at`. On
    /// [`GatewayConfig::from_text`] both timestamps are normalized to
    /// `verification_time`, so parsed configs equal the original only when
    /// record timestamps already equal `verification_time`.
    pub fn to_text(&self) -> String {
        let fields = [
            (ConfigKey::Version, "1".to_string()),
            (ConfigKey::OrganizationId, self.organization_id.clone()),
            (ConfigKey::RepositoryId, self.repository_id.clone()),
            (ConfigKey::TaskId, self.task_id.clone()),
            (ConfigKey::RunId, self.run_id.clone()),
            (ConfigKey::Slug, self.slug.clone()),
            (
                ConfigKey::BranchRepositoryToken,
                self.branch_repository_token.clone(),
            ),
            (ConfigKey::Attempt, self.attempt.to_string()),
            (ConfigKey::BaseOid, self.base_oid.clone()),
            (
                ConfigKey::ExpectedUpstreamOid,
                self.expected_upstream_oid.clone(),
            ),
            (ConfigKey::UpstreamPath, self.upstream_path.clone()),
            (
                ConfigKey::RequireSignedCommits,
                if self.require_signed_commits {
                    "true".to_string()
                } else {
                    "false".to_string()
                },
            ),
            (ConfigKey::ChangeSetId, self.change_set_id.clone()),
            (
                ConfigKey::ChangeSetState,
                format_change_set_state(self.change_set_state).to_string(),
            ),
            (ConfigKey::FencingToken, self.fencing_token.to_string()),
            (
                ConfigKey::PeerIdentity,
                format_peer_identity(&self.peer_identity),
            ),
            (
                ConfigKey::TrustedAuthorIdentity,
                format_identity_value(&self.trusted_author_identity),
            ),
            (
                ConfigKey::TrustedCommitterIdentity,
                format_identity_value(&self.trusted_committer_identity),
            ),
            (
                ConfigKey::VerificationTime,
                format_rfc3339_utc(self.verification_time),
            ),
        ];
        let mut output = String::new();
        for (key, value) in fields {
            output.push_str(key.name());
            output.push('=');
            output.push_str(&value);
            output.push('\n');
        }
        let mut records: Vec<&SshBotKeyRecord> = self.verification_keys.keys().collect();
        records.extend(self.rejected_verification_keys.iter());
        records.sort_by_key(|record| record.key_id.to_string());
        for record in records {
            output.push_str(ConfigKey::VerificationKey.name());
            output.push('=');
            output.push_str(&format_verification_key(record));
            output.push('\n');
        }
        output
    }

    /// Parses deterministic v1 config text.
    ///
    /// Every `verification_key` record is assigned `created_at` and
    /// `updated_at` equal to `verification_time`; original record timestamps
    /// are not representable in v1 text and are normalized on parse.
    pub fn from_text(text: &str) -> Result<Self, GitError> {
        if text
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\n') || byte == 0x7f)
        {
            return Err(invalid_config("invalid config value"));
        }
        let mut fields = ConfigFields::default();
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (key_text, value) = line
                .split_once('=')
                .ok_or_else(|| invalid_config("missing '=' in config line"))?;
            let key =
                ConfigKey::parse(key_text).ok_or_else(|| invalid_config("unknown config key"))?;
            fields.apply(key, value)?;
        }
        if fields.version.as_deref() != Some("1") {
            return Err(invalid_config("unsupported config version"));
        }
        let organization_id = required(fields.organization_id, "organization_id")?;
        let repository_id = required(fields.repository_id, "repository_id")?;
        let task_id = required(fields.task_id, "task_id")?;
        let run_id = required(fields.run_id, "run_id")?;
        let slug = required(fields.slug, "slug")?;
        let branch_repository_token =
            required(fields.branch_repository_token, "branch_repository_token")?;
        let attempt = required(fields.attempt, "attempt")?;
        let base_oid = required(fields.base_oid, "base_oid")?;
        let expected_upstream_oid =
            required(fields.expected_upstream_oid, "expected_upstream_oid")?;
        let upstream_path = required(fields.upstream_path, "upstream_path")?;
        let require_signed_commits =
            required(fields.require_signed_commits, "require_signed_commits")?;
        let change_set_id = required(fields.change_set_id, "change_set_id")?;
        let change_set_state = required(fields.change_set_state, "change_set_state")?;
        let fencing_token = required(fields.fencing_token, "fencing_token")?;
        let peer_identity = required(fields.peer_identity, "peer_identity")?;
        let trusted_author_identity =
            required(fields.trusted_author_identity, "trusted_author_identity")?;
        let trusted_committer_identity = required(
            fields.trusted_committer_identity,
            "trusted_committer_identity",
        )?;
        let verification_time = required(fields.verification_time, "verification_time")?;
        let organization_uuid = parse_canonical_uuid_v7(&organization_id)
            .ok_or_else(|| invalid_config("invalid organization_id"))?;
        let metadata = RepositoryBranchMetadata {
            task_id: task_id.clone(),
            run_id: run_id.clone(),
            attempt,
            repository_id: repository_id.clone(),
            slug: slug.clone(),
            branch_repository_token: branch_repository_token.clone(),
            base_oid: base_oid.clone(),
            upstream_url: upstream_path.clone(),
        };
        let resolved = resolve_repository_branch(&metadata)
            .map_err(|rejection| map_branch_metadata_rejection(rejection, &upstream_path))?;
        let mut key_ids = BTreeSet::new();
        let mut public_keys = BTreeSet::new();
        let mut allowed_records = Vec::new();
        let mut rejected_records = Vec::new();
        for pending in fields.verification_keys {
            if !key_ids.insert(pending.key_id)
                || !public_keys.insert(pending.public_key_blob.clone())
            {
                return Err(invalid_config("duplicate verification_key"));
            }
            let record = SshBotKeyRecord {
                organization_id: organization_uuid,
                key_id: pending.key_id,
                signing_identity: pending.signing_identity,
                public_key_blob: pending.public_key_blob,
                algorithm: SshBotKeyAlgorithm::Ed25519,
                sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
                status: pending.status,
                verify_until: pending.verify_until,
                created_at: verification_time,
                updated_at: verification_time,
            };
            record
                .validate()
                .map_err(|_| invalid_config("invalid verification_key"))?;
            if record
                .status
                .is_allowed(record.verify_until, verification_time)
            {
                allowed_records.push(record);
            } else {
                rejected_records.push(record);
            }
        }
        let verification_keys = SshBotKeyVerificationSet::from_records(
            organization_uuid,
            verification_time,
            allowed_records,
        )
        .map_err(|_| invalid_config("invalid verification_key"))?;
        rejected_records.sort_by_key(|record| record.key_id.to_string());
        let config = Self {
            organization_id,
            repository_id,
            task_id,
            run_id,
            slug,
            branch_repository_token,
            attempt,
            expected_branch_name: resolved.expected_branch_name,
            expected_refname: resolved.expected_refname,
            base_oid: resolved.base_oid,
            expected_upstream_oid,
            upstream_path,
            require_signed_commits,
            change_set_id,
            change_set_state,
            fencing_token,
            peer_identity,
            trusted_author_identity,
            trusted_committer_identity,
            verification_time,
            verification_keys,
            rejected_verification_keys: rejected_records,
        };
        config.validate()?;
        Ok(config)
    }
}

fn parse_change_set_state(value: &str) -> Result<ChangeSetState, GitError> {
    match value {
        "open" => Ok(ChangeSetState::Open),
        "closed" => Ok(ChangeSetState::Closed),
        "superseded" => Ok(ChangeSetState::Superseded),
        _ => Err(GitError::InvalidConfig(
            "invalid change_set_state".to_string(),
        )),
    }
}

fn format_change_set_state(state: ChangeSetState) -> &'static str {
    match state {
        ChangeSetState::Open => "open",
        ChangeSetState::Closed => "closed",
        ChangeSetState::Superseded => "superseded",
    }
}

fn parse_peer_identity(value: &str) -> Result<PeerIdentity, GitError> {
    if let Some(guest_cid) = value.strip_prefix("vsock:") {
        let parsed = guest_cid
            .parse::<u32>()
            .map_err(|_| GitError::InvalidConfig("invalid vsock peer CID".to_string()))?;
        Ok(PeerIdentity::VsockGuestCid(parsed))
    } else if let Some(gateway_uid) = value.strip_prefix("unix-uid:") {
        let parsed = gateway_uid
            .parse::<u32>()
            .map_err(|_| GitError::InvalidConfig("invalid unix peer UID".to_string()))?;
        Ok(PeerIdentity::UnixGatewayUid(parsed))
    } else if let Some(token) = value.strip_prefix("token:") {
        if token.is_empty() {
            return Err(GitError::InvalidConfig("empty gateway token".to_string()));
        }
        Ok(PeerIdentity::IsolatedGatewayToken(token.to_string()))
    } else {
        Err(GitError::InvalidConfig(
            "invalid peer_identity encoding".to_string(),
        ))
    }
}

fn format_peer_identity(peer_identity: &PeerIdentity) -> String {
    match peer_identity {
        PeerIdentity::VsockGuestCid(guest_cid) => format!("vsock:{guest_cid}"),
        PeerIdentity::UnixGatewayUid(gateway_uid) => format!("unix-uid:{gateway_uid}"),
        PeerIdentity::IsolatedGatewayToken(token) => format!("token:{token}"),
    }
}

fn required<T>(value: Option<T>, key: &str) -> Result<T, GitError> {
    value.ok_or_else(|| GitError::InvalidConfig(format!("missing config key: {key}")))
}

fn parse_canonical_u32(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if value.len() > 1 && value.starts_with('0') {
        return None;
    }
    value.parse::<u32>().ok()
}

fn map_branch_metadata_rejection(
    rejection: BranchMetadataRejection,
    upstream_path: &str,
) -> GitError {
    match rejection {
        BranchMetadataRejection::InvalidUpstreamUrl => {
            if upstream_path.is_empty() {
                invalid_config("empty upstream path")
            } else {
                invalid_config("invalid upstream URL")
            }
        }
        other => invalid_config(other.reason()),
    }
}

fn parse_canonical_nonnegative_i64(value: &str) -> Option<i64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if value.len() > 1 && value.starts_with('0') {
        return None;
    }
    value.parse::<i64>().ok()
}

fn parse_rfc3339_utc_z(value: &str) -> Option<DateTime<Utc>> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || !value.ends_with('Z') {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    for index in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[index].is_ascii_digit() {
            return None;
        }
    }
    if bytes.len() > 20 {
        if bytes[19] != b'.' {
            return None;
        }
        let fraction = &bytes[20..bytes.len() - 1];
        if fraction.is_empty()
            || fraction.len() > 9
            || !fraction.iter().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
    }
    let two_digits = |offset: usize| -> u32 {
        u32::from(bytes[offset] - b'0') * 10 + u32::from(bytes[offset + 1] - b'0')
    };
    if two_digits(11) > 23 || two_digits(14) > 59 || two_digits(17) > 59 {
        return None;
    }
    let parsed = DateTime::parse_from_rfc3339(value).ok()?;
    if parsed.offset().local_minus_utc() != 0 {
        return None;
    }
    Some(parsed.with_timezone(&Utc))
}

fn format_rfc3339_utc(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn format_identity_value(identity: &CommitIdentity) -> String {
    format!("{}|{}", identity.name, identity.email)
}

fn format_verification_key(record: &SshBotKeyRecord) -> String {
    let verify_until = record
        .verify_until
        .map(format_rfc3339_utc)
        .unwrap_or_else(|| "-".to_string());
    format!(
        "{}|{}|{}|{}|{}|{}",
        record.key_id,
        record.signing_identity.name,
        record.signing_identity.email,
        base64_encode(&record.public_key_blob),
        record.status.as_str(),
        verify_until
    )
}

fn decode_canonical_base64(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {}
            b'=' => {
                if index < bytes.len() - 2 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let decoded = base64_decode(value).ok()?;
    if base64_encode(&decoded) != value {
        return None;
    }
    Some(decoded)
}

fn is_config_safe_identity_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || matches!(byte, b'|' | b'=' | b'<' | b'>'))
}

fn parse_config_identity_value(
    value: &str,
    static_reason: &'static str,
) -> Result<CommitIdentity, GitError> {
    let mut parts = value.split('|');
    let (Some(name), Some(email)) = (parts.next(), parts.next()) else {
        return Err(invalid_config(static_reason));
    };
    if parts.next().is_some()
        || !is_config_safe_identity_part(name)
        || !is_config_safe_identity_part(email)
    {
        return Err(invalid_config(static_reason));
    }
    CommitIdentity::new(name, email).map_err(|_| invalid_config(static_reason))
}

fn parse_pending_verification_key(value: &str) -> Result<PendingVerificationKey, GitError> {
    let parts: Vec<&str> = value.split('|').collect();
    if parts.len() != 6 || parts.iter().any(|part| part.is_empty()) {
        return Err(invalid_config("invalid verification_key"));
    }
    let key_id = parse_canonical_uuid_v7(parts[0])
        .ok_or_else(|| invalid_config("invalid verification_key"))?;
    let name = parts[1];
    let email = parts[2];
    if !is_config_safe_identity_part(name) || !is_config_safe_identity_part(email) {
        return Err(invalid_config("invalid verification_key"));
    }
    let signing_identity =
        CommitIdentity::new(name, email).map_err(|_| invalid_config("invalid verification_key"))?;
    let public_key_blob = decode_canonical_base64(parts[3])
        .ok_or_else(|| invalid_config("invalid verification_key"))?;
    let status = match parts[4] {
        "active" => SshBotKeyStatus::Active,
        "verify_only" => SshBotKeyStatus::VerifyOnly,
        "retired" => SshBotKeyStatus::Retired,
        "revoked" => SshBotKeyStatus::Revoked,
        _ => return Err(invalid_config("invalid verification_key")),
    };
    let verify_until = match status {
        SshBotKeyStatus::VerifyOnly => Some(
            parse_rfc3339_utc_z(parts[5])
                .ok_or_else(|| invalid_config("invalid verification_key verify_until"))?,
        ),
        SshBotKeyStatus::Active | SshBotKeyStatus::Retired | SshBotKeyStatus::Revoked => {
            if parts[5] != "-" {
                return Err(invalid_config("invalid verification_key verify_until"));
            }
            None
        }
    };
    Ok(PendingVerificationKey {
        key_id,
        signing_identity,
        public_key_blob,
        status,
        verify_until,
    })
}

fn parse_canonical_uuid_v7(value: &str) -> Option<Uuid> {
    if !is_canonical_uuid_v7(value) {
        return None;
    }
    Uuid::parse_str(value).ok()
}

/// Parses one `pre-receive` line: `old-oid new-oid refname`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub old_oid: String,
    pub new_oid: String,
    pub refname: String,
}

pub fn parse_ref_update_line(line: &str) -> Result<RefUpdate, GitError> {
    let mut parts = line.split_whitespace();
    let old_oid = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing old OID".to_string()))?;
    let new_oid = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing new OID".to_string()))?;
    let refname = parts
        .next()
        .ok_or_else(|| GitError::InvalidRefname("missing refname".to_string()))?;
    if parts.next().is_some() || !is_git_oid(old_oid) || !is_git_oid(new_oid) {
        return Err(GitError::InvalidRefname(
            "malformed receive-pack line".to_string(),
        ));
    }
    Ok(RefUpdate {
        old_oid: old_oid.to_string(),
        new_oid: new_oid.to_string(),
        refname: refname.to_string(),
    })
}

fn validate_publication_preconditions(
    config: &GatewayConfig,
    push_options: &[String],
) -> Result<(), GitError> {
    config.validate()?;
    if config.change_set_state != ChangeSetState::Open {
        return Err(GitError::ProtectedRef(
            "ChangeSet is not open for publication".to_string(),
        ));
    }
    if !push_options.is_empty() {
        return Err(GitError::PushOptionsRejected);
    }
    Ok(())
}

fn update_base<'a>(config: &'a GatewayConfig, update: &'a RefUpdate) -> &'a str {
    if update.old_oid == ZERO_OID {
        config.base_oid.as_str()
    } else {
        update.old_oid.as_str()
    }
}

/// Validates a push update without touching refs. Performs fast-forward checks with Git.
pub fn validate_push_update(
    repository: &Path,
    config: &GatewayConfig,
    update: &RefUpdate,
    push_options: &[String],
) -> Result<(), GitError> {
    validate_publication_preconditions(config, push_options)?;
    if is_forbidden_namespace(&update.refname) || !is_strict_refname(&update.refname) {
        return Err(GitError::ProtectedRef(update.refname.clone()));
    }
    if update.refname != config.expected_refname {
        return Err(GitError::RefMappingMismatch {
            expected: config.expected_refname.clone(),
            actual: update.refname.clone(),
        });
    }
    if update.new_oid == ZERO_OID {
        return Err(GitError::DeletionRejected);
    }
    if update.old_oid == update.new_oid {
        return Err(GitError::NonFastForward("empty update".to_string()));
    }
    let base = update_base(config, update);
    if !run_git_ok(
        repository,
        &["merge-base", "--is-ancestor", base, &update.new_oid],
    )? {
        return Err(GitError::NonFastForward(format!(
            "{base} is not an ancestor of {}",
            update.new_oid
        )));
    }
    if update.new_oid == base {
        return Err(GitError::NonFastForward(
            "no new commit above task base".to_string(),
        ));
    }
    Ok(())
}

/// Validates every commit in the pushed range for trusted identity and bot signature.
pub fn validate_pushed_commits(
    repository: &Path,
    config: &GatewayConfig,
    update: &RefUpdate,
    audit_hook: &dyn GitAuditHook,
) -> Result<Vec<String>, GitError> {
    let base = update_base(config, update);
    let range = format!("{base}..{}", update.new_oid);
    let output = run_git(repository, &["rev-list", "--reverse", &range])?;
    let mut oids = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        if !is_git_oid(line) {
            return Err(GitError::InvalidRefname(format!(
                "invalid commit OID from rev-list: {line}"
            )));
        }
        oids.push(line.to_string());
    }
    if oids.is_empty() {
        return Err(GitError::NonFastForward(
            "push range contains no commits".to_string(),
        ));
    }
    for oid in &oids {
        let raw = run_git_bytes(repository, &["cat-file", "commit", oid])?;
        validate_commit_object(config, oid, &raw, audit_hook)?;
    }
    Ok(oids)
}

/// Parsed raw commit used by the gateway (signature is optional and extracted).
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: CommitIdentity,
    pub committer: CommitIdentity,
    pub unsigned_payload: Vec<u8>,
    pub signature_binary: Option<Vec<u8>>,
}

impl fmt::Debug for GatewayCommit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayCommit")
            .field("tree_present", &true)
            .field("parent_count", &self.parents.len())
            .field("author", &"redacted")
            .field("committer", &"redacted")
            .field("unsigned_payload_bytes", &self.unsigned_payload.len())
            .field("has_signature", &self.signature_binary.is_some())
            .finish()
    }
}

fn map_gateway_parse_error(error: GitCommitError) -> GitError {
    match error {
        GitCommitError::NonUtf8 => GitError::CommitIdentityRejected("non-UTF-8 header".to_string()),
        GitCommitError::MissingHeaderSeparator => {
            GitError::CommitIdentityRejected("missing header separator".to_string())
        }
        GitCommitError::NotCommitObject | GitCommitError::MissingTree => {
            GitError::CommitIdentityRejected("missing tree".to_string())
        }
        GitCommitError::DuplicateTree | GitCommitError::InvalidTreeOid => {
            GitError::CommitIdentityRejected("invalid tree header".to_string())
        }
        GitCommitError::UnsupportedObjectFormat => {
            GitError::CommitIdentityRejected("unsupported object format".to_string())
        }
        GitCommitError::InvalidParentOid => {
            GitError::CommitIdentityRejected("invalid parent header".to_string())
        }
        GitCommitError::MissingAuthor => {
            GitError::CommitIdentityRejected("missing author".to_string())
        }
        GitCommitError::DuplicateAuthor => {
            GitError::CommitIdentityRejected("duplicate author".to_string())
        }
        GitCommitError::MalformedIdentity(_)
        | GitCommitError::InvalidTimestamp(_)
        | GitCommitError::InvalidTimezone(_) => {
            GitError::CommitIdentityRejected("malformed identity".to_string())
        }
        GitCommitError::InvalidIdentityPolicy(_, reason) => {
            GitError::CommitIdentityRejected(format!("invalid signing policy: {reason}"))
        }
        GitCommitError::MissingCommitter => {
            GitError::CommitIdentityRejected("missing committer".to_string())
        }
        GitCommitError::DuplicateCommitter => {
            GitError::CommitIdentityRejected("duplicate committer".to_string())
        }
        GitCommitError::DuplicateEncoding => {
            GitError::CommitIdentityRejected("duplicate encoding".to_string())
        }
        GitCommitError::UnsupportedEncoding => {
            GitError::CommitIdentityRejected("unsupported encoding".to_string())
        }
        GitCommitError::MalformedMergetag(_) => {
            GitError::CommitIdentityRejected("malformed mergetag".to_string())
        }
        GitCommitError::UnexpectedContinuation => {
            GitError::CommitIdentityRejected("unexpected continuation".to_string())
        }
        GitCommitError::InvalidHeader(_) => {
            GitError::CommitIdentityRejected("invalid header".to_string())
        }
    }
}

/// Parses a raw commit object and extracts its `gpgsig` SSH signature if present.
pub fn parse_gateway_commit(raw: &[u8]) -> Result<GatewayCommit, GitError> {
    let commit = parse_git_commit(raw).map_err(map_gateway_parse_error)?;
    if commit.signatures.len() > 1 {
        return Err(GitError::CommitIdentityRejected(
            "duplicate gpgsig".to_string(),
        ));
    }
    let signature_binary = match commit.signatures.first() {
        None => None,
        Some(CommitSignatureHeader::Gpgsig { .. }) => {
            let armor = commit.primary_gpgsig_armor().ok_or_else(|| {
                GitError::SignatureInvalid("SSHSIG signature verification failed".to_string())
            })?;
            Some(
                decode_sshsig_armor(&armor)
                    .map_err(|error| GitError::SignatureInvalid(error.to_string()))?,
            )
        }
        Some(CommitSignatureHeader::GpgsigVariant { .. }) => {
            return Err(GitError::SignatureInvalid(
                "unsupported gpgsig header".to_string(),
            ));
        }
    };
    Ok(GatewayCommit {
        tree: commit.tree,
        parents: commit.parents,
        author: commit.author.identity,
        committer: commit.committer.identity,
        unsigned_payload: commit.unsigned_payload,
        signature_binary,
    })
}

fn audit_key_status(status: SshBotKeyStatus) -> GitAuditKeyStatus {
    match status {
        SshBotKeyStatus::Active => GitAuditKeyStatus::Active,
        SshBotKeyStatus::VerifyOnly => GitAuditKeyStatus::VerifyOnly,
        SshBotKeyStatus::Retired => GitAuditKeyStatus::Retired,
        SshBotKeyStatus::Revoked => GitAuditKeyStatus::Revoked,
    }
}

fn emit_protocol_push_reject(
    config: &GatewayConfig,
    rejection: &ProtocolRejection,
    audit_hook: &dyn GitAuditHook,
) {
    let metadata = GitAuditMetadata {
        repository_id: Some(config.repository_id.clone()),
        run_id: Some(config.run_id.clone()),
        attempt: Some(config.attempt),
        fencing_token: Some(config.fencing_token),
        change_set_id: Some(config.change_set_id.clone()),
        expected_refname: Some(config.expected_refname.clone()),
        submitted_refname: rejection.audit_submitted_refname().map(str::to_owned),
        reason_code: Some(rejection.reason_code()),
        ..GitAuditMetadata::default()
    };
    let event = GitAuditEvent {
        organization_id: config.organization_id.clone(),
        action: GitAuditAction::GitGatewayPushReject,
        decision: GitAuditDecision::Deny,
        resource_type: GitAuditResourceType::Repository,
        resource_id: config.repository_id.clone(),
        metadata,
    };
    if event.validate().is_ok() {
        let _ = audit_hook.emit(&event);
    }
}

fn emit_pack_push_reject(config: &GatewayConfig, audit_hook: &dyn GitAuditHook) {
    let metadata = GitAuditMetadata {
        repository_id: Some(config.repository_id.clone()),
        run_id: Some(config.run_id.clone()),
        attempt: Some(config.attempt),
        fencing_token: Some(config.fencing_token),
        change_set_id: Some(config.change_set_id.clone()),
        expected_refname: Some(config.expected_refname.clone()),
        reason_code: Some(GitAuditReasonCode::PackRejected),
        ..GitAuditMetadata::default()
    };
    let event = GitAuditEvent {
        organization_id: config.organization_id.clone(),
        action: GitAuditAction::GitGatewayPushReject,
        decision: GitAuditDecision::Deny,
        resource_type: GitAuditResourceType::Repository,
        resource_id: config.repository_id.clone(),
        metadata,
    };
    if event.validate().is_ok() {
        let _ = audit_hook.emit(&event);
    }
}

fn emit_signature_refuse(
    config: &GatewayConfig,
    oid: &str,
    reason_code: GitAuditReasonCode,
    key_record: Option<&SshBotKeyRecord>,
    audit_hook: &dyn GitAuditHook,
) {
    let mut metadata = GitAuditMetadata {
        repository_id: Some(config.repository_id.clone()),
        run_id: Some(config.run_id.clone()),
        attempt: Some(config.attempt),
        fencing_token: Some(config.fencing_token),
        change_set_id: Some(config.change_set_id.clone()),
        expected_refname: Some(config.expected_refname.clone()),
        commit_oid: Some(oid.to_string()),
        reason_code: Some(reason_code),
        ..GitAuditMetadata::default()
    };
    if let Some(record) = key_record {
        metadata.key_id = Some(record.key_id.to_string());
        metadata.key_status = Some(audit_key_status(record.status));
        if record.status == SshBotKeyStatus::VerifyOnly {
            metadata.verify_until = record.verify_until.map(format_rfc3339_utc);
        }
    }
    let event = GitAuditEvent {
        organization_id: config.organization_id.clone(),
        action: GitAuditAction::GitGatewaySignatureRefuse,
        decision: GitAuditDecision::Deny,
        resource_type: GitAuditResourceType::Repository,
        resource_id: config.repository_id.clone(),
        metadata,
    };
    if event.validate().is_ok() {
        let _ = audit_hook.emit(&event);
    }
}

fn classify_rejected_key<'a>(
    config: &'a GatewayConfig,
    embedded_public_key: &[u8],
) -> (GitAuditReasonCode, Option<&'a SshBotKeyRecord>) {
    let Some(record) = config
        .rejected_verification_keys
        .iter()
        .find(|record| record.public_key_blob.as_slice() == embedded_public_key)
    else {
        return (GitAuditReasonCode::KeyUnknown, None);
    };
    match record.status {
        SshBotKeyStatus::VerifyOnly => {
            if record
                .verify_until
                .is_some_and(|deadline| config.verification_time > deadline)
            {
                (GitAuditReasonCode::KeyExpired, Some(record))
            } else {
                (GitAuditReasonCode::KeyUnknown, None)
            }
        }
        SshBotKeyStatus::Retired => (GitAuditReasonCode::KeyRetired, Some(record)),
        SshBotKeyStatus::Revoked => (GitAuditReasonCode::KeyRevoked, Some(record)),
        SshBotKeyStatus::Active => (GitAuditReasonCode::KeyUnknown, None),
    }
}

/// Validates one commit object against trusted identities, signature policy and allowed keys.
pub fn validate_commit_object(
    config: &GatewayConfig,
    oid: &str,
    raw: &[u8],
    audit_hook: &dyn GitAuditHook,
) -> Result<(), GitError> {
    if !is_non_zero_commit_oid(oid) {
        return Err(GitError::CommitIdentityRejected(
            "invalid commit OID".to_string(),
        ));
    }
    let commit = parse_git_commit(raw).map_err(map_gateway_parse_error)?;
    if commit.author.identity != config.trusted_author_identity {
        return Err(GitError::CommitIdentityRejected(
            "author mismatch".to_string(),
        ));
    }
    if commit.committer.identity != config.trusted_committer_identity {
        return Err(GitError::CommitIdentityRejected(
            "committer mismatch".to_string(),
        ));
    }
    if commit.signatures.is_empty() {
        if config.require_signed_commits {
            emit_signature_refuse(
                config,
                oid,
                GitAuditReasonCode::SignatureMissing,
                None,
                audit_hook,
            );
            return Err(GitError::SignatureRequired(oid.to_string()));
        }
        return Ok(());
    }
    if commit.signatures.len() > 1
        || commit
            .signatures
            .iter()
            .any(|signature| !signature.is_primary_gpgsig())
    {
        emit_signature_refuse(
            config,
            oid,
            GitAuditReasonCode::SignatureInvalid,
            None,
            audit_hook,
        );
        return Err(GitError::SignatureInvalid(oid.to_string()));
    }
    let Some(armor) = commit.primary_gpgsig_armor() else {
        emit_signature_refuse(
            config,
            oid,
            GitAuditReasonCode::SignatureInvalid,
            None,
            audit_hook,
        );
        return Err(GitError::SignatureInvalid(oid.to_string()));
    };
    let binary = match decode_sshsig_armor(&armor) {
        Ok(binary) => binary,
        Err(error) => {
            emit_signature_refuse(
                config,
                oid,
                GitAuditReasonCode::SignatureInvalid,
                None,
                audit_hook,
            );
            return Err(GitError::SignatureInvalid(error.to_string()));
        }
    };
    if !config.require_signed_commits {
        return Ok(());
    }
    match verify_git_commit_signature(&commit, &config.verification_keys) {
        Ok(_) => Ok(()),
        Err(GitCommitSignatureError::MissingSignature)
        | Err(GitCommitSignatureError::UnsupportedSignatureHeader)
        | Err(GitCommitSignatureError::Verification(
            SshBotKeyVerificationError::SignatureInvalid,
        )) => {
            emit_signature_refuse(
                config,
                oid,
                GitAuditReasonCode::SignatureInvalid,
                None,
                audit_hook,
            );
            Err(GitError::SignatureInvalid(oid.to_string()))
        }
        Err(GitCommitSignatureError::InvalidArmor(error)) => {
            emit_signature_refuse(
                config,
                oid,
                GitAuditReasonCode::SignatureInvalid,
                None,
                audit_hook,
            );
            Err(GitError::SignatureInvalid(error.to_string()))
        }
        Err(GitCommitSignatureError::Verification(SshBotKeyVerificationError::KeyNotAllowed)) => {
            let (reason_code, key_record) = match sshsig_embedded_public_key_blob(&binary) {
                Ok(embedded_public_key) => classify_rejected_key(config, embedded_public_key),
                Err(_) => (GitAuditReasonCode::KeyUnknown, None),
            };
            emit_signature_refuse(config, oid, reason_code, key_record, audit_hook);
            Err(GitError::SignatureInvalid(oid.to_string()))
        }
    }
}

/// Validates all receive-pack updates and publishes a single accepted update upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushOutcome {
    pub refname: String,
    pub new_oid: String,
    pub validated_commits: Vec<String>,
}

/// Validates the authenticated peer/fencing epoch and then runs the receive-pack hook.
pub fn run_pre_receive_hook_for_peer(
    repository: &Path,
    config: &GatewayConfig,
    peer: &TransportPeer,
    update_lines: &[String],
    push_options: &[String],
    audit_hook: &dyn GitAuditHook,
) -> Result<PushOutcome, GitError> {
    config.allows_peer(peer)?;
    run_pre_receive_hook(repository, config, update_lines, push_options, audit_hook)
}

pub fn run_pre_receive_hook(
    repository: &Path,
    config: &GatewayConfig,
    update_lines: &[String],
    push_options: &[String],
    audit_hook: &dyn GitAuditHook,
) -> Result<PushOutcome, GitError> {
    validate_publication_preconditions(config, push_options)?;
    if update_lines.len() != 1 {
        return Err(GitError::ProtectedRef(
            "exactly one expected branch update is allowed".to_string(),
        ));
    }
    let update = parse_ref_update_line(&update_lines[0])?;
    validate_push_update(repository, config, &update, push_options)?;
    let commits = validate_pushed_commits(repository, config, &update, audit_hook)?;

    let _lock = PushLock::acquire(repository)?;
    publish_upstream(config, &update)?;
    Ok(PushOutcome {
        refname: update.refname,
        new_oid: update.new_oid,
        validated_commits: commits,
    })
}

fn publish_upstream(config: &GatewayConfig, update: &RefUpdate) -> Result<(), GitError> {
    let lease = format!(
        "--force-with-lease={}:{}",
        update.refname, config.expected_upstream_oid
    );
    let refspec = format!("{}:{}", update.new_oid, update.refname);
    let output = Command::new("git")
        .args([
            "push",
            "--no-verify",
            &lease,
            &config.upstream_path,
            &refspec,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_QUARANTINE_PATH")
        .output()?;
    if !output.status.success() {
        return Err(GitError::UpstreamPushFailed(format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

struct PushLock {
    path: PathBuf,
}

impl PushLock {
    fn acquire(repository: &Path) -> Result<Self, GitError> {
        let path = repository.join(PUSH_LOCK_DIR);
        let deadline = Instant::now() + PUSH_LOCK_TIMEOUT;
        loop {
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return Err(GitError::PushLockBusy);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for PushLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

fn read_update_lines(mut reader: impl Read) -> Result<Vec<String>, GitError> {
    let mut input = String::new();
    reader.read_to_string(&mut input)?;
    Ok(input
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect())
}

fn parse_push_options(count: Option<&str>, lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let push_option_count = count
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut push_options = Vec::new();
    for index in 0..push_option_count {
        if let Some(value) = lookup(&format!("GIT_PUSH_OPTION_{index}")) {
            push_options.push(value);
        }
    }
    push_options
}

struct UnconfiguredGitAuditHook;

impl GitAuditHook for UnconfiguredGitAuditHook {
    fn emit(&self, _event: &GitAuditEvent) -> Result<(), GitAuditError> {
        Err(GitAuditError {
            code: "audit_unavailable".to_string(),
        })
    }
}

/// Reads `pre-receive` lines and push options from a hook's stdin/environment and runs the gateway.
pub fn run_pre_receive_hook_from_env(config_path: &Path) -> Result<PushOutcome, GitError> {
    let config_text = fs::read_to_string(config_path)?;
    let config = GatewayConfig::from_text(&config_text)?;
    let update_lines = read_update_lines(std::io::stdin().lock())?;
    let push_option_count = std::env::var("GIT_PUSH_OPTION_COUNT").ok();
    let push_options = parse_push_options(push_option_count.as_deref(), |name| {
        std::env::var(name).ok()
    });
    let repository = std::env::current_dir()?;
    let outcome = run_pre_receive_hook(
        &repository,
        &config,
        &update_lines,
        &push_options,
        &UnconfiguredGitAuditHook,
    )?;
    let mut stdout = std::io::stdout();
    let _ = writeln!(
        stdout,
        "xf7-gateway: accepted {} -> {} commits={}",
        outcome.refname,
        outcome.new_oid,
        outcome.validated_commits.len()
    );
    Ok(outcome)
}

fn git_output(repository: &Path, args: &[&str]) -> Result<Output, GitError> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    Ok(output)
}

fn ensure_git_succeeded(args: &[&str], output: &Output) -> Result<(), GitError> {
    if output.status.success() {
        return Ok(());
    }
    Err(GitError::GitCommandFailed {
        program: format!("git {}", args.join(" ")),
        message: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn run_git(repository: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = git_output(repository, args)?;
    ensure_git_succeeded(args, &output)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_bytes(repository: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let output = git_output(repository, args)?;
    ensure_git_succeeded(args, &output)?;
    Ok(output.stdout)
}

fn run_git_ok(repository: &Path, args: &[&str]) -> Result<bool, GitError> {
    let output = git_output(repository, args)?;
    Ok(output.status.success())
}

fn is_non_zero_commit_oid(value: &str) -> bool {
    value != ZERO_OID && is_git_oid(value)
}

/// Hook entry point helper reading config from an explicit path or the current repository default.
pub fn resolve_config_path(args: &[String]) -> PathBuf {
    if let Some(path) = args.first() {
        return PathBuf::from(path);
    }
    if let Ok(path) = std::env::var("XFEAT_XF7_GATEWAY_CONFIG") {
        return PathBuf::from(path);
    }
    PathBuf::from(GATEWAY_CONFIG_FILE)
}

#[cfg(test)]
mod tests {
    use super::{
        GATEWAY_CONFIG_FILE, GatewayConfig, RefUpdate, ZERO_OID, parse_gateway_commit,
        parse_push_options, parse_ref_update_line, read_update_lines, run_pre_receive_hook,
        run_pre_receive_hook_for_peer, update_base, validate_commit_object, validate_push_update,
    };
    use crate::GitError;
    use crate::branch::{
        RepositoryBranchMetadata, ResolvedExpectedBranch, is_git_oid, resolve_repository_branch,
    };
    use crate::pkt_line::{CapabilitySet, PktLineLimits, ProtocolViolationKind};
    use chrono::{DateTime, Duration, SecondsFormat, Utc};
    use std::cell::RefCell;
    use std::io::{self, Read};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;
    use xfeat_secrets::{
        BotKeyRing, BotSigningKey, ChangeSetState, CommitIdentity, GitAuditAction,
        GitAuditDecision, GitAuditError, GitAuditEvent, GitAuditHook, GitAuditKeyStatus,
        GitAuditReasonCode, GitAuditResourceType, InMemoryBotKeyStore, NoopGitAuditHook,
        PeerIdentity, SshBotKeyAlgorithm, SshBotKeyHashAlgorithm, SshBotKeyRecord,
        SshBotKeySigningKey, SshBotKeyStatus, SshBotKeyVerificationSet, TransportPeer,
        base64_encode, parse_git_commit,
    };
    use xfeat_test_support::git_fixture::GitFixtureError;

    type TestError = Box<dyn std::error::Error + Send + Sync>;
    type TestResult = Result<(), TestError>;

    const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
    const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
    const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
    const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
    const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
    const KEY_ID_ONE: &str = "0190a000-0000-7000-8000-000000000006";
    const KEY_ID_TWO: &str = "0190a000-0000-7000-8000-000000000007";
    const KEY_ID_THREE: &str = "0190a000-0000-7000-8000-000000000008";
    const KEY_ID_FOUR: &str = "0190a000-0000-7000-8000-000000000009";
    const KEY_ID_FIVE: &str = "0190a000-0000-7000-8000-00000000000a";
    const VERIFICATION_TIME_TEXT: &str = "2026-01-01T00:00:00Z";
    const TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const PARENT_OID_ONE: &str = "1111111111111111111111111111111111111111";
    const PARENT_OID_TWO: &str = "2222222222222222222222222222222222222222";
    const IDENTITY_LINE: &str = "XFeat Bot <bot@xfeat.invalid> 1700000000 +0000";
    const HOOK_OID: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_error(message: impl Into<String>) -> TestError {
        Box::new(std::io::Error::other(message.into()))
    }

    fn fixture_metadata() -> RepositoryBranchMetadata {
        RepositoryBranchMetadata {
            task_id: TASK_ID.to_string(),
            run_id: RUN_ID.to_string(),
            attempt: 0,
            repository_id: REPOSITORY_ID.to_string(),
            slug: "repository".to_string(),
            branch_repository_token: "repository".to_string(),
            base_oid: PARENT_OID_ONE.to_string(),
            upstream_url: "/tmp/upstream.git".to_string(),
        }
    }

    fn resolved_fixture() -> Result<ResolvedExpectedBranch, TestError> {
        let metadata = fixture_metadata();
        let resolved = resolve_repository_branch(&metadata)?;
        Ok(resolved)
    }

    fn expected_refname() -> Result<String, TestError> {
        Ok(resolved_fixture()?.expected_refname)
    }

    fn expected_branch_name() -> Result<String, TestError> {
        Ok(resolved_fixture()?.expected_branch_name)
    }

    fn verification_time() -> Result<DateTime<Utc>, TestError> {
        Ok(DateTime::parse_from_rfc3339(VERIFICATION_TIME_TEXT)?.with_timezone(&Utc))
    }

    fn organization_uuid() -> Result<Uuid, TestError> {
        Ok(Uuid::parse_str(ORGANIZATION_ID)?)
    }

    fn identity(name: &str, email: &str) -> Result<CommitIdentity, TestError> {
        Ok(CommitIdentity::new(name, email)?)
    }

    fn key_blob(seed: [u8; 32]) -> Result<Vec<u8>, TestError> {
        Ok(SshBotKeySigningKey::from_seed(seed)?.public_key_blob())
    }

    fn key_record(
        key_id: &str,
        seed: [u8; 32],
        signing_identity: CommitIdentity,
        status: SshBotKeyStatus,
        verify_until: Option<DateTime<Utc>>,
        time: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, TestError> {
        Ok(SshBotKeyRecord {
            organization_id: organization_uuid()?,
            key_id: Uuid::parse_str(key_id)?,
            signing_identity,
            public_key_blob: key_blob(seed)?,
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status,
            verify_until,
            created_at: time,
            updated_at: time,
        })
    }

    fn verification_set(
        time: DateTime<Utc>,
        records: Vec<SshBotKeyRecord>,
    ) -> Result<SshBotKeyVerificationSet, TestError> {
        Ok(SshBotKeyVerificationSet::from_records(
            organization_uuid()?,
            time,
            records,
        )?)
    }

    fn config() -> Result<GatewayConfig, TestError> {
        let time = verification_time()?;
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let record = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let metadata = fixture_metadata();
        let resolved = resolve_repository_branch(&metadata)?;
        Ok(GatewayConfig {
            organization_id: ORGANIZATION_ID.to_string(),
            repository_id: REPOSITORY_ID.to_string(),
            task_id: metadata.task_id,
            run_id: metadata.run_id,
            slug: metadata.slug,
            branch_repository_token: metadata.branch_repository_token,
            attempt: metadata.attempt,
            expected_branch_name: resolved.expected_branch_name,
            expected_refname: resolved.expected_refname,
            base_oid: PARENT_OID_ONE.to_string(),
            expected_upstream_oid: ZERO_OID.to_string(),
            upstream_path: "/tmp/upstream.git".to_string(),
            require_signed_commits: true,
            change_set_id: CHANGE_SET_ID.to_string(),
            change_set_state: ChangeSetState::Open,
            fencing_token: 7,
            peer_identity: PeerIdentity::VsockGuestCid(42),
            trusted_author_identity: trusted.clone(),
            trusted_committer_identity: trusted,
            verification_time: time,
            verification_keys: verification_set(time, vec![record])?,
            rejected_verification_keys: Vec::new(),
        })
    }

    fn codec_config(
        change_set_state: ChangeSetState,
        peer_identity: PeerIdentity,
    ) -> Result<GatewayConfig, TestError> {
        let time = verification_time()?;
        let record = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            identity("XFeat Bot", "bot@xfeat.invalid")?,
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let metadata = fixture_metadata();
        let resolved = resolve_repository_branch(&metadata)?;
        Ok(GatewayConfig {
            organization_id: ORGANIZATION_ID.to_string(),
            repository_id: REPOSITORY_ID.to_string(),
            task_id: metadata.task_id,
            run_id: metadata.run_id,
            slug: metadata.slug,
            branch_repository_token: metadata.branch_repository_token,
            attempt: metadata.attempt,
            expected_branch_name: resolved.expected_branch_name,
            expected_refname: resolved.expected_refname,
            base_oid: PARENT_OID_ONE.to_string(),
            expected_upstream_oid: ZERO_OID.to_string(),
            upstream_path: "/tmp/upstream.git".to_string(),
            require_signed_commits: false,
            change_set_id: CHANGE_SET_ID.to_string(),
            change_set_state,
            fencing_token: 7,
            peer_identity,
            trusted_author_identity: identity("Alice", "alice@xfeat.invalid")?,
            trusted_committer_identity: identity("Carol", "carol@xfeat.invalid")?,
            verification_time: time,
            verification_keys: verification_set(time, vec![record])?,
            rejected_verification_keys: Vec::new(),
        })
    }

    fn expected_codec_text(
        peer_line: &str,
        change_set_state: &str,
        verification_key_line: &str,
    ) -> String {
        format!(
            "version=1\n\
             organization_id={ORGANIZATION_ID}\n\
             repository_id={REPOSITORY_ID}\n\
             task_id={TASK_ID}\n\
             run_id={RUN_ID}\n\
             slug=repository\n\
             branch_repository_token=repository\n\
             attempt=0\n\
             base_oid={PARENT_OID_ONE}\n\
             expected_upstream_oid={ZERO_OID}\n\
             upstream_path=/tmp/upstream.git\n\
             require_signed_commits=false\n\
             change_set_id={CHANGE_SET_ID}\n\
             change_set_state={change_set_state}\n\
             fencing_token=7\n\
             peer_identity={peer_line}\n\
             trusted_author_identity=Alice|alice@xfeat.invalid\n\
             trusted_committer_identity=Carol|carol@xfeat.invalid\n\
             verification_time={VERIFICATION_TIME_TEXT}\n\
             {verification_key_line}\n"
        )
    }

    fn verification_key_line(
        key_id: &str,
        seed: [u8; 32],
        name: &str,
        email: &str,
        status: &str,
        verify_until: &str,
    ) -> Result<String, TestError> {
        Ok(format!(
            "verification_key={key_id}|{name}|{email}|{}|{status}|{verify_until}",
            base64_encode(&key_blob(seed)?)
        ))
    }

    fn text_without_line(text: &str, key: &str) -> String {
        let prefix = format!("{key}=");
        text.lines()
            .filter(|line| !line.starts_with(&prefix))
            .map(|line| format!("{line}\n"))
            .collect()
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

    struct FailingHook {
        attempts: Mutex<Vec<GitAuditEvent>>,
    }

    impl FailingHook {
        fn new() -> Self {
            Self {
                attempts: Mutex::new(Vec::new()),
            }
        }

        fn attempts(&self) -> Result<Vec<GitAuditEvent>, TestError> {
            Ok(self
                .attempts
                .lock()
                .map_err(|_| test_error("failing hook lock poisoned"))?
                .clone())
        }
    }

    impl GitAuditHook for FailingHook {
        fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
            self.attempts
                .lock()
                .map_err(|_| GitAuditError {
                    code: "lock_poisoned".to_string(),
                })?
                .push(event.clone());
            Err(GitAuditError {
                code: "audit_sink_unavailable".to_string(),
            })
        }
    }

    fn embed_signature(unsigned: &str, armor: &str) -> String {
        let Some(separator) = unsigned.find("\n\n") else {
            return String::new();
        };
        let headers = &unsigned[..separator];
        let body = &unsigned[separator + 2..];
        let mut signed = String::new();
        signed.push_str(headers);
        signed.push('\n');
        for (index, line) in armor.trim_end().lines().enumerate() {
            if index == 0 {
                signed.push_str("gpgsig ");
                signed.push_str(line);
            } else {
                signed.push(' ');
                signed.push_str(line);
            }
            signed.push('\n');
        }
        signed.push('\n');
        signed.push_str(body);
        signed
    }

    fn signed_commit(unsigned: &str, seed: [u8; 32]) -> Result<String, TestError> {
        let key = SshBotKeySigningKey::from_seed(seed)?;
        let signed = key.sign_git_payload(unsigned.as_bytes());
        Ok(embed_signature(unsigned, &signed.armor))
    }

    fn unsigned_commit_with_identity(author: &str, committer: &str, body: &str) -> String {
        format!(
            "tree {TREE_OID}\nauthor {author} 1700000000 +0000\ncommitter {committer} 1700000000 +0000\n\n{body}"
        )
    }

    fn trusted_commit(body: &str) -> String {
        format!("tree {TREE_OID}\nauthor {IDENTITY_LINE}\ncommitter {IDENTITY_LINE}\n\n{body}")
    }

    fn commit_raw(header_lines: &[String], body: &str) -> String {
        format!("{}\n\n{body}", header_lines.join("\n"))
    }

    fn basic_commit_headers() -> Vec<String> {
        vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ]
    }

    fn ring_config_at(
        ring: &BotKeyRing,
        organization_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<GatewayConfig, TestError> {
        let records = ring.records(organization_id)?;
        let mut allowed = Vec::new();
        let mut rejected = Vec::new();
        for record in records {
            if record.status.is_allowed(record.verify_until, at) {
                allowed.push(record);
            } else {
                rejected.push(record);
            }
        }
        rejected.sort_by_key(|record| record.key_id.to_string());
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let metadata = fixture_metadata();
        let resolved = resolve_repository_branch(&metadata)?;
        Ok(GatewayConfig {
            organization_id: organization_id.to_string(),
            repository_id: REPOSITORY_ID.to_string(),
            task_id: metadata.task_id,
            run_id: metadata.run_id,
            slug: metadata.slug,
            branch_repository_token: metadata.branch_repository_token,
            attempt: metadata.attempt,
            expected_branch_name: resolved.expected_branch_name,
            expected_refname: resolved.expected_refname,
            base_oid: PARENT_OID_ONE.to_string(),
            expected_upstream_oid: ZERO_OID.to_string(),
            upstream_path: "/tmp/upstream.git".to_string(),
            require_signed_commits: true,
            change_set_id: CHANGE_SET_ID.to_string(),
            change_set_state: ChangeSetState::Open,
            fencing_token: 7,
            peer_identity: PeerIdentity::VsockGuestCid(42),
            trusted_author_identity: trusted.clone(),
            trusted_committer_identity: trusted,
            verification_time: at,
            verification_keys: SshBotKeyVerificationSet::from_records(
                organization_id,
                at,
                allowed,
            )?,
            rejected_verification_keys: rejected,
        })
    }

    fn assert_refuse_event(
        event: &GitAuditEvent,
        oid: &str,
        reason: GitAuditReasonCode,
        key: Option<(&str, GitAuditKeyStatus, Option<String>)>,
    ) -> TestResult {
        event.validate()?;
        assert_eq!(event.organization_id, ORGANIZATION_ID);
        assert_eq!(event.action, GitAuditAction::GitGatewaySignatureRefuse);
        assert_eq!(event.decision, GitAuditDecision::Deny);
        assert_eq!(event.resource_type, GitAuditResourceType::Repository);
        assert_eq!(event.resource_id, REPOSITORY_ID);
        assert_eq!(event.metadata.repository_id.as_deref(), Some(REPOSITORY_ID));
        assert_eq!(event.metadata.run_id.as_deref(), Some(RUN_ID));
        assert_eq!(event.metadata.attempt, Some(0));
        assert_eq!(event.metadata.fencing_token, Some(7));
        assert_eq!(event.metadata.change_set_id.as_deref(), Some(CHANGE_SET_ID));
        assert_eq!(
            event.metadata.expected_refname.as_deref(),
            Some(expected_refname()?.as_str())
        );
        assert_eq!(event.metadata.commit_oid.as_deref(), Some(oid));
        assert_eq!(event.metadata.reason_code, Some(reason));
        assert_eq!(event.metadata.submitted_refname, None);
        assert_eq!(event.metadata.destination_class, None);
        assert_eq!(event.metadata.algorithm, None);
        match key {
            Some((key_id, status, verify_until)) => {
                assert_eq!(event.metadata.key_id.as_deref(), Some(key_id));
                assert_eq!(event.metadata.key_status, Some(status));
                assert_eq!(event.metadata.verify_until, verify_until);
            }
            None => {
                assert_eq!(event.metadata.key_id, None);
                assert_eq!(event.metadata.key_status, None);
                assert_eq!(event.metadata.verify_until, None);
            }
        }
        Ok(())
    }

    #[test]
    fn config_round_trip_and_peer_binding() -> TestResult {
        let config = config()?;
        let text = config.to_text();
        assert!(text.contains(GATEWAY_CONFIG_FILE) || !text.is_empty());
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed, config);
        let peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "7".to_string(),
        };
        config.allows_peer(&peer)?;
        let stale = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "6".to_string(),
        };
        assert_eq!(
            config.allows_peer(&stale),
            Err(GitError::BindingMismatch("fencing token"))
        );
        for noncanonical in ["07", "7 ", " 7", "-1", "7x"] {
            let bad = TransportPeer {
                identity: PeerIdentity::VsockGuestCid(42),
                fencing_token: noncanonical.to_string(),
            };
            assert_eq!(
                config.allows_peer(&bad),
                Err(GitError::BindingMismatch("fencing token"))
            );
        }
        let neighbor = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(43),
            fencing_token: "7".to_string(),
        };
        assert_eq!(
            config.allows_peer(&neighbor),
            Err(GitError::BindingMismatch("peer identity"))
        );
        Ok(())
    }

    #[test]
    fn ref_update_parser_and_protected_ref_rules() -> TestResult {
        let expected_refname = expected_refname()?;
        let line =
            format!("{ZERO_OID} 1111111111111111111111111111111111111111 {expected_refname}");
        let update = parse_ref_update_line(&line)?;
        assert_eq!(update.refname, expected_refname);
        assert!(matches!(
            parse_ref_update_line("bad line"),
            Err(GitError::InvalidRefname(_))
        ));
        let extra = format!(
            "{ZERO_OID} 1111111111111111111111111111111111111111 {expected_refname} CANARY_TAIL"
        );
        assert_eq!(
            parse_ref_update_line(&extra),
            Err(GitError::InvalidRefname(
                "malformed receive-pack line".to_string()
            ))
        );
        let bad_oid = format!("{ZERO_OID} not-an-oid {expected_refname}");
        assert_eq!(
            parse_ref_update_line(&bad_oid),
            Err(GitError::InvalidRefname(
                "malformed receive-pack line".to_string()
            ))
        );
        let config = config()?;
        let main = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: PARENT_OID_TWO.to_string(),
            refname: "refs/heads/main".to_string(),
        };
        let temp = tempfile::tempdir()?;
        assert_eq!(
            validate_push_update(temp.path(), &config, &main, &[]),
            Err(GitError::RefMappingMismatch {
                expected: config.expected_refname.clone(),
                actual: "refs/heads/main".to_string(),
            })
        );
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::PushOptionsRejected)
        );
        let deletion = RefUpdate {
            old_oid: PARENT_OID_ONE.to_string(),
            new_oid: ZERO_OID.to_string(),
            refname: config.expected_refname.clone(),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &deletion, &[]),
            Err(GitError::DeletionRejected)
        );
        Ok(())
    }

    #[test]
    fn signed_commit_parser_extracts_ssh_signature() -> TestResult {
        let key = SshBotKeySigningKey::from_seed([7_u8; 32])?;
        let unsigned = format!(
            "tree {TREE_OID}\nauthor {IDENTITY_LINE}\ncommitter {IDENTITY_LINE}\n\nmessage\n"
        );
        let signature = key.sign_git_payload(unsigned.as_bytes());
        let raw = embed_signature(&unsigned, &signature.armor);
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, unsigned.as_bytes());
        assert_eq!(parsed.signature_binary.as_ref(), Some(&signature.binary));
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert_eq!(parsed.committer.email, "bot@xfeat.invalid");
        Ok(())
    }

    #[test]
    fn hook_rejects_closed_change_set_and_multiple_refs() -> TestResult {
        let mut config = config()?;
        config.change_set_state = ChangeSetState::Closed;
        let temp = tempfile::tempdir()?;
        let line = format!("{ZERO_OID} {PARENT_OID_TWO} {}", config.expected_refname);
        assert!(matches!(
            run_pre_receive_hook(
                temp.path(),
                &config,
                std::slice::from_ref(&line),
                &[],
                &NoopGitAuditHook,
            ),
            Err(GitError::ProtectedRef(_))
        ));
        config.change_set_state = ChangeSetState::Open;
        assert!(matches!(
            run_pre_receive_hook(
                temp.path(),
                &config,
                &[line.clone(), line],
                &[],
                &NoopGitAuditHook,
            ),
            Err(GitError::ProtectedRef(_))
        ));
        Ok(())
    }

    #[test]
    fn config_to_text_exact_bytes_all_peer_variants() -> TestResult {
        let key_line = verification_key_line(
            KEY_ID_ONE,
            [7_u8; 32],
            "XFeat Bot",
            "bot@xfeat.invalid",
            "active",
            "-",
        )?;
        let vsock = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        assert_eq!(
            vsock.to_text(),
            expected_codec_text("vsock:42", "open", &key_line)
        );
        let unix = codec_config(ChangeSetState::Closed, PeerIdentity::UnixGatewayUid(1000))?;
        assert_eq!(
            unix.to_text(),
            expected_codec_text("unix-uid:1000", "closed", &key_line)
        );
        let token = codec_config(
            ChangeSetState::Superseded,
            PeerIdentity::IsolatedGatewayToken("gateway-secret".to_string()),
        )?;
        assert_eq!(
            token.to_text(),
            expected_codec_text("token:gateway-secret", "superseded", &key_line)
        );
        Ok(())
    }

    #[test]
    fn config_codec_round_trips_all_peer_variants() -> TestResult {
        let variants = [
            codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?,
            codec_config(ChangeSetState::Closed, PeerIdentity::UnixGatewayUid(1000))?,
            codec_config(
                ChangeSetState::Superseded,
                PeerIdentity::IsolatedGatewayToken("gateway-secret".to_string()),
            )?,
        ];
        for variant in variants {
            let text = variant.to_text();
            assert_eq!(GatewayConfig::from_text(&text)?, variant);
        }
        Ok(())
    }

    #[test]
    fn config_codec_round_trip_normalizes_record_timestamps_to_verification_time() -> TestResult {
        let time = verification_time()?;
        let record_time = time - Duration::days(10);
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let mut active = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            record_time,
        )?;
        active.created_at = time - Duration::days(12);
        active.updated_at = time - Duration::days(11);
        let mut retired = key_record(
            KEY_ID_TWO,
            [9_u8; 32],
            trusted,
            SshBotKeyStatus::Retired,
            None,
            record_time,
        )?;
        retired.created_at = time - Duration::days(14);
        retired.updated_at = time - Duration::days(13);
        let mut config = config()?;
        config.verification_keys = verification_set(time, vec![active])?;
        config.rejected_verification_keys = vec![retired];
        for record in config.verification_keys.keys() {
            assert_ne!(record.created_at, time);
            assert_ne!(record.updated_at, time);
        }
        let text = config.to_text();
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed.to_text(), text);
        let parsed_allowed: Vec<&SshBotKeyRecord> = parsed.verification_keys.keys().collect();
        assert_eq!(parsed_allowed.len(), 1);
        assert_eq!(parsed_allowed[0].key_id.to_string(), KEY_ID_ONE);
        assert_eq!(parsed_allowed[0].created_at, time);
        assert_eq!(parsed_allowed[0].updated_at, time);
        assert_eq!(parsed_allowed[0].status, SshBotKeyStatus::Active);
        assert_eq!(parsed_allowed[0].public_key_blob, key_blob([7_u8; 32])?);
        assert_eq!(parsed.rejected_verification_keys.len(), 1);
        let rejected = &parsed.rejected_verification_keys[0];
        assert_eq!(rejected.key_id.to_string(), KEY_ID_TWO);
        assert_eq!(rejected.created_at, time);
        assert_eq!(rejected.updated_at, time);
        assert_eq!(rejected.status, SshBotKeyStatus::Retired);
        assert_eq!(rejected.public_key_blob, key_blob([9_u8; 32])?);
        Ok(())
    }

    #[test]
    fn config_from_text_ignores_comments_and_blank_lines() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let text = format!("# gateway config\n\n   \n{}", config.to_text());
        assert_eq!(GatewayConfig::from_text(&text)?, config);
        Ok(())
    }

    #[test]
    fn config_from_text_last_scalar_wins_and_identities_append_in_order() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let mut text = config.to_text();
        text.push_str("fencing_token=8\n");
        text.push_str("require_signed_commits=true\n");
        text.push_str("trusted_author_identity=Extra|extra@xfeat.invalid\n");
        text.push_str("trusted_committer_identity=Extra|extra@xfeat.invalid\n");
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed.fencing_token, 8);
        assert!(parsed.require_signed_commits);
        assert_eq!(parsed.trusted_author_identity.name, "Extra");
        assert_eq!(parsed.trusted_author_identity.email, "extra@xfeat.invalid");
        assert_eq!(parsed.trusted_committer_identity.name, "Extra");
        let early_version = format!("version=2\n{}", config.to_text());
        assert_eq!(GatewayConfig::from_text(&early_version)?, config);
        Ok(())
    }

    #[test]
    fn config_from_text_rejects_invalid_scalar_even_when_overwritten() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        for (line, message) in [
            (
                "organization_id=organization-xf7",
                "invalid organization_id",
            ),
            ("repository_id=repository-xf7", "invalid repository_id"),
            ("run_id=run-xf7", "invalid run_id"),
            ("change_set_id=change_set-xf7", "invalid change_set_id"),
            ("task_id=task-1", "invalid task_id"),
            ("slug=..", "invalid slug"),
            (
                "branch_repository_token=bad/token",
                "invalid branch_repository_token",
            ),
            (
                "branch_repository_token=bad..token",
                "invalid branch_repository_token",
            ),
            (
                "branch_repository_token=bad.lock",
                "invalid branch_repository_token",
            ),
            ("attempt=01", "invalid attempt"),
            ("attempt=00", "invalid attempt"),
            ("upstream_path=", "empty upstream path"),
        ] {
            let text = format!("{line}\n{valid}");
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(message.to_string())),
                "{line}"
            );
        }
        Ok(())
    }

    #[test]
    fn config_from_text_key_lines_before_scalars_use_final_scalars() -> TestResult {
        let time = verification_time()?;
        let other_organization_id = "0190a000-0000-7000-8000-0000000000ff";
        let base = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let key_one = verification_key_line(
            KEY_ID_ONE,
            [7_u8; 32],
            "XFeat Bot",
            "bot@xfeat.invalid",
            "active",
            "-",
        )?;
        let key_two = verification_key_line(
            KEY_ID_TWO,
            [9_u8; 32],
            "XFeat Bot",
            "bot@xfeat.invalid",
            "verify_only",
            VERIFICATION_TIME_TEXT,
        )?;
        let key_three = verification_key_line(
            KEY_ID_THREE,
            [11_u8; 32],
            "XFeat Bot",
            "bot@xfeat.invalid",
            "verify_only",
            "2025-12-31T23:59:59.999999999Z",
        )?;
        let key_four = verification_key_line(
            KEY_ID_FOUR,
            [13_u8; 32],
            "XFeat Bot",
            "bot@xfeat.invalid",
            "retired",
            "-",
        )?;
        let mut scalar_lines = base.to_text();
        for key in [
            "verification_key",
            "version",
            "organization_id",
            "verification_time",
        ] {
            scalar_lines = text_without_line(&scalar_lines, key);
        }
        let text = format!(
            "version=1\n{key_one}\n{key_two}\n{key_three}\n{key_four}\n\
             organization_id={other_organization_id}\n\
             verification_time=2026-01-05T00:00:00Z\n\
             {scalar_lines}\
             organization_id={ORGANIZATION_ID}\n\
             verification_time={VERIFICATION_TIME_TEXT}\n"
        );
        let parsed = GatewayConfig::from_text(&text)?;
        let organization = organization_uuid()?;
        assert_eq!(parsed.organization_id, ORGANIZATION_ID);
        assert_eq!(parsed.verification_time, time);
        assert_eq!(parsed.verification_keys.organization_id(), organization);
        assert_eq!(parsed.verification_keys.evaluated_at(), time);
        let allowed: Vec<&SshBotKeyRecord> = parsed.verification_keys.keys().collect();
        let allowed_ids: Vec<String> = allowed
            .iter()
            .map(|record| record.key_id.to_string())
            .collect();
        assert_eq!(
            allowed_ids,
            vec![KEY_ID_ONE.to_string(), KEY_ID_TWO.to_string()]
        );
        for record in allowed {
            assert_eq!(record.organization_id, organization);
            assert_eq!(record.created_at, time);
            assert_eq!(record.updated_at, time);
        }
        let rejected_ids: Vec<String> = parsed
            .rejected_verification_keys
            .iter()
            .map(|record| record.key_id.to_string())
            .collect();
        assert_eq!(
            rejected_ids,
            vec![KEY_ID_THREE.to_string(), KEY_ID_FOUR.to_string()]
        );
        for record in &parsed.rejected_verification_keys {
            assert_eq!(record.organization_id, organization);
            assert_eq!(record.created_at, time);
            assert_eq!(record.updated_at, time);
        }
        Ok(())
    }

    #[test]
    fn config_from_text_reports_exact_parse_errors() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        assert_eq!(
            GatewayConfig::from_text("version\n"),
            Err(GitError::InvalidConfig(
                "missing '=' in config line".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text(&format!("{valid}\r\n")),
            Err(GitError::InvalidConfig("invalid config value".to_string()))
        );
        let invalid_lines = [
            (
                "require_signed_commits=maybe",
                "invalid require_signed_commits",
            ),
            ("change_set_state=archived", "invalid change_set_state"),
            ("peer_identity=vsock:not-a-number", "invalid vsock peer CID"),
            (
                "peer_identity=unix-uid:not-a-number",
                "invalid unix peer UID",
            ),
            ("peer_identity=token:", "empty gateway token"),
            ("peer_identity=bogus", "invalid peer_identity encoding"),
            ("mystery=value", "unknown config key"),
            ("author=NoPipe", "unknown config key"),
            ("committer=NoPipe", "unknown config key"),
            ("bot_public_key_blob=notbase64!!!", "unknown config key"),
            ("expected_refname=refs/tags/v1", "unknown config key"),
            (
                "expected_refname=refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "unknown config key",
            ),
            (
                "expected_branch_name=agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository",
                "unknown config key",
            ),
            ("task_id=task-1", "invalid task_id"),
            ("slug=..", "invalid slug"),
            (
                "branch_repository_token=bad/token",
                "invalid branch_repository_token",
            ),
            (
                "branch_repository_token=..",
                "invalid branch_repository_token",
            ),
            (
                "branch_repository_token=bad.lock",
                "invalid branch_repository_token",
            ),
            ("attempt=abc", "invalid attempt"),
            ("attempt=+1", "invalid attempt"),
            ("attempt=-1", "invalid attempt"),
            ("attempt=01", "invalid attempt"),
            ("attempt=00", "invalid attempt"),
            ("attempt=", "invalid attempt"),
            ("attempt= 1", "invalid attempt"),
            ("attempt=1 ", "invalid attempt"),
            ("attempt=4294967296", "invalid attempt"),
            ("attempt=1é", "invalid attempt"),
            ("fencing_token=fence-7", "invalid fencing_token"),
            ("fencing_token=07", "invalid fencing_token"),
            ("fencing_token=-1", "invalid fencing_token"),
            (
                "trusted_author_identity=NoPipe",
                "invalid trusted_author_identity",
            ),
            (
                "trusted_committer_identity=NoPipe",
                "invalid trusted_committer_identity",
            ),
            (
                "verification_time=2026-01-01t00:00:00z",
                "invalid verification_time",
            ),
            (
                "verification_time=2026-01-01T00:00:00+00:00",
                "invalid verification_time",
            ),
            ("verification_key=bad", "invalid verification_key"),
        ];
        for (line, message) in invalid_lines {
            let text = format!("{valid}{line}\n");
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(message.to_string())),
                "{line}"
            );
        }
        Ok(())
    }

    #[test]
    fn config_from_text_checks_unknown_key_and_version_before_required_fields() -> TestResult {
        assert_eq!(
            GatewayConfig::from_text("version=2\n"),
            Err(GitError::InvalidConfig(
                "unsupported config version".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text(&format!("organization_id={ORGANIZATION_ID}\n")),
            Err(GitError::InvalidConfig(
                "unsupported config version".to_string()
            ))
        );
        assert_eq!(
            GatewayConfig::from_text("mystery=value\nversion=2\n"),
            Err(GitError::InvalidConfig("unknown config key".to_string()))
        );
        assert_eq!(
            GatewayConfig::from_text("version=1\n"),
            Err(GitError::InvalidConfig(
                "missing config key: organization_id".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn config_from_text_reports_missing_required_keys() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        for key in [
            "organization_id",
            "repository_id",
            "task_id",
            "run_id",
            "slug",
            "branch_repository_token",
            "attempt",
            "base_oid",
            "expected_upstream_oid",
            "upstream_path",
            "require_signed_commits",
            "change_set_id",
            "change_set_state",
            "fencing_token",
            "peer_identity",
            "trusted_author_identity",
            "trusted_committer_identity",
            "verification_time",
        ] {
            let text = text_without_line(&valid, key);
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(format!(
                    "missing config key: {key}"
                ))),
                "{key}"
            );
        }
        let without_two = text_without_line(
            &text_without_line(&valid, "organization_id"),
            "repository_id",
        );
        assert_eq!(
            GatewayConfig::from_text(&without_two),
            Err(GitError::InvalidConfig(
                "missing config key: organization_id".to_string()
            ))
        );
        let ordered_keys = [
            "organization_id",
            "repository_id",
            "task_id",
            "run_id",
            "slug",
            "branch_repository_token",
            "attempt",
            "base_oid",
            "expected_upstream_oid",
            "upstream_path",
            "require_signed_commits",
            "change_set_id",
            "change_set_state",
            "fencing_token",
            "peer_identity",
            "trusted_author_identity",
            "trusted_committer_identity",
            "verification_time",
        ];
        for pair in ordered_keys.windows(2) {
            let missing_pair = text_without_line(&text_without_line(&valid, pair[0]), pair[1]);
            assert_eq!(
                GatewayConfig::from_text(&missing_pair),
                Err(GitError::InvalidConfig(format!(
                    "missing config key: {}",
                    pair[0]
                ))),
                "{} before {}",
                pair[0],
                pair[1]
            );
        }
        Ok(())
    }

    #[test]
    fn config_from_text_runs_validation_after_required_fields() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        let empty_organization = valid.replacen(
            &format!("organization_id={ORGANIZATION_ID}\n"),
            "organization_id=\n",
            1,
        );
        assert_eq!(
            GatewayConfig::from_text(&empty_organization),
            Err(GitError::InvalidConfig(
                "invalid organization_id".to_string()
            ))
        );
        let legacy_refname = format!("{valid}expected_refname=refs/tags/v1\n");
        assert_eq!(
            GatewayConfig::from_text(&legacy_refname),
            Err(GitError::InvalidConfig("unknown config key".to_string()))
        );
        let token_mismatch =
            valid.replacen("slug=repository\n", "slug=acme/endpoint-protocol\n", 1);
        assert_eq!(
            GatewayConfig::from_text(&token_mismatch),
            Err(GitError::InvalidConfig(
                "invalid branch_repository_token".to_string()
            ))
        );
        let invalid_base = format!(
            "{}base_oid=not-an-oid\n",
            text_without_line(&valid, "base_oid")
        );
        assert_eq!(
            GatewayConfig::from_text(&invalid_base),
            Err(GitError::InvalidConfig("invalid base OID".to_string()))
        );
        let invalid_upstream = format!(
            "{}expected_upstream_oid=not-an-oid\n",
            text_without_line(&valid, "expected_upstream_oid")
        );
        assert_eq!(
            GatewayConfig::from_text(&invalid_upstream),
            Err(GitError::InvalidConfig(
                "invalid expected upstream OID".to_string()
            ))
        );
        let empty_upstream = format!(
            "{}upstream_path=\n",
            text_without_line(&valid, "upstream_path")
        );
        assert_eq!(
            GatewayConfig::from_text(&empty_upstream),
            Err(GitError::InvalidConfig("empty upstream path".to_string()))
        );
        let edge_whitespace_upstream = valid.replacen(
            "upstream_path=/tmp/upstream.git\n",
            "upstream_path= /tmp/upstream.git\n",
            1,
        );
        assert_eq!(
            GatewayConfig::from_text(&edge_whitespace_upstream),
            Err(GitError::InvalidConfig("invalid upstream URL".to_string()))
        );
        let control_upstream = valid.replacen(
            "upstream_path=/tmp/upstream.git\n",
            "upstream_path=/tmp/bad\u{1}path\n",
            1,
        );
        assert_eq!(
            GatewayConfig::from_text(&control_upstream),
            Err(GitError::InvalidConfig("invalid config value".to_string()))
        );
        let url_upstream = valid.replacen(
            "upstream_path=/tmp/upstream.git\n",
            "upstream_path=https://example.invalid/upstream.git\n",
            1,
        );
        let parsed_url_upstream = GatewayConfig::from_text(&url_upstream)?;
        assert_eq!(
            parsed_url_upstream.upstream_path,
            "https://example.invalid/upstream.git"
        );
        let mut control_identity = config.clone();
        control_identity.upstream_path = "/tmp/bad\u{1}path".to_string();
        assert_eq!(
            control_identity.validate(),
            Err(GitError::InvalidConfig("invalid upstream URL".to_string()))
        );
        let no_trusted_author = text_without_line(&valid, "trusted_author_identity");
        assert_eq!(
            GatewayConfig::from_text(&no_trusted_author),
            Err(GitError::InvalidConfig(
                "missing config key: trusted_author_identity".to_string()
            ))
        );
        let mut invalid_identity = config.clone();
        invalid_identity.trusted_author_identity = CommitIdentity {
            name: String::new(),
            email: "bot@xfeat.invalid".to_string(),
        };
        assert_eq!(
            invalid_identity.validate(),
            Err(GitError::InvalidConfig(
                "invalid trusted author identity".to_string()
            ))
        );
        let mut invalid_committer = config;
        invalid_committer.trusted_committer_identity = CommitIdentity {
            name: "XFeat Bot".to_string(),
            email: String::new(),
        };
        assert_eq!(
            invalid_committer.validate(),
            Err(GitError::InvalidConfig(
                "invalid trusted committer identity".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn gateway_config_uses_trusted_pair_and_verification_key_set() -> TestResult {
        let time = verification_time()?;
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let deadline = time + Duration::days(7);
        let active = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let verify_only = key_record(
            KEY_ID_TWO,
            [9_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::VerifyOnly,
            Some(deadline),
            time,
        )?;
        let mut config = config()?;
        config.verification_keys =
            verification_set(time, vec![active.clone(), verify_only.clone()])?;
        let text = config.to_text();
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed, config);
        assert_eq!(parsed.verification_keys.keys().count(), 2);
        let key_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("verification_key="))
            .collect();
        assert_eq!(key_lines.len(), 2);
        assert!(key_lines[0].starts_with(&format!("verification_key={KEY_ID_ONE}|")));
        assert!(key_lines[1].starts_with(&format!("verification_key={KEY_ID_TWO}|")));
        assert!(key_lines[1].ends_with("|verify_only|2026-01-08T00:00:00Z"));
        for legacy in [
            "author=Alice|alice@xfeat.invalid",
            "committer=Carol|carol@xfeat.invalid",
            "bot_public_key_blob=a2V5YmxvYg==",
        ] {
            let text = format!("{}{legacy}\n", config.to_text());
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig("unknown config key".to_string()))
            );
        }
        let mut wrong_organization = config.clone();
        wrong_organization.organization_id = "organization-xf7".to_string();
        assert_eq!(
            wrong_organization.validate(),
            Err(GitError::InvalidConfig(
                "invalid organization_id".to_string()
            ))
        );
        let mut wrong_repository = config.clone();
        wrong_repository.repository_id = "repository-xf7".to_string();
        assert_eq!(
            wrong_repository.validate(),
            Err(GitError::InvalidConfig("invalid repository_id".to_string()))
        );
        let mut wrong_run = config.clone();
        wrong_run.run_id = "run-xf7".to_string();
        assert_eq!(
            wrong_run.validate(),
            Err(GitError::InvalidConfig("invalid run_id".to_string()))
        );
        let mut wrong_change_set = config.clone();
        wrong_change_set.change_set_id = "change_set-xf7".to_string();
        assert_eq!(
            wrong_change_set.validate(),
            Err(GitError::InvalidConfig("invalid change_set_id".to_string()))
        );
        let mut wrong_attempt_ref = config.clone();
        wrong_attempt_ref.attempt = 1;
        assert_eq!(
            wrong_attempt_ref.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut wrong_ref_shape = config.clone();
        wrong_ref_shape.expected_refname =
            format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/../escape");
        assert_eq!(
            wrong_ref_shape.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut wrong_ref_run = config.clone();
        wrong_ref_run.expected_refname =
            "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000011/0/repository"
                .to_string();
        assert_eq!(
            wrong_ref_run.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut wrong_ref_token = config.clone();
        wrong_ref_token.expected_refname =
            format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/other-token");
        assert_eq!(
            wrong_ref_token.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut wrong_branch_name = config.clone();
        wrong_branch_name.expected_branch_name = format!("agent/{TASK_ID}/{RUN_ID}/1/repository");
        assert_eq!(
            wrong_branch_name.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut zero_padded_refname = config.clone();
        zero_padded_refname.attempt = 1;
        zero_padded_refname.expected_branch_name = format!("agent/{TASK_ID}/{RUN_ID}/1/repository");
        zero_padded_refname.expected_refname =
            format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/01/repository");
        assert_eq!(
            zero_padded_refname.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut zero_padded_branch_name = config.clone();
        zero_padded_branch_name.attempt = 1;
        zero_padded_branch_name.expected_refname =
            format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/1/repository");
        zero_padded_branch_name.expected_branch_name =
            format!("agent/{TASK_ID}/{RUN_ID}/01/repository");
        assert_eq!(
            zero_padded_branch_name.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut oversized_refname = config.clone();
        oversized_refname.expected_refname = wrapper_expected_refname_256();
        assert_eq!(
            oversized_refname.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut wrong_task = config.clone();
        wrong_task.task_id = "task-1".to_string();
        assert_eq!(
            wrong_task.validate(),
            Err(GitError::InvalidConfig("invalid task_id".to_string()))
        );
        let mut wrong_slug = config.clone();
        wrong_slug.slug = "..".to_string();
        assert_eq!(
            wrong_slug.validate(),
            Err(GitError::InvalidConfig("invalid slug".to_string()))
        );
        let mut wrong_token = config.clone();
        wrong_token.branch_repository_token = "bad/token".to_string();
        assert_eq!(
            wrong_token.validate(),
            Err(GitError::InvalidConfig(
                "invalid branch_repository_token".to_string()
            ))
        );
        let mut mismatched_token = config.clone();
        mismatched_token.branch_repository_token = "other-token".to_string();
        assert_eq!(
            mismatched_token.validate(),
            Err(GitError::InvalidConfig(
                "invalid branch_repository_token".to_string()
            ))
        );
        let mut control_upstream = config.clone();
        control_upstream.upstream_path = "/tmp/bad\u{1}path".to_string();
        assert_eq!(
            control_upstream.validate(),
            Err(GitError::InvalidConfig("invalid upstream URL".to_string()))
        );
        let mut whitespace_upstream = config.clone();
        whitespace_upstream.upstream_path = " /tmp/upstream.git".to_string();
        assert_eq!(
            whitespace_upstream.validate(),
            Err(GitError::InvalidConfig("invalid upstream URL".to_string()))
        );
        let mut negative_fence = config.clone();
        negative_fence.fencing_token = -1;
        assert_eq!(
            negative_fence.validate(),
            Err(GitError::InvalidConfig("invalid fencing token".to_string()))
        );
        let mut bad_base = config.clone();
        bad_base.base_oid = "not-an-oid".to_string();
        assert_eq!(
            bad_base.validate(),
            Err(GitError::InvalidConfig("invalid base OID".to_string()))
        );
        let mut bad_upstream_oid = config.clone();
        bad_upstream_oid.expected_upstream_oid = "not-an-oid".to_string();
        assert_eq!(
            bad_upstream_oid.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected upstream OID".to_string()
            ))
        );
        let mut empty_upstream = config.clone();
        empty_upstream.upstream_path = String::new();
        assert_eq!(
            empty_upstream.validate(),
            Err(GitError::InvalidConfig("empty upstream path".to_string()))
        );
        let mut zero_base = config.clone();
        zero_base.base_oid = ZERO_OID.to_string();
        zero_base.expected_upstream_oid = ZERO_OID.to_string();
        zero_base.validate()?;
        let mut evaluated_mismatch = config.clone();
        evaluated_mismatch.verification_keys =
            verification_set(time + Duration::nanoseconds(1), vec![active.clone()])?;
        assert_eq!(
            evaluated_mismatch.validate(),
            Err(GitError::InvalidConfig(
                "verification_keys evaluated_at does not match verification_time".to_string()
            ))
        );
        let mut set_organization_mismatch = config.clone();
        set_organization_mismatch.verification_keys = verification_set(time, Vec::new())?;
        set_organization_mismatch.organization_id =
            Uuid::from_u128(0x0190_a000_0000_7000_8000_0000_0000_00ff).to_string();
        assert_eq!(
            set_organization_mismatch.validate(),
            Err(GitError::InvalidConfig(
                "verification_keys organization_id does not match".to_string()
            ))
        );
        let mut rejected_allowed = config.clone();
        rejected_allowed.rejected_verification_keys = vec![active.clone()];
        assert_eq!(
            rejected_allowed.validate(),
            Err(GitError::InvalidConfig(
                "rejected_verification_keys record is allowed at verification_time".to_string()
            ))
        );
        let retired = key_record(
            KEY_ID_THREE,
            [11_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let revoked = key_record(
            KEY_ID_FOUR,
            [13_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Revoked,
            None,
            time,
        )?;
        let mut unsorted = config.clone();
        unsorted.rejected_verification_keys = vec![revoked.clone(), retired.clone()];
        assert_eq!(
            unsorted.validate(),
            Err(GitError::InvalidConfig(
                "rejected_verification_keys are not sorted by key_id".to_string()
            ))
        );
        let duplicate_key = key_record(
            KEY_ID_ONE,
            [13_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let mut duplicate_key_config = config.clone();
        duplicate_key_config.rejected_verification_keys = vec![duplicate_key];
        assert_eq!(
            duplicate_key_config.validate(),
            Err(GitError::InvalidConfig(
                "duplicate verification_key".to_string()
            ))
        );
        let duplicate_blob = key_record(
            KEY_ID_TWO,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let mut duplicate_blob_config = config.clone();
        duplicate_blob_config.rejected_verification_keys = vec![duplicate_blob];
        assert_eq!(
            duplicate_blob_config.validate(),
            Err(GitError::InvalidConfig(
                "duplicate verification_key".to_string()
            ))
        );
        let mut empty_set = config;
        empty_set.verification_keys = verification_set(time, Vec::new())?;
        empty_set.validate()?;
        Ok(())
    }

    #[test]
    fn gateway_config_codec_rejects_ambiguous_identity_and_key_fields() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        let blob = base64_encode(&key_blob([7_u8; 32])?);
        let long_name = "a".repeat(257);
        let cases: Vec<(String, &str)> = vec![
            (
                "trusted_author_identity=Alice|a|alice@xfeat.invalid".to_string(),
                "invalid trusted_author_identity",
            ),
            (
                "trusted_author_identity=Alice=Bad|alice@xfeat.invalid".to_string(),
                "invalid trusted_author_identity",
            ),
            (
                "trusted_author_identity=Alice<Bad|alice@xfeat.invalid".to_string(),
                "invalid trusted_author_identity",
            ),
            (
                format!("trusted_author_identity={long_name}|alice@xfeat.invalid"),
                "invalid trusted_author_identity",
            ),
            (
                "trusted_committer_identity=|carol@xfeat.invalid".to_string(),
                "invalid trusted_committer_identity",
            ),
            (
                format!("verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob}|active"),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob}|active|-|extra"
                ),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob}|active|extra"
                ),
                "invalid verification_key verify_until",
            ),
            (
                format!("verification_key=NOT-A-UUID|XFeat Bot|bot@xfeat.invalid|{blob}|active|-"),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key=0190A000-0000-7000-8000-000000000006|XFeat Bot|bot@xfeat.invalid|{blob}|active|-"
                ),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={}|XFeat Bot|bot@xfeat.invalid|{blob}|active|-",
                    "0190a000-0000-4000-8000-000000000006"
                ),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob} |active|-"
                ),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob}=|active|-"
                ),
                "invalid verification_key",
            ),
            (
                format!("verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|aGk=|active|-"),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|{blob}|pending|-"
                ),
                "invalid verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|{blob}|verify_only|-"
                ),
                "invalid verification_key verify_until",
            ),
            (
                format!(
                    "verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|{blob}|verify_only|2026-01-08t00:00:00z"
                ),
                "invalid verification_key verify_until",
            ),
            (
                format!(
                    "verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|{blob}|retired|2026-01-08T00:00:00Z"
                ),
                "invalid verification_key verify_until",
            ),
            (
                format!(
                    "verification_key={KEY_ID_ONE}|XFeat Bot|bot@xfeat.invalid|{blob}|active|-"
                ),
                "duplicate verification_key",
            ),
            (
                format!(
                    "verification_key={KEY_ID_TWO}|XFeat Bot|bot@xfeat.invalid|{blob}|retired|-"
                ),
                "duplicate verification_key",
            ),
            (
                "trusted_author_identity=Alice|bad\x01value".to_string(),
                "invalid config value",
            ),
        ];
        for (line, message) in cases {
            let text = format!("{valid}{line}\n");
            assert_eq!(
                GatewayConfig::from_text(&text),
                Err(GitError::InvalidConfig(message.to_string())),
                "{line}"
            );
        }
        let no_keys = text_without_line(&valid, "verification_key");
        let parsed = GatewayConfig::from_text(&no_keys)?;
        assert_eq!(parsed.verification_keys.keys().count(), 0);
        assert!(parsed.rejected_verification_keys.is_empty());
        let old_id = valid.replacen(
            &format!("organization_id={ORGANIZATION_ID}\n"),
            "organization_id=organization-xf7\n",
            1,
        );
        assert_eq!(
            GatewayConfig::from_text(&old_id),
            Err(GitError::InvalidConfig(
                "invalid organization_id".to_string()
            ))
        );
        let attempt_ref_mismatch = format!("{}attempt=1\n", text_without_line(&valid, "attempt"));
        let parsed_attempt = GatewayConfig::from_text(&attempt_ref_mismatch)?;
        assert_eq!(parsed_attempt.attempt, 1);
        assert!(parsed_attempt.expected_refname.ends_with("/1/repository"));
        assert!(
            parsed_attempt
                .expected_branch_name
                .ends_with("/1/repository")
        );
        Ok(())
    }

    #[test]
    fn config_attempt_zero_one_two_and_max_are_canonical() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid = config.to_text();
        let without_attempt = text_without_line(&valid, "attempt");
        let mut refnames = Vec::new();
        for attempt in ["0", "1", "2", "4294967295"] {
            let parsed =
                GatewayConfig::from_text(&format!("{without_attempt}attempt={attempt}\n"))?;
            assert_eq!(parsed.attempt.to_string(), attempt);
            assert!(
                parsed
                    .expected_refname
                    .ends_with(&format!("/{attempt}/repository"))
            );
            refnames.push(parsed.expected_refname);
        }
        assert_ne!(refnames[0], refnames[1]);
        assert_ne!(refnames[1], refnames[2]);
        let mut stale = config;
        stale.attempt = 2;
        assert_eq!(
            stale.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn config_text_cannot_supply_derived_branch_or_refname() -> TestResult {
        let config = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let text = config.to_text();
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("expected_refname="))
        );
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("expected_branch_name="))
        );
        for legacy in [
            format!("expected_refname={}\n", expected_refname()?),
            format!("expected_branch_name={}\n", expected_branch_name()?),
            format!("expected_refname={}\n", wrapper_expected_refname_256()),
        ] {
            assert_eq!(
                GatewayConfig::from_text(&format!("{text}{legacy}")),
                Err(GitError::InvalidConfig("unknown config key".to_string())),
                "{legacy}"
            );
        }
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed.expected_branch_name, expected_branch_name()?);
        assert_eq!(parsed.expected_refname, expected_refname()?);
        Ok(())
    }

    #[test]
    fn gateway_config_codec_partitions_rejected_keys_and_round_trips() -> TestResult {
        let time = verification_time()?;
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let deadline_future = time + Duration::days(7);
        let deadline_past = time - Duration::nanoseconds(1);
        let active = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let verify_only = key_record(
            KEY_ID_TWO,
            [9_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::VerifyOnly,
            Some(deadline_future),
            time,
        )?;
        let expired = key_record(
            KEY_ID_THREE,
            [11_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::VerifyOnly,
            Some(deadline_past),
            time,
        )?;
        let retired = key_record(
            KEY_ID_FOUR,
            [13_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let revoked = key_record(
            KEY_ID_FIVE,
            [15_u8; 32],
            trusted,
            SshBotKeyStatus::Revoked,
            None,
            time,
        )?;
        let mut config = config()?;
        config.verification_keys =
            verification_set(time, vec![verify_only.clone(), active.clone()])?;
        config.rejected_verification_keys = vec![expired.clone(), retired.clone(), revoked.clone()];
        let text = config.to_text();
        let lines: Vec<&str> = text.lines().collect();
        let scalar_order = vec![
            "version=1".to_string(),
            format!("organization_id={ORGANIZATION_ID}"),
            format!("repository_id={REPOSITORY_ID}"),
            format!("task_id={TASK_ID}"),
            format!("run_id={RUN_ID}"),
            "slug=repository".to_string(),
            "branch_repository_token=repository".to_string(),
            "attempt=0".to_string(),
            format!("base_oid={PARENT_OID_ONE}"),
            format!("expected_upstream_oid={ZERO_OID}"),
            "upstream_path=/tmp/upstream.git".to_string(),
            "require_signed_commits=true".to_string(),
            format!("change_set_id={CHANGE_SET_ID}"),
            "change_set_state=open".to_string(),
            "fencing_token=7".to_string(),
            "peer_identity=vsock:42".to_string(),
            "trusted_author_identity=XFeat Bot|bot@xfeat.invalid".to_string(),
            "trusted_committer_identity=XFeat Bot|bot@xfeat.invalid".to_string(),
            format!("verification_time={VERIFICATION_TIME_TEXT}"),
        ];
        for (index, expected_line) in scalar_order.iter().enumerate() {
            assert_eq!(lines[index], expected_line.as_str());
        }
        assert_eq!(lines.len(), scalar_order.len() + 5);
        let key_lines = &lines[scalar_order.len()..];
        let expected_key_ids = [
            KEY_ID_ONE,
            KEY_ID_TWO,
            KEY_ID_THREE,
            KEY_ID_FOUR,
            KEY_ID_FIVE,
        ];
        for (line, key_id) in key_lines.iter().zip(expected_key_ids) {
            assert!(line.starts_with(&format!("verification_key={key_id}|")));
        }
        assert!(key_lines[0].contains("|active|-"));
        assert!(key_lines[1].contains("|verify_only|2026-01-08T00:00:00Z"));
        assert!(key_lines[2].contains("|verify_only|2025-12-31T23:59:59.999999999Z"));
        assert!(key_lines[3].contains("|retired|-"));
        assert!(key_lines[4].contains("|revoked|-"));
        let parsed = GatewayConfig::from_text(&text)?;
        assert_eq!(parsed, config);
        assert_eq!(parsed.verification_keys.keys().count(), 2);
        let rejected_ids: Vec<String> = parsed
            .rejected_verification_keys
            .iter()
            .map(|record| record.key_id.to_string())
            .collect();
        assert_eq!(
            rejected_ids,
            vec![
                KEY_ID_THREE.to_string(),
                KEY_ID_FOUR.to_string(),
                KEY_ID_FIVE.to_string()
            ]
        );
        assert_eq!(parsed.to_text(), text);
        assert_eq!(parsed.verification_keys.keys().count(), 2);
        assert!(
            parsed
                .verification_keys
                .get_by_public_key_blob(&verify_only.public_key_blob)
                .is_some()
        );
        assert!(
            parsed
                .verification_keys
                .get_by_public_key_blob(&retired.public_key_blob)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn gateway_commit_wrapper_uses_canonical_parser() -> TestResult {
        let raw_unsigned = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                "x-custom value".to_string(),
                " continuation".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        let parsed_git = parse_git_commit(raw_unsigned.as_bytes())?;
        let parsed_gateway = parse_gateway_commit(raw_unsigned.as_bytes())?;
        assert_eq!(parsed_gateway.tree, parsed_git.tree);
        assert_eq!(parsed_gateway.parents, parsed_git.parents);
        assert_eq!(parsed_gateway.author, parsed_git.author.identity);
        assert_eq!(parsed_gateway.committer, parsed_git.committer.identity);
        assert_eq!(parsed_gateway.unsigned_payload, raw_unsigned.as_bytes());
        assert_eq!(parsed_gateway.signature_binary, None);

        let unsigned = trusted_commit("gpgsig payload\n");
        let key = SshBotKeySigningKey::from_seed([7_u8; 32])?;
        let signature = key.sign_git_payload(unsigned.as_bytes());
        let armoured_lines = signature.armor.trim_end().lines().collect::<Vec<_>>();
        let mut signed_headers = vec![format!("tree {TREE_OID}")];
        for (index, line) in armoured_lines.iter().enumerate() {
            if index == 0 {
                signed_headers.push(format!("gpgsig {line}"));
            } else {
                signed_headers.push(format!(" {line}"));
            }
        }
        signed_headers.push(format!("author {IDENTITY_LINE}"));
        signed_headers.push(format!("committer {IDENTITY_LINE}"));
        let signed_raw = commit_raw(&signed_headers, "gpgsig payload\n");
        let parsed_signed = parse_gateway_commit(signed_raw.as_bytes())?;
        assert_eq!(parsed_signed.unsigned_payload, unsigned.as_bytes());
        assert_eq!(
            parsed_signed.signature_binary.as_ref(),
            Some(&signature.binary)
        );
        let parsed_signed_git = parse_git_commit(signed_raw.as_bytes())?;
        assert_eq!(parsed_signed_git.unsigned_payload, unsigned.as_bytes());

        let duplicate_gpgsig = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig one".to_string(),
                "gpgsig two".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(duplicate_gpgsig.as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate gpgsig".to_string()
            ))
        );
        let variant = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig-sha256 fake".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(variant.as_bytes()),
            Err(GitError::SignatureInvalid(
                "unsupported gpgsig header".to_string()
            ))
        );
        let malformed_armor = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig not-an-armor".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(malformed_armor.as_bytes()),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        let sha256_tree = commit_raw(
            &[
                format!("tree {}", "a".repeat(64)),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(sha256_tree.as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "unsupported object format".to_string()
            ))
        );
        let zero_tree = commit_raw(
            &[
                format!("tree {ZERO_OID}"),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(zero_tree.as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let zero_parent = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {ZERO_OID}"),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            parse_gateway_commit(zero_parent.as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid parent header".to_string()
            ))
        );
        for (raw, wrapper_accepts) in [
            (raw_unsigned.as_bytes(), true),
            (signed_raw.as_bytes(), true),
            (duplicate_gpgsig.as_bytes(), false),
            (variant.as_bytes(), false),
            (malformed_armor.as_bytes(), false),
        ] {
            assert!(parse_git_commit(raw).is_ok());
            assert_eq!(
                parse_gateway_commit(raw).is_ok(),
                wrapper_accepts,
                "wrapper classification mismatch"
            );
        }
        Ok(())
    }

    #[test]
    fn gateway_commit_verification_accepts_active_and_unexpired_verify_only_keys() -> TestResult {
        let time = verification_time()?;
        let store = Arc::new(InMemoryBotKeyStore::new());
        let ring = BotKeyRing::new(store, Arc::new(NoopGitAuditHook));
        let organization_id = organization_uuid()?;
        let identity = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let key_a = ring.generate(organization_id, identity.clone(), time)?;
        let handle_a = ring.active_signing_key(organization_id)?;
        let unsigned = trusted_commit("signed body\n");
        let signed_a = handle_a.sign_git_payload(unsigned.as_bytes());
        let raw_a = embed_signature(&unsigned, &signed_a.armor);
        let rotate_at = time + Duration::days(1);
        let outcome = ring.rotate(
            xfeat_secrets::BotKeyRotationRequest::new(
                organization_id,
                Uuid::parse_str("0190a000-0000-7000-8000-0000000000f1")?,
            )
            .with_overlap_days(7),
            rotate_at,
        )?;
        let deadline = outcome.previous_verify_until;
        assert_eq!(deadline, rotate_at + Duration::days(7));
        let key_b = outcome.new_active_key.clone();
        let handle_b = ring.active_signing_key(organization_id)?;
        let signed_b = handle_b.sign_git_payload(unsigned.as_bytes());
        let raw_b = embed_signature(&unsigned, &signed_b.armor);

        let config_at_rotate = ring_config_at(&ring, organization_id, rotate_at)?;
        assert_eq!(config_at_rotate.verification_keys.keys().count(), 2);
        let hook = RecordingHook::default();
        validate_commit_object(&config_at_rotate, HOOK_OID, raw_a.as_bytes(), &hook)?;
        validate_commit_object(&config_at_rotate, HOOK_OID, raw_b.as_bytes(), &hook)?;
        assert!(hook.events()?.is_empty());

        let config_at_deadline = ring_config_at(&ring, organization_id, deadline)?;
        assert_eq!(config_at_deadline.verification_keys.keys().count(), 2);
        validate_commit_object(&config_at_deadline, HOOK_OID, raw_a.as_bytes(), &hook)?;
        assert!(hook.events()?.is_empty());

        let after_deadline = deadline + Duration::nanoseconds(1);
        let config_after = ring_config_at(&ring, organization_id, after_deadline)?;
        assert_eq!(config_after.verification_keys.keys().count(), 1);
        assert_eq!(config_after.rejected_verification_keys.len(), 1);
        assert_eq!(
            config_after.rejected_verification_keys[0].key_id,
            key_a.key_id
        );
        let error = validate_commit_object(&config_after, HOOK_OID, raw_a.as_bytes(), &hook)
            .err()
            .ok_or_else(|| test_error("expired verify_only key unexpectedly accepted"))?;
        assert_eq!(error, GitError::SignatureInvalid(HOOK_OID.to_string()));
        validate_commit_object(&config_after, HOOK_OID, raw_b.as_bytes(), &hook)?;
        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        assert_refuse_event(
            &events[0],
            HOOK_OID,
            GitAuditReasonCode::KeyExpired,
            Some((
                &key_a.key_id.to_string(),
                GitAuditKeyStatus::VerifyOnly,
                Some(deadline.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            )),
        )?;
        assert_eq!(
            key_b.key_id,
            config_after
                .verification_keys
                .keys()
                .next()
                .map(|r| r.key_id)
                .ok_or_else(|| test_error("missing active key"))?
        );
        Ok(())
    }

    #[test]
    fn gateway_commit_verification_rejects_expired_retired_revoked_and_unknown_keys() -> TestResult
    {
        let time = verification_time()?;
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let deadline = time - Duration::nanoseconds(1);
        let active = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let expired = key_record(
            KEY_ID_TWO,
            [9_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::VerifyOnly,
            Some(deadline),
            time,
        )?;
        let retired = key_record(
            KEY_ID_THREE,
            [11_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let revoked = key_record(
            KEY_ID_FOUR,
            [13_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Revoked,
            None,
            time,
        )?;
        let mut config = config()?;
        config.verification_keys = verification_set(time, vec![active.clone()])?;
        config.rejected_verification_keys = vec![expired.clone(), retired.clone(), revoked.clone()];
        config.validate()?;
        let unsigned = trusted_commit("signed body\n");
        let hook = RecordingHook::default();
        let raw_active = signed_commit(&unsigned, [7_u8; 32])?;
        validate_commit_object(&config, HOOK_OID, raw_active.as_bytes(), &hook)?;
        let raw_expired = signed_commit(&unsigned, [9_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, raw_expired.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let raw_retired = signed_commit(&unsigned, [11_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, raw_retired.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let raw_revoked = signed_commit(&unsigned, [13_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, raw_revoked.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let raw_unknown = signed_commit(&unsigned, [15_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, raw_unknown.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let events = hook.events()?;
        assert_eq!(events.len(), 4);
        let expired_deadline = format_rfc3339(deadline)?;
        assert_refuse_event(
            &events[0],
            HOOK_OID,
            GitAuditReasonCode::KeyExpired,
            Some((
                KEY_ID_TWO,
                GitAuditKeyStatus::VerifyOnly,
                Some(expired_deadline),
            )),
        )?;
        assert_refuse_event(
            &events[1],
            HOOK_OID,
            GitAuditReasonCode::KeyRetired,
            Some((KEY_ID_THREE, GitAuditKeyStatus::Retired, None)),
        )?;
        assert_refuse_event(
            &events[2],
            HOOK_OID,
            GitAuditReasonCode::KeyRevoked,
            Some((KEY_ID_FOUR, GitAuditKeyStatus::Revoked, None)),
        )?;
        assert_refuse_event(&events[3], HOOK_OID, GitAuditReasonCode::KeyUnknown, None)?;

        let tampered = raw_active.replacen("signed body", "tampered body", 1);
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, tampered.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let mut policy_off = config.clone();
        policy_off.require_signed_commits = false;
        validate_commit_object(&policy_off, HOOK_OID, unsigned.as_bytes(), &hook)?;
        validate_commit_object(&policy_off, HOOK_OID, raw_active.as_bytes(), &hook)?;
        let malformed_armor = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig not-an-armor".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&policy_off, HOOK_OID, malformed_armor.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        let variant = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig-sha256 fake".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, variant.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let multiple = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig one".to_string(),
                "gpgsig two".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, multiple.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, unsigned.as_bytes(), &hook),
            Err(GitError::SignatureRequired(HOOK_OID.to_string()))
        );
        let forged = unsigned_commit_with_identity(
            "Eve <eve@evil.invalid>",
            "Eve <eve@evil.invalid>",
            "forged body\n",
        );
        let raw_forged = signed_commit(&forged, [7_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, raw_forged.as_bytes(), &hook),
            Err(GitError::CommitIdentityRejected(
                "author mismatch".to_string()
            ))
        );
        let forged_committer = unsigned_commit_with_identity(
            "XFeat Bot <bot@xfeat.invalid>",
            "Eve <eve@evil.invalid>",
            "forged body\n",
        );
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, forged_committer.as_bytes(), &hook),
            Err(GitError::CommitIdentityRejected(
                "committer mismatch".to_string()
            ))
        );
        let parser_error = b"tree not-an-oid\n\nbody\n";
        assert!(validate_commit_object(&config, HOOK_OID, parser_error, &hook).is_err());
        let zero_oid = validate_commit_object(&config, ZERO_OID, raw_active.as_bytes(), &hook);
        assert!(zero_oid.is_err());
        let events_before_empty = hook.events()?.len();
        let empty_set = verification_set(time, Vec::new())?;
        let mut empty_config = config.clone();
        empty_config.verification_keys = empty_set;
        empty_config.rejected_verification_keys = Vec::new();
        assert_eq!(
            validate_commit_object(&empty_config, HOOK_OID, raw_active.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let events = hook.events()?;
        assert_eq!(events.len(), events_before_empty + 1);
        assert_refuse_event(
            events
                .last()
                .ok_or_else(|| test_error("missing empty set event"))?,
            HOOK_OID,
            GitAuditReasonCode::KeyUnknown,
            None,
        )?;

        {
            let store = Arc::new(InMemoryBotKeyStore::new());
            let ring = BotKeyRing::new(store, Arc::new(NoopGitAuditHook));
            let organization_id = organization_uuid()?;
            ring.generate(organization_id, trusted.clone(), time)?;
            let handle = ring.active_signing_key(organization_id)?;
            let raw = {
                let unsigned = trusted_commit("ring body\n");
                let signed = handle.sign_git_payload(unsigned.as_bytes());
                embed_signature(&unsigned, &signed.armor)
            };
            let config_before = ring_config_at(&ring, organization_id, time)?;
            validate_commit_object(
                &config_before,
                HOOK_OID,
                raw.as_bytes(),
                &RecordingHook::default(),
            )?;
            let record = ring.records(organization_id)?;
            let active_key_id = record
                .iter()
                .find(|record| record.status == SshBotKeyStatus::Active)
                .ok_or_else(|| test_error("missing active key"))?
                .key_id;
            ring.retire(organization_id, active_key_id, time)?;
            let config_after = ring_config_at(&ring, organization_id, time)?;
            assert_eq!(config_after.verification_keys.keys().count(), 0);
            let retire_hook = RecordingHook::default();
            assert_eq!(
                validate_commit_object(&config_after, HOOK_OID, raw.as_bytes(), &retire_hook),
                Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
            );
            let retire_events = retire_hook.events()?;
            assert_eq!(retire_events.len(), 1);
            assert_refuse_event(
                &retire_events[0],
                HOOK_OID,
                GitAuditReasonCode::KeyRetired,
                Some((&active_key_id.to_string(), GitAuditKeyStatus::Retired, None)),
            )?;
        }
        Ok(())
    }

    fn format_rfc3339(value: DateTime<Utc>) -> Result<String, TestError> {
        Ok(value.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }

    #[test]
    fn gateway_expected_refname_exact_and_preconditions_order() -> TestResult {
        let config = config()?;
        let expected_refname = expected_refname()?;
        let temp = tempfile::tempdir()?;
        let wrong_ref_suffix = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: PARENT_OID_TWO.to_string(),
            refname: format!("{expected_refname}-extra"),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &wrong_ref_suffix, &[]),
            Err(GitError::RefMappingMismatch {
                expected: expected_refname.clone(),
                actual: format!("{expected_refname}-extra"),
            })
        );
        let short_ref = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: PARENT_OID_TWO.to_string(),
            refname: "refs/heads/main".to_string(),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &short_ref, &[]),
            Err(GitError::RefMappingMismatch {
                expected: expected_refname.clone(),
                actual: "refs/heads/main".to_string(),
            })
        );
        let mut malformed_expected = config.clone();
        malformed_expected.expected_refname = "x".to_string();
        assert_eq!(
            validate_push_update(temp.path(), &malformed_expected, &short_ref, &[]),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );
        let mut closed = config.clone();
        closed.change_set_state = ChangeSetState::Closed;
        assert_eq!(
            validate_push_update(
                temp.path(),
                &closed,
                &wrong_ref_suffix,
                &["ci.skip".to_string()]
            ),
            Err(GitError::ProtectedRef(
                "ChangeSet is not open for publication".to_string()
            ))
        );
        assert_eq!(
            validate_push_update(
                temp.path(),
                &config,
                &wrong_ref_suffix,
                &["ci.skip".to_string()]
            ),
            Err(GitError::PushOptionsRejected)
        );
        let stale = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(42),
            fencing_token: "6".to_string(),
        };
        let line = format!("{ZERO_OID} {PARENT_OID_TWO} {expected_refname}");
        assert_eq!(
            run_pre_receive_hook_for_peer(
                temp.path(),
                &config,
                &stale,
                &[line],
                &[],
                &NoopGitAuditHook,
            ),
            Err(GitError::BindingMismatch("fencing token"))
        );
        let forged = unsigned_commit_with_identity(
            "Eve <eve@evil.invalid>",
            "XFeat Bot <bot@xfeat.invalid>",
            "forged\n",
        );
        let hook = RecordingHook::default();
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, forged.as_bytes(), &hook),
            Err(GitError::CommitIdentityRejected(
                "author mismatch".to_string()
            ))
        );
        assert!(hook.events()?.is_empty());
        let zero_ref = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: PARENT_OID_ONE.to_string(),
            refname: expected_refname.clone(),
        };
        assert_eq!(
            super::update_base(&config, &zero_ref),
            config.base_oid.as_str()
        );
        let old_ref = RefUpdate {
            old_oid: PARENT_OID_TWO.to_string(),
            new_oid: PARENT_OID_ONE.to_string(),
            refname: expected_refname,
        };
        assert_eq!(update_base(&config, &old_ref), PARENT_OID_TWO);
        assert!(is_git_oid(ZERO_OID));
        Ok(())
    }

    #[test]
    fn gateway_debug_errors_config_and_signature_refuse_are_redacted() -> TestResult {
        let canary_name = "CANARY_NAME_7f3a";
        let canary_email = "canary@xfeat.invalid";
        let canary_body = "CANARY_BODY_91c2";
        let canary_armor = "CANARY_ARMOR_55";
        let canary_tree = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let canary_parent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let time = verification_time()?;
        let canary_identity = identity(canary_name, canary_email)?;
        let canary_record = key_record(
            KEY_ID_ONE,
            [0xAB_u8; 32],
            canary_identity.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let mut config = config()?;
        config.trusted_author_identity = canary_identity.clone();
        config.trusted_committer_identity = canary_identity.clone();
        config.verification_keys = verification_set(time, vec![canary_record.clone()])?;
        config.upstream_path = format!("/tmp/{canary_body}");
        config.peer_identity = PeerIdentity::IsolatedGatewayToken(canary_armor.to_string());
        config.validate()?;
        let config_debug = format!("{config:?}");
        let expected_refname = expected_refname()?;
        let expected_branch_name = expected_branch_name()?;
        let seed_hex = "ab".repeat(32);
        let seed_base64 = base64_encode(&[0xAB_u8; 32]);
        for canary in [
            canary_name,
            canary_email,
            canary_body,
            canary_armor,
            canary_tree,
            canary_parent,
            seed_hex.as_str(),
            seed_base64.as_str(),
            KEY_ID_ONE,
            expected_refname.as_str(),
            expected_branch_name.as_str(),
            ORGANIZATION_ID,
            REPOSITORY_ID,
            TASK_ID,
            RUN_ID,
            CHANGE_SET_ID,
            "1111111111111111111111111111111111111111",
            "/tmp/upstream.git",
        ] {
            assert!(!config_debug.contains(canary), "{config_debug}");
        }

        let unsigned = format!(
            "tree {canary_tree}\nparent {canary_parent}\nauthor {canary_name} <{canary_email}> 1700000000 +0000\ncommitter {canary_name} <{canary_email}> 1700000000 +0000\n\n{canary_body}"
        );
        let signing_key = SshBotKeySigningKey::from_seed([0xAB_u8; 32])?;
        let signed = signing_key.sign_git_payload(unsigned.as_bytes());
        let raw_signed = embed_signature(&unsigned, &signed.armor);
        let gateway_commit = parse_gateway_commit(raw_signed.as_bytes())?;
        let commit_debug = format!("{gateway_commit:?}");
        for canary in [
            canary_name,
            canary_email,
            canary_body,
            canary_armor,
            canary_tree,
            canary_parent,
        ] {
            assert!(!commit_debug.contains(canary), "{commit_debug}");
        }
        let valid_codec = codec_config(ChangeSetState::Open, PeerIdentity::VsockGuestCid(42))?;
        let valid_text = valid_codec.to_text();
        let malicious_lines = [
            format!("trusted_author_identity={canary_name}|{canary_email}|extra"),
            format!("trusted_committer_identity={canary_name}=bad|{canary_email}"),
            format!(
                "verification_key={KEY_ID_ONE}|{canary_name}|{canary_email}|{seed_base64}|pending|-"
            ),
            format!(
                "verification_key=bad-{canary_name}|{canary_name}|{canary_email}|{seed_base64}|active|-"
            ),
            "peer_identity=token:".to_string(),
            format!("peer_identity={canary_body}"),
            format!("verification_time={canary_body}"),
            format!("task_id={canary_body}"),
            format!("slug={canary_body}/bad@"),
            format!("branch_repository_token={canary_body}/bad"),
            format!("base_oid={canary_body}"),
            format!("upstream_path= {canary_body}"),
            format!("upstream_path=bad\u{1}{canary_body}"),
        ];
        for line in malicious_lines {
            let text = format!("{valid_text}{line}\n");
            let error = match GatewayConfig::from_text(&text) {
                Ok(_) => return Err(test_error(format!("malicious line accepted: {line}"))),
                Err(error) => error,
            };
            let rendered = format!("{error:?} {error}");
            for canary in [
                canary_name,
                canary_email,
                canary_body,
                canary_armor,
                seed_hex.as_str(),
                seed_base64.as_str(),
                expected_refname.as_str(),
                expected_branch_name.as_str(),
                ORGANIZATION_ID,
                REPOSITORY_ID,
                TASK_ID,
                RUN_ID,
                CHANGE_SET_ID,
            ] {
                assert!(!rendered.contains(canary), "{rendered}");
            }
        }
        for (field, bad_value) in [
            ("task_id", canary_body),
            ("slug", canary_body),
            ("branch_repository_token", canary_body),
            ("base_oid", canary_body),
            ("upstream_path", canary_body),
        ] {
            let mut invalid = config.clone();
            match field {
                "task_id" => invalid.task_id = bad_value.to_string(),
                "slug" => invalid.slug = bad_value.to_string(),
                "branch_repository_token" => {
                    invalid.branch_repository_token = bad_value.to_string()
                }
                "base_oid" => invalid.base_oid = bad_value.to_string(),
                "upstream_path" => invalid.upstream_path = format!(" {bad_value}"),
                _ => return Err(test_error("unexpected canary field")),
            }
            let error = match invalid.validate() {
                Err(error) => error,
                Ok(()) => return Err(test_error(format!("invalid {field} accepted"))),
            };
            let rendered = format!("{error:?} {error} {invalid:?}");
            assert!(!rendered.contains(canary_body), "{rendered}");
            assert!(!rendered.contains(expected_refname.as_str()), "{rendered}");
            assert!(
                !rendered.contains(expected_branch_name.as_str()),
                "{rendered}"
            );
            let fixture_error = GitFixtureError::GitCommandFailed("static detail");
            let rendered_fixture = format!("{fixture_error} {fixture_error:?}");
            assert!(!rendered_fixture.contains(canary_body));
            let rejection = crate::branch::BranchMetadataRejection::InvalidUpstreamUrl;
            let rendered_rejection = format!("{rejection} {rejection:?} {}", rejection.reason());
            assert!(!rendered_rejection.contains(canary_body));
        }
        let hook = RecordingHook::default();
        let tampered = raw_signed.replacen(canary_body, "CANARY_BODY_changed", 1);
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, tampered.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(HOOK_OID.to_string()))
        );
        let unsigned_commit = trusted_commit(canary_body);
        assert_eq!(
            validate_commit_object(&config, HOOK_OID, unsigned_commit.as_bytes(), &hook),
            Err(GitError::CommitIdentityRejected(
                "author mismatch".to_string()
            ))
        );
        let malformed = format!(
            "tree {TREE_OID}\nauthor {canary_name} malformed\ncommitter {IDENTITY_LINE}\n\n{canary_body}"
        );
        assert_eq!(
            validate_commit_object(
                &config,
                HOOK_OID,
                commit_raw(
                    &[
                        format!("tree {TREE_OID}"),
                        format!("author {canary_name} malformed"),
                        format!("committer {IDENTITY_LINE}"),
                    ],
                    canary_body
                )
                .as_bytes(),
                &hook
            )
            .map_err(|error| error.to_string()),
            Err("commit identity rejected: malformed identity".to_string())
        );
        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        assert_refuse_event(
            &events[0],
            HOOK_OID,
            GitAuditReasonCode::SignatureInvalid,
            None,
        )?;
        let rendered_event = format!("{:?}", events[0]);
        for canary in [
            canary_name,
            canary_email,
            canary_body,
            canary_armor,
            seed_base64.as_str(),
        ] {
            assert!(!rendered_event.contains(canary), "{rendered_event}");
        }
        let malformed_error = format!(
            "{:?}",
            validate_commit_object(&config, HOOK_OID, malformed.as_bytes(), &hook)
        );
        for canary in [canary_name, canary_email, canary_body, canary_armor] {
            assert!(!malformed_error.contains(canary), "{malformed_error}");
        }
        let _ = PARENT_OID_ONE;
        Ok(())
    }

    #[test]
    fn gateway_audit_signature_refuse_records_exact_reasons_and_fail_closed_hook() -> TestResult {
        let time = verification_time()?;
        let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
        let deadline = time - Duration::nanoseconds(1);
        let active = key_record(
            KEY_ID_ONE,
            [7_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Active,
            None,
            time,
        )?;
        let expired = key_record(
            KEY_ID_TWO,
            [9_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::VerifyOnly,
            Some(deadline),
            time,
        )?;
        let retired = key_record(
            KEY_ID_THREE,
            [11_u8; 32],
            trusted.clone(),
            SshBotKeyStatus::Retired,
            None,
            time,
        )?;
        let revoked = key_record(
            KEY_ID_FOUR,
            [13_u8; 32],
            trusted,
            SshBotKeyStatus::Revoked,
            None,
            time,
        )?;
        let mut config = config()?;
        config.verification_keys = verification_set(time, vec![active.clone()])?;
        config.rejected_verification_keys = vec![expired.clone(), retired.clone(), revoked.clone()];
        config.validate()?;
        let hook = RecordingHook::default();
        let oid = HOOK_OID;
        let trusted_commit_raw = trusted_commit("audited body\n");
        let signed_active = signed_commit(&trusted_commit_raw, [7_u8; 32])?;
        validate_commit_object(&config, oid, signed_active.as_bytes(), &hook)?;
        assert!(hook.events()?.is_empty());

        assert_eq!(
            validate_commit_object(&config, oid, trusted_commit_raw.as_bytes(), &hook),
            Err(GitError::SignatureRequired(oid.to_string()))
        );
        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        assert_refuse_event(&events[0], oid, GitAuditReasonCode::SignatureMissing, None)?;

        let malformed_armor = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig not-an-armor".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&config, oid, malformed_armor.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        let mut policy_off = config.clone();
        policy_off.require_signed_commits = false;
        assert_eq!(
            validate_commit_object(&policy_off, oid, malformed_armor.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        validate_commit_object(&policy_off, oid, trusted_commit_raw.as_bytes(), &hook)?;
        validate_commit_object(&policy_off, oid, signed_active.as_bytes(), &hook)?;

        let variant = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig-sha256 fake".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&config, oid, variant.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(oid.to_string()))
        );
        let multiple = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "gpgsig one".to_string(),
                "gpgsig two".to_string(),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body\n",
        );
        assert_eq!(
            validate_commit_object(&config, oid, multiple.as_bytes(), &hook),
            Err(GitError::SignatureInvalid(oid.to_string()))
        );
        for (seed, reason, key) in [
            (
                [9_u8; 32],
                GitAuditReasonCode::KeyExpired,
                Some((
                    KEY_ID_TWO,
                    GitAuditKeyStatus::VerifyOnly,
                    Some(format_rfc3339(deadline)?),
                )),
            ),
            (
                [11_u8; 32],
                GitAuditReasonCode::KeyRetired,
                Some((KEY_ID_THREE, GitAuditKeyStatus::Retired, None)),
            ),
            (
                [13_u8; 32],
                GitAuditReasonCode::KeyRevoked,
                Some((KEY_ID_FOUR, GitAuditKeyStatus::Revoked, None)),
            ),
            ([15_u8; 32], GitAuditReasonCode::KeyUnknown, None),
        ] {
            let raw = signed_commit(&trusted_commit_raw, seed)?;
            assert_eq!(
                validate_commit_object(&config, oid, raw.as_bytes(), &hook),
                Err(GitError::SignatureInvalid(oid.to_string()))
            );
            let events = hook.events()?;
            assert_refuse_event(
                events.last().ok_or_else(|| test_error("missing event"))?,
                oid,
                reason,
                key,
            )?;
        }
        let forged = unsigned_commit_with_identity(
            "Eve <eve@evil.invalid>",
            "Eve <eve@evil.invalid>",
            "forged\n",
        );
        let forged_signed = signed_commit(&forged, [7_u8; 32])?;
        let events_before_identity = hook.events()?.len();
        assert_eq!(
            validate_commit_object(&config, oid, forged_signed.as_bytes(), &hook),
            Err(GitError::CommitIdentityRejected(
                "author mismatch".to_string()
            ))
        );
        assert_eq!(hook.events()?.len(), events_before_identity);
        let events_before_parse = hook.events()?.len();
        assert!(validate_commit_object(&config, oid, b"tree broken\n\nbody", &hook).is_err());
        assert_eq!(hook.events()?.len(), events_before_parse);
        assert!(
            validate_commit_object(&config, ZERO_OID, signed_active.as_bytes(), &hook).is_err()
        );
        assert_eq!(hook.events()?.len(), events_before_parse);

        let events = hook.events()?;
        let expected_reasons = vec![
            GitAuditReasonCode::SignatureMissing,
            GitAuditReasonCode::SignatureInvalid,
            GitAuditReasonCode::SignatureInvalid,
            GitAuditReasonCode::SignatureInvalid,
            GitAuditReasonCode::SignatureInvalid,
            GitAuditReasonCode::KeyExpired,
            GitAuditReasonCode::KeyRetired,
            GitAuditReasonCode::KeyRevoked,
            GitAuditReasonCode::KeyUnknown,
        ];
        let reasons: Vec<GitAuditReasonCode> = events
            .iter()
            .filter_map(|event| event.metadata.reason_code)
            .collect();
        assert_eq!(reasons, expected_reasons);
        for event in &events {
            assert_eq!(event.action, GitAuditAction::GitGatewaySignatureRefuse);
            assert_eq!(event.decision, GitAuditDecision::Deny);
            event.validate()?;
        }

        let failing = FailingHook::new();
        assert_eq!(
            validate_commit_object(&config, oid, trusted_commit_raw.as_bytes(), &failing),
            Err(GitError::SignatureRequired(oid.to_string()))
        );
        let raw_expired = signed_commit(&trusted_commit_raw, [9_u8; 32])?;
        assert_eq!(
            validate_commit_object(&config, oid, raw_expired.as_bytes(), &failing),
            Err(GitError::SignatureInvalid(oid.to_string()))
        );
        let attempts = failing.attempts()?;
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0].metadata.reason_code,
            Some(GitAuditReasonCode::SignatureMissing)
        );
        assert_eq!(
            attempts[1].metadata.reason_code,
            Some(GitAuditReasonCode::KeyExpired)
        );
        for event in &attempts {
            event.validate()?;
        }
        Ok(())
    }

    #[test]
    fn commit_parser_unsigned_preserves_fields_and_body() -> TestResult {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                format!("parent {PARENT_OID_ONE}"),
                format!("parent {PARENT_OID_TWO}"),
                format!("author {IDENTITY_LINE}"),
                format!("committer {IDENTITY_LINE}"),
            ],
            "body line\n\nwith trailing\n\n",
        );
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.tree, TREE_OID);
        assert_eq!(
            parsed.parents,
            vec![PARENT_OID_ONE.to_string(), PARENT_OID_TWO.to_string()]
        );
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert_eq!(parsed.author.email, "bot@xfeat.invalid");
        assert_eq!(parsed.committer, parsed.author);
        assert_eq!(parsed.unsigned_payload, raw.as_bytes());
        assert_eq!(parsed.signature_binary, None);
        Ok(())
    }

    #[test]
    fn commit_parser_preserves_unknown_and_continuation_headers() -> TestResult {
        let raw = commit_raw(
            &[
                format!("tree {TREE_OID}"),
                "x-custom value".to_string(),
                "  indented continuation  ".to_string(),
                format!("author {IDENTITY_LINE}"),
                "x-second".to_string(),
                " continuation".to_string(),
                format!("committer {IDENTITY_LINE}"),
            ],
            "\nleading blank\n\n",
        );
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, raw.as_bytes());
        assert_eq!(parsed.tree, TREE_OID);
        assert_eq!(parsed.author.name, "XFeat Bot");
        assert_eq!(parsed.committer.email, "bot@xfeat.invalid");
        assert_eq!(parsed.signature_binary, None);
        Ok(())
    }

    #[test]
    fn commit_parser_folds_gpgsig_continuations_and_excludes_them_from_payload() -> TestResult {
        let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
        let unsigned = format!(
            "tree {TREE_OID}\nauthor {IDENTITY_LINE}\nx-custom value\ncommitter {IDENTITY_LINE}\n\nsigned message\n"
        );
        let signed = key.sign_git_payload(unsigned.as_bytes());
        let armor_lines = signed.armor.trim_end().lines().collect::<Vec<_>>();
        let mut header_lines = vec![format!("tree {TREE_OID}")];
        for (line_index, armor_line) in armor_lines.iter().enumerate() {
            if line_index == 0 {
                header_lines.push(format!("gpgsig {armor_line}"));
            } else if line_index % 2 == 0 {
                header_lines.push(format!("  {armor_line}"));
            } else {
                header_lines.push(format!(" {armor_line}"));
            }
        }
        header_lines.push(format!("author {IDENTITY_LINE}"));
        header_lines.push("x-custom value".to_string());
        header_lines.push(format!("committer {IDENTITY_LINE}"));
        let raw = commit_raw(&header_lines, "signed message\n");
        let parsed = parse_gateway_commit(raw.as_bytes())?;
        assert_eq!(parsed.unsigned_payload, unsigned.as_bytes());
        assert_eq!(parsed.signature_binary.as_ref(), Some(&signed.binary));
        Ok(())
    }

    #[test]
    fn commit_parser_rejects_duplicates() {
        let mut duplicate_gpgsig = basic_commit_headers();
        duplicate_gpgsig.insert(1, "gpgsig one".to_string());
        duplicate_gpgsig.insert(2, "gpgsig two".to_string());
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_gpgsig, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate gpgsig".to_string()
            ))
        );
        let duplicate_tree = vec![
            format!("tree {TREE_OID}"),
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let duplicate_author = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "author malformed".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate author".to_string()
            ))
        );
        let duplicate_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
            "committer malformed".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate committer".to_string()
            ))
        );
        let duplicate_encoding = vec![
            format!("tree {TREE_OID}"),
            "encoding UTF-8".to_string(),
            "encoding UTF-8".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&duplicate_encoding, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "duplicate encoding".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_rejects_invalid_tree_parent_and_identities() {
        let invalid_tree = vec![
            "tree not-an-oid".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&invalid_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let uppercase_tree = vec![
            format!("tree {}", TREE_OID.to_uppercase()),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&uppercase_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid tree header".to_string()
            ))
        );
        let invalid_parent = vec![
            format!("tree {TREE_OID}"),
            "parent not-an-oid".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&invalid_parent, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid parent header".to_string()
            ))
        );
        let malformed_author = vec![
            format!("tree {TREE_OID}"),
            "author no angle brackets 1700 +0000".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let malformed_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "committer no angle brackets 1700 +0000".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let empty_author_name = vec![
            format!("tree {TREE_OID}"),
            "author  <bot@xfeat.invalid> 1700 +0000".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&empty_author_name, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid signing policy: invalid identity name".to_string()
            ))
        );
        let empty_committer_email = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
            "committer XFeat Bot <> 1700 +0000".to_string(),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&empty_committer_email, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "invalid signing policy: invalid identity email".to_string()
            ))
        );
        let malformed_timestamp = vec![
            format!("tree {TREE_OID}"),
            "author XFeat Bot <bot@xfeat.invalid> nope +0000".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_timestamp, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let unsupported_encoding = vec![
            format!("tree {TREE_OID}"),
            "encoding ISO-8859-1".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&unsupported_encoding, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "unsupported encoding".to_string()
            ))
        );
        let malformed_mergetag = vec![
            format!("tree {TREE_OID}"),
            "mergetag bad".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_mergetag, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed mergetag".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_reports_missing_headers_and_separator_in_order() {
        assert_eq!(
            parse_gateway_commit(format!("tree {TREE_OID}\nauthor {IDENTITY_LINE}").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing header separator".to_string()
            ))
        );
        let missing_tree = vec![
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_tree, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected("missing tree".to_string()))
        );
        let missing_author = vec![
            format!("tree {TREE_OID}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_author, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing author".to_string()
            ))
        );
        let missing_committer = vec![
            format!("tree {TREE_OID}"),
            format!("author {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&missing_committer, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "missing committer".to_string()
            ))
        );
        let malformed_before_missing = vec![
            "author malformed".to_string(),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed_before_missing, "body\n").as_bytes()),
            Err(GitError::CommitIdentityRejected(
                "malformed identity".to_string()
            ))
        );
        let tag =
            b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmessage\n";
        assert_eq!(
            parse_gateway_commit(tag),
            Err(GitError::CommitIdentityRejected("missing tree".to_string()))
        );
    }

    #[test]
    fn commit_parser_rejects_non_utf8_header() {
        let raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor \xff\n\nbody";
        assert_eq!(
            parse_gateway_commit(raw),
            Err(GitError::CommitIdentityRejected(
                "non-UTF-8 header".to_string()
            ))
        );
        let no_separator = b"tree \xff\nbody";
        assert_eq!(
            parse_gateway_commit(no_separator),
            Err(GitError::CommitIdentityRejected(
                "non-UTF-8 header".to_string()
            ))
        );
        let non_utf8_body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\ncommitter XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n\xff";
        assert_eq!(
            parse_gateway_commit(non_utf8_body),
            Err(GitError::CommitIdentityRejected(
                "non-UTF-8 header".to_string()
            ))
        );
    }

    #[test]
    fn commit_parser_maps_malformed_armor_to_signature_invalid() {
        let mut malformed = vec![
            format!("tree {TREE_OID}"),
            "gpgsig not-an-armor".to_string(),
            format!("author {IDENTITY_LINE}"),
            format!("committer {IDENTITY_LINE}"),
        ];
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed, "body\n").as_bytes()),
            Err(GitError::SignatureInvalid(
                "SSHSIG signature verification failed".to_string()
            ))
        );
        malformed[1] = "gpgsig -----BEGIN SSH SIGNATURE-----".to_string();
        malformed.insert(2, " !!!!".to_string());
        malformed.insert(3, " -----END SSH SIGNATURE-----".to_string());
        assert_eq!(
            parse_gateway_commit(commit_raw(&malformed, "body\n").as_bytes()),
            Err(GitError::SignatureInvalid(
                "invalid signing request: invalid base64 character".to_string()
            ))
        );
    }

    #[test]
    fn publication_preconditions_precede_ref_and_hook_checks() -> TestResult {
        let mut config = config()?;
        config.change_set_state = ChangeSetState::Closed;
        let temp = tempfile::tempdir()?;
        let update = RefUpdate {
            old_oid: ZERO_OID.to_string(),
            new_oid: PARENT_OID_TWO.to_string(),
            refname: "refs/heads/main".to_string(),
        };
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::ProtectedRef(
                "ChangeSet is not open for publication".to_string()
            ))
        );
        assert_eq!(
            run_pre_receive_hook(
                temp.path(),
                &config,
                &[],
                &["ci.skip".to_string()],
                &NoopGitAuditHook,
            ),
            Err(GitError::ProtectedRef(
                "ChangeSet is not open for publication".to_string()
            ))
        );
        config.change_set_state = ChangeSetState::Open;
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::PushOptionsRejected)
        );
        assert_eq!(
            run_pre_receive_hook(
                temp.path(),
                &config,
                &[],
                &["ci.skip".to_string()],
                &NoopGitAuditHook,
            ),
            Err(GitError::PushOptionsRejected)
        );
        assert_eq!(
            run_pre_receive_hook(temp.path(), &config, &[], &[], &NoopGitAuditHook,),
            Err(GitError::ProtectedRef(
                "exactly one expected branch update is allowed".to_string()
            ))
        );
        config.organization_id.clear();
        config.change_set_state = ChangeSetState::Closed;
        assert_eq!(
            validate_push_update(temp.path(), &config, &update, &["ci.skip".to_string()]),
            Err(GitError::InvalidConfig(
                "empty organization/repository/run/change_set/fencing field".to_string()
            ))
        );
        Ok(())
    }

    #[test]
    fn hook_input_reader_splits_lines_and_skips_blank_lines() -> TestResult {
        let input: &[u8] = b"line one\r\n\n   \nline two\nline three";
        let lines = read_update_lines(std::io::Cursor::new(input))?;
        assert_eq!(lines, vec!["line one", "line two", "line three"]);
        let blank: &[u8] = b"\n  \n\t\r\n";
        let empty = read_update_lines(std::io::Cursor::new(blank))?;
        assert!(empty.is_empty());
        Ok(())
    }

    #[test]
    fn push_options_parser_uses_count_and_exact_indexed_names() {
        fn lookup(name: &str) -> Option<String> {
            match name {
                "GIT_PUSH_OPTION_0" => Some("first".to_string()),
                "GIT_PUSH_OPTION_2" => Some("third".to_string()),
                _ => None,
            }
        }
        assert!(parse_push_options(None, lookup).is_empty());
        assert!(parse_push_options(Some("not-a-number"), lookup).is_empty());
        assert!(parse_push_options(Some("-1"), lookup).is_empty());
        assert!(parse_push_options(Some("0"), lookup).is_empty());
        assert_eq!(
            parse_push_options(Some("3"), lookup),
            vec!["first".to_string(), "third".to_string()]
        );
        let requested = RefCell::new(Vec::new());
        let recording_lookup = |name: &str| {
            requested.borrow_mut().push(name.to_string());
            None
        };
        assert!(parse_push_options(Some("2"), recording_lookup).is_empty());
        assert_eq!(
            requested.into_inner(),
            vec![
                "GIT_PUSH_OPTION_0".to_string(),
                "GIT_PUSH_OPTION_1".to_string()
            ]
        );
    }

    enum WrapperTestReader {
        Bytes {
            data: Vec<u8>,
            position: usize,
            bytes_read: Arc<AtomicUsize>,
        },
        Failing,
    }

    impl WrapperTestReader {
        fn bytes(data: Vec<u8>) -> (Self, Arc<AtomicUsize>) {
            let bytes_read = Arc::new(AtomicUsize::new(0));
            (
                Self::Bytes {
                    data,
                    position: 0,
                    bytes_read: Arc::clone(&bytes_read),
                },
                bytes_read,
            )
        }
    }

    impl Read for WrapperTestReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self {
                Self::Bytes {
                    data,
                    position,
                    bytes_read,
                } => {
                    if buffer.is_empty() || *position >= data.len() {
                        return Ok(0);
                    }
                    let count = (data.len() - *position).min(buffer.len());
                    buffer[..count].copy_from_slice(&data[*position..*position + count]);
                    *position += count;
                    bytes_read.fetch_add(count, Ordering::SeqCst);
                    Ok(count)
                }
                Self::Failing => Err(io::Error::other("CANARY_WRAPPER_IO_SECRET")),
            }
        }
    }

    fn wrapper_frame(payload: &[u8]) -> Vec<u8> {
        let length = payload.len() + 4;
        let mut output = format!("{length:04x}").into_bytes();
        output.extend_from_slice(payload);
        output
    }

    fn wrapper_command_payload(old_oid: &str, new_oid: &str, refname: &str) -> Vec<u8> {
        format!("{old_oid} {new_oid} {refname}\n").into_bytes()
    }

    fn wrapper_command_with_capabilities(
        old_oid: &str,
        new_oid: &str,
        refname: &str,
        capability_text: &str,
    ) -> Vec<u8> {
        let mut payload = format!("{old_oid} {new_oid} {refname}").into_bytes();
        payload.push(0);
        payload.extend_from_slice(capability_text.as_bytes());
        payload.push(b'\n');
        payload
    }

    fn wrapper_expected_refname_256() -> String {
        let value = format!("refs/heads/agent/{TASK_ID}/{RUN_ID}/0/{}", "a".repeat(163));
        assert_eq!(value.len(), 256);
        value
    }

    struct WrapperRejectionCase {
        kind: ProtocolViolationKind,
        bytes: Vec<u8>,
        limits: PktLineLimits,
        expected_reason: &'static str,
        expected_submitted_refname: Option<String>,
        failing_reader: bool,
    }

    fn wrapper_rejection_cases(expected_refname: &str) -> Vec<WrapperRejectionCase> {
        let valid_command = wrapper_frame(&wrapper_command_payload(
            PARENT_OID_ONE,
            HOOK_OID,
            expected_refname,
        ));
        let mut multiple = valid_command.clone();
        multiple.extend_from_slice(&wrapper_frame(&wrapper_command_payload(
            PARENT_OID_TWO,
            HOOK_OID,
            "refs/heads/other",
        )));
        let read_failure = WrapperRejectionCase {
            kind: ProtocolViolationKind::ReadFailed,
            bytes: Vec::new(),
            limits: PktLineLimits::default(),
            expected_reason: "protocol_violation",
            expected_submitted_refname: None,
            failing_reader: true,
        };
        vec![
            WrapperRejectionCase {
                kind: ProtocolViolationKind::MalformedLength,
                bytes: b"zzzz".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::LengthBelowFour,
                bytes: b"0003".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::LineTooLong,
                bytes: b"1001".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::TruncatedLength,
                bytes: b"000".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::TruncatedLine,
                bytes: b"0014short".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnexpectedEndOfStream,
                bytes: Vec::new(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            read_failure,
            WrapperRejectionCase {
                kind: ProtocolViolationKind::InvalidControlByte,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE}\t{HOOK_OID} {expected_refname}\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnexpectedNul,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE} {HOOK_OID} {expected_refname}\0x\0y\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnsupportedProtocolVersion,
                bytes: wrapper_frame(b"version 1\n"),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnsupportedObjectFormat,
                bytes: wrapper_frame(
                    format!("{} {HOOK_OID} {expected_refname}\n", "a".repeat(64)).as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::DelimiterRejected,
                bytes: b"0001".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::ResponseEndRejected,
                bytes: b"0002".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::HeaderLimitExceeded,
                bytes: b"0000".to_vec(),
                limits: PktLineLimits {
                    max_header_bytes: 3,
                    ..PktLineLimits::default()
                },
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::CommandLineLimitExceeded,
                bytes: valid_command.clone(),
                limits: PktLineLimits {
                    max_command_lines: 0,
                    ..PktLineLimits::default()
                },
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::MalformedCommand,
                bytes: wrapper_frame(b"malformed\n"),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::MissingCommand,
                bytes: b"0000".to_vec(),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::InvalidOid,
                bytes: wrapper_frame(format!("bad-old {HOOK_OID} {expected_refname}\n").as_bytes()),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::ForbiddenNamespace,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE} {HOOK_OID} refs/tags/v1\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "refname_rejected",
                expected_submitted_refname: Some("refs/tags/v1".to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::InvalidRefname,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE} {HOOK_OID} refs/foo/bar\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "refname_rejected",
                expected_submitted_refname: Some("refs/foo/bar".to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnexpectedRefname,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE} {HOOK_OID} refs/heads/main\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "refname_rejected",
                expected_submitted_refname: Some("refs/heads/main".to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::DeletionRejected,
                bytes: wrapper_frame(
                    format!("{PARENT_OID_ONE} {ZERO_OID} {expected_refname}\n").as_bytes(),
                ),
                limits: PktLineLimits::default(),
                expected_reason: "refname_rejected",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::MultipleReferencesRejected,
                bytes: multiple,
                limits: PktLineLimits::default(),
                expected_reason: "multiple_references_rejected",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::PushOptionsRequested,
                bytes: wrapper_frame(&wrapper_command_with_capabilities(
                    PARENT_OID_ONE,
                    HOOK_OID,
                    expected_refname,
                    " push-option",
                )),
                limits: PktLineLimits::default(),
                expected_reason: "push_options_rejected",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnsupportedCapability,
                bytes: wrapper_frame(&wrapper_command_with_capabilities(
                    PARENT_OID_ONE,
                    HOOK_OID,
                    expected_refname,
                    " unknown",
                )),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: Some(expected_refname.to_string()),
                failing_reader: false,
            },
            WrapperRejectionCase {
                kind: ProtocolViolationKind::UnsupportedFeature,
                bytes: wrapper_frame(b"shallow\n"),
                limits: PktLineLimits::default(),
                expected_reason: "protocol_violation",
                expected_submitted_refname: None,
                failing_reader: false,
            },
        ]
    }

    #[test]
    fn gateway_admit_receive_pack_emits_validated_push_reject_events() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let base_config = config()?;
        let cases = wrapper_rejection_cases(&base_config.expected_refname);
        assert_eq!(cases.len(), 26);
        let advertisement_only = [
            ProtocolViolationKind::PushOptionsAdvertised,
            ProtocolViolationKind::EmptyAdvertisement,
            ProtocolViolationKind::MalformedAdvertisement,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
        ];
        let mut seen = Vec::new();
        for case in &cases {
            assert!(!seen.contains(&case.kind));
            seen.push(case.kind);
            assert!(!advertisement_only.contains(&case.kind));
        }
        for case in cases {
            let configured = base_config.clone();
            let hook = RecordingHook::default();
            let reader = if case.failing_reader {
                WrapperTestReader::Failing
            } else {
                WrapperTestReader::bytes(case.bytes.clone()).0
            };
            let result = configured.admit_receive_pack(reader, &advertised, &case.limits, &hook);
            let rejection = match result {
                Err(GitError::ProtocolViolation(rejection)) => rejection,
                Err(other) => {
                    return Err(test_error(format!(
                        "{:?}: expected ProtocolViolation, got {other}",
                        case.kind
                    )));
                }
                Ok(_) => {
                    return Err(test_error(format!(
                        "{:?}: expected rejection, got Ok",
                        case.kind
                    )));
                }
            };
            assert_eq!(rejection.kind(), case.kind);
            assert_eq!(rejection.reason_code().as_str(), case.expected_reason);
            assert_eq!(
                rejection.audit_submitted_refname(),
                case.expected_submitted_refname.as_deref()
            );
            let events = hook.events()?;
            assert_eq!(events.len(), 1, "{:?}: exactly one event", case.kind);
            let event = &events[0];
            assert_eq!(event.organization_id, ORGANIZATION_ID);
            assert_eq!(event.action, GitAuditAction::GitGatewayPushReject);
            assert_eq!(event.decision, GitAuditDecision::Deny);
            assert_eq!(event.resource_type, GitAuditResourceType::Repository);
            assert_eq!(event.resource_id, REPOSITORY_ID);
            event
                .validate()
                .map_err(|error| test_error(format!("event invalid: {error}")))?;
            assert_eq!(event.metadata.repository_id.as_deref(), Some(REPOSITORY_ID));
            assert_eq!(event.metadata.run_id.as_deref(), Some(RUN_ID));
            assert_eq!(event.metadata.attempt, Some(0));
            assert_eq!(event.metadata.fencing_token, Some(7));
            assert_eq!(event.metadata.change_set_id.as_deref(), Some(CHANGE_SET_ID));
            assert_eq!(
                event.metadata.expected_refname.as_deref(),
                Some(configured.expected_refname.as_str())
            );
            assert_eq!(
                event.metadata.submitted_refname.as_deref(),
                case.expected_submitted_refname.as_deref()
            );
            assert_eq!(
                event.metadata.reason_code.map(GitAuditReasonCode::as_str),
                Some(case.expected_reason)
            );
            assert!(event.metadata.commit_oid.is_none());
            assert!(event.metadata.key_id.is_none());
            assert!(event.metadata.algorithm.is_none());
            assert!(event.metadata.key_status.is_none());
            assert!(event.metadata.verify_until.is_none());
            assert!(event.metadata.destination_class.is_none());
        }

        let mut invalid_config = base_config.clone();
        invalid_config.expected_refname = "refs/tags/v1".to_string();
        let (reader, bytes_read) = WrapperTestReader::bytes(wrapper_frame(
            &wrapper_command_payload(PARENT_OID_ONE, HOOK_OID, &base_config.expected_refname),
        ));
        let hook = RecordingHook::default();
        let result = invalid_config.admit_receive_pack(
            reader,
            &advertised,
            &PktLineLimits::default(),
            &hook,
        );
        let message = match result {
            Err(GitError::InvalidConfig(message)) => message,
            Err(other) => return Err(test_error(format!("expected InvalidConfig, got {other}"))),
            Ok(_) => return Err(test_error("invalid config unexpectedly accepted")),
        };
        assert_eq!(message, "invalid expected_refname");
        assert_eq!(bytes_read.load(Ordering::SeqCst), 0);
        assert!(hook.events()?.is_empty());

        let mut invalid_256 = base_config.clone();
        invalid_256.expected_refname = wrapper_expected_refname_256();
        let (reader, bytes_read) = WrapperTestReader::bytes(wrapper_frame(
            &wrapper_command_payload(PARENT_OID_ONE, HOOK_OID, &base_config.expected_refname),
        ));
        let hook = RecordingHook::default();
        let result =
            invalid_256.admit_receive_pack(reader, &advertised, &PktLineLimits::default(), &hook);
        let message = match result {
            Err(GitError::InvalidConfig(message)) => message,
            Err(other) => return Err(test_error(format!("expected InvalidConfig, got {other}"))),
            Ok(_) => return Err(test_error("invalid config unexpectedly accepted")),
        };
        assert_eq!(message, "invalid expected_refname");
        assert_eq!(bytes_read.load(Ordering::SeqCst), 0);
        assert!(hook.events()?.is_empty());
        assert_eq!(
            invalid_256.validate(),
            Err(GitError::InvalidConfig(
                "invalid expected_refname".to_string()
            ))
        );

        let command_line = wrapper_command_with_capabilities(
            ZERO_OID,
            HOOK_OID,
            &base_config.expected_refname,
            " report-status side-band-64k object-format=sha1 agent=git/2.98.0-Darwin",
        );
        let command_frame = wrapper_frame(&command_line);
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000PACK");
        let (reader, bytes_read) = WrapperTestReader::bytes(stream);
        let hook = RecordingHook::default();
        let admitted = base_config.admit_receive_pack(
            reader,
            &advertised,
            &PktLineLimits::default(),
            &hook,
        )?;
        assert_eq!(admitted.header_bytes(), command_frame.len() + 4);
        assert_eq!(bytes_read.load(Ordering::SeqCst), command_frame.len() + 4);
        assert!(hook.events()?.is_empty());
        assert_eq!(admitted.command().refname, base_config.expected_refname);
        Ok(())
    }

    #[test]
    fn gateway_admit_receive_pack_omits_unsafe_guest_refnames_and_preserves_rejection_on_hook_failure()
    -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let configured = config()?;
        let unsafe_cases = vec![
            (
                "refs/tags/CANARY_PII@example.invalid".to_string(),
                ProtocolViolationKind::ForbiddenNamespace,
            ),
            (
                "refs/heads/CANARY_SECRET@example.invalid".to_string(),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                "refs/tags/CANARY_CONTROL\u{1}".to_string(),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("refs/tags/{}CANARY_OVERSIZED", "a".repeat(260)),
                ProtocolViolationKind::ForbiddenNamespace,
            ),
        ];
        for (refname, expected_kind) in unsafe_cases {
            let payload = format!("{PARENT_OID_ONE} {HOOK_OID} {refname}\n").into_bytes();
            let hook = RecordingHook::default();
            let reader = WrapperTestReader::bytes(wrapper_frame(&payload)).0;
            let result = configured.admit_receive_pack(
                reader,
                &advertised,
                &PktLineLimits::default(),
                &hook,
            );
            let rejection = match result {
                Err(GitError::ProtocolViolation(rejection)) => rejection,
                Err(other) => {
                    return Err(test_error(format!(
                        "unsafe guest ref expected ProtocolViolation, got {other}"
                    )));
                }
                Ok(_) => return Err(test_error("unsafe guest ref unexpectedly accepted")),
            };
            assert_eq!(rejection.kind(), expected_kind);
            assert!(rejection.audit_submitted_refname().is_none());
            let events = hook.events()?;
            assert_eq!(events.len(), 1);
            assert!(events[0].metadata.submitted_refname.is_none());
            events[0]
                .validate()
                .map_err(|error| test_error(format!("event invalid: {error}")))?;
            let error = GitError::ProtocolViolation(rejection.clone());
            for formatted in [
                format!("{rejection:?}"),
                rejection.to_string(),
                format!("{error:?}"),
                error.to_string(),
                format!("{:?}", events[0]),
            ] {
                assert!(!formatted.contains("CANARY_PII"));
                assert!(!formatted.contains("CANARY_SECRET"));
                assert!(!formatted.contains("CANARY_CONTROL"));
                assert!(!formatted.contains("CANARY_OVERSIZED"));
            }
        }

        for (payload, expected_kind) in [
            (
                format!(
                    "{PARENT_OID_ONE} {HOOK_OID} refs/heads/CANARY_MALFORMED@example.invalid\n"
                )
                .into_bytes(),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                format!("{PARENT_OID_ONE} {HOOK_OID} refs/heads/x@y\n").into_bytes(),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                b"malformed CANARY_MALFORMED_COMMAND\n".to_vec(),
                ProtocolViolationKind::MalformedCommand,
            ),
        ] {
            let hook = RecordingHook::default();
            let reader = WrapperTestReader::bytes(wrapper_frame(&payload)).0;
            let result = configured.admit_receive_pack(
                reader,
                &advertised,
                &PktLineLimits::default(),
                &hook,
            );
            let rejection = match result {
                Err(GitError::ProtocolViolation(rejection)) => rejection,
                Err(other) => {
                    return Err(test_error(format!(
                        "unsafe guest payload expected ProtocolViolation, got {other}"
                    )));
                }
                Ok(_) => return Err(test_error("unsafe guest payload unexpectedly accepted")),
            };
            assert_eq!(rejection.kind(), expected_kind);
            assert!(rejection.audit_submitted_refname().is_none());
            let events = hook.events()?;
            assert_eq!(events.len(), 1);
            assert!(events[0].metadata.submitted_refname.is_none());
            assert!(!format!("{rejection:?}").contains("CANARY_MALFORMED"));
            assert!(!rejection.to_string().contains("CANARY_MALFORMED"));
            assert!(!format!("{:?}", events[0]).contains("CANARY_MALFORMED"));
        }

        let failing_hook = FailingHook::new();
        let payload = format!("{PARENT_OID_ONE} {HOOK_OID} refs/heads/main\n").into_bytes();
        let reader = WrapperTestReader::bytes(wrapper_frame(&payload)).0;
        let result = configured.admit_receive_pack(
            reader,
            &advertised,
            &PktLineLimits::default(),
            &failing_hook,
        );
        let rejection = match result {
            Err(GitError::ProtocolViolation(rejection)) => rejection,
            Err(other) => {
                return Err(test_error(format!(
                    "failing hook expected ProtocolViolation, got {other}"
                )));
            }
            Ok(_) => return Err(test_error("failing hook unexpectedly accepted")),
        };
        assert_eq!(rejection.kind(), ProtocolViolationKind::UnexpectedRefname);
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/heads/main"));
        let attempts = failing_hook.attempts()?;
        assert_eq!(attempts.len(), 1);
        assert!(attempts[0].metadata.submitted_refname.is_some());

        let accepted_payload = wrapper_command_with_capabilities(
            ZERO_OID,
            HOOK_OID,
            &configured.expected_refname,
            " report-status",
        );
        let mut accepted_stream = wrapper_frame(&accepted_payload);
        accepted_stream.extend_from_slice(b"0000");
        let reader = WrapperTestReader::bytes(accepted_stream).0;
        let admitted = configured.admit_receive_pack(
            reader,
            &advertised,
            &PktLineLimits::default(),
            &failing_hook,
        )?;
        assert_eq!(admitted.command().refname, configured.expected_refname);
        assert_eq!(failing_hook.attempts()?.len(), 1);
        Ok(())
    }
}
