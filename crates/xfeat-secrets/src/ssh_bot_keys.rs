//! Organization-scoped SSH bot key ring, rotation lifecycle and store seam
//! (`ADR-0024`).
//!
//! Private seeds live only in zeroizing memory, are never cloneable or
//! serializable, and are redacted from `Debug` and error surfaces. The
//! in-memory store is a test/contract implementation; durable encrypted
//! persistence is owned by #203.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::git_audit::{
    GitAuditAction, GitAuditAlgorithm, GitAuditDecision, GitAuditError, GitAuditEvent,
    GitAuditHook, GitAuditKeyStatus, GitAuditMetadata, GitAuditReasonCode, GitAuditResourceType,
};
use crate::ssh_signing::{
    CommitIdentity, SSH_SIGNATURE_NAMESPACE_GIT, SignedSignature, armor_sshsig, base64_encode,
    decode_ed25519_public_key, is_safe_allowed_signers_principal,
};

pub const KEY_ALGORITHM_ED25519: &str = "ed25519";
pub const SSHSIG_HASH_SHA512: &str = "sha512";
pub const DEFAULT_BOT_KEY_OVERLAP_DAYS: u16 = 30;
pub const MIN_BOT_KEY_OVERLAP_DAYS: u16 = 7;
pub const MAX_BOT_KEY_OVERLAP_DAYS: u16 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshBotKeyAlgorithm {
    Ed25519,
}

impl SshBotKeyAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => KEY_ALGORITHM_ED25519,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshBotKeyHashAlgorithm {
    Sha512,
}

impl SshBotKeyHashAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha512 => SSHSIG_HASH_SHA512,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshBotKeyStatus {
    Active,
    VerifyOnly,
    Retired,
    Revoked,
}

impl SshBotKeyStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyOnly => "verify_only",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }

    /// `active` is always allowed; `verify_only` only while `now <= verify_until`.
    pub fn is_allowed(&self, verify_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
        match self {
            Self::Active => true,
            Self::VerifyOnly => verify_until.is_some_and(|deadline| now <= deadline),
            Self::Retired | Self::Revoked => false,
        }
    }
}

/// Public key metadata record; contains no private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshBotKeyRecord {
    pub organization_id: Uuid,
    pub key_id: Uuid,
    pub signing_identity: CommitIdentity,
    pub public_key_blob: Vec<u8>,
    pub algorithm: SshBotKeyAlgorithm,
    pub sshsig_hash: SshBotKeyHashAlgorithm,
    pub status: SshBotKeyStatus,
    pub verify_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SshBotKeyRecord {
    pub fn validate(&self) -> Result<(), SshBotKeyError> {
        if !is_uuid_v7(&self.organization_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
        }
        if !is_uuid_v7(&self.key_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "key_id must be a canonical UUIDv7",
            ));
        }
        validate_signing_identity(&self.signing_identity)?;
        if !is_canonical_ed25519_public_key_blob(&self.public_key_blob) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "public_key_blob must be a canonical ssh-ed25519 blob",
            ));
        }
        if self.verify_until.is_some() != (self.status == SshBotKeyStatus::VerifyOnly) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "verify_until must be present iff status is verify_only",
            ));
        }
        Ok(())
    }
}

/// Host-side Ed25519 private bot key; zeroizes its seed on drop and never
/// exposes key material through `Debug`, serialization or cloning.
pub struct SshBotKeySigningKey {
    seed: Zeroizing<[u8; 32]>,
}

impl SshBotKeySigningKey {
    /// Generates a fresh key from the OS CSPRNG through `getrandom`.
    pub fn generate() -> Result<Self, SshBotKeyError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| SshBotKeyError::RandomSourceFailed)?;
        Ok(Self { seed })
    }

    /// Loads a key from a 32-byte seed and zeroizes the caller's local copy.
    pub fn from_seed(mut seed: [u8; 32]) -> Result<Self, SshBotKeyError> {
        let stored = Zeroizing::new(seed);
        seed.zeroize();
        Ok(Self { seed: stored })
    }

    pub fn public_key_blob(&self) -> Vec<u8> {
        let signing_key = SigningKey::from_bytes(&self.seed);
        crate::ssh_signing::ed25519_public_key_blob(&signing_key.verifying_key())
    }

    /// Signs an `SSHSIG` payload in the `git` namespace with SHA-512.
    pub fn sign_sshsig(&self, payload: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::from_bytes(&self.seed);
        crate::ssh_signing::sign_sshsig_blob(&signing_key, payload)
    }

    pub fn sign_git_payload(&self, payload: &[u8]) -> SignedSignature {
        let binary = self.sign_sshsig(payload);
        let armor = armor_sshsig(&binary);
        SignedSignature { binary, armor }
    }
}

impl fmt::Debug for SshBotKeySigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SshBotKeySigningKey(<redacted>)")
    }
}

/// Active signing key handle bound to its validated key record.
pub struct SshBotKeySigningHandle {
    record: SshBotKeyRecord,
    signing_key: SshBotKeySigningKey,
}

impl SshBotKeySigningHandle {
    pub fn key_id(&self) -> Uuid {
        self.record.key_id
    }

    pub fn organization_id(&self) -> Uuid {
        self.record.organization_id
    }

    pub fn record(&self) -> &SshBotKeyRecord {
        &self.record
    }

    pub fn public_key_blob(&self) -> &[u8] {
        &self.record.public_key_blob
    }

    pub fn sign_sshsig(&self, payload: &[u8]) -> Vec<u8> {
        self.signing_key.sign_sshsig(payload)
    }

    pub fn sign_git_payload(&self, payload: &[u8]) -> SignedSignature {
        self.signing_key.sign_git_payload(payload)
    }
}

impl fmt::Debug for SshBotKeySigningHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshBotKeySigningHandle")
            .field("key_id", &self.record.key_id)
            .finish()
    }
}

/// Immutable allowed verification key set evaluated at one timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshBotKeyVerificationSet {
    organization_id: Uuid,
    evaluated_at: DateTime<Utc>,
    keys: BTreeMap<Uuid, SshBotKeyRecord>,
}

impl SshBotKeyVerificationSet {
    pub fn organization_id(&self) -> Uuid {
        self.organization_id
    }

    pub fn evaluated_at(&self) -> DateTime<Utc> {
        self.evaluated_at
    }

    pub fn keys(&self) -> impl Iterator<Item = &SshBotKeyRecord> {
        self.keys.values()
    }

    pub fn get(&self, key_id: &Uuid) -> Option<&SshBotKeyRecord> {
        self.keys.get(key_id)
    }

    pub fn get_by_public_key_blob(&self, public_key_blob: &[u8]) -> Option<&SshBotKeyRecord> {
        self.keys
            .values()
            .find(|record| record.public_key_blob.as_slice() == public_key_blob)
    }

    /// Builds an immutable verification set from explicit records after
    /// validating each record, organization scope, allowed status at
    /// `evaluated_at`, and duplicate key IDs/public blobs.
    pub fn from_records(
        organization_id: Uuid,
        evaluated_at: DateTime<Utc>,
        records: impl IntoIterator<Item = SshBotKeyRecord>,
    ) -> Result<Self, SshBotKeyError> {
        if !is_uuid_v7(&organization_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
        }
        let mut keys = BTreeMap::new();
        let mut public_keys = BTreeSet::new();
        for record in records {
            record.validate()?;
            if record.organization_id != organization_id {
                return Err(SshBotKeyError::InvalidKeyRecord(
                    "record organization_id does not match",
                ));
            }
            if !record.status.is_allowed(record.verify_until, evaluated_at) {
                return Err(SshBotKeyError::InvalidKeyRecord(
                    "key record is not allowed at evaluated_at",
                ));
            }
            if keys.contains_key(&record.key_id) {
                return Err(SshBotKeyError::InvalidKeyRecord(
                    "duplicate key_id in verification set",
                ));
            }
            if !public_keys.insert(record.public_key_blob.clone()) {
                return Err(SshBotKeyError::InvalidKeyRecord(
                    "duplicate public_key_blob in verification set",
                ));
            }
            keys.insert(record.key_id, record);
        }
        Ok(Self {
            organization_id,
            evaluated_at,
            keys,
        })
    }

    /// Generates `allowed_signers` lines only for keys in this allowed set,
    /// restricted to the signing-only `git` namespace.
    pub fn allowed_signers(&self) -> String {
        let mut output = String::new();
        for record in self.keys.values() {
            output.push_str(&record.signing_identity.email);
            output.push_str(" namespaces=\"");
            output.push_str(SSH_SIGNATURE_NAMESPACE_GIT);
            output.push_str("\" ssh-ed25519 ");
            output.push_str(&base64_encode(&record.public_key_blob));
            output.push('\n');
        }
        output
    }

    pub fn verify_ssh_git_signature(
        &self,
        payload: &[u8],
        signature_blob: &[u8],
    ) -> Result<SshBotKeyRecord, SshBotKeyVerificationError> {
        crate::ssh_signing::verify_ssh_git_signature_with_key_set(self, payload, signature_blob)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshBotKeyRejection {
    UnknownKey,
    Expired,
    Retired,
    Revoked,
}

impl SshBotKeyRejection {
    pub fn as_audit_reason_code(self) -> GitAuditReasonCode {
        match self {
            Self::UnknownKey => GitAuditReasonCode::KeyUnknown,
            Self::Expired => GitAuditReasonCode::KeyExpired,
            Self::Retired => GitAuditReasonCode::KeyRetired,
            Self::Revoked => GitAuditReasonCode::KeyRevoked,
        }
    }
}

impl fmt::Display for SshBotKeyRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownKey => "key_unknown",
            Self::Expired => "key_expired",
            Self::Retired => "key_retired",
            Self::Revoked => "key_revoked",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshBotKeyVerificationError {
    SignatureInvalid,
    KeyNotAllowed,
}

impl fmt::Display for SshBotKeyVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SignatureInvalid => "SSHSIG signature verification failed",
            Self::KeyNotAllowed => "SSHSIG signing key is not allowed",
        })
    }
}

impl std::error::Error for SshBotKeyVerificationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshBotKeyStoreError {
    NotFound,
    Corrupted(&'static str),
    RevisionConflict { expected: u64, actual: u64 },
    DuplicateKeyId,
    InvalidTransition(&'static str),
    KeyMaterialUnavailable,
    Io(&'static str),
}

impl fmt::Display for SshBotKeyStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => formatter.write_str("bot key store record not found"),
            Self::Corrupted(reason) => write!(formatter, "corrupted bot key store: {reason}"),
            Self::RevisionConflict { expected, actual } => {
                write!(
                    formatter,
                    "bot key store revision conflict: expected {expected}, actual {actual}"
                )
            }
            Self::DuplicateKeyId => formatter.write_str("duplicate bot key id"),
            Self::InvalidTransition(reason) => {
                write!(formatter, "invalid bot key store transition: {reason}")
            }
            Self::KeyMaterialUnavailable => formatter.write_str("bot key material unavailable"),
            Self::Io(reason) => write!(formatter, "bot key store io error: {reason}"),
        }
    }
}

impl std::error::Error for SshBotKeyStoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshBotKeyError {
    Store(SshBotKeyStoreError),
    Audit(GitAuditError),
    RandomSourceFailed,
    InvalidSigningIdentity(&'static str),
    InvalidKeyRecord(&'static str),
    ActiveKeyExists,
    NoActiveKey,
    KeyNotFound,
    InvalidKeyTransition(&'static str),
    InvalidOverlapDays(u16),
    KeyRejected(SshBotKeyRejection),
    Corrupted(&'static str),
    LockPoisoned,
}

impl fmt::Display for SshBotKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(formatter, "bot key store error: {error}"),
            Self::Audit(error) => write!(formatter, "bot key audit error: {error}"),
            Self::RandomSourceFailed => formatter.write_str("OS CSPRNG failed"),
            Self::InvalidSigningIdentity(reason) => {
                write!(formatter, "invalid signing identity: {reason}")
            }
            Self::InvalidKeyRecord(reason) => write!(formatter, "invalid bot key record: {reason}"),
            Self::ActiveKeyExists => formatter.write_str("active bot key already exists"),
            Self::NoActiveKey => formatter.write_str("no active bot key"),
            Self::KeyNotFound => formatter.write_str("bot key not found"),
            Self::InvalidKeyTransition(reason) => {
                write!(formatter, "invalid bot key transition: {reason}")
            }
            Self::InvalidOverlapDays(days) => {
                write!(formatter, "invalid bot key overlap days: {days}")
            }
            Self::KeyRejected(rejection) => write!(formatter, "bot key rejected: {rejection}"),
            Self::Corrupted(reason) => write!(formatter, "corrupted bot key store: {reason}"),
            Self::LockPoisoned => formatter.write_str("bot key lock poisoned"),
        }
    }
}

impl std::error::Error for SshBotKeyError {}

/// Public snapshot of one organization's keys; contains no private material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotKeyStoreSnapshot {
    pub organization_id: Uuid,
    pub revision: u64,
    pub records: Vec<SshBotKeyRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotKeyRotationOutcome {
    pub organization_id: Uuid,
    pub idempotency_token: Uuid,
    pub new_active_key: SshBotKeyRecord,
    pub previous_key_id: Uuid,
    pub previous_verify_until: DateTime<Utc>,
}

/// Atomic rotation idempotency decision returned by
/// [`BotKeyStore::claim_rotation`] before any key generation or audit emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotKeyRotationClaim {
    AlreadyApplied(Box<BotKeyRotationOutcome>),
    Reserved,
}

pub enum BotKeyStoreTransition {
    CreateKey {
        record: SshBotKeyRecord,
        signing_key: SshBotKeySigningKey,
    },
    RotateKey {
        idempotency_token: Uuid,
        new_record: SshBotKeyRecord,
        new_signing_key: SshBotKeySigningKey,
        previous_key_id: Uuid,
        previous_verify_until: DateTime<Utc>,
    },
    SetStatus {
        key_id: Uuid,
        status: SshBotKeyStatus,
        updated_at: DateTime<Utc>,
    },
}

impl fmt::Debug for BotKeyStoreTransition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateKey { record, .. } => formatter
                .debug_struct("CreateKey")
                .field("record", record)
                .field("signing_key", &"<redacted>")
                .finish(),
            Self::RotateKey {
                idempotency_token,
                new_record,
                previous_key_id,
                previous_verify_until,
                ..
            } => formatter
                .debug_struct("RotateKey")
                .field("idempotency_token", idempotency_token)
                .field("new_record", new_record)
                .field("signing_key", &"<redacted>")
                .field("previous_key_id", previous_key_id)
                .field("previous_verify_until", previous_verify_until)
                .finish(),
            Self::SetStatus {
                key_id,
                status,
                updated_at,
            } => formatter
                .debug_struct("SetStatus")
                .field("key_id", key_id)
                .field("status", status)
                .field("updated_at", updated_at)
                .finish(),
        }
    }
}

/// Persistence seam consumed by the ring; #203 owns durable implementations.
pub trait BotKeyStore: Send + Sync {
    fn load_snapshot(
        &self,
        organization_id: Uuid,
    ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError>;

    fn load_signing_key(
        &self,
        organization_id: Uuid,
        key_id: Uuid,
    ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError>;

    fn lookup_rotation(
        &self,
        organization_id: Uuid,
        idempotency_token: Uuid,
    ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError>;

    /// Atomically decides whether `idempotency_token` was already applied or
    /// reserves it for this caller before audit emission. Concurrent same-token
    /// callers must wait until a reservation is committed or released, then
    /// observe the persisted outcome as [`BotKeyRotationClaim::AlreadyApplied`].
    /// Implementations that do not override this method fall back to the
    /// non-blocking `lookup_rotation` decision and provide no cross-instance
    /// reservation.
    fn claim_rotation(
        &self,
        organization_id: Uuid,
        idempotency_token: Uuid,
    ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
        match self.lookup_rotation(organization_id, idempotency_token)? {
            Some(outcome) => Ok(BotKeyRotationClaim::AlreadyApplied(Box::new(outcome))),
            None => Ok(BotKeyRotationClaim::Reserved),
        }
    }

    /// Releases an uncommitted rotation reservation; idempotent if already
    /// committed or absent. A reservation must never persist without a matching
    /// `commit` or `release_rotation`.
    fn release_rotation(
        &self,
        _organization_id: Uuid,
        _idempotency_token: Uuid,
    ) -> Result<(), SshBotKeyStoreError> {
        Ok(())
    }

    /// Atomically applies one transition for `organization_id`. Implementations
    /// serialize per organization, reject stale `expected_revision`, reject a
    /// second active key, return the current snapshot unchanged for an
    /// already-applied rotation token, and validate ownership/status transitions.
    fn commit(
        &self,
        organization_id: Uuid,
        expected_revision: u64,
        transition: BotKeyStoreTransition,
    ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError>;
}

#[derive(Default)]
struct OrganizationState {
    revision: u64,
    records: BTreeMap<Uuid, SshBotKeyRecord>,
    seeds: BTreeMap<Uuid, Zeroizing<[u8; 32]>>,
    rotations: BTreeMap<Uuid, BotKeyRotationOutcome>,
    pending_rotations: BTreeSet<Uuid>,
}

impl OrganizationState {
    fn snapshot(&self, organization_id: Uuid) -> BotKeyStoreSnapshot {
        BotKeyStoreSnapshot {
            organization_id,
            revision: self.revision,
            records: self.records.values().cloned().collect(),
        }
    }
}

/// In-memory/test `BotKeyStore`; never a durable production store.
pub struct InMemoryBotKeyStore {
    organizations: Mutex<BTreeMap<Uuid, OrganizationState>>,
    rotation_ready: Condvar,
}

impl Default for InMemoryBotKeyStore {
    fn default() -> Self {
        Self {
            organizations: Mutex::new(BTreeMap::new()),
            rotation_ready: Condvar::new(),
        }
    }
}

impl InMemoryBotKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for InMemoryBotKeyStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryBotKeyStore(<redacted>)")
    }
}

impl BotKeyStore for InMemoryBotKeyStore {
    fn load_snapshot(
        &self,
        organization_id: Uuid,
    ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
        let organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        match organizations.get(&organization_id) {
            Some(state) => Ok(state.snapshot(organization_id)),
            None => Ok(BotKeyStoreSnapshot {
                organization_id,
                revision: 0,
                records: Vec::new(),
            }),
        }
    }

    fn load_signing_key(
        &self,
        organization_id: Uuid,
        key_id: Uuid,
    ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError> {
        let organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        let state = organizations
            .get(&organization_id)
            .ok_or(SshBotKeyStoreError::NotFound)?;
        if !state.records.contains_key(&key_id) {
            return Err(SshBotKeyStoreError::NotFound);
        }
        let seed = state
            .seeds
            .get(&key_id)
            .ok_or(SshBotKeyStoreError::KeyMaterialUnavailable)?;
        SshBotKeySigningKey::from_seed(**seed)
            .map_err(|_| SshBotKeyStoreError::KeyMaterialUnavailable)
    }

    fn lookup_rotation(
        &self,
        organization_id: Uuid,
        idempotency_token: Uuid,
    ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError> {
        let organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        let Some(state) = organizations.get(&organization_id) else {
            return Ok(None);
        };
        Ok(state.rotations.get(&idempotency_token).cloned())
    }

    fn claim_rotation(
        &self,
        organization_id: Uuid,
        idempotency_token: Uuid,
    ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
        let mut organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        loop {
            let state = organizations.entry(organization_id).or_default();
            if let Some(outcome) = state.rotations.get(&idempotency_token) {
                return Ok(BotKeyRotationClaim::AlreadyApplied(Box::new(
                    outcome.clone(),
                )));
            }
            if !state.pending_rotations.contains(&idempotency_token) {
                state.pending_rotations.insert(idempotency_token);
                return Ok(BotKeyRotationClaim::Reserved);
            }
            organizations = self
                .rotation_ready
                .wait(organizations)
                .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        }
    }

    fn release_rotation(
        &self,
        organization_id: Uuid,
        idempotency_token: Uuid,
    ) -> Result<(), SshBotKeyStoreError> {
        let mut organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        if let Some(state) = organizations.get_mut(&organization_id)
            && state.pending_rotations.remove(&idempotency_token)
        {
            self.rotation_ready.notify_all();
        }
        Ok(())
    }

    fn commit(
        &self,
        organization_id: Uuid,
        expected_revision: u64,
        transition: BotKeyStoreTransition,
    ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
        let mut organizations = self
            .organizations
            .lock()
            .map_err(|_| SshBotKeyStoreError::Io("lock poisoned"))?;
        let state = organizations.entry(organization_id).or_default();

        if let BotKeyStoreTransition::RotateKey {
            idempotency_token, ..
        } = &transition
            && state.rotations.contains_key(idempotency_token)
        {
            if state.pending_rotations.remove(idempotency_token) {
                self.rotation_ready.notify_all();
            }
            return Ok(state.snapshot(organization_id));
        }

        if expected_revision != state.revision {
            return Err(SshBotKeyStoreError::RevisionConflict {
                expected: expected_revision,
                actual: state.revision,
            });
        }

        match transition {
            BotKeyStoreTransition::CreateKey {
                record,
                signing_key,
            } => {
                if record.organization_id != organization_id {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "organization mismatch",
                    ));
                }
                record
                    .validate()
                    .map_err(|_| SshBotKeyStoreError::InvalidTransition("invalid key record"))?;
                if state.records.contains_key(&record.key_id) {
                    return Err(SshBotKeyStoreError::DuplicateKeyId);
                }
                if state
                    .records
                    .values()
                    .any(|existing| existing.public_key_blob == record.public_key_blob)
                {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "duplicate public key",
                    ));
                }
                if state
                    .records
                    .values()
                    .any(|existing| existing.status == SshBotKeyStatus::Active)
                {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "active key already exists",
                    ));
                }
                if signing_key.public_key_blob() != record.public_key_blob {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "signing key does not match record",
                    ));
                }
                let key_id = record.key_id;
                let SshBotKeySigningKey { seed } = signing_key;
                state.records.insert(key_id, record);
                state.seeds.insert(key_id, seed);
                state.revision = state
                    .revision
                    .checked_add(1)
                    .ok_or(SshBotKeyStoreError::Corrupted("revision overflow"))?;
                Ok(state.snapshot(organization_id))
            }
            BotKeyStoreTransition::RotateKey {
                idempotency_token,
                new_record,
                new_signing_key,
                previous_key_id,
                previous_verify_until,
            } => {
                if !is_uuid_v7(&idempotency_token) {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "invalid idempotency token",
                    ));
                }
                if new_record.organization_id != organization_id {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "organization mismatch",
                    ));
                }
                new_record
                    .validate()
                    .map_err(|_| SshBotKeyStoreError::InvalidTransition("invalid key record"))?;
                if new_record.status != SshBotKeyStatus::Active {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "new key must be active",
                    ));
                }
                if state.records.contains_key(&new_record.key_id) {
                    return Err(SshBotKeyStoreError::DuplicateKeyId);
                }
                if state
                    .records
                    .values()
                    .any(|existing| existing.public_key_blob == new_record.public_key_blob)
                {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "duplicate public key",
                    ));
                }
                if new_signing_key.public_key_blob() != new_record.public_key_blob {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "signing key does not match record",
                    ));
                }
                let active_count = state
                    .records
                    .values()
                    .filter(|record| record.status == SshBotKeyStatus::Active)
                    .count();
                if active_count != 1 {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "expected exactly one active key",
                    ));
                }
                if !state.records.contains_key(&previous_key_id) {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "previous key not found",
                    ));
                }
                {
                    let previous = state.records.get_mut(&previous_key_id).ok_or(
                        SshBotKeyStoreError::InvalidTransition("previous key not found"),
                    )?;
                    if previous.status != SshBotKeyStatus::Active {
                        return Err(SshBotKeyStoreError::InvalidTransition(
                            "previous key is not active",
                        ));
                    }
                    previous.status = SshBotKeyStatus::VerifyOnly;
                    previous.verify_until = Some(previous_verify_until);
                    previous.updated_at = new_record.updated_at;
                    previous.validate().map_err(|_| {
                        SshBotKeyStoreError::InvalidTransition("invalid key record")
                    })?;
                }
                let new_key_id = new_record.key_id;
                let outcome = BotKeyRotationOutcome {
                    organization_id,
                    idempotency_token,
                    new_active_key: new_record.clone(),
                    previous_key_id,
                    previous_verify_until,
                };
                let SshBotKeySigningKey { seed } = new_signing_key;
                state.records.insert(new_key_id, new_record);
                state.seeds.insert(new_key_id, seed);
                state.rotations.insert(idempotency_token, outcome);
                state.revision = state
                    .revision
                    .checked_add(1)
                    .ok_or(SshBotKeyStoreError::Corrupted("revision overflow"))?;
                let snapshot = state.snapshot(organization_id);
                if state.pending_rotations.remove(&idempotency_token) {
                    self.rotation_ready.notify_all();
                }
                Ok(snapshot)
            }
            BotKeyStoreTransition::SetStatus {
                key_id,
                status,
                updated_at,
            } => {
                let record = state
                    .records
                    .get_mut(&key_id)
                    .ok_or(SshBotKeyStoreError::NotFound)?;
                let allowed = matches!(
                    (record.status, status),
                    (SshBotKeyStatus::Active, SshBotKeyStatus::Retired)
                        | (SshBotKeyStatus::VerifyOnly, SshBotKeyStatus::Retired)
                        | (SshBotKeyStatus::Active, SshBotKeyStatus::Revoked)
                        | (SshBotKeyStatus::VerifyOnly, SshBotKeyStatus::Revoked)
                        | (SshBotKeyStatus::Retired, SshBotKeyStatus::Revoked)
                );
                if !allowed {
                    return Err(SshBotKeyStoreError::InvalidTransition(
                        "status transition not allowed",
                    ));
                }
                record.status = status;
                record.verify_until = None;
                record.updated_at = updated_at;
                record
                    .validate()
                    .map_err(|_| SshBotKeyStoreError::InvalidTransition("invalid key record"))?;
                state.revision = state
                    .revision
                    .checked_add(1)
                    .ok_or(SshBotKeyStoreError::Corrupted("revision overflow"))?;
                Ok(state.snapshot(organization_id))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BotKeyRotationRequest {
    pub organization_id: Uuid,
    pub idempotency_token: Uuid,
    pub overlap_days: Option<u16>,
}

impl BotKeyRotationRequest {
    pub fn new(organization_id: Uuid, idempotency_token: Uuid) -> Self {
        Self {
            organization_id,
            idempotency_token,
            overlap_days: None,
        }
    }

    pub fn with_overlap_days(self, overlap_days: u16) -> Self {
        Self {
            overlap_days: Some(overlap_days),
            ..self
        }
    }
}

/// Organization-scoped key ring, lifecycle and verification resolver facade.
pub struct BotKeyRing {
    store: Arc<dyn BotKeyStore>,
    audit_hook: Arc<dyn GitAuditHook>,
    organization_locks: Mutex<BTreeMap<Uuid, Arc<Mutex<()>>>>,
}

impl BotKeyRing {
    /// Requires an explicit store and audit hook; there is no production no-op
    /// default.
    pub fn new(store: Arc<dyn BotKeyStore>, audit_hook: Arc<dyn GitAuditHook>) -> Self {
        Self {
            store,
            audit_hook,
            organization_locks: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn generate(
        &self,
        organization_id: Uuid,
        signing_identity: CommitIdentity,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, SshBotKeyError> {
        if !is_uuid_v7(&organization_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
        }
        validate_signing_identity(&signing_identity)?;
        let lock = self.organization_lock(organization_id)?;
        let _guard = lock.lock().map_err(|_| SshBotKeyError::LockPoisoned)?;

        let (snapshot, records) = self.load_validated_snapshot(organization_id)?;
        if records
            .values()
            .any(|record| record.status == SshBotKeyStatus::Active)
        {
            return Err(SshBotKeyError::ActiveKeyExists);
        }

        let key_id = Uuid::now_v7();
        if records.contains_key(&key_id) {
            return Err(SshBotKeyError::Corrupted("generated key id collision"));
        }
        let signing_key = SshBotKeySigningKey::generate()?;
        let record = SshBotKeyRecord {
            organization_id,
            key_id,
            signing_identity,
            public_key_blob: signing_key.public_key_blob(),
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status: SshBotKeyStatus::Active,
            verify_until: None,
            created_at: now,
            updated_at: now,
        };
        record.validate()?;

        self.emit_key_audit(
            organization_id,
            GitAuditAction::SshBotKeyGenerate,
            key_id,
            GitAuditKeyStatus::Active,
            None,
        )?;

        let committed = self
            .store
            .commit(
                organization_id,
                snapshot.revision,
                BotKeyStoreTransition::CreateKey {
                    record: record.clone(),
                    signing_key,
                },
            )
            .map_err(SshBotKeyError::Store)?;
        let (committed, committed_records) = validate_snapshot(organization_id, committed)?;
        check_next_revision(&snapshot, &committed)?;
        let committed_record = committed_records
            .get(&key_id)
            .ok_or(SshBotKeyError::Corrupted(
                "committed snapshot missing key record",
            ))?;
        if committed_record != &record || committed_record.status != SshBotKeyStatus::Active {
            return Err(SshBotKeyError::Corrupted(
                "committed snapshot key record mismatch",
            ));
        }
        Ok(committed_record.clone())
    }

    pub fn rotate(
        &self,
        request: BotKeyRotationRequest,
        now: DateTime<Utc>,
    ) -> Result<BotKeyRotationOutcome, SshBotKeyError> {
        if !is_uuid_v7(&request.organization_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
        }
        if !is_uuid_v7(&request.idempotency_token) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "idempotency_token must be a canonical UUIDv7",
            ));
        }
        let organization_id = request.organization_id;
        let idempotency_token = request.idempotency_token;
        let lock = self.organization_lock(organization_id)?;
        let _guard = lock.lock().map_err(|_| SshBotKeyError::LockPoisoned)?;

        match self
            .store
            .claim_rotation(organization_id, idempotency_token)
            .map_err(SshBotKeyError::Store)?
        {
            BotKeyRotationClaim::AlreadyApplied(outcome) => {
                let outcome = *outcome;
                let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
                validate_rotation_outcome(&outcome, organization_id, idempotency_token, &records)?;
                return Ok(outcome);
            }
            BotKeyRotationClaim::Reserved => {}
        }
        let mut reservation =
            RotationReservation::new(self.store.as_ref(), organization_id, idempotency_token);

        let (snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let mut active_iter = records
            .values()
            .filter(|record| record.status == SshBotKeyStatus::Active);
        let Some(previous) = active_iter.next() else {
            return Err(SshBotKeyError::NoActiveKey);
        };
        if active_iter.next().is_some() {
            return Err(SshBotKeyError::Corrupted("multiple active keys"));
        }
        let previous = previous.clone();

        let overlap_days = request.overlap_days.unwrap_or(DEFAULT_BOT_KEY_OVERLAP_DAYS);
        if !(MIN_BOT_KEY_OVERLAP_DAYS..=MAX_BOT_KEY_OVERLAP_DAYS).contains(&overlap_days) {
            return Err(SshBotKeyError::InvalidOverlapDays(overlap_days));
        }
        let previous_verify_until = now
            .checked_add_signed(Duration::days(i64::from(overlap_days)))
            .ok_or(SshBotKeyError::InvalidKeyRecord(
                "verify_until timestamp overflow",
            ))?;

        let new_key_id = Uuid::now_v7();
        if records.contains_key(&new_key_id) {
            return Err(SshBotKeyError::Corrupted("generated key id collision"));
        }
        let new_signing_key = SshBotKeySigningKey::generate()?;
        let new_record = SshBotKeyRecord {
            organization_id,
            key_id: new_key_id,
            signing_identity: previous.signing_identity.clone(),
            public_key_blob: new_signing_key.public_key_blob(),
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status: SshBotKeyStatus::Active,
            verify_until: None,
            created_at: now,
            updated_at: now,
        };
        new_record.validate()?;

        self.emit_key_audit(
            organization_id,
            GitAuditAction::SshBotKeyRotate,
            new_key_id,
            GitAuditKeyStatus::Active,
            Some(previous_verify_until.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
        )?;

        let outcome = BotKeyRotationOutcome {
            organization_id,
            idempotency_token,
            new_active_key: new_record.clone(),
            previous_key_id: previous.key_id,
            previous_verify_until,
        };
        let committed = self
            .store
            .commit(
                organization_id,
                snapshot.revision,
                BotKeyStoreTransition::RotateKey {
                    idempotency_token,
                    new_record,
                    new_signing_key,
                    previous_key_id: previous.key_id,
                    previous_verify_until,
                },
            )
            .map_err(SshBotKeyError::Store)?;
        reservation.disarm();
        let (committed, committed_records) = validate_snapshot(organization_id, committed)?;
        if !committed_records.contains_key(&outcome.new_active_key.key_id) {
            let stored = self
                .store
                .lookup_rotation(organization_id, idempotency_token)
                .map_err(SshBotKeyError::Store)?
                .ok_or(SshBotKeyError::Corrupted(
                    "committed snapshot missing rotation target",
                ))?;
            validate_rotation_outcome(
                &stored,
                organization_id,
                idempotency_token,
                &committed_records,
            )?;
            return Ok(stored);
        }
        validate_committed_rotation(&committed, &snapshot, &committed_records, &outcome)?;
        Ok(outcome)
    }

    pub fn retire(
        &self,
        organization_id: Uuid,
        key_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, SshBotKeyError> {
        let lock = self.organization_lock(organization_id)?;
        let _guard = lock.lock().map_err(|_| SshBotKeyError::LockPoisoned)?;
        let (snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let record = records.get(&key_id).ok_or(SshBotKeyError::KeyNotFound)?;
        if !matches!(
            record.status,
            SshBotKeyStatus::Active | SshBotKeyStatus::VerifyOnly
        ) {
            return Err(SshBotKeyError::InvalidKeyTransition(
                "key can only be retired from active or verify_only",
            ));
        }
        let mut expected = record.clone();
        expected.status = SshBotKeyStatus::Retired;
        expected.verify_until = None;
        expected.updated_at = now;

        self.emit_key_audit(
            organization_id,
            GitAuditAction::SshBotKeyRetire,
            key_id,
            GitAuditKeyStatus::Retired,
            None,
        )?;

        let committed = self
            .store
            .commit(
                organization_id,
                snapshot.revision,
                BotKeyStoreTransition::SetStatus {
                    key_id,
                    status: SshBotKeyStatus::Retired,
                    updated_at: now,
                },
            )
            .map_err(SshBotKeyError::Store)?;
        validate_committed_status_transition(organization_id, &snapshot, committed, &expected)
    }

    pub fn revoke(
        &self,
        organization_id: Uuid,
        key_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, SshBotKeyError> {
        let lock = self.organization_lock(organization_id)?;
        let _guard = lock.lock().map_err(|_| SshBotKeyError::LockPoisoned)?;
        let (snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let record = records.get(&key_id).ok_or(SshBotKeyError::KeyNotFound)?;
        if matches!(record.status, SshBotKeyStatus::Revoked) {
            return Err(SshBotKeyError::InvalidKeyTransition(
                "key is already revoked",
            ));
        }
        let mut expected = record.clone();
        expected.status = SshBotKeyStatus::Revoked;
        expected.verify_until = None;
        expected.updated_at = now;

        self.emit_key_audit(
            organization_id,
            GitAuditAction::SshBotKeyRevoke,
            key_id,
            GitAuditKeyStatus::Revoked,
            None,
        )?;

        let committed = self
            .store
            .commit(
                organization_id,
                snapshot.revision,
                BotKeyStoreTransition::SetStatus {
                    key_id,
                    status: SshBotKeyStatus::Revoked,
                    updated_at: now,
                },
            )
            .map_err(SshBotKeyError::Store)?;
        validate_committed_status_transition(organization_id, &snapshot, committed, &expected)
    }

    pub fn active_signing_key(
        &self,
        organization_id: Uuid,
    ) -> Result<SshBotKeySigningHandle, SshBotKeyError> {
        let lock = self.organization_lock(organization_id)?;
        let _guard = lock.lock().map_err(|_| SshBotKeyError::LockPoisoned)?;
        let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let mut active_iter = records
            .values()
            .filter(|record| record.status == SshBotKeyStatus::Active);
        let Some(record) = active_iter.next() else {
            return Err(SshBotKeyError::NoActiveKey);
        };
        if active_iter.next().is_some() {
            return Err(SshBotKeyError::Corrupted("multiple active keys"));
        }
        let record = record.clone();
        let signing_key = self
            .store
            .load_signing_key(organization_id, record.key_id)
            .map_err(SshBotKeyError::Store)?;
        if signing_key.public_key_blob() != record.public_key_blob {
            return Err(SshBotKeyError::Corrupted(
                "signing key does not match public key record",
            ));
        }
        Ok(SshBotKeySigningHandle {
            record,
            signing_key,
        })
    }

    pub fn verification_key_set(
        &self,
        organization_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyVerificationSet, SshBotKeyError> {
        let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let mut keys = BTreeMap::new();
        for record in records.values() {
            if record.status.is_allowed(record.verify_until, now) {
                keys.insert(record.key_id, record.clone());
            }
        }
        Ok(SshBotKeyVerificationSet {
            organization_id,
            evaluated_at: now,
            keys,
        })
    }

    pub fn allowed_signers(
        &self,
        organization_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<String, SshBotKeyError> {
        Ok(self
            .verification_key_set(organization_id, now)?
            .allowed_signers())
    }

    pub fn resolve_verification_key(
        &self,
        organization_id: Uuid,
        public_key_blob: &[u8],
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, SshBotKeyError> {
        let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let record = records
            .values()
            .find(|record| record.public_key_blob.as_slice() == public_key_blob)
            .cloned()
            .ok_or(SshBotKeyError::KeyRejected(SshBotKeyRejection::UnknownKey))?;
        reject_if_not_allowed(&record, now)?;
        Ok(record)
    }

    pub fn resolve_verification_key_by_id(
        &self,
        organization_id: Uuid,
        key_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, SshBotKeyError> {
        let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
        let record = records
            .get(&key_id)
            .cloned()
            .ok_or(SshBotKeyError::KeyRejected(SshBotKeyRejection::UnknownKey))?;
        reject_if_not_allowed(&record, now)?;
        Ok(record)
    }

    pub fn records(&self, organization_id: Uuid) -> Result<Vec<SshBotKeyRecord>, SshBotKeyError> {
        let (_snapshot, records) = self.load_validated_snapshot(organization_id)?;
        Ok(records.into_values().collect())
    }

    fn organization_lock(&self, organization_id: Uuid) -> Result<Arc<Mutex<()>>, SshBotKeyError> {
        let mut locks = self
            .organization_locks
            .lock()
            .map_err(|_| SshBotKeyError::LockPoisoned)?;
        Ok(locks
            .entry(organization_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone())
    }

    fn load_validated_snapshot(
        &self,
        organization_id: Uuid,
    ) -> Result<(BotKeyStoreSnapshot, BTreeMap<Uuid, SshBotKeyRecord>), SshBotKeyError> {
        if !is_uuid_v7(&organization_id) {
            return Err(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
        }
        let snapshot = self
            .store
            .load_snapshot(organization_id)
            .map_err(SshBotKeyError::Store)?;
        validate_snapshot(organization_id, snapshot)
    }

    fn emit_key_audit(
        &self,
        organization_id: Uuid,
        action: GitAuditAction,
        key_id: Uuid,
        key_status: GitAuditKeyStatus,
        verify_until: Option<String>,
    ) -> Result<(), SshBotKeyError> {
        let key_id_text = key_id.to_string();
        let event = GitAuditEvent {
            organization_id: organization_id.to_string(),
            action,
            decision: GitAuditDecision::Allow,
            resource_type: GitAuditResourceType::SshBotKey,
            resource_id: key_id_text.clone(),
            metadata: GitAuditMetadata {
                key_id: Some(key_id_text),
                algorithm: Some(GitAuditAlgorithm::Ed25519Sha512),
                key_status: Some(key_status),
                verify_until,
                ..GitAuditMetadata::default()
            },
        };
        event.validate().map_err(SshBotKeyError::Audit)?;
        self.audit_hook
            .emit(&event)
            .map_err(SshBotKeyError::Audit)?;
        Ok(())
    }
}

fn reject_if_not_allowed(
    record: &SshBotKeyRecord,
    now: DateTime<Utc>,
) -> Result<(), SshBotKeyError> {
    let rejection = match record.status {
        SshBotKeyStatus::Active => None,
        SshBotKeyStatus::VerifyOnly => match record.verify_until {
            Some(deadline) if now <= deadline => None,
            Some(_) | None => Some(SshBotKeyRejection::Expired),
        },
        SshBotKeyStatus::Retired => Some(SshBotKeyRejection::Retired),
        SshBotKeyStatus::Revoked => Some(SshBotKeyRejection::Revoked),
    };
    match rejection {
        Some(rejection) => Err(SshBotKeyError::KeyRejected(rejection)),
        None => Ok(()),
    }
}

struct RotationReservation<'a> {
    store: &'a dyn BotKeyStore,
    organization_id: Uuid,
    idempotency_token: Uuid,
    active: bool,
}

impl<'a> RotationReservation<'a> {
    fn new(store: &'a dyn BotKeyStore, organization_id: Uuid, idempotency_token: Uuid) -> Self {
        Self {
            store,
            organization_id,
            idempotency_token,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RotationReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            // Best-effort release on precondition, audit or commit error while the
            // original ring error is returned; the rotation was not persisted.
            let _ = self
                .store
                .release_rotation(self.organization_id, self.idempotency_token);
        }
    }
}

fn validate_snapshot(
    organization_id: Uuid,
    snapshot: BotKeyStoreSnapshot,
) -> Result<(BotKeyStoreSnapshot, BTreeMap<Uuid, SshBotKeyRecord>), SshBotKeyError> {
    if snapshot.organization_id != organization_id {
        return Err(SshBotKeyError::Corrupted(
            "snapshot organization_id mismatch",
        ));
    }
    let mut records = BTreeMap::new();
    let mut public_keys = BTreeSet::new();
    let mut active_count = 0_usize;
    for record in &snapshot.records {
        if record.organization_id != organization_id {
            return Err(SshBotKeyError::Corrupted("record organization_id mismatch"));
        }
        record.validate()?;
        if records.insert(record.key_id, record.clone()).is_some() {
            return Err(SshBotKeyError::Corrupted("duplicate key_id in snapshot"));
        }
        if !public_keys.insert(record.public_key_blob.clone()) {
            return Err(SshBotKeyError::Corrupted(
                "duplicate public_key_blob in snapshot",
            ));
        }
        if record.status == SshBotKeyStatus::Active {
            active_count += 1;
        }
    }
    if active_count > 1 {
        return Err(SshBotKeyError::Corrupted(
            "multiple active keys in snapshot",
        ));
    }
    Ok((snapshot, records))
}

fn check_next_revision(
    previous: &BotKeyStoreSnapshot,
    committed: &BotKeyStoreSnapshot,
) -> Result<(), SshBotKeyError> {
    let expected = previous
        .revision
        .checked_add(1)
        .ok_or(SshBotKeyError::Corrupted("revision overflow"))?;
    if committed.revision != expected {
        return Err(SshBotKeyError::Corrupted(
            "committed snapshot revision mismatch",
        ));
    }
    Ok(())
}

fn validate_committed_status_transition(
    organization_id: Uuid,
    previous: &BotKeyStoreSnapshot,
    committed: BotKeyStoreSnapshot,
    expected: &SshBotKeyRecord,
) -> Result<SshBotKeyRecord, SshBotKeyError> {
    let (committed, records) = validate_snapshot(organization_id, committed)?;
    check_next_revision(previous, &committed)?;
    let committed_record = records
        .get(&expected.key_id)
        .ok_or(SshBotKeyError::Corrupted(
            "committed snapshot missing key record",
        ))?;
    if committed_record != expected {
        return Err(SshBotKeyError::Corrupted(
            "committed snapshot key transition mismatch",
        ));
    }
    Ok(committed_record.clone())
}

fn validate_committed_rotation(
    committed: &BotKeyStoreSnapshot,
    previous: &BotKeyStoreSnapshot,
    records: &BTreeMap<Uuid, SshBotKeyRecord>,
    outcome: &BotKeyRotationOutcome,
) -> Result<(), SshBotKeyError> {
    check_next_revision(previous, committed)?;
    let new_record =
        records
            .get(&outcome.new_active_key.key_id)
            .ok_or(SshBotKeyError::Corrupted(
                "committed snapshot missing new active key",
            ))?;
    if new_record != &outcome.new_active_key || new_record.status != SshBotKeyStatus::Active {
        return Err(SshBotKeyError::Corrupted(
            "committed snapshot new active key mismatch",
        ));
    }
    let previous_record =
        records
            .get(&outcome.previous_key_id)
            .ok_or(SshBotKeyError::Corrupted(
                "committed snapshot missing previous key",
            ))?;
    let previous_before = previous
        .records
        .iter()
        .find(|record| record.key_id == outcome.previous_key_id)
        .ok_or(SshBotKeyError::Corrupted(
            "previous snapshot missing rotation source key",
        ))?;
    if previous_before.status != SshBotKeyStatus::Active {
        return Err(SshBotKeyError::Corrupted(
            "rotation source key was not active",
        ));
    }
    let mut expected_previous = previous_before.clone();
    expected_previous.status = SshBotKeyStatus::VerifyOnly;
    expected_previous.verify_until = Some(outcome.previous_verify_until);
    expected_previous.updated_at = outcome.new_active_key.updated_at;
    if previous_record != &expected_previous
        || previous_record.status != SshBotKeyStatus::VerifyOnly
        || previous_record.verify_until != Some(outcome.previous_verify_until)
    {
        return Err(SshBotKeyError::Corrupted(
            "committed snapshot previous key mismatch",
        ));
    }
    Ok(())
}

fn validate_rotation_outcome(
    outcome: &BotKeyRotationOutcome,
    organization_id: Uuid,
    idempotency_token: Uuid,
    records: &BTreeMap<Uuid, SshBotKeyRecord>,
) -> Result<(), SshBotKeyError> {
    if outcome.organization_id != organization_id || outcome.idempotency_token != idempotency_token
    {
        return Err(SshBotKeyError::Corrupted(
            "rotation outcome identity mismatch",
        ));
    }
    if !is_uuid_v7(&outcome.previous_key_id)
        || outcome.previous_key_id == outcome.new_active_key.key_id
    {
        return Err(SshBotKeyError::Corrupted(
            "rotation outcome previous key mismatch",
        ));
    }
    if outcome.new_active_key.organization_id != organization_id {
        return Err(SshBotKeyError::Corrupted(
            "rotation outcome organization mismatch",
        ));
    }
    outcome.new_active_key.validate().map_err(|_| {
        SshBotKeyError::Corrupted("rotation outcome contains an invalid key record")
    })?;
    if outcome.new_active_key.status != SshBotKeyStatus::Active {
        return Err(SshBotKeyError::Corrupted(
            "rotation outcome key is not active",
        ));
    }
    let current = records
        .get(&outcome.new_active_key.key_id)
        .ok_or(SshBotKeyError::Corrupted(
            "rotation outcome key missing from snapshot",
        ))?;
    if current.organization_id != outcome.new_active_key.organization_id
        || current.signing_identity != outcome.new_active_key.signing_identity
        || current.public_key_blob != outcome.new_active_key.public_key_blob
        || current.algorithm != outcome.new_active_key.algorithm
        || current.sshsig_hash != outcome.new_active_key.sshsig_hash
        || current.created_at != outcome.new_active_key.created_at
    {
        return Err(SshBotKeyError::Corrupted(
            "rotation outcome key does not match snapshot",
        ));
    }
    let previous = records
        .get(&outcome.previous_key_id)
        .ok_or(SshBotKeyError::Corrupted(
            "rotation previous key missing from snapshot",
        ))?;
    if previous.status == SshBotKeyStatus::Active
        || previous.signing_identity != outcome.new_active_key.signing_identity
        || previous.created_at > outcome.new_active_key.created_at
        || (previous.status == SshBotKeyStatus::VerifyOnly
            && previous.verify_until != Some(outcome.previous_verify_until))
    {
        return Err(SshBotKeyError::Corrupted(
            "rotation previous key does not match snapshot",
        ));
    }
    Ok(())
}

fn is_uuid_v7(value: &Uuid) -> bool {
    value.get_version_num() == 7 && matches!(value.as_bytes()[8] >> 4, 0x8..=0xb)
}

fn is_canonical_ed25519_public_key_blob(blob: &[u8]) -> bool {
    match decode_ed25519_public_key(blob) {
        Ok(bytes) => VerifyingKey::from_bytes(&bytes).is_ok(),
        Err(_) => false,
    }
}

fn validate_signing_identity(identity: &CommitIdentity) -> Result<(), SshBotKeyError> {
    let name = &identity.name;
    if name.is_empty()
        || name.len() > 256
        || name
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || matches!(byte, b'<' | b'>'))
    {
        return Err(SshBotKeyError::InvalidSigningIdentity(
            "invalid signing identity name",
        ));
    }
    let email = &identity.email;
    if !is_safe_allowed_signers_principal(email) {
        return Err(SshBotKeyError::InvalidSigningIdentity(
            "invalid allowed_signers principal email",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::git_audit::NoopGitAuditHook;
    use crate::ssh_signing::verify_ssh_git_signature;

    type TestError = Box<dyn std::error::Error + Send + Sync>;
    type TestResult = Result<(), TestError>;

    const NOW_TEXT: &str = "2027-01-02T03:04:05.123456789Z";

    fn uuid_v7(value: u128) -> Uuid {
        Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0000 | value)
    }

    fn test_organization_id() -> Uuid {
        uuid_v7(1)
    }

    fn other_organization_id() -> Uuid {
        uuid_v7(2)
    }

    fn token(value: u128) -> Uuid {
        uuid_v7(0x100 + value)
    }

    fn fixed_now() -> Result<DateTime<Utc>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(DateTime::parse_from_rfc3339(NOW_TEXT)?.with_timezone(&Utc))
    }

    fn test_identity() -> Result<CommitIdentity, Box<dyn std::error::Error + Send + Sync>> {
        Ok(CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?)
    }

    fn payload() -> &'static [u8] {
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\
committer XFeat Bot <bot@xfeat.invalid> 1700000000 +0000\n\n\
signed payload\n"
    }

    #[derive(Default)]
    struct RecordingHook {
        events: Mutex<Vec<GitAuditEvent>>,
    }

    impl RecordingHook {
        fn events(&self) -> Result<Vec<GitAuditEvent>, GitAuditError> {
            Ok(self
                .events
                .lock()
                .map_err(|_| GitAuditError::new("lock_poisoned"))?
                .clone())
        }

        fn len(&self) -> Result<usize, GitAuditError> {
            Ok(self
                .events
                .lock()
                .map_err(|_| GitAuditError::new("lock_poisoned"))?
                .len())
        }
    }

    impl GitAuditHook for RecordingHook {
        fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
            self.events
                .lock()
                .map_err(|_| GitAuditError::new("lock_poisoned"))?
                .push(event.clone());
            Ok(())
        }
    }

    struct SwitchableHook {
        fail: AtomicBool,
        events: Mutex<Vec<GitAuditEvent>>,
    }

    impl SwitchableHook {
        fn new() -> Self {
            Self {
                fail: AtomicBool::new(false),
                events: Mutex::new(Vec::new()),
            }
        }

        fn set_fail(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }

        fn events(&self) -> Result<Vec<GitAuditEvent>, GitAuditError> {
            Ok(self
                .events
                .lock()
                .map_err(|_| GitAuditError::new("lock_poisoned"))?
                .clone())
        }
    }

    impl GitAuditHook for SwitchableHook {
        fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(GitAuditError::new("audit_sink_unavailable"));
            }
            self.events
                .lock()
                .map_err(|_| GitAuditError::new("lock_poisoned"))?
                .push(event.clone());
            Ok(())
        }
    }

    fn recording_ring() -> (
        Arc<InMemoryBotKeyStore>,
        Arc<RecordingHook>,
        Arc<BotKeyRing>,
    ) {
        let store = Arc::new(InMemoryBotKeyStore::new());
        let hook = Arc::new(RecordingHook::default());
        let ring = BotKeyRing::new(store.clone(), hook.clone());
        (store, hook, Arc::new(ring))
    }

    fn test_record(
        organization_id: Uuid,
        key_id: Uuid,
        seed: [u8; 32],
        status: SshBotKeyStatus,
        verify_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<SshBotKeyRecord, Box<dyn std::error::Error + Send + Sync>> {
        let signing_key = SshBotKeySigningKey::from_seed(seed)?;
        Ok(SshBotKeyRecord {
            organization_id,
            key_id,
            signing_identity: test_identity()?,
            public_key_blob: signing_key.public_key_blob(),
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status,
            verify_until,
            created_at: now,
            updated_at: now,
        })
    }

    fn replay_fixture() -> Result<(BotKeyStoreSnapshot, BotKeyRotationOutcome), TestError> {
        let now = fixed_now()?;
        let deadline = now + Duration::days(30);
        let previous = test_record(
            test_organization_id(),
            uuid_v7(100),
            [0x51_u8; 32],
            SshBotKeyStatus::VerifyOnly,
            Some(deadline),
            now,
        )?;
        let new_active_key = test_record(
            test_organization_id(),
            uuid_v7(101),
            [0x52_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        let outcome = BotKeyRotationOutcome {
            organization_id: test_organization_id(),
            idempotency_token: token(1),
            new_active_key,
            previous_key_id: previous.key_id,
            previous_verify_until: deadline,
        };
        let snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 2,
            records: vec![previous, outcome.new_active_key.clone()],
        };
        Ok((snapshot, outcome))
    }

    #[test]
    fn constants_algorithm_hash_and_status_tokens_are_exact() -> TestResult {
        assert_eq!(KEY_ALGORITHM_ED25519, "ed25519");
        assert_eq!(SSHSIG_HASH_SHA512, "sha512");
        assert_eq!(DEFAULT_BOT_KEY_OVERLAP_DAYS, 30);
        assert_eq!(MIN_BOT_KEY_OVERLAP_DAYS, 7);
        assert_eq!(MAX_BOT_KEY_OVERLAP_DAYS, 90);
        assert_eq!(SshBotKeyAlgorithm::Ed25519.as_str(), "ed25519");
        assert_eq!(SshBotKeyHashAlgorithm::Sha512.as_str(), "sha512");
        assert_eq!(SshBotKeyStatus::Active.as_str(), "active");
        assert_eq!(SshBotKeyStatus::VerifyOnly.as_str(), "verify_only");
        assert_eq!(SshBotKeyStatus::Retired.as_str(), "retired");
        assert_eq!(SshBotKeyStatus::Revoked.as_str(), "revoked");
        Ok(())
    }

    #[test]
    fn key_model_validation_rejects_invalid_fields() -> TestResult {
        let now = fixed_now()?;
        let valid = test_record(
            test_organization_id(),
            uuid_v7(10),
            [7_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        valid.validate()?;
        assert_eq!(valid.algorithm.as_str(), "ed25519");
        assert_eq!(valid.sshsig_hash.as_str(), "sha512");

        let mut wrong_organization = valid.clone();
        wrong_organization.organization_id =
            Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
        assert!(matches!(
            wrong_organization.validate(),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));
        let mut nil_organization = valid.clone();
        nil_organization.organization_id = Uuid::nil();
        assert!(matches!(
            nil_organization.validate(),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));
        let mut wrong_key = valid.clone();
        wrong_key.key_id = Uuid::from_u128(0x0193_f1a0_0000_1000_8000_0000_0000_0001);
        assert!(matches!(
            wrong_key.validate(),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));

        for email in [
            "",
            "bad email@x",
            "line\nbreak@x",
            "comma,user@x",
            "quote\"user@x",
            "wild*card@x",
            "semi;colon@x",
            "ünicode@x",
        ] {
            let mut bad_identity = valid.clone();
            bad_identity.signing_identity = CommitIdentity {
                name: "XFeat Bot".to_string(),
                email: email.to_string(),
            };
            assert!(
                matches!(
                    bad_identity.validate(),
                    Err(SshBotKeyError::InvalidSigningIdentity(_))
                ),
                "{email:?}"
            );
        }
        let overlong_email = format!("{}@x", "a".repeat(255));
        let mut bad_identity = valid.clone();
        bad_identity.signing_identity = CommitIdentity {
            name: "XFeat Bot".to_string(),
            email: overlong_email,
        };
        assert!(matches!(
            bad_identity.validate(),
            Err(SshBotKeyError::InvalidSigningIdentity(_))
        ));

        for name in ["", "bad\nname", "bad\u{7f}name", "bad<name"] {
            let mut bad_identity = valid.clone();
            bad_identity.signing_identity = CommitIdentity {
                name: name.to_string(),
                email: "bot@xfeat.invalid".to_string(),
            };
            assert!(matches!(
                bad_identity.validate(),
                Err(SshBotKeyError::InvalidSigningIdentity(_))
            ));
        }

        for blob in [
            Vec::new(),
            valid.public_key_blob[..valid.public_key_blob.len() - 1].to_vec(),
            {
                let mut blob = valid.public_key_blob.clone();
                blob.push(0);
                blob
            },
            {
                let mut blob = Vec::new();
                let mut algorithm = b"ssh-rsa".to_vec();
                let length = b"ssh-rsa".len() as u32;
                blob.extend_from_slice(&length.to_be_bytes());
                blob.append(&mut algorithm);
                blob.extend_from_slice(&32_u32.to_be_bytes());
                blob.extend_from_slice(&[1_u8; 32]);
                blob
            },
        ] {
            let mut bad_blob = valid.clone();
            bad_blob.public_key_blob = blob;
            assert!(matches!(
                bad_blob.validate(),
                Err(SshBotKeyError::InvalidKeyRecord(_))
            ));
        }

        let mut active_with_deadline = valid.clone();
        active_with_deadline.verify_until = Some(now);
        assert!(matches!(
            active_with_deadline.validate(),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));
        let mut verify_only_without_deadline = valid.clone();
        verify_only_without_deadline.status = SshBotKeyStatus::VerifyOnly;
        assert!(matches!(
            verify_only_without_deadline.validate(),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));
        for status in [SshBotKeyStatus::Retired, SshBotKeyStatus::Revoked] {
            let mut with_deadline = valid.clone();
            with_deadline.status = status;
            with_deadline.verify_until = Some(now);
            assert!(matches!(
                with_deadline.validate(),
                Err(SshBotKeyError::InvalidKeyRecord(_))
            ));
        }
        let mut verify_only = valid.clone();
        verify_only.status = SshBotKeyStatus::VerifyOnly;
        verify_only.verify_until = Some(now);
        verify_only.validate()?;
        Ok(())
    }

    #[test]
    fn csprng_generation_and_deterministic_seed_produce_valid_signatures() -> TestResult {
        let first = SshBotKeySigningKey::generate()?;
        let second = SshBotKeySigningKey::generate()?;
        assert_ne!(first.public_key_blob(), second.public_key_blob());
        let blob = first.public_key_blob();
        assert_eq!(blob.len(), 4 + "ssh-ed25519".len() + 4 + 32);
        assert!(is_canonical_ed25519_public_key_blob(&blob));

        let seeded = SshBotKeySigningKey::from_seed([9_u8; 32])?;
        let legacy = crate::ssh_signing::BotSigningKey::from_seed("bot@xfeat", [9_u8; 32])?;
        assert_eq!(seeded.public_key_blob(), legacy.public_key_blob());
        let signed = seeded.sign_git_payload(payload());
        verify_ssh_git_signature(&seeded.public_key_blob(), payload(), &signed.binary)?;
        let again = SshBotKeySigningKey::from_seed([9_u8; 32])?;
        assert_eq!(
            again.sign_git_payload(payload()).binary,
            signed.binary,
            "seeded key signing must be deterministic"
        );
        assert!(!signed.armor.is_empty());
        Ok(())
    }

    #[test]
    fn private_material_is_redacted_and_zeroized() -> TestResult {
        let canary = [0xAB_u8; 32];
        let canary_hex = "ab".repeat(32);
        let canary_base64 = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
        let key = SshBotKeySigningKey::from_seed(canary)?;
        let key_debug = format!("{key:?}");
        assert_eq!(key_debug, "SshBotKeySigningKey(<redacted>)");
        let record = test_record(
            test_organization_id(),
            uuid_v7(11),
            canary,
            SshBotKeyStatus::Active,
            None,
            fixed_now()?,
        )?;
        let handle = SshBotKeySigningHandle {
            record: record.clone(),
            signing_key: key,
        };
        let handle_debug = format!("{handle:?}");
        assert!(!handle_debug.contains("171"));
        assert!(handle_debug.contains(&record.key_id.to_string()));
        let transition = BotKeyStoreTransition::CreateKey {
            record: record.clone(),
            signing_key: SshBotKeySigningKey::from_seed(canary)?,
        };
        let transition_debug = format!("{transition:?}");
        assert!(transition_debug.contains("<redacted>"));
        assert!(!transition_debug.contains("171"));
        let store = InMemoryBotKeyStore::new();
        let store_debug = format!("{store:?}");
        assert!(store_debug.contains("<redacted>"));

        let error_texts = [
            format!("{}", SshBotKeyError::RandomSourceFailed),
            format!("{:?}", SshBotKeyError::RandomSourceFailed),
            format!("{}", SshBotKeyError::Corrupted("bad state")),
            format!("{}", SshBotKeyStoreError::KeyMaterialUnavailable),
            format!("{}", SshBotKeyVerificationError::SignatureInvalid),
        ];
        for rendered in [&key_debug, &handle_debug, &transition_debug, &store_debug]
            .into_iter()
            .chain(error_texts.iter())
        {
            assert!(!rendered.contains("171"));
            assert!(!rendered.contains("ABABAB"));
            assert!(!rendered.contains(&canary_hex));
            assert!(!rendered.contains(canary_base64));
        }

        let mut scratch = Zeroizing::new(canary);
        scratch.zeroize();
        assert_eq!(*scratch, [0_u8; 32]);

        let signed = handle.sign_git_payload(payload());
        assert!(
            signed
                .binary
                .windows(canary.len())
                .all(|window| window != canary.as_slice())
        );
        Ok(())
    }

    #[test]
    fn generate_creates_single_active_key_and_enforces_invariants() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let identity = test_identity()?;
        let record = ring.generate(test_organization_id(), identity.clone(), now)?;
        assert_eq!(record.organization_id, test_organization_id());
        assert!(is_uuid_v7(&record.key_id));
        assert_eq!(record.signing_identity, identity);
        assert_eq!(record.status, SshBotKeyStatus::Active);
        assert_eq!(record.verify_until, None);
        assert_eq!(record.created_at, now);
        assert_eq!(record.updated_at, now);
        record.validate()?;
        assert!(is_canonical_ed25519_public_key_blob(
            &record.public_key_blob
        ));
        assert_eq!(store.load_snapshot(test_organization_id())?.revision, 1);

        let events = hook.events()?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, GitAuditAction::SshBotKeyGenerate);
        assert_eq!(events[0].decision, GitAuditDecision::Allow);
        assert_eq!(events[0].resource_type, GitAuditResourceType::SshBotKey);
        assert_eq!(events[0].resource_id, record.key_id.to_string());
        events[0].validate()?;

        assert_eq!(
            ring.generate(test_organization_id(), identity.clone(), now),
            Err(SshBotKeyError::ActiveKeyExists)
        );
        assert_eq!(hook.len()?, 1);
        assert_eq!(ring.records(test_organization_id())?.len(), 1);

        let invalid_identity = CommitIdentity {
            name: "XFeat Bot".to_string(),
            email: "bad email".to_string(),
        };
        assert!(matches!(
            ring.generate(other_organization_id(), invalid_identity, now),
            Err(SshBotKeyError::InvalidSigningIdentity(_))
        ));
        assert_eq!(hook.len()?, 1);

        let other = ring.generate(other_organization_id(), identity, now)?;
        assert_ne!(other.key_id, record.key_id);
        assert_eq!(ring.records(other_organization_id())?.len(), 1);
        assert_eq!(
            ring.resolve_verification_key(test_organization_id(), &other.public_key_blob, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::UnknownKey))
        );
        assert!(
            !ring
                .allowed_signers(test_organization_id(), now)?
                .contains(&other.key_id.to_string())
        );

        let active = ring.active_signing_key(test_organization_id())?;
        assert_eq!(active.key_id(), record.key_id);
        assert_eq!(active.organization_id(), test_organization_id());
        assert_eq!(active.record(), &record);
        assert_eq!(active.public_key_blob(), record.public_key_blob.as_slice());
        let signed = active.sign_git_payload(payload());
        verify_ssh_git_signature(&record.public_key_blob, payload(), &signed.binary)?;
        let verification = ring.verification_key_set(test_organization_id(), now)?;
        assert_eq!(verification.organization_id(), test_organization_id());
        assert_eq!(verification.evaluated_at(), now);
        assert_eq!(
            verification.verify_ssh_git_signature(payload(), &signed.binary)?,
            record
        );
        Ok(())
    }

    #[test]
    fn generate_is_allowed_after_historical_keys_without_an_active_key() -> TestResult {
        let (_store, _hook, ring) = recording_ring();
        let now = fixed_now()?;
        let identity = test_identity()?;
        let first = ring.generate(test_organization_id(), identity.clone(), now)?;
        let outcome = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            now,
        )?;
        let second = outcome.new_active_key;
        let revoked = ring.revoke(test_organization_id(), second.key_id, now)?;
        assert_eq!(revoked.status, SshBotKeyStatus::Revoked);
        assert_eq!(
            ring.active_signing_key(test_organization_id()).err(),
            Some(SshBotKeyError::NoActiveKey)
        );
        let third = ring.generate(test_organization_id(), identity.clone(), now)?;
        assert_eq!(third.status, SshBotKeyStatus::Active);
        assert_eq!(
            ring.active_signing_key(test_organization_id())?.key_id(),
            third.key_id
        );
        let records = ring.records(test_organization_id())?;
        assert_eq!(records.len(), 3);
        assert!(
            records.iter().any(|record| record.key_id == first.key_id
                && record.status == SshBotKeyStatus::VerifyOnly)
        );
        assert!(
            records
                .iter()
                .any(|record| record.status == SshBotKeyStatus::Revoked)
        );
        Ok(())
    }

    #[test]
    fn rotation_default_and_custom_overlap_preserve_previous_deadlines() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let identity = test_identity()?;
        let first = ring.generate(test_organization_id(), identity.clone(), now)?;
        let handle_a = ring.active_signing_key(test_organization_id())?;
        let signed_a = handle_a.sign_git_payload(payload());

        let rotated_at = now + Duration::seconds(10);
        let outcome_a = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            rotated_at,
        )?;
        let default_deadline = rotated_at + Duration::days(30);
        assert_eq!(outcome_a.organization_id, test_organization_id());
        assert_eq!(outcome_a.idempotency_token, token(1));
        assert_eq!(outcome_a.previous_key_id, first.key_id);
        assert_eq!(outcome_a.previous_verify_until, default_deadline);
        let second = outcome_a.new_active_key.clone();
        assert_eq!(second.status, SshBotKeyStatus::Active);
        assert_eq!(second.verify_until, None);
        assert_eq!(second.signing_identity, identity);
        assert_eq!(second.created_at, rotated_at);
        assert_eq!(second.updated_at, rotated_at);
        assert_ne!(second.key_id, first.key_id);

        let records = ring.records(test_organization_id())?;
        let previous = records
            .iter()
            .find(|record| record.key_id == first.key_id)
            .ok_or("missing previous key")?;
        assert_eq!(previous.status, SshBotKeyStatus::VerifyOnly);
        assert_eq!(previous.verify_until, Some(default_deadline));
        assert_eq!(previous.updated_at, rotated_at);
        assert_eq!(
            ring.active_signing_key(test_organization_id())?.key_id(),
            second.key_id
        );

        let events = hook.events()?;
        let rotate_event = events
            .iter()
            .find(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .ok_or("missing rotate event")?;
        rotate_event.validate()?;
        assert_eq!(rotate_event.resource_id, second.key_id.to_string());
        assert_eq!(
            rotate_event.metadata.key_id.as_deref(),
            Some(second.key_id.to_string().as_str())
        );
        assert_eq!(
            rotate_event.metadata.key_status,
            Some(GitAuditKeyStatus::Active)
        );
        assert_eq!(
            rotate_event.metadata.algorithm,
            Some(GitAuditAlgorithm::Ed25519Sha512)
        );
        let verify_until = rotate_event
            .metadata
            .verify_until
            .as_deref()
            .ok_or("missing verify_until")?;
        assert!(verify_until.ends_with('Z'));
        let parsed = DateTime::parse_from_rfc3339(verify_until)?.with_timezone(&Utc);
        assert_eq!(parsed, default_deadline);
        let rotate_json = serde_json::to_string(rotate_event)?;
        assert!(!rotate_json.contains("bot@xfeat.invalid"));
        assert!(!rotate_json.contains("XFeat Bot"));
        assert!(!rotate_json.contains(&base64_encode(&second.public_key_blob)));

        let handle_b = ring.active_signing_key(test_organization_id())?;
        let signed_b = handle_b.sign_git_payload(payload());
        let set_at_now = ring.verification_key_set(test_organization_id(), rotated_at)?;
        assert_eq!(
            set_at_now
                .verify_ssh_git_signature(payload(), &signed_a.binary)?
                .key_id,
            first.key_id
        );
        assert_eq!(
            set_at_now
                .verify_ssh_git_signature(payload(), &signed_b.binary)?
                .key_id,
            second.key_id
        );
        let set_at_deadline =
            ring.verification_key_set(test_organization_id(), default_deadline)?;
        assert!(set_at_deadline.get(&first.key_id).is_some());
        assert!(
            set_at_deadline
                .verify_ssh_git_signature(payload(), &signed_a.binary)
                .is_ok()
        );
        let set_after = ring.verification_key_set(
            test_organization_id(),
            default_deadline + Duration::nanoseconds(1),
        )?;
        assert!(set_after.get(&first.key_id).is_none());
        assert_eq!(
            set_after.verify_ssh_git_signature(payload(), &signed_a.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );
        assert_eq!(
            ring.resolve_verification_key(
                test_organization_id(),
                &first.public_key_blob,
                default_deadline
            )?
            .key_id,
            first.key_id
        );
        assert_eq!(
            ring.resolve_verification_key(
                test_organization_id(),
                &first.public_key_blob,
                default_deadline + Duration::nanoseconds(1)
            ),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Expired))
        );

        let second_rotated_at = rotated_at + Duration::seconds(5);
        let outcome_b = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(2)).with_overlap_days(7),
            second_rotated_at,
        )?;
        let custom_deadline = second_rotated_at + Duration::days(7);
        assert_eq!(outcome_b.previous_key_id, second.key_id);
        assert_eq!(outcome_b.previous_verify_until, custom_deadline);
        let records = ring.records(test_organization_id())?;
        let first_after = records
            .iter()
            .find(|record| record.key_id == first.key_id)
            .ok_or("missing first key")?;
        assert_eq!(first_after.verify_until, Some(default_deadline));
        assert_eq!(first_after.status, SshBotKeyStatus::VerifyOnly);
        let second_after = records
            .iter()
            .find(|record| record.key_id == second.key_id)
            .ok_or("missing second key")?;
        assert_eq!(second_after.status, SshBotKeyStatus::VerifyOnly);
        assert_eq!(second_after.verify_until, Some(custom_deadline));
        assert_eq!(
            ring.active_signing_key(test_organization_id())?.key_id(),
            outcome_b.new_active_key.key_id
        );
        assert_eq!(store.load_snapshot(test_organization_id())?.revision, 3);
        let set_at_custom = ring.verification_key_set(test_organization_id(), custom_deadline)?;
        assert_eq!(set_at_custom.keys().count(), 3);
        let expected_allowed: String = set_at_custom
            .keys()
            .map(|record| {
                format!(
                    "{} namespaces=\"git\" ssh-ed25519 {}\n",
                    record.signing_identity.email,
                    base64_encode(&record.public_key_blob)
                )
            })
            .collect();
        assert_eq!(
            ring.allowed_signers(test_organization_id(), custom_deadline)?,
            expected_allowed
        );
        Ok(())
    }

    #[test]
    fn rotation_overlap_range_is_bounded_and_rejections_emit_no_audit() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        ring.generate(test_organization_id(), test_identity()?, now)?;
        let revision_before = store.load_snapshot(test_organization_id())?.revision;
        let events_before = hook.len()?;
        for invalid in [0, 6, 91, u16::MAX] {
            let request =
                BotKeyRotationRequest::new(test_organization_id(), token(u128::from(invalid) + 10))
                    .with_overlap_days(invalid);
            assert_eq!(
                ring.rotate(request, now),
                Err(SshBotKeyError::InvalidOverlapDays(invalid))
            );
        }
        assert_eq!(
            store.load_snapshot(test_organization_id())?.revision,
            revision_before
        );
        assert_eq!(hook.len()?, events_before);
        let outcome_7 = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(21)).with_overlap_days(7),
            now,
        )?;
        assert_eq!(outcome_7.previous_verify_until, now + Duration::days(7));
        let outcome_90 = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(22)).with_overlap_days(90),
            now,
        )?;
        assert_eq!(outcome_90.previous_verify_until, now + Duration::days(90));
        Ok(())
    }

    #[test]
    fn rotation_is_idempotent_and_replays_without_new_key_or_audit() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        ring.generate(test_organization_id(), test_identity()?, now)?;
        let outcome = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            now,
        )?;
        let snapshot = store.load_snapshot(test_organization_id())?;
        let rotate_events = hook
            .events()?
            .into_iter()
            .filter(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .count();
        assert_eq!(rotate_events, 1);

        let replay = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)).with_overlap_days(90),
            now + Duration::days(5),
        )?;
        assert_eq!(replay, outcome);
        assert_eq!(store.load_snapshot(test_organization_id())?, snapshot);
        let rotate_events_after = hook
            .events()?
            .into_iter()
            .filter(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .count();
        assert_eq!(rotate_events_after, 1);
        assert_eq!(
            store.lookup_rotation(test_organization_id(), token(1))?,
            Some(outcome.clone())
        );
        assert_eq!(
            store.lookup_rotation(test_organization_id(), token(2))?,
            None
        );
        assert_eq!(
            store.lookup_rotation(other_organization_id(), token(1))?,
            None
        );

        ring.generate(other_organization_id(), test_identity()?, now)?;
        let other_outcome = ring.rotate(
            BotKeyRotationRequest::new(other_organization_id(), token(1)),
            now,
        )?;
        assert_eq!(other_outcome.organization_id, other_organization_id());
        assert_eq!(other_outcome.idempotency_token, token(1));
        assert_ne!(
            other_outcome.new_active_key.key_id,
            outcome.new_active_key.key_id
        );
        Ok(())
    }

    #[test]
    fn rotate_requires_active_key_and_rejects_invalid_overlap_before_audit() -> TestResult {
        let (_store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(1)),
                now
            ),
            Err(SshBotKeyError::NoActiveKey)
        );
        assert_eq!(hook.len()?, 0);
        let generated = ring.generate(test_organization_id(), test_identity()?, now)?;
        ring.retire(test_organization_id(), generated.key_id, now)?;
        let events_after_retire = hook.len()?;
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(2)),
                now
            ),
            Err(SshBotKeyError::NoActiveKey)
        );
        assert_eq!(hook.len()?, events_after_retire);
        Ok(())
    }

    #[test]
    fn status_predicate_and_time_matrix_hold_for_the_ring() -> TestResult {
        let now = fixed_now()?;
        let deadline = now + Duration::days(30);
        assert!(SshBotKeyStatus::Active.is_allowed(None, now));
        assert!(
            SshBotKeyStatus::Active.is_allowed(Some(deadline), deadline + Duration::seconds(1))
        );
        assert!(
            SshBotKeyStatus::VerifyOnly.is_allowed(Some(deadline), deadline - Duration::seconds(1))
        );
        assert!(SshBotKeyStatus::VerifyOnly.is_allowed(Some(deadline), deadline));
        assert!(
            !SshBotKeyStatus::VerifyOnly
                .is_allowed(Some(deadline), deadline + Duration::nanoseconds(1))
        );
        assert!(!SshBotKeyStatus::VerifyOnly.is_allowed(None, now));
        assert!(!SshBotKeyStatus::Retired.is_allowed(Some(deadline), now));
        assert!(!SshBotKeyStatus::Revoked.is_allowed(Some(deadline), now));

        let (store, _hook, ring) = recording_ring();
        let generated = ring.generate(test_organization_id(), test_identity()?, now)?;
        let active_set = ring.verification_key_set(test_organization_id(), now)?;
        assert_eq!(active_set.keys().count(), 1);
        assert_eq!(active_set.get(&generated.key_id), Some(&generated));
        assert_eq!(
            active_set.get_by_public_key_blob(&generated.public_key_blob),
            Some(&generated)
        );
        assert_eq!(
            ring.resolve_verification_key_by_id(test_organization_id(), generated.key_id, now)?,
            generated
        );
        assert_eq!(
            ring.resolve_verification_key(test_organization_id(), &generated.public_key_blob, now)?,
            generated
        );
        assert!(
            ring.allowed_signers(test_organization_id(), now)?
                .contains("namespaces=\"git\"")
        );
        assert!(
            ring.allowed_signers(test_organization_id(), now)?
                .contains("bot@xfeat.invalid")
        );

        let old_handle = ring.active_signing_key(test_organization_id())?;
        let rotated = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(40)).with_overlap_days(30),
            now,
        )?;
        let old_blob = generated.public_key_blob.clone();
        let active_signing = ring.active_signing_key(test_organization_id())?;
        assert_eq!(active_signing.key_id(), rotated.new_active_key.key_id);
        let old_signed = old_handle.sign_git_payload(payload());
        assert!(
            ring.verification_key_set(test_organization_id(), deadline)?
                .verify_ssh_git_signature(payload(), &old_signed.binary)
                .is_ok()
        );
        assert_eq!(
            ring.verification_key_set(test_organization_id(), deadline + Duration::nanoseconds(1))?
                .verify_ssh_git_signature(payload(), &old_signed.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );
        assert_eq!(
            ring.resolve_verification_key(
                test_organization_id(),
                &old_blob,
                deadline + Duration::nanoseconds(1)
            ),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Expired))
        );
        assert_eq!(
            ring.resolve_verification_key_by_id(
                test_organization_id(),
                generated.key_id,
                deadline + Duration::nanoseconds(1)
            ),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Expired))
        );
        assert!(
            !ring
                .allowed_signers(test_organization_id(), deadline + Duration::nanoseconds(1))?
                .contains(&generated.key_id.to_string())
        );
        assert_eq!(
            SshBotKeyRejection::UnknownKey.as_audit_reason_code(),
            GitAuditReasonCode::KeyUnknown
        );
        assert_eq!(
            SshBotKeyRejection::Expired.as_audit_reason_code(),
            GitAuditReasonCode::KeyExpired
        );
        assert_eq!(
            SshBotKeyRejection::Retired.as_audit_reason_code(),
            GitAuditReasonCode::KeyRetired
        );
        assert_eq!(
            SshBotKeyRejection::Revoked.as_audit_reason_code(),
            GitAuditReasonCode::KeyRevoked
        );

        let retired = ring.retire(test_organization_id(), rotated.new_active_key.key_id, now)?;
        assert_eq!(retired.status, SshBotKeyStatus::Retired);
        assert_eq!(retired.verify_until, None);
        assert_eq!(
            ring.resolve_verification_key_by_id(test_organization_id(), retired.key_id, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Retired))
        );

        let generated_c = ring.generate(test_organization_id(), test_identity()?, now)?;
        let revoked = ring.revoke(test_organization_id(), generated_c.key_id, now)?;
        assert_eq!(revoked.status, SshBotKeyStatus::Revoked);
        assert_eq!(revoked.verify_until, None);
        assert_eq!(
            ring.resolve_verification_key_by_id(test_organization_id(), revoked.key_id, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Revoked))
        );
        assert_eq!(
            ring.resolve_verification_key(test_organization_id(), &revoked.public_key_blob, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Revoked))
        );
        assert_eq!(
            ring.resolve_verification_key(test_organization_id(), b"not-a-key-blob", now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::UnknownKey))
        );
        assert_eq!(
            store.load_snapshot(test_organization_id())?.revision,
            5,
            "generate, rotate, retire, generate, revoke"
        );
        Ok(())
    }

    #[test]
    fn retire_and_revoke_transitions_clear_deadlines_and_reject_invalid_states() -> TestResult {
        let (_store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let first = ring.generate(test_organization_id(), test_identity()?, now)?;
        let outcome = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            now,
        )?;
        let second_id = outcome.new_active_key.key_id;

        let retired_first = ring.retire(
            test_organization_id(),
            first.key_id,
            now + Duration::seconds(1),
        )?;
        assert_eq!(retired_first.status, SshBotKeyStatus::Retired);
        assert_eq!(retired_first.verify_until, None);
        assert_eq!(retired_first.updated_at, now + Duration::seconds(1));
        assert_eq!(
            ring.retire(test_organization_id(), first.key_id, now),
            Err(SshBotKeyError::InvalidKeyTransition(
                "key can only be retired from active or verify_only"
            ))
        );
        let revoked_first = ring.revoke(
            test_organization_id(),
            first.key_id,
            now + Duration::seconds(2),
        )?;
        assert_eq!(revoked_first.status, SshBotKeyStatus::Revoked);
        assert_eq!(revoked_first.verify_until, None);
        assert_eq!(
            ring.retire(test_organization_id(), first.key_id, now),
            Err(SshBotKeyError::InvalidKeyTransition(
                "key can only be retired from active or verify_only"
            ))
        );
        assert_eq!(
            ring.revoke(test_organization_id(), first.key_id, now),
            Err(SshBotKeyError::InvalidKeyTransition(
                "key is already revoked"
            ))
        );
        assert_eq!(
            ring.retire(test_organization_id(), uuid_v7(999), now),
            Err(SshBotKeyError::KeyNotFound)
        );
        assert_eq!(
            ring.revoke(test_organization_id(), uuid_v7(999), now),
            Err(SshBotKeyError::KeyNotFound)
        );

        let revoked_second = ring.revoke(test_organization_id(), second_id, now)?;
        assert_eq!(revoked_second.status, SshBotKeyStatus::Revoked);
        assert_eq!(revoked_second.verify_until, None);
        assert_eq!(
            ring.active_signing_key(test_organization_id()).err(),
            Some(SshBotKeyError::NoActiveKey)
        );
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(2)),
                now
            ),
            Err(SshBotKeyError::NoActiveKey)
        );
        let events = hook.events()?;
        let actions: Vec<GitAuditAction> = events.iter().map(|event| event.action).collect();
        assert_eq!(
            actions,
            vec![
                GitAuditAction::SshBotKeyGenerate,
                GitAuditAction::SshBotKeyRotate,
                GitAuditAction::SshBotKeyRetire,
                GitAuditAction::SshBotKeyRevoke,
                GitAuditAction::SshBotKeyRevoke,
            ]
        );
        for event in &events {
            event.validate()?;
        }
        Ok(())
    }

    #[test]
    fn revoke_verify_only_with_future_deadline_is_immediate() -> TestResult {
        let (_store, _hook, ring) = recording_ring();
        let now = fixed_now()?;
        ring.generate(test_organization_id(), test_identity()?, now)?;
        let outcome = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)).with_overlap_days(90),
            now,
        )?;
        let old_id = outcome.previous_key_id;
        let old_record = ring
            .records(test_organization_id())?
            .into_iter()
            .find(|record| record.key_id == old_id)
            .ok_or("missing old key")?;
        assert_eq!(old_record.status, SshBotKeyStatus::VerifyOnly);
        assert!(old_record.verify_until.is_some());
        let revoked = ring.revoke(test_organization_id(), old_id, now + Duration::seconds(1))?;
        assert_eq!(revoked.status, SshBotKeyStatus::Revoked);
        assert_eq!(revoked.verify_until, None);
        assert_eq!(
            ring.resolve_verification_key_by_id(test_organization_id(), old_id, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Revoked))
        );
        assert!(
            !ring
                .allowed_signers(test_organization_id(), now)?
                .contains(&base64_encode(&old_record.public_key_blob))
        );
        Ok(())
    }

    #[test]
    fn audit_failures_are_fail_closed_for_all_four_key_actions() -> TestResult {
        let store = Arc::new(InMemoryBotKeyStore::new());
        let hook = Arc::new(SwitchableHook::new());
        let ring = BotKeyRing::new(store.clone(), hook.clone());
        let now = fixed_now()?;

        hook.set_fail(true);
        assert_eq!(
            ring.generate(test_organization_id(), test_identity()?, now),
            Err(SshBotKeyError::Audit(GitAuditError::new(
                "audit_sink_unavailable"
            )))
        );
        assert_eq!(store.load_snapshot(test_organization_id())?.revision, 0);
        assert!(
            store
                .load_snapshot(test_organization_id())?
                .records
                .is_empty()
        );
        assert_eq!(hook.events()?.len(), 0);

        hook.set_fail(false);
        let first = ring.generate(test_organization_id(), test_identity()?, now)?;
        let snapshot_after_generate = store.load_snapshot(test_organization_id())?;

        hook.set_fail(true);
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(1)),
                now
            ),
            Err(SshBotKeyError::Audit(GitAuditError::new(
                "audit_sink_unavailable"
            )))
        );
        assert_eq!(
            store.load_snapshot(test_organization_id())?,
            snapshot_after_generate
        );
        assert_eq!(
            store.lookup_rotation(test_organization_id(), token(1))?,
            None
        );
        assert_eq!(ring.records(test_organization_id())?.len(), 1);

        assert_eq!(
            ring.retire(test_organization_id(), first.key_id, now),
            Err(SshBotKeyError::Audit(GitAuditError::new(
                "audit_sink_unavailable"
            )))
        );
        assert_eq!(
            store.load_snapshot(test_organization_id())?,
            snapshot_after_generate
        );
        assert_eq!(
            ring.records(test_organization_id())?[0].status,
            SshBotKeyStatus::Active
        );

        assert_eq!(
            ring.revoke(test_organization_id(), first.key_id, now),
            Err(SshBotKeyError::Audit(GitAuditError::new(
                "audit_sink_unavailable"
            )))
        );
        assert_eq!(
            store.load_snapshot(test_organization_id())?,
            snapshot_after_generate
        );
        assert_eq!(
            ring.records(test_organization_id())?[0].status,
            SshBotKeyStatus::Active
        );

        hook.set_fail(false);
        let rotated = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            now,
        )?;
        let snapshot_after_rotate = store.load_snapshot(test_organization_id())?;
        hook.set_fail(true);
        assert!(matches!(
            ring.revoke(test_organization_id(), rotated.previous_key_id, now),
            Err(SshBotKeyError::Audit(_))
        ));
        assert_eq!(
            store.load_snapshot(test_organization_id())?,
            snapshot_after_rotate
        );
        let previous = ring
            .records(test_organization_id())?
            .into_iter()
            .find(|record| record.key_id == rotated.previous_key_id)
            .ok_or("missing previous key")?;
        assert_eq!(previous.status, SshBotKeyStatus::VerifyOnly);
        assert_eq!(previous.verify_until, Some(rotated.previous_verify_until));
        Ok(())
    }

    #[test]
    fn store_commit_failure_after_emit_leaves_state_unchanged() -> TestResult {
        let now = fixed_now()?;
        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(ErrorStore {
            snapshot: Ok(BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 0,
                records: Vec::new(),
            }),
            load_key_error: None,
            lookup_error: None,
            commit_error: Some(SshBotKeyStoreError::RevisionConflict {
                expected: 0,
                actual: 1,
            }),
            seed: [3_u8; 32],
        });
        let ring = BotKeyRing::new(store, hook.clone());
        assert_eq!(
            ring.generate(test_organization_id(), test_identity()?, now),
            Err(SshBotKeyError::Store(
                SshBotKeyStoreError::RevisionConflict {
                    expected: 0,
                    actual: 1,
                }
            ))
        );
        assert_eq!(hook.len()?, 1);
        let events = hook.events()?;
        assert_eq!(events[0].action, GitAuditAction::SshBotKeyGenerate);
        events[0].validate()?;

        let active = test_record(
            test_organization_id(),
            uuid_v7(80),
            [0x44_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        let active_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 1,
            records: vec![active.clone()],
        };
        let commit_error = SshBotKeyStoreError::RevisionConflict {
            expected: 1,
            actual: 2,
        };
        for action in [
            GitAuditAction::SshBotKeyRotate,
            GitAuditAction::SshBotKeyRetire,
            GitAuditAction::SshBotKeyRevoke,
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(ErrorStore {
                snapshot: Ok(active_snapshot.clone()),
                load_key_error: None,
                lookup_error: None,
                commit_error: Some(commit_error.clone()),
                seed: [0x44_u8; 32],
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            let result = match action {
                GitAuditAction::SshBotKeyRotate => ring
                    .rotate(
                        BotKeyRotationRequest::new(test_organization_id(), token(1)),
                        now,
                    )
                    .map(|_| ()),
                GitAuditAction::SshBotKeyRetire => ring
                    .retire(test_organization_id(), active.key_id, now)
                    .map(|_| ()),
                GitAuditAction::SshBotKeyRevoke => ring
                    .revoke(test_organization_id(), active.key_id, now)
                    .map(|_| ()),
                _ => return Err("unexpected action".into()),
            };
            assert_eq!(result, Err(SshBotKeyError::Store(commit_error.clone())));
            assert_eq!(
                store.load_snapshot(test_organization_id())?,
                active_snapshot
            );
            assert_eq!(hook.len()?, 1);
            let events = hook.events()?;
            assert_eq!(events[0].action, action);
            events[0].validate()?;
        }
        Ok(())
    }

    #[test]
    fn all_key_audit_events_validate_and_omit_identity_and_key_material() -> TestResult {
        let (_store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let generated = ring.generate(test_organization_id(), test_identity()?, now)?;
        let rotated = ring.rotate(
            BotKeyRotationRequest::new(test_organization_id(), token(1)),
            now,
        )?;
        ring.retire(test_organization_id(), rotated.new_active_key.key_id, now)?;
        let generated_b = ring.generate(test_organization_id(), test_identity()?, now)?;
        ring.revoke(test_organization_id(), generated_b.key_id, now)?;
        let events = hook.events()?;
        assert_eq!(events.len(), 5);
        for expected in [
            GitAuditAction::SshBotKeyGenerate,
            GitAuditAction::SshBotKeyRotate,
            GitAuditAction::SshBotKeyRetire,
            GitAuditAction::SshBotKeyGenerate,
            GitAuditAction::SshBotKeyRevoke,
        ] {
            assert!(events.iter().any(|event| event.action == expected));
        }
        for event in &events {
            event.validate()?;
            assert_eq!(event.decision, GitAuditDecision::Allow);
            assert_eq!(event.resource_type, GitAuditResourceType::SshBotKey);
            assert_eq!(
                event.metadata.algorithm,
                Some(GitAuditAlgorithm::Ed25519Sha512)
            );
            let rendered = serde_json::to_string(event)?;
            assert!(!rendered.contains("bot@xfeat.invalid"));
            assert!(!rendered.contains("XFeat Bot"));
            assert!(!rendered.contains(&base64_encode(&generated.public_key_blob)));
        }
        assert!(
            events
                .iter()
                .any(|event| event.metadata.key_status == Some(GitAuditKeyStatus::Retired))
        );
        assert!(
            events
                .iter()
                .any(|event| event.metadata.key_status == Some(GitAuditKeyStatus::Revoked))
        );
        Ok(())
    }

    #[test]
    fn non_uuid_v7_organization_id_is_rejected_by_every_ring_method() -> TestResult {
        let (_store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let key_id = uuid_v7(90);
        for invalid in [
            Uuid::nil(),
            Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001),
        ] {
            let expected = Some(SshBotKeyError::InvalidKeyRecord(
                "organization_id must be a canonical UUIDv7",
            ));
            assert_eq!(
                ring.generate(invalid, test_identity()?, now).err(),
                expected,
                "generate {invalid}"
            );
            assert_eq!(
                ring.rotate(BotKeyRotationRequest::new(invalid, token(1)), now)
                    .err(),
                expected,
                "rotate {invalid}"
            );
            assert_eq!(
                ring.retire(invalid, key_id, now).err(),
                expected,
                "retire {invalid}"
            );
            assert_eq!(
                ring.revoke(invalid, key_id, now).err(),
                expected,
                "revoke {invalid}"
            );
            assert_eq!(
                ring.active_signing_key(invalid).err(),
                expected,
                "active_signing_key {invalid}"
            );
            assert_eq!(
                ring.verification_key_set(invalid, now).err(),
                expected,
                "verification_key_set {invalid}"
            );
            assert_eq!(
                ring.allowed_signers(invalid, now).err(),
                expected,
                "allowed_signers {invalid}"
            );
            assert_eq!(
                ring.resolve_verification_key(invalid, b"blob", now).err(),
                expected,
                "resolve_verification_key {invalid}"
            );
            assert_eq!(
                ring.resolve_verification_key_by_id(invalid, key_id, now)
                    .err(),
                expected,
                "resolve_verification_key_by_id {invalid}"
            );
            assert_eq!(ring.records(invalid).err(), expected, "records {invalid}");
        }
        assert_eq!(hook.len()?, 0);
        Ok(())
    }

    #[test]
    fn noop_hook_is_explicit_test_fixture_only() -> TestResult {
        let hook: Arc<dyn GitAuditHook> = Arc::new(NoopGitAuditHook);
        let store = Arc::new(InMemoryBotKeyStore::new());
        let ring = BotKeyRing::new(store, hook);
        let now = fixed_now()?;
        let record = ring.generate(test_organization_id(), test_identity()?, now)?;
        assert_eq!(record.status, SshBotKeyStatus::Active);
        Ok(())
    }

    #[test]
    fn concurrent_distinct_rotations_serialize_without_lost_updates() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        ring.generate(test_organization_id(), test_identity()?, now)?;
        let thread_count = 6_usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let outcomes: Vec<Result<BotKeyRotationOutcome, SshBotKeyError>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..thread_count)
                    .map(|index| {
                        let ring = Arc::clone(&ring);
                        let barrier = Arc::clone(&barrier);
                        scope.spawn(move || {
                            let _ = barrier.wait();
                            ring.rotate(
                                BotKeyRotationRequest::new(
                                    test_organization_id(),
                                    token(100 + u128::try_from(index).unwrap_or(0)),
                                ),
                                now,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| match handle.join() {
                        Ok(result) => result,
                        Err(_) => Err(SshBotKeyError::Corrupted("thread panicked")),
                    })
                    .collect()
            });
        let mut key_ids = BTreeSet::new();
        for outcome in &outcomes {
            let outcome = outcome.as_ref().map_err(|error| format!("{error}"))?;
            assert!(key_ids.insert(outcome.new_active_key.key_id));
        }
        let records = ring.records(test_organization_id())?;
        assert_eq!(records.len(), thread_count + 1);
        let active: Vec<_> = records
            .iter()
            .filter(|record| record.status == SshBotKeyStatus::Active)
            .collect();
        assert_eq!(active.len(), 1);
        let verify_only: Vec<_> = records
            .iter()
            .filter(|record| record.status == SshBotKeyStatus::VerifyOnly)
            .collect();
        assert_eq!(verify_only.len(), thread_count);
        for record in verify_only {
            assert_eq!(record.verify_until, Some(now + Duration::days(30)));
        }
        assert_eq!(
            store.load_snapshot(test_organization_id())?.revision,
            1 + thread_count as u64
        );
        let rotate_events = hook
            .events()?
            .into_iter()
            .filter(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .count();
        assert_eq!(rotate_events, thread_count);
        Ok(())
    }

    #[test]
    fn concurrent_same_token_rotation_is_one_transition_and_one_event() -> TestResult {
        let (store, hook, ring) = recording_ring();
        let now = fixed_now()?;
        let first = ring.generate(test_organization_id(), test_identity()?, now)?;
        let thread_count = 6_usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let outcomes: Vec<Result<BotKeyRotationOutcome, SshBotKeyError>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..thread_count)
                    .map(|_| {
                        let ring = Arc::clone(&ring);
                        let barrier = Arc::clone(&barrier);
                        scope.spawn(move || {
                            let _ = barrier.wait();
                            ring.rotate(
                                BotKeyRotationRequest::new(test_organization_id(), token(55)),
                                now,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| match handle.join() {
                        Ok(result) => result,
                        Err(_) => Err(SshBotKeyError::Corrupted("thread panicked")),
                    })
                    .collect()
            });
        let expected = outcomes
            .first()
            .ok_or("missing outcome")?
            .as_ref()
            .map_err(|error| format!("{error}"))?
            .clone();
        for outcome in &outcomes {
            let outcome = outcome.as_ref().map_err(|error| format!("{error}"))?;
            assert_eq!(outcome, &expected);
        }
        let records = ring.records(test_organization_id())?;
        assert_eq!(records.len(), 2);
        assert_eq!(
            records
                .iter()
                .filter(|record| record.status == SshBotKeyStatus::Active)
                .count(),
            1
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record.status == SshBotKeyStatus::VerifyOnly)
                .count(),
            1
        );
        assert_eq!(expected.previous_key_id, first.key_id);
        assert_eq!(store.load_snapshot(test_organization_id())?.revision, 2);
        let rotate_events = hook
            .events()?
            .into_iter()
            .filter(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .count();
        assert_eq!(rotate_events, 1);
        Ok(())
    }

    #[test]
    fn two_rings_sharing_store_same_token_rotate_once_and_audit_once() -> TestResult {
        let store = Arc::new(InMemoryBotKeyStore::new());
        let hook = Arc::new(RecordingHook::default());
        let ring_a = Arc::new(BotKeyRing::new(store.clone(), hook.clone()));
        let ring_b = Arc::new(BotKeyRing::new(store.clone(), hook.clone()));
        let now = fixed_now()?;
        let first = ring_a.generate(test_organization_id(), test_identity()?, now)?;
        let thread_count = 6_usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let outcomes: Vec<Result<BotKeyRotationOutcome, SshBotKeyError>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..thread_count)
                    .map(|index| {
                        let ring = if index % 2 == 0 {
                            Arc::clone(&ring_a)
                        } else {
                            Arc::clone(&ring_b)
                        };
                        let barrier = Arc::clone(&barrier);
                        scope.spawn(move || {
                            let _ = barrier.wait();
                            ring.rotate(
                                BotKeyRotationRequest::new(test_organization_id(), token(77)),
                                now,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| match handle.join() {
                        Ok(result) => result,
                        Err(_) => Err(SshBotKeyError::Corrupted("thread panicked")),
                    })
                    .collect()
            });
        let expected = outcomes
            .first()
            .ok_or("missing outcome")?
            .as_ref()
            .map_err(|error| format!("{error}"))?
            .clone();
        assert_eq!(expected.previous_key_id, first.key_id);
        for outcome in &outcomes {
            let outcome = outcome.as_ref().map_err(|error| format!("{error}"))?;
            assert_eq!(outcome, &expected);
        }
        let records = ring_a.records(test_organization_id())?;
        assert_eq!(records.len(), 2);
        assert_eq!(
            records
                .iter()
                .filter(|record| record.status == SshBotKeyStatus::Active)
                .count(),
            1
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record.status == SshBotKeyStatus::VerifyOnly)
                .count(),
            1
        );
        assert_eq!(store.load_snapshot(test_organization_id())?.revision, 2);
        assert_eq!(
            store.lookup_rotation(test_organization_id(), token(77))?,
            Some(expected)
        );
        let rotate_events = hook
            .events()?
            .into_iter()
            .filter(|event| event.action == GitAuditAction::SshBotKeyRotate)
            .count();
        assert_eq!(rotate_events, 1);
        Ok(())
    }

    #[test]
    fn corrupted_rotation_replay_outcomes_fail_closed() -> TestResult {
        let now = fixed_now()?;
        let (snapshot, valid) = replay_fixture()?;

        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(ReplayStore {
            snapshot: snapshot.clone(),
            outcome: Some(valid.clone()),
            commits: AtomicUsize::new(0),
            releases: AtomicUsize::new(0),
        });
        let ring = BotKeyRing::new(store.clone(), hook.clone());
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(1)),
                now
            )?,
            valid
        );
        assert_eq!(store.commits.load(Ordering::SeqCst), 0);
        assert_eq!(store.releases.load(Ordering::SeqCst), 0);
        assert_eq!(hook.len()?, 0);

        let mut cases: Vec<(&str, BotKeyStoreSnapshot, BotKeyRotationOutcome)> = Vec::new();
        let mut wrong_organization = valid.clone();
        wrong_organization.organization_id = other_organization_id();
        cases.push(("outcome organization", snapshot.clone(), wrong_organization));
        let mut wrong_token = valid.clone();
        wrong_token.idempotency_token = token(2);
        cases.push(("outcome token", snapshot.clone(), wrong_token));
        let mut wrong_record_organization = valid.clone();
        wrong_record_organization.new_active_key.organization_id = other_organization_id();
        cases.push((
            "record organization",
            snapshot.clone(),
            wrong_record_organization,
        ));
        let mut invalid_record = valid.clone();
        invalid_record.new_active_key.public_key_blob = Vec::new();
        cases.push(("invalid record", snapshot.clone(), invalid_record));
        let mut inactive_record = valid.clone();
        inactive_record.new_active_key.status = SshBotKeyStatus::Retired;
        cases.push(("non-active record", snapshot.clone(), inactive_record));
        let mut missing_previous = valid.clone();
        missing_previous.previous_key_id = uuid_v7(999);
        cases.push(("missing previous key", snapshot.clone(), missing_previous));
        let mut self_previous = valid.clone();
        self_previous.previous_key_id = valid.new_active_key.key_id;
        cases.push(("self previous key", snapshot.clone(), self_previous));
        let mut missing_active_snapshot = snapshot.clone();
        missing_active_snapshot
            .records
            .retain(|record| record.key_id != valid.new_active_key.key_id);
        cases.push((
            "missing new key in snapshot",
            missing_active_snapshot,
            valid.clone(),
        ));
        let mut invalid_snapshot = snapshot.clone();
        if let Some(record) = invalid_snapshot.records.first_mut() {
            record.public_key_blob = Vec::new();
        }
        cases.push(("invalid snapshot record", invalid_snapshot, valid.clone()));

        for (label, snapshot, outcome) in cases {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(ReplayStore {
                snapshot,
                outcome: Some(outcome),
                commits: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            assert!(
                ring.rotate(
                    BotKeyRotationRequest::new(test_organization_id(), token(1)),
                    now
                )
                .is_err(),
                "{label}"
            );
            assert_eq!(store.commits.load(Ordering::SeqCst), 0, "{label}");
            assert_eq!(store.releases.load(Ordering::SeqCst), 0, "{label}");
            assert_eq!(hook.len()?, 0, "{label}");
        }
        Ok(())
    }

    #[test]
    fn corrupted_commit_returns_fail_closed_for_all_key_actions() -> TestResult {
        let now = fixed_now()?;
        let active = test_record(
            test_organization_id(),
            uuid_v7(110),
            [0x66_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        let active_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 1,
            records: vec![active.clone()],
        };
        let empty_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 0,
            records: Vec::new(),
        };
        let wrong_organization = BotKeyStoreSnapshot {
            organization_id: other_organization_id(),
            revision: 2,
            records: vec![active.clone()],
        };
        let mut invalid_record = active.clone();
        invalid_record.public_key_blob = Vec::new();
        let invalid_record_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 2,
            records: vec![invalid_record],
        };
        let mut retired_record = active.clone();
        retired_record.status = SshBotKeyStatus::Retired;
        let retired_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 2,
            records: vec![retired_record],
        };
        let mut revoked_record = active.clone();
        revoked_record.status = SshBotKeyStatus::Revoked;
        let revoked_snapshot = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 2,
            records: vec![revoked_record],
        };
        let active_next_revision = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 2,
            records: vec![active.clone()],
        };

        // generate
        for commit_result in [
            wrong_organization.clone(),
            invalid_record_snapshot.clone(),
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: Vec::new(),
            },
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(CommitReturnStore {
                snapshot: empty_snapshot.clone(),
                commit_result: Ok(commit_result),
                signing_key_seed: [0x66_u8; 32],
                claims: AtomicUsize::new(0),
                commits: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            assert!(
                ring.generate(test_organization_id(), test_identity()?, now)
                    .is_err()
            );
            assert_eq!(store.commits.load(Ordering::SeqCst), 1);
            assert_eq!(store.releases.load(Ordering::SeqCst), 0);
            assert_eq!(hook.len()?, 1);
            let events = hook.events()?;
            assert_eq!(events[0].action, GitAuditAction::SshBotKeyGenerate);
            events[0].validate()?;
        }

        // rotate
        for commit_result in [
            wrong_organization.clone(),
            invalid_record_snapshot.clone(),
            active_snapshot.clone(),
            active_next_revision.clone(),
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(CommitReturnStore {
                snapshot: active_snapshot.clone(),
                commit_result: Ok(commit_result),
                signing_key_seed: [0x66_u8; 32],
                claims: AtomicUsize::new(0),
                commits: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            assert!(
                ring.rotate(
                    BotKeyRotationRequest::new(test_organization_id(), token(1)),
                    now
                )
                .is_err()
            );
            assert_eq!(store.claims.load(Ordering::SeqCst), 1);
            assert_eq!(store.commits.load(Ordering::SeqCst), 1);
            assert_eq!(store.releases.load(Ordering::SeqCst), 0);
            assert_eq!(hook.len()?, 1);
            let events = hook.events()?;
            assert_eq!(events[0].action, GitAuditAction::SshBotKeyRotate);
            events[0].validate()?;
        }

        // retire
        for commit_result in [
            wrong_organization.clone(),
            invalid_record_snapshot.clone(),
            active_next_revision.clone(),
            revoked_snapshot.clone(),
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![{
                    let mut record = active.clone();
                    record.status = SshBotKeyStatus::Retired;
                    record
                }],
            },
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(CommitReturnStore {
                snapshot: active_snapshot.clone(),
                commit_result: Ok(commit_result),
                signing_key_seed: [0x66_u8; 32],
                claims: AtomicUsize::new(0),
                commits: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            assert!(
                ring.retire(test_organization_id(), active.key_id, now)
                    .is_err()
            );
            assert_eq!(store.commits.load(Ordering::SeqCst), 1);
            assert_eq!(hook.len()?, 1);
            let events = hook.events()?;
            assert_eq!(events[0].action, GitAuditAction::SshBotKeyRetire);
            events[0].validate()?;
        }

        // revoke
        for commit_result in [
            wrong_organization,
            invalid_record_snapshot,
            active_next_revision,
            retired_snapshot,
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![{
                    let mut record = active.clone();
                    record.status = SshBotKeyStatus::Revoked;
                    record
                }],
            },
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(CommitReturnStore {
                snapshot: active_snapshot.clone(),
                commit_result: Ok(commit_result),
                signing_key_seed: [0x66_u8; 32],
                claims: AtomicUsize::new(0),
                commits: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
            });
            let ring = BotKeyRing::new(store.clone(), hook.clone());
            assert!(
                ring.revoke(test_organization_id(), active.key_id, now)
                    .is_err()
            );
            assert_eq!(store.commits.load(Ordering::SeqCst), 1);
            assert_eq!(hook.len()?, 1);
            let events = hook.events()?;
            assert_eq!(events[0].action, GitAuditAction::SshBotKeyRevoke);
            events[0].validate()?;
        }
        Ok(())
    }

    struct ReplayStore {
        snapshot: BotKeyStoreSnapshot,
        outcome: Option<BotKeyRotationOutcome>,
        commits: AtomicUsize,
        releases: AtomicUsize,
    }

    impl BotKeyStore for ReplayStore {
        fn load_snapshot(
            &self,
            _organization_id: Uuid,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            Ok(self.snapshot.clone())
        }

        fn load_signing_key(
            &self,
            _organization_id: Uuid,
            _key_id: Uuid,
        ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError> {
            Err(SshBotKeyStoreError::KeyMaterialUnavailable)
        }

        fn lookup_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError> {
            Ok(self.outcome.clone())
        }

        fn claim_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
            match &self.outcome {
                Some(outcome) => Ok(BotKeyRotationClaim::AlreadyApplied(Box::new(
                    outcome.clone(),
                ))),
                None => Ok(BotKeyRotationClaim::Reserved),
            }
        }

        fn release_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<(), SshBotKeyStoreError> {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn commit(
            &self,
            _organization_id: Uuid,
            _expected_revision: u64,
            _transition: BotKeyStoreTransition,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Err(SshBotKeyStoreError::Corrupted("commit must not be called"))
        }
    }

    struct CommitReturnStore {
        snapshot: BotKeyStoreSnapshot,
        commit_result: Result<BotKeyStoreSnapshot, SshBotKeyStoreError>,
        signing_key_seed: [u8; 32],
        claims: AtomicUsize,
        commits: AtomicUsize,
        releases: AtomicUsize,
    }

    impl BotKeyStore for CommitReturnStore {
        fn load_snapshot(
            &self,
            _organization_id: Uuid,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            Ok(self.snapshot.clone())
        }

        fn load_signing_key(
            &self,
            _organization_id: Uuid,
            _key_id: Uuid,
        ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError> {
            SshBotKeySigningKey::from_seed(self.signing_key_seed)
                .map_err(|_| SshBotKeyStoreError::KeyMaterialUnavailable)
        }

        fn lookup_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError> {
            Ok(None)
        }

        fn claim_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
            self.claims.fetch_add(1, Ordering::SeqCst);
            Ok(BotKeyRotationClaim::Reserved)
        }

        fn release_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<(), SshBotKeyStoreError> {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn commit(
            &self,
            _organization_id: Uuid,
            _expected_revision: u64,
            _transition: BotKeyStoreTransition,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            self.commit_result.clone()
        }
    }

    struct SnapshotStore {
        snapshot: BotKeyStoreSnapshot,
        signing_key_seed: [u8; 32],
        commits: AtomicUsize,
    }

    impl BotKeyStore for SnapshotStore {
        fn load_snapshot(
            &self,
            _organization_id: Uuid,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            Ok(self.snapshot.clone())
        }

        fn load_signing_key(
            &self,
            organization_id: Uuid,
            key_id: Uuid,
        ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError> {
            if self.snapshot.organization_id != organization_id
                || !self
                    .snapshot
                    .records
                    .iter()
                    .any(|record| record.key_id == key_id)
            {
                return Err(SshBotKeyStoreError::NotFound);
            }
            SshBotKeySigningKey::from_seed(self.signing_key_seed)
                .map_err(|_| SshBotKeyStoreError::KeyMaterialUnavailable)
        }

        fn lookup_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError> {
            Ok(None)
        }

        fn claim_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
            Ok(BotKeyRotationClaim::Reserved)
        }

        fn release_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<(), SshBotKeyStoreError> {
            Ok(())
        }

        fn commit(
            &self,
            _organization_id: Uuid,
            _expected_revision: u64,
            _transition: BotKeyStoreTransition,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Err(SshBotKeyStoreError::Corrupted("commit must not be called"))
        }
    }

    struct ErrorStore {
        snapshot: Result<BotKeyStoreSnapshot, SshBotKeyStoreError>,
        load_key_error: Option<SshBotKeyStoreError>,
        lookup_error: Option<SshBotKeyStoreError>,
        commit_error: Option<SshBotKeyStoreError>,
        seed: [u8; 32],
    }

    impl BotKeyStore for ErrorStore {
        fn load_snapshot(
            &self,
            _organization_id: Uuid,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            self.snapshot.clone()
        }

        fn load_signing_key(
            &self,
            _organization_id: Uuid,
            _key_id: Uuid,
        ) -> Result<SshBotKeySigningKey, SshBotKeyStoreError> {
            if let Some(error) = &self.load_key_error {
                return Err(error.clone());
            }
            SshBotKeySigningKey::from_seed(self.seed)
                .map_err(|_| SshBotKeyStoreError::KeyMaterialUnavailable)
        }

        fn lookup_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<Option<BotKeyRotationOutcome>, SshBotKeyStoreError> {
            if let Some(error) = &self.lookup_error {
                return Err(error.clone());
            }
            Ok(None)
        }

        fn claim_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<BotKeyRotationClaim, SshBotKeyStoreError> {
            if let Some(error) = &self.lookup_error {
                return Err(error.clone());
            }
            Ok(BotKeyRotationClaim::Reserved)
        }

        fn release_rotation(
            &self,
            _organization_id: Uuid,
            _idempotency_token: Uuid,
        ) -> Result<(), SshBotKeyStoreError> {
            Ok(())
        }

        fn commit(
            &self,
            _organization_id: Uuid,
            _expected_revision: u64,
            _transition: BotKeyStoreTransition,
        ) -> Result<BotKeyStoreSnapshot, SshBotKeyStoreError> {
            if let Some(error) = &self.commit_error {
                return Err(error.clone());
            }
            self.snapshot.clone()
        }
    }

    fn assert_snapshot_rejected_everywhere(
        snapshot: BotKeyStoreSnapshot,
        target_key_id: Uuid,
        target_blob: &[u8],
        now: DateTime<Utc>,
    ) -> TestResult {
        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(SnapshotStore {
            snapshot,
            signing_key_seed: [0x55_u8; 32],
            commits: AtomicUsize::new(0),
        });
        let ring = BotKeyRing::new(store.clone(), hook.clone());
        assert!(
            ring.generate(test_organization_id(), test_identity()?, now)
                .is_err(),
            "generate must fail on corrupted snapshot"
        );
        assert!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(900)),
                now
            )
            .is_err(),
            "rotate must fail on corrupted snapshot"
        );
        assert!(
            ring.retire(test_organization_id(), target_key_id, now)
                .is_err()
        );
        assert!(
            ring.revoke(test_organization_id(), target_key_id, now)
                .is_err()
        );
        assert!(ring.active_signing_key(test_organization_id()).is_err());
        assert!(
            ring.verification_key_set(test_organization_id(), now)
                .is_err()
        );
        assert!(ring.allowed_signers(test_organization_id(), now).is_err());
        assert!(
            ring.resolve_verification_key(test_organization_id(), target_blob, now)
                .is_err()
        );
        assert!(
            ring.resolve_verification_key_by_id(test_organization_id(), target_key_id, now)
                .is_err()
        );
        assert!(ring.records(test_organization_id()).is_err());
        assert_eq!(hook.len()?, 0);
        assert_eq!(store.commits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn corrupted_snapshots_fail_closed_for_every_ring_method() -> TestResult {
        let now = fixed_now()?;
        let deadline = now + Duration::days(30);
        let first = test_record(
            test_organization_id(),
            uuid_v7(30),
            [1_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        let second = test_record(
            test_organization_id(),
            uuid_v7(31),
            [2_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;

        let two_active = BotKeyStoreSnapshot {
            organization_id: test_organization_id(),
            revision: 1,
            records: vec![first.clone(), second.clone()],
        };
        assert_snapshot_rejected_everywhere(two_active, first.key_id, &first.public_key_blob, now)?;

        for status in [
            SshBotKeyStatus::Active,
            SshBotKeyStatus::Retired,
            SshBotKeyStatus::Revoked,
        ] {
            let mut record = test_record(
                test_organization_id(),
                uuid_v7(32),
                [3_u8; 32],
                SshBotKeyStatus::Active,
                None,
                now,
            )?;
            record.status = status;
            record.verify_until = Some(deadline);
            let key_id = record.key_id;
            let blob = record.public_key_blob.clone();
            assert_snapshot_rejected_everywhere(
                BotKeyStoreSnapshot {
                    organization_id: test_organization_id(),
                    revision: 1,
                    records: vec![record],
                },
                key_id,
                &blob,
                now,
            )?;
        }

        let mut verify_only_without_deadline = first.clone();
        verify_only_without_deadline.key_id = uuid_v7(33);
        verify_only_without_deadline.public_key_blob = test_record(
            test_organization_id(),
            uuid_v7(33),
            [4_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?
        .public_key_blob;
        verify_only_without_deadline.status = SshBotKeyStatus::VerifyOnly;
        verify_only_without_deadline.verify_until = None;
        let key_id = verify_only_without_deadline.key_id;
        let blob = verify_only_without_deadline.public_key_blob.clone();
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![verify_only_without_deadline],
            },
            key_id,
            &blob,
            now,
        )?;

        let mut cross_organization = first.clone();
        cross_organization.organization_id = other_organization_id();
        let key_id = cross_organization.key_id;
        let blob = cross_organization.public_key_blob.clone();
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![cross_organization],
            },
            key_id,
            &blob,
            now,
        )?;
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: other_organization_id(),
                revision: 1,
                records: vec![first.clone()],
            },
            first.key_id,
            &first.public_key_blob,
            now,
        )?;

        for blob in [
            Vec::new(),
            b"ssh-rsa-not-a-blob".to_vec(),
            {
                let mut blob = first.public_key_blob.clone();
                blob.push(0);
                blob
            },
            first.public_key_blob[..first.public_key_blob.len() - 1].to_vec(),
        ] {
            let mut record = first.clone();
            record.key_id = uuid_v7(34);
            record.public_key_blob = blob;
            let key_id = record.key_id;
            let blob = record.public_key_blob.clone();
            assert_snapshot_rejected_everywhere(
                BotKeyStoreSnapshot {
                    organization_id: test_organization_id(),
                    revision: 1,
                    records: vec![record],
                },
                key_id,
                &blob,
                now,
            )?;
        }

        let mut bad_identity = first.clone();
        bad_identity.key_id = uuid_v7(35);
        bad_identity.public_key_blob = test_record(
            test_organization_id(),
            uuid_v7(35),
            [5_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?
        .public_key_blob;
        bad_identity.signing_identity = CommitIdentity {
            name: "XFeat Bot".to_string(),
            email: "bad principal".to_string(),
        };
        let key_id = bad_identity.key_id;
        let blob = bad_identity.public_key_blob.clone();
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![bad_identity],
            },
            key_id,
            &blob,
            now,
        )?;

        for field in ["organization", "key"] {
            let mut record = first.clone();
            if field == "organization" {
                record.organization_id = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
            } else {
                record.key_id = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
            }
            let key_id = record.key_id;
            let blob = record.public_key_blob.clone();
            assert_snapshot_rejected_everywhere(
                BotKeyStoreSnapshot {
                    organization_id: test_organization_id(),
                    revision: 1,
                    records: vec![record],
                },
                key_id,
                &blob,
                now,
            )?;
        }

        let mut duplicate_key_id = test_record(
            test_organization_id(),
            first.key_id,
            [6_u8; 32],
            SshBotKeyStatus::Retired,
            None,
            now,
        )?;
        duplicate_key_id.key_id = first.key_id;
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![first.clone(), duplicate_key_id],
            },
            first.key_id,
            &first.public_key_blob,
            now,
        )?;

        let mut duplicate_blob = test_record(
            test_organization_id(),
            uuid_v7(36),
            [1_u8; 32],
            SshBotKeyStatus::Retired,
            None,
            now,
        )?;
        duplicate_blob.public_key_blob = first.public_key_blob.clone();
        assert_snapshot_rejected_everywhere(
            BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![first.clone(), duplicate_blob],
            },
            first.key_id,
            &first.public_key_blob,
            now,
        )?;
        Ok(())
    }

    #[test]
    fn snapshot_without_active_key_allows_generate_but_requires_active_for_signing() -> TestResult {
        let now = fixed_now()?;
        let retired = test_record(
            test_organization_id(),
            uuid_v7(40),
            [8_u8; 32],
            SshBotKeyStatus::Retired,
            None,
            now,
        )?;
        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(SnapshotStore {
            snapshot: BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![retired.clone()],
            },
            signing_key_seed: [8_u8; 32],
            commits: AtomicUsize::new(1),
        });
        let ring = BotKeyRing::new(store, hook);
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(1)),
                now
            ),
            Err(SshBotKeyError::NoActiveKey)
        );
        assert_eq!(
            ring.active_signing_key(test_organization_id()).err(),
            Some(SshBotKeyError::NoActiveKey)
        );
        let set = ring.verification_key_set(test_organization_id(), now)?;
        assert_eq!(set.keys().count(), 0);
        assert_eq!(ring.allowed_signers(test_organization_id(), now)?, "");
        assert_eq!(
            ring.resolve_verification_key_by_id(test_organization_id(), retired.key_id, now),
            Err(SshBotKeyError::KeyRejected(SshBotKeyRejection::Retired))
        );
        Ok(())
    }

    #[test]
    fn store_errors_and_signing_key_mismatch_fail_closed() -> TestResult {
        let now = fixed_now()?;
        let active = test_record(
            test_organization_id(),
            uuid_v7(50),
            [0x44_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        for error in [
            SshBotKeyStoreError::Corrupted("stub"),
            SshBotKeyStoreError::Io("stub"),
            SshBotKeyStoreError::NotFound,
        ] {
            let hook = Arc::new(RecordingHook::default());
            let store = Arc::new(ErrorStore {
                snapshot: Err(error.clone()),
                load_key_error: None,
                lookup_error: None,
                commit_error: None,
                seed: [0x44_u8; 32],
            });
            let ring = BotKeyRing::new(store, hook);
            assert_eq!(
                ring.generate(test_organization_id(), test_identity()?, now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.rotate(
                    BotKeyRotationRequest::new(test_organization_id(), token(1)),
                    now
                ),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.retire(test_organization_id(), active.key_id, now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.revoke(test_organization_id(), active.key_id, now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.active_signing_key(test_organization_id()).err(),
                Some(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.verification_key_set(test_organization_id(), now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.allowed_signers(test_organization_id(), now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.resolve_verification_key(test_organization_id(), &active.public_key_blob, now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.resolve_verification_key_by_id(test_organization_id(), active.key_id, now),
                Err(SshBotKeyError::Store(error.clone()))
            );
            assert_eq!(
                ring.records(test_organization_id()),
                Err(SshBotKeyError::Store(error.clone()))
            );
        }

        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(ErrorStore {
            snapshot: Ok(BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![active.clone()],
            }),
            load_key_error: Some(SshBotKeyStoreError::KeyMaterialUnavailable),
            lookup_error: None,
            commit_error: None,
            seed: [0x44_u8; 32],
        });
        let ring = BotKeyRing::new(store, hook);
        assert_eq!(
            ring.active_signing_key(test_organization_id()).err(),
            Some(SshBotKeyError::Store(
                SshBotKeyStoreError::KeyMaterialUnavailable
            ))
        );

        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(ErrorStore {
            snapshot: Ok(BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![active.clone()],
            }),
            load_key_error: None,
            lookup_error: Some(SshBotKeyStoreError::Corrupted("lookup failed")),
            commit_error: None,
            seed: [0x44_u8; 32],
        });
        let ring = BotKeyRing::new(store, hook);
        assert_eq!(
            ring.rotate(
                BotKeyRotationRequest::new(test_organization_id(), token(1)),
                now
            ),
            Err(SshBotKeyError::Store(SshBotKeyStoreError::Corrupted(
                "lookup failed"
            )))
        );

        let hook = Arc::new(RecordingHook::default());
        let store = Arc::new(SnapshotStore {
            snapshot: BotKeyStoreSnapshot {
                organization_id: test_organization_id(),
                revision: 1,
                records: vec![active.clone()],
            },
            signing_key_seed: [0x45_u8; 32],
            commits: AtomicUsize::new(0),
        });
        let ring = BotKeyRing::new(store, hook);
        assert_eq!(
            ring.active_signing_key(test_organization_id()).err(),
            Some(SshBotKeyError::Corrupted(
                "signing key does not match public key record"
            ))
        );
        Ok(())
    }

    #[test]
    fn in_memory_store_contract_enforces_cas_duplicates_and_transitions() -> TestResult {
        let now = fixed_now()?;
        let store = InMemoryBotKeyStore::new();
        let empty = store.load_snapshot(test_organization_id())?;
        assert_eq!(empty.organization_id, test_organization_id());
        assert_eq!(empty.revision, 0);
        assert!(empty.records.is_empty());
        assert_eq!(
            store.lookup_rotation(test_organization_id(), token(1))?,
            None
        );
        assert_eq!(
            store
                .load_signing_key(test_organization_id(), uuid_v7(60))
                .err(),
            Some(SshBotKeyStoreError::NotFound)
        );

        let first_key = SshBotKeySigningKey::from_seed([0x11_u8; 32])?;
        let first = SshBotKeyRecord {
            organization_id: test_organization_id(),
            key_id: uuid_v7(60),
            signing_identity: test_identity()?,
            public_key_blob: first_key.public_key_blob(),
            algorithm: SshBotKeyAlgorithm::Ed25519,
            sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
            status: SshBotKeyStatus::Active,
            verify_until: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            store.commit(
                test_organization_id(),
                5,
                BotKeyStoreTransition::CreateKey {
                    record: first.clone(),
                    signing_key: SshBotKeySigningKey::from_seed([0x11_u8; 32])?,
                },
            ),
            Err(SshBotKeyStoreError::RevisionConflict {
                expected: 5,
                actual: 0
            })
        );
        let snapshot = store.commit(
            test_organization_id(),
            0,
            BotKeyStoreTransition::CreateKey {
                record: first.clone(),
                signing_key: first_key,
            },
        )?;
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.records, vec![first.clone()]);

        let duplicate_key = SshBotKeyRecord {
            organization_id: test_organization_id(),
            public_key_blob: SshBotKeySigningKey::from_seed([0x12_u8; 32])?.public_key_blob(),
            ..first.clone()
        };
        assert_eq!(
            store.commit(
                test_organization_id(),
                1,
                BotKeyStoreTransition::CreateKey {
                    record: duplicate_key,
                    signing_key: SshBotKeySigningKey::from_seed([0x12_u8; 32])?,
                },
            ),
            Err(SshBotKeyStoreError::DuplicateKeyId)
        );

        let second_active = SshBotKeyRecord {
            organization_id: test_organization_id(),
            key_id: uuid_v7(61),
            public_key_blob: SshBotKeySigningKey::from_seed([0x13_u8; 32])?.public_key_blob(),
            ..first.clone()
        };
        assert_eq!(
            store.commit(
                test_organization_id(),
                1,
                BotKeyStoreTransition::CreateKey {
                    record: second_active,
                    signing_key: SshBotKeySigningKey::from_seed([0x13_u8; 32])?,
                },
            ),
            Err(SshBotKeyStoreError::InvalidTransition(
                "active key already exists"
            ))
        );

        let cross_organization = SshBotKeyRecord {
            organization_id: other_organization_id(),
            key_id: uuid_v7(62),
            public_key_blob: SshBotKeySigningKey::from_seed([0x14_u8; 32])?.public_key_blob(),
            ..first.clone()
        };
        assert_eq!(
            store.commit(
                test_organization_id(),
                1,
                BotKeyStoreTransition::CreateKey {
                    record: cross_organization,
                    signing_key: SshBotKeySigningKey::from_seed([0x14_u8; 32])?,
                },
            ),
            Err(SshBotKeyStoreError::InvalidTransition(
                "organization mismatch"
            ))
        );

        let new_key = SshBotKeyRecord {
            organization_id: test_organization_id(),
            key_id: uuid_v7(63),
            public_key_blob: SshBotKeySigningKey::from_seed([0x15_u8; 32])?.public_key_blob(),
            ..first.clone()
        };
        let deadline = now + Duration::days(30);
        let rotated = store.commit(
            test_organization_id(),
            1,
            BotKeyStoreTransition::RotateKey {
                idempotency_token: token(1),
                new_record: new_key.clone(),
                new_signing_key: SshBotKeySigningKey::from_seed([0x15_u8; 32])?,
                previous_key_id: first.key_id,
                previous_verify_until: deadline,
            },
        )?;
        assert_eq!(rotated.revision, 2);
        let previous = rotated
            .records
            .iter()
            .find(|record| record.key_id == first.key_id)
            .ok_or("missing previous key")?;
        assert_eq!(previous.status, SshBotKeyStatus::VerifyOnly);
        assert_eq!(previous.verify_until, Some(deadline));
        let outcome = store
            .lookup_rotation(test_organization_id(), token(1))?
            .ok_or("missing rotation outcome")?;
        assert_eq!(outcome.new_active_key, new_key);
        assert_eq!(outcome.previous_key_id, first.key_id);
        assert_eq!(outcome.previous_verify_until, deadline);

        let replay = store.commit(
            test_organization_id(),
            0,
            BotKeyStoreTransition::RotateKey {
                idempotency_token: token(1),
                new_record: SshBotKeyRecord {
                    key_id: uuid_v7(64),
                    public_key_blob: SshBotKeySigningKey::from_seed([0x16_u8; 32])?
                        .public_key_blob(),
                    ..new_key.clone()
                },
                new_signing_key: SshBotKeySigningKey::from_seed([0x16_u8; 32])?,
                previous_key_id: new_key.key_id,
                previous_verify_until: deadline,
            },
        )?;
        assert_eq!(
            replay, rotated,
            "applied token replay ignores stale revision"
        );
        assert_eq!(store.load_snapshot(test_organization_id())?, rotated);

        assert_eq!(
            store.commit(
                test_organization_id(),
                2,
                BotKeyStoreTransition::SetStatus {
                    key_id: first.key_id,
                    status: SshBotKeyStatus::Active,
                    updated_at: now,
                },
            ),
            Err(SshBotKeyStoreError::InvalidTransition(
                "status transition not allowed"
            ))
        );
        let retired = store.commit(
            test_organization_id(),
            2,
            BotKeyStoreTransition::SetStatus {
                key_id: first.key_id,
                status: SshBotKeyStatus::Retired,
                updated_at: now,
            },
        )?;
        assert_eq!(retired.revision, 3);
        assert_eq!(
            retired
                .records
                .iter()
                .find(|record| record.key_id == first.key_id)
                .ok_or("missing retired key")?
                .verify_until,
            None
        );
        let revoked = store.commit(
            test_organization_id(),
            3,
            BotKeyStoreTransition::SetStatus {
                key_id: first.key_id,
                status: SshBotKeyStatus::Revoked,
                updated_at: now,
            },
        )?;
        assert_eq!(revoked.revision, 4);
        assert_eq!(
            store.commit(
                test_organization_id(),
                4,
                BotKeyStoreTransition::SetStatus {
                    key_id: first.key_id,
                    status: SshBotKeyStatus::Retired,
                    updated_at: now,
                },
            ),
            Err(SshBotKeyStoreError::InvalidTransition(
                "status transition not allowed"
            ))
        );
        assert_eq!(
            store.commit(
                test_organization_id(),
                4,
                BotKeyStoreTransition::SetStatus {
                    key_id: uuid_v7(999),
                    status: SshBotKeyStatus::Revoked,
                    updated_at: now,
                },
            ),
            Err(SshBotKeyStoreError::NotFound)
        );
        assert_eq!(
            store.commit(
                other_organization_id(),
                0,
                BotKeyStoreTransition::SetStatus {
                    key_id: first.key_id,
                    status: SshBotKeyStatus::Revoked,
                    updated_at: now,
                },
            ),
            Err(SshBotKeyStoreError::NotFound)
        );

        let loaded = store.load_signing_key(test_organization_id(), new_key.key_id)?;
        assert_eq!(loaded.public_key_blob(), new_key.public_key_blob);
        assert_eq!(format!("{store:?}"), "InMemoryBotKeyStore(<redacted>)");
        Ok(())
    }

    #[test]
    fn from_records_is_deterministic_validates_and_rejects_non_allowed() -> TestResult {
        let now = fixed_now()?;
        let deadline = now + Duration::days(14);
        let active = test_record(
            test_organization_id(),
            uuid_v7(201),
            [0x61_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        let verify_only = test_record(
            test_organization_id(),
            uuid_v7(202),
            [0x62_u8; 32],
            SshBotKeyStatus::VerifyOnly,
            Some(deadline),
            now,
        )?;
        let set = SshBotKeyVerificationSet::from_records(
            test_organization_id(),
            now,
            [verify_only.clone(), active.clone()],
        )?;
        assert_eq!(set.organization_id(), test_organization_id());
        assert_eq!(set.evaluated_at(), now);
        let key_ids: Vec<Uuid> = set.keys().map(|record| record.key_id).collect();
        let mut sorted = key_ids.clone();
        sorted.sort();
        assert_eq!(key_ids, sorted);
        assert_eq!(set.keys().count(), 2);
        assert_eq!(set.get(&active.key_id), Some(&active));
        assert_eq!(
            set.get_by_public_key_blob(&verify_only.public_key_blob),
            Some(&verify_only)
        );
        let signed = SshBotKeySigningKey::from_seed([0x62_u8; 32])?.sign_git_payload(payload());
        assert_eq!(
            set.verify_ssh_git_signature(payload(), &signed.binary)?
                .key_id,
            verify_only.key_id
        );
        let at_deadline = SshBotKeyVerificationSet::from_records(
            test_organization_id(),
            deadline,
            [verify_only.clone()],
        )?;
        assert_eq!(
            at_deadline
                .verify_ssh_git_signature(payload(), &signed.binary)?
                .key_id,
            verify_only.key_id
        );
        let empty = SshBotKeyVerificationSet::from_records(
            test_organization_id(),
            now,
            Vec::<SshBotKeyRecord>::new(),
        )?;
        assert_eq!(empty.keys().count(), 0);
        assert_eq!(
            empty.verify_ssh_git_signature(payload(), &signed.binary),
            Err(SshBotKeyVerificationError::KeyNotAllowed)
        );

        let cross_organization = test_record(
            other_organization_id(),
            uuid_v7(203),
            [0x63_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        assert_eq!(
            SshBotKeyVerificationSet::from_records(
                test_organization_id(),
                now,
                [cross_organization],
            ),
            Err(SshBotKeyError::InvalidKeyRecord(
                "record organization_id does not match"
            ))
        );
        let duplicate_key_id = test_record(
            test_organization_id(),
            active.key_id,
            [0x64_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        assert_eq!(
            SshBotKeyVerificationSet::from_records(
                test_organization_id(),
                now,
                [active.clone(), duplicate_key_id],
            ),
            Err(SshBotKeyError::InvalidKeyRecord(
                "duplicate key_id in verification set"
            ))
        );
        let duplicate_blob = test_record(
            test_organization_id(),
            uuid_v7(204),
            [0x61_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        assert_eq!(
            SshBotKeyVerificationSet::from_records(
                test_organization_id(),
                now,
                [active.clone(), duplicate_blob],
            ),
            Err(SshBotKeyError::InvalidKeyRecord(
                "duplicate public_key_blob in verification set"
            ))
        );
        for disallowed in [
            test_record(
                test_organization_id(),
                uuid_v7(205),
                [0x65_u8; 32],
                SshBotKeyStatus::VerifyOnly,
                Some(now - Duration::nanoseconds(1)),
                now,
            )?,
            test_record(
                test_organization_id(),
                uuid_v7(206),
                [0x66_u8; 32],
                SshBotKeyStatus::Retired,
                None,
                now,
            )?,
            test_record(
                test_organization_id(),
                uuid_v7(207),
                [0x67_u8; 32],
                SshBotKeyStatus::Revoked,
                None,
                now,
            )?,
        ] {
            assert_eq!(
                SshBotKeyVerificationSet::from_records(test_organization_id(), now, [disallowed],),
                Err(SshBotKeyError::InvalidKeyRecord(
                    "key record is not allowed at evaluated_at"
                ))
            );
        }
        let mut invalid = active.clone();
        invalid.verify_until = Some(deadline);
        assert!(matches!(
            SshBotKeyVerificationSet::from_records(test_organization_id(), now, [invalid]),
            Err(SshBotKeyError::InvalidKeyRecord(_))
        ));
        Ok(())
    }

    #[test]
    fn signing_proxy_from_ring_handle_rejects_invalid_handle() -> TestResult {
        use crate::proxy::PeerIdentity;
        use crate::ssh_signing::{
            ChangeSetState, CommitIdentity, SigningBinding, SigningPolicy, SshSigningError,
            SshSigningProxy,
        };

        let now = fixed_now()?;
        let run_id = uuid_v7(301);
        let expected_refname = format!("refs/heads/agent/{}/{run_id}/0/repository", uuid_v7(302));
        let binding = || {
            let trusted = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")
                .map_err(|error| format!("{error:?}"))?;
            let policy = SigningPolicy {
                organization_id: test_organization_id().to_string(),
                repository_id: uuid_v7(303).to_string(),
                run_id: run_id.to_string(),
                attempt: 0,
                expected_refname: expected_refname.clone(),
                expected_parents: Vec::new(),
                trusted_author_identity: trusted.clone(),
                trusted_committer_identity: trusted,
                change_set_id: uuid_v7(304).to_string(),
                change_set_state: ChangeSetState::Open,
            };
            Ok::<SigningBinding, String>(SigningBinding {
                run_id: run_id.to_string(),
                expected_refname: expected_refname.clone(),
                fencing_token: 7,
                peer_identity: PeerIdentity::UnixGatewayUid(1000),
                policy,
            })
        };
        let retired_record = test_record(
            test_organization_id(),
            uuid_v7(305),
            [0x71_u8; 32],
            SshBotKeyStatus::Retired,
            None,
            now,
        )?;
        let retired_handle = SshBotKeySigningHandle {
            record: retired_record,
            signing_key: SshBotKeySigningKey::from_seed([0x71_u8; 32])?,
        };
        assert_eq!(
            SshSigningProxy::from_ring_handle(binding()?, retired_handle).err(),
            Some(SshSigningError::InvalidPolicy("signing key is not active"))
        );
        let mut invalid_record = test_record(
            test_organization_id(),
            uuid_v7(306),
            [0x72_u8; 32],
            SshBotKeyStatus::Active,
            None,
            now,
        )?;
        invalid_record.key_id = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0000 | 307);
        let invalid_handle = SshBotKeySigningHandle {
            record: invalid_record,
            signing_key: SshBotKeySigningKey::from_seed([0x72_u8; 32])?,
        };
        assert_eq!(
            SshSigningProxy::from_ring_handle(binding()?, invalid_handle).err(),
            Some(SshSigningError::InvalidPolicy("invalid signing key record"))
        );
        Ok(())
    }
}
