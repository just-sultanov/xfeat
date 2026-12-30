//! Strict worker-side pause/resume ordering for the XF-8 spike.
#![allow(async_fn_in_trait)]

use std::fmt;

use sha2::{Digest as _, Sha256};
use tokio_postgres::Client;
use uuid::Uuid;

use xfeat_runtime::{
    SessionSnapshot, SnapshotError, SnapshotLimits, pack_snapshot, unpack_snapshot,
};
use xfeat_store::{
    S3Client, S3Error, decrypt_blob, encrypt_blob, organization_blob_key, unwrap_subject_dek,
};
use xfeat_xtdb::XtdbClient;

use crate::control_plane::{
    self, ControlPlaneError, PauseCommitted, PauseOutcome, PauseXtDbRequest, SnapshotPointer,
};

pub const WORKSPACE_SNAPSHOT_ENTITY_TYPE: &str = "workspace_snapshot";

#[derive(Debug)]
pub enum SandboxError {
    Protocol(String),
    Unsupported(String),
    Io(std::io::Error),
    Process(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(message) => write!(formatter, "sandbox protocol error: {message}"),
            Self::Unsupported(message) => {
                write!(formatter, "sandbox operation unsupported: {message}")
            }
            Self::Io(error) => write!(formatter, "sandbox I/O error: {error}"),
            Self::Process(message) => write!(formatter, "sandbox process error: {message}"),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SandboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReport {
    pub session_id: String,
    pub turns_before: u32,
    pub turns_after: u32,
    pub node: String,
}

/// Sandbox contract used by the pause/resume prototype. The gVisor
/// implementation lives in `crate::gvisor`; tests may supply an in-process
/// static session.
pub trait SandboxSession: Send {
    async fn quiesce_and_export(&mut self) -> Result<SessionSnapshot, SandboxError>;
    async fn restore_and_resume(
        &mut self,
        snapshot: &SessionSnapshot,
        target_node: &str,
    ) -> Result<ResumeReport, SandboxError>;
    async fn export_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError>;
    async fn stop(&mut self) -> Result<(), SandboxError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseStep {
    SandboxQuiesced,
    SnapshotUploaded,
    ReferenceRegisteredPending,
    XtDbPauseCommitted,
    SnapshotPinned,
    LeaseReleased,
}

#[derive(Debug, Clone)]
pub struct PauseStepDetails<'a> {
    pub organization_id: Uuid,
    pub run_id: Uuid,
    pub node_id: Uuid,
    pub transition_id: Uuid,
    pub s3_key: &'a str,
    pub outcome: Option<PauseOutcome>,
    pub new_fencing_token: Option<i64>,
}

pub trait PauseObserver: Sync {
    async fn observe(&self, step: PauseStep, details: &PauseStepDetails<'_>) -> Result<(), String>;
}

pub struct NoopObserver;

impl PauseObserver for NoopObserver {
    async fn observe(
        &self,
        _step: PauseStep,
        _details: &PauseStepDetails<'_>,
    ) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct PauseError {
    pub xtdb_committed: bool,
    pub outcome: Option<PauseOutcome>,
    pub new_fencing_token: Option<i64>,
    pub xtdb_tx_id: Option<i64>,
    pub message: String,
}

impl PauseError {
    fn before_commit(message: impl Into<String>) -> Self {
        Self {
            xtdb_committed: false,
            outcome: None,
            new_fencing_token: None,
            xtdb_tx_id: None,
            message: message.into(),
        }
    }

    fn after_commit(committed: &PauseCommitted, message: impl Into<String>) -> Self {
        Self {
            xtdb_committed: true,
            outcome: Some(committed.outcome),
            new_fencing_token: Some(committed.new_fencing_token),
            xtdb_tx_id: committed.tx_id,
            message: message.into(),
        }
    }
}

impl fmt::Display for PauseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for PauseError {}

impl From<ControlPlaneError> for PauseError {
    fn from(error: ControlPlaneError) -> Self {
        let committed = error.xtdb_committed();
        Self {
            xtdb_committed: committed,
            outcome: None,
            new_fencing_token: None,
            xtdb_tx_id: None,
            message: error.to_string(),
        }
    }
}

impl From<SnapshotError> for PauseError {
    fn from(error: SnapshotError) -> Self {
        Self::before_commit(format!("snapshot error: {error}"))
    }
}

impl From<S3Error> for PauseError {
    fn from(error: S3Error) -> Self {
        Self::before_commit(format!("S3 error: {error}"))
    }
}

impl From<tokio_postgres::Error> for PauseError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::before_commit(format!("PostgreSQL error: {error}"))
    }
}

pub fn workspace_snapshot_aad(
    organization_id: Uuid,
    organization_member_id: Uuid,
    key_version: i32,
    run_id: Uuid,
) -> String {
    format!("workspace_snapshot:{organization_id}:{organization_member_id}:{key_version}:{run_id}")
}

pub struct PauseRequest {
    pub organization_id: Uuid,
    pub organization_member_id: Uuid,
    pub run_id: Uuid,
    pub project_id: Uuid,
    pub task_id: Uuid,
    pub node_id: Uuid,
    pub fencing_token: i64,
    pub transition_id: Uuid,
    pub limits: SnapshotLimits,
    pub retention_days: i64,
    pub human_wait_timeout_sec: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseResult {
    pub outcome: PauseOutcome,
    pub new_fencing_token: i64,
    pub xtdb_tx_id: Option<i64>,
    pub transition_id: Uuid,
    pub s3_key: String,
    pub sha256_hex: String,
    pub size_bytes: i64,
    pub workspace_bytes: u64,
    pub session_bytes: u64,
}

pub struct PauseCoordinator<'a> {
    pub s3: &'a S3Client,
    pub pg: &'a Client,
    pub xtdb: &'a XtdbClient,
    pub kek: &'a [u8; 32],
}

struct UploadedSnapshot {
    s3_key: String,
    sha256_hex: String,
    size_bytes: i64,
    workspace_bytes: u64,
    session_bytes: u64,
}

impl<'a> PauseCoordinator<'a> {
    pub fn new(s3: &'a S3Client, pg: &'a Client, xtdb: &'a XtdbClient, kek: &'a [u8; 32]) -> Self {
        Self { s3, pg, xtdb, kek }
    }

    fn details<'b>(
        &self,
        request: &'b PauseRequest,
        s3_key: &'b str,
        outcome: Option<PauseOutcome>,
        new_fencing_token: Option<i64>,
    ) -> PauseStepDetails<'b> {
        PauseStepDetails {
            organization_id: request.organization_id,
            run_id: request.run_id,
            node_id: request.node_id,
            transition_id: request.transition_id,
            s3_key,
            outcome,
            new_fencing_token,
        }
    }

    async fn load_subject_dek(
        &self,
        organization_id: Uuid,
        organization_member_id: Uuid,
    ) -> Result<([u8; 32], i32), PauseError> {
        let sql = "SELECT dek_encrypted, key_version, is_destroyed FROM subject_s3_keys \
            WHERE organization_id = $1 AND organization_member_id = $2";
        let row = self
            .pg
            .query_opt(sql, &[&organization_id, &organization_member_id])
            .await?
            .ok_or_else(|| PauseError::before_commit("subject_s3_keys row is missing"))?;
        let is_destroyed: bool = row.try_get("is_destroyed")?;
        let dek_encrypted: Option<Vec<u8>> = row.try_get("dek_encrypted")?;
        let key_version: i32 = row.try_get("key_version")?;
        if is_destroyed {
            return Err(PauseError::before_commit(
                "subject key is destroyed; snapshot cannot be encrypted/decrypted",
            ));
        }
        let dek_encrypted =
            dek_encrypted.ok_or_else(|| PauseError::before_commit("subject DEK is missing"))?;
        let dek = unwrap_subject_dek(
            self.kek,
            organization_id,
            organization_member_id,
            key_version,
            &dek_encrypted,
        )
        .map_err(|error| {
            PauseError::before_commit(format!("subject DEK unwrap failed: {error}"))
        })?;
        Ok((dek, key_version))
    }

    async fn register_pending(
        &self,
        organization_id: Uuid,
        run_id: Uuid,
        s3_key: &str,
    ) -> Result<u64, PauseError> {
        let sql = "INSERT INTO s3_blob_references \
            (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at) \
            VALUES ($1, $2, $3, $4, 'pending', now() + interval '24 hours')";
        let rows = self
            .pg
            .execute(
                sql,
                &[
                    &organization_id,
                    &s3_key,
                    &WORKSPACE_SNAPSHOT_ENTITY_TYPE,
                    &run_id,
                ],
            )
            .await?;
        Ok(rows)
    }

    async fn compensate(
        &self,
        organization_id: Uuid,
        run_id: Uuid,
        s3_key: &str,
    ) -> Result<(), PauseError> {
        let delete_reference_sql = "DELETE FROM s3_blob_references \
            WHERE organization_id = $1 AND s3_key = $2 AND entity_type = $3 \
              AND entity_id = $4 AND state = 'pending'";
        self.pg
            .execute(
                delete_reference_sql,
                &[
                    &organization_id,
                    &s3_key,
                    &WORKSPACE_SNAPSHOT_ENTITY_TYPE,
                    &run_id,
                ],
            )
            .await?;
        self.delete_compensated_object(s3_key).await
    }

    async fn delete_compensated_object(&self, s3_key: &str) -> Result<(), PauseError> {
        let response = self.s3.delete_object(s3_key).await?;
        if !(200..300).contains(&response.status) && response.status != 404 {
            return Err(PauseError::before_commit(format!(
                "compensation S3 delete returned HTTP {}",
                response.status
            )));
        }
        Ok(())
    }

    /// Best-effort cleanup of the uploaded object before a pending reference
    /// exists. The compensation error is intentionally discarded: the caller
    /// returns the original pre-commit failure while the old lease stays
    /// active, so cleanup trouble must not mask the root cause.
    async fn rollback_uploaded_object(&self, s3_key: &str) {
        let _ = self.delete_compensated_object(s3_key).await;
    }

    /// Best-effort cleanup of the pending reference and uploaded object after
    /// the reference is registered. The compensation error is intentionally
    /// discarded: the caller returns the original pre-commit failure while
    /// the old lease stays active, so cleanup trouble must not mask the root
    /// cause.
    async fn rollback_pending_reference(&self, organization_id: Uuid, run_id: Uuid, s3_key: &str) {
        let _ = self.compensate(organization_id, run_id, s3_key).await;
    }

    async fn quiesce_and_upload_snapshot<S, O>(
        &self,
        sandbox: &mut S,
        request: &PauseRequest,
        observer: &O,
    ) -> Result<UploadedSnapshot, PauseError>
    where
        S: SandboxSession,
        O: PauseObserver,
    {
        let snapshot = sandbox.quiesce_and_export().await.map_err(|error| {
            PauseError::before_commit(format!("sandbox quiesce failed: {error}"))
        })?;
        let details = self.details(request, "", None, None);
        observer
            .observe(PauseStep::SandboxQuiesced, &details)
            .await
            .map_err(|error| PauseError::before_commit(format!("observer: {error}")))?;

        let packed = pack_snapshot(&snapshot, &request.limits)
            .map_err(|error| PauseError::before_commit(format!("snapshot rejected: {error}")))?;
        let snapshot_suffix = format!(
            "runs/{}/workspace-snapshots/{}-{}.tar.enc",
            request.run_id, request.fencing_token, request.transition_id
        );
        let s3_key =
            organization_blob_key(request.organization_id, &snapshot_suffix).map_err(|error| {
                PauseError::before_commit(format!("invalid workspace snapshot key: {error}"))
            })?;
        let (dek, key_version) = self
            .load_subject_dek(request.organization_id, request.organization_member_id)
            .await?;
        let aad = workspace_snapshot_aad(
            request.organization_id,
            request.organization_member_id,
            key_version,
            request.run_id,
        );
        let encrypted = encrypt_blob(&dek, &packed.bytes, aad.as_bytes()).map_err(|error| {
            PauseError::before_commit(format!("snapshot encryption failed: {error}"))
        })?;
        let encrypted_sha256 = sha256_hex(&encrypted);
        let encrypted_size = i64::try_from(encrypted.len())
            .map_err(|_| PauseError::before_commit("encrypted snapshot size overflow"))?;

        self.s3
            .put_object(&s3_key, &encrypted, &[])
            .await
            .map_err(|error| {
                PauseError::before_commit(format!("snapshot upload failed: {error}"))
            })?;
        let details = self.details(request, &s3_key, None, None);
        if let Err(error) = observer
            .observe(PauseStep::SnapshotUploaded, &details)
            .await
        {
            self.rollback_uploaded_object(&s3_key).await;
            return Err(PauseError::before_commit(format!("observer: {error}")));
        }

        Ok(UploadedSnapshot {
            s3_key,
            sha256_hex: encrypted_sha256,
            size_bytes: encrypted_size,
            workspace_bytes: packed.workspace_bytes,
            session_bytes: packed.session_bytes,
        })
    }

    async fn register_pending_reference<O>(
        &self,
        request: &PauseRequest,
        s3_key: &str,
        observer: &O,
    ) -> Result<(), PauseError>
    where
        O: PauseObserver,
    {
        if let Err(error) = self
            .register_pending(request.organization_id, request.run_id, s3_key)
            .await
        {
            self.rollback_uploaded_object(s3_key).await;
            return Err(error);
        }
        let details = self.details(request, s3_key, None, None);
        if let Err(error) = observer
            .observe(PauseStep::ReferenceRegisteredPending, &details)
            .await
        {
            self.rollback_pending_reference(request.organization_id, request.run_id, s3_key)
                .await;
            return Err(PauseError::before_commit(format!("observer: {error}")));
        }
        Ok(())
    }

    async fn commit_pause_run(
        &self,
        request: &PauseRequest,
        uploaded_snapshot: &UploadedSnapshot,
    ) -> Result<PauseCommitted, PauseError> {
        let pointer = SnapshotPointer {
            s3_key: uploaded_snapshot.s3_key.clone(),
            sha256_hex: uploaded_snapshot.sha256_hex.clone(),
            size_bytes: uploaded_snapshot.size_bytes,
        };
        let pause_request = PauseXtDbRequest {
            organization_id: request.organization_id,
            run_id: request.run_id,
            task_id: request.task_id,
            transition_id: request.transition_id,
            fencing_token: request.fencing_token,
            snapshot: pointer,
            actor_organization_member_id: request.organization_member_id,
        };
        match control_plane::pause_run_for_human_xtdb(self.xtdb, &pause_request).await {
            Ok(committed) => Ok(committed),
            Err(error) => {
                if error.xtdb_committed() {
                    return Err(PauseError::from(error));
                }
                self.rollback_pending_reference(
                    request.organization_id,
                    request.run_id,
                    &uploaded_snapshot.s3_key,
                )
                .await;
                Err(PauseError::before_commit(format!(
                    "PauseRunForHuman rejected before XTDB commit: {error}"
                )))
            }
        }
    }

    async fn finalize_pause_run<S, O>(
        &self,
        sandbox: &mut S,
        request: &PauseRequest,
        observer: &O,
        uploaded_snapshot: UploadedSnapshot,
        committed: &PauseCommitted,
    ) -> Result<PauseResult, PauseError>
    where
        S: SandboxSession,
        O: PauseObserver,
    {
        let details = self.details(
            request,
            &uploaded_snapshot.s3_key,
            Some(committed.outcome),
            Some(committed.new_fencing_token),
        );
        if let Err(error) = observer
            .observe(PauseStep::XtDbPauseCommitted, &details)
            .await
        {
            return Err(PauseError::after_commit(
                committed,
                format!("observer failed after XTDB commit: {error}"),
            ));
        }

        match control_plane::mark_snapshot_pinned(
            self.pg,
            request.organization_id,
            &uploaded_snapshot.s3_key,
            WORKSPACE_SNAPSHOT_ENTITY_TYPE,
            request.run_id,
            request.retention_days,
        )
        .await
        {
            Ok(1) => {}
            Ok(rows) => {
                return Err(PauseError::after_commit(
                    committed,
                    format!("fast-path snapshot pin updated {rows} rows, expected 1"),
                ));
            }
            Err(error) => {
                return Err(PauseError::after_commit(
                    committed,
                    format!("fast-path snapshot pin failed: {error}"),
                ));
            }
        }
        if let Err(error) = observer.observe(PauseStep::SnapshotPinned, &details).await {
            return Err(PauseError::after_commit(
                committed,
                format!("observer: {error}"),
            ));
        }

        if let Err(error) = control_plane::release_lease_for_pause(
            self.pg,
            request.organization_id,
            request.run_id,
            committed.outcome,
            committed.new_fencing_token,
            committed.tx_id,
            request.human_wait_timeout_sec,
        )
        .await
        {
            return Err(PauseError::after_commit(
                committed,
                format!("PG lease release failed: {error}"),
            ));
        }
        if let Err(error) = observer.observe(PauseStep::LeaseReleased, &details).await {
            return Err(PauseError::after_commit(
                committed,
                format!("observer: {error}"),
            ));
        }

        if let Err(error) = sandbox.stop().await {
            return Err(PauseError::after_commit(
                committed,
                format!("stopping the paused sandbox failed: {error}"),
            ));
        }

        Ok(PauseResult {
            outcome: committed.outcome,
            new_fencing_token: committed.new_fencing_token,
            xtdb_tx_id: committed.tx_id,
            transition_id: committed.transition_id,
            s3_key: uploaded_snapshot.s3_key,
            sha256_hex: uploaded_snapshot.sha256_hex,
            size_bytes: uploaded_snapshot.size_bytes,
            workspace_bytes: uploaded_snapshot.workspace_bytes,
            session_bytes: uploaded_snapshot.session_bytes,
        })
    }

    /// Executes the strict pause sequence. Failures before the XTDB commit
    /// compensate the uploaded object and pending reference while leaving the
    /// old lease active; failures after the XTDB commit keep the snapshot for
    /// the Projector fallback and do not delete the authoritative state.
    pub async fn pause_run<S, O>(
        &self,
        sandbox: &mut S,
        request: &PauseRequest,
        observer: &O,
    ) -> Result<PauseResult, PauseError>
    where
        S: SandboxSession,
        O: PauseObserver,
    {
        let uploaded_snapshot = self
            .quiesce_and_upload_snapshot(sandbox, request, observer)
            .await?;
        self.register_pending_reference(request, &uploaded_snapshot.s3_key, observer)
            .await?;
        let committed = self.commit_pause_run(request, &uploaded_snapshot).await?;
        self.finalize_pause_run(sandbox, request, observer, uploaded_snapshot, &committed)
            .await
    }

    async fn download_pause_snapshot(
        &self,
        organization_id: Uuid,
        organization_member_id: Uuid,
        run_id: Uuid,
        pointer: &SnapshotPointer,
        limits: &SnapshotLimits,
    ) -> Result<SessionSnapshot, PauseError> {
        let response = self.s3.get_object(&pointer.s3_key).await.map_err(|error| {
            PauseError::before_commit(format!("snapshot download failed: {error}"))
        })?;
        let downloaded_size_matches =
            i64::try_from(response.body.len()).is_ok_and(|size| size == pointer.size_bytes);
        if !downloaded_size_matches {
            return Err(PauseError::before_commit(format!(
                "snapshot size mismatch: downloaded {} bytes, expected {}",
                response.body.len(),
                pointer.size_bytes
            )));
        }
        let actual_sha256 = sha256_hex(&response.body);
        if actual_sha256 != pointer.sha256_hex {
            return Err(PauseError::before_commit(format!(
                "snapshot sha256 mismatch: expected {}, got {actual_sha256}",
                pointer.sha256_hex
            )));
        }
        let (dek, key_version) = self
            .load_subject_dek(organization_id, organization_member_id)
            .await?;
        let aad =
            workspace_snapshot_aad(organization_id, organization_member_id, key_version, run_id);
        let plaintext = decrypt_blob(&dek, &response.body, aad.as_bytes()).map_err(|error| {
            PauseError::before_commit(format!("snapshot decryption failed: {error}"))
        })?;
        unpack_snapshot(&plaintext, limits).map_err(PauseError::from)
    }

    pub async fn resume_run<S>(
        &self,
        sandbox: &mut S,
        request: &RestoreRequest,
    ) -> Result<ResumeResult, PauseError>
    where
        S: SandboxSession,
    {
        let restored_snapshot = self
            .download_pause_snapshot(
                request.organization_id,
                request.organization_member_id,
                request.run_id,
                &request.pointer,
                &request.limits,
            )
            .await?;
        let session = sandbox
            .restore_and_resume(&restored_snapshot, &request.target_node_label)
            .await
            .map_err(|error| {
                PauseError::before_commit(format!("sandbox restore/resume failed: {error}"))
            })?;
        let final_snapshot = sandbox.export_snapshot().await.map_err(|error| {
            PauseError::before_commit(format!("post-resume export failed: {error}"))
        })?;
        sandbox.stop().await.map_err(|error| {
            PauseError::before_commit(format!("stopping resumed sandbox failed: {error}"))
        })?;
        Ok(ResumeResult {
            session,
            restored_snapshot,
            final_snapshot,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RestoreRequest {
    pub organization_id: Uuid,
    pub organization_member_id: Uuid,
    pub run_id: Uuid,
    pub pointer: SnapshotPointer,
    pub limits: SnapshotLimits,
    pub target_node_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeResult {
    pub session: ResumeReport,
    pub restored_snapshot: SessionSnapshot,
    pub final_snapshot: SessionSnapshot,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}
