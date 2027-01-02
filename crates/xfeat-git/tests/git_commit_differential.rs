#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;
use xfeat_git::GitError;
use xfeat_git::gateway::{
    GatewayConfig, RefUpdate, ZERO_OID, parse_gateway_commit, validate_commit_object,
    validate_push_update,
};
use xfeat_secrets::{
    BotSigningKey, ChangeSetState, CommitIdentity, GitAuditAction, GitAuditError, GitAuditEvent,
    GitAuditHook, GitAuditKeyStatus, GitAuditReasonCode, GitCommitSignatureError, PeerIdentity,
    SIGN_RESPONSE_MAGIC, SigningBinding, SigningPolicy, SigningRequest, SshBotKeyAlgorithm,
    SshBotKeyHashAlgorithm, SshBotKeyRecord, SshBotKeySigningKey, SshBotKeyStatus,
    SshBotKeyVerificationSet, SshSigningError, SshSigningProxy, TransportPeer,
    encode_signing_request, parse_commit_for_signing, parse_git_commit,
    verify_git_commit_signature,
};
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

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
const OID: &str = "0123456789abcdef0123456789abcdef01234567";
const TRUSTED_LINE: &str = "XFeat Bot <bot@xfeat.invalid> 1700000000 +0000";
const TRUSTED: &str = "XFeat Bot <bot@xfeat.invalid>";

const ACTIVE_SEED: [u8; 32] = [7_u8; 32];
const VERIFY_ONLY_SEED: [u8; 32] = [9_u8; 32];
const EXPIRED_SEED: [u8; 32] = [11_u8; 32];
const RETIRED_SEED: [u8; 32] = [13_u8; 32];
const REVOKED_SEED: [u8; 32] = [15_u8; 32];
const UNKNOWN_SEED: [u8; 32] = [17_u8; 32];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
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

fn key_record(
    key_id: &str,
    seed: [u8; 32],
    status: SshBotKeyStatus,
    verify_until: Option<DateTime<Utc>>,
    time: DateTime<Utc>,
) -> Result<SshBotKeyRecord, TestError> {
    Ok(SshBotKeyRecord {
        organization_id: organization_uuid()?,
        key_id: Uuid::parse_str(key_id)?,
        signing_identity: identity("XFeat Bot", "bot@xfeat.invalid")?,
        public_key_blob: SshBotKeySigningKey::from_seed(seed)?.public_key_blob(),
        algorithm: SshBotKeyAlgorithm::Ed25519,
        sshsig_hash: SshBotKeyHashAlgorithm::Sha512,
        status,
        verify_until,
        created_at: time,
        updated_at: time,
    })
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

fn fixture_metadata() -> FixtureRepositoryMetadata {
    FixtureRepositoryMetadata {
        task_id: TASK_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt: 0,
        repository_id: REPOSITORY_ID.to_string(),
        slug: "repository".to_string(),
        branch_repository_token: "repository".to_string(),
        base_oid: PARENT_OID_ONE.to_string(),
        upstream_url: "/tmp/xf194-differential.git".to_string(),
    }
}

fn expected_refname() -> Result<String, TestError> {
    Ok(BranchResolver::new()
        .resolve(&fixture_metadata())?
        .expected_refname)
}

fn binding(
    change_set_state: ChangeSetState,
    expected_parents: Vec<String>,
) -> Result<SigningBinding, TestError> {
    let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
    let expected_refname = expected_refname()?;
    let policy = SigningPolicy {
        organization_id: ORGANIZATION_ID.to_string(),
        repository_id: REPOSITORY_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt: 0,
        expected_refname: expected_refname.clone(),
        expected_parents,
        trusted_author_identity: trusted.clone(),
        trusted_committer_identity: trusted,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state,
    };
    Ok(SigningBinding {
        run_id: RUN_ID.to_string(),
        expected_refname,
        fencing_token: 7,
        peer_identity: PeerIdentity::VsockGuestCid(42),
        policy,
    })
}

fn signing_proxy(
    hook: Arc<RecordingHook>,
    change_set_state: ChangeSetState,
    expected_parents: Vec<String>,
) -> Result<SshSigningProxy, TestError> {
    let key = BotSigningKey::from_seed("bot@xfeat", ACTIVE_SEED)?;
    Ok(
        SshSigningProxy::new(binding(change_set_state, expected_parents)?, key)?
            .with_audit_hook(hook),
    )
}

fn peer() -> TransportPeer {
    TransportPeer {
        identity: PeerIdentity::VsockGuestCid(42),
        fencing_token: "7".to_string(),
    }
}

fn request(raw: &[u8]) -> Result<SigningRequest, TestError> {
    Ok(SigningRequest {
        target_reference: expected_refname()?,
        raw_commit: raw.to_vec(),
    })
}

fn allowed_set(
    time: DateTime<Utc>,
) -> Result<(SshBotKeyVerificationSet, Vec<SshBotKeyRecord>), TestError> {
    let deadline_future = time + Duration::days(30);
    let deadline_past = time - Duration::nanoseconds(1);
    let active = key_record(KEY_ID_ONE, ACTIVE_SEED, SshBotKeyStatus::Active, None, time)?;
    let verify_only = key_record(
        KEY_ID_TWO,
        VERIFY_ONLY_SEED,
        SshBotKeyStatus::VerifyOnly,
        Some(deadline_future),
        time,
    )?;
    let expired = key_record(
        KEY_ID_THREE,
        EXPIRED_SEED,
        SshBotKeyStatus::VerifyOnly,
        Some(deadline_past),
        time,
    )?;
    let retired = key_record(
        KEY_ID_FOUR,
        RETIRED_SEED,
        SshBotKeyStatus::Retired,
        None,
        time,
    )?;
    let revoked = key_record(
        KEY_ID_FIVE,
        REVOKED_SEED,
        SshBotKeyStatus::Revoked,
        None,
        time,
    )?;
    let set = SshBotKeyVerificationSet::from_records(
        organization_uuid()?,
        time,
        vec![active, verify_only],
    )?;
    Ok((set, vec![expired, retired, revoked]))
}

fn gateway_config(
    require_signed_commits: bool,
    keys: SshBotKeyVerificationSet,
    rejected: Vec<SshBotKeyRecord>,
    time: DateTime<Utc>,
) -> Result<GatewayConfig, TestError> {
    let trusted = identity("XFeat Bot", "bot@xfeat.invalid")?;
    let metadata = fixture_metadata();
    let resolved = BranchResolver::new().resolve(&metadata)?;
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
        upstream_path: "/tmp/xf194-differential.git".to_string(),
        require_signed_commits,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state: ChangeSetState::Open,
        fencing_token: 7,
        peer_identity: PeerIdentity::VsockGuestCid(42),
        trusted_author_identity: trusted.clone(),
        trusted_committer_identity: trusted,
        verification_time: time,
        verification_keys: keys,
        rejected_verification_keys: rejected,
    })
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

fn signed_raw(unsigned: &str, seed: [u8; 32]) -> Result<String, TestError> {
    let key = SshBotKeySigningKey::from_seed(seed)?;
    let signed = key.sign_git_payload(unsigned.as_bytes());
    Ok(embed_signature(unsigned, &signed.armor))
}

fn trusted_commit(parent: Option<&str>, body: &str) -> String {
    let mut raw = format!("tree {TREE_OID}\n");
    if let Some(parent) = parent {
        raw.push_str(&format!("parent {parent}\n"));
    }
    raw.push_str(&format!(
        "author {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\n{body}"
    ));
    raw
}

fn run_git(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Result<String, TestError> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn()?;
    if let (Some(input), Some(handle)) = (stdin, child.stdin.as_mut()) {
        handle.write_all(input)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[test]
fn differential_matrix_signs_and_gateway_validates_identical_raw_commits() -> TestResult {
    let time = verification_time()?;
    let (set, rejected) = allowed_set(time)?;
    let policy_on = gateway_config(true, set.clone(), rejected.clone(), time)?;
    let policy_off = gateway_config(false, set.clone(), rejected.clone(), time)?;
    let unsigned = trusted_commit(None, "unsigned valid\n");
    let sign_hook = Arc::new(RecordingHook::default());
    let proxy = signing_proxy(sign_hook.clone(), ChangeSetState::Open, Vec::new())?;
    let gateway_hook = RecordingHook::default();
    let signed = proxy.sign_commit(&peer(), &request(unsigned.as_bytes())?)?;
    assert!(!signed.binary.is_empty());
    let signed_text = embed_signature(&unsigned, &signed.armor);
    validate_commit_object(&policy_on, OID, signed_text.as_bytes(), &gateway_hook)?;
    validate_commit_object(&policy_off, OID, signed_text.as_bytes(), &gateway_hook)?;
    validate_commit_object(&policy_off, OID, unsigned.as_bytes(), &gateway_hook)?;
    assert_eq!(
        validate_commit_object(&policy_on, OID, unsigned.as_bytes(), &gateway_hook),
        Err(GitError::SignatureRequired(OID.to_string()))
    );
    let parsed_commit = parse_git_commit(signed_text.as_bytes())?;
    let verified = verify_git_commit_signature(&parsed_commit, &set)?;
    assert_eq!(verified.key_id.to_string(), KEY_ID_ONE);
    let events = sign_hook.events()?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, GitAuditAction::SshSigningSign);
    events[0].validate()?;
    let gateway_events = gateway_hook.events()?;
    assert_eq!(gateway_events.len(), 1);
    assert_eq!(
        gateway_events[0].metadata.reason_code,
        Some(GitAuditReasonCode::SignatureMissing)
    );
    gateway_events[0].validate()?;

    // Existing signatures in folded, inline, bare, empty, variant, mixed and multiple forms.
    let signature_headers = [
        "gpgsig -----BEGIN SSH SIGNATURE-----\n line1\n line2",
        "gpgsig inline-value",
        "gpgsig",
        "gpgsig ",
        "gpgsig-sha256 fake",
        "gpgsig one\ngpgsig-sha256 two",
        "gpgsig one\ngpgsig two",
    ];
    for extra in signature_headers {
        let raw = format!(
            "tree {TREE_OID}\n{extra}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nsigned body\n"
        );
        let refusal_hook = Arc::new(RecordingHook::default());
        let refusal_proxy = signing_proxy(refusal_hook.clone(), ChangeSetState::Open, Vec::new())?;
        assert_eq!(
            refusal_proxy.sign_commit(&peer(), &request(raw.as_bytes())?),
            Err(SshSigningError::ExistingSignature),
            "{extra}"
        );
        let events = refusal_hook.events()?;
        assert_eq!(events.len(), 1, "{extra}");
        assert_eq!(events[0].action, GitAuditAction::SshSigningRefuse);
        assert_eq!(
            events[0].metadata.reason_code,
            Some(GitAuditReasonCode::CommitAlreadySigned)
        );
        events[0].validate()?;
        let gateway_for_row = RecordingHook::default();
        assert!(matches!(
            validate_commit_object(&policy_on, OID, raw.as_bytes(), &gateway_for_row),
            Err(GitError::SignatureInvalid(_))
        ));
        let row_events = gateway_for_row.events()?;
        assert_eq!(row_events.len(), 1, "{extra}");
        assert_eq!(
            row_events[0].metadata.reason_code,
            Some(GitAuditReasonCode::SignatureInvalid)
        );
        row_events[0].validate()?;
    }
    let folded_valid = signed_text;
    let folded_proxy = signing_proxy(
        Arc::new(RecordingHook::default()),
        ChangeSetState::Open,
        Vec::new(),
    )?;
    assert_eq!(
        folded_proxy.sign_commit(&peer(), &request(folded_valid.as_bytes())?),
        Err(SshSigningError::ExistingSignature)
    );
    validate_commit_object(&policy_on, OID, folded_valid.as_bytes(), &gateway_hook)?;
    validate_commit_object(&policy_off, OID, folded_valid.as_bytes(), &gateway_hook)?;

    // Continuation and unknown headers survive the shared parser and signing payload.
    let with_unknown = format!(
        "tree {TREE_OID}\nx-custom value\n continuation\nencoding UTF-8\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nunknown body\n"
    );
    let unknown_signed = proxy.sign_commit(&peer(), &request(with_unknown.as_bytes())?)?;
    let unknown_signed_text = embed_signature(&with_unknown, &unknown_signed.armor);
    validate_commit_object(
        &policy_on,
        OID,
        unknown_signed_text.as_bytes(),
        &gateway_hook,
    )?;
    validate_commit_object(&policy_off, OID, with_unknown.as_bytes(), &gateway_hook)?;

    // Malformed classes reject consistently with no signature_refuse event on parse/identity failures.
    let malformed_rows = vec![
        b"tree corrupted\n\nbody".to_vec(),
        format!(
            "tree {TREE_OID}\nauthor malformed\ncommitter {TRUSTED_LINE}\n\nbody\n"
        )
        .into_bytes(),
        format!(
            "tree {TREE_OID}\nauthor {TRUSTED} nope +0000\ncommitter {TRUSTED_LINE}\n\nbody\n"
        )
        .into_bytes(),
        format!(
            "tree {TREE_OID}\nauthor {TRUSTED} 1700000000 0000\ncommitter {TRUSTED_LINE}\n\nbody\n"
        )
        .into_bytes(),
        format!(
            "tree {}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nsha256\n",
            "a".repeat(64)
        )
        .into_bytes(),
        format!(
            "tree {ZERO_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nzero tree\n"
        )
        .into_bytes(),
        format!(
            "tree {TREE_OID}\nparent {ZERO_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nzero parent\n"
        )
        .into_bytes(),
        format!(
            "tree {TREE_OID}\nauthor {TRUSTED_LINE}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nduplicate\n"
        )
        .into_bytes(),
        b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmessage\n".to_vec(),
        {
            let mut raw = format!("tree {TREE_OID}\n{TRUSTED_LINE}\n").into_bytes();
            raw.extend_from_slice(&[0xff, 0xfe]);
            raw
        },
        b"tree \xff\nbody".to_vec(),
    ];
    for raw in malformed_rows {
        let parse = parse_git_commit(&raw);
        assert!(parse.is_err(), "{:?}", String::from_utf8_lossy(&raw));
        let hook = Arc::new(RecordingHook::default());
        let row_proxy = signing_proxy(hook.clone(), ChangeSetState::Open, Vec::new())?;
        assert!(row_proxy.sign_commit(&peer(), &request(&raw)?).is_err());
        let events = hook.events()?;
        assert!(
            events
                .iter()
                .all(|event| event.action == GitAuditAction::SshSigningRefuse)
        );
        for event in events {
            event.validate()?;
        }
        let gateway_row_hook = RecordingHook::default();
        assert!(validate_commit_object(&policy_on, OID, &raw, &gateway_row_hook).is_err());
        assert!(gateway_row_hook.events()?.is_empty());
    }

    // Forged identity and policy mismatches refuse before signing/acceptance.
    let forged_author = format!(
        "tree {TREE_OID}\nauthor Eve <eve@evil.invalid> 1700000000 +0000\ncommitter {TRUSTED_LINE}\n\nforged\n"
    );
    let forged_hook = Arc::new(RecordingHook::default());
    let forged_proxy = signing_proxy(forged_hook.clone(), ChangeSetState::Open, Vec::new())?;
    assert_eq!(
        forged_proxy.sign_commit(&peer(), &request(forged_author.as_bytes())?),
        Err(SshSigningError::IdentityMismatch("author"))
    );
    let forged_events = forged_hook.events()?;
    assert_eq!(forged_events.len(), 1);
    assert_eq!(
        forged_events[0].metadata.reason_code,
        Some(GitAuditReasonCode::IdentityMismatch)
    );
    forged_events[0].validate()?;
    let forged_signed = signed_raw(&forged_author, ACTIVE_SEED)?;
    let forged_gateway_hook = RecordingHook::default();
    assert_eq!(
        validate_commit_object(
            &policy_on,
            OID,
            forged_signed.as_bytes(),
            &forged_gateway_hook
        ),
        Err(GitError::CommitIdentityRejected(
            "author mismatch".to_string()
        ))
    );
    assert!(forged_gateway_hook.events()?.is_empty());
    assert_eq!(
        validate_commit_object(
            &policy_off,
            OID,
            forged_author.as_bytes(),
            &forged_gateway_hook
        ),
        Err(GitError::CommitIdentityRejected(
            "author mismatch".to_string()
        ))
    );

    // Wrong parent, reference, stale fence and closed ChangeSet on both paths.
    let parent_proxy = signing_proxy(
        Arc::new(RecordingHook::default()),
        ChangeSetState::Open,
        vec![PARENT_OID_ONE.to_string()],
    )?;
    assert_eq!(
        parent_proxy.sign_commit(&peer(), &request(unsigned.as_bytes())?),
        Err(SshSigningError::ParentMismatch)
    );
    let zero_parent_policy = SigningPolicy {
        expected_parents: vec![ZERO_OID.to_string()],
        ..binding(ChangeSetState::Open, Vec::new())?.policy
    };
    let zero_parent_binding = SigningBinding {
        policy: zero_parent_policy,
        ..binding(ChangeSetState::Open, Vec::new())?
    };
    assert_eq!(
        SshSigningProxy::new(
            zero_parent_binding,
            BotSigningKey::from_seed("bot@xfeat", ACTIVE_SEED)?,
        )
        .err(),
        Some(SshSigningError::InvalidPolicy(
            "invalid expected parent OID"
        ))
    );
    let wrong_ref = SigningRequest {
        target_reference: "refs/heads/main".to_string(),
        raw_commit: unsigned.as_bytes().to_vec(),
    };
    assert_eq!(
        proxy.sign_commit(&peer(), &wrong_ref),
        Err(SshSigningError::TargetReferenceMismatch)
    );
    let stale_peer = TransportPeer {
        identity: PeerIdentity::VsockGuestCid(42),
        fencing_token: "6".to_string(),
    };
    assert_eq!(
        proxy.sign_commit(&stale_peer, &request(unsigned.as_bytes())?),
        Err(SshSigningError::BindingMismatch("fencing token"))
    );
    let closed_proxy = signing_proxy(
        Arc::new(RecordingHook::default()),
        ChangeSetState::Closed,
        Vec::new(),
    )?;
    assert_eq!(
        closed_proxy.sign_commit(&peer(), &request(unsigned.as_bytes())?),
        Err(SshSigningError::ChangeSetNotOpen)
    );
    assert_eq!(
        policy_on.allows_peer(&stale_peer),
        Err(GitError::BindingMismatch("fencing token"))
    );
    let temp = tempfile::tempdir()?;
    let wrong_ref_update = RefUpdate {
        old_oid: ZERO_OID.to_string(),
        new_oid: PARENT_OID_ONE.to_string(),
        refname: "refs/heads/main".to_string(),
    };
    assert_eq!(
        validate_push_update(temp.path(), &policy_on, &wrong_ref_update, &[]),
        Err(GitError::RefMappingMismatch {
            expected: expected_refname()?,
            actual: "refs/heads/main".to_string(),
        })
    );
    let mut closed_gateway = policy_on.clone();
    closed_gateway.change_set_state = ChangeSetState::Closed;
    assert_eq!(
        validate_push_update(temp.path(), &closed_gateway, &wrong_ref_update, &[]),
        Err(GitError::ProtectedRef(
            "ChangeSet is not open for publication".to_string()
        ))
    );
    let repository = temp.path().join("repository");
    fs::create_dir_all(&repository)?;
    run_git(&repository, &["init", "-q"], None)?;
    let base_raw = trusted_commit(None, "base\n");
    let base_oid = run_git(
        &repository,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        Some(base_raw.as_bytes()),
    )?;
    let orphan_raw = trusted_commit(None, "orphan\n");
    let orphan_oid = run_git(
        &repository,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        Some(orphan_raw.as_bytes()),
    )?;
    run_git(
        &repository,
        &["update-ref", "refs/heads/base", &base_oid],
        None,
    )?;
    let mut parent_gateway = policy_on.clone();
    parent_gateway.base_oid = base_oid;
    let orphan_update = RefUpdate {
        old_oid: ZERO_OID.to_string(),
        new_oid: orphan_oid,
        refname: expected_refname()?,
    };
    assert!(matches!(
        validate_push_update(&repository, &parent_gateway, &orphan_update, &[]),
        Err(GitError::NonFastForward(_))
    ));

    // Rotated key classification: active, verify_only, expired, retired, revoked, unknown.
    let signed_verify_only = signed_raw(&unsigned, VERIFY_ONLY_SEED)?;
    validate_commit_object(
        &policy_on,
        OID,
        signed_verify_only.as_bytes(),
        &gateway_hook,
    )?;
    let expired_signed = signed_raw(&unsigned, EXPIRED_SEED)?;
    let retired_signed = signed_raw(&unsigned, RETIRED_SEED)?;
    let revoked_signed = signed_raw(&unsigned, REVOKED_SEED)?;
    let unknown_signed = signed_raw(&unsigned, UNKNOWN_SEED)?;
    for (raw, reason, expected_key_status) in [
        (
            expired_signed.as_str(),
            GitAuditReasonCode::KeyExpired,
            Some(GitAuditKeyStatus::VerifyOnly),
        ),
        (
            retired_signed.as_str(),
            GitAuditReasonCode::KeyRetired,
            Some(GitAuditKeyStatus::Retired),
        ),
        (
            revoked_signed.as_str(),
            GitAuditReasonCode::KeyRevoked,
            Some(GitAuditKeyStatus::Revoked),
        ),
        (
            unknown_signed.as_str(),
            GitAuditReasonCode::KeyUnknown,
            None,
        ),
    ] {
        let row_hook = RecordingHook::default();
        assert_eq!(
            validate_commit_object(&policy_on, OID, raw.as_bytes(), &row_hook),
            Err(GitError::SignatureInvalid(OID.to_string()))
        );
        let events = row_hook.events()?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].metadata.reason_code, Some(reason));
        assert_eq!(events[0].metadata.key_status, expected_key_status);
        events[0].validate()?;
    }
    let parsed_missing = parse_git_commit(unsigned.as_bytes())?;
    assert_eq!(
        verify_git_commit_signature(&parsed_missing, &set),
        Err(GitCommitSignatureError::MissingSignature)
    );
    let _ = SIGN_RESPONSE_MAGIC;
    let _ = encode_signing_request(&request(unsigned.as_bytes())?);
    Ok(())
}

#[test]
fn deterministic_fuzz_corpus_matches_signing_and_gateway_parser_decision() -> TestResult {
    let time = verification_time()?;
    let (set, rejected) = allowed_set(time)?;
    let policy_on = gateway_config(true, set.clone(), rejected.clone(), time)?;
    let policy_off = gateway_config(false, set.clone(), rejected, time)?;
    assert!(expected_refname()?.contains(TASK_ID));
    let hook = Arc::new(RecordingHook::default());
    let proxy = signing_proxy(hook, ChangeSetState::Open, Vec::new())?;
    let trusted = "XFeat Bot <bot@xfeat.invalid>";
    let base = trusted_commit(None, "base body\n");
    let signed_base = {
        let signed = proxy.sign_commit(&peer(), &request(base.as_bytes())?)?;
        embed_signature(&base, &signed.armor)
    };
    let mut corpus: Vec<(String, Vec<u8>)> = vec![
        ("empty".to_string(), Vec::new()),
        ("gpgsig-value-fake".to_string(), format!("tree {TREE_OID}\ngpgsig value\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n").into_bytes()),
        ("non-utf8-body".to_string(), {
            let mut raw = format!("tree {TREE_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\n").into_bytes();
            raw.push(0xff);
            raw
        }),
        ("duplicate-author".to_string(), format!("tree {TREE_OID}\nauthor {TRUSTED_LINE}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n").into_bytes()),
        ("tag".to_string(), b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmsg\n".to_vec()),
        ("sha256-tree".to_string(), format!("tree {}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n", "a".repeat(64)).into_bytes()),
        ("zero-tree".to_string(), format!("tree {ZERO_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n").into_bytes()),
        ("zero-parent".to_string(), format!("tree {TREE_OID}\nparent {ZERO_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n").into_bytes()),
        ("continuation-mergetag".to_string(), format!("tree {TREE_OID}\nx-custom value\n continuation\nmergetag object {PARENT_OID_ONE}\n type commit\n tag v1\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n").into_bytes()),
        ("signed-valid".to_string(), signed_base.into_bytes()),
    ];
    let mut state = 0x0190_a000_u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for index in 0..96_u64 {
        let value = next();
        let label = format!("mutation-{index}");
        let raw = match value % 8 {
            0 => format!(
                "tree {TREE_OID}\nx-custom-{value} value\n continuation-{}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody {value}\n",
                value % 97
            ),
            1 => trusted_commit(None, &format!("body-{value}-ü\n\nline\n")),
            2 => format!(
                "tree {TREE_OID}\nencoding {}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n",
                if value % 2 == 0 {
                    "UTF-8"
                } else {
                    "ISO-8859-1"
                }
            ),
            3 => format!(
                "tree {TREE_OID}\nmergetag object {PARENT_OID_ONE}\n type commit\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n"
            ),
            4 => format!(
                "tree {TREE_OID}\ngpgsig value-{value}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody\n"
            ),
            5 => format!(
                "tree {TREE_OID}\nauthor {trusted} 1700000{value} +0000\ncommitter {TRUSTED_LINE}\n\nbody\n"
            ),
            6 => format!(
                "tree {TREE_OID}\nparent {PARENT_OID_ONE}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\n\nbody-{value}\n"
            ),
            _ => format!(
                "tree {TREE_OID}\nauthor {TRUSTED_LINE}\ncommitter {TRUSTED_LINE}\nauthor corrupted\n\nbody-{value}\n"
            ),
        };
        corpus.push((label, raw.into_bytes()));
    }
    let mut sign_counter = 0_usize;
    let mut signature_counter = 0_usize;
    let mut malformed_counter = 0_usize;
    for (label, raw) in corpus {
        let parse_first = parse_git_commit(&raw);
        let parse_second = parse_git_commit(&raw);
        assert_eq!(parse_first, parse_second, "{label}");
        let signing_first = parse_commit_for_signing(&raw);
        let signing_second = parse_commit_for_signing(&raw);
        assert_eq!(signing_first, signing_second, "{label}");
        let gateway_first = parse_gateway_commit(&raw);
        let gateway_second = parse_gateway_commit(&raw);
        assert_eq!(gateway_first, gateway_second, "{label}");
        match parse_first {
            Ok(commit) => {
                if commit.has_existing_signature() {
                    signature_counter += 1;
                    assert_eq!(
                        signing_first,
                        Err(SshSigningError::ExistingSignature),
                        "{label}"
                    );
                    if commit.signatures.len() == 1
                        && commit.signatures[0].is_primary_gpgsig()
                        && commit
                            .primary_gpgsig_armor()
                            .is_some_and(|armor| armor.contains("-----BEGIN SSH SIGNATURE-----"))
                    {
                        assert!(gateway_first.is_ok(), "{label}");
                        let signed_raw = String::from_utf8_lossy(&raw).into_owned();
                        let row_hook = RecordingHook::default();
                        validate_commit_object(&policy_on, OID, signed_raw.as_bytes(), &row_hook)?;
                        assert!(row_hook.events()?.is_empty(), "{label}");
                    } else {
                        assert!(gateway_first.is_err(), "{label}");
                    }
                    let hook = Arc::new(RecordingHook::default());
                    let refusal_proxy = signing_proxy(hook, ChangeSetState::Open, Vec::new())?;
                    assert_eq!(
                        refusal_proxy.sign_commit(&peer(), &request(&raw)?),
                        Err(SshSigningError::ExistingSignature),
                        "{label}"
                    );
                } else {
                    sign_counter += 1;
                    assert!(signing_first.is_ok(), "{label}");
                    assert!(gateway_first.is_ok(), "{label}");
                    validate_commit_object(&policy_off, OID, &raw, &RecordingHook::default())?;
                    assert_eq!(
                        validate_commit_object(&policy_on, OID, &raw, &RecordingHook::default()),
                        Err(GitError::SignatureRequired(OID.to_string())),
                        "{label}"
                    );
                    let row_proxy = signing_proxy(
                        Arc::new(RecordingHook::default()),
                        ChangeSetState::Open,
                        commit.parents.clone(),
                    )?;
                    let signed = row_proxy.sign_commit(&peer(), &request(&raw)?)?;
                    let unsigned_text = String::from_utf8(raw.clone())?;
                    let signed_text = embed_signature(&unsigned_text, &signed.armor);
                    validate_commit_object(
                        &policy_on,
                        OID,
                        signed_text.as_bytes(),
                        &RecordingHook::default(),
                    )?;
                    validate_commit_object(
                        &policy_off,
                        OID,
                        signed_text.as_bytes(),
                        &RecordingHook::default(),
                    )?;
                    let signed_commit = parse_git_commit(signed_text.as_bytes())?;
                    let verified = verify_git_commit_signature(&signed_commit, &set)?;
                    assert_eq!(verified.key_id.to_string(), KEY_ID_ONE, "{label}");
                }
            }
            Err(_) => {
                malformed_counter += 1;
                assert!(signing_first.is_err(), "{label}");
                assert!(gateway_first.is_err(), "{label}");
                let row_hook = RecordingHook::default();
                assert!(
                    validate_commit_object(&policy_on, OID, &raw, &row_hook).is_err(),
                    "{label}"
                );
                assert!(row_hook.events()?.is_empty(), "{label}");
            }
        }
    }
    assert!(sign_counter > 0);
    assert!(signature_counter > 0);
    assert!(malformed_counter > 0);
    for last in [255_u8, 254, 128] {
        let mut raw = trusted_commit(None, "body").into_bytes();
        raw.push(last);
        assert!(parse_git_commit(&raw).is_err());
        assert!(parse_commit_for_signing(&raw).is_err());
        assert!(parse_gateway_commit(&raw).is_err());
    }
    Ok(())
}

#[test]
fn differential_cross_path_canary_redaction_holds() -> TestResult {
    let canary_name = "CANARY_NAME_7f3a";
    let canary_email = "canary@xfeat.invalid";
    let canary_body = "CANARY_BODY_91c2";
    let canary_armor = "CANARY_ARMOR_55";
    let canary_tree = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let raw = format!(
        "tree {canary_tree}\nauthor {canary_name} <{canary_email}> 1700000000 +0000\ncommitter {canary_name} <{canary_email}> 1700000000 +0000\ngpgsig {canary_armor}\n\n{canary_body}"
    )
    .into_bytes();
    let signing_error = parse_commit_for_signing(&raw)
        .err()
        .ok_or_else(|| test_error("canary commit unexpectedly parsed"))?;
    let gateway_error = parse_gateway_commit(&raw)
        .err()
        .ok_or_else(|| test_error("canary commit unexpectedly parsed by gateway"))?;
    let request_item = request(&raw)?;
    let request_debug = format!("{request_item:?}");
    let config = gateway_config(
        true,
        allowed_set(verification_time()?)?.0,
        allowed_set(verification_time()?)?.1,
        verification_time()?,
    )?;
    let config_debug = format!("{config:?}");
    let hook = Arc::new(RecordingHook::default());
    let proxy = signing_proxy(hook.clone(), ChangeSetState::Open, Vec::new())?;
    let refusal = proxy
        .sign_commit(&peer(), &request(&raw)?)
        .err()
        .ok_or_else(|| test_error("canary commit was signed"))?;
    let events = hook.events()?;
    let rendered = format!(
        "{signing_error:?} {signing_error} {gateway_error:?} {gateway_error} {request_debug} {config_debug} {refusal:?} {refusal} {:?}",
        events
    );
    for canary in [
        canary_name,
        canary_email,
        canary_body,
        canary_armor,
        canary_tree,
    ] {
        assert!(!rendered.contains(canary), "{rendered}");
    }
    for event in events {
        event.validate()?;
    }
    Ok(())
}
