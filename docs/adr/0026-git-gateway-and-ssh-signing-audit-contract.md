# ADR-0026: Git gateway and SSH signing audit contract

- Status: Accepted
- Date: 2027-01-02
- Deciders: XFeat architecture (XF-192 trusted-policy review)

## Context

XF-192 requires stable audit action names and secret-free metadata for Git gateway accept/reject/lease refusal, signature refusal, SSH signing sign/refuse, bot-key generate/rotate/retire/revoke and LFS block, with an emission hook seam for #199-#205; persistent storage and sinks belong to #30 and #57. `audit_events` metadata is strictly typed, and pseudonymous identifiers, commit OIDs and HMAC values remain potentially personal data (`docs/architecture/privacy-and-erasure.md:13,44`; `docs/reference/review-r7.md:22`). The contract must also keep naming lint exclusions (`docs/glossary.md` and `docs/adr/**` are excluded from `typos`), the OpenAPI project field boundary and the privacy boundary explicit.

Alternatives rejected: free-text action names or bare synonyms, free-form reason strings, separate deny variants for key precondition failures, best-effort `ssh_bot_key.revoke` emission (it would permit an unaudited privileged key-state mutation), asynchronous trait methods (the existing `EgressRequestHooks` seam in `crates/xfeat-secrets/src/hooks.rs:42-57` is synchronous and `xfeat-secrets` has no async runtime dependency), storing audit events directly from host proxies, and including actor, client IP, timestamps, commit content, identities, key blobs or credential URLs in event metadata.

## Decision

### 1. Shared module, types, trait and wire vocabulary

The shared module is `crates/xfeat-secrets/src/git_audit.rs`, re-exported from `xfeat-secrets/src/lib.rs`; `xfeat-git` consumes it through its existing `xfeat-secrets` dependency (`crates/xfeat-git/Cargo.toml:12-17`) with no new dependency edge. #193 owns implementing and unit-testing these types and the validator; #194 and #199-#205 wire call sites. All string tokens are exact lowercase snake_case ASCII.

```rust
// xfeat-secrets::git_audit (implemented by #193)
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
    /// Exact strings: "git_gateway.push_accept", "git_gateway.push_reject",
    /// "git_gateway.lease_refuse", "git_gateway.signature_refuse",
    /// "ssh_signing.sign", "ssh_signing.refuse", "ssh_bot_key.generate",
    /// "ssh_bot_key.rotate", "ssh_bot_key.retire", "ssh_bot_key.revoke",
    /// "git_lfs.block".
    pub const fn as_str(self) -> &'static str { /* ... */ }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditDecision { Allow, Deny }
impl GitAuditDecision {
    /// "allow" | "deny"
    pub const fn as_str(self) -> &'static str { /* ... */ }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditResourceType { Repository, Run, SshBotKey }
impl GitAuditResourceType {
    /// "repository" | "run" | "ssh_bot_key"
    pub const fn as_str(self) -> &'static str { /* ... */ }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditAlgorithm { Ed25519Sha512 } // as_str() = "ed25519-sha512"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditKeyStatus { Active, VerifyOnly, Retired, Revoked }
// as_str() = "active" | "verify_only" | "retired" | "revoked"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditDestinationClass {
    RepositoryOrigin,
    SameOriginLfs,
    ThirdPartyLfs,
    InternalEgressAllowlist,
    FixtureLocal,
    Prohibited,
}
// as_str() = "repository_origin" | "same_origin_lfs" | "third_party_lfs"
//           | "internal_egress_allowlist" | "fixture_local" | "prohibited"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAuditReasonCode {
    // Closed union of the exact per-action reason_code tokens in section 3;
    // exactly one variant per token, as_str() returns that token, parsing
    // accepts only those tokens and never a free-form string.
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitAuditMetadata {
    pub repository_id: Option<String>,        // canonical lowercase UUIDv7
    pub run_id: Option<String>,               // canonical lowercase UUIDv7
    pub attempt: Option<u32>,                 // >= 0 (zero-based run_queue.attempt)
    pub fencing_token: Option<i64>,           // >= 0
    pub change_set_id: Option<String>,        // canonical lowercase UUIDv7
    pub expected_refname: Option<String>,     // canonical refs/heads/agent/... (<= 256 bytes)
    pub submitted_refname: Option<String>,    // bounded legal Git refname (<= 256 bytes)
    pub reason_code: Option<GitAuditReasonCode>,
    pub key_id: Option<String>,               // canonical lowercase UUIDv7
    pub algorithm: Option<GitAuditAlgorithm>,
    pub key_status: Option<GitAuditKeyStatus>,
    pub verify_until: Option<String>,         // valid RFC 3339 UTC timestamp ending in Z
    pub commit_oid: Option<String>,           // 40 lowercase hex SHA-1 OID
    pub destination_class: Option<GitAuditDestinationClass>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuditEvent {
    pub organization_id: String,              // canonical lowercase UUIDv7
    pub action: GitAuditAction,
    pub decision: GitAuditDecision,
    pub resource_type: GitAuditResourceType,
    pub resource_id: String,                  // canonical lowercase UUIDv7
    pub metadata: GitAuditMetadata,
}

impl GitAuditEvent {
    /// Validates action/decision/resource_type/resource_id and the exact
    /// per-action required/optional metadata subset, closed reason_code set,
    /// algorithm/key_status/destination_class values, presence rules and all
    /// format/range limits of this ADR: canonical lowercase UUIDv7 IDs
    /// (organization_id, resource_id and metadata IDs), attempt >= 0,
    /// fencing_token >= 0, 40 lowercase hex commit_oid, valid RFC 3339 UTC
    /// verify_until ending in Z, canonical expected_refname and bounded legal
    /// Git refname submitted_refname (<= max_refname_bytes). Any violation
    /// returns Err(GitAuditError) with a secret-free `code`.
    pub fn validate(&self) -> Result<(), GitAuditError> { /* ... */ }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuditError {
    /// Stable machine-readable ASCII token; MUST NOT contain secrets, key
    /// material, commit bodies/messages, author/committer names or emails,
    /// credentials, headers or full URLs with userinfo/query.
    pub code: String,
}

/// Synchronous, secret-free emission seam shared by xfeat-git and
/// xfeat-secrets. `emit` returns Ok(()) only when the sink accepted the event.
pub trait GitAuditHook: Send + Sync {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError>;
}

/// Test/fixture default only (never a production default).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGitAuditHook;

impl GitAuditHook for NoopGitAuditHook {
    fn emit(&self, event: &GitAuditEvent) -> Result<(), GitAuditError> {
        let _ = event;
        Ok(())
    }
}
```

Fixed interface properties:

- The trait method is exactly synchronous `emit`, because `xfeat-secrets` has no async runtime dependency and the existing `EgressRequestHooks` seam is synchronous `Send + Sync`. The trait bound is `GitAuditHook: Send + Sync`; the return and error type is exactly `Result<(), GitAuditError>`.
- Adapters hold `Arc<dyn GitAuditHook>`. `NoopGitAuditHook` is permitted only in tests and explicit fixture mode, never as the production default. Production call sites must wire a real hook before any `allow` side effect, enforced by the fail-closed rule in section 5.
- `GitAuditEvent` has no human `actor_id`, no `client_ip_hmac` and no wall-clock timestamp field. Event persistence by #30 adds `actor_type = 'system'`, `actor_id = NULL`, ingest and transaction timing and, if applicable, its own `client_ip_hmac`. Host proxies never write `audit_events` directly.
- `GitAuditMetadata` serializes as a JSON object containing only present (`Some`) fields, with no `null` values; enums serialize through `as_str()`; `attempt` and `fencing_token` serialize as JSON numbers; UUID, OID and timestamp fields serialize as strings. No key outside the 14-field allowlist may be serialized.
- `GitAuditEvent::validate()` is the single shared validation seam; every call site calls `validate()` before `emit()`. Implementations must not add extra metadata fields outside the 14-field allowlist even if useful; enriching the contract requires a new ADR. Missing required metadata, an extra optional or unknown metadata field, an out-of-set `reason_code`, a wrong decision or resource type/ID, a wrong `algorithm`/`key_status`/`destination_class` value or a presence-rule violation all reject. Malformed canonical lowercase UUIDv7 IDs (`organization_id`, `resource_id`, `repository_id`, `run_id`, `change_set_id`, `key_id`), an out-of-range negative `attempt` (zero-based `attempt = 0` is accepted and `Option<u32>` cannot represent negative values), `fencing_token < 0`, a `commit_oid` that is not exactly 40 lowercase hexadecimal characters, a `verify_until` that is not a valid RFC 3339 UTC timestamp ending in uppercase `Z`, an invalid `expected_refname`, and any guest-controlled `submitted_refname` outside the bounded legal Git refname grammar or over its byte limit also reject.

There are exactly 14 metadata allowlist fields: `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `submitted_refname`, `reason_code`, `key_id`, `algorithm`, `key_status`, `verify_until`, `commit_oid`, `destination_class`.

Validation grammar and bounds (normative):

- UUIDv7 IDs are canonical lowercase 36-character hyphenated UUIDv7 values with version nibble `7` and RFC 9562 variant nibble `8`, `9`, `a` or `b`; this applies to `organization_id`, `resource_id` and present `repository_id`, `run_id`, `change_set_id` and `key_id`.
- `attempt` must be `>= 0` when present (zero-based, matching `run_queue.attempt`; `attempt = 0` is the first attempt); `fencing_token` must be `>= 0` when present; `commit_oid` must be exactly 40 lowercase hexadecimal characters (`[0-9a-f]{40}`).
- `verify_until` must be a valid RFC 3339 UTC timestamp ending in uppercase `Z` (no numeric offset and no lowercase `z`), with valid calendar and time fields and optional fractional seconds.
- `expected_refname` and `submitted_refname` must be full ASCII Git refnames (`refs/...`) of at most `max_refname_bytes = 256` bytes with every slash-separated component matching `[A-Za-z0-9._-]+`, no leading or trailing `/`, no `//`, no `..`, no `@{`, no component starting with `.` or ending with `.lock`, and no trailing `.`. `expected_refname` additionally must match the canonical shape `refs/heads/agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>` where `<task_id>` and `<run_id>` are canonical lowercase UUIDv7, `<current_attempt>` is a non-negative decimal integer (`>= 0`, matching the zero-based `run_queue.attempt`) and `<branch_repository_token>` is a single component matching `[A-Za-z0-9._-]+`. Control characters, spaces, `@`, `~`, `^`, `:`, `?`, `*`, `[`, `\` and any free-form text are outside the grammar and reject. Call sites include `submitted_refname` only when the parsed guest refname satisfies this grammar and byte limit; an invalid or oversized parsed refname rejects as `refname_rejected` with `submitted_refname` omitted, so the raw guest string is never persisted.

`algorithm` is the single closed string value `ed25519-sha512` (Ed25519 key plus SSHSIG SHA-512 hash), represented by `GitAuditAlgorithm::Ed25519Sha512`. There is no second hash field. Key-store records keep their separate algorithm tag `ed25519` and fixed SSHSIG hash `sha512` (ADR-0024); the audit mapping `ed25519` + `sha512` to audit `algorithm = "ed25519-sha512"` is explicit in ADR-0024, this ADR and `docs/glossary.md`. Future algorithms require a new ADR.

`destination_class` is closed to six values:

- `repository_origin`: the configured repository upstream origin.
- `same_origin_lfs`: an LFS `href` with the same scheme, host and port as the repository origin.
- `third_party_lfs`: an LFS `href` on any other host.
- `internal_egress_allowlist`: a destination admitted through an explicit `internal_egress_allowlist` entry.
- `fixture_local`: a local fixture or test path (fixture mode only; blocked in production mode).
- `prohibited`: a non-HTTPS or otherwise unclassifiable destination rejected before connection.

Prohibited metadata is never permitted: secrets, private or public key blobs, commit bodies or messages, author or committer names or emails, credentials, headers and full URLs with userinfo or query. Pseudonymous identifiers and metadata remain potentially personal data, and no `0 PII` claim is permitted.

### 2. Fixed decision, resource type and resource ID

| Action                         | `decision` | `resource_type` | `resource_id`       |
| ------------------------------ | ---------- | --------------- | ------------------- |
| `git_gateway.push_accept`      | `allow`    | `repository`    | `repository_id`     |
| `git_gateway.push_reject`      | `deny`     | `repository`    | `repository_id`     |
| `git_gateway.lease_refuse`     | `deny`     | `repository`    | `repository_id`     |
| `git_gateway.signature_refuse` | `deny`     | `repository`    | `repository_id`     |
| `ssh_signing.sign`             | `allow`    | `run`           | `run_id`            |
| `ssh_signing.refuse`           | `deny`     | `run`           | `run_id`            |
| `ssh_bot_key.generate`         | `allow`    | `ssh_bot_key`   | `key_id`            |
| `ssh_bot_key.rotate`           | `allow`    | `ssh_bot_key`   | new active `key_id` |
| `ssh_bot_key.retire`           | `allow`    | `ssh_bot_key`   | retired `key_id`    |
| `ssh_bot_key.revoke`           | `allow`    | `ssh_bot_key`   | revoked `key_id`    |
| `git_lfs.block`                | `deny`     | `repository`    | `repository_id`     |

Each action has exactly one fixed `decision`; no action may be emitted with the other decision. `ssh_bot_key.*` actions are `allow` (committed lifecycle transitions); refused key preconditions return errors and do not emit an `ssh_bot_key.*` deny event because the canonical action set has no key-deny variant.

### 3. Exact per-action metadata subsets and closed `reason_code` values

Rules: required keys must be present; optional keys are present if and only if their stated condition holds; any other key must be absent; `reason_code` is absent for actions with an empty closed set. Optional `key_status` pairs are `key_id` (present when a ring key is resolved), `key_status` (present if and only if `key_id` is present) and `verify_until` (present if and only if `key_id` is present and `key_status = verify_only`), with the single explicit exception of `ssh_bot_key.rotate`: `verify_until` is required there and carries the previous key's new deadline while `key_status = active`. No other action may carry `verify_until` when `key_status` is not `verify_only`.

| Action                         | Required metadata keys                                                                                                          | Optional metadata keys (presence rule)                                                                                                                                                                                                                                                                                                                       | Closed `reason_code` values                                                                                                                                                                                                   |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `git_gateway.push_accept`      | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `commit_oid`                        | none                                                                                                                                                                                                                                                                                                                                                         | empty (field absent)                                                                                                                                                                                                          |
| `git_gateway.push_reject`      | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `reason_code`                       | `submitted_refname` (present only when a refname update line was parsed and the refname satisfies the bounded legal Git refname grammar and `max_refname_bytes = 256`; omitted for protocol/pack-only rejections and for invalid or oversized guest refnames rejected as `refname_rejected`); `commit_oid` (present when one offending commit is identified) | `binding_mismatch`, `refname_rejected`, `non_fast_forward`, `multiple_references_rejected`, `push_options_rejected`, `protocol_violation`, `pack_rejected`, `identity_mismatch`, `commit_rejected`, `upstream_push_failed`    |
| `git_gateway.lease_refuse`     | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `reason_code`                       | none                                                                                                                                                                                                                                                                                                                                                         | `lease_expired`, `fencing_token_changed`, `attempt_changed`, `change_set_closed`, `repository_access_revoked`, `bot_key_revoked`, `policy_changed`, `snapshot_stale` (exactly the `RevalidationFailure` variants of ADR-0025) |
| `git_gateway.signature_refuse` | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `commit_oid`, `reason_code`         | `key_id`, `key_status`, `verify_until` (pair rules above)                                                                                                                                                                                                                                                                                                    | `signature_missing`, `signature_invalid`, `key_expired`, `key_retired`, `key_revoked`, `key_unknown`                                                                                                                          |
| `ssh_signing.sign`             | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `key_id`, `algorithm`, `key_status` | none; `key_status` must be `active`; `algorithm` must be `ed25519-sha512`                                                                                                                                                                                                                                                                                    | empty (field absent)                                                                                                                                                                                                          |
| `ssh_signing.refuse`           | `repository_id`, `run_id`, `attempt`, `fencing_token`, `change_set_id`, `expected_refname`, `reason_code`                       | `key_id`, `key_status`, `verify_until` (pair rules above)                                                                                                                                                                                                                                                                                                    | `binding_mismatch`, `policy_mismatch`, `identity_mismatch`, `commit_already_signed`, `malformed_commit`, `commit_too_large`, `key_unavailable`, `signing_failed`                                                              |
| `ssh_bot_key.generate`         | `key_id`, `algorithm`, `key_status`                                                                                             | none; `key_status` must be `active`                                                                                                                                                                                                                                                                                                                          | empty (field absent)                                                                                                                                                                                                          |
| `ssh_bot_key.rotate`           | `key_id`, `algorithm`, `key_status`, `verify_until`                                                                             | none; `key_id` is the new active key; `key_status` must be `active`; `verify_until` is the previous key's new deadline (explicit exception to the `verify_only` presence rule)                                                                                                                                                                               | empty (field absent)                                                                                                                                                                                                          |
| `ssh_bot_key.retire`           | `key_id`, `algorithm`, `key_status`                                                                                             | none; `key_status` must be `retired`                                                                                                                                                                                                                                                                                                                         | empty (field absent)                                                                                                                                                                                                          |
| `ssh_bot_key.revoke`           | `key_id`, `algorithm`, `key_status`                                                                                             | none; `key_status` must be `revoked`                                                                                                                                                                                                                                                                                                                         | empty (field absent)                                                                                                                                                                                                          |
| `git_lfs.block`                | `repository_id`, `run_id`, `attempt`, `fencing_token`, `destination_class`, `reason_code`                                       | none                                                                                                                                                                                                                                                                                                                                                         | `non_https_destination`, `ssrf_blocked`, `redirect_blocked`, `destination_not_allowed`, `credential_policy_violation`                                                                                                         |

Meaning constraints:

- `git_gateway.signature_refuse`: `commit_oid` is the offending commit; `signature_missing` occurs under `require_signed_commits = true`; `key_expired` is a `verify_only` key past `verify_until`; `key_retired`, `key_revoked` and `key_unknown` follow ADR-0024 key-ring status rules; `signature_invalid` covers malformed SSHSIG, namespace/hash/algorithm mismatch, verification failure or tampering, or unsupported signature encoding.
- `git_gateway.push_reject`: `binding_mismatch` covers peer, run or repository binding mismatches in the gateway transport; `identity_mismatch` covers commit author or committer not exactly equal to the server-derived pair; `commit_rejected` covers malformed or unsupported commit objects; `pack_rejected` covers `max_pack_mb`, `max_objects`, `max_unpacked_mb`, `max_object_mb`, `max_delta_depth`, `max_staging_mb` or strict-validation failures; `upstream_push_failed` is the post-`push_accept` publication failure.
- `git_gateway.lease_refuse` is used for initial and pre-publication lease, fence, attempt, change set, ACL, key, policy and snapshot refusals with exactly those eight codes.
- `ssh_signing.refuse`: `binding_mismatch` covers peer, fencing, run binding; `policy_mismatch` covers `expected_refname`, target reference, parents, change set not open, policy snapshot mismatch; `identity_mismatch` covers author or committer mismatch; `commit_already_signed` covers existing `gpgsig` with value, `gpgsig-*` or multiple signatures; `malformed_commit` covers parse, UTF-8, duplicate-header, OID, unsupported object format; `commit_too_large` covers size limits; `key_unavailable` covers no usable active key, revoked, retired or unknown; `signing_failed` covers post-allow crypto or signer failure.
- `git_lfs.block`: `destination_class` classifies the attempted destination; `non_https_destination` for non-HTTPS schemes; `ssrf_blocked` for non-global, metadata, DNS or rebinding rejection; `redirect_blocked` for 3xx; `destination_not_allowed` for repository-origin, `allowed_hosts` or allowlist mismatch; `credential_policy_violation` when a credential would reach an unauthorized host (third-party LFS `Authorization` stripping failures).

### 4. Wire values for `ssh_bot_key.rotate`

`ssh_bot_key.rotate` emits one event: `resource_type = ssh_bot_key`, `resource_id` is the new active `key_id`, `metadata.key_id` is the new active `key_id`, `metadata.key_status = active`, `metadata.algorithm = ed25519-sha512` and `metadata.verify_until` is the deadline assigned to the previous key as it transitions to `verify_only` (`now + 30 days` default, within the 7-90 day operator policy range). This is the single explicit exception to the `verify_until` presence rule (`key_status = verify_only`); no other action may carry `verify_until` with another status. No `previous_key_id` field is added (it is outside the fixed 14-field allowlist); the new key ID and the previous key's deadline are the recorded correlation values. #193 must include a positive `ssh_bot_key.rotate` validator case proving this exception.

### 5. Emission ordering and failure semantics

For every action: construct the event, call `event.validate()`, then call `hook.emit(&event)` synchronously.

**Fail-closed before side effect (all `decision = allow` actions):** `git_gateway.push_accept`, `ssh_signing.sign`, `ssh_bot_key.generate`, `ssh_bot_key.rotate`, `ssh_bot_key.retire`, `ssh_bot_key.revoke`.

- If `validate()` or `emit()` returns `Err`, the action must abort fail-closed with a secret-free error, and the side effect must not occur (no upstream publication, no signature returned to the guest, no key state transition persisted or returned). No partial or unaudited side effect is permitted. On emit failure for key actions, the key store state is unchanged.
- `git_gateway.push_accept` is emitted after all gateway validation and `PublicationRevalidator::revalidate` succeed and immediately before the authenticated upstream publication attempt. If `emit` fails, no upstream push is attempted. If the subsequent upstream push fails, the gateway emits `git_gateway.push_reject` with `reason_code = upstream_push_failed` (best-effort, decision `deny`), producing the deterministic documented two-event sequence `push_accept` (gateway admission) then `push_reject` (publication failure).
- `ssh_signing.sign` is emitted after binding, policy, identity, parse and key-resolution checks succeed and before the private-key signing operation. If `emit` fails, refusal is returned without signing. If key signing fails after `emit` succeeds, the proxy emits `ssh_signing.refuse` with `reason_code = signing_failed` (best-effort, decision `deny`).
- All four key actions including `ssh_bot_key.revoke` are fail-closed: the new key state is computed in memory, the audit event is emitted, and only on `Ok(())` is the transition persisted or returned; on `Err` the key store state is unchanged. `ssh_bot_key.revoke` must not be best-effort: an emergency revocation is a privileged key-state mutation and must not commit without an audit record, and `ssh_signing.sign` and `git_gateway.push_accept` are themselves fail-closed, so during an audit-sink outage no signing or push can succeed anyway. The accepted cost is availability coupling, and the operator must repair or configure the sink before key operations. A best-effort revocation alternative was rejected because it permits an unaudited key-lifecycle transition.

**Best-effort (all `decision = deny` actions):** `git_gateway.push_reject`, `git_gateway.lease_refuse`, `git_gateway.signature_refuse`, `ssh_signing.refuse`, `git_lfs.block`.

- `emit()` failure must not change the denial or refusal outcome and must not convert it into an allow; no rollback or retry loop is mandated; the failure is reported or logged without secrets, key material, commit content or full URLs, using the secret-free `GitAuditError.code`. These actions are already-denied events, so audit-sink availability never weakens the fail-closed decision.

### 6. Storage, privacy and ownership

- XF-27 defines only `GitAuditHook`, `GitAuditEvent`, `GitAuditError`, `NoopGitAuditHook` and the action and metadata vocabulary in `xfeat-secrets`. No audit storage, table, DDL, sink or direct database write is added by #192.
- Persistence into XTDB `audit_events` and WORM export is owned by #30 (server audit ingest; system actor `actor_type = 'system'`, `actor_id = NULL`); OTel/log sinks and CLI are owned by #57; retention, WORM/legal and erasure review is owned by #43. Host proxies emit events only; they never open database connections.
- Pseudonymous identifiers and audit metadata (repository, run and key IDs, `change_set_id`, attempt and fencing token, commit OIDs, `expected_refname` and `submitted_refname`, `key_id`, `algorithm`, `key_status`, `verify_until`, `reason_code`, `destination_class`) remain potentially personal data; no document may claim `0 PII`. `audit_events` is not subject to `ERASE` by default (`docs/architecture/privacy-and-erasure.md:13`).
- #192 updates only documentation and the reference schema comment; runtime enforcement, audit call-site wiring and contract tests belong to #193, #194 and #199-#205; audit persistence belongs to #30 and #57.
- Test obligations: #193 must add validator tests for every action's valid subsets and for every rejection above (malformed UUIDv7 IDs, negative `fencing_token`, non-40-lowercase-hex `commit_oid`, invalid `verify_until` including non-`Z`, non-canonical `expected_refname`, and `submitted_refname` with control characters, spaces, `@`, `..`, `@{`, `.lock`, non-`refs/` or over `max_refname_bytes = 256` bytes), an acceptance test for the real zero-based `run_queue.attempt = 0` metadata and its canonical attempt-0 `expected_refname` (`refs/heads/agent/<task_id>/<run_id>/0/<branch_repository_token>`), and a positive `ssh_bot_key.rotate` previous-key `verify_until` exception case; #194 and #202 fixtures must use the real zero-based `run_queue.attempt` (`attempt = 0` on first attempt); #194 and #195 must add negative fixtures asserting guest PII-, secret-like-, malformed- or oversized refnames are rejected or bounded and omitted before `emit`, so raw guest strings are never persisted in `submitted_refname`.

## Consequences

- A stable cross-child audit vocabulary and privacy-safe metadata allowlist exist for gateway, signing, key-store and LFS call sites.
- Negative: fail-closed emission requires a real sink in production, so #199-#205 must wire it before allowing any side effect; fail-closed `ssh_bot_key.revoke` couples revocation availability to audit-sink availability (the accepted trade-off documented above; reversing it requires a superseding ADR). Upstream publication failure produces the documented `push_accept` then `push_reject(upstream_push_failed)` pair because `push_accept` is emitted before publication.
- Neutral: no new schema, table or sink is introduced by #192; `NoopGitAuditHook` is tests and fixture only.
- #193 owns the shared `xfeat-secrets::git_audit` module, validator and unit/contract tests; #194 and #199-#205 wire call sites; #30 and #57 persist/sink events; #43 reviews retention, WORM and erasure.

## References

- ADR-0002 (XTDB isolation modes and WORM audit)
- ADR-0007 (PII data map, external Erasure Ledger, S3 crypto-shredding and GDPR `ERASE`)
- ADR-0012 (Secretless-First, host-side microVM topology and signing-only SSH)
- ADR-0019 (Cryptographic primitives and post-quantum migration path)
- ADR-0023 (Trusted Git signing policy, identity and reference contracts)
- ADR-0024 (SSH bot key lifecycle, host-side credential delivery and HSM boundary)
- ADR-0025 (Host Git gateway transport, pack limits, destination policy and materialization)
- `docs/architecture/privacy-and-erasure.md:13,44`; `docs/reference/review-r7.md:21-22,38`; `docs/reference/review-controls.md` (`R7-PRIV-01`, `R7-SEC-01`)
- `docs/reference/database/xtdb-schema.sql:386-435`; `docs/glossary.md`
- Issues: #30, #43, #57, #192, #193, #194, #199, #200, #201, #202, #203, #204, #205
