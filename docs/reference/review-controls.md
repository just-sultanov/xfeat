# 8. Mandatory Corrective Criteria of Revision 7 (Traceable Review Items)

This section supplements the DoD of existing tasks and takes precedence where it conflicts with earlier wording. It does not add calendar deadlines and does not change the implementation order by dependencies.

| Control ID | Area | Primary task | Mandatory closure evidence |
|---|---|---|---|
| `R7-SEC-01` | Signed tenant context / RLS | `XF-16`, `XF-20`, `XF-30` | Substitution of a custom GUC without a valid HMAC signature does not cross the tenant boundary; the signature is bound to org/user/principal/backend PID/txid/nonce; key rotation; SECURITY DEFINER review. |
| `R7-DOM-01` | Exactly-once wording and fencing | `XF-22`, `XF-23`, `XF-30` | A chaos test proves at-least-once compute semantics, a single active fencing epoch, and rejection of stale side effects for all supported gateways. |
| `R7-XTDB-01` | Transaction correlation / projector | `XF-4`, `XF-18`, `XF-30` | No assumption of gapless `_id`; late lower IDs are excluded; the system_time join is proven or replaced by a correlation ID; observed/applied/blocked watermarks. |
| `R7-XTDB-02` | Async DETACH and tenant DB data cleanup | `XF-2`, `XF-9`, `XF-43` | `db-being-detached` is handled; teardown is confirmed; the per-org XTDB object-store prefix/key is isolated and cleaned without affecting a neighboring tenant; otherwise shared mode is no-go for the purge SLA. |
| `R7-GDPR-01` | Erasure Ledger and organization purge | `XF-9`, `XF-34`, `XF-43`, `XF-52`, `XF-60` | The PG purge gate requires terminal completed state + both WORM receipts + S3/XTDB data destruction + confirmed detach + confirmed worker cache inventory (`not_provisioned`) or DEK destruction (`destroyed`); the restore drill re-applies the ledger before opening traffic. |
| `R7-GDPR-02` | Erasure state mutation boundary | `XF-43`, `XF-16`, `XF-20` | `xfeat_app`/`xfeat_projector` have only SELECT on `erasure_requests`; public-schema functions are revoked from PUBLIC, and `mark_organization_purging()`/`purge_organization()` are granted only to the target roles; the request and transitions are available through signed-principal SECURITY DEFINER functions with an allowlist state machine and an idempotent WORM receipt digest. |
| `R7-DR-01` | Profile-specific RPO | `XF-9`, `XF-54`, `XF-60` | Team and single-node are tested separately; in the absence of external continuous backup, the actual recovery point is displayed and 5 min RPO is not promised. |
| `R7-API-01` | API contract completeness | `XF-15`, `XF-20`, `XF-21`, `XF-22` | OpenAPI 3.1 + Protobuf + CBOR + MCP schemas validated; generated route inventory; errors, pagination, authz, idempotency, rate and size caps covered. |
| `R7-PRIV-01` | Pseudonymous audit data and data-subject request channel | `XF-43`, `XF-61` | The Data Map and retention/legal matrix include opaque IDs, HMAC IP and WORM records; there is no blanket claim that pseudonymized IDs are not personal data; Q10 settles the subject-initiated request channel and is acceptance-tested before the v1.0 freeze. |
| `R7-PRIV-02` | Worker cache / telemetry / external copy erasure | `XF-43`, `XF-52`, `XF-57`, `XF-60`, `XF-61` | Operator cache is per-org encrypted and cryptographically erasable; `personal_local` has no persistent corporate cache by default; logs/OTel/crash bundles have explicit retention and deletion; remote Git/CI and user-held plaintext copies are not falsely reported as erased. |
| `R7-A2UI-01` | A2UI production protocol pin | `XF-39`, `XF-49` | Production v0.9.1 is supported; v1.0 RC is isolated behind an adapter and is not release-blocking until GA and acceptance. |
| `R7-CLAUDE-01` | Claude Code user login | `XF-6`, `XF-36`, `XF-61` | Official terms are checked at freeze; no token interception/storage/proxy; official unmodified binary; proper commercial agreement/legal sign-off for hosted/preinstalled usage. |
| `R7-BRAND-01` | XFeat name / domain / package namespace | `XF-1`, `XF-59` | Target-jurisdiction trademark clearance, domain control, and crates.io namespace ownership are confirmed; rename before public launch if clearance fails. |
| `R7-LEASE-01` | Leader and worker lease constants | `XF-18`, `XF-23`, `XF-30` | Names/constants are distinct: leader lease 15s, run lease 25s, claim TTL 15s; no extra post-promotion grace or lease extension; database time and epoch fencing are covered. |
| `R7-RUNTIME-01` | Unknown sandbox runtime | `XF-16`, `XF-24`, `XF-30` | An unknown runtime/tier returns an explicit error; there is no NULL-based silent selector drop; all enum mappings are table-tested. |

## 8.1. Automated Graph Checks

- All task IDs in `Dependencies` must exist; the dependency graph must be acyclic; each `GB*` must depend on all tasks listed as required input of the corresponding block.
- Every row of the traceability matrix must reference an existing task; APIs, background processes, tables, and security controls must have at least one owner task and DoD.
- Changing a deadline/version/DDL/RBAC/API/retention requires synchronized updates to both documents and a release note.

## 8.2. Static Review Limitation

The decomposition does not claim that XTDB/SeaweedFS/GPUI/Kata/gVisor/Windows/macOS guarantees are already proven. Vendor-specific semantics are closed by real integration tests on the exact image/binary digest; spike results must be stored next to the ADR with a link to the commit, the bench configuration, stdout/stderr, and a reproducible `mise` command.

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
