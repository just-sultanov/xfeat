# Orchestration, Node Registry, Sandboxes, and Execution

## 6.2. Node registration (`worker_nodes`), claim (`ClaimRun`), fencing, and `waiting_human` pause

1. **Node enrollment, compatibility matrix, and mTLS lifecycle on every RPC:** `organization_owner` / `organization_admin` (for `shared_organization` and `project_dedicated`), `project_admin` (for `project_dedicated` of their own project), or `organization_member` (for their own `personal_local`) generates a one-time token (≥ 256 bits CSPRNG, TTL 15 min) in `node_join_tokens` — a `SECURITY DEFINER` trigger automatically synchronizes it into `node_join_token_lookup`. On `EnrollNode` (protected by IP rate-limit and a single `UNAUTHENTICATED` error), the server resolves `organization_id` via `resolve_join_token_organization(token_sha256)` before any tenant-scoped query, then opens `TenantTx::begin` with an HMAC signature bound to backend PID/txid/principal/nonce; a raw `SET LOCAL app.organization_id` without a signature does not create a trusted context. For `personal_local` it checks the active `organization_memberships` (`role != 'organization_auditor'`) and `NOT is_erased` of the owner, **atomically consumes the token** (`UPDATE node_join_tokens SET consumed_at = now() WHERE token_sha256 = $1 AND consumed_at IS NULL AND expires_at > now()`, the trigger deletes the row from the lookup), computes `supported_isolation_tiers` on the server side using the hard matrix `runtime_isolation_tier(runtime)`, issues an mTLS certificate from the internal Control Plane CA (TTL 30 days, auto-rotation via gRPC `RenewNodeCert` 7 days before expiry; in Block 4 — integration with SPIFFE/SPIRE) with the binding `(organization_id, node_id, scope)` in the SAN/SPIFFE ID, and registers the node (`personal_local` without hardware attestation gets `attestation_status = 'unattested'`; operator nodes cannot be `unattested`). On **every** gRPC call the interceptor checks the certificate validity, `worker_nodes.status != 'revoked'`, and `cert_fingerprint = <peer_cert>`. `HeartbeatNode` is not allowed to change `scope`, `project_id`, `owner_user_id`, `attestation_status`, `supported_isolation_tiers`, `sandbox_runtimes`, `installed_agent_runtimes`, `max_concurrency`, or `labels`; `DELETE /v1/nodes/{node_id}` performs an immediate soft-revoke (`status = 'revoked'`).
   1.5. **Merging of the launch selector (`effective_node_selector`) and the `domain_events` invariant:**
   - When a run is created (`POST /v1/tasks/{task_id}/runs`), the server computes and stores in `runs.effective_node_selector` the resulting selector in strict narrowing order: `parent_organization → organization → project (SandboxPolicy + require_attested_sandbox) → agent.node_selector → task.node_selector`. For sets (`allowed_sandbox_runtimes`) the intersection is taken; for `required_isolation_tier` the stricter level (`microvm > userspace_kernel`); for `require_attested_sandbox` logical OR (`true` of the parent cannot be reset); for `required_labels` a union with prohibition of overwriting conflicting keys. If the intersection is empty or there is a contradiction, `422 Unprocessable Entity` is returned. `Projector` carries the fields from `runs.effective_node_selector` into `run_queue`.
   - **Projection and audit invariant:** every transition of `runs` in XTDB (`ClaimRun` Phase 2, all branches of `ClaimReconciler`/`LeaseReaper`, including token bump 1→2, `queued`, `cancelled`, `timed_out`/`dead_letter`, `ReportRunTransition`, `PauseRunForHuman`, `ApprovalService.decide`) **must** record the corresponding event in `domain_events` and append-only `audit_events` in the same XTDB transaction, so that `projection_runs` and the audit journal lose no transition (the hash chain and Ed25519 signature are built sequentially in `WormAuditExporter`).
   - **Verification of `fencing_token` and active lease on all Worker RPCs:** in addition to `ReportRunTransition` and `PauseRunForHuman`, the server must check on **every** active run-scoped worker RPC (`PrepareRunContext`, `RegisterWorkspaceBaseBundle`, `ExtendLease`, `ReserveBudget`, `ExtendBudgetReservation`, `FetchRunSecrets`, `GetArtifactUploadUrl`, `UploadArtifactChunk`, `StreamRunIO`) two independent conditions: (1) the presented `fencing_token` is strictly equal to the authoritative `runs.fencing_token` in XTDB (the sole authority; `run_leases.fencing_token` is not an independent source of rejection) and (2) an active `run_leases` row exists in PG with `lease_expires_at > now()` for this `run_id`/`node_id`. The exception is `CommitUsage`: it is authorized by the existing reservation record `(organization_id, run_id, attempt, request_id)` and the match of the passed `fencing_token` with the stored `usage_events.fencing_token` **without** requiring an active `run_leases` row, so that the branch `released → committed_late` correctly accounts for the real expenses of an LLM response that arrived after a pause or lease expiry.
2. **Two-phase Claim without takeover of expired `claiming` and with `ClaimReconciler` (inside `xfeat-server` over gRPC `ClaimRun`, Zero Direct DB Access by the node):**

   ```sql
   -- Phase 1 (PG): lock the node and reserve a slot (status = 'claiming', TTL 15 s).
   -- IMPORTANT: ClaimRun selects ONLY status = 'ready'; expired claiming and orphaned leased
   -- are handled exclusively by ClaimReconciler (as part of LeaseReaper) after checking XTDB!
   SELECT id, organization_id, scope, project_id, owner_user_id, attestation_status,
          supported_isolation_tiers, installed_agent_runtimes, sandbox_runtimes, labels, max_concurrency
   FROM worker_nodes
   WHERE id = $node_id AND status = 'online'
   FOR UPDATE;

   -- Count ALL unclosed run_leases rows of the node PLUS ALL its unclosed claiming reservations
   -- (without filtering claim_expires_at > now(), until ClaimReconciler removes them),
   -- so that an expired claiming cannot lead to exceeding max_concurrency
   WITH active_cnt AS (
       SELECT (
           (SELECT count(*)::int FROM run_leases
            WHERE organization_id = $organization_id AND node_id = $node_id)
           +
           (SELECT count(*)::int FROM run_queue
            WHERE organization_id = $organization_id
              AND claiming_node_id = $node_id
              AND status = 'claiming')
       ) AS cnt
   ),
   next_run AS (
       SELECT q.run_id, q.organization_id, q.fencing_token AS prev_fencing_token,
              (SELECT r FROM unnest(n.sandbox_runtimes) AS r
               WHERE isolation_tier_rank(runtime_isolation_tier(r)) >= isolation_tier_rank(q.required_isolation_tier)
                 AND runtime_isolation_tier(r) = ANY(n.supported_isolation_tiers)
                 AND (cardinality(q.allowed_sandbox_runtimes) = 0 OR r = ANY(q.allowed_sandbox_runtimes))
               ORDER BY isolation_tier_rank(runtime_isolation_tier(r)) DESC, r ASC
               LIMIT 1) AS selected_sandbox_runtime
       FROM run_queue q
       CROSS JOIN active_cnt a
       JOIN worker_nodes n ON n.id = $node_id AND n.organization_id = q.organization_id
       WHERE a.cnt < n.max_concurrency
         AND q.status = 'ready'
         AND q.visible_at <= now()
         AND q.required_scope = n.scope
         AND (n.scope <> 'project_dedicated' OR q.project_id = n.project_id)
         AND (
             n.scope <> 'personal_local'
             OR EXISTS (
                 SELECT 1 FROM organization_user_profiles p
                 JOIN organization_memberships m
                   ON m.organization_id = p.organization_id AND m.user_id = p.user_id
                 LEFT JOIN organization_membership_projects mp
                   ON mp.organization_id = p.organization_id AND mp.user_id = p.user_id AND mp.project_id = q.project_id
                 WHERE p.organization_id = n.organization_id
                   AND p.user_id = n.owner_user_id
                   AND p.organization_member_id = q.triggered_by_organization_member_id
                   AND NOT p.is_erased
                   AND (m.role IN ('organization_owner', 'organization_admin')
                        OR (m.role = 'organization_member' AND mp.project_role IN ('project_admin', 'project_member')))
             )
         )
         AND (NOT q.require_attested_sandbox OR n.attestation_status IN ('operator_managed', 'attested'))
         AND (q.target_node_id IS NULL OR q.target_node_id = n.id)
         AND q.agent_runtime_kind = ANY(n.installed_agent_runtimes)
         AND EXISTS (
             SELECT 1 FROM unnest(n.sandbox_runtimes) AS r
             WHERE isolation_tier_rank(runtime_isolation_tier(r)) >= isolation_tier_rank(q.required_isolation_tier)
               AND runtime_isolation_tier(r) = ANY(n.supported_isolation_tiers)
               AND (cardinality(q.allowed_sandbox_runtimes) = 0 OR r = ANY(q.allowed_sandbox_runtimes))
         )
         AND n.labels @> q.required_labels
       ORDER BY q.priority DESC, q.created_at ASC
       FOR UPDATE OF q SKIP LOCKED
       LIMIT 1
   )
   UPDATE run_queue q
   SET status = 'claiming',
       claiming_node_id = $node_id,
       claim_id = $claim_id, -- gen_random_uuid() on the server side
       claim_expires_at = now() + interval '15 seconds' -- deliberately longer than the worst-case XTDB RPC and fits within the return NFR
   FROM next_run nr
   WHERE q.run_id = nr.run_id
   RETURNING q.run_id, q.organization_id, nr.prev_fencing_token, (nr.prev_fencing_token + 1) AS next_fencing_token, nr.selected_sandbox_runtime, q.attempt;

   -- Phase 2 (XTDB — point of authority): commit the new fencing_token and selected_sandbox_runtime BEFORE handing the launch to the worker;
   -- domain_events(run.leased) and audit_events are mandatory in the same XTDB transaction.
   -- ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = $run_id AND fencing_token = $prev_fencing_token AND status = 'queued')
   -- UPDATE runs SET status = 'leased', assigned_node_id = $node_id, selected_sandbox_runtime = $selected_sandbox_runtime,
   --                 fencing_token = $next_fencing_token WHERE _id = $run_id;
   -- (returns $xtdb_tx_id). If ASSERT fails, the server immediately reads the actual status of runs from XTDB:
   -- if the run is already waiting_human/terminal — it immediately moves run_queue to paused_waiting_human/completed
   -- with clearing claiming_node_id/claim_id/claim_expires_at (freeing the node slot); otherwise it hands it to ClaimReconciler.

   -- Phase 3 (PG — in one transaction, only after a successful XTDB commit):
   -- The check AND claim_expires_at > now() is mandatory (excludes exceeding max_concurrency on a slow XTDB RPC);
   -- INSERT INTO run_leases is performed ONLY if UPDATE returned 1 row.
   WITH finalized AS (
       UPDATE run_queue
       SET status = 'leased',
           fencing_token = $next_fencing_token,
           queue_version_tx_id = GREATEST(queue_version_tx_id, $xtdb_tx_id),
           claiming_node_id = NULL,
           claim_id = NULL,
           claim_expires_at = NULL
       WHERE organization_id = $organization_id
         AND run_id = $run_id
         AND status = 'claiming'
         AND claim_id = $claim_id
         AND claim_expires_at > now()
       RETURNING run_id, organization_id, fencing_token
   )
   INSERT INTO run_leases (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, lease_expires_at, cancel_requested, heartbeat_at)
   SELECT f.run_id, f.organization_id, $node_id, $selected_sandbox_runtime, f.fencing_token, now() + interval '25 seconds', false, now()
   FROM finalized f
   ON CONFLICT (run_id) DO UPDATE
   SET node_id = EXCLUDED.node_id,
       selected_sandbox_runtime = EXCLUDED.selected_sandbox_runtime,
       fencing_token = EXCLUDED.fencing_token,
       lease_expires_at = EXCLUDED.lease_expires_at,
       cancel_requested = false,
       heartbeat_at = now()
   RETURNING run_id, organization_id, fencing_token;
   ```

   _(When membership is removed, a role is downgraded to `organization_auditor`, or a user is deleted from the organization, all of their `personal_local` nodes are automatically set to `status = 'revoked'`, unconsumed `node_join_tokens` are revoked, and on downgrade to `organization_auditor` their rows in `organization_membership_projects` are cleared; RBAC is also re-checked on `resume` and `GetArtifactUploadUrl`.)_
   2.5. **Explicit phase `PrepareRunContext(run_id, fencing_token)` (after obtaining the lease, before starting the agent):**
   - After `ClaimRun` the worker holds the lease (`ExtendLease`) and calls the idempotent gRPC **`PrepareRunContext(run_id, fencing_token)`** (not limited by the 15-second claim TTL):
     1. On entry it checks `runs.status = 'leased' AND runs.fencing_token = $fencing_token`. **Retry / `resume` branch:** if `runs.context_manifest_id IS NOT NULL`, the server returns the existing manifest (and when the node or `selected_sandbox_runtime` changes, appends the event `run_node_reassigned` to `context_manifest_events` under the same `ASSERT` on `fencing_token`), the current `run_queue.attempt`, and the computed branch names `agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>` for each `rw` repository (the immutable `workspace_repositories` stores per-repository metadata `repository_id`, `slug`, `mode`, `base_commit_sha`, `branch_repository_token`), and proceeds directly to step 6;
     2. For a first launch (`context_manifest_id IS NULL`) the server records `snapshot_system_time`, `snapshot_valid_time`, and `snapshot_tx_id` from **XTDB (`CURRENT_TIMESTAMP`)** and waits for the barrier `sync_watermarks.last_applied_tx_id >= snapshot_tx_id` (excludes loss of fresh knowledge due to `Projector` lag);
     3. In Block 2 (`XF-31`) it performs hybrid memory retrieval as of `snapshot_system_time` and `snapshot_valid_time` (with ACL checking in PG and XTDB; in `v0.1` / Block 1 this step returns an empty `memory_references`);
     4. It assembles the `prompt_bundle`, the agent configuration snapshot (`agent_config_snapshot_s3_key`), and the snapshot of the resulting `SandboxPolicy` (`effective_sandbox_policy_s3_key`), uploads them to S3, and registers them in PG `s3_blob_references(state = 'pending')`. _(In Block 2 `XF-34`, the compact `git bundle` of base commits `workspace_base_bundle_s3_key` is assembled and uploaded via `GetArtifactUploadUrl` by `xfeat-worker` itself after safe hydration from the node's local mirror cache, and it is passed to `RegisterWorkspaceBaseBundle` before the `leased → running` transition: the server checks `runs.status='leased'` and `fencing_token`, writes the append-only `context_manifest_events(event_kind='workspace_base_bundle_registered')` with the key/hash/size/`base_commit_sha`, registers `s3_blob_references(pending→pinned)`, and does not mutate `context_manifests`.)_
     5. In one XTDB transaction it checks **both** conditions: `ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = $run_id AND status = 'leased' AND fencing_token = $fencing_token AND context_manifest_id IS NULL)` and `ASSERT NOT EXISTS (SELECT 1 FROM context_manifests WHERE _id = $run_id)`, inserts the immutable `context_manifests` with `_id = $run_id`, updates `runs.context_manifest_id = $run_id`, `runs.snapshot_system_time`, `runs.snapshot_valid_time`, and `runs.snapshot_tx_id`, and writes `domain_events(context_manifest.created)` + `audit_events`;
        5b. **After the XTDB commit** (a two-phase transition without writing PG inside the XTDB transaction): the Control Plane in the fast path moves the corresponding PG rows `s3_blob_references` to `state = 'pinned'` with `pinned_until = now() + retention_days`; on a PG failure the same transition is idempotently completed by `Projector` from the `context_manifest.created` event;
     6. It returns to the worker the `manifest`, the current `attempt`, the computed branch names from `workspace_repositories`, and permission to launch strictly `selected_sandbox_runtime` with the `leased → running` transition.

3. **Strict Fencing, transition matrix, and the `run_transitions` journal:**
   - The sole authority for `fencing_token` is **XTDB**. The new `fencing_token` is committed in XTDB **before** the `ClaimRun` response is returned to the new node.
   - Every call to `ReportRunTransition` and `PauseRunForHuman` carries `expected_from_status` (according to the strict matrix: `leased → running | failed | cancelled`; `running → waiting_human | queued (only for PauseRunForHuman when approvals are already approved) | succeeded | failed | cancelled`) and a unique `transition_id` (UUIDv7). **Before the `ASSERT`** the server checks the journal by the key **`run_transitions._id = run_id || ':' || transition_id`** in XTDB: if a transition with this `transition_id` is already recorded (even if a subsequent transition `T2` happened after it!), the stored success is returned. Otherwise an atomic write in XTDB is performed:

     ```sql
     ASSERT EXISTS (
       SELECT 1 FROM runs
       WHERE _id = $run_id
         AND status = $expected_from_status
         AND fencing_token = $worker_fencing_token
     )
     -- in the same transaction: INSERT INTO run_transitions RECORDS { _id: run_id || ':' || transition_id, ... }
     -- on transition to waiting_human, queued (lost-wakeup), succeeded, failed, cancelled or timed_out:
     -- fencing_token = fencing_token + 1 (instantly invalidates the old worker's token)
     ```

     The `<=` condition is prohibited. Because `fencing_token` is incremented on **any** lease release (including `waiting_human` pause, cancellation, and lease expiry), a zombie worker after a pause or takeover is guaranteed to be rejected by the `ASSERT`. After the XTDB commit the server updates `run_queue` (with `queue_version_tx_id = GREATEST(..., $xtdb_tx_id)`); it deletes the `run_leases` row only for lease-releasing transitions (`waiting_human`, `queued` lost-wakeup/retry, `succeeded`, `failed`, `cancelled`, `timed_out`); on `leased → running` the lease is preserved.
     **Control Plane-initiated transitions** (supplement the worker matrix; each under `ASSERT` on `status` and `fencing_token`, with token bump and `domain_events`/`audit_events`):

| From                      | To                     | Initiator                                                                                                                             |
| ------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `queued`, `waiting_human` | `cancelled`            | `POST /v1/runs/{run_id}/cancel`                                                                                                       |
| `leased`, `running`       | `cancelled`            | `cancel_requested`: worker confirmation or `LeaseReaper` if the worker is dead                                                        |
| `waiting_human`           | `queued` / `failed`    | `ApprovalService.decide` (rejected mandatory approval → `failed`, `tasks.status='failed'`, remaining `pending` approvals → `expired`) |
| `waiting_human`           | `timed_out`            | expiry of `human_wait_expires_at`                                                                                                     |
| `leased`, `running`       | `queued` / `timed_out` | `ClaimReconciler` / `LeaseReaper` (`timed_out` when `max_attempts` is exhausted)                                                      |

**Protection against mass takeover after failover:** a heartbeat is not accepted while there is no active replica, so a new leader does not reset or extend `lease_expires_at` of existing run leases; it can only take a lease that has actually expired (`lease_expires_at < database_now()`) after checking its own active `leader_leases` row and fencing epoch. There is no additional delay after promotion: stale RPCs are blocked by epoch/fencing, not by an arbitrary grace period. The return NFR `p95 ≤ 45 s` applies only to a live Control Plane.

1. **Strict ordering of the `waiting_human` pause, multiple `approvals`, and resume semantics:**
   - **Strict pause ordering (no orphaned snapshots, early lease release, or lost-wakeup):** (1) `quiesce` of the sandbox → (2) packing `/workspace/rw` (within the `disk_mb` / `max_snapshot_mb` limits from `SandboxPolicy`) + serialized transcript/ACP state and upload to SeaweedFS (encrypted per-subject with the `subject_s3_keys` key) → (3) registration in `s3_blob_references(state = 'pending')` → (4) call `PauseRunForHuman` with `transition_id` → (5) **XTDB commit only** (no PG writes inside the XTDB transaction): in the same transaction the current `approvals WHERE run_id = $run_id` are checked to protect against lost-wakeup — if all mandatory ones are already `approved`, `runs.status` transitions `running → queued`; if any is `rejected`, `runs.status = 'failed'`, `tasks.status = 'failed'`, remaining `pending` approvals → `expired`; only when `pending` exist — `status = 'waiting_human'`; in all branches **`fencing_token = fencing_token + 1`**, `domain_events(run.paused | run.resumed)`, `audit_events`, and insertion into `run_transitions` → (5b) moving the pause snapshot in PG `s3_blob_references` from `pending` to `pinned` (fast-path + fallback in `Projector`, so that a 24-hour pause does not fall under `S3RetentionGC`) → (6) one PG transaction: `run_queue.status` according to the XTDB outcome (`ready` for `queued`, `paused_waiting_human` for `waiting_human`, `completed` for `failed`), **`fencing_token = $xtdb_fencing_token`**, `queue_version_tx_id`, `resume_count = resume_count + 1` only for lost-wakeup `queued` (without `attempt++`), `human_wait_expires_at = now() + make_interval(secs => effective_policy.resources.human_wait_timeout_sec)` only for `paused_waiting_human` (consistent with `approvals.expires_at`), `human_wait_expires_at = NULL` for `ready`/`completed`, and **deletion of the `run_leases` row**; the `ApprovalCard` becomes available for a decision after `approvals` is published, and the check at step (5) guarantees no hang even with an instantaneous human response. On failure before step (5) the lease remains with the worker until compensation or lease expiry.
   - **Multiple `pending` approvals:** if several `approvals` are open for one run, checking that no `pending` approvals remain and returning `runs.status = 'waiting_human' → 'queued'` (with bump `fencing_token + 1`) are performed **atomically inside a single XTDB transaction of `ApprovalService.decide`**; in PG `run_queue` is moved to `'ready'` with updating **`fencing_token = $xtdb_fencing_token`**, `resume_count = resume_count + 1`, and `queue_version_tx_id` (**without** incrementing `attempt`; the fallback in `Projector` at `event.tx_id > queue_version_tx_id` also carries the current `fencing_token`). When any mandatory approval is rejected, in the same XTDB transaction the run is moved to `failed`, `tasks.status = 'failed'`, all remaining `pending` approvals of this run — to `expired`, `fencing_token` is incremented, `domain_events`/`audit_events` are written; in PG `run_queue.status = 'completed'`, `human_wait_expires_at = NULL`, `run_leases` is deleted.
   - **Resume:** on each `resume` the server issues a **new Run-Scoped JWT** (bound to the new `fencing_token`). Scheduling to the original node is preferred (soft affinity); when migrating to another compatible node, the worker restores `/workspace/rw` from the snapshot and performs an **explicit semantic restart of the CLI agent process with transfer of the saved transcript/session-state**, recording `run_node_reassigned` and the actual `selected_sandbox_runtime` in `context_manifest_events`; branch names for the new attempt are computed from the current `run_queue.attempt` (step 2.5), and `workspace_base_bundle` is re-registered via `RegisterWorkspaceBaseBundle` if necessary.
   - If `approval_escalation_timeout_sec` of the owning command expires (before `human_wait_expires_at` expires; the term is counted from `COALESCE(escalated_at, created_at)`), the background `ApprovalEscalator` escalates the `approvals` record up the `teams.parent_team_id` chain: atomically updates `escalated_to_team_id`, `escalated_at = now()`, `escalation_level = escalation_level + 1` and notifies the leads `team_memberships (team_role = 'team_lead')` of the parent unit with an RBAC check on `target_project_id`. Levels without a lead with RBAC on the target project are skipped; after the team tree is exhausted, the approval is moved to the final `organization_admin+` level (`escalated_to_team_id = NULL`, `escalation_level` incremented) with the same RBAC check and self-approval check; if no suitable approver exists — fail-closed `expired`. If `human_wait_expires_at` expires without an answer, the scheduler in one XTDB transaction moves all remaining `pending` `approvals` records to `expired`, the run — to `timed_out`, and the task — to `failed`, then in PG `run_queue = 'completed'`, `human_wait_expires_at = NULL`, and `run_leases` is deleted.
2. **Fault tolerance (`ClaimReconciler` + `LeaseReaper`) and all failure points:**
   - Run lease heartbeat every **6 s** (`run_lease_ttl = 25 s`, `claim_expires_at = 15 s`). The background `LeaseReaper` (which includes **`ClaimReconciler`**, looping over organizations under `leader_leases` control, interval 3 s) brings any inconsistent states `(run_queue, runs, run_leases)` to a deterministic outcome, **strictly without interfering with the live window 2→3** (it touches `claiming` **only if `claim_expires_at <= now()`**, and an orphaned `leased` without `run_leases` — only when there is no active `claiming` with this `claim_id`):
     - **Failure point 1→2** (`claiming` expired with `claim_expires_at <= now()`, XTDB is still `queued`): an atomic bump `fencing_token = fencing_token + 1` in XTDB (`ASSERT EXISTS (SELECT 1 FROM runs WHERE _id = $run_id AND status = 'queued' AND fencing_token = $prev)`, leaving `status = 'queued'`, without incrementing `attempt`, with recording `domain_events`/`audit_events`) — guarantees rejection of a delayed Phase 2 RPC — and returning `run_queue` to `ready` with the new `fencing_token` and `queue_version_tx_id`.
     - **Failure point 2→3** (`claiming` expired with `claim_expires_at <= now()` or orphaned `leased` without `run_leases`, and in XTDB `runs.status IN ('leased', 'running')`): an atomic bump `fencing_token = fencing_token + 1` in XTDB (`status = 'queued'`, `assigned_node_id = NULL`, `selected_sandbox_runtime = NULL`, with recording `domain_events`/`audit_events`, invalidating node A) → returning `run_queue` to `ready` with the new `fencing_token` and `queue_version_tx_id` (if XTDB was already `'running'` — with incrementing `attempt` and checking `max_attempts`, otherwise without incrementing `attempt`).
     - **Failure point 3→response or worker crash** (`run_leases.lease_expires_at < now()` has expired, order strictly **XTDB → PG**): first read `attempt`, `max_attempts`, and `cancel_requested` from PG; then **one** atomic transaction in XTDB with `ASSERT` on the previous `fencing_token` and `status IN ('leased','running')`, bump `fencing_token + 1`, `assigned_node_id = NULL`, `selected_sandbox_runtime = NULL`, and the target status: `cancelled` (if `cancel_requested = true`), or `timed_out` + `tasks.status = 'failed'` (if `attempt + 1 >= max_attempts`), or `queued` (in all branches recording `domain_events`/`audit_events` is mandatory); and **only after the XTDB commit**, in one PG transaction, deletion of `run_leases` and update of `run_queue` (`fencing_token`, `queue_version_tx_id`; on `queued` — `attempt = attempt + 1`, `status = 'ready'` and exponential backoff `5s * 2^(attempt-1)` → 5 s, 10 s, 20 s, totaling `25 + 3 + 5 = 33 s`, fitting within the target `p95 ≤ 45 s`; on `timed_out` — `status = 'dead_letter'`; on `cancelled` — `status = 'completed'`).
     - **Synchronization of XTDB `queued` when PG is stale** (`runs.status = 'queued'`, while `run_queue.status IN ('claiming','leased')` or `run_leases` exists): idempotently removes `claiming`/deletes `run_leases`, sets `status = 'ready'`, carries over `fencing_token` and `queue_version_tx_id`; if `queued` was committed by `ApprovalService.decide` (lost-wakeup) — `resume_count = resume_count + 1` without `attempt++`; if by a retry transition of `ClaimReconciler`/`LeaseReaper` — `attempt = attempt + 1` and backoff; the cause is determined from the latest `run_transitions`/`domain_events` record in XTDB. It closes the window "successful XTDB commit of `queued` → PG transaction failure".
     - **Terminal/pause statuses in XTDB** (`waiting_human`, `succeeded`, `failed`, `cancelled`, `timed_out`): `ClaimReconciler` moves `run_queue` to `paused_waiting_human` or `completed` (for `timed_out` — `dead_letter` if `attempt >= max_attempts`, otherwise `completed`), clears `claiming_node_id`/`claim_id`/`claim_expires_at`, sets `human_wait_expires_at = NULL`, and deletes `run_leases`.
   - For uploading PTY/snapshots, `GetArtifactUploadUrl` issues a one-time server key `staging/<run_id>/<upload_id>` with a signed `Content-Length`, and promotion to the permanent prefix is performed after server-side verification of size and `sha256`. Cancellation (`cancel_requested = true`) sends `SIGTERM` (after 10 s `SIGKILL`) to the sandbox with uploading of the remainder of the PTY recording.

## 6.3. Protocol for communicating with third-party agents (`RuntimeAdapter`)

Any agent CLIs (`claude_code_cli`, `codex_cli`, `opencode_cli`, `pi_cli`, `antigravity_cli`, `acp_generic`, `mock_deterministic`) are supported via a three-tier model:

1. **ACP (Agent Client Protocol, Apache-2.0):** JSON-RPC 2.0 over `stdin`/`stdout` (`initialize`, `session/new`, `session/prompt`, typed diff and permission prompts).
2. **Native structured JSON CLI:** `claude -p --output-format stream-json`, `codex exec --json` / `codex app-server` and analogs with `--resume` and token counters.
3. **Raw PTY:** `portable-pty` + `libghostty-vt 1.0` for CLIs without ACP/JSON and for live connection of an engineer.
4. **Reverse channel — local scoped MCP server:** brought up by `xfeat-worker` for the duration of the run with a **Run-Scoped JWT**; exports `memory.search` (strictly with `snapshot_system_time`), `memory.propose`, `task.create_subtask`, `task.delegate_to_team_agent`, `agent.catalog_search`, `ui.render_surface`, `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`.

## 6.4. Declarative `SandboxPolicy` and mandatory isolation (Security-First)

**Rule v1.0:** launching any agent without a sandbox is **prohibited in the `xfeat-worker` code in all deployment profiles**. Each organization (including `parent_policy_floor` of the parent organization), project, and agent is assigned a declarative `SandboxPolicy`; merging of the levels `parent_organization → organization → project → agent` works strictly as **strengthening (floor)**: a child level can only tighten `required_isolation_tier`, enable `require_attested_sandbox = true` (it is prohibited to disable it if the parent set `true`), narrow `egress_allowlist`, or reduce resource limits, but cannot weaken the parent's restrictions. On a personal `single-node` server the owner may set `require_attested_sandbox = false` at the organization/project level (while keeping the mandatory `SandboxDriver` sandbox) in order to route tasks to their `personal_local` node; and on a VPS without `/dev/kvm` the base `single-node` preset sets `required_isolation_tier = userspace_kernel` (`gVisor`) instead of `microvm`. The SHA-256 of the resulting policy, `required_isolation_tier`, `sandbox_attestation_status`, and the actual runtime of the selected node are recorded in `context_manifests`:

```yaml
# Example of a declarative SandboxPolicy (versioned at the parent_organization -> organization -> project -> agent level)
version: 1
isolation:
  required_isolation_tier: microvm # microvm | userspace_kernel (never host_direct)
  allow_nested_docker: false
filesystem:
  rootfs_read_only: true
  workspace_mount: { path: "/workspace", mode: "rw", ephemeral: true }
  read_only_mounts: []
  denied_host_paths: ["~/.ssh", "~/.aws", "~/.kube", "~/.gnupg"]
network:
  default: deny
  egress_allowlist: [
      "api.anthropic.com:443",
      "api.openai.com:443",
      "crates.io:443",
    ] # Git servers (git.internal) are NOT added here — access to Git goes strictly through the host-side Git gateway
  secret_proxy_bindings:
    - mode: base_url_rewrite # base_url_rewrite (single upstream_url) | ephemeral_ca_mitm (ro-mount of /run/xfeat/ca-bundle.pem + SSL_CERT_FILE/NODE_EXTRA_CA_CERTS/REQUESTS_CA_BUNDLE; requires rootfs_read_only: true)
      local_upstream_env: "ANTHROPIC_BASE_URL"
      secret_id: "0193f1a0-7000-7000-8000-000000000002" # UUID from secrets; the host upstream_url must be included in secrets.allowed_hosts
      upstream_url: "https://api.anthropic.com:443"
      inject_header: "x-api-key"
resources:
  cpu_cores: 2
  memory_mb: 4096
  disk_mb: 10240
  max_snapshot_mb: 2048
  pids_limit: 256
  timeout_sec: 1800
  human_wait_timeout_sec: 86400
approvals:
  require_human_for:
    ["git.push_protected", "shell.network_new_domain", "deploy.*"]
```

**Parsing, validation and canonical hash:** the policy is strict JSON (`version` defaults to `1`; any other version is rejected). Unknown fields, duplicate JSON keys, unknown runtime/tier values and `host_direct`/`runc` are explicit errors at every level, never silent defaults, including the HTTP API boundary. Each `base_url_rewrite` binding must have exactly one valid `https` `upstream_url` with a host and no path, query, fragment or userinfo, and `local_upstream_env` values must be unique; `ephemeral_ca_mitm` requires `rootfs_read_only: true`, the read-only mount `/run/xfeat/ca-bundle.pem` and forwarding of `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`. The workspace path is fixed to `/workspace`; policy paths use only normalized absolute ASCII path characters and reject reserved system paths (`/proc`, `/sys`, `/dev`, `/etc`, non-CA `/run/xfeat`), workspace/mount collisions, overlapping ancestor/descendant mounts, and any mount that would shadow `/run/xfeat/ca-bundle.pem`. Policy layers parse structurally and cross-field effective checks run after the full floor merge (weakening remains rejected per step). The floor merge preserves all parent read-only mounts and permits a child to add only that fixed CA mount; `allow_nested_docker` is a permission (`parent && child`: parent `false` + child `true` is `SANDBOX_POLICY_WEAKENING`); resource values must be positive and `max_snapshot_mb <= disk_mb`. Drivers reject an invalid policy, mount the Kata cgroup view read-only, validate host paths/sources (absolute, normalized, non-root, no symlinks, dedicated non-overlapping per-run `work_directory`) and apply the documented safe defaults when resource fields are omitted (`cpu_cores = 1`, `memory_mb = 512`, `pids_limit = 64`, `timeout_sec = 300`). Launch plans re-validate serialized OCI config, driver arguments and cleanup ownership/absence before any process spawn; cleanup fails closed on ownership/label mismatch or non-successful status unless absence is verified. The canonical policy bytes are compact JSON in the fixed field order with `version` included and arrays preserved in policy order (allowlist/binding order is semantic); `sandbox_policy_sha256` is the lowercase 64-character SHA-256 of those bytes and matches the hash of the uploaded canonical policy blob.

**Runtime selection behind the `SandboxDriver` trait:**

| Platform / Condition                           | Primary runtime                                                                                                                                       | `isolation_tier`   | Isolation boundary                                   | Note                                                                                                                                                                   |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ | ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Linux nodes with KVM**                       | **Kata Containers** (Apache-2.0; Cloud Hypervisor / Firecracker)                                                                                      | `microvm`          | Dedicated guest kernel of the microVM                | 100% compatibility with `cargo`/`npm`/`pytest`, safe DinD, GPU (QEMU), standard OCI API                                                                                |
| **Linux nodes without nested KVM** (cloud VMs) | **gVisor (`runsc`, Apache-2.0)**                                                                                                                      | `userspace_kernel` | User-space Linux kernel (Sentry + Gofer)             | Works without KVM (incl. typical VPS); not allowed for tasks with `required_isolation_tier = microvm`                                                                  |
| **macOS nodes**                                | **microVM:** `libkrun` (`krunkit`) — selected in `XF-13`                                                                                              | `microvm`          | Dedicated guest kernel (`Hypervisor.framework`)      | Hardware isolation on macOS; per-run VM without `virtio-net`, host proxies via per-run `vsock` socket; for `personal_local` without attestation marked as `unattested` |
| **Windows nodes**                              | **microVM on top of WHP:** `Docker Sandboxes (sbx)` / WSL2-Hyper-V microVM / HCS (`windows_whp`) — the specific runtime is fixed in the Block 0 spike | `microvm`          | Dedicated guest kernel (Windows Hypervisor Platform) | Not mixed with `libkrun`; open question No. 6 until the `XF-12` spike                                                                                                  |
| **Scaling (post-v1.0)**                        | **Direct Firecracker VMM** (Apache-2.0, Rust)                                                                                                         | `microvm`          | Minimalist microVM (< 125 ms start)                  | Added behind `SandboxDriver` when memory-snapshot/resume is needed                                                                                                     |

_Plain `runc` (shared host kernel) and direct host execution are excluded from the allowed Security-First profiles._

## 6.5. Terminal subsystem (`libghostty-vt 1.0`) and secure interactive UI (`A2UI`)

- **Terminal:** `xfeat-worker` reads the PTY (`portable-pty` / OCI attach), streams CBOR frames into `PtyHub` (ring buffer 256 KB, backpressure with `pty_gap`), and writes **asciicast v2 (zstd)** to SeaweedFS while persisting the triple `(pty_recording_s3_key, pty_recording_sha256, pty_recording_size_bytes)` in `runs` and registering it in `s3_blob_references`. The GPUI client uses **`libghostty-vt 1.0`** (MIT, stable C ABI on Desktop, WASM < 1 MB on Web) behind the `TerminalEmulator` trait.
- **Secure interactive UI (`A2UI`, production protocol `0.9.1` with catalog version pinning; `1.0` — Release Candidate behind an adapter until GA in `xfeat-ui-a2ui`):**
  - **Separation of surface trust:**
    1. **`server_trusted` (trusted server surfaces):** all approval cards (`ApprovalCard` for repository access, delegation, budget extension, protected actions) and forms that change permissions are generated **exclusively by `xfeat-server`** from the typed `approvals` record (`approval_id`, `target_resource_type`, `target_resource_id`, `context_sha256`, `expires_at`).
    2. **`agent_untrusted` (untrusted agent surfaces):** everything the agent streams via MCP `ui.render_surface` is limited to the informational catalog (`Markdown`, `CodeDiff`, `FileTree`, `QuestionForm`, `TaskChecklist`, `MetricTable`, `TimelineSlice`); calls to A2UI 0.9.1 functions (`callAgentFunction` / `callRendererFunction`) for untrusted surfaces are **rejected**, the `ApprovalCard` component is **unavailable** to the agent, and in GPUI the agent's surfaces are visually separated from server approval cards. To protect against social engineering, the fields of `QuestionForm` and `TaskChecklist` are always shown with the explicit label "Answer to the agent — do not enter passwords, keys, or tokens", the field type `password`/`secret` is prohibited in `agent_untrusted`, rendering next to `server_trusted` cards is not allowed, and the `QuestionForm` payload sent by the user is run through `SecretRedactor` (regex + entropy) with a warning/block before being sent to the agent.
  - **Server-side validation of `a2ui_action` (without dual write):** when generating a trusted card, the Control Plane stores a record in `trusted_surfaces(surface_id, organization_id, run_id, approval_id, context_sha256, expires_at)` (the client field `trust_level` is not a source of trust). When `a2ui_action` is received, the server, **before the XTDB transaction**, checks in PG the existence and validity period of `surface_id`, the match of `trusted_surfaces.approval_id = approval._id`, `trusted_surfaces.run_id = approval.run_id` and `context_sha256`, as well as RBAC on `target_project_id` and the prohibition of self-approval (taking into account `organizations.policy.allow_self_approval`); membership/project-role rows are locked with `FOR SHARE` and held until the XTDB decision commit (serialization with role revocation). Then **in one XTDB transaction** it performs `ASSERT NOT EXISTS` in `idempotency_records` with the key `'sha256:' || hex(sha256(organization_id || ':a2ui:' || organization_member_id || ':' || surface_id || ':' || action_id))`, `ASSERT status = 'pending'` on `approvals` with checking `expires_at > now()` and `context_sha256`, records the decision and `domain_events`/`audit_events`. The `a2ui_action_deduplication` table in PG serves only as a response cache for non-domain actions; the server **does not trust** the client/agent `payload`.
  - **Sanitization of Markdown and URLs (strict allowlist):** in `xfeat-ui-a2ui` **only the `https://` scheme** is allowed (`javascript:`, `data:`, `file:`, `ssh:`, `vscode:`, `smb:`, `ms-msdt:` and any other OS URI schemes are prohibited); before opening an external link a confirmation dialog of the punycode-decoded domain is shown, and external images are not loaded automatically without explicit permission.
  - All surfaces and `a2ui_action` actions are written to `domain_events` and `audit_events` in XTDB.

## 6.6. Multi-repository workspace, node mirror cache, Git gateway, JIT access, and `ChangeSet`

For organizations with hundreds of repositories and several products, multi-repository work is built into the core of the platform:

1. **Catalog, visibility, and products:** `repositories` (with `owner_team_id` UUID, `visibility IN ('organization_public_ro', 'project_scoped', 'team_scoped')`, and `allowed_project_ids`) are registered manually or imported from GitLab/GitHub groups and meta-repositories (all outbound server requests for `POST /v1/repositories/import`, `meta_source_url`, and `gitops_source_url` pass the same SSRF protection: `is_global` or an explicit `internal_egress_allowlist`, IP-pinning, prohibition of redirects to unauthorized hosts). `products` group repositories (many-to-many) with a `repository_dependencies` graph. When adding a dependency to `repository_dependencies`, the **absence of cycles (DAG)** is checked via optimistic CAS on `dag_versions` (`repositories:<organization_id>`) in XTDB, and `merge_order` in `ChangeSet` is computed by deterministic topological sorting (with a tie-breaker by `slug`).
2. **Safe materialization into the sandbox without Host RCE (`xfeat-git` on the node):**
   - The node maintains a local bare/mirror cache (`/var/cache/xfeat/git-mirrors/<organization_id>/<repository_id>.git`) with background `git fetch --prune` and partial clone (`--filter=blob:none`). Each persistent mirror and CoW base bundle is stored in a per-organization encrypted namespace with a unique DEK; the XTDB `organization_controls` control document stores `cache_epoch` and an opaque KMS key reference; reuse/inter-organization deduplication is prohibited. The first allocation of a mirror moves `worker_cache_state` to `active` upon purge inventory; cache data must not remain plaintext on disk after the encrypted mount is closed. **Safe pre-hydration (Host RCE protection):** before starting the sandbox the tree is materialized **without host-side `git checkout` and without running external filters/hooks** — via `git archive` / pure Rust `gix` with symlink-boundary checks (or in a disposable sandbox with `-c core.hooksPath=/dev/null -c protocol.file.allow=never -c filter.lfs.smudge=`), and LFS objects are downloaded by a pure HTTP client with full SSRF protection and stripping of Git credentials on third-party `href`. **After the sandbox starts, the host never runs `git` inside `/workspace/rw`.**
   - **For `ro` repositories:** read-only mounting of the snapshot at `/workspace/ro/<slug>`.
   - **For `rw` repositories:** an isolated copy via Copy-on-Write (`cp --reflink=auto` / `overlayfs` / local clone without hardlinks) at `/workspace/rw/<slug>` with the branch **`agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>`**, whose name is computed at the start of each attempt from the current `run_queue.attempt` (PG authority) rather than from the value frozen in the manifest (`branch_repository_token` = `slug` with `/` replaced by `--`, truncated to 48 characters + 8-character suffix of `repository_id` when exceeded — fully compatible with the refname regex and excludes collisions; `workspace_repositories` stores per-repository metadata `repository_id`, `slug`, `mode`, `base_commit_sha`, `branch_repository_token`). A regular `git worktree` is not mounted for writing inside the sandbox.
   - **Control of `git push` through the host-side Git gateway (microVM network topology):** the Git gateway runs **strictly on the host** (outside the sandbox) with access via `vsock` (checking `svm_cid == sandbox.guest_cid`) or an isolated point-to-point `/30` (no shared bridge). The gateway parses pkt-line `git-receive-pack` (covered by fuzz/adversarial tests), unpacks and validates the sent packfile **in an isolated temporary object store with hard limits (`max_pack_mb`, `max_objects`, `git index-pack --strict` / `gix`) before placing it into the shared mirror cache** (protection against pack-bomb DoS and cache poisoning), checks **exact equality `refname == "refs/heads/" + expected_branch`**, where `expected_branch` is recomputed as `agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>` from the current `run_queue.attempt` and `branch_repository_token` for `(run_id, repository_id)` from `workspace_repositories` (prohibiting any other branches, `..`, `@{`, `.lock`, `refs/tags/*`, `refs/notes/*`, and branch deletion), **checks fast-forward (`old-oid == 0000...` or `is_ancestor(old-oid, new-oid)`)**, **rejects all `push-option` capabilities**, serializes push by `(organization_id, repository_id, branch)`, and performs an authenticated push to the remote Git server with **`--force-with-lease=<reference>:<expected_upstream_oid>`** (excluding the check-then-act race). If the project policy requires signed commits, the gateway additionally checks for a valid signature of the run's bot key on every pushed commit. For the LFS proxy all `href` pass `is_global` (or an explicit `internal_egress_allowlist` taking into account `platform_egress_denylist`) + IP-pinning + prohibition of redirects with stripping of Git authorization on third-party hosts.
3. **Dynamic repository request (Just-In-Time via MCP):**
   - The agent searches repositories via MCP `repository.catalog_search(query, product_id?)` (filtered by `visibility` and `allowed_project_ids` of the current `run.project_id`) and requests access via `repository.request_access(repository_id, mode: "ro" | "rw", reason)`.
   - An `ro` request with `access_policy = 'auto_ro'` is satisfied automatically **only if** the repository has `visibility = 'organization_public_ro'` or is explicitly bound to `run.project_id`: the main mechanism for an already running sandbox is MCP `repository.read_file` / `repository.grep` (or publishing the snapshot into a pre-mounted parent `virtiofs` directory, without an arbitrary hot bind-mount) with recording the `jit_repository_attached` event and `commit_sha` in the append-only `context_manifest_events` and `audit_events`.
   - An `rw` request (or `ro` to a private repository) creates a server-side `approvals` record (with `target_project_id`), moves the run to `waiting_human` (freeing the slot and taking a full snapshot of `/workspace/rw`), and sends the owner a trusted A2UI `ApprovalCard`.
4. **Unified `ChangeSet` (`change_sets` + `change_set_tasks`):** all affected `rw` repositories of the main task and delegated subtasks are combined into one `ChangeSet` (many-to-many link via `change_set_tasks`) with a unified multi-repository diff in GPUI and a merge order based on the `repository_dependencies` graph. In `GET /v1/change-sets/{change_set_id}` the `entries` list and the diff are **strictly filtered by the project/repository ACL** of the requesting user.

## 6.7. Team agent profiles, optional team hierarchy, universal skill projector, and cross-team delegation

1. **Optional team hierarchy (`teams.parent_team_id`):** teams can be combined into a tree of units (for example, _Department → Direction → Team_, up to **5 levels** — `depth <= 4` edges; when changing `parent_team_id` the absence of cycles is checked via optimistic CAS on `dag_versions` (`teams:<organization_id>`) in XTDB, and `Projector` atomically rebuilds `team_closure` for the moved subtree; with `parent_team_id = NULL` teams work as a flat list).
   - **What is inherited down the team tree:**
     - **Skills (`default_skill_bundles`):** base skill bundles of parent units are merged top-down with the bundles of the child team and the agent profile (the child level can refine the bundle version by `slug` or add its own skills; the final allowed set is recorded in `skills_lock_sha256`).
     - **Quotas and budgets (`budgets`):** limits of `scope_kind = 'team'` on a parent team act as an aggregate ceiling for its entire subtree (spending of child teams is aggregated upward and checked at every ancestor level).
     - **Approval escalation (`approvals`):** if the leads of the current team (`team_memberships` with `team_role = 'team_lead'`) have not responded within `approval_escalation_timeout_sec`, the approval escalates upward to the leads of the parent team (`escalated_to_team_id`, `escalation_level`) with a mandatory RBAC check on `target_project_id`.
   - **What is strictly NOT inherited:** **access rights to projects, repositories, secrets, and personal access tokens (PAT)**. Since users have their own personal tokens (PAT) and explicit project roles (`organization_membership_projects`), membership in a parent or child team never grants implicit access to resources of another team.
2. **Team agent profile (Team-Owned Harness):** a team (`teams`) owns `agents` profiles (`owner_team_id`): it chooses `agent_runtime_kind`, `sandbox_image`, `SandboxPolicy`, `node_selector`, `default_repositories`, team MCP servers, and `skill_references` (references to `skill_bundles` supplementing the inherited `default_skill_bundles`). On `POST /v1/agents` and `PATCH /v1/agents/{agent_id}` the server verifies the creator's rights to all `default_repositories`, their `auth_secret_id`, the destination project (`PATCH` moving an agent to another project requires `project_admin` on the destination, and team-scoped moves require team-lead authority), and that `scheme`, `host(upstream_url)`, and `port` of each `secret_proxy_bindings` are included in `secrets.allowed_hosts` of the corresponding secret; the same check applies when saving the organization/project/agent `SandboxPolicy` layer or child policy floor being persisted (only that own layer is validated for `secret_proxy_bindings`; inherited organization/floor/project bindings were validated at their own save point and are not re-validated against a new project/agent scope), and additionally requires the caller's secret-management rights or explicit project/share visibility on every path (including `project_scope = None`; project-scoped secrets are rejected for team-scoped agents unless the caller manages that project). All missing, unauthorized and host-mismatched references return one generic `422 SECRET_PROXY_TARGET_NOT_ALLOWED` without per-binding index, existence or allowed-host metadata, and inherited effective bindings are re-checked fail-closed by `FetchRunSecrets`. Direct assignment of `tasks.assigned_agent_id` from another project is prohibited. GitOps synchronization from `xfeat-agent.toml` is supported.
3. **Universal skill projector (`xfeat-runtime`):** the allowed skill set (inherited down the `teams` tree + the profile's own skills, `SKILL.md` / APM packages) from `skill_bundles` at sandbox start is projected into the native structure of the selected harness (`.claude/skills/`, `.codex/`, `.gemini/skills/`).
4. **Cross-team delegation (`delegation_policy`) without privilege escalation and Confused Deputy:** the orchestrator finds specialized agents by `repositories.owner_team_id` → `projection_agent_profiles` (`agent.catalog_search`) and builds a subtask DAG with a shared `ChangeSet` (`change_set_tasks`). The caller cannot change `SandboxPolicy` or see another agent's secrets. The `auto_accept` policy is allowed **only** for explicitly permitted caller projects (`allowed_caller_project_ids`) or when `triggered_by_organization_member_id` (after mapping to `users.id` in `organization_user_profiles`) has rights to the target repositories; otherwise a server-side `approvals` record is forcibly created (`require_team_approval`, with support for RBAC-checked escalation along `teams.parent_team_id`). `context_manifests` records `agent_profile_version` and `skills_lock_sha256`.

## 6.8. Budgets, loop guardrails, build caches, and protected webhooks

1. **Budget control (`budgets`, `usage_events`, `team_closure`) and Loop Guardrails:** limits (`limit_usd`, `limit_tokens`, `limit_turns` with `spent_turns`) at the `organization`, `team` (with hierarchical checking and atomic increment along the entire ancestor chain via `team_closure`), `project`, `task`, `run` levels. **Synchronous reservation with bounded overshoot and a finite state machine of `usage_events`:** the Egress Proxy limits each individual call (`max_tokens_per_request` / `max_estimated_usd_per_call`) and calls gRPC `ReserveBudget(run_id, attempt, request_id, fencing_token, estimated_usd)` — in one PG transaction the server locks the affected `budgets` rows (including ancestors from `team_closure`) strictly in the order **`ORDER BY id ASC FOR UPDATE`**, checks the ceiling, and creates a reservation `usage_events(status = 'reserved', fencing_token = $fencing_token, reserved_budget_ids = <locked budgets.id>, expires_at = now() + interval '5 minutes')`; on long LLM streams the Egress Proxy extends `expires_at` every 60 s; after the LLM response the worker calls `CommitUsage(run_id, attempt, request_id, fencing_token, actual_usd)` (authorized by the stored reservation `(organization_id, run_id, attempt, request_id)` and the match of `usage_events.fencing_token`, debits `reserved_usd` strictly by the recorded `reserved_budget_ids` array in the order `ORDER BY id ASC FOR UPDATE` — safe when a team is re-parented in `team_closure`! — and transitions `reserved → committed`, or `released → committed_late` with direct accrual of `actual_usd` to `spent_usd`). A background reaper releases expired reservations (`reserved → released`) strictly by `reserved_budget_ids` on worker crash. A warning at 80%, auto-pause `waiting_human` + trusted server `ApprovalCard` at 100%. The supervisor's looping detector moves the run to `waiting_human` upon a series of same-type failures without progress.
2. **Build caches and Disk GC on nodes:** per-organization caching proxy (`cargo`, `npm`, `pip`, `m2`, `go`) without mixing caches between organizations; background LRU Disk GC cleans up unused mirror repositories and layers when utilization exceeds 80%.
3. **Notifications and protected Webhooks (`webhooks`, `webhook_inbound_lookup`, `webhook_deliveries`):**
   - **Outbound webhooks (hardened SSRF protection):** mandatory HTTPS **strictly on port `443`** (unless otherwise allowed by `organization_admin+`), a **mandatory domain allowlist** in `organizations.policy`, server-side DNS resolution with a strict `is_global` check (prohibition of all non-global addresses: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` CGNAT, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, `::/128`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`, IPv4-mapped IPv6 `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`), IP-pinning with SNI/`Host` verification, **complete prohibition of HTTP redirects** (`3xx` = error); body signature HMAC-SHA256 strictly with a secret having `delivery_mode = 'webhook_signing'` and a matching `project_id`; retries with backoff and `dead_letter` in `webhook_deliveries`.
   - **Inbound webhooks (provider adapters and DoS/enumeration protection):** the inbound URL uses a random **256-bit `inbound_token`** (`POST /v1/webhooks/inbound/{inbound_token}`, not UUIDv7); IP/token rate-limiting and a body limit of **≤ 1 MB** are applied before any DB access. The server resolves `(organization_id, webhook_id)` via `resolve_inbound_webhook_organization(sha256(inbound_token))` only in a restricted lookup contour, then opens a signed `TenantTx::begin` with principal `webhook_ingress` before any tenant-scoped reads/writes; an arbitrary `SET LOCAL app.organization_id` is not authorization. Then it verifies the signature with the adapter:
     - **GitHub (`provider_kind = 'github'`):** `X-Hub-Signature-256` (HMAC-SHA256) + deduplication by `X-GitHub-Delivery` in `webhook_deliveries`;
     - **GitLab (`provider_kind = 'gitlab'`):** constant-time comparison of `X-Gitlab-Token` + **mandatory `X-Gitlab-Event-UUID`** (no fallback to a body hash) + optional source IP-allowlist;
     - **Generic XFeat (`provider_kind = 'generic_xfeat'`):** HMAC-SHA256 + timestamp + nonce (window ≤ 5 min) + deduplication in `webhook_deliveries`.
       For a non-existent token or an invalid signature, a single `401` is returned; unauthenticated `401`s are written to aggregated metrics/logs (but **not** to XTDB `audit_events`, to exclude DoS filling of the XTDB journal).

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
