# ADR-0003: XTDB/PG ownership, strict fencing and `waiting_human` pause

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Runs are claimed by worker nodes while two stores participate: PostgreSQL holds `run_queue`/`run_leases` and XTDB holds `runs` and their transitions. Without a single authority for `fencing_token` and strict ordering, races between the two stores and zombie workers could produce conflicting writers. Physically guaranteeing that two processes never execute concurrently is impossible under crash or network partition, so exactly-once was replaced by fencing plus at-least-once: the product guarantee concerns the single valid fencing epoch and rejection of stale side effects, commits and RPCs.

## Decision

The sole authority for `fencing_token` is XTDB; `ClaimRun` reserves a slot in PG (`claiming`, TTL 15 s), records the new `fencing_token` and `selected_sandbox_runtime` in XTDB (`ASSERT EXISTS`), and only after that moves `run_queue` to `leased` (`claim_expires_at > now()`) and inserts `run_leases`; next, the explicit phase `PrepareRunContext(run_id, fencing_token)` is executed; `ReportRunTransition` checks the `run_transitions` journal and `ASSERT EXISTS (... AND status = $expected_from AND fencing_token = $worker_token)` directly in XTDB. On `waiting_human`, `fencing_token` is incremented, the `run_leases` row is deleted, and the full `/workspace/rw` archive + transcript/ACP state is preserved; on resume on another node, an explicit semantic restart is performed with a `run_node_reassigned` record in `context_manifest_events`.

## Consequences

- Every run-scoped worker RPC validates both the authoritative `runs.fencing_token` in XTDB and an active `run_leases` row; stale workers are rejected.
- Crashes between PG and XTDB steps are resolved by `ClaimReconciler` / `LeaseReaper` after `claim_expires_at` or `lease_expires_at`, with monotonic `queue_version_tx_id` updates and idempotent projection.
- `waiting_human` pauses release the slot and prevent zombie workers by bumping the fencing token; resuming on another node is an explicit restart recorded in `context_manifest_events`.
- Supported external effects must be fencing-aware or idempotent; otherwise they carry explicitly declared at-least-once semantics.
- Lease and heartbeat expiry are evaluated by PostgreSQL time, not node clocks; `leader_lease_ttl = 15 s`, `run_lease_ttl = 25 s`, `claim_expires_at = 15 s`.

## References

- Spec §3.3.1 (ownership and transition protocols between XTDB and PostgreSQL), §6.2 (node registration, `ClaimRun`, fencing and `waiting_human` pause)
- Spec §4.2 (failure behavior), §5.3 (XTDB schema)
- Spec §15.1 item 1 (fencing plus at-least-once), §15.2 item 3 (leader lease vs run lease)
- Related ADRs: ADR-0001, ADR-0002
