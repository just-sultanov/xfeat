# XF-8 — Agent session pause/resume on another node spike

## Question and gate

- Issue: [#8](https://github.com/just-sultanov/xfeat/issues/8) (`XF-8`).
- Gate: Block 0 start gate; mandatory for Block 1 (`XF-1`, `XF-2`/`XF-3`/`XF-4`, `XF-5`/`XF-6`/`XF-7`, `XF-8`, `XF-9`).
- DoD items covered here:
  - session recovery on another node is confirmed;
  - the strict order `sandbox quiesce -> archive /workspace/rw (within disk_mb/max_snapshot_mb) + serialize transcript/ACP state to S3 -> register s3_blob_references -> PauseRunForHuman(transition_id) -> restore and explicit semantic restart on the second node with run_node_reassigned` holds;
  - no orphaned snapshots and no early lease release.
- Revision 7 controls: no `R7-*` row in [Review controls](../reference/review-controls.md) is owned by `XF-8`. Related normative contracts read for this spike:
  - [ADR-0003](../adr/0003-xtdb-pg-ownership-fencing-and-waiting-human.md) — XTDB is the sole authority for `fencing_token`; `waiting_human` increments it, deletes the lease and preserves the full `/workspace/rw` archive + transcript/ACP state; resume on another node performs an explicit semantic restart with `run_node_reassigned` in `context_manifest_events`.
  - [orchestration §6.2](../architecture/orchestration.md) — strict pause ordering (steps 1–6), lost-wakeup check inside the XTDB transaction, two-phase `s3_blob_references` (`pending -> pinned`) with `Projector` fallback, lease semantics and `PrepareRunContext` resume branch.
  - [review-r7 §15.1/§15.2](../reference/review-r7.md) — at-least-once compute with a single active fencing epoch, rejection of stale workers, crash/partition coverage of queue/lease transitions and explicit `attempt`/`resume_count` semantics.
  - `R7-DOM-01` and `R7-LEASE-01` are owned by `XF-22`/`XF-23`/`XF-18`/`XF-30`; this spike proves the fencing/lease ordering in the prototype and leaves production gRPC/RBAC/leader-lease enforcement to those tasks.

## Environment

- Check date: 2026-12-28.
- Base commit: `6a65cc2` (`main` at task start; spike changes are in the same change as this record).
- Host: Ubuntu 22.04.5 LTS, Linux `6.8.0-163-generic` x86_64, non-root user with user namespaces; Docker `29.9.3`.
- Toolchain from `rust-toolchain.toml` / `mise.toml`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `zig 0.17.1`, `mise 2026.12.19`, `fnox 1.55.0`.
- Pinned artifacts/images verified by the historical XF-8 spike harness (now `mise run test:system:pause-resume`):
  - gVisor `release-20261228.0` (`gvisor-x86_64.tar.zstd`) — SHA-256 `aa9c5deff6f0c112ebccf9342ecf595a875e4a94fc576ae723cdec42a627834d`; `runsc version release-20261228.0`, spec `1.2.1`;
  - Alpine minirootfs `3.24.4` x86_64 — SHA-256 `cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012`, used as read-only rootfs with the static musl guest helper `crates/xfeat-worker/guest/xf8_session.c`;
  - XTDB `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c`;
  - SeaweedFS `chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef` (ephemeral `xfeat-blobs` bucket);
  - PostgreSQL `19` + pgvector `1.0` (`pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`), loaded with the full `docs/reference/database/postgres-schema.sql` (`bootstrap.sql` as superuser, `migration.sql` as `xfeat_owner`).
- New workspace crates and pinned dependencies from `Cargo.lock` (no new external versions):
  - `crates/xfeat-runtime` — `sha2 0.11.3`, `tar 0.4.46`, dev `tempfile 3.27.0`;
  - `crates/xfeat-worker` — `serde_json 1.0.157`, `sha2 0.11.3`, `tokio 1.55.1`, `tokio-postgres 0.7.19`, `uuid 1.30.0`, dev `tempfile 3.27.0`, plus the local `xfeat-runtime`, `xfeat-store` and `xfeat-xtdb` prototypes.
- Reference schema/YAML validation: the test inserts reference-shaped `runs`, `run_transitions`, `context_manifests`, `context_manifest_events`, `approvals`, `domain_events`, `audit_events`, `tasks` records and PG `run_queue`, `run_leases`, `s3_blob_references`, `subject_s3_keys` rows on the pinned images; no reference DDL change was required. The ephemeral XTDB fixture is `crates/xfeat-system-tests/tests/fixtures/xtdb-local-fast-indexer.yaml` (`!Local` log/storage) with per-organization secondary databases attached via `ATTACH DATABASE ... !Local` paths.
- Test/sandbox boundaries:
  - Node A and node B are two real rootless gVisor sandboxes (`runsc --ignore-cgroups --network=none --host-uds=open`, read-only Alpine rootfs, tmpfs `/workspace`, per-sandbox host Unix socket). The guest session helper models `/workspace/rw` files plus `session/transcript.jsonl` and `session/acp_state.json`; it is not a real external CLI agent.
  - The control-plane transitions are executable Block-0 prototypes in `xfeat-worker::control_plane`; the production gRPC server implementation belongs to `xfeat-server` (`XF-18`/`XF-23`).
  - The PostgreSQL connection uses the local superuser `xfeat`; subject DEK wrapping uses a deterministic test KEK `[0x5a; 32]`, never a real secret.
- Host workaround (same as `XF-7`): `mise` reports `cargo:sqlx-cli@0.9.1 (missing)` and its auto-install fails on this host without `pkg-config`/OpenSSL headers. The spike and check were run on that host with `--skip-tools` on the historical XF-8 spike task (now `mise run test:system:pause-resume`) and `MISE_TASK_RUN_AUTO_INSTALL=false MISE_NOT_FOUND_AUTO_INSTALL=false mise run --skip-tools check`; the canonical commands remain valid after `mise run setup`.

## Reproduction

From the repository root on Linux x86_64 with Docker, `zig`, `zstd`, `curl` and rootless user namespaces (starts dedicated ephemeral PostgreSQL, SeaweedFS and XTDB containers with no persistent volumes, runs all tests, then removes them):

```bash
mise run test:system:pause-resume
mise run check
```

`mise run test:system:pause-resume` downloads/verifies the pinned gVisor and Alpine artifacts into `target/system-tests/pause-resume-<token>/cache/`, extracts `runsc`, builds the static guest binary `xf8-session`, starts the ephemeral stack with unique resource names and dynamic loopback ports, runs the library checks, builds the `pause_resume` test binary, and executes all six tests in default parallel mode:

```bash
mise exec -- cargo test --locked -p xfeat-runtime --lib
mise exec -- cargo test --locked -p xfeat-worker --lib
mise run test:system:pause-resume
```

> Historical note: the Evidence excerpts below were recorded by the original XF-8 spike harness (`mise-tasks/spike/xf8/test`, task `spike:xf8:test` with alias `runtime:spike`, work directory `target/xf8-spike`, test target `crates/xfeat-worker/tests/pause_resume_spike.rs` guarded by `#[ignore]` and run with `--ignored --test-threads=1`). XF-159 migrated the driver to `crates/xfeat-system-tests/tests/pause_resume.rs` and the task to `mise run test:system:pause-resume`; the recorded evidence, hashes and output excerpts are preserved verbatim.
>
> [REQUIRES VERIFICATION]: the migrated `mise run test:system:pause-resume` suite has not been executed on a Linux x86_64 host after the XF-159 migration. It requires Linux x86_64, a Docker daemon, rootless user namespaces and `docker`, `curl`, `zig`, `zstd`, `python3`, `cargo`, `sha256sum`, `tar`, `install`, `file`, `awk`, `id`, `git` and `mise`. macOS only verifies the unsupported-platform failure; it does not prove the Linux gVisor execution.

The implementation lives in:

- [`crates/xfeat-runtime`](../../crates/xfeat-runtime): `snapshot.rs` — deterministic tar packing/unpacking of `/workspace/rw` + session files with `disk_mb`/`max_snapshot_mb` limits, path validation and SHA-256;
- [`crates/xfeat-worker`](../../crates/xfeat-worker): `src/pause.rs` (worker ordering, per-subject encryption/decryption, compensation, observer seam), `src/control_plane.rs` (XTDB/PG prototypes for `PauseRunForHuman`, approval resume, `ClaimRun`, `PrepareRunContext`, Projector fallback, active lease verification), `src/gvisor.rs` (real gVisor sandbox driver over the per-sandbox host Unix socket), `guest/xf8_session.c` (guest session helper);
- [`crates/xfeat-system-tests`](../../crates/xfeat-system-tests): `tests/pause_resume.rs` (migrated pause/resume system driver), `tests/fixtures/xtdb-local-fast-indexer.yaml` (ephemeral XTDB fixture);
- [`mise-tasks/test/system/pause-resume`](../../mise-tasks/test/system/pause-resume) — pinned stack and reproduction task.

The key output excerpts are below; the run is reproducible with `mise run test:system:pause-resume`.

## Evidence

### 1. Strict pause ordering, lease retention and snapshot pinning (`pause_resume_on_second_node_without_orphaned_snapshot_or_early_lease_release`)

The observer probes PostgreSQL and XTDB after each worker step. Observed sequence from the final run:

```text
xf8: sandbox_a ready: READY role=agent session_id=session-01a2bcfc-88f8-77ee-ba53-525d22c22d59 turns=3 node=node-a
xf8: pause committed outcome=WaitingHuman token=2 s3_key=organizations/01a2bcfc-8845-7381-b83e-567e65a62ed9/runs/01a2bcfc-88a0-7270-a126-cffba432464c/workspace-snapshots/1-01a2bcfc-8965-719b-9e30-018f06ef5de2.tar.enc sha256=befebc21c2a751a3607b39e7e665490017e04f81ca3a12295c59e65561da5a4a size=7196 workspace_bytes=293 session_bytes=232
xf8: pause_order_steps=6 steps=[...]
xf8: snapshot_encrypted=true plaintext_absent=true object_count=1 refs=[("pinned", true)]
xf8: pause_replay idempotent=true transition_rows=1
xf8: stale_worker_rejected=true old_token=1
xf8: approval_resumed token=3 queue_status=ready resume_count=1 attempt=0
xf8: claimed_on_node_b token=4 attempt=0
xf8: prepare_run_context run_node_reassigned=true event_id=01a2bcfc-8f4e-7334-aa51-bcc76a751b03 attempt=0 resume_count=1
xf8: sandbox_b ready: READY role=restore session_id=session-01a2bcfc-88f8-77ee-ba53-525d22c22d59 turns=0 node=node-b
xf8: resume_on_node_b session_id=session-01a2bcfc-88f8-77ee-ba53-525d22c22d59 turns=3->4 node=node-b workspace_files=5 transcript_turns=4
xf8: no_orphaned_snapshots=true pinned_refs=1 objects=1 old_sandbox_stopped=true
```

The six observer steps prove the ordering:

1. `SandboxQuiesced`: guest `QUIESCE` completed; lease still present (token 1), no reference, `runs.status = running`.
2. `SnapshotUploaded`: encrypted snapshot uploaded, no `s3_blob_references` row yet, lease still present.
3. `ReferenceRegisteredPending`: exactly one `s3_blob_references` row `pending` (`pinned_until = NULL`), lease still present, call to `PauseRunForHuman` has not happened.
4. `XtDbPauseCommitted`: `runs.status = waiting_human`, `fencing_token = 2`, snapshot pointer stored in `runs`, one `pending` reference; **`run_leases` is still present** (`leases=1`, queue token 1) — no early lease release.
5. `SnapshotPinned`: reference moved `pending -> pinned` with `pinned_until`, queue/lease still unchanged (`leases=1`, token 1) — pin precedes lease release.
6. `LeaseReleased`: only now `run_leases` is deleted; `run_queue.status = paused_waiting_human`, `fencing_token = 2`, `human_wait_expires_at` set, `resume_count = 0`, `attempt = 0`, XTDB `waiting_human/2`.

Additional checks in the same test:

- The uploaded object is encrypted (plaintext markers/session id absent), its size and SHA-256 match the stored pointer, and there is exactly one object under the run snapshot prefix and exactly one `pinned` reference at the end (no orphaned snapshots).
- Replaying `PauseRunForHuman` with the same `transition_id` returns the stored outcome/token and adds no second `run_transitions` row.
- The old node cannot pass `verify_active_worker_lease` or `PrepareRunContext` with fencing token 1 after the pause; its lease row is gone.
- Approval decision emits `run_transitions`/`domain_events`/`audit_events` in XTDB and moves PG `run_queue` to `ready` with `fencing_token = 3`, `resume_count = 1`, `attempt = 0`, `human_wait_expires_at = NULL`, no lease.
- `ClaimRun` on node B reserves PG `claiming`, commits XTDB `queued -> leased` with token 4 and node B, then materializes `run_leases` with node B/token 4; `attempt` stays 0.
- `PrepareRunContext` returns the existing manifest and snapshot pointer, records `context_manifest_events(event_kind = 'run_node_reassigned')` with from-node A to node B under the fencing token ASSERT, and does not mutate the immutable manifest (`context_manifests.assigned_node_id` remains node A).
- A fresh second gVisor sandbox receives the snapshot from S3 (size/SHA-256 checked, decrypted with the subject DEK/AAD, unpacked safely), restores `/workspace/rw` plus transcript/ACP state, and performs an explicit semantic restart: the guest continues from turn 3 to turn 4 in a new process on node B and writes `resumed-by-node-b.txt`; the post-resume export preserves all restored workspace files byte-for-byte and contains the turn-4 transcript entry and ACP state with `node=node-b`, `last_turn=4`. Node A's sandbox is stopped.

### 2. Pre-commit failure compensation and snapshot limits (`pause_failure_before_xtdb_commit_keeps_lease_and_compensates_snapshot`)

- A stale fencing token (0) makes the XTDB `ASSERT` reject `PauseRunForHuman` before commit. The coordinator deletes the pending `s3_blob_references` row and the uploaded object, and leaves the old `run_leases` row, `run_queue.status = leased` token 1 and XTDB `runs.status = running` token 1 intact.

```text
xf8: pre_commit_failure xtdb_committed=false compensated_refs=0 objects=0 lease_present=true run_status=running token=1
```

- A 2 MiB workspace with `disk_mb = 1` is rejected during packing before upload/reference/pause; no object/reference is created and the lease remains active.

```text
xf8: oversize_snapshot_rejected=true lease_present=true refs=0
```

Unit tests in `xfeat-runtime` additionally cover deterministic pack/unpack, `disk_mb` and `max_snapshot_mb` limit errors, and tar path traversal rejection.

### 3. Post-commit failure and Projector fallback (`projector_fallback_pins_snapshot_and_keeps_lease_on_after_commit_failure`)

An injected failure immediately after the XTDB pause commit leaves the snapshot reference `pending` and the old lease active until the Projector fallback runs:

```text
xf8: after_commit_failure xtdb_committed=true run_token=2 snapshot_state=pending lease_present=true queue_status=leased objects=1
xf8: projector_fallback pinned_snapshot=true lease_released=true idempotent_replay=true queue_status=paused_waiting_human
```

`projector_apply_pause_fallback` reads the authoritative `runs` snapshot pointer/status/token, moves the pending reference to `pinned` and only then updates `run_queue` to `paused_waiting_human` + token 2 and deletes the lease; a second call is idempotent (`pinned_rows = 0`, one pinned reference remains).

### 4. Lost-wakeup and rejected-approval branches

- With an approval already `approved` at pause time, `PauseRunForHuman` checks the current approvals inside the XTDB transaction and transitions `running -> queued` with token bump; PG ends at `ready`, `resume_count = 1`, `attempt = 0`, lease deleted, snapshot pinned — no `waiting_human` hang.

```text
xf8: lost_wakeup outcome=queued queue_status=ready resume_count=1 attempt=0 lease_present=false snapshot_pinned=true
```

- With a rejected approval, the pause commits `runs.status = failed`, `tasks.status = failed` (pending approvals are expired), token 2, PG `run_queue = completed` with the lease deleted and the snapshot pinned.

```text
xf8: rejected_approval outcome=failed task_status=failed queue_status=completed lease_present=false snapshot_pinned=true
```

## Outcome

**Go** for `XF-8` DoD on the pinned stack: session recovery on a second node is confirmed with the strict pause/resume order, per-subject encrypted snapshots, two-phase `s3_blob_references` (`pending -> pinned` + Projector fallback), no orphaned snapshots on success or pre-commit failure, no early lease release, idempotent `PauseRunForHuman`, stale-worker rejection, `run_node_reassigned`, and explicit semantic restart in a fresh gVisor sandbox.

Restrictions and remaining `[REQUIRES VERIFICATION]` items:

- **Production control plane (`XF-18`, `XF-22`, `XF-23`, `XF-30`):** the XTDB/PG transitions here are spike prototypes inside `xfeat-worker::control_plane` running as the local PostgreSQL superuser; production must implement them in `xfeat-server` over mTLS gRPC with signed Run-Scoped JWTs, `AuthContext`/RBAC checks, leader-lease governed loops and the real `ApprovalService` (including multiple pending approvals, rejection/escalation and concurrent lost-wakeup races). `ApprovalService.decide` in this spike supports a single pending approval.
- **Real agent adapter (`XF-29`, `XF-35`):** the gVisor guest helper models `/workspace/rw`, transcript JSONL and ACP state; the real `claude_code_cli`/ACP/`stream-json` semantic restart (session resume flags, tool state) remains to be verified with the production `RuntimeAdapter`.
- **Kata and cross-runtime reassignment (`XF-29`, `XF-30`, `XF-51`):** the real sandbox evidence covers gVisor; Kata quiesce/export/restore uses the same `SandboxSession` contract and must be exercised in the worker/chaos suite. The spike reassigns node A -> node B with the same runtime (`gvisor`); a runtime change (`gvisor -> kata`) uses the same `run_node_reassigned` condition and remains to be covered.
- **Snapshot boundary/retention (`XF-44`, `XF-60`):** `max_snapshot_mb` is checked on the uncompressed tar archive before ChaCha20-Poly1305 adds the nonce/tag; production compression and near-boundary behavior need a dedicated check. The spike verifies `pending -> pinned` state and `pinned_until`, not the `S3RetentionGC` race itself.
- **Key management (`XF-25`, `XF-55`):** the test KEK is a fixed throwaway value; production wraps/unwraps subject DEKs through `PgEnvelope`/OpenBao and destroys them on `ERASE` (XF-43). The prototype S3 client is plain HTTP against local SeaweedFS.
- **XTDB topology:** the ephemeral fixture uses `!Local` log/storage and waits for the `Node started` log plus pgwire port rather than `/healthz/ready`; the team Kafka/S3 profile and `/readyz` semantics remain `XF-18`/`XF-30`.

No ADR decision or normative reference schema change was made in this spike.

## Clearance records

Not a clearance task; no clearance record applies.
