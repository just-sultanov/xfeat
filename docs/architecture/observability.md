# Observability, Audit and Reproducibility

## 9. Observability, audit and reproducibility

- **State reconstruction at time `T`:** SQL queries `FOR SYSTEM_TIME AS OF $T FOR VALID_TIME AS OF $V` against XTDB + versioned search in `projection_memory_entries` + the endpoint `GET /v1/runs/{run_id}/context-diff` (comparison of the run's `memory_references` with the current knowledge versions; if a record from `memory_references` has been deleted via `ERASE` and is absent even in `FOR ALL SYSTEM_TIME`, the server checks the ID against `erasure_tombstones` and marks it with the `erased` status).
- **Replay (`POST /v1/runs/{run_id}/replay`, available to roles with the `run:create` permission, but not to `organization_auditor`):**
  - `frozen_context`: reuse of all artifacts pinned in `s3_blob_references`: `prompt_bundle_s3_key`, `skill_bundles_pinned`, `agent_config_snapshot_s3_key`, `effective_sandbox_policy_s3_key`, `workspace_base_bundle_s3_key` (from `context_manifest_events(workspace_base_bundle_registered)`), `sandbox_image_digest`, `workspace_repositories`, as well as `snapshot_system_time` and `snapshot_valid_time` (with the option to also reproduce the recorded `context_manifest_events`). If the source run has `source_erased = true` (the `prompt_bundle` has been crypto-shredded), the server immediately returns **`410 Gone`** (`FROZEN_ARTIFACT_ERASED`) without creating a run.
  - `fresh_context`: the same task and base commits, but with new `snapshot_system_time = now()` and `snapshot_valid_time = now()` and current memory.
- **Reproducibility boundaries:** the platform strictly guarantees reproducible capture of **the input context, the sandbox policy version, the selected images/tools, and a record of actual behavior**; a replay is a re-execution with the recorded inputs, not a guarantee of identical LLM output (PTY asciicast v2 + A2UI events + artifacts), but does not guarantee bit-for-bit determinism of cloud LLMs, external internet resources, and ANN order after a change of `embedding_model` or during asynchronous `Embedder lag` (a freshly promoted record is immediately visible in FTS, and in HNSW only after the `Embedder` batch completes).
- **Service telemetry:** `tracing` → OTLP (Prometheus / Grafana / Tempo), without logging PII or secrets. Base Control Plane endpoints: `GET /readyz` reflects the active `leader_leases` heartbeats (200 only while this replica holds a valid lease, 503 otherwise); `GET /metrics` exposes low-cardinality Prometheus text counters/gauges without tenant UUID labels (`xfeat_leader_*`, `xfeat_projector_*` including `xfeat_projector_erased_skip_total`, `xfeat_reconciler_*`). Full OTLP integration belongs to `XF-57`.

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
