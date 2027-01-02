# Cargo Workspace Structure, API Contracts and Stack

## 10. Cargo Workspace structure, API contracts and stack

### 10.1. Repository structure (Cargo Workspace)

```text
xfeat/
├── mise.toml                       # Unified toolchain management (Rust, Zig, wasm-opt, protoc, sqlx-cli, cargo-deny), env and mise tasks
├── fnox.toml                       # Configuration of dev/CI secrets and variables (integration with mise; no secrets in git)
├── rust-toolchain.toml             # Exact pin: Rust 1.100.1 stable + nightly-2026-12-20 for xfeat-web WASM
├── deny.toml                       # License/vulnerability audit with cargo-deny (XF-59)
├── mise-tasks/                     # File-based mise tasks (FFI/WASM builds, dev stack, migrations, typos:lint, CI; no Makefile/justfile)
├── docs/
│   └── glossary.md                 # Canonical glossary of full names and forbidden synonyms (checked in CI)
├── Cargo.toml                      # Workspace (Rust 1.100.1 stable, pinned in rust-toolchain.toml; nightly-2026-12-20 for xfeat-web WASM; exact Cargo.lock for GPUI 0.3.0)
├── crates/
│   ├── xfeat/                      # Root CLI crate (xfeat profile|task|run|repository|node|login; short alias: xf)
│   ├── xfeat-core/                 # Domain entities, UUIDv7, statuses, SandboxPolicy, ChangeSet, canonical names, errors
│   ├── xfeat-proto/                # REST/WSS CBOR contracts, Protobuf gRPC WorkerService, MCP, A2UI DTOs
│   ├── xfeat-xtdb/                 # Thin XtdbClient (tokio-postgres + deadpool), cross-database name prohibition validator
│   ├── xfeat-pg/                   # sqlx migrations, FORCE RLS (32 tables), roles/GRANT/SECURITY DEFINER/triggers, versioned pgvector 1.0 partitions, team_memberships, organization_invitations, bff_sessions, local_bootstrap_tokens, local_user_credentials, user_device_tokens, bootstrap_idempotency_keys
│   ├── xfeat-store/                # DomainStore/OperationalStore/BlobStore traits, SeaweedFS + s3_blob_references
│   ├── xfeat-secrets/              # SecretBackend trait (PgEnvelopeSecretBackend, OpenBao, fnox), Secretless Proxy (BASE_URL/CA + DNS-pinning), SSH Signing Proxy, masker
│   ├── xfeat-git/                  # Node mirror cache, CoW materialization of ro/rw, local Git gateway, import of groups and meta-repositories
│   ├── xfeat-sandbox/              # SandboxDriver trait (Kata, gVisor, libkrun/sbx/Podman, Windows WHP) + SandboxPolicy and isolation_tier validator
│   ├── xfeat-runtime/              # RuntimeAdapter trait (ACP, stream-json, PTY), SKILL.md/APM skill projector, local MCP
│   ├── xfeat-server/               # Library core (lib.rs) + Control Plane binary (axum REST/WS, tonic gRPC, AuthProvider oidc/local, Projector, Reconciler, Approvals, Webhooks, LiveHub)
│   ├── xfeat-worker/               # Independent cross-platform Worker Node daemon (Linux/macOS/Windows, 1 process = 1 server, enrollment, claim, pause/resume, supervisor)
│   ├── xfeat-ui-state/             # View-models, per-profile stores (ConnectionProfile), REST/WSS CBOR client with Idempotency-Key and X-Min-Tx-Id (tested without GPU)
│   ├── xfeat-ui-a2ui/              # Pure (UI-agnostic, no GPUI) A2UI parser/validator (0.9.1 production; protocol 1.0 — Release Candidate), Markdown/URL sanitization and DTOs (reused in Fallback Plan B1)
│   ├── xfeat-ui-term/              # Pure (UI-agnostic, no GPUI) TerminalEmulator trait + libghostty-vt 1.0 (C FFI / WASM, reused in Fallback Plan B1)
│   ├── xfeat-ui/                   # Shared GPUI screens, GPUI TerminalView, A2UI GPUI widgets, pre-1.0 GPUI API isolation adapter and PlatformBridge
│   ├── xfeat-desktop/              # Thin Desktop GPUI client (macOS/Linux/Windows, ConnectionProfile, packaging/signing/auto-update; no embedded DB or worker)
│   └── xfeat-web/                  # Thin Web GPUI client (wasm32-unknown-unknown + WebGPU/WebGL2, COOP/COEP)
├── deploy/
│   ├── docker-compose.dev.yml      # Dev stack: XTDB 2.2.1 + Kafka, PG 19 + pgvector 1.0, SeaweedFS 4.x, Keycloak 26.8.x, Caddy (COOP/COEP)
│   ├── docker-compose.single-node.yml # [planned, XF-54; not yet present in repository] Lightweight single profile (VPS / local machine): xfeat-server (local auth), XTDB !Local (without Kafka), PG 19, SeaweedFS, Caddy
│   └── openbao/                    # [planned, XF-55; not yet present in repository] Enterprise OpenBao configuration (Transit + Dynamic Secrets)
└── tests/                          # Integration tests: concurrency, cross-tenant RLS/XTDB, time-travel, ERASE, SSRF, A2UI security
```

**Naming conventions:** configuration files in repositories — `xfeat.toml`, `xfeat-agent.toml`; environment variables — `XFEAT_*`; Secretless Proxy placeholders — `__XFEAT_SECRET_REFERENCE_<N>__`; S3 buckets — `xfeat-blobs`, `xfeat-xtdb`, `xfeat-audit-worm` (WORM Object Lock + minimized append-only Erasure Ledger; UUIDs/hashes may remain pseudonymous PII); PostgreSQL roles — `xfeat_owner` (schema and migrations owner), `xfeat_app` (API), `xfeat_projector` (background loops), `xfeat_admin` (provisioning saga). Host-side Git gateway and SSH signing production names are `xfeat-git-gateway-hook`, `xfeat-git-gateway.conf`, `XFEAT_GIT_GATEWAY_CONFIG`, `xfeat-git-push.lock`, `xfeat-gpg-ssh-program` (`/usr/libexec/xfeat/xfeat-gpg-ssh-program`) and `xfeat-vsock-client` (`/usr/libexec/xfeat/xfeat-vsock-client`); Git configuration uses `gpg.format=ssh`, `gpg.ssh.program=/usr/libexec/xfeat/xfeat-gpg-ssh-program` and `user.signingkey=xfeat-ssh-signing-proxy`, while `XFEAT_TARGET_REFERENCE`, `XFEAT_SSH_PROXY_SOCKET`, `XFEAT_SSH_PROXY_VSOCK_PORT` and `XFEAT_SSH_PROXY_VSOCK_CLIENT` remain production names and no private key enters the guest. `xf7-*` and `XFEAT_XF7_*` are prohibited as production contracts (only explicit old-to-new replacement, prototype/historical or prohibition context); `xf7-sandbox-test` is prototype-only until #208. See ADR-0023.

**Repository management (DevEx):** all toolchains, environment variables, dev secrets and build/test/CI commands are managed exclusively via **`mise`** (`mise.toml`, `mise-tasks/`) and **`fnox`** (`fnox.toml`). Use `mise run <task>` for repository commands (discover them with `mise tasks --no-global`) and `mise exec -- <tool> ...` only for one-off invocations of pinned tools without a task; direct calls to `cargo`, `rustc`, `fnox`, `apm`, `protoc`, `sqlx` or linters are not part of the workflow. Use of `Makefile`, `justfile` and third-party task runners is prohibited.

### 10.2. Key v1 API contracts

**REST API (`xfeat-server`, prefix `/v1`):**

- `GET /v1/auth/login`, `GET /v1/auth/callback`, `POST /v1/auth/refresh`, `POST /v1/auth/logout`, `GET /v1/auth/session`, `POST /v1/auth/local/bootstrap`, `POST /v1/auth/local/login`, `POST /v1/auth/local/accept-invitation`, `POST /v1/auth/local/password`, `POST/GET/DELETE /v1/auth/device-tokens`, `DELETE /v1/auth/device-tokens/{token_id}`, `POST /v1/ws-tickets` (Web BFF OIDC + built-in `local` sign-in for the single server + CSRF + one-time WS ticket)
- `GET/POST /v1/organizations`, `GET/PATCH /v1/organizations/{organization_id}`, `GET/POST /v1/organizations/{organization_id}/children`, `PATCH /v1/organizations/{organization_id}/policy-floor` (bootstrap, child organizations and the top-level policy floor)
- `POST/GET/DELETE /v1/organizations/{organization_id}/invitations`, `POST /v1/invitations/{token}/accept` (organization onboarding and invitations)
- `GET/POST /v1/organizations/{organization_id}/memberships`, `PATCH/DELETE /v1/organizations/{organization_id}/memberships/{user_id}`, `GET/POST /v1/projects/{project_id}/memberships`, `PATCH/DELETE /v1/projects/{project_id}/memberships/{user_id}`, `GET/PATCH /v1/me/profile`, `GET/POST /v1/agent-grants`, `DELETE /v1/agent-grants/{grant_id}` (IAM management, project roles and agent grants)
- `GET/POST /v1/projects`, `GET/PATCH/DELETE /v1/projects/{project_id}`, `GET /v1/projects/{project_id}/effective-policy` (project lifecycle and `SandboxPolicy`). `Project` always includes required `require_signed_commits` boolean with response property `default: false`; `CreateProjectRequest` and `UpdateProjectRequest` accept optional nullable `require_signed_commits` with OpenAPI 3.1 type `[boolean, "null"]` and no YAML `default` keyword (create omitted or `null` → `false`; update omitted or `null` → unchanged). The field source is the XTDB `projects` document; it is server-side only, writable on create by `organization_admin+` and on update by `project_admin+` on the project or `organization_admin+`; gateway configuration, environment and guest input cannot override it. Runtime enforcement, server acceptance/persistence and new or updated Rust contract tests are owned by #202 (not implemented in #192).
- `GET/POST /v1/tasks`, `GET/PATCH/DELETE /v1/tasks/{task_id}`, `POST /v1/tasks/{task_id}/dependencies`, `DELETE /v1/tasks/{task_id}/dependencies/{blocked_by_task_id}`
- `POST/GET /v1/tasks/{task_id}/runs`, `GET /v1/runs`, `GET /v1/runs/{run_id}`, `POST /v1/runs/{run_id}/cancel`, `POST /v1/runs/{run_id}/replay`
- `GET /v1/runs/{run_id}/manifest`, `GET /v1/runs/{run_id}/manifest-events`, `GET /v1/runs/{run_id}/context-diff`, `GET /v1/runs/{run_id}/pty-recording`
- `POST /v1/runs/{run_id}/delegations`, `POST /v1/runs/{run_id}/repository-access-requests`, `POST /v1/runs/{run_id}/surfaces` (proxying of the worker's local MCP to the Control Plane with validation of the Run-Scoped JWT and `fencing_token`)
- `GET /v1/approvals`, `POST /v1/approvals/{approval_id}/decide` (trusted server-side approvals)
- `GET/POST /v1/memory`, `PATCH /v1/memory/{memory_id}`, `POST /v1/memory/search`, `POST /v1/memory/{memory_id}/promote`
- `GET /v1/time-travel/snapshot?system_time=...&valid_time=...&project_id=...`
- `GET/POST /v1/teams`, `GET/PATCH /v1/teams/{team_id}`, `GET /v1/teams/tree`, `GET/POST/DELETE /v1/teams/{team_id}/members` (optional `parent_team_id` hierarchy up to 5 levels, team membership, effective inherited skills and aggregate quotas), `GET/POST /v1/agents`, `GET/PATCH/DELETE /v1/agents/{agent_id}`, `GET /v1/agents/catalog`, `POST /v1/agents/{agent_id}/sync-gitops`, `GET/POST /v1/skill-bundles`
- `GET/POST /v1/repositories`, `PATCH /v1/repositories/{repository_id}`, `POST /v1/repositories/import`, `GET/POST /v1/repository-dependencies`, `DELETE /v1/repository-dependencies/{repository_dependency_id}`, `GET/POST /v1/products`
- `GET /v1/change-sets/{change_set_id}`, `GET /v1/tasks/{task_id}/change-sets`
- `POST /v1/nodes/join-tokens`, `GET /v1/nodes`, `PATCH/DELETE /v1/nodes/{node_id}` (registry of `worker_nodes`)
- `GET /v1/secrets` (metadata and IDs only, without values), `PUT/DELETE /v1/secrets/{secret_id}`; `GET /v1/me/provider-credentials`, `PUT/DELETE /v1/me/provider-credentials/{credential_id}`
- `PUT/GET /v1/budgets`, `GET/POST /v1/webhooks`, `DELETE /v1/webhooks/{webhook_id}`, `GET /v1/webhooks/{webhook_id}/deliveries`, `POST /v1/webhooks/inbound/{inbound_token}`
- `POST /v1/erasure-requests` (for `organization_purge` the server creates a request via `mark_organization_purging()`, then the trusted purge orchestrator extracts `worker_cache_kms_key_reference` from XTDB and persists it via `record_organization_xtdb_storage_kms_key_reference(UUID, TEXT)` for the XTDB storage key and `record_organization_worker_cache_kms_key_reference(UUID, TEXT)` for the worker cache DEK before `ERASE` under a signed `xfeat_admin` principal; the public request body/`xfeat_app` cannot set the key reference), `GET /v1/erasure-requests/{erasure_request_id}` (returns `controlled_scope`, `external_actions`, `retention_exceptions`, stage receipts and reason codes; `completed` means completion of the XFeat-controlled scope only), `GET /v1/audit-events`

**Mandatory machine-checkable form of contracts (norm v1.0, not a wish):** the list of routes above is only a catalog. Before implementation an endpoint must have an OpenAPI 3.1 operation: request/response schema, required/nullable fields, enums, pagination/cursor, sorting/filter limits, auth scopes, tenant/project policy, idempotency semantics, rate-limit class, error codes, audit action and compatibility policy. `xfeat-proto` contains compatible Protobuf messages for WorkerService, CBOR JSON Schema for WebSocket and MCP tool schemas. Unknown fields are handled according to an explicit version policy; dangerous fields are never ignored silently. All contracts are versioned and verified by contract tests between server, worker and clients. The single source of truth is `api/openapi.yaml`, `proto/` and `schemas/websocket/`, with future MCP tool schemas added under `schemas/` once they exist, and the Markdown catalog is generated/reconciled against them. For XF-27, #192 declares the `projects.require_signed_commits` field in `api/openapi.yaml`; server-side project create/update acceptance and persistence, gateway runtime enforcement and new or updated Rust contract tests for the project schemas and future `RunGitPolicySnapshot` are owned by #202. Future `RunGitPolicySnapshot` Protobuf fields are owned by #199/#201/#202 with contract tests; the existing `FetchRunSecrets`/`RunSecret` `git_gateway` delivery mode and `PlatformEgressPolicySnapshot` are reused; the Markdown lists are catalogs only and never the contract.

**Unified error format:** `{ "error": { "code": "STABLE_MACHINE_CODE", "message": "safe human-readable message", "retryable": false, "request_id": "...", "details": {} } }`. `details` contains no secrets/PII and may be empty. HTTP status does not replace `error.code`. For a stale read the documented `504` + `X-Stale-Read` is used; an idempotency conflict with a different `request_hash` — `409`; a missing/erased frozen artifact — `410`; a policy denial — `403` or `422` according to the error catalog. The pagination cursor is signed and bound to the user/organization/filter; maximum page size, payload size and request timeout have explicit caps.

**WebSocket (`/v1/ws`, binary CBOR, authentication via a one-time `WS-ticket` from `POST /v1/ws-tickets`):**

- Server → Client: `run_event`, `notification { kind, approval_id?, run_id?, project_id? }` (user/project level for background approvals), `pty_out { seq, ts_ms, bytes }`, `pty_gap`, `a2ui_surface { surface_id, trust_level, jsonl }`
- Client → Server: `subscribe { run_id }`, `unsubscribe { run_id }`, `pty_in { bytes }`, `pty_resize { cols, rows }`, `a2ui_action { surface_id, action_id, approval_id?, payload }`

**gRPC (`WorkerService`, mTLS, outgoing connection from the node):**

- `EnrollNode`, `RenewNodeCert`, `HeartbeatNode`, `ClaimRun`, `PrepareRunContext`, `RegisterWorkspaceBaseBundle`, `ExtendLease`, `PauseRunForHuman`, `ReportRunTransition`, `ReserveBudget`, `ExtendBudgetReservation`, `CommitUsage`, `FetchRunSecrets`, `GetArtifactUploadUrl`, `UploadArtifactChunk`, `StreamRunIO`. `RunGitPolicySnapshot` is a host-side worker-contract extension owned by the implementing child (#199/#201/#202), not a new human API.

**Local scoped MCP server (for external CLI agents inside the sandbox; proxies requests to `xfeat-server` over HTTPS REST v1 with Run-Scoped JWT + `fencing_token`):**

- `memory.search`, `memory.propose`, `task.create_subtask`, `task.delegate_to_team_agent`, `agent.catalog_search`, `ui.render_surface`, `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
