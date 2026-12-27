# 7. Traceability Matrix: API, Background Processes, and Contours → Task

| Contour / Endpoint / Background process | Owner (Task) | Coordination / Key invariant |
| --- | --- | --- |
| `GET /v1/auth/login`, `/callback`, `POST /refresh`, `/logout`, `GET /session`, `POST /v1/auth/local/bootstrap`, `/local/login`, `/local/accept-invitation`, `/local/password`, `/device-tokens`, `POST /v1/ws-tickets` | `XF-19` | `AuthProvider` (`oidc` + `local`), `SECURITY DEFINER` access to `local_bootstrap_tokens`/`local_user_credentials`/`user_device_tokens`/`bff_sessions`, `HttpOnly; Secure; SameSite=Strict`, `Origin` + `X-CSRF-Token`, brute-force/Argon2id protection, one-time `WS-ticket` |
| `POST/GET/PATCH /v1/organizations`, `POST/GET /children`, `PATCH /{id}/policy-floor` | `XF-21` | `bootstrap_idempotency_keys`, saga `provisioning → active`, `update_organization_settings()` and `update_child_policy_floor()` |
| `POST/GET/DELETE /v1/organizations/{id}/invitations`, `POST /v1/invitations/{token}/accept` | `XF-21` | `organization_invitations` + `invitation_token_lookup`, `bootstrap_idempotency_keys` |
| `/v1/organizations/{id}/memberships`, `/v1/projects/{id}/memberships`, `/v1/me/profile`, `/v1/agent-grants` | `XF-20` | `FORCE RLS`, trigger-based cleanup and prohibition of inserting project `auditor` roles |
| `POST/GET/PATCH/DELETE /v1/projects`, `GET /v1/projects/{id}/effective-policy` | `XF-21` | Floor `parent_organization → organization → project → agent` |
| `POST/GET/PATCH /v1/teams`, `GET/POST/DELETE /v1/teams/{id}/members` | `XF-21` (base), `XF-37` (the `/tree` tree) | `team_memberships` under `FORCE RLS`; ACL without bypassing `team_closure`, DAG via `dag_versions` |
| `POST/GET/PATCH /v1/agents`, `GET /v1/agents/catalog`, `POST /{id}/sync-gitops`, `/v1/skill-bundles` | `XF-21` (base), `XF-37` (catalog/GitOps/skills) | `owner_team_id`, nullable `project_id`, `team_role='lead'` of the owner team, `skill_bundles_pinned_json` |
| `POST/GET/PATCH /v1/tasks`, `POST/DELETE /dependencies`, `POST/GET /runs`, `GET /runs/{id}`, `POST /cancel` | `XF-21`, `XF-23` (`/cancel` → `run_leases`) | `effective_node_selector_json`, DAG acyclicity (`dag_versions`), `domain_events`+`audit_events` |
| `GET /v1/runs/{id}/manifest`, `/manifest-events`, `/context-diff`, `POST /replay` | `XF-21` (base `/manifest`), `XF-31` (full) | `context_manifests` + pinned S3 artifacts + `410 Gone` (`FROZEN_ARTIFACT_ERASED`) |
| `WSS /v1/ws` (CBOR), `PtyHub`, `A2uiBroker`, `GET /v1/runs/{id}/pty-recording` | `XF-38` (WSS/PTY), `XF-39` (`A2uiBroker`) | One-time `WS-ticket`, `subscribe`/`unsubscribe`, `notification`, `pty_gap`, asciicast v2 (closed for `viewer`) |
| `GET /v1/approvals`, `POST /v1/approvals/{id}/decide` | `XF-23` (core + lost-wakeup + resume), `XF-39` (A2UI + escalation) | `team_memberships (lead)` + RBAC on `target_project_id`, self-approval prohibited |
| `POST/GET/PATCH /v1/memory`, `POST /search`, `POST /{id}/promote`, `GET /v1/time-travel/snapshot` | `XF-31` | Versioned partitioned `projection_memory_entries` (`extensions.vector`, index names ≤ 49 B) + XTDB `AS OF` |
| `/v1/repositories`, `/import`, `/repository-dependencies`, `/products`, `/change-sets` | `XF-32`, `XF-34` | SSRF protection, DAG `merge_order`, `change_sets.project_id` + ACL filtering |
| Local scoped `MCP` + `POST /v1/runs/{id}/{delegations,repository-access-requests,surfaces}` | `XF-33`, `XF-34`, `XF-37`, `XF-39` | Proxying into `xfeat-server` with Run-Scoped JWT + `fencing_token` + `strict_snapshot` |
| `POST /v1/nodes/join-tokens`, `GET/PATCH/DELETE /v1/nodes`, gRPC `WorkerService` (incl. `HeartbeatNode`, `GetArtifactUploadUrl`, `StreamRunIO`, `RegisterWorkspaceBaseBundle`, `ExtendBudgetReservation`) | `XF-22`, `XF-23` (`PauseRunForHuman`, `GetArtifactUploadUrl`, `StreamRunIO` cancel), `XF-28` (`ExtendLease`), `XF-25` (`FetchRunSecrets`), `XF-34` (`RegisterWorkspaceBaseBundle`), `XF-38` (`StreamRunIO` PTY/A2UI), `XF-40` (`ReserveBudget`/`ExtendBudgetReservation`/`CommitUsage`), `XF-51` (`UploadArtifactChunk`) | mTLS + `RenewNodeCert`, `HeartbeatNode` without the right to change protected fields, `isolation_tier_rank >=`, `fencing_token` via XTDB + active lease in PG (except `CommitUsage`: stored reservation and `usage_events.fencing_token`) |
| `GET /v1/secrets`, `PUT/DELETE /v1/secrets/{id}`, `GET /v1/me/provider-credentials`, `PUT/DELETE /v1/me/provider-credentials/{id}` | `XF-25`, `XF-36` | Separate AADs, reference check on `DELETE` (`409`), corporate secrets prohibited on `personal_local` |
| `PUT/GET /v1/budgets` | `XF-40` | `ORDER BY id ASC FOR UPDATE`, `reserved_budget_ids`, `committed_late` |
| `POST/GET/DELETE /v1/webhooks`, `GET /{id}/deliveries`, `POST /v1/webhooks/inbound/{token}` | `XF-42` | `is_global` + IP-pinning + port 443 + redirects prohibited, outbox in `Projector` |
| `POST /v1/erasure-requests`, `GET /v1/erasure-requests/{id}`, `GET /v1/audit-events` | `XF-21` (audit), `XF-43` (ERASE) | Data Map discovery, minimized Erasure Ledger with classification of potentially pseudonymous personal data (`requested`/`completed`), `erasure_tombstones`, crypto-shredding |
| Single leader `leader_leases` + `/readyz` + `Projector` + `Reconciler` | `XF-18` (+ plugins `XF-31`/`XF-32`/`XF-37`/`XF-42`/`XF-43`) | `leader_leases` (TTL 15 s), concurrent traversal of `active`/`purging`, failover test |
| Background `Embedder` (`projection_memory_entries`) | `XF-31` | Under `leader_leases` and `xfeat_projector`, zero-downtime re-embedder |
| Background `LeaseReaper` + `ClaimReconciler` | `XF-23` | Under `leader_leases`, interval 3 s, `leader_lease_ttl = 15 s`, `run_lease_ttl = 25 s`, `claim_expires_at = 15 s` |
| Background `WormAuditExporter` | `XF-17` | Under `leader_leases`, hash chain over `(tx_id, _id)` + Ed25519 + rotation |
| Background `ApprovalEscalator` | `XF-39` | Under `leader_leases`, RBAC check on `target_project_id` |
| Background `UsageEventReaper` | `XF-40` | Under `leader_leases`, release via `reserved_budget_ids` |
| Background `WebhookDispatcher` | `XF-42` | Under `leader_leases`, outbox `webhook_deliveries` |
| Background `S3RetentionGC` and `OperationalTTLGC` | `XF-44` | Under `leader_leases`, `pg_advisory_xact_lock`, `ERASE` for `idempotency_records` |
| Worker `LRU Disk GC` and per-org caching proxy | `XF-52` | Locally on the node (> 80% disk), cache isolation by `organization_id` |
| Key management (JWT, mTLS CA, SSH bot, WORM Ed25519, KEK) | `XF-19`, `XF-22`, `XF-25`, `XF-27`, `XF-17`, `XF-55` | Zero-downtime rotation, zeroize, separate AADs |
| Metrics / OTel (`xfeat_projector_*` and OTLP stack) | `XF-18` (base metrics), `XF-57` (full OTLP) | No personal data or secrets |
| Production deploy, OCI images, migrations, backup & restore-drill | `XF-60` | Active-Standby + `/readyz` based on `leader_leases`, digest pinning, `team: RPO ≤ 5 min / RTO ≤ 30 min`; `single-node: RPO ≤ 5 min` only with independent continuous backup of PG WAL + XTDB !Local log; otherwise displayed RPO = last successful backup point and the product must not advertise machine-loss protection |

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
