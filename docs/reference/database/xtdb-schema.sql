-- ============================================================================
-- XFeat canonical XTDB 2.2.1 schema (database organization_<uuid_with_underscores>)
-- Reference SQL/record schema extracted from the technical specification, §5.3.
-- Source: XFeat technical specification v1, revision 7 (2026-12-26).
--
-- NOTE ON TYPES IN XTDB 2.2 (verified on XTDB 2.2.1):
-- XTDB 2.2.1 has no JSON type. Nested structures and identifier lists stay
-- JSON-encoded VARCHAR strings (payload, sandbox_policy, metadata, response,
-- response_body, skill_bundles_pinned, workspace_repositories,
-- memory_references, secret_ids_bound, entries), parsed with serde_json in
-- Rust. The field name is the same domain name across XTDB, PostgreSQL, API
-- and docs; storage representation is documented here and by column types. Simple string arrays (tags,
-- secret_names_bound) are stored as native VARCHAR arrays and map to
-- Vec<String>; numeric arrays map to Vec<i64>. Native RECORD values cast to
-- VARCHAR as EDN-like text, and native UUID arrays are reported by pgwire as
-- json (OID 114), so neither is used in JSON contracts. Parameterized SQL
-- binds text parameters with explicit casts ($1::UUID, $1::TIMESTAMPTZ,
-- $1::BIGINT); binary Rust parameters for those types are rejected by XTDB
-- pgwire. In the examples below
-- organization_member_id = 0193f1a0-4100-7000-8000-000000000001 is
-- deliberately different from the global PG
-- users.id = 0193f1a0-4000-7000-8000-000000000001.
--
-- Human-readable string literal values in the record examples have been
-- translated to English for this reference; all SQL statements, keys,
-- identifiers, enum values, UUID examples and numbers are verbatim.
-- ============================================================================

-- Connecting the isolated organization database (always with the FULL UUID in path/prefix to exclude a UUIDv7 collision!).
-- !Local is used in the lightweight single profile (single-node, without Kafka); in the team cluster and for DR a replicated log is used, e.g. Kafka.
-- In shared_cluster isolation is provided by the XtdbClient validator or an external pgwire router with a database allowlist;
-- for physical isolation a dedicated_cluster is used.
-- In single-node !Local is used (log: !Local / storage: !Local with per-database paths); in the team cluster — !Kafka with separate topics per database.
-- The content of $$...$$ must be valid YAML; ATTACH DATABASE accepts only critical, externalSource, log, mode, partitions and storage.
-- diskCache is node-level (required for storage: !Remote, shared across databases, not removed by DETACH).
-- DETACH is asynchronous and does not delete S3 objects or Kafka topics; purge must delete the prefix and topics after confirmed teardown.
-- A failed open during ATTACH is a fatal ingestion error on the primary source log; preflight storage/log reachability before ATTACH.
-- DEVELOPMENT-ONLY CAVEAT: autoCreateTopic: true (below) is valid only for the single-broker development stack
-- (deploy/xtdb/config.yaml, Kafka 4.4.0); auto-created topics are unreplicated (replication factor 1).
-- Production (XF-60) must pre-create the source and replica topics with exactly one partition each,
-- replication factor >= 3, min.insync.replicas > 1, unclean.leader.election.enable=false, LogAppendTime,
-- and retention sized for backups. Do not use this dev-only topic setting as a production-ready configuration (D9).
ATTACH DATABASE organization_0193f1a0_0000_7000_8000_000000000001 WITH $$
  log: !Kafka
    cluster: 'kafkaCluster'
    topic: 'xtdb-organization-0193f1a0-0000-7000-8000-000000000001'
    replicaTopic: 'xtdb-organization-0193f1a0-0000-7000-8000-000000000001-replica'
    autoCreateTopic: true
  storage: !Remote
    objectStore: !S3
      bucket: 'xfeat-xtdb'
      prefix: 'organizations/0193f1a0-0000-7000-8000-000000000001'
      remote: 's3Remote'
      endpoint: 'http://seaweedfs:8333'
      region: 'us-east-1'
      pathStyleAccessEnabled: true
$$;

-- organization_controls (one control document per organization database; created by the provisioning saga).
-- The trusted organization_purge orchestrator reads the opaque KMS key references BEFORE XTDB ERASE
-- and persists them via record_organization_xtdb_storage_kms_key_reference()/record_organization_worker_cache_kms_key_reference();
-- the document must never contain key material.
INSERT INTO organization_controls RECORDS {
    _id: 'organization:0193f1a0-0000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    xtdb_storage_kms_key_reference: 'kms://xtdb/storage/0193f1a0-0000-7000-8000-000000000001',
    worker_cache_kms_key_reference: NULL,
    cache_epoch: 0::BIGINT
};

-- projects (project domain entity with a project-level SandboxPolicy and lifecycle)
-- status IN ('active', 'archived')
-- SandboxPolicy merge: parent_organization -> organization -> project -> agent works strictly as strengthening (floor);
-- a child level cannot weaken the parent's required_isolation_tier, egress_allowlist or resource limits.
INSERT INTO projects RECORDS {
    _id: UUID '0193f1a0-2000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    owner_team_id: UUID '0193f1a0-1500-7000-8000-000000000001',
    slug: 'endpoint-core',
    display_name: 'Endpoint Agent Core',
    status: 'active',
    require_attested_sandbox: true, -- true forbids routing project tasks to unattested personal_local nodes
    require_signed_commits: false, -- XTDB projects is the server-side authority; default false; create requires organization_admin+; update requires project_admin+ on the project or organization_admin+ through the project API; copied into RunGitPolicySnapshot; runtime enforcement #202
    sandbox_policy: '{"isolation":{"required_isolation_tier":"microvm","allow_nested_docker":false},"network":{"default":"deny","egress_allowlist":["api.anthropic.com:443","git.internal:443"]},"resources":{"cpu_cores":4,"memory_mb":8192,"pids_limit":256}}',
    created_by_organization_member_id: UUID '0193f1a0-4100-7000-8000-000000000001'
};

-- PRIVACY NOTE (GDPR / WORM): in all subject fields in XTDB and audit_events
-- it is NOT the global users.id (PG) that is stored, but the per-organization opaque organization_member_id
-- (OrganizationMemberId type from organization_user_profiles, e.g. 0193f1a0-4100-... with users.id = 0193f1a0-4000-...).
-- On GDPR ERASE, destruction of the binding (user_id <-> organization_member_id) and pseudonym_salt in PG
-- reduces direct linkability, but does NOT prove anonymization of XTDB/WORM S3 records;
-- UUID/HMAC/metadata combinations remain potentially pseudonymous personal data until privacy/legal assessment.

-- idempotency_records (transactional idempotency of domain mutations in XTDB without dual write with PG;
-- _id = 'sha256:' || hex(sha256(organization_id || ':' || principal_id || ':' || method || ':' || path || ':' || idempotency_key))
INSERT INTO idempotency_records RECORDS {
    _id: 'sha256:9f86d081...',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    principal_id: 'member:0193f1a0-4100-7000-8000-000000000001', -- member:<organization_member_id>
    method: 'POST',
    path: '/v1/tasks',
    request_hash: 'sha256:e3b0c442...',
    result_entity_type: 'task',
    result_entity_id: UUID '0193f1a1-1000-7000-8000-000000000001',
    response_status: 201,
    response_body: '{"id":"0193f1a1-1000-7000-8000-000000000001","status":"ready"}',
    expires_at: TIMESTAMP '2026-12-25T10:00:00.000000Z'
};

-- tasks: status IN ('draft','ready','in_progress','blocked','in_review','failed','done','cancelled')
INSERT INTO tasks RECORDS {
    _id: UUID '0193f1a1-1000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001',
    parent_task_id: NULL,
    title: 'Add webhook signature verification',
    description: 'Implement HMAC-SHA256 validation...', -- Markdown
    status: 'ready',
    priority: 20,
    assigned_agent_id: UUID '0193f1a0-3000-7000-8000-000000000001',
    node_selector: '{"required_scope":"shared_organization","required_isolation_tier":"microvm","allowed_sandbox_runtimes":["kata"],"agent_runtime_kind":"claude_code_cli"}',
    retry_on_agent_error: false, -- when true, agent failure is retried via the retry loop (attempt++/backoff) up to max_attempts; default is false
    created_by_organization_member_id: UUID '0193f1a0-4100-7000-8000-000000000001',
    version: 1
};

-- task_dependencies (acyclic DAG; path check in the transaction that adds the edge)
INSERT INTO task_dependencies RECORDS {
    _id: '0193f1a1-1000-7000-8000-000000000002:0193f1a1-1000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001',
    task_id: UUID '0193f1a1-1000-7000-8000-000000000002',
    blocked_by_task_id: UUID '0193f1a1-1000-7000-8000-000000000001'
};

-- teams (engineering teams of the organization; optional parent_team_id hierarchy up to 5 levels without cycles)
-- The full roster of team members and leads is stored in PG IAM SSoT: team_memberships(organization_id, team_id, user_id, team_role IN ('team_lead', 'team_member')).
INSERT INTO teams RECORDS {
    _id: UUID '0193f1a0-1500-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    parent_team_id: NULL, -- optional UUID of the parent team/unit (NULL = root team; up to 5 levels, depth <= 4)
    slug: 'agents-core',
    display_name: 'Agents Core Team (C++/Rust)',
    default_skill_bundles: '[{"skill_bundle_id":"0193f1a0-1600-7000-8000-000000000001","slug":"rust-best-practices","version":"1.2.0"}]', -- inherited by child teams top-down
    approval_escalation_timeout_sec: 14400 -- optional timeout for approval escalation to team_role = 'team_lead' of the parent team (in team_memberships)
};

-- skill_bundles (versioned bundles of SKILL.md / APM skills)
INSERT INTO skill_bundles RECORDS {
    _id: UUID '0193f1a0-1600-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    owner_team_id: UUID '0193f1a0-1500-7000-8000-000000000001',
    slug: 'rust-best-practices',
    version: '1.2.0',
    bundle_s3_key: 'organizations/0193f1a0.../skills/rust-best-practices-1.2.0.tar.zst',
    bundle_sha256: 'b4c5d6...',
    bundle_size_bytes: 18432
};

-- agents (team agent profiles / harnesses; project_id is optional:
-- NULL = team-wide multi-project profile, UUID = profile bound to a specific project)
INSERT INTO agents RECORDS {
    _id: UUID '0193f1a0-3000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    owner_team_id: UUID '0193f1a0-1500-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001', -- nullable (NULL for a team-wide profile)
    name: 'agents-core-rust-engineer',
    profile_version: 3,
    gitops_source_url: 'https://git.example.com/acme/agent-profiles/agents-core',
    agent_runtime_kind: 'claude_code_cli', -- claude_code_cli | codex_cli | opencode_cli | pi_cli | antigravity_cli | acp_generic | mock_deterministic
    model_id: 'claude-sonnet-4-6',
    sandbox_image: 'registry.local/xfeat-agent-rust:1.100',
    node_selector: '{"required_scope":"shared_organization","required_isolation_tier":"microvm","allowed_sandbox_runtimes":["kata"]}',
    sandbox_policy: '{"isolation":{"required_isolation_tier":"microvm","allow_nested_docker":false},"network":{"default":"deny","egress_allowlist":["api.anthropic.com:443","git.internal:443"]},"resources":{"cpu_cores":2,"memory_mb":4096,"disk_mb":10240,"pids_limit":256}}',
    skill_references: '[{"skill_bundle_id":"0193f1a0-1600-7000-8000-000000000001","slug":"rust-best-practices","version":"1.2.0"}]',
    skills_lock_sha256: 'b4c5d6...',
    default_repositories: '[{"repository_id":"0193f1a6-1000-7000-8000-000000000001","mode":"rw"}]',
    capabilities: '{"stacks":["rust","cpp20"],"work_types":["research","implement","review"]}',
    delegation_policy: 'require_team_approval', -- auto_accept | require_team_approval | team_only
    allowed_caller_project_ids: '[]', -- mandatory allowlist of calling projects when delegation_policy = 'auto_accept'
    system_prompt_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    is_active: true
};

-- runs: status IN ('queued','leased','running','waiting_human','succeeded','failed','cancelled','timed_out')
INSERT INTO runs RECORDS {
    _id: UUID '0193f1a2-5000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001',
    task_id: UUID '0193f1a1-1000-7000-8000-000000000001',
    agent_id: UUID '0193f1a0-3000-7000-8000-000000000001',
    triggered_by_organization_member_id: UUID '0193f1a0-4100-7000-8000-000000000001',
    assigned_node_id: NULL,
    selected_sandbox_runtime: NULL, -- fixed by the server at ClaimRun in accordance with required_isolation_tier
    effective_node_selector: '{"required_scope":"shared_organization","required_isolation_tier":"microvm","require_attested_sandbox":true,"allowed_sandbox_runtimes":["kata"],"agent_runtime_kind":"claude_code_cli","required_labels":{},"target_node_id":null,"priority":20}', -- merged and validated selector snapshot (parent_organization -> organization -> project -> agent -> task), carried by the Projector into run_queue
    execution_mode: 'remote_team', -- remote_team | hybrid_local_node | standalone_local
    replay_of_run_id: NULL,
    replay_mode: NULL, -- NULL | frozen_context | fresh_context
    source_erased: false, -- true if the source artifact/personal data for replay was deleted under GDPR ERASE
    status: 'queued',
    fencing_token: 0,
    snapshot_system_time: NULL, -- fixed from CURRENT_TIMESTAMP of XTDB in the PrepareRunContext phase (before retrieval)
    snapshot_valid_time: NULL, -- fixed in the same place; used in valid-time retrieval and replay
    snapshot_tx_id: NULL, -- XTDB snapshot tx_id for the sync_watermarks barrier in the PrepareRunContext phase
    context_manifest_id: NULL, -- finalized in the PrepareRunContext phase before the agent starts
    pty_recording_s3_key: NULL,
    pty_recording_sha256: NULL,
    pty_recording_size_bytes: NULL,
    workspace_snapshot_s3_key: NULL, -- full archive of /workspace/rw + transcript on waiting_human pause
    workspace_snapshot_sha256: NULL,
    workspace_snapshot_size_bytes: NULL,
    exit_code: NULL,
    error_summary: NULL
};

-- run_transitions (journal of run transition idempotency in XTDB; guarantees retry of T1 even after T2)
INSERT INTO run_transitions RECORDS {
    _id: '0193f1a2-5000-7000-8000-000000000001:0193f1a2-5100-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    run_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    transition_id: UUID '0193f1a2-5100-7000-8000-000000000001',
    from_status: 'leased',
    to_status: 'running',
    resulting_fencing_token: 1,
    response: '{"status":"running","fencing_token":1}'
};

-- context_manifests (immutable RunInputManifest; exactly one manifest per run_id:
-- _id = run_id (deterministic PK that excludes duplicates); on insert additionally ASSERT NOT EXISTS (SELECT 1 FROM context_manifests WHERE _id = $run_id))
INSERT INTO context_manifests RECORDS {
    _id: UUID '0193f1a2-5000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    run_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    assigned_node_id: UUID '0193f1a0-9000-7000-8000-000000000001',
    snapshot_system_time: TIMESTAMP '2026-12-24T10:00:00.000000Z',
    snapshot_tx_id: 1024,
    snapshot_valid_time: TIMESTAMP '2026-12-24T10:00:00.000000Z',
    task_version: 1,
    agent_profile_version: 3,
    skill_bundles_pinned: '[{"skill_bundle_id":"0193f1a0-1600-7000-8000-000000000001","slug":"rust-best-practices","version":"1.2.0","bundle_s3_key":"organizations/0193f1a0.../skills/rust-best-practices-1.2.0.tar.zst","bundle_sha256":"b4c5d6..."}]', -- explicit pinned S3 keys of all applied skills (including those inherited along the team tree)
    skills_lock_sha256: 'b4c5d6...',
    agent_config_snapshot_s3_key: 'organizations/0193f1a0.../manifests/0193f1a2.../agent_config.json.zst', -- immutable snapshot of the agent configuration for frozen_context replay
    agent_config_sha256: 'a1b2c3...',
    required_isolation_tier: 'microvm', -- microvm | userspace_kernel
    selected_sandbox_runtime: 'kata', -- actual runtime of the selected node (same name as runs.selected_sandbox_runtime): kata | gvisor | libkrun | docker_sandbox | podman_microvm | windows_whp
    sandbox_attestation_status: 'operator_managed', -- operator_managed | attested | unattested (for personal_local without hardware attestation)
    effective_sandbox_policy_s3_key: 'organizations/0193f1a0.../manifests/0193f1a2.../sandbox_policy.json', -- immutable snapshot of the resulting SandboxPolicy
    sandbox_policy_sha256: 'f1e2d3...',
    workspace_repositories: '[{"repository_id":"0193f1a6-...","slug":"acme/endpoint-protocol","mode":"rw","base_commit_sha":"9f86d081...","branch_repository_token":"acme--endpoint-protocol"},{"repository_id":"0193f1a6-...","slug":"acme/protocol-idl","mode":"ro","base_commit_sha":"3a7bc102...","branch_repository_token":"acme--protocol-idl"}]', -- the branch name is computed as agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token> using the current run_queue.attempt; the base-commit bundle is recorded by the context_manifest_events(workspace_base_bundle_registered) event
    sandbox_image_digest: 'sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
    memory_references: '[{"memory_id":"...","system_from":"...","valid_from":"...","score":0.91}]',
    secret_ids_bound: '["0193f1a0-7000-7000-8000-000000000001","0193f1a0-7000-7000-8000-000000000002"]',
    secret_names_bound: [
        'GIT_PAT',
        'LLM_API_KEY'
    ], -- only IDs and display names of secrets bound to the Egress Proxy / Git gateway; values never enter the sandbox
    prompt_bundle_s3_key: 'organizations/0193f1a0.../manifests/0193f1a2.../prompt.json.zst',
    prompt_bundle_sha256: 'd4e5f6...',
    prompt_bundle_size_bytes: 42100
};

-- context_manifest_events (append-only journal of dynamic context extensions: JIT repositories, node change on resume, approvals)
INSERT INTO context_manifest_events RECORDS {
    _id: UUID '0193f1a2-6100-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    run_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    context_manifest_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    event_kind: 'jit_repository_attached', -- jit_repository_attached | approval_granted | budget_extended | run_node_reassigned | workspace_base_bundle_registered
    payload: '{"repository_id":"0193f1a6-...","mode":"ro","commit_sha":"5e6f7a8b...","approval_id":null}'
};

-- approvals (trusted server-side approval requests; created ONLY by the Control Plane)
INSERT INTO approvals RECORDS {
    _id: UUID '0193f1a2-7000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001', -- project of the launching run
    target_project_id: UUID '0193f1a0-2000-7000-8000-000000000001', -- target project of the resource (for the approver's RBAC check)
    run_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    approval_kind: 'repository_access_rw', -- repository_access_ro | repository_access_rw | delegation_accept | budget_extension | protected_action
    target_resource_type: 'repository',
    target_resource_id: UUID '0193f1a6-1000-7000-8000-000000000001',
    owner_team_id: UUID '0193f1a0-1500-7000-8000-000000000001', -- owner team of the resource/approval
    escalated_to_team_id: NULL, -- UUID of the parent team during escalation along the teams.parent_team_id tree
    escalation_level: 0, -- number of escalation steps up the team tree
    context_sha256: '9a8b7c...',
    status: 'pending', -- pending | approved | rejected | expired
    created_at: TIMESTAMP '2026-12-24T12:00:00.000000Z',
    escalated_at: NULL, -- updated atomically on escalation; deadline = COALESCE(escalated_at, created_at) + approval_escalation_timeout_sec
    decided_by_organization_member_id: NULL,
    expires_at: TIMESTAMP '2026-12-25T10:00:00.000000Z'
};

-- memory_entries: scope IN ('run','task','project','organization'); kind IN ('fact','decision','procedure','constraint','lesson')
-- status IN ('candidate','active','superseded','archived') in XTDB (ERASE gives immediate logical absence from current, history and prior AS OF visibility, not immediate physical destruction: superseded object-store files remain until XTDB GC via garbageCollector.blocksToKeep/garbageLifetime or per-organization prefix cleanup, owned by XF-43/XF-9; accounting of erased entries is in PG erasure_tombstones);
-- `erased` is a projection-only status in PG projection_memory_entries.status, not an XTDB memory_entries status
-- acl_visibility IN ('organization_members','project_members','team_scoped','explicit_members')
INSERT INTO memory_entries RECORDS {
    _id: UUID '0193f1a3-7000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001', -- NULL for scope='organization'
    task_id: NULL, -- mandatory for scope='task' (ACL key)
    run_id: NULL, -- mandatory for scope='run' (ACL key)
    scope: 'project',
    kind: 'constraint',
    status: 'active',
    title: 'Ban on unwrap() in network handlers',
    content: 'All axum handlers must return Result<..., AppError>.', -- Markdown
    content_sha256: '7c8d9e...',
    source_run_id: UUID '0193f1a2-5000-7000-8000-000000000001', -- provenance; the ACL filter for scope='run' uses the separate run_id field
    source_organization_member_id: NULL,
    confidence: 0.95,
    acl_visibility: 'project_members',
    allowed_team_ids: '[]',
    allowed_organization_member_ids: '[]',
    _valid_from: TIMESTAMP '2026-12-24T00:00:00Z'
};

-- repositories (catalog of the organization's repositories)
INSERT INTO repositories RECORDS {
    _id: UUID '0193f1a6-1000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    slug: 'acme/endpoint-protocol',
    git_url: 'https://git.example.com/acme/endpoint-protocol.git',
    default_branch: 'main',
    owner_team_id: UUID '0193f1a0-1500-7000-8000-000000000001',
    description: 'MTProto parsing library for Windows/Linux/macOS agents',
    tags: ['cpp', 'mtproto', 'shared_lib'],
    auth_secret_id: UUID '0193f1a0-7000-7000-8000-000000000001', -- reference to secrets.id in PG (instead of an ambiguous name)
    visibility: 'project_scoped', -- organization_public_ro | project_scoped | team_scoped
    allowed_project_ids: '["0193f1a0-2000-7000-8000-000000000001"]', -- projects entitled to access the repository
    access_policy: 'auto_ro' -- auto_ro | auto_rw (only for its own project/team) | approval_ro | approval_rw
};

-- repository_dependencies (dependency graph between repositories for ChangeSet merge order)
INSERT INTO repository_dependencies RECORDS {
    _id: '0193f1a6-1000-7000-8000-000000000002:0193f1a6-1000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    repository_id: UUID '0193f1a6-1000-7000-8000-000000000002',
    depends_on_repository_id: UUID '0193f1a6-1000-7000-8000-000000000001',
    dependency_kind: 'build_time' -- build_time | runtime | contract
};

-- products (grouping of repositories into products, many-to-many relation)
INSERT INTO products RECORDS {
    _id: UUID '0193f1a6-2000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    slug: 'endpoint-agents',
    display_name: 'Endpoint Agents (Windows / Linux / macOS)',
    repository_bindings: '[{"repository_id":"0193f1a6-1000-7000-8000-000000000001","role":"shared_lib"}]',
    meta_source_url: 'https://git.example.com/acme/meta'
};

-- change_sets (unified multi-repository change set; linked to tasks via change_set_tasks;
-- project RBAC for /v1/change-sets/{change_set_id} is checked against the project_id of the root task + rights to the projects of linked subtasks)
INSERT INTO change_sets RECORDS {
    _id: UUID '0193f1a6-3000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    project_id: UUID '0193f1a0-2000-7000-8000-000000000001',
    root_task_id: UUID '0193f1a1-1000-7000-8000-000000000001',
    status: 'open', -- open | ready_for_review | partially_merged | merged | closed
    entries: '[{"repository_id":"0193f1a6-...","branch":"agent/0193f1a1/0193f1a2/0/acme--endpoint-protocol","merge_request_url":"...","merge_order":1,"status":"open"}]'
};

-- change_set_tasks (many-to-many relation between the shared ChangeSet and delegated subtasks)
INSERT INTO change_set_tasks RECORDS {
    _id: '0193f1a6-3000-7000-8000-000000000001:0193f1a1-1000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    change_set_id: UUID '0193f1a6-3000-7000-8000-000000000001',
    task_id: UUID '0193f1a1-1000-7000-8000-000000000001'
};

-- domain_events (including A2UI surfaces and user actions) + audit_events
INSERT INTO domain_events RECORDS {
    _id: UUID '0193f1a4-8000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    entity_type: 'run',
    entity_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    event_type: 'run.queued',
    actor_type: 'organization_member',
    actor_id: UUID '0193f1a0-4100-7000-8000-000000000001', -- OrganizationMemberId (not the global users.id)
    payload: '{"task_id":"0193f1a1-...","priority":20}', -- Projector reads the full runs document from the same XTDB snapshot FOR SYSTEM_TIME AS OF $tx_system_time
    event_batch_id: UUID '0193f1a4-8100-7000-8000-000000000001' -- same value as xt.txs.user_metadata.event_batch_id; join domain_events._system_from = xt.txs.system_time is unique on XTDB 2.2.1
};

INSERT INTO audit_events RECORDS {
    _id: UUID '0193f1a5-9000-7000-8000-000000000001',
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    actor_type: 'organization_member',
    actor_id: UUID '0193f1a0-4100-7000-8000-000000000001',
    action: 'run.create',
    resource_type: 'run',
    resource_id: UUID '0193f1a2-5000-7000-8000-000000000001',
    decision: 'allow',
    client_ip_hmac: 'hmac-sha256:...', -- HMAC-SHA256 with a rotating key (not an unsalted hash, protection against IPv4 enumeration)
    metadata: '{"role":"organization_member","execution_mode":"remote_team"}' -- strictly typed schema WITHOUT free text or personal data
};
-- XF-25 emergency secret deletion (`DELETE /v1/secrets/{secret_id}?force=true`) writes
-- domain_events(event_type = 'secret.force_deleted', entity_type = 'secret', entity_id = secret_id,
-- payload = {secret_id, force: true, unlinked: {projects, agents, repositories}}) and
-- audit_events(action = 'secret.force_delete', resource_type = 'secret', resource_id = secret_id,
-- metadata = the same non-secret payload) in the same XTDB transaction that unlinks XTDB policy
-- bindings/repository references, before the PostgreSQL transaction unlinks PG references and
-- deletes the secret row. No secret value ever appears in these events or metadata.
-- XF-27 Git gateway, SSH signing and bot-key audit metadata (ADR-0026; emitted host-side via GitAuditHook,
-- never by direct DB write from host proxies; persistence #30, OTel/log sinks #57, retention/WORM/erasure review #43):
-- actions (fixed decision): git_gateway.push_accept (allow), git_gateway.push_reject (deny),
-- git_gateway.lease_refuse (deny), git_gateway.signature_refuse (deny), ssh_signing.sign (allow),
-- ssh_signing.refuse (deny), ssh_bot_key.generate (allow), ssh_bot_key.rotate (allow),
-- ssh_bot_key.retire (allow), ssh_bot_key.revoke (allow), git_lfs.block (deny);
-- metadata allowlist (14 fields): repository_id, run_id, attempt, fencing_token, change_set_id,
-- expected_refname, submitted_refname, reason_code, key_id, algorithm, key_status, verify_until,
-- commit_oid, destination_class;
-- validator: rejects malformed canonical lowercase UUIDv7 IDs, fencing_token < 0; attempt is zero-based
-- (>= 0; attempt = 0 is accepted and a negative value is unrepresentable in Option<u32>),
-- non-40-lowercase-hex commit_oid, invalid RFC 3339 Z verify_until, non-canonical expected_refname,
-- and submitted_refname outside the bounded legal Git refname grammar or over max_refname_bytes = 256;
-- invalid or oversized guest refnames are omitted before emit; ssh_bot_key.rotate carries key_status
-- active with required verify_until (previous-key deadline) as the explicit verify_only pair-rule exception;
-- closed reason_code sets: git_gateway.push_reject (binding_mismatch, refname_rejected,
-- non_fast_forward, multiple_references_rejected, push_options_rejected, protocol_violation,
-- pack_rejected, identity_mismatch, commit_rejected, upstream_push_failed),
-- git_gateway.lease_refuse (lease_expired, fencing_token_changed, attempt_changed,
-- change_set_closed, repository_access_revoked, bot_key_revoked, policy_changed, snapshot_stale),
-- git_gateway.signature_refuse (signature_missing, signature_invalid, key_expired, key_retired,
-- key_revoked, key_unknown), ssh_signing.refuse (binding_mismatch, policy_mismatch,
-- identity_mismatch, commit_already_signed, malformed_commit, commit_too_large, key_unavailable,
-- signing_failed), git_lfs.block (non_https_destination, ssrf_blocked, redirect_blocked,
-- destination_not_allowed, credential_policy_violation); push_accept, ssh_signing.sign,
-- ssh_bot_key.generate, ssh_bot_key.rotate, ssh_bot_key.retire and ssh_bot_key.revoke have no reason_code;
-- destination_class: repository_origin, same_origin_lfs, third_party_lfs,
-- internal_egress_allowlist, fixture_local, prohibited; algorithm: ed25519-sha512;
-- boundary: no secrets, key blobs, commit bodies/messages, author/committer names or emails,
-- credentials, headers or full URLs; pseudonymous identifiers remain potentially personal data
-- and no 0 PII claim is permitted; audit_events is not subject to ERASE by default.
-- NOTE: audit_events are written to XTDB strictly append-only WITHOUT a synchronous serialization point (audit_chain_heads
-- was removed from the hot path of domain transactions to exclude write contention and a flood of ASSERT rollbacks).
-- Sequential chaining of the hash chain (prev_hash -> event_hash) and the Ed25519 signature are performed in WormAuditExporter
-- in deterministic order (tx_id, _id) when exporting segments to the WORM bucket xfeat-audit-worm.

-- dag_versions (optimistic CAS version counter of dependency graphs in XTDB to protect the DAG from cycles without a PG lock;
-- rows are created in the same XTDB transaction when a project/organization is created with version = 0)
INSERT INTO dag_versions RECORDS {
    _id: 'project:0193f1a0-2000-7000-8000-000000000001', -- project:<project_id> | repositories:<organization_id> | teams:<organization_id>
    organization_id: UUID '0193f1a0-0000-7000-8000-000000000001',
    version: 0
};

-- ERASE and compaction (verified on XTDB 2.2.1):
-- - ERASE hides/removes the target from current state, FOR ALL VALID_TIME FOR ALL SYSTEM_TIME
--   and prior FOR SYSTEM_TIME AS OF immediately after commit;
-- - compaction confirmation combines the absence check with block upload
--   (xtdb_block_last_upload_time_seconds > erasure commit epoch) and compactor job completion
--   (compactor_job_timer_seconds_count advances, compactor_jobs_available = 0); XTDB 2.2.1 has
--   no public per-erasure compaction-complete API;
-- - new compacted outputs omit erased values, but superseded object-store files remain until
--   garbageCollector.blocksToKeep / garbageLifetime. purge/erasure SLA checks must prove the GC
--   or prefix-cleanup step (XF-43/XF-60) and re-verify on XTDB upgrades.

-- ============================================================================
-- XTDB 2.2 CONSTRAINTS (normative, from §5.3):
--
-- XTDB 2.2 has no secondary indexes and no UNIQUE except _id, therefore:
-- (1) hot point reads (context_manifests by _id = run_id, run_transitions by
--     _id = run_id || ':' || transition_id) go by key, while other lookups by
--     run_id/project_id are scans within the organization database;
-- (2) uniqueness of natural keys (projects.slug, repositories.slug,
--     products.slug, teams.slug, skill_bundles(slug, version)) is checked in
--     the same DML transaction via ASSERT NOT EXISTS (...) with 409 Conflict
--     (XTDB DML transactions are serialized), otherwise the Projector will get
--     a UNIQUE conflict in PG;
-- (3) memory_entries fills project_id/task_id/run_id according to scope
--     (organization — all NULL; project — only project_id; task — task_id is
--     mandatory; run — run_id is mandatory).
-- ============================================================================
