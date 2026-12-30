-- Tenant fixtures for XF-16 isolation, trigger and purge tests.
-- Run as the superuser fixture connection after base.sql and after creating
-- memory partitions for ORGANIZATION A and ORGANIZATION B via provision_organization_memory_partition().

-- Profiles, memberships and lookups (global lookup tables are synchronized by triggers).
INSERT INTO organization_user_profiles (
    organization_id,
    user_id,
    organization_member_id,
    email,
    display_name,
    pseudonym_salt,
    is_erased
)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000101',
        '01900000-0000-7000-8000-000000000111',
        'owner-a@example.test',
        'Owner A',
        decode('11', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000102',
        '01900000-0000-7000-8000-000000000112',
        'admin-a@example.test',
        'Admin A',
        decode('12', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000103',
        '01900000-0000-7000-8000-000000000113',
        'member-a@example.test',
        'Member A',
        decode('13', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000104',
        '01900000-0000-7000-8000-000000000114',
        'auditor-a@example.test',
        'Auditor A',
        decode('14', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000105',
        '01900000-0000-7000-8000-000000000115',
        'local-node-a@example.test',
        'Local Node A',
        decode('15', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000106',
        '01900000-0000-7000-8000-000000000116',
        'rename-a@example.test',
        'Rename A',
        decode('16', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000107',
        '01900000-0000-7000-8000-000000000117',
        'rename-target-a@example.test',
        'Rename Target A',
        decode('17', 'hex'),
        false
    ),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000151', NULL, NULL, NULL, NULL, true),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000152', NULL, NULL, NULL, NULL, true),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000153', NULL, NULL, NULL, NULL, true),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000201',
        '01900000-0000-7000-8000-000000000211',
        'owner-b@example.test',
        'Owner B',
        decode('21', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000202',
        '01900000-0000-7000-8000-000000000212',
        'member-b@example.test',
        'Member B',
        decode('22', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000203',
        '01900000-0000-7000-8000-000000000213',
        'auditor-b@example.test',
        'Auditor B',
        decode('23', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000003',
        '01900000-0000-7000-8000-000000000301',
        '01900000-0000-7000-8000-000000000311',
        'owner-parent@example.test',
        'Owner Parent',
        decode('31', 'hex'),
        false
    ),
    (
        '01900000-0000-7000-8000-000000000005',
        '01900000-0000-7000-8000-000000000401',
        '01900000-0000-7000-8000-000000000411',
        'owner-purge@example.test',
        'Owner Purge',
        decode('41', 'hex'),
        false
    );

INSERT INTO organization_memberships (organization_id, user_id, role)
VALUES
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000101', 'organization_owner'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000102', 'organization_admin'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000103', 'organization_member'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000104', 'organization_auditor'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000105', 'organization_member'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000106', 'organization_member'),
    ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000201', 'organization_owner'),
    ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000202', 'organization_member'),
    ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000203', 'organization_auditor'),
    ('01900000-0000-7000-8000-000000000003', '01900000-0000-7000-8000-000000000301', 'organization_owner'),
    ('01900000-0000-7000-8000-000000000005', '01900000-0000-7000-8000-000000000401', 'organization_owner');

INSERT INTO organization_membership_projects (organization_id, user_id, project_id, project_role)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000103',
        '01900000-0000-7000-8000-000000000301',
        'project_member'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000202',
        '01900000-0000-7000-8000-000000000302',
        'project_member'
    );

INSERT INTO team_memberships (organization_id, team_id, user_id, team_role)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000401',
        '01900000-0000-7000-8000-000000000103',
        'team_lead'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000402',
        '01900000-0000-7000-8000-000000000202',
        'team_member'
    );

INSERT INTO organization_invitations (
    id,
    organization_id,
    invited_email,
    role,
    token_sha256,
    invited_by_user_id,
    expires_at
)
VALUES
    (
        '01900000-0000-7000-8000-000000000971',
        '01900000-0000-7000-8000-000000000001',
        'invite-a@example.test',
        'organization_member',
        'invite-token-a',
        '01900000-0000-7000-8000-000000000101',
        now() + interval '1 day'
    ),
    (
        '01900000-0000-7000-8000-000000000972',
        '01900000-0000-7000-8000-000000000002',
        'invite-b@example.test',
        'organization_member',
        'invite-token-b',
        '01900000-0000-7000-8000-000000000201',
        now() + interval '1 day'
    );

INSERT INTO node_join_tokens (id, organization_id, scope, token_sha256, created_by_user_id, expires_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000981',
        '01900000-0000-7000-8000-000000000001',
        'shared_organization',
        'join-token-a',
        '01900000-0000-7000-8000-000000000101',
        now() + interval '1 hour'
    ),
    (
        '01900000-0000-7000-8000-000000000982',
        '01900000-0000-7000-8000-000000000002',
        'shared_organization',
        'join-token-b',
        '01900000-0000-7000-8000-000000000201',
        now() + interval '1 hour'
    );

INSERT INTO worker_nodes (
    id,
    organization_id,
    name,
    scope,
    owner_user_id,
    attestation_status,
    status,
    os,
    arch,
    supported_isolation_tiers,
    sandbox_runtimes,
    installed_agent_runtimes,
    cert_fingerprint
)
VALUES
    (
        '01900000-0000-7000-8000-000000000501',
        '01900000-0000-7000-8000-000000000001',
        'shared-a',
        'shared_organization',
        NULL,
        'operator_managed',
        'online',
        'linux',
        'x86_64',
        ARRAY['microvm'],
        ARRAY['kata'],
        ARRAY['mock_deterministic'],
        'cert-shared-a'
    ),
    (
        '01900000-0000-7000-8000-000000000502',
        '01900000-0000-7000-8000-000000000001',
        'local-a',
        'personal_local',
        '01900000-0000-7000-8000-000000000105',
        'unattested',
        'online',
        'linux',
        'x86_64',
        ARRAY['userspace_kernel'],
        ARRAY['gvisor'],
        ARRAY['mock_deterministic'],
        'cert-local-a'
    ),
    (
        '01900000-0000-7000-8000-000000000503',
        '01900000-0000-7000-8000-000000000002',
        'shared-b',
        'shared_organization',
        NULL,
        'operator_managed',
        'online',
        'linux',
        'x86_64',
        ARRAY['microvm'],
        ARRAY['kata'],
        ARRAY['mock_deterministic'],
        'cert-shared-b'
    );

INSERT INTO secrets (
    id,
    organization_id,
    project_id,
    name,
    delivery_mode,
    allowed_hosts,
    dek_encrypted,
    ciphertext,
    nonce,
    updated_by_user_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000601',
        '01900000-0000-7000-8000-000000000001',
        NULL,
        'egress-a',
        'egress_proxy',
        ARRAY['api.example.test'],
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex'),
        '01900000-0000-7000-8000-000000000101'
    ),
    (
        '01900000-0000-7000-8000-000000000602',
        '01900000-0000-7000-8000-000000000001',
        NULL,
        'webhook-a',
        'webhook_signing',
        ARRAY[]::TEXT[],
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex'),
        '01900000-0000-7000-8000-000000000101'
    ),
    (
        '01900000-0000-7000-8000-000000000603',
        '01900000-0000-7000-8000-000000000002',
        NULL,
        'egress-b',
        'egress_proxy',
        ARRAY['api.example.test'],
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex'),
        '01900000-0000-7000-8000-000000000201'
    ),
    (
        '01900000-0000-7000-8000-000000000604',
        '01900000-0000-7000-8000-000000000002',
        NULL,
        'webhook-b',
        'webhook_signing',
        ARRAY[]::TEXT[],
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex'),
        '01900000-0000-7000-8000-000000000201'
    );

INSERT INTO agent_grants (
    id,
    organization_id,
    agent_id,
    project_ids,
    allowed_scopes,
    allowed_secret_ids,
    granted_by_user_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000801',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000811',
        ARRAY['01900000-0000-7000-8000-000000000301'::UUID],
        ARRAY['run:read'],
        ARRAY[]::UUID[],
        '01900000-0000-7000-8000-000000000101'
    ),
    (
        '01900000-0000-7000-8000-000000000802',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000812',
        ARRAY['01900000-0000-7000-8000-000000000302'::UUID],
        ARRAY['run:read'],
        ARRAY[]::UUID[],
        '01900000-0000-7000-8000-000000000201'
    );

INSERT INTO user_provider_credentials (
    id,
    organization_id,
    owner_user_id,
    provider,
    auth_mode,
    dek_encrypted,
    ciphertext,
    nonce
)
VALUES
    (
        '01900000-0000-7000-8000-000000000821',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000103',
        'anthropic',
        'api_key',
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex')
    ),
    (
        '01900000-0000-7000-8000-000000000822',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000202',
        'anthropic',
        'api_key',
        decode('01', 'hex'),
        decode('02', 'hex'),
        decode('03', 'hex')
    );

INSERT INTO run_queue (
    run_id,
    organization_id,
    project_id,
    task_id,
    agent_id,
    triggered_by_organization_member_id,
    required_scope,
    agent_runtime_kind,
    required_isolation_tier,
    status,
    fencing_token
)
VALUES
    (
        '01900000-0000-7000-8000-000000000701',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000301',
        '01900000-0000-7000-8000-000000000702',
        '01900000-0000-7000-8000-000000000811',
        '01900000-0000-7000-8000-000000000113',
        'shared_organization',
        'mock_deterministic',
        'microvm',
        'ready',
        1
    ),
    (
        '01900000-0000-7000-8000-000000000704',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000302',
        '01900000-0000-7000-8000-000000000703',
        '01900000-0000-7000-8000-000000000812',
        '01900000-0000-7000-8000-000000000212',
        'shared_organization',
        'mock_deterministic',
        'microvm',
        'ready',
        1
    );

INSERT INTO run_leases (run_id, organization_id, node_id, selected_sandbox_runtime, fencing_token, lease_expires_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000701',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000501',
        'kata',
        1,
        now() + interval '25 seconds'
    ),
    (
        '01900000-0000-7000-8000-000000000704',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000503',
        'kata',
        1,
        now() + interval '25 seconds'
    );

INSERT INTO sync_watermarks (organization_id)
VALUES ('01900000-0000-7000-8000-000000000001'), ('01900000-0000-7000-8000-000000000002');

INSERT INTO projector_dead_letter (
    id,
    organization_id,
    source_tx_id,
    event_id,
    entity_type,
    entity_id,
    error_detail,
    payload
)
VALUES
    (
        '01900000-0000-7000-8000-000000000431',
        '01900000-0000-7000-8000-000000000001',
        1,
        '01900000-0000-7000-8000-000000000441',
        'task',
        '01900000-0000-7000-8000-000000000702',
        'boom-a',
        '{}'::jsonb
    ),
    (
        '01900000-0000-7000-8000-000000000432',
        '01900000-0000-7000-8000-000000000002',
        1,
        '01900000-0000-7000-8000-000000000442',
        'task',
        '01900000-0000-7000-8000-000000000703',
        'boom-b',
        '{}'::jsonb
    );

INSERT INTO idempotency_keys (organization_id, principal_id, method, path, idempotency_key, request_hash, expires_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        'user:01900000-0000-7000-8000-000000000101',
        'POST',
        '/v1/test',
        'key-a',
        'hash-a',
        now() + interval '1 hour'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        'user:01900000-0000-7000-8000-000000000201',
        'POST',
        '/v1/test',
        'key-b',
        'hash-b',
        now() + interval '1 hour'
    );

INSERT INTO budgets (id, organization_id, scope_kind, scope_id, limit_usd)
VALUES
    (
        '01900000-0000-7000-8000-000000000451',
        '01900000-0000-7000-8000-000000000001',
        'organization',
        '01900000-0000-7000-8000-000000000001',
        100
    ),
    (
        '01900000-0000-7000-8000-000000000452',
        '01900000-0000-7000-8000-000000000002',
        'organization',
        '01900000-0000-7000-8000-000000000002',
        100
    );

INSERT INTO usage_events (
    id,
    organization_id,
    run_id,
    attempt,
    request_id,
    fencing_token,
    project_id,
    task_id,
    status,
    reserved_usd,
    expires_at
)
VALUES
    (
        '01900000-0000-7000-8000-000000000461',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000701',
        0,
        'request-a',
        1,
        '01900000-0000-7000-8000-000000000301',
        '01900000-0000-7000-8000-000000000702',
        'reserved',
        1,
        now() + interval '5 minutes'
    ),
    (
        '01900000-0000-7000-8000-000000000462',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000704',
        0,
        'request-b',
        1,
        '01900000-0000-7000-8000-000000000302',
        '01900000-0000-7000-8000-000000000703',
        'reserved',
        1,
        now() + interval '5 minutes'
    );

INSERT INTO team_closure (organization_id, ancestor_team_id, descendant_team_id, depth)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000401',
        '01900000-0000-7000-8000-000000000401',
        0
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000402',
        '01900000-0000-7000-8000-000000000402',
        0
    );

INSERT INTO webhooks (
    id,
    organization_id,
    project_id,
    direction,
    provider_kind,
    target_url,
    signing_secret_id,
    created_by_user_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000901',
        '01900000-0000-7000-8000-000000000001',
        NULL,
        'outbound',
        'generic_xfeat',
        'https://hooks.example.test/a',
        '01900000-0000-7000-8000-000000000602',
        '01900000-0000-7000-8000-000000000101'
    ),
    (
        '01900000-0000-7000-8000-000000000902',
        '01900000-0000-7000-8000-000000000002',
        NULL,
        'outbound',
        'generic_xfeat',
        'https://hooks.example.test/b',
        '01900000-0000-7000-8000-000000000604',
        '01900000-0000-7000-8000-000000000201'
    );

INSERT INTO webhook_deliveries (id, organization_id, webhook_id, event_id, payload, status, next_retry_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000911',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000901',
        'evt-a',
        '{}'::jsonb,
        'pending',
        now() + interval '1 minute'
    ),
    (
        '01900000-0000-7000-8000-000000000912',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000902',
        'evt-b',
        '{}'::jsonb,
        'pending',
        now() + interval '1 minute'
    );

INSERT INTO trusted_surfaces (surface_id, organization_id, run_id, approval_id, context_sha256, expires_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000951',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000701',
        '01900000-0000-7000-8000-000000000961',
        'context-sha-a',
        now() + interval '1 hour'
    ),
    (
        '01900000-0000-7000-8000-000000000952',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000704',
        '01900000-0000-7000-8000-000000000962',
        'context-sha-b',
        now() + interval '1 hour'
    );

INSERT INTO a2ui_action_deduplication (organization_id, user_id, surface_id, action_id)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000103',
        '01900000-0000-7000-8000-000000000951',
        '01900000-0000-7000-8000-000000000961'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000202',
        '01900000-0000-7000-8000-000000000952',
        '01900000-0000-7000-8000-000000000962'
    );

INSERT INTO erasure_requests (id, organization_id, requested_by_user_id, subject_kind, target_ids, status)
VALUES
    (
        '01900000-0000-7000-8000-000000000931',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000101',
        'memory_entry',
        ARRAY['01900000-0000-7000-8000-000000000701'::UUID],
        'pending'
    ),
    (
        '01900000-0000-7000-8000-000000000932',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000201',
        'memory_entry',
        ARRAY['01900000-0000-7000-8000-000000000704'::UUID],
        'pending'
    );

INSERT INTO erasure_tombstones (organization_id, entity_type, entity_id, erasure_tx_id)
VALUES
    ('01900000-0000-7000-8000-000000000001', 'task', '01900000-0000-7000-8000-000000000702', 1),
    ('01900000-0000-7000-8000-000000000002', 'task', '01900000-0000-7000-8000-000000000703', 1);

INSERT INTO s3_blob_references (organization_id, s3_key, entity_type, entity_id, state, pending_expires_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        'organizations/01900000-0000-7000-8000-000000000001/runs/01900000-0000-7000-8000-000000000701/pty.cast',
        'run',
        '01900000-0000-7000-8000-000000000701',
        'pending',
        now() + interval '24 hours'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        'organizations/01900000-0000-7000-8000-000000000002/runs/01900000-0000-7000-8000-000000000704/pty.cast',
        'run',
        '01900000-0000-7000-8000-000000000704',
        'pending',
        now() + interval '24 hours'
    );

INSERT INTO subject_s3_keys (organization_id, organization_member_id, dek_encrypted, key_version, is_destroyed)
VALUES
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000113', decode('01', 'hex'), 1, false),
    ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000212', decode('01', 'hex'), 1, false);

INSERT INTO projection_projects (
    id,
    organization_id,
    owner_team_id,
    slug,
    display_name,
    status,
    sandbox_policy,
    source_tx_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000301',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000401',
        'project-a',
        'Project A',
        'active',
        '{}'::jsonb,
        0
    ),
    (
        '01900000-0000-7000-8000-000000000302',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000402',
        'project-b',
        'Project B',
        'active',
        '{}'::jsonb,
        0
    );

INSERT INTO projection_tasks (
    id,
    organization_id,
    project_id,
    title,
    status,
    priority,
    retry_on_agent_error,
    source_tx_id,
    source_system_from
)
VALUES
    (
        '01900000-0000-7000-8000-000000000702',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000301',
        'Task A',
        'ready',
        10,
        false,
        0,
        now() - interval '1 minute'
    ),
    (
        '01900000-0000-7000-8000-000000000703',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000302',
        'Task B',
        'ready',
        10,
        false,
        0,
        now() - interval '1 minute'
    );

INSERT INTO projection_runs (
    id,
    organization_id,
    project_id,
    task_id,
    agent_id,
    triggered_by_organization_member_id,
    execution_mode,
    status,
    fencing_token,
    source_tx_id,
    source_system_from
)
VALUES
    (
        '01900000-0000-7000-8000-000000000701',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000301',
        '01900000-0000-7000-8000-000000000702',
        '01900000-0000-7000-8000-000000000811',
        '01900000-0000-7000-8000-000000000113',
        'remote_team',
        'queued',
        1,
        0,
        now() - interval '1 minute'
    ),
    (
        '01900000-0000-7000-8000-000000000704',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000302',
        '01900000-0000-7000-8000-000000000703',
        '01900000-0000-7000-8000-000000000812',
        '01900000-0000-7000-8000-000000000212',
        'remote_team',
        'queued',
        1,
        0,
        now() - interval '1 minute'
    );

INSERT INTO projection_memory_entries (
    id,
    organization_id,
    project_id,
    task_id,
    run_id,
    scope,
    kind,
    status,
    acl_visibility,
    title,
    content,
    content_sha256,
    valid_from,
    system_from,
    source_tx_id,
    embedding_model,
    embedding
)
VALUES
    (
        '01900000-0000-7000-8000-000000000711',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000301',
        NULL,
        NULL,
        'project',
        'fact',
        'active',
        'project_members',
        'Memory A',
        'memory content a',
        'sha-a',
        now() - interval '1 day',
        now() - interval '1 hour',
        0,
        'default-1536',
        (array_fill(0.01::real, ARRAY[1536]))::extensions.vector(1536)
    ),
    (
        '01900000-0000-7000-8000-000000000712',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000302',
        NULL,
        NULL,
        'project',
        'fact',
        'active',
        'project_members',
        'Memory B',
        'memory content b',
        'sha-b',
        now() - interval '1 day',
        now() - interval '1 hour',
        0,
        'default-1536',
        (array_fill(0.02::real, ARRAY[1536]))::extensions.vector(1536)
    );

INSERT INTO projection_repositories (
    id,
    organization_id,
    slug,
    git_url,
    owner_team_id,
    visibility,
    access_policy,
    source_tx_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000841',
        '01900000-0000-7000-8000-000000000001',
        'repository-a',
        'https://git.example.test/a.git',
        '01900000-0000-7000-8000-000000000401',
        'organization_public_ro',
        'auto_ro',
        0
    ),
    (
        '01900000-0000-7000-8000-000000000842',
        '01900000-0000-7000-8000-000000000002',
        'repository-b',
        'https://git.example.test/b.git',
        '01900000-0000-7000-8000-000000000402',
        'organization_public_ro',
        'auto_ro',
        0
    );

INSERT INTO projection_agent_profiles (
    id,
    organization_id,
    owner_team_id,
    name,
    agent_runtime_kind,
    delegation_policy,
    profile_version,
    is_active,
    source_tx_id
)
VALUES
    (
        '01900000-0000-7000-8000-000000000811',
        '01900000-0000-7000-8000-000000000001',
        '01900000-0000-7000-8000-000000000401',
        'Agent A',
        'mock_deterministic',
        'auto_accept',
        1,
        true,
        0
    ),
    (
        '01900000-0000-7000-8000-000000000812',
        '01900000-0000-7000-8000-000000000002',
        '01900000-0000-7000-8000-000000000402',
        'Agent B',
        'mock_deterministic',
        'auto_accept',
        1,
        true,
        0
    );
