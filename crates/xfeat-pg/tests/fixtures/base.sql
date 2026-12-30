-- Base global fixtures for XF-16 PostgreSQL integration tests.
-- Run as the superuser fixture connection after migrations and before tenant rows.

INSERT INTO xtdb_clusters (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active)
VALUES ('shared-test', 'shared_cluster', 'kafka', 'xtdb-shared-test-dsn', 100, true);

INSERT INTO organizations (
    id,
    parent_organization_id,
    slug,
    display_name,
    xtdb_isolation_mode,
    xtdb_cluster_id,
    xtdb_database_name,
    provisioning_status
)
VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        NULL,
        'organization-a',
        'Organization A',
        'shared_cluster',
        'shared-test',
        'organization_' || replace('01900000-0000-7000-8000-000000000001', '-', '_'),
        'active'
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        NULL,
        'organization-b',
        'Organization B',
        'shared_cluster',
        'shared-test',
        'organization_' || replace('01900000-0000-7000-8000-000000000002', '-', '_'),
        'active'
    ),
    (
        '01900000-0000-7000-8000-000000000003',
        NULL,
        'organization-parent',
        'Organization Parent',
        'shared_cluster',
        'shared-test',
        'organization_' || replace('01900000-0000-7000-8000-000000000003', '-', '_'),
        'active'
    ),
    (
        '01900000-0000-7000-8000-000000000004',
        '01900000-0000-7000-8000-000000000003',
        'organization-child',
        'Organization Child',
        'shared_cluster',
        'shared-test',
        'organization_' || replace('01900000-0000-7000-8000-000000000004', '-', '_'),
        'active'
    ),
    (
        '01900000-0000-7000-8000-000000000005',
        NULL,
        'organization-purge',
        'Organization Purge',
        'shared_cluster',
        'shared-test',
        'organization_' || replace('01900000-0000-7000-8000-000000000005', '-', '_'),
        'active'
    );

INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled)
VALUES
    ('01900000-0000-7000-8000-000000000101', 'https://idp.example', 'owner-a', false),
    ('01900000-0000-7000-8000-000000000102', 'https://idp.example', 'admin-a', false),
    ('01900000-0000-7000-8000-000000000103', 'https://idp.example', 'member-a', false),
    ('01900000-0000-7000-8000-000000000104', 'https://idp.example', 'auditor-a', false),
    ('01900000-0000-7000-8000-000000000105', 'https://idp.example', 'local-node-a', false),
    ('01900000-0000-7000-8000-000000000106', 'https://idp.example', 'rename-a', false),
    ('01900000-0000-7000-8000-000000000107', 'https://idp.example', 'rename-target-a', false),
    ('01900000-0000-7000-8000-000000000108', 'local', 'local-auth-a', false),
    ('01900000-0000-7000-8000-000000000109', 'local', 'local-disabled-a', true),
    ('01900000-0000-7000-8000-000000000151', 'https://idp.example', 'orphan-owner-a', false),
    ('01900000-0000-7000-8000-000000000152', 'https://idp.example', 'orphan-projector-a', false),
    ('01900000-0000-7000-8000-000000000153', 'https://idp.example', 'orphan-gdpr-a', false),
    ('01900000-0000-7000-8000-000000000201', 'https://idp.example', 'owner-b', false),
    ('01900000-0000-7000-8000-000000000202', 'https://idp.example', 'member-b', false),
    ('01900000-0000-7000-8000-000000000203', 'https://idp.example', 'auditor-b', false),
    ('01900000-0000-7000-8000-000000000301', 'https://idp.example', 'owner-parent', false),
    ('01900000-0000-7000-8000-000000000401', 'https://idp.example', 'owner-purge', false);

-- Global auth_mode=local fixtures (users, credentials, sessions, device tokens, bootstrap token).
INSERT INTO local_bootstrap_tokens (token_sha256, expires_at)
VALUES ('bootstrap-token-hash-a', now() + interval '30 minutes');

INSERT INTO local_user_credentials (user_id, password_hash)
VALUES
    ('01900000-0000-7000-8000-000000000108', 'argon2id-hash-local-a'),
    ('01900000-0000-7000-8000-000000000109', 'argon2id-hash-local-disabled-a');

INSERT INTO bff_sessions (
    session_id_sha256,
    user_id,
    csrf_token_sha256,
    refresh_token_encrypted,
    refresh_token_nonce,
    expires_at
)
VALUES
    (
        'session-hash-local-a',
        '01900000-0000-7000-8000-000000000108',
        'csrf-hash-local-a',
        decode('01', 'hex'),
        decode('02', 'hex'),
        now() + interval '1 hour'
    ),
    (
        'session-hash-local-disabled-a',
        '01900000-0000-7000-8000-000000000109',
        'csrf-hash-local-disabled-a',
        decode('01', 'hex'),
        decode('02', 'hex'),
        now() + interval '1 hour'
    );

INSERT INTO user_device_tokens (id, token_sha256, user_id, label, expires_at, revoked_at)
VALUES
    (
        '01900000-0000-7000-8000-000000000051',
        'device-token-hash-local-a',
        '01900000-0000-7000-8000-000000000108',
        'local desktop',
        now() + interval '1 day',
        NULL
    ),
    (
        '01900000-0000-7000-8000-000000000052',
        'device-token-hash-local-disabled-a',
        '01900000-0000-7000-8000-000000000109',
        'disabled desktop',
        now() + interval '1 day',
        NULL
    );
