-- PostgreSQL 19 + pgvector 1.0 schema reference — XFeat specification v1, revision 7 (2026-12-26).
--
-- 5.4. PostgreSQL 19 + pgvector 1.0 schema (DDL)
--
-- Ownership and connections:
--
-- - One-time bootstrap (bootstrap.sql, superuser, once): create xfeat_owner (LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE, the migration connection owner), three groups xfeat_app/xfeat_projector/xfeat_admin (NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE) and three LOGIN pool roles xfeat_app_login/xfeat_projector_login/xfeat_admin_login (members of the corresponding groups; passwords come from deployment secrets), create schema extensions owned by xfeat_owner and extension vector in it, transfer schema public and database to xfeat_owner (for ALTER DATABASE ... SET search_path = public, extensions). Separately, the deployment script registers xtdb_clusters rows with the actual log_backend and pgwire_dsn_secret_name of the deployment profile.
-- - All tables and SECURITY DEFINER functions are owned by xfeat_owner; migrations (second SQL block) run as that role without superuser. The superuser must not own the functions: otherwise they bypass FORCE RLS.
-- - xfeat-server keeps three pools with the separate LOGIN roles (members of the groups): xfeat_app (API), xfeat_projector (background loops) and xfeat_admin (provisioning saga only: INSERT/UPDATE on organizations, sync_watermarks, calling provision_organization_memory_partition(); no access to credentials/session/lookup tables).

-- bootstrap.sql — run once by the superuser, BEFORE migrations under xfeat_owner.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_owner') THEN
        CREATE ROLE xfeat_owner LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_app') THEN
        CREATE ROLE xfeat_app NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_projector') THEN
        CREATE ROLE xfeat_projector NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_admin') THEN
        CREATE ROLE xfeat_admin NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_app_login') THEN
        CREATE ROLE xfeat_app_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_projector_login') THEN
        CREATE ROLE xfeat_projector_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_admin_login') THEN
        CREATE ROLE xfeat_admin_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;
GRANT xfeat_app TO xfeat_app_login;
GRANT xfeat_projector TO xfeat_projector_login;
GRANT xfeat_admin TO xfeat_admin_login;

-- The pgvector extension goes in a separate extensions schema so that a later REVOKE ALL ON ALL FUNCTIONS
-- IN SCHEMA public FROM PUBLIC does not revoke EXECUTE from pgvector functions and operators (<=>, <->, <#>).
CREATE SCHEMA IF NOT EXISTS extensions AUTHORIZATION xfeat_owner;
CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION xfeat_owner; -- RLS/SECURITY DEFINER context verification functions
CREATE EXTENSION IF NOT EXISTS vector SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA extensions; -- HMAC for tenant context verification
ALTER SCHEMA public OWNER TO xfeat_owner;
DO $$
BEGIN
    EXECUTE format('ALTER DATABASE %I OWNER TO xfeat_owner', current_database());
    EXECUTE format('ALTER DATABASE %I SET search_path = public, extensions', current_database());
END
$$;
-- ALTER ROLE ... SET settings do not apply to NOLOGIN roles, so search_path is set at the database level.
-- Rows of xtdb_clusters (columns id, isolation_mode, log_backend, pgwire_dsn_secret_name) are registered by the deployment script.

-- migration.sql — run as xfeat_owner (after bootstrap.sql, without superuser).
-- =====================================================================
-- 1. GLOBAL NON-TENANT TABLES AND BOOTSTRAP LOOKUP
--    (protected by minimal GRANTs for the xfeat_app role;
--     bootstrap tenant resolution goes strictly through SECURITY DEFINER functions)
-- =====================================================================

-- Unified Control Plane leadership lease table (Active-Standby HA: governs /readyz and all background loops)
CREATE TABLE leader_leases (
    lease_name TEXT PRIMARY KEY, -- e.g. 'control_plane_primary'
    holder_id TEXT NOT NULL, -- unique ID of the xfeat-server instance
    epoch BIGINT NOT NULL DEFAULT 1, -- increments on every leader change; fencing for background loops
    lease_expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE xtdb_clusters (
    id TEXT PRIMARY KEY,
    isolation_mode TEXT NOT NULL CHECK (isolation_mode IN ('shared_cluster', 'dedicated_cluster')),
    log_backend TEXT NOT NULL DEFAULT 'kafka' CHECK (
        log_backend IN ('kafka', 'local')
    ), -- kafka for team; local (!Local) for single-node
    pgwire_dsn_secret_name TEXT NOT NULL, -- reference to the XTDB cluster connection secret/config
    max_databases INT, -- database limit for shared_cluster (e.g. 100–200); 1 for dedicated_cluster
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, isolation_mode)
);

CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    parent_organization_id UUID REFERENCES organizations(
        id
    ) ON DELETE RESTRICT, -- hierarchy of child organizations (holding)
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    xtdb_isolation_mode TEXT NOT NULL CHECK (xtdb_isolation_mode IN ('shared_cluster', 'dedicated_cluster')),
    xtdb_cluster_id TEXT NOT NULL, -- selected explicitly from xtdb_clusters (deployment registers clusters)
    xtdb_database_name TEXT NOT NULL UNIQUE CHECK (xtdb_database_name = 'organization_' || replace(id::text, '-', '_')),
    provisioning_status TEXT NOT NULL DEFAULT 'provisioning' CHECK (
        provisioning_status IN ('provisioning', 'active', 'provisioning_failed', 'purging')
    ),
    projection_status TEXT NOT NULL DEFAULT 'healthy' CHECK (
        projection_status IN ('healthy', 'degraded')
    ), -- poisoned Projector event -> degraded; successful replay/repair -> healthy
    retention_days INT NOT NULL DEFAULT 90 CHECK (retention_days > 0), -- [provisional: Q5]
    active_embedding_model TEXT NOT NULL DEFAULT 'default-1536', -- [provisional: Q2] active model for reading projection_memory_entries
    parent_policy_floor JSONB NOT NULL DEFAULT '{}'::jsonb, -- upper bounds of the parent organization (modified only by the parent's organization_owner)
    policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (xtdb_cluster_id, xtdb_isolation_mode) REFERENCES xtdb_clusters(id, isolation_mode),
    CHECK (parent_organization_id IS NULL OR parent_organization_id <> id)
    -- Acyclicity of the organization tree (forbidding cycles A -> B -> C -> A) is enforced by a BEFORE INSERT OR UPDATE trigger
);
CREATE INDEX index_organizations_parent ON organizations (parent_organization_id);

-- Global link of an account without direct profile identifiers; oidc_issuer/oidc_subject are stable identity claims and may be pseudonymous PII (for OIDC: oidc_issuer = provider URL; for built-in local login:
-- oidc_issuer = 'local', oidc_subject = unique login). oidc_issuer and oidc_subject are nullable so that when a
-- user is removed from their last organization both fields can be nulled without a physical DELETE (preserving FK integrity)
CREATE TABLE users (
    id UUID PRIMARY KEY,
    oidc_issuer TEXT CHECK (oidc_issuer IS NULL OR oidc_issuer <> ''),
    oidc_subject TEXT CHECK (oidc_subject IS NULL OR oidc_subject <> ''),
    is_disabled BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX index_users_oidc_active ON users (oidc_issuer, oidc_subject) WHERE oidc_subject IS NOT NULL;

-- Signed transaction-scoped tenant context: PostgreSQL custom GUCs are user-settable and MUST NOT
-- be trusted by RLS or SECURITY DEFINER functions on their own.
CREATE TABLE tenant_context_keyring (
    key_id TEXT PRIMARY KEY,
    key_material BYTEA NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT false, -- the single key for signing new context envelopes
    verify_until TIMESTAMPTZ, -- old key remains available to the verifier during overlap/rotation
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (octet_length(key_material) >= 32)
);
CREATE UNIQUE INDEX index_tenant_context_one_active_key ON tenant_context_keyring (is_active) WHERE is_active;
REVOKE ALL ON tenant_context_keyring FROM PUBLIC, xfeat_app, xfeat_projector, xfeat_admin;

-- The API/worker service computes HMAC using a secret injected by KMS; the matching verifier key
-- is readable only inside this SECURITY DEFINER function. Signature binds organization/user(or service principal),
-- key_id, backend PID, current transaction ID and a fresh nonce. Replaying a signature in another
-- transaction/connection or with a different organization/user MUST fail. Invalid context returns NULL.
-- Exact byte encoding, constant-time comparison and key rotation are fixed in T1-2 tests. TenantTx::begin MUST run inside an explicit transaction: (1) set organization/user/principal/key_id/nonce with transaction-local set_config; (2) read pg_backend_pid() and txid_current() from this same connection/transaction; (3) produce HMAC via the trusted KMS-backed signer over the versioned canonical JSONB-array bytes; (4) set context_signature transaction-locally; (5) execute tenant queries only after app.tenant_context_is_valid() succeeds. The app pool cannot access tenant_context_keyring or signer material. Pool reset/rollback MUST clear the whole context; a new transaction always gets a fresh nonce and signature. Golden vectors compare Rust and PostgreSQL serialization byte-for-byte.
CREATE FUNCTION app.constant_time_bytea_equal(p_left BYTEA, p_right BYTEA)
RETURNS BOOLEAN
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog
AS $$
DECLARE
    v_diff INTEGER := 0;
    v_index INTEGER;
BEGIN
    IF octet_length(p_left) <> 32 OR octet_length(p_right) <> 32 THEN
        RETURN false;
    END IF;
    FOR v_index IN 0..31 LOOP
        v_diff := v_diff | (get_byte(p_left, v_index) # get_byte(p_right, v_index));
    END LOOP;
    RETURN v_diff = 0;
END;
$$;

CREATE FUNCTION app.tenant_context_is_valid()
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
    v_organization_id TEXT := nullif(current_setting('app.organization_id', true), '');
    v_user_id TEXT := nullif(current_setting('app.user_id', true), '');
    v_principal TEXT := nullif(current_setting('app.principal', true), '');
    v_key_id TEXT := nullif(current_setting('app.context_key_id', true), '');
    v_nonce TEXT := nullif(current_setting('app.context_nonce', true), '');
    v_signature TEXT := nullif(current_setting('app.context_signature', true), '');
    v_key BYTEA;
    v_payload BYTEA;
BEGIN
    IF v_principal IS NULL OR v_key_id IS NULL OR v_nonce IS NULL OR v_signature IS NULL THEN
        RETURN false;
    END IF;
    SELECT key_material
    INTO v_key
    FROM tenant_context_keyring
    WHERE key_id = v_key_id AND (is_active OR verify_until > clock_timestamp());
    IF v_key IS NULL THEN
        RETURN false;
    END IF;
    -- The signed principal is also constrained by the real PostgreSQL login role.
    -- User JWTs can never choose a service principal; service principal issuance is an allow-list in the KMS signer.
    IF v_principal = 'interactive_user' THEN
        IF v_user_id IS NULL OR NOT pg_has_role(session_user, 'xfeat_app', 'MEMBER') THEN
            RETURN false;
        END IF;
    ELSIF v_principal IN ('run_worker', 'webhook_ingress') THEN
        IF v_user_id IS NOT NULL OR NOT pg_has_role(session_user, 'xfeat_app', 'MEMBER') THEN
            RETURN false;
        END IF;
    ELSIF v_principal IN ('projector', 'gdpr_projector') THEN
        IF v_user_id IS NOT NULL OR NOT pg_has_role(session_user, 'xfeat_projector', 'MEMBER') THEN
            RETURN false;
        END IF;
    ELSIF v_principal = 'organization_purge' THEN
        IF v_user_id IS NOT NULL OR NOT pg_has_role(session_user, 'xfeat_admin', 'MEMBER') THEN
            RETURN false;
        END IF;
    ELSE
        RETURN false;
    END IF;
    -- Versioned canonical payload is a JSONB array with fixed field order; TenantTx signer
    -- serializes the same UTF-8 bytes. Do not construct a delimiter-separated ambiguous payload.
    v_payload := convert_to(
        jsonb_build_array(
            'v1',
            coalesce(v_organization_id, ''),
            coalesce(v_user_id, ''),
            v_principal,
            v_key_id,
            pg_backend_pid(),
            txid_current()::text,
            v_nonce
        )::text,
        'UTF8'
    );
    RETURN app.constant_time_bytea_equal(extensions.hmac(v_payload, v_key, 'sha256'), decode(v_signature, 'hex'));
EXCEPTION
    WHEN OTHERS THEN
        RETURN false;
END;
$$;

CREATE FUNCTION app.tenant_organization_id()
RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT app.tenant_context_is_valid() THEN
        RETURN NULL;
    END IF;
    RETURN nullif(current_setting('app.organization_id', true), '')::uuid;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$;

CREATE FUNCTION app.tenant_user_id()
RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT app.tenant_context_is_valid() THEN
        RETURN NULL;
    END IF;
    RETURN nullif(current_setting('app.user_id', true), '')::uuid;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$;

CREATE FUNCTION app.tenant_principal()
RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT app.tenant_context_is_valid() THEN
        RETURN NULL;
    END IF;
    RETURN nullif(current_setting('app.principal', true), '');
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION app.constant_time_bytea_equal(
    BYTEA,
    BYTEA
), app.tenant_context_is_valid(), app.tenant_organization_id(), app.tenant_user_id(), app.tenant_principal() FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO xfeat_app, xfeat_projector, xfeat_admin;
GRANT EXECUTE ON FUNCTION app.tenant_context_is_valid(), app.tenant_organization_id(), app.tenant_user_id() TO xfeat_app, xfeat_projector, xfeat_admin;
-- tenant_principal() is an internal helper for SECURITY DEFINER functions owned by xfeat_owner; no direct grant to login roles.
-- Provision/update key_material only through KMS-backed deployment path under xfeat_owner;
-- signer key never enters PostgreSQL login roles. During rotation old verify-only keys remain until verify_until.

-- One-time bootstrap tokens for initial owner setup (auth_mode = 'local', TTL 15–30 min;
-- direct access for xfeat_app is closed; redemption strictly through SECURITY DEFINER)
CREATE TABLE local_bootstrap_tokens (
    token_sha256 TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX index_local_bootstrap_tokens_expiry ON local_bootstrap_tokens (expires_at);

-- Credentials for built-in local login (used only when auth_mode = 'local' for single servers without an OIDC IdP;
-- direct access for xfeat_app is closed; operation strictly through SECURITY DEFINER)
CREATE TABLE local_user_credentials (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL, -- Argon2id
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Revocable personal device tokens for Desktop and CLI in local-login mode (surrogate id for API/logs;
-- direct access for xfeat_app is closed; operation strictly through SECURITY DEFINER)
CREATE TABLE user_device_tokens (
    id UUID PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX index_user_device_tokens_user ON user_device_tokens (user_id);
CREATE INDEX index_user_device_tokens_expiry ON user_device_tokens (expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX index_user_device_tokens_revoked ON user_device_tokens (revoked_at) WHERE revoked_at IS NOT NULL;

-- Minimal global lookup tables for bootstrap endpoints (before a signed TenantTx context is established):
-- direct SELECT/INSERT/UPDATE/DELETE for xfeat_app is closed;
-- synchronization is performed automatically via SECURITY DEFINER triggers (SET search_path = pg_catalog, public)
-- on node_join_tokens and webhooks (with removal on consumed_at IS NOT NULL / DELETE / is_active = false).
CREATE TABLE node_join_token_lookup (
    token_sha256 TEXT PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE webhook_inbound_lookup (
    inbound_token_sha256 TEXT PRIMARY KEY, -- SHA-256 of a random 256-bit inbound_token (not UUIDv7)
    webhook_id UUID NOT NULL UNIQUE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    is_active BOOLEAN NOT NULL DEFAULT true
);

-- Global non-tenant membership lookup table (synchronized by a SECURITY DEFINER trigger on organization_memberships;
-- because FORCE RLS applies to organization_memberships, it is this table that lets list_user_organizations()
-- and finalize_erased_user_if_orphaned() work without BYPASSRLS)
CREATE TABLE user_organization_lookup (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (
        role IN ('organization_owner', 'organization_admin', 'organization_member', 'organization_auditor')
    ),
    PRIMARY KEY (user_id, organization_id)
);

-- Bootstrap idempotency for requests where organization_id does not yet exist
-- (POST /v1/organizations, POST /v1/invitations/{token}/accept)
CREATE TABLE bootstrap_idempotency_keys (
    principal_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INT,
    response_body JSONB,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, method, path, idempotency_key)
);
CREATE INDEX index_bootstrap_idempotency_expiry ON bootstrap_idempotency_keys (expires_at);

-- Server-side Web BFF sessions (HttpOnly; Secure; SameSite=Strict cookie + CSRF token)
CREATE TABLE bff_sessions (
    session_id_sha256 TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token_sha256 TEXT NOT NULL,
    refresh_token_encrypted BYTEA, -- encrypted with KEK (AES-256-GCM with AAD session_id_sha256)
    refresh_token_nonce BYTEA,
    key_version INT NOT NULL DEFAULT 1,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_email TEXT CHECK (
        user_email IS NULL
        OR user_email <> ''
    ) -- verified OIDC claim email or normalized local email login (XF-21)
);
CREATE INDEX index_bff_sessions_expiry ON bff_sessions (expires_at);
CREATE INDEX index_bff_sessions_user ON bff_sessions (user_id);

-- Global invitation lookup for the bootstrap endpoint POST /v1/invitations/{token}/accept
CREATE TABLE invitation_token_lookup (
    token_sha256 TEXT PRIMARY KEY,
    invitation_id UUID NOT NULL UNIQUE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Immutable helper functions for DDL and ClaimRun:
CREATE FUNCTION runtime_isolation_tier(runtime TEXT)
RETURNS TEXT
LANGUAGE plpgsql IMMUTABLE STRICT
AS $$
BEGIN
    CASE runtime
        WHEN 'kata', 'libkrun', 'docker_sandbox', 'podman_microvm', 'windows_whp' THEN
            RETURN 'microvm';
        WHEN 'gvisor' THEN
            RETURN 'userspace_kernel';
        ELSE
            RAISE EXCEPTION 'Unsupported sandbox runtime: %', runtime USING ERRCODE = '22023';
    END CASE;
END;
$$;

CREATE FUNCTION isolation_tier_rank(tier TEXT)
RETURNS INT
LANGUAGE plpgsql IMMUTABLE STRICT
AS $$
BEGIN
    CASE tier
        WHEN 'microvm' THEN
            RETURN 2;
        WHEN 'userspace_kernel' THEN
            RETURN 1;
        ELSE
            RAISE EXCEPTION 'Unsupported isolation tier: %', tier USING ERRCODE = '22023';
    END CASE;
END;
$$;

CREATE FUNCTION immutable_text_array_to_string(arr TEXT[], sep TEXT)
RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT
AS $$
SELECT array_to_string(arr, sep);
$$;

-- =====================================================================
-- 2. AUTHORITATIVE TENANT TABLES (SSoT in PostgreSQL, all under FORCE RLS)
-- =====================================================================

CREATE TABLE organization_user_profiles (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_member_id UUID, -- opaque per-organization UUIDv7: this is what is written to XTDB and audit_events instead of global users.id; nulled (NULL) on GDPR ERASE
    email TEXT, -- nulled (NULL) on GDPR ERASE
    display_name TEXT, -- nulled (NULL) on GDPR ERASE
    pseudonym_salt BYTEA, -- destroyed (NULL) on GDPR ERASE together with breaking the user_id <-> organization_member_id link
    is_erased BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id),
    CHECK (is_erased OR (organization_member_id IS NOT NULL AND email IS NOT NULL AND display_name IS NOT NULL))
);
CREATE UNIQUE INDEX unique_organization_user_profiles_member ON organization_user_profiles (
    organization_id,
    organization_member_id
) WHERE organization_member_id IS NOT NULL;

-- Organization-level role: project_viewer is moved strictly to the project level (organization_membership_projects)
CREATE TABLE organization_memberships (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (
        role IN ('organization_owner', 'organization_admin', 'organization_member', 'organization_auditor')
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id)
);

-- Project roles (for an organization_member, absence of records = default-deny, no access to any project)
CREATE TABLE organization_membership_projects (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id UUID NOT NULL,
    project_role TEXT NOT NULL CHECK (project_role IN ('project_admin', 'project_member', 'project_viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id, project_id),
    FOREIGN KEY (organization_id, user_id) REFERENCES organization_memberships(
        organization_id,
        user_id
    ) ON DELETE CASCADE
);

-- Organization invitations (user onboarding before first login; under FORCE RLS)
CREATE TABLE organization_invitations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    invited_email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (
        role IN ('organization_owner', 'organization_admin', 'organization_member', 'organization_auditor')
    ),
    initial_project_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    token_sha256 TEXT NOT NULL UNIQUE,
    invited_by_user_id UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    accepted_by_user_id UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX index_organization_invitations_expiry ON organization_invitations (
    organization_id,
    expires_at
) WHERE accepted_at IS NULL;

-- User membership in teams (SSoT for allowed_team_ids, visibility = 'team_scoped' and team_role = 'team_lead' in approvals).
-- IMPORTANT: ACL checks read strictly direct team_memberships rows WITHOUT traversing team_closure (permissions are NOT inherited along the team tree).
CREATE TABLE team_memberships (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_role TEXT NOT NULL CHECK (team_role IN ('team_lead', 'team_member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, team_id, user_id),
    FOREIGN KEY (organization_id, user_id) REFERENCES organization_memberships(
        organization_id,
        user_id
    ) ON DELETE CASCADE
);
CREATE INDEX index_team_memberships_user ON team_memberships (organization_id, user_id);
CREATE INDEX index_team_memberships_leads ON team_memberships (organization_id, team_id) WHERE team_role = 'team_lead';

CREATE TABLE node_join_tokens (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('shared_organization', 'project_dedicated', 'personal_local')),
    project_id UUID,
    owner_user_id UUID,
    token_sha256 TEXT NOT NULL UNIQUE,
    created_by_user_id UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, owner_user_id) REFERENCES organization_memberships(
        organization_id,
        user_id
    ) ON DELETE CASCADE,
    CHECK (
        (scope = 'shared_organization' AND project_id IS NULL AND owner_user_id IS NULL)
        OR (scope = 'project_dedicated' AND project_id IS NOT NULL AND owner_user_id IS NULL)
        OR (scope = 'personal_local' AND owner_user_id IS NOT NULL AND project_id IS NULL)
    )
);

CREATE TABLE worker_nodes (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('shared_organization', 'project_dedicated', 'personal_local')),
    project_id UUID,
    owner_user_id UUID,
    attestation_status TEXT NOT NULL DEFAULT 'operator_managed' CHECK (
        attestation_status IN ('operator_managed', 'attested', 'unattested')
    ),
    status TEXT NOT NULL CHECK (status IN ('online', 'draining', 'offline', 'revoked')),
    os TEXT NOT NULL CHECK (os IN ('linux', 'macos', 'windows')),
    arch TEXT NOT NULL CHECK (arch IN ('x86_64', 'aarch64')),
    supported_isolation_tiers TEXT[] NOT NULL CHECK (
        cardinality(supported_isolation_tiers) > 0
        AND supported_isolation_tiers <@ ARRAY['microvm', 'userspace_kernel']::TEXT[]
    ),
    sandbox_runtimes TEXT[] NOT NULL CHECK (
        cardinality(sandbox_runtimes) > 0
        AND sandbox_runtimes <@ ARRAY[
            'kata',
            'gvisor',
            'libkrun',
            'docker_sandbox',
            'podman_microvm',
            'windows_whp'
        ]::TEXT[]
    ),
    installed_agent_runtimes TEXT[] NOT NULL CHECK (
        installed_agent_runtimes <@ ARRAY[
            'claude_code_cli',
            'codex_cli',
            'opencode_cli',
            'pi_cli',
            'antigravity_cli',
            'acp_generic',
            'mock_deterministic'
        ]::TEXT[]
    ),
    labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    max_concurrency INT NOT NULL DEFAULT 4 CHECK (max_concurrency > 0),
    cert_fingerprint TEXT NOT NULL UNIQUE,
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, owner_user_id) REFERENCES organization_memberships(
        organization_id,
        user_id
    ) ON DELETE RESTRICT,
    CHECK (
        (scope = 'shared_organization' AND project_id IS NULL AND owner_user_id IS NULL)
        OR (scope = 'project_dedicated' AND project_id IS NOT NULL AND owner_user_id IS NULL)
        OR (scope = 'personal_local' AND project_id IS NULL AND (owner_user_id IS NOT NULL OR status = 'revoked'))
    ),
    CHECK (
        (scope = 'personal_local' AND attestation_status IN ('attested', 'unattested'))
        OR (
            scope IN ('shared_organization', 'project_dedicated')
            AND attestation_status IN ('operator_managed', 'attested')
        )
    )
    -- The server computes supported_isolation_tiers from sandbox_runtimes using a fixed matrix (os, runtime) -> tier:
    -- kata/libkrun/docker_sandbox/podman_microvm/windows_whp -> microvm; gvisor -> userspace_kernel.
);
CREATE INDEX index_worker_nodes_match ON worker_nodes (organization_id, scope, project_id, status);

CREATE TABLE agent_grants (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL,
    project_ids UUID[] NOT NULL,
    allowed_scopes TEXT[] NOT NULL,
    allowed_secret_ids UUID[] NOT NULL DEFAULT '{}', -- references to secrets.id (not ambiguous names)
    granted_by_user_id UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE secrets (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID,
    shareable_with_project_ids UUID[] NOT NULL DEFAULT '{}', -- for organization-level secrets: explicit project allowlist (empty by default)
    name TEXT NOT NULL,
    delivery_mode TEXT NOT NULL DEFAULT 'egress_proxy' CHECK (
        delivery_mode IN ('egress_proxy', 'git_gateway', 'ssh_signing_proxy', 'webhook_signing')
    ),
    allowed_hosts TEXT[] NOT NULL DEFAULT '{}',
    dek_encrypted BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    key_version INT NOT NULL DEFAULT 1,
    updated_by_user_id UUID NOT NULL REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, id, delivery_mode),
    UNIQUE NULLS NOT DISTINCT (
        organization_id,
        project_id,
        name
    ) -- prohibit duplicates when project_id IS NULL (PG 15+)
    -- BEFORE UPDATE OF project_id, shareable_with_project_ids trigger forbids modifying a secret
    -- while active webhooks reference it (or deactivates them); in FetchRunSecrets the validity of
    -- project_id/shareable_with_project_ids/delivery_mode is re-checked for agent_grants.allowed_secret_ids.
);

CREATE TABLE user_provider_credentials (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_user_id UUID NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('anthropic', 'openai', 'google', 'custom_oidc')),
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('oauth_token', 'cli_auth_bundle', 'api_key')),
    dek_encrypted BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    key_version INT NOT NULL DEFAULT 1,
    expires_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, owner_user_id, provider),
    FOREIGN KEY (organization_id, owner_user_id) REFERENCES organization_memberships(
        organization_id,
        user_id
    ) ON DELETE CASCADE
);

CREATE TABLE run_queue (
    run_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    agent_id UUID NOT NULL,
    triggered_by_organization_member_id UUID NOT NULL, -- OrganizationMemberId from XTDB (mapped to users.id via organization_user_profiles)
    required_scope TEXT NOT NULL CHECK (
        required_scope IN ('shared_organization', 'project_dedicated', 'personal_local')
    ),
    target_node_id UUID,
    claiming_node_id UUID, -- node that reserved the slot in the claiming phase (counts toward max_concurrency)
    claim_id UUID, -- unique claim attempt ID to protect Phase 3 from a race with LeaseReaper
    agent_runtime_kind TEXT NOT NULL CHECK (
        agent_runtime_kind IN (
            'claude_code_cli',
            'codex_cli',
            'opencode_cli',
            'pi_cli',
            'antigravity_cli',
            'acp_generic',
            'mock_deterministic'
        )
    ),
    required_isolation_tier TEXT NOT NULL CHECK (required_isolation_tier IN ('microvm', 'userspace_kernel')),
    require_attested_sandbox BOOLEAN NOT NULL DEFAULT true,
    allowed_sandbox_runtimes TEXT[] NOT NULL DEFAULT '{}' CHECK (
        allowed_sandbox_runtimes <@ ARRAY[
            'kata',
            'gvisor',
            'libkrun',
            'docker_sandbox',
            'podman_microvm',
            'windows_whp'
        ]::TEXT[]
    ),
    required_labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    priority INT NOT NULL DEFAULT 20,
    status TEXT NOT NULL CHECK (
        status IN ('ready', 'claiming', 'leased', 'paused_waiting_human', 'completed', 'dead_letter')
    ),
    claim_expires_at TIMESTAMPTZ, -- TTL (15 s) for the claiming phase until fencing_token is committed to XTDB
    queue_version_tx_id BIGINT NOT NULL DEFAULT 0, -- protection against overwrite by a lagging Projector
    attempt INT NOT NULL DEFAULT 0, -- increments ONLY on infrastructure failure, not on a normal resume and not on claiming expiration
    resume_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    human_wait_expires_at TIMESTAMPTZ,
    visible_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, run_id),
    CHECK (attempt >= 0 AND resume_count >= 0 AND max_attempts > 0 AND fencing_token >= 0),
    CHECK (
        status <> 'claiming'
        OR (claiming_node_id IS NOT NULL AND claim_id IS NOT NULL AND claim_expires_at IS NOT NULL)
    ),
    -- Nodes are not physically deleted (only status = 'revoked'). ON DELETE SET NULL is not allowed here:
    -- nulling out target_node_id would widen run routing to any node.
    FOREIGN KEY (organization_id, target_node_id) REFERENCES worker_nodes(organization_id, id),
    FOREIGN KEY (organization_id, claiming_node_id) REFERENCES worker_nodes(organization_id, id)
);
CREATE INDEX index_run_queue_claim ON run_queue (
    organization_id,
    required_scope,
    project_id,
    priority DESC,
    created_at ASC
) WHERE status = 'ready';
CREATE INDEX index_run_queue_claiming_node ON run_queue (
    organization_id,
    claiming_node_id,
    claim_expires_at
) WHERE status = 'claiming';
CREATE INDEX index_run_queue_human_wait ON run_queue (
    organization_id,
    human_wait_expires_at
) WHERE status = 'paused_waiting_human';

-- Active worker leases; on waiting_human pause or completion the run_leases row is DELETED
CREATE TABLE run_leases (
    run_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    node_id UUID NOT NULL,
    selected_sandbox_runtime TEXT NOT NULL CHECK (
        selected_sandbox_runtime IN ('kata', 'gvisor', 'libkrun', 'docker_sandbox', 'podman_microvm', 'windows_whp')
    ), -- runtime selected by the server, compatible with required_isolation_tier
    fencing_token BIGINT NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    cancel_requested BOOLEAN NOT NULL DEFAULT false,
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, run_id) REFERENCES run_queue(organization_id, run_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, node_id) REFERENCES worker_nodes(organization_id, id)
);
CREATE INDEX index_run_leases_expiry ON run_leases (organization_id, lease_expires_at);
CREATE INDEX index_run_leases_node ON run_leases (organization_id, node_id);

CREATE TABLE sync_watermarks (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    last_observed_tx_id BIGINT NOT NULL DEFAULT -1, -- last fully read/enumerated XTDB tx; -1 is below the first xt.txs._id (which starts at 0, verified on XTDB 2.2.1)
    last_applied_tx_id BIGINT NOT NULL DEFAULT -1, -- only the contiguous prefix of tx fully applied in PG; -1 until tx 0 is applied
    blocked_at_tx_id BIGINT, -- first unresolved poison transaction; NULL if the prefix is intact
    last_system_from TIMESTAMPTZ NOT NULL DEFAULT '1970-01-01T00:00:00Z',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (last_applied_tx_id <= last_observed_tx_id),
    CHECK (blocked_at_tx_id IS NULL OR blocked_at_tx_id > last_applied_tx_id)
);

-- Quarantine of Projector poison events: the DLQ holds last_applied_tx_id before the poison tx;
-- last_observed_tx_id may advance further, read-your-writes and the ERASE barrier do not jump over the gap.
CREATE TABLE projector_dead_letter (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source_tx_id BIGINT NOT NULL,
    event_id UUID NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id UUID NOT NULL,
    error_detail TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX unique_projector_dead_letter_event ON projector_dead_letter (
    organization_id,
    source_tx_id,
    event_id
);

-- For PG operations (IAM/secrets/webhooks) in a single PG transaction with binding to principal_id;
-- a concurrent retry is serialized by the PK (unique index) and immediately reads the stored response.
-- XTDB domain mutations use idempotency_records in the same XTDB transaction (no dual write).
CREATE TABLE idempotency_keys (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL, -- user:<uuid> | agent:<uuid> | client:<id> (XTDB idempotency_records uses member:<organization_member_id>)
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INT, -- populated by UPDATE in the same PG transaction before COMMIT
    response_body JSONB, -- populated by UPDATE in the same PG transaction before COMMIT
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, principal_id, method, path, idempotency_key)
);
CREATE INDEX index_idempotency_keys_expiry ON idempotency_keys (organization_id, expires_at);

CREATE TABLE budgets (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('organization', 'team', 'project', 'task', 'run')),
    scope_id UUID NOT NULL,
    limit_usd NUMERIC(12, 4) CHECK (limit_usd IS NULL OR limit_usd >= 0),
    limit_tokens BIGINT CHECK (limit_tokens IS NULL OR limit_tokens >= 0),
    limit_turns INT CHECK (limit_turns IS NULL OR limit_turns >= 0),
    reserved_usd NUMERIC(12, 4) NOT NULL DEFAULT 0 CHECK (reserved_usd >= 0),
    spent_usd NUMERIC(12, 4) NOT NULL DEFAULT 0 CHECK (spent_usd >= 0),
    spent_tokens BIGINT NOT NULL DEFAULT 0 CHECK (spent_tokens >= 0),
    spent_turns INT NOT NULL DEFAULT 0 CHECK (spent_turns >= 0),
    warning_threshold INT NOT NULL DEFAULT 80 CHECK (warning_threshold BETWEEN 1 AND 100),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, scope_kind, scope_id)
);

-- Idempotent log of actual budget spend (protection against double charging and reserved_usd leaks)
CREATE TABLE usage_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    run_id UUID NOT NULL,
    attempt INT NOT NULL,
    request_id TEXT NOT NULL,
    fencing_token BIGINT NOT NULL, -- original fencing_token of the reservation; CommitUsage verifies it without requiring an active run_leases row
    team_id UUID,
    reserved_budget_ids UUID[] NOT NULL DEFAULT '{}', -- set of budgets.id captured at ReserveBudget (so that reparenting a team in team_closure does not corrupt reserved_usd)
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('reserved', 'committed', 'released', 'committed_late')),
    reserved_usd NUMERIC(12, 4) NOT NULL DEFAULT 0 CHECK (reserved_usd >= 0),
    actual_usd NUMERIC(12, 4) NOT NULL DEFAULT 0 CHECK (actual_usd >= 0),
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    turns INT NOT NULL DEFAULT 0 CHECK (turns >= 0),
    expires_at TIMESTAMPTZ NOT NULL, -- reservation TTL (5 min); a background reaper moves expired reserved -> released
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, run_id, attempt, request_id)
);
CREATE INDEX index_usage_events_reserved_expiry ON usage_events (organization_id, expires_at) WHERE status = 'reserved';

-- Team tree closure table (maintained by Projector from XTDB teams.parent_team_id;
-- used for atomic validation and increment of aggregate quotas across all ancestors)
CREATE TABLE team_closure (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    ancestor_team_id UUID NOT NULL,
    descendant_team_id UUID NOT NULL,
    depth INT NOT NULL CHECK (depth >= 0 AND depth <= 4), -- up to 5 levels (0 = the node itself, 4 edges to a leaf)
    PRIMARY KEY (organization_id, ancestor_team_id, descendant_team_id)
);
CREATE INDEX index_team_closure_descendant ON team_closure (organization_id, descendant_team_id);

CREATE TABLE webhooks (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID,
    direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    provider_kind TEXT NOT NULL DEFAULT 'generic_xfeat' CHECK (provider_kind IN ('github', 'gitlab', 'generic_xfeat')),
    target_url TEXT, -- for outbound (HTTPS port 443 only, non-global IPs and redirects forbidden)
    inbound_token_sha256 TEXT UNIQUE, -- for inbound (SHA-256 of a random 256-bit URL token)
    events TEXT[] NOT NULL DEFAULT '{}',
    signing_secret_id UUID, -- nullable after XF-25 force unlink; active webhooks still require it via trigger
    expected_delivery_mode TEXT GENERATED ALWAYS AS ('webhook_signing') STORED,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_by_user_id UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, signing_secret_id) REFERENCES secrets(
        organization_id,
        id
    ) ON DELETE SET NULL (signing_secret_id),
    -- BEFORE INSERT OR UPDATE trigger additionally checks project_id matching:
    -- secrets.project_id IS NOT DISTINCT FROM webhooks.project_id OR (secrets.project_id IS NULL AND webhooks.project_id = ANY(secrets.shareable_with_project_ids))
    CHECK (
        (direction = 'outbound' AND target_url IS NOT NULL AND inbound_token_sha256 IS NULL)
        OR (direction = 'inbound' AND target_url IS NULL AND inbound_token_sha256 IS NOT NULL)
    )
);

CREATE TABLE webhook_deliveries (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    webhook_id UUID NOT NULL,
    event_id TEXT NOT NULL, -- X-GitHub-Delivery / X-Gitlab-Event-UUID / UUID of the outgoing event
    payload JSONB, -- stored payload for outgoing outbox retries (NULL for inbound)
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempt INT NOT NULL DEFAULT 0,
    last_http_status INT,
    next_retry_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, webhook_id, event_id),
    FOREIGN KEY (organization_id, webhook_id) REFERENCES webhooks(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX index_webhook_deliveries_retry ON webhook_deliveries (
    organization_id,
    status,
    next_retry_at
) WHERE status = 'pending';

-- Registry of trusted server-side A2UI surfaces (created ONLY by Control Plane / Projector; binding surface_id <-> approval_id/context_sha256)
CREATE TABLE trusted_surfaces (
    surface_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    run_id UUID NOT NULL,
    approval_id UUID NOT NULL,
    context_sha256 TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, surface_id),
    UNIQUE (organization_id, approval_id)
);
CREATE INDEX index_trusted_surfaces_approval ON trusted_surfaces (organization_id, approval_id);

-- Deduplication and idempotency of interactive A2UI actions (bound to user, surface and stored result;
-- the FK to trusted_surfaces is intentionally absent so that dedup records survive TTL cleanup of trusted_surfaces)
CREATE TABLE a2ui_action_deduplication (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id),
    surface_id UUID NOT NULL,
    action_id UUID NOT NULL,
    approval_id UUID,
    response_status INT,
    response_body JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id, surface_id, action_id)
);

CREATE TABLE erasure_requests (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    requested_by_user_id UUID NOT NULL REFERENCES users(id),
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('user_pii', 'memory_entry', 'task_tree', 'organization_purge')),
    target_ids UUID[] NOT NULL,
    erasure_tx_id BIGINT, -- tx_id of the ERASE transaction in XTDB for the Projector barrier
    status TEXT NOT NULL CHECK (
        status IN (
            'pending',
            'xtdb_erased',
            'pg_cleaned',
            's3_cleaned',
            'xtdb_compacted',
            'storage_detached',
            'completed',
            'failed'
        )
    ),
    ledger_requested_at TIMESTAMPTZ, -- verified WORM receipt for requested; ERASE is blocked until set
    pg_cleaned_at TIMESTAMPTZ, -- verified completion of subject-scoped PG projection/credential cleanup
    worker_cache_purged_at TIMESTAMPTZ, -- verified subject/run-scoped cache purge for user_pii; may be NULL for other subject kinds
    worker_cache_kms_key_reference TEXT, -- opaque worker-cache KMS/HSM key reference; no key material
    xtdb_storage_kms_key_reference TEXT, -- opaque per-organization XTDB storage key reference captured before ERASE; no key material
    worker_cache_state TEXT NOT NULL DEFAULT 'unknown' CHECK (
        worker_cache_state IN ('unknown', 'not_provisioned', 'active', 'destroyed')
    ),
    worker_cache_inventory_completed_at TIMESTAMPTZ, -- signed inventory receipt: proves all managed cache surfaces were inventoried
    worker_cache_keys_destroyed_at TIMESTAMPTZ, -- KMS/HSM receipt only: per-organization cache DEK was cryptographically destroyed
    telemetry_purged_at TIMESTAMPTZ, -- verified subject-scoped deletion/retention action in supported logs/traces/diagnostics
    stage_receipts JSONB NOT NULL DEFAULT '{}'::jsonb, -- stage -> {sha256, verified_at}; digests only, full signed receipts remain in external WORM ledger
    external_actions JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{system_kind, opaque_resource_reference, action_kind, status, last_checked_at}]
    retention_exceptions JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{data_class, reason_code, legal_basis_reference, expires_at, owner_role}]
    s3_cleaned_at TIMESTAMPTZ, -- verified receipt after full object enumeration + delete + subject/organization DEK destruction
    xtdb_compacted_at TIMESTAMPTZ, -- verified compaction completion after erasure_tx_id
    storage_detached_at TIMESTAMPTZ, -- confirmed asynchronous DETACH/resource teardown, not merely command return
    xtdb_storage_key_destroyed_at TIMESTAMPTZ, -- crypto-shred per-organization XTDB storage key
    ledger_completed_at TIMESTAMPTZ, -- verified WORM receipt for completed; written only after required cleanup steps
    error_detail TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CHECK (
        status NOT IN ('pg_cleaned', 's3_cleaned', 'xtdb_compacted', 'storage_detached', 'completed')
        OR subject_kind = 'organization_purge'
        OR pg_cleaned_at IS NOT NULL
    ),
    CHECK (
        status NOT IN ('s3_cleaned', 'xtdb_compacted', 'storage_detached', 'completed')
        OR s3_cleaned_at IS NOT NULL
    ),
    CHECK (status NOT IN ('xtdb_compacted', 'storage_detached', 'completed') OR xtdb_compacted_at IS NOT NULL),
    CHECK (
        status NOT IN ('storage_detached', 'completed')
        OR subject_kind <> 'organization_purge'
        OR storage_detached_at IS NOT NULL
    ),
    CHECK (
        status <> 'completed'
        OR (
            erasure_tx_id IS NOT NULL
            AND ledger_requested_at IS NOT NULL
            AND (subject_kind = 'organization_purge' OR pg_cleaned_at IS NOT NULL)
            AND s3_cleaned_at IS NOT NULL
            AND xtdb_compacted_at IS NOT NULL
            AND ledger_completed_at IS NOT NULL
            AND completed_at IS NOT NULL
        )
    ),
    CHECK (status <> 'completed' OR subject_kind <> 'user_pii' OR worker_cache_purged_at IS NOT NULL),
    CHECK (
        status <> 'completed'
        OR subject_kind NOT IN ('user_pii', 'organization_purge')
        OR telemetry_purged_at IS NOT NULL
    ),
    CHECK (
        (
            worker_cache_state = 'unknown'
            AND worker_cache_kms_key_reference IS NULL
            AND worker_cache_inventory_completed_at IS NULL
            AND worker_cache_keys_destroyed_at IS NULL
        )
        OR (
            worker_cache_state = 'not_provisioned'
            AND worker_cache_kms_key_reference IS NULL
            AND worker_cache_inventory_completed_at IS NOT NULL
            AND worker_cache_keys_destroyed_at IS NULL
        )
        OR (
            worker_cache_state = 'active'
            AND worker_cache_kms_key_reference IS NOT NULL
            AND worker_cache_keys_destroyed_at IS NULL
        )
        OR (
            worker_cache_state = 'destroyed'
            AND worker_cache_kms_key_reference IS NOT NULL
            AND worker_cache_inventory_completed_at IS NOT NULL
            AND worker_cache_keys_destroyed_at IS NOT NULL
        )
    ),
    CHECK (jsonb_typeof(stage_receipts) = 'object'),
    CHECK (jsonb_typeof(external_actions) = 'array'),
    CHECK (jsonb_typeof(retention_exceptions) = 'array'),
    CHECK (
        status <> 'completed'
        OR subject_kind <> 'organization_purge'
        OR (
            xtdb_storage_key_destroyed_at IS NOT NULL
            AND xtdb_storage_kms_key_reference IS NOT NULL
            AND worker_cache_inventory_completed_at IS NOT NULL
            AND worker_cache_state IN ('not_provisioned', 'destroyed')
            AND (
                (
                    worker_cache_state = 'not_provisioned'
                    AND worker_cache_kms_key_reference IS NULL
                    AND worker_cache_keys_destroyed_at IS NULL
                )
                OR (
                    worker_cache_state = 'destroyed'
                    AND worker_cache_kms_key_reference IS NOT NULL
                    AND worker_cache_keys_destroyed_at IS NOT NULL
                )
            )
        )
    )
);

-- Protection against resurrection of deleted entities by a lagging Projector
CREATE TABLE erasure_tombstones (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    entity_id UUID NOT NULL,
    erasure_tx_id BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, entity_type, entity_id)
);

-- Two-phase reference accounting (pending -> pinned) and retention-pinning for SeaweedFS objects
CREATE TABLE s3_blob_references (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    s3_key TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id UUID NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'pinned')),
    pending_expires_at TIMESTAMPTZ, -- TTL 24 h for pending; GC verifies the entity is absent in XTDB before deletion
    pinned_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, s3_key, entity_type, entity_id)
);
CREATE INDEX index_s3_blob_references_key ON s3_blob_references (organization_id, s3_key);

-- Envelope encryption keys for subject S3 blobs (for crypto-shredding PII on GDPR ERASE, incl. old S3 backups)
CREATE TABLE subject_s3_keys (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    organization_member_id UUID NOT NULL,
    dek_encrypted BYTEA, -- wrapped by KEK (PgEnvelope/OpenBao) with AAD (organization_id, organization_member_id, key_version); nulled (NULL) on GDPR ERASE
    key_version INT NOT NULL DEFAULT 1,
    is_destroyed BOOLEAN NOT NULL DEFAULT false,
    destroyed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, organization_member_id),
    CHECK (
        (is_destroyed AND dek_encrypted IS NULL AND destroyed_at IS NOT NULL)
        OR (NOT is_destroyed AND dek_encrypted IS NOT NULL AND destroyed_at IS NULL)
    )
);

-- =====================================================================
-- 3. DERIVED PROJECTIONS AND SEARCH (written ONLY by Projector / Embedder)
--    projection_projects / projection_tasks / projection_runs — current-state projections;
--    projection_memory_entries — versioned projection with system_from..system_to history.
-- =====================================================================

CREATE TABLE projection_projects (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_team_id UUID NOT NULL,
    slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'archived')),
    require_attested_sandbox BOOLEAN NOT NULL DEFAULT true,
    sandbox_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_tx_id BIGINT NOT NULL,
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, slug)
);

CREATE TABLE projection_tasks (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL,
    parent_task_id UUID,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('draft', 'ready', 'in_progress', 'blocked', 'in_review', 'failed', 'done', 'cancelled')
    ),
    priority INT NOT NULL,
    assigned_agent_id UUID,
    retry_on_agent_error BOOLEAN NOT NULL DEFAULT false,
    source_tx_id BIGINT NOT NULL,
    source_system_from TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, id)
);
CREATE INDEX index_projection_tasks_organization_status ON projection_tasks (organization_id, project_id, status);

-- Read contract: lists/filters/run statuses in the REST API and UI are read from projection_runs (PG);
-- full context_manifests, context_manifest_events, time-travel and audit are read directly from XTDB.
CREATE TABLE projection_runs (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    agent_id UUID NOT NULL,
    triggered_by_organization_member_id UUID NOT NULL,
    assigned_node_id UUID,
    selected_sandbox_runtime TEXT CHECK (
        selected_sandbox_runtime IS NULL
        OR selected_sandbox_runtime IN ('kata', 'gvisor', 'libkrun', 'docker_sandbox', 'podman_microvm', 'windows_whp')
    ),
    execution_mode TEXT NOT NULL CHECK (execution_mode IN ('remote_team', 'hybrid_local_node', 'standalone_local')),
    source_erased BOOLEAN NOT NULL DEFAULT false,
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'leased', 'running', 'waiting_human', 'succeeded', 'failed', 'cancelled', 'timed_out')
    ),
    fencing_token BIGINT NOT NULL,
    snapshot_system_time TIMESTAMPTZ, -- NULL for queued/leased until the PrepareRunContext phase completes
    snapshot_valid_time TIMESTAMPTZ,
    context_manifest_id UUID,
    pty_recording_s3_key TEXT,
    workspace_snapshot_s3_key TEXT,
    exit_code INT,
    error_summary TEXT,
    source_tx_id BIGINT NOT NULL,
    source_system_from TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, id)
);
CREATE INDEX index_projection_runs_task ON projection_runs (organization_id, task_id, source_system_from DESC);

-- Versioned memory projection partitioned by organization_id (a separate HNSW index per organization partition)
CREATE TABLE projection_memory_entries (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID,
    task_id UUID, -- for ACL filtering of scope = 'task'
    run_id UUID, -- for ACL filtering of scope = 'run'
    scope TEXT NOT NULL CHECK (scope IN ('run', 'task', 'project', 'organization')),
    kind TEXT NOT NULL CHECK (kind IN ('fact', 'decision', 'procedure', 'constraint', 'lesson')),
    status TEXT NOT NULL CHECK (status IN ('candidate', 'active', 'superseded', 'archived', 'erased')),
    acl_visibility TEXT NOT NULL CHECK (
        acl_visibility IN ('organization_members', 'project_members', 'team_scoped', 'explicit_members')
    ),
    allowed_team_ids UUID[] NOT NULL DEFAULT '{}',
    allowed_organization_member_ids UUID[] NOT NULL DEFAULT '{}',
    title TEXT NOT NULL,
    content TEXT NOT NULL, -- Markdown
    content_sha256 TEXT NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_to TIMESTAMPTZ,
    system_from TIMESTAMPTZ NOT NULL,
    system_to TIMESTAMPTZ, -- NULL for the current version; populated when a new version appears
    source_tx_id BIGINT NOT NULL,
    fts_document TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('russian', coalesce(title, '')), 'A') || setweight(
            to_tsvector('russian', coalesce(content, '')),
            'B'
        )
    ) STORED,
    embedding extensions.VECTOR(
        1536
    ), -- [provisional: Q2] default dimension until question #2 is closed; model change goes through a versioned re-embedder and a read switch via organizations.active_embedding_model
    embedding_model TEXT,
    PRIMARY KEY (organization_id, id, system_from, valid_from)
) PARTITION BY LIST (organization_id);
-- On organization provisioning the partition is created via the SECURITY DEFINER function
-- provision_organization_memory_partition(UUID) on behalf of the migration role (xfeat_app does not own the table!):
-- it creates projection_memory_entries_<organization_hex>, local GIN(fts_document) indexes,
-- HNSW(embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64), btree, and enables ENABLE/FORCE RLS
-- on the partition itself (no default partition is created). Target scale of LIST partitions in v1.0: up to 200 organizations;
-- above 200 organizations or > 5–10 million vectors — planned move behind the MemoryIndex trait to Qdrant.

CREATE TABLE projection_repositories (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    git_url TEXT NOT NULL,
    owner_team_id UUID NOT NULL,
    owner_team_slug TEXT NOT NULL DEFAULT '',
    visibility TEXT NOT NULL CHECK (visibility IN ('organization_public_ro', 'project_scoped', 'team_scoped')),
    allowed_project_ids UUID[] NOT NULL DEFAULT '{}',
    access_policy TEXT NOT NULL CHECK (access_policy IN ('auto_ro', 'auto_rw', 'approval_ro', 'approval_rw')),
    product_ids UUID[] NOT NULL DEFAULT '{}',
    tags TEXT[] NOT NULL DEFAULT '{}',
    description TEXT NOT NULL DEFAULT '',
    source_tx_id BIGINT NOT NULL,
    fts_document TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(slug, '')), 'A') || setweight(
            to_tsvector('simple', coalesce(immutable_text_array_to_string(tags, ' '), '')),
            'B'
        ) || setweight(to_tsvector('russian', coalesce(description, '')), 'C')
    ) STORED,
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, slug)
);
CREATE INDEX index_projection_repositories_fts ON projection_repositories USING GIN (fts_document);
CREATE INDEX index_projection_repositories_products ON projection_repositories USING GIN (product_ids);
CREATE INDEX index_projection_repositories_allowed_projects ON projection_repositories USING GIN (allowed_project_ids);

CREATE TABLE projection_agent_profiles (
    id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_team_id UUID NOT NULL,
    project_id UUID, -- nullable: NULL for a team-wide profile, UUID for a project profile
    name TEXT NOT NULL,
    agent_runtime_kind TEXT NOT NULL CHECK (
        agent_runtime_kind IN (
            'claude_code_cli',
            'codex_cli',
            'opencode_cli',
            'pi_cli',
            'antigravity_cli',
            'acp_generic',
            'mock_deterministic'
        )
    ),
    delegation_policy TEXT NOT NULL CHECK (delegation_policy IN ('auto_accept', 'require_team_approval', 'team_only')),
    allowed_caller_project_ids UUID[] NOT NULL DEFAULT '{}',
    owned_repository_ids UUID[] NOT NULL DEFAULT '{}', -- computed by Projector from repositories WHERE owner_team_id = agent.owner_team_id (plus default_repositories)
    stacks TEXT[] NOT NULL DEFAULT '{}',
    work_types TEXT[] NOT NULL DEFAULT '{}',
    profile_version INT NOT NULL,
    is_active BOOLEAN NOT NULL,
    source_tx_id BIGINT NOT NULL,
    PRIMARY KEY (organization_id, id)
);
CREATE INDEX index_projection_agent_profiles_route ON projection_agent_profiles (
    organization_id,
    owner_team_id,
    is_active
);
CREATE INDEX index_projection_agent_profiles_repositories ON projection_agent_profiles USING GIN (owned_repository_ids);
CREATE INDEX index_projection_agent_profiles_callers ON projection_agent_profiles USING GIN (
    allowed_caller_project_ids
);

-- =====================================================================
-- 4. FORCE ROW LEVEL SECURITY (RLS) FOR ALL 32 TENANT TABLES
-- =====================================================================

DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'organization_user_profiles',
        'organization_memberships',
        'organization_membership_projects',
        'organization_invitations',
        'team_memberships',
        'node_join_tokens',
        'worker_nodes',
        'agent_grants',
        'secrets',
        'user_provider_credentials',
        'run_queue',
        'run_leases',
        'sync_watermarks',
        'projector_dead_letter',
        'idempotency_keys',
        'budgets',
        'usage_events',
        'team_closure',
        'webhooks',
        'webhook_deliveries',
        'trusted_surfaces',
        'a2ui_action_deduplication',
        'erasure_requests',
        'erasure_tombstones',
        's3_blob_references',
        'subject_s3_keys',
        'projection_projects',
        'projection_tasks',
        'projection_runs',
        'projection_memory_entries',
        'projection_repositories',
        'projection_agent_profiles'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (organization_id = app.tenant_organization_id()) WITH CHECK (organization_id = app.tenant_organization_id());',
            t
        );
    END LOOP;
END
$$;

-- =====================================================================
-- 5. INTEGRITY AND LOOKUP-TABLE SYNCHRONIZATION TRIGGERS
-- =====================================================================

-- 5.1. Forbid cycles in the organization hierarchy (A -> B -> C -> A)
CREATE FUNCTION trigger_function_organizations_no_cycle()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
DECLARE
    has_cycle BOOLEAN;
    max_depth INT;
BEGIN
    IF NEW.parent_organization_id IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('organizations_hierarchy'));
    WITH RECURSIVE ancestors AS (
        SELECT id, parent_organization_id, 1 AS depth
        FROM organizations
        WHERE id = NEW.parent_organization_id
        UNION ALL
        SELECT o.id, o.parent_organization_id, a.depth + 1
        FROM organizations o
            JOIN ancestors a ON o.id = a.parent_organization_id
        WHERE a.depth < 33
    )
    SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = NEW.id), COALESCE(MAX(depth), 0)
    INTO has_cycle, max_depth
    FROM ancestors;
    IF has_cycle THEN
        RAISE EXCEPTION 'Cycle detected in organizations.parent_organization_id for %', NEW.id;
    END IF;
    IF max_depth >= 32 THEN
        RAISE EXCEPTION 'Maximum organization hierarchy depth (32) exceeded for %', NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_organizations_no_cycle BEFORE INSERT OR UPDATE OF parent_organization_id ON organizations FOR EACH ROW EXECUTE FUNCTION trigger_function_organizations_no_cycle();

-- 5.2. Synchronize user_organization_lookup and clear project roles when role is organization_auditor
CREATE FUNCTION trigger_function_sync_user_organization_lookup()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM user_organization_lookup
        WHERE user_id = OLD.user_id AND organization_id = OLD.organization_id;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE'
        AND (OLD.user_id IS DISTINCT FROM NEW.user_id OR OLD.organization_id IS DISTINCT FROM NEW.organization_id) THEN
        DELETE FROM user_organization_lookup
        WHERE user_id = OLD.user_id AND organization_id = OLD.organization_id;
    END IF;
    INSERT INTO user_organization_lookup (user_id, organization_id, role)
    VALUES (NEW.user_id, NEW.organization_id, NEW.role)
    ON CONFLICT (user_id, organization_id) DO UPDATE
    SET role = EXCLUDED.role;
    IF NEW.role = 'organization_auditor' THEN
        DELETE FROM organization_membership_projects
        WHERE organization_id = NEW.organization_id AND user_id = NEW.user_id;
        DELETE FROM team_memberships
        WHERE organization_id = NEW.organization_id AND user_id = NEW.user_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_sync_user_organization_lookup AFTER INSERT OR UPDATE OR DELETE ON organization_memberships FOR EACH ROW EXECUTE FUNCTION trigger_function_sync_user_organization_lookup();

-- Forbid direct INSERT/UPDATE of project and team roles for a user with the organization_auditor role.
-- FOR SHARE on the membership row serializes the check with a concurrent UPDATE role='organization_auditor'.
CREATE FUNCTION trigger_function_membership_projects_no_auditor()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
DECLARE
    v_role TEXT;
BEGIN
    SELECT role
    INTO v_role
    FROM organization_memberships
    WHERE organization_id = NEW.organization_id AND user_id = NEW.user_id
    FOR SHARE;
    IF v_role = 'organization_auditor' THEN
        RAISE EXCEPTION 'Auditor cannot hold project roles in organization %', NEW.organization_id USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_membership_projects_no_auditor BEFORE INSERT OR UPDATE ON organization_membership_projects FOR EACH ROW EXECUTE FUNCTION trigger_function_membership_projects_no_auditor();

CREATE FUNCTION trigger_function_team_memberships_no_auditor()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
DECLARE
    v_role TEXT;
BEGIN
    SELECT role
    INTO v_role
    FROM organization_memberships
    WHERE organization_id = NEW.organization_id AND user_id = NEW.user_id
    FOR SHARE;
    IF v_role = 'organization_auditor' THEN
        RAISE EXCEPTION 'organization_auditor cannot hold team roles in organization %', NEW.organization_id USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_team_memberships_no_auditor BEFORE INSERT OR UPDATE ON team_memberships FOR EACH ROW EXECUTE FUNCTION trigger_function_team_memberships_no_auditor();

-- 5.3. Synchronization of node_join_token_lookup
CREATE FUNCTION trigger_function_sync_node_join_token_lookup()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM node_join_token_lookup
        WHERE token_sha256 = OLD.token_sha256;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.token_sha256 IS DISTINCT FROM NEW.token_sha256 THEN
        DELETE FROM node_join_token_lookup
        WHERE token_sha256 = OLD.token_sha256;
    END IF;
    IF NEW.consumed_at IS NOT NULL THEN
        DELETE FROM node_join_token_lookup
        WHERE token_sha256 = NEW.token_sha256;
    ELSE
        INSERT INTO node_join_token_lookup (token_sha256, organization_id, expires_at)
        VALUES (NEW.token_sha256, NEW.organization_id, NEW.expires_at)
        ON CONFLICT (token_sha256) DO UPDATE
        SET organization_id = EXCLUDED.organization_id, expires_at = EXCLUDED.expires_at;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_sync_node_join_token_lookup AFTER INSERT OR UPDATE OR DELETE ON node_join_tokens FOR EACH ROW EXECUTE FUNCTION trigger_function_sync_node_join_token_lookup();

-- 5.4. Synchronization of webhook_inbound_lookup
CREATE FUNCTION trigger_function_sync_webhook_inbound_lookup()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.inbound_token_sha256 IS NOT NULL THEN
            DELETE FROM webhook_inbound_lookup
            WHERE inbound_token_sha256 = OLD.inbound_token_sha256;
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE'
        AND OLD.inbound_token_sha256 IS NOT NULL
        AND OLD.inbound_token_sha256 IS DISTINCT FROM NEW.inbound_token_sha256 THEN
        DELETE FROM webhook_inbound_lookup
        WHERE inbound_token_sha256 = OLD.inbound_token_sha256;
    END IF;
    IF NEW.direction = 'inbound' AND NEW.inbound_token_sha256 IS NOT NULL AND NEW.is_active THEN
        INSERT INTO webhook_inbound_lookup (inbound_token_sha256, webhook_id, organization_id, is_active)
        VALUES (NEW.inbound_token_sha256, NEW.id, NEW.organization_id, true)
        ON CONFLICT (inbound_token_sha256) DO UPDATE
        SET webhook_id = EXCLUDED.webhook_id, organization_id = EXCLUDED.organization_id, is_active = true;
    ELSIF NEW.inbound_token_sha256 IS NOT NULL THEN
        DELETE FROM webhook_inbound_lookup
        WHERE inbound_token_sha256 = NEW.inbound_token_sha256;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_sync_webhook_inbound_lookup AFTER INSERT OR UPDATE OR DELETE ON webhooks FOR EACH ROW EXECUTE FUNCTION trigger_function_sync_webhook_inbound_lookup();

-- 5.5. Synchronization of invitation_token_lookup
CREATE FUNCTION trigger_function_sync_invitation_token_lookup()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM invitation_token_lookup
        WHERE token_sha256 = OLD.token_sha256;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.token_sha256 IS DISTINCT FROM NEW.token_sha256 THEN
        DELETE FROM invitation_token_lookup
        WHERE token_sha256 = OLD.token_sha256;
    END IF;
    IF NEW.accepted_at IS NOT NULL THEN
        DELETE FROM invitation_token_lookup
        WHERE token_sha256 = NEW.token_sha256;
    ELSE
        INSERT INTO invitation_token_lookup (token_sha256, invitation_id, organization_id, expires_at)
        VALUES (NEW.token_sha256, NEW.id, NEW.organization_id, NEW.expires_at)
        ON CONFLICT (token_sha256) DO UPDATE
        SET
            invitation_id = EXCLUDED.invitation_id,
            organization_id = EXCLUDED.organization_id,
            expires_at = EXCLUDED.expires_at;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_sync_invitation_token_lookup AFTER INSERT OR UPDATE OR DELETE ON organization_invitations FOR EACH ROW EXECUTE FUNCTION trigger_function_sync_invitation_token_lookup();

-- 5.6. Two-way verification of project_id between webhooks and secrets
CREATE FUNCTION trigger_function_webhooks_secret_project_check()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
DECLARE
    s_project_id UUID;
    s_shareable UUID[];
    s_delivery_mode TEXT;
BEGIN
    IF NEW.signing_secret_id IS NULL THEN
        IF NEW.is_active THEN
            RAISE EXCEPTION 'Active webhook requires signing_secret_id';
        END IF;
        RETURN NEW;
    END IF;
    SELECT project_id, shareable_with_project_ids, delivery_mode
    INTO s_project_id, s_shareable, s_delivery_mode
    FROM secrets
    WHERE organization_id = NEW.organization_id AND id = NEW.signing_secret_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Signing secret % not found in organization %', NEW.signing_secret_id, NEW.organization_id;
    END IF;
    IF s_delivery_mode IS DISTINCT FROM 'webhook_signing' THEN
        RAISE EXCEPTION 'Signing secret % must have delivery_mode webhook_signing', NEW.signing_secret_id;
    END IF;
    IF NOT NEW.is_active THEN
        RETURN NEW;
    END IF;
    IF s_project_id IS DISTINCT FROM NEW.project_id
        AND NOT (s_project_id IS NULL AND NEW.project_id = ANY(s_shareable)) THEN
        RAISE EXCEPTION 'Signing secret % is not scoped for webhook project %', NEW.signing_secret_id, NEW.project_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_webhooks_secret_project_check BEFORE INSERT OR UPDATE OF project_id, signing_secret_id, is_active ON webhooks FOR EACH ROW EXECUTE FUNCTION trigger_function_webhooks_secret_project_check();

CREATE FUNCTION trigger_function_secrets_protect_webhooks()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.delivery_mode IS DISTINCT FROM OLD.delivery_mode
        AND EXISTS (
            SELECT 1
            FROM webhooks w
            WHERE w.organization_id = NEW.organization_id AND w.signing_secret_id = NEW.id
        ) THEN
        RAISE EXCEPTION 'Cannot change delivery_mode of secret % while webhooks reference it', NEW.id;
    END IF;
    IF EXISTS (
        SELECT 1
        FROM webhooks w
        WHERE w.organization_id = NEW.organization_id
            AND w.signing_secret_id = NEW.id
            AND w.is_active
            AND NEW.project_id IS DISTINCT FROM w.project_id
            AND NOT (NEW.project_id IS NULL AND w.project_id = ANY(NEW.shareable_with_project_ids))
    ) THEN
        RAISE EXCEPTION 'Cannot change scope of secret % while active webhooks depend on it', NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_secrets_protect_webhooks BEFORE UPDATE OF project_id, shareable_with_project_ids, delivery_mode ON secrets FOR EACH ROW EXECUTE FUNCTION trigger_function_secrets_protect_webhooks();

-- 5.7. Auto-update of updated_at
CREATE FUNCTION trigger_function_touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trigger_touch_organization_user_profiles BEFORE UPDATE ON organization_user_profiles FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();
CREATE TRIGGER trigger_touch_secrets BEFORE UPDATE ON secrets FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();
CREATE TRIGGER trigger_touch_user_provider_credentials BEFORE UPDATE ON user_provider_credentials FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();
CREATE TRIGGER trigger_touch_budgets BEFORE UPDATE ON budgets FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();
CREATE TRIGGER trigger_touch_sync_watermarks BEFORE UPDATE ON sync_watermarks FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();
CREATE TRIGGER trigger_touch_local_user_credentials BEFORE UPDATE ON local_user_credentials FOR EACH ROW EXECUTE FUNCTION trigger_function_touch_updated_at();

-- 5.8. Revocation of personal_local nodes before membership deletion (otherwise the FK blocks member deletion and GDPR ERASE)
CREATE FUNCTION trigger_function_membership_revoke_local_nodes()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
BEGIN
    UPDATE worker_nodes
    SET
        status = 'revoked',
        owner_user_id = NULL,
        name = 'revoked',
        labels = '{}'::jsonb,
        cert_fingerprint = 'erased:' || id::text
    WHERE organization_id = OLD.organization_id AND owner_user_id = OLD.user_id;
    RETURN OLD;
END;
$$;

CREATE TRIGGER trigger_membership_revoke_local_nodes BEFORE DELETE ON organization_memberships FOR EACH ROW EXECUTE FUNCTION trigger_function_membership_revoke_local_nodes();

-- =====================================================================
-- 6. SECURITY DEFINER FUNCTIONS FOR BOOTSTRAP AND CONTROLLED ACCESS
--    (each function is declared with a fixed SET search_path = pg_catalog, public
--     or pg_catalog, public, extensions for pgvector functions and checks app.tenant_user_id()/tenant_organization_id() / role from the signed TenantTx)
-- =====================================================================

-- 6.1. OIDC JIT resolution / user creation (returns user_id; STRICT forbids NULL arguments;
-- 'local' and empty strings are forbidden so the OIDC path cannot intersect with auth_mode = 'local')
CREATE FUNCTION resolve_or_create_user_by_oidc(p_issuer TEXT, p_subject TEXT, p_new_user_id UUID)
RETURNS UUID
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID;
    v_is_disabled BOOLEAN;
BEGIN
    IF p_issuer = '' OR p_subject = '' OR lower(btrim(p_issuer)) = 'local' THEN
        RAISE EXCEPTION 'Invalid OIDC issuer or subject' USING ERRCODE = '22023';
    END IF;
    SELECT id, is_disabled
    INTO v_user_id, v_is_disabled
    FROM users
    WHERE oidc_issuer = p_issuer AND oidc_subject = p_subject;
    IF FOUND THEN
        IF v_is_disabled THEN
            RAISE EXCEPTION 'OIDC user is disabled' USING ERRCODE = '42501';
        END IF;
        RETURN v_user_id;
    END IF;
    INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled)
    VALUES (p_new_user_id, p_issuer, p_subject, false)
    ON CONFLICT (oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL DO NOTHING;
    SELECT id, is_disabled
    INTO v_user_id, v_is_disabled
    FROM users
    WHERE oidc_issuer = p_issuer AND oidc_subject = p_subject;
    IF v_is_disabled THEN
        RAISE EXCEPTION 'OIDC user is disabled' USING ERRCODE = '42501';
    END IF;
    RETURN v_user_id;
END;
$$;

-- 6.1b. Controlled SECURITY DEFINER functions for auth_mode = 'local' and checks of users.is_disabled
-- (direct access of xfeat_app to users, local_bootstrap_tokens, local_user_credentials and user_device_tokens is closed)
CREATE FUNCTION consume_local_bootstrap_and_create_owner(
    p_token_sha256 TEXT,
    p_user_id UUID,
    p_login TEXT,
    p_password_hash TEXT
)
RETURNS UUID
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_login TEXT := lower(btrim(p_login));
BEGIN
    IF v_login = '' OR p_password_hash = '' THEN
        RAISE EXCEPTION 'Login and password hash must not be empty' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('xfeat_local_bootstrap'));
    IF EXISTS (SELECT 1 FROM users WHERE oidc_issuer = 'local') THEN
        RAISE EXCEPTION 'Local owner already initialized' USING ERRCODE = '42501';
    END IF;
    UPDATE local_bootstrap_tokens
    SET consumed_at = now()
    WHERE token_sha256 = p_token_sha256 AND consumed_at IS NULL AND expires_at > now();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid or expired local bootstrap token' USING ERRCODE = '42501';
    END IF;
    INSERT INTO users (id, oidc_issuer, oidc_subject)
    VALUES (p_user_id, 'local', v_login);
    INSERT INTO local_user_credentials (user_id, password_hash)
    VALUES (p_user_id, p_password_hash);
    RETURN p_user_id;
END;
$$;

-- XF-19: one-time startup bootstrap token issuance (CLI `xfeat-server init-owner`).
CREATE FUNCTION create_local_bootstrap_token(p_token_sha256 TEXT, p_expires_at TIMESTAMPTZ)
RETURNS VOID
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_token_sha256 !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'local bootstrap token hash must be 64 lowercase hex characters' USING ERRCODE = '22023';
    END IF;
    IF p_expires_at <= now() OR p_expires_at > now() + interval '30 minutes' THEN
        RAISE EXCEPTION 'local bootstrap token expiry must be in the future and at most 30 minutes' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('xfeat_local_bootstrap'));
    IF EXISTS (SELECT 1 FROM users WHERE oidc_issuer = 'local') THEN
        RAISE EXCEPTION 'Local owner already initialized' USING ERRCODE = '42501';
    END IF;
    DELETE FROM local_bootstrap_tokens
    WHERE consumed_at IS NULL OR expires_at <= now();
    INSERT INTO local_bootstrap_tokens (token_sha256, expires_at)
    VALUES (p_token_sha256, p_expires_at);
END;
$$;

CREATE FUNCTION resolve_local_user_credentials(p_login TEXT)
RETURNS TABLE (user_id UUID, password_hash TEXT)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
SELECT u.id, c.password_hash
FROM users u
    JOIN local_user_credentials c ON c.user_id = u.id
WHERE u.oidc_issuer = 'local' AND u.oidc_subject = lower(btrim(p_login)) AND NOT u.is_disabled;
$$;

-- XF-19: credentials of the signed current user for POST /v1/auth/local/password.
CREATE FUNCTION get_current_local_user_credentials()
RETURNS TABLE (user_id UUID, login TEXT, password_hash TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID := app.tenant_user_id();
    v_login TEXT;
    v_password_hash TEXT;
BEGIN
    IF NOT app.tenant_context_is_valid()
        OR v_user_id IS NULL
        OR app.tenant_principal() IS DISTINCT FROM 'interactive_user' THEN
        RAISE EXCEPTION 'a valid signed TenantTx user principal is required' USING ERRCODE = '42501';
    END IF;
    SELECT u.oidc_subject, c.password_hash
    INTO v_login, v_password_hash
    FROM users u
        JOIN local_user_credentials c ON c.user_id = u.id
    WHERE u.id = v_user_id AND u.oidc_issuer = 'local' AND NOT u.is_disabled;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Local credentials not found for user' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT v_user_id, v_login, v_password_hash;
END;
$$;

-- XF-19: administrative CLI `xfeat-server reset-password <login>`.
CREATE FUNCTION reset_local_user_password(p_login TEXT, p_new_password_hash TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_login TEXT := lower(btrim(p_login));
    v_user_id UUID;
BEGIN
    IF p_login IS NULL OR v_login = '' OR p_new_password_hash IS NULL OR p_new_password_hash = '' THEN
        RAISE EXCEPTION 'Login and password hash must not be empty' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('xfeat_local_password:' || v_login));
    SELECT u.id
    INTO v_user_id
    FROM users u
        JOIN local_user_credentials c ON c.user_id = u.id
    WHERE u.oidc_issuer = 'local' AND u.oidc_subject = v_login
    FOR UPDATE OF u, c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Local credentials not found for login' USING ERRCODE = '42501';
    END IF;
    UPDATE local_user_credentials
    SET password_hash = p_new_password_hash
    WHERE user_id = v_user_id;
    DELETE FROM bff_sessions
    WHERE user_id = v_user_id;
    UPDATE user_device_tokens
    SET revoked_at = now()
    WHERE user_id = v_user_id AND revoked_at IS NULL;
    RETURN v_user_id;
END;
$$;

CREATE FUNCTION create_local_user_for_invitation(
    p_invitation_token_sha256 TEXT,
    p_user_id UUID,
    p_login TEXT,
    p_password_hash TEXT
)
RETURNS UUID
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_login TEXT := lower(btrim(p_login));
BEGIN
    IF v_login = '' OR p_password_hash = '' THEN
        RAISE EXCEPTION 'Login and password hash must not be empty' USING ERRCODE = '22023';
    END IF;
    -- The account is created only against a valid invitation (redeemed in the same transaction by the calling code)
    PERFORM 1
    FROM invitation_token_lookup
    WHERE token_sha256 = p_invitation_token_sha256 AND expires_at > now()
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid or expired invitation token' USING ERRCODE = '42501';
    END IF;
    INSERT INTO users (id, oidc_issuer, oidc_subject)
    VALUES (p_user_id, 'local', v_login);
    INSERT INTO local_user_credentials (user_id, password_hash)
    VALUES (p_user_id, p_password_hash);
    RETURN p_user_id;
END;
$$;

CREATE FUNCTION update_local_user_password(p_new_password_hash TEXT, p_keep_session_sha256 TEXT DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_user_id IS NULL OR p_new_password_hash IS NULL OR p_new_password_hash = '' THEN
        RAISE EXCEPTION 'a valid signed TenantTx user principal and non-empty password hash are required' USING ERRCODE = '42501';
    END IF;
    UPDATE local_user_credentials
    SET password_hash = p_new_password_hash
    WHERE user_id = v_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Local credentials not found for user' USING ERRCODE = '42501';
    END IF;
    DELETE FROM bff_sessions
    WHERE user_id = v_user_id AND (p_keep_session_sha256 IS NULL OR session_id_sha256 <> p_keep_session_sha256);
END;
$$;

CREATE FUNCTION authenticate_device_token(p_token_sha256 TEXT)
RETURNS UUID
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID;
BEGIN
    SELECT t.user_id
    INTO v_user_id
    FROM user_device_tokens t
        JOIN users u ON u.id = t.user_id
    WHERE t.token_sha256 = p_token_sha256
        AND t.revoked_at IS NULL
        AND (t.expires_at IS NULL OR t.expires_at > now())
        AND NOT u.is_disabled;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    UPDATE user_device_tokens
    SET last_used_at = now()
    WHERE token_sha256 = p_token_sha256 AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes');
    RETURN v_user_id;
END;
$$;

CREATE FUNCTION create_user_device_token(p_id UUID, p_token_sha256 TEXT, p_label TEXT, p_expires_at TIMESTAMPTZ)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with user principal is required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = v_user_id AND NOT is_disabled) THEN
        RAISE EXCEPTION 'User is disabled or not found' USING ERRCODE = '42501';
    END IF;
    IF p_id IS NULL OR p_token_sha256 IS NULL OR p_token_sha256 !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid device token id or hash' USING ERRCODE = '22023';
    END IF;
    IF p_label IS NULL OR btrim(p_label) = '' OR char_length(p_label) > 128 THEN
        RAISE EXCEPTION 'device token label must be 1..128 characters' USING ERRCODE = '22023';
    END IF;
    IF p_expires_at IS NOT NULL AND p_expires_at <= now() THEN
        RAISE EXCEPTION 'device token expiry must be in the future' USING ERRCODE = '22023';
    END IF;
    INSERT INTO user_device_tokens (id, token_sha256, user_id, label, expires_at)
    VALUES (p_id, p_token_sha256, v_user_id, p_label, p_expires_at);
    RETURN p_id;
END;
$$;

CREATE FUNCTION list_user_device_tokens()
RETURNS TABLE (
    id UUID,
    label TEXT,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
-- dprint-ignore
#variable_conflict use_column
DECLARE
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with user principal is required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = v_user_id AND NOT is_disabled) THEN
        RAISE EXCEPTION 'User is disabled or not found' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
        SELECT t.id, t.label, t.expires_at, t.last_used_at, t.revoked_at, t.created_at
        FROM user_device_tokens t
        WHERE t.user_id = v_user_id
        ORDER BY t.created_at DESC;
END;
$$;

CREATE FUNCTION revoke_user_device_token(p_token_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with user principal is required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = v_user_id AND NOT is_disabled) THEN
        RAISE EXCEPTION 'User is disabled or not found' USING ERRCODE = '42501';
    END IF;
    UPDATE user_device_tokens
    SET revoked_at = now()
    WHERE id = p_token_id AND user_id = v_user_id AND revoked_at IS NULL;
    RETURN FOUND;
END;
$$;

-- XF-19: narrow SECURITY DEFINER session rotation/deletion (xfeat_app has no SELECT on bff_sessions).
CREATE FUNCTION rotate_bff_session(
    p_old_session_id_sha256 TEXT,
    p_new_session_id_sha256 TEXT,
    p_refresh_token_encrypted BYTEA,
    p_refresh_token_nonce BYTEA,
    p_key_version INT,
    p_expires_at TIMESTAMPTZ
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_old_session_id_sha256 IS NULL
        OR p_new_session_id_sha256 IS NULL
        OR p_old_session_id_sha256 !~ '^[0-9a-f]{64}$'
        OR p_new_session_id_sha256 !~ '^[0-9a-f]{64}$'
        OR p_old_session_id_sha256 = p_new_session_id_sha256
        OR p_key_version IS NULL
        OR p_key_version < 1
        OR p_expires_at IS NULL
        OR p_expires_at <= now() THEN
        RAISE EXCEPTION 'invalid BFF session rotation parameters' USING ERRCODE = '22023';
    END IF;
    IF p_refresh_token_encrypted IS NOT NULL
        AND p_refresh_token_nonce IS NOT NULL
        AND octet_length(p_refresh_token_nonce) <> 12 THEN
        RAISE EXCEPTION 'refresh token nonce must be 12 bytes' USING ERRCODE = '22023';
    END IF;
    UPDATE bff_sessions
    SET
        session_id_sha256 = p_new_session_id_sha256,
        refresh_token_encrypted = p_refresh_token_encrypted,
        refresh_token_nonce = p_refresh_token_nonce,
        key_version = p_key_version,
        expires_at = p_expires_at,
        last_seen_at = now()
    WHERE session_id_sha256 = p_old_session_id_sha256 AND expires_at > now();
    RETURN FOUND;
END;
$$;

CREATE FUNCTION delete_bff_session(p_session_id_sha256 TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_session_id_sha256 !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid BFF session hash' USING ERRCODE = '22023';
    END IF;
    DELETE FROM bff_sessions
    WHERE session_id_sha256 = p_session_id_sha256;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION get_active_bff_session(p_session_id_sha256 TEXT)
RETURNS TABLE (
    session_id_sha256 TEXT,
    user_id UUID,
    csrf_token_sha256 TEXT,
    refresh_token_encrypted BYTEA,
    refresh_token_nonce BYTEA,
    key_version INT,
    expires_at TIMESTAMPTZ,
    user_email TEXT
)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
SELECT
    s.session_id_sha256,
    s.user_id,
    s.csrf_token_sha256,
    s.refresh_token_encrypted,
    s.refresh_token_nonce,
    s.key_version,
    s.expires_at,
    s.user_email
FROM bff_sessions s
    JOIN users u ON u.id = s.user_id
WHERE s.session_id_sha256 = p_session_id_sha256 AND s.expires_at > now() AND NOT u.is_disabled;
$$;

-- 6.2. Bootstrap token resolution (before setting the signed TenantTx context)
CREATE FUNCTION resolve_join_token_organization(p_token_sha256 TEXT)
RETURNS UUID
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
SELECT organization_id
FROM node_join_token_lookup
WHERE token_sha256 = p_token_sha256 AND expires_at > now();
$$;

CREATE FUNCTION resolve_inbound_webhook_organization(p_inbound_token_sha256 TEXT)
RETURNS TABLE (organization_id UUID, webhook_id UUID)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
SELECT organization_id, webhook_id
FROM webhook_inbound_lookup
WHERE inbound_token_sha256 = p_inbound_token_sha256 AND is_active;
$$;

CREATE FUNCTION resolve_invitation_token_organization(p_token_sha256 TEXT)
RETURNS TABLE (organization_id UUID, invitation_id UUID)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
SELECT organization_id, invitation_id
FROM invitation_token_lookup
WHERE token_sha256 = p_token_sha256 AND expires_at > now();
$$;

-- 6.3. List of organizations of the current user (strictly by `app.tenant_user_id()` from the signed TenantTx)
CREATE FUNCTION list_user_organizations()
RETURNS TABLE (organization_id UUID, slug TEXT, display_name TEXT, role TEXT, provisioning_status TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with user principal is required';
    END IF;
    RETURN QUERY
        SELECT o.id, o.slug, o.display_name, uol.role, o.provisioning_status
        FROM user_organization_lookup uol
            JOIN organizations o ON o.id = uol.organization_id
        WHERE uol.user_id = v_user_id;
END;
$$;

-- 6.4. Metadata and settings update of the current organization (strictly by `app.tenant_organization_id()` from the signed TenantTx)
CREATE FUNCTION get_organization_summary()
RETURNS TABLE (
    id UUID,
    parent_organization_id UUID,
    slug TEXT,
    display_name TEXT,
    xtdb_isolation_mode TEXT,
    xtdb_cluster_id TEXT,
    xtdb_database_name TEXT,
    provisioning_status TEXT,
    retention_days INT,
    active_embedding_model TEXT,
    parent_policy_floor JSONB,
    policy JSONB
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_organization_id IS NULL OR v_user_id IS NULL OR NOT app.tenant_context_is_valid() THEN
        RAISE EXCEPTION 'valid signed organization and user context is required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM user_organization_lookup
        WHERE organization_id = v_organization_id AND user_id = v_user_id
    ) THEN
        RAISE EXCEPTION 'user is not an active member of this organization' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
        SELECT
            o.id,
            o.parent_organization_id,
            o.slug,
            o.display_name,
            o.xtdb_isolation_mode,
            o.xtdb_cluster_id,
            o.xtdb_database_name,
            o.provisioning_status,
            o.retention_days,
            o.active_embedding_model,
            o.parent_policy_floor,
            o.policy
        FROM organizations o
        WHERE o.id = v_organization_id;
END;
$$;

CREATE FUNCTION update_organization_settings(
    p_display_name TEXT,
    p_policy JSONB,
    p_retention_days INT
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
    v_role TEXT;
    v_existing_allow_self_approval JSONB;
BEGIN
    IF v_organization_id IS NULL OR v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with organization and user principals is required';
    END IF;
    SELECT role
    INTO v_role
    FROM user_organization_lookup
    WHERE user_id = v_user_id AND organization_id = v_organization_id;
    IF v_role IS NULL OR v_role NOT IN ('organization_owner', 'organization_admin') THEN
        RAISE EXCEPTION 'Only organization_admin or organization_owner may update organization settings' USING ERRCODE = '42501';
    END IF;
    IF v_role = 'organization_admin' AND p_policy IS NOT NULL THEN
        SELECT COALESCE(policy -> 'allow_self_approval', 'false'::jsonb)
        INTO v_existing_allow_self_approval
        FROM organizations
        WHERE id = v_organization_id;
        IF (p_policy ? 'allow_self_approval')
            AND (p_policy -> 'allow_self_approval') IS DISTINCT FROM v_existing_allow_self_approval THEN
            RAISE EXCEPTION 'Only organization_owner may change allow_self_approval' USING ERRCODE = '42501';
        END IF;
        p_policy := jsonb_set(p_policy, '{allow_self_approval}', v_existing_allow_self_approval, true);
    END IF;
    UPDATE organizations
    SET
        display_name = COALESCE(p_display_name, display_name),
        policy = COALESCE(p_policy, policy),
        retention_days = COALESCE(p_retention_days, retention_days)
    WHERE id = v_organization_id;
END;
$$;

-- 6.5. Child organizations and policy-floor update (the parent's organization_owner role is checked inside SQL!)
CREATE FUNCTION list_child_organizations()
RETURNS TABLE (id UUID, slug TEXT, display_name TEXT, provisioning_status TEXT, parent_policy_floor JSONB)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_organization_id IS NULL OR v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with organization and user principals is required';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM user_organization_lookup
        WHERE user_id = v_user_id AND organization_id = v_organization_id AND role = 'organization_owner'
    ) THEN
        RAISE EXCEPTION 'Only organization_owner of parent organization may list child organizations' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
        SELECT o.id, o.slug, o.display_name, o.provisioning_status, o.parent_policy_floor
        FROM organizations o
        WHERE o.parent_organization_id = v_organization_id;
END;
$$;

CREATE FUNCTION update_child_policy_floor(p_child_organization_id UUID, p_parent_policy_floor JSONB)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_organization_id IS NULL OR v_user_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with organization and user principals is required';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM user_organization_lookup
        WHERE user_id = v_user_id AND organization_id = v_organization_id AND role = 'organization_owner'
    ) THEN
        RAISE EXCEPTION 'Only organization_owner of parent organization may update child policy floor' USING ERRCODE = '42501';
    END IF;
    UPDATE organizations
    SET parent_policy_floor = p_parent_policy_floor
    WHERE id = p_child_organization_id AND parent_organization_id = v_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Child organization % not found under parent %', p_child_organization_id, v_organization_id;
    END IF;
END;
$$;

-- 6.6. Completion of GDPR ERASE: nulling out users.oidc_subject when no other organizations remain
CREATE FUNCTION finalize_erased_user_if_orphaned(p_target_user_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF v_organization_id IS NULL THEN
        RAISE EXCEPTION 'a valid signed TenantTx context with organization principal is required';
    END IF;
    IF v_user_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1
            FROM user_organization_lookup
            WHERE user_id = v_user_id AND organization_id = v_organization_id AND role = 'organization_owner'
        ) THEN
            RAISE EXCEPTION 'Only organization_owner may finalize user erasure' USING ERRCODE = '42501';
        END IF;
    ELSIF app.tenant_principal() IS DISTINCT FROM 'gdpr_projector'
        OR NOT pg_has_role(session_user, 'xfeat_projector', 'MEMBER') THEN
        RAISE EXCEPTION 'Only organization_owner or the signed gdpr_projector service principal may finalize user erasure' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM organization_user_profiles
        WHERE organization_id = v_organization_id AND user_id = p_target_user_id AND is_erased
    ) THEN
        RAISE EXCEPTION 'Target user % has no erased profile in organization %', p_target_user_id, v_organization_id USING ERRCODE = '42501';
    END IF;
    PERFORM 1
    FROM users
    WHERE id = p_target_user_id
    FOR UPDATE;
    IF NOT EXISTS (SELECT 1 FROM user_organization_lookup WHERE user_id = p_target_user_id) THEN
        UPDATE users
        SET oidc_issuer = NULL, oidc_subject = NULL, is_disabled = true
        WHERE id = p_target_user_id;
        DELETE FROM bff_sessions
        WHERE user_id = p_target_user_id;
        DELETE FROM local_user_credentials
        WHERE user_id = p_target_user_id;
        DELETE FROM user_device_tokens
        WHERE user_id = p_target_user_id;
        RETURN true;
    END IF;
    RETURN false;
END;
$$;

-- 6.7. Provisioning of the memory partition for an organization (enables ENABLE/FORCE RLS and the policy on the partition itself;
-- index names are strictly <= 63 bytes to stay within PostgreSQL's NAMEDATALEN identifier limit!)
CREATE FUNCTION provision_organization_memory_partition(p_organization_id UUID)
RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
    v_hex TEXT;
    v_part TEXT;
BEGIN
    IF p_organization_id IS NULL THEN
        RAISE EXCEPTION 'p_organization_id must not be null';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM organizations WHERE id = p_organization_id) THEN
        RAISE EXCEPTION 'Organization % does not exist', p_organization_id;
    END IF;
    v_hex := replace(p_organization_id::text, '-', '');
    v_part := 'projection_memory_entries_' || v_hex;
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.projection_memory_entries FOR VALUES IN (%L);',
        v_part,
        p_organization_id
    );
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', v_part);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', v_part);
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policies
        WHERE schemaname = 'public' AND tablename = v_part AND policyname = 'tenant_isolation'
    ) THEN
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (organization_id = app.tenant_organization_id()) WITH CHECK (organization_id = app.tenant_organization_id());',
            v_part
        );
    END IF;
    EXECUTE format(
        'CREATE INDEX IF NOT EXISTS %I ON %I USING GIN (fts_document);',
        'index_pme_' || v_hex || '_fts',
        v_part
    );
    EXECUTE format(
        'CREATE INDEX IF NOT EXISTS %I ON %I USING HNSW (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);',
        'index_pme_' || v_hex || '_hnsw',
        v_part
    );
    EXECUTE format(
        'CREATE INDEX IF NOT EXISTS %I ON %I (organization_id, project_id, status, system_from, system_to);',
        'index_pme_' || v_hex || '_temporal',
        v_part
    );
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO xfeat_projector;', v_part);
    EXECUTE format('GRANT SELECT ON %I TO xfeat_app;', v_part);
    RETURN v_part;
END;
$$;

-- 6.7. Controlled access to erasure_requests: neither the API nor the Projector gets direct DML.
-- The full WORM receipt signature is verified by the service before the call; only SHA-256 and verification time are stored in PG.
CREATE FUNCTION create_erasure_request(
    p_request_id UUID,
    p_subject_kind TEXT,
    p_target_ids UUID[]
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
BEGIN
    IF NOT app.tenant_context_is_valid()
        OR v_organization_id IS NULL
        OR v_user_id IS NULL
        OR app.tenant_principal() IS DISTINCT FROM 'interactive_user' THEN
        RAISE EXCEPTION 'signed interactive user context required' USING ERRCODE = '42501';
    END IF;
    IF p_request_id IS NULL
        OR p_subject_kind IS NULL
        OR p_subject_kind NOT IN ('user_pii', 'memory_entry', 'task_tree')
        OR p_target_ids IS NULL
        OR cardinality(p_target_ids) = 0
        OR array_position(p_target_ids, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'invalid erasure request scope' USING ERRCODE = '22023';
    END IF;
    PERFORM 1
    FROM user_organization_lookup
    WHERE user_id = v_user_id AND organization_id = v_organization_id AND role = 'organization_owner'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'organization_owner role required for ERASE' USING ERRCODE = '42501';
    END IF;
    IF p_subject_kind = 'user_pii'
        AND (
            v_user_id = ANY(p_target_ids)
            OR EXISTS (
                SELECT 1
                FROM unnest(p_target_ids) AS target_id
                WHERE NOT EXISTS (
                    SELECT 1
                    FROM user_organization_lookup lookup
                    WHERE lookup.user_id = target_id AND lookup.organization_id = v_organization_id
                )
            )
        ) THEN
        RAISE EXCEPTION 'self-erasure or cross-organization user target is not permitted' USING ERRCODE = '42501';
    END IF;
    INSERT INTO erasure_requests (id, organization_id, requested_by_user_id, subject_kind, target_ids, status)
    VALUES (p_request_id, v_organization_id, v_user_id, p_subject_kind, p_target_ids, 'pending');
    RETURN p_request_id;
END;
$$;

CREATE FUNCTION advance_erasure_request(
    p_request_id UUID,
    p_stage TEXT,
    p_receipt_sha256 BYTEA,
    p_verified_at TIMESTAMPTZ,
    p_erasure_tx_id BIGINT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_request erasure_requests%ROWTYPE;
    v_principal TEXT;
BEGIN
    IF NOT app.tenant_context_is_valid()
        OR app.tenant_organization_id() IS NULL
        OR p_receipt_sha256 IS NULL
        OR octet_length(p_receipt_sha256) <> 32
        OR p_verified_at IS NULL THEN
        RAISE EXCEPTION 'signed GDPR service context and verified receipt digest required' USING ERRCODE = '42501';
    END IF;
    v_principal := app.tenant_principal();
    IF v_principal IS NULL OR v_principal NOT IN ('gdpr_projector', 'organization_purge') THEN
        RAISE EXCEPTION 'signed GDPR service context and verified receipt digest required' USING ERRCODE = '42501';
    END IF;
    SELECT *
    INTO v_request
    FROM erasure_requests
    WHERE id = p_request_id AND organization_id = app.tenant_organization_id()
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'erasure request not found in signed tenant context' USING ERRCODE = 'P0002';
    END IF;
    -- Retry after a lost response is idempotent only for the exact same verified receipt.
    IF v_request.stage_receipts ? p_stage THEN
        IF v_request.stage_receipts #>> ARRAY[p_stage, 'sha256'] = encode(p_receipt_sha256, 'hex')
            AND (v_request.stage_receipts #>> ARRAY[p_stage, 'verified_at'])::timestamptz = p_verified_at THEN
            RETURN;
        END IF;
        RAISE EXCEPTION 'conflicting duplicate receipt for erasure stage %', p_stage USING ERRCODE = '55000';
    END IF;
    IF (v_request.subject_kind = 'organization_purge' AND v_principal <> 'organization_purge')
        OR (v_request.subject_kind <> 'organization_purge' AND v_principal <> 'gdpr_projector') THEN
        RAISE EXCEPTION 'service principal does not match erasure subject kind' USING ERRCODE = '42501';
    END IF;

    IF p_stage = 'requested' THEN
        IF v_request.status <> 'pending' OR v_request.ledger_requested_at IS NOT NULL THEN
            RAISE EXCEPTION 'requested receipt is duplicate or out of order' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET ledger_requested_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'xtdb_erased' THEN
        IF v_request.status <> 'pending'
            OR v_request.ledger_requested_at IS NULL
            OR p_erasure_tx_id IS NULL
            OR (v_request.subject_kind = 'organization_purge' AND v_request.xtdb_storage_kms_key_reference IS NULL) THEN
            RAISE EXCEPTION 'XTDB ERASE requires requested receipt, transaction id and pre-captured per-organization storage key reference for organization purge' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 'xtdb_erased', erasure_tx_id = p_erasure_tx_id
        WHERE id = p_request_id;
    ELSIF p_stage = 'pg_cleaned' THEN
        IF v_request.subject_kind = 'organization_purge' OR v_request.status <> 'xtdb_erased' THEN
            RAISE EXCEPTION 'PG cleanup stage is invalid for this request' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 'pg_cleaned', pg_cleaned_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'worker_cache_purged' THEN
        IF v_request.subject_kind <> 'user_pii'
            OR v_request.ledger_requested_at IS NULL
            OR v_request.status NOT IN ('xtdb_erased', 'pg_cleaned', 's3_cleaned', 'xtdb_compacted') THEN
            RAISE EXCEPTION 'subject cache cleanup stage is invalid' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET worker_cache_purged_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'telemetry_purged' THEN
        IF v_request.subject_kind NOT IN ('user_pii', 'organization_purge')
            OR v_request.ledger_requested_at IS NULL
            OR v_request.status NOT IN (
                'xtdb_erased',
                'pg_cleaned',
                's3_cleaned',
                'xtdb_compacted',
                'storage_detached'
            ) THEN
            RAISE EXCEPTION 'telemetry cleanup stage is invalid' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET telemetry_purged_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'worker_cache_not_provisioned' THEN
        IF v_request.subject_kind <> 'organization_purge'
            OR v_request.ledger_requested_at IS NULL
            OR v_request.status NOT IN ('pending', 'xtdb_erased', 's3_cleaned', 'xtdb_compacted')
            OR v_request.worker_cache_state <> 'unknown'
            OR v_request.worker_cache_kms_key_reference IS NOT NULL THEN
            RAISE EXCEPTION 'not-provisioned cache inventory receipt is invalid or conflicts with a provisioned cache' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET worker_cache_state = 'not_provisioned', worker_cache_inventory_completed_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'worker_cache_keys_destroyed' THEN
        IF v_request.subject_kind <> 'organization_purge'
            OR v_request.ledger_requested_at IS NULL
            OR v_request.status NOT IN ('pending', 'xtdb_erased', 's3_cleaned', 'xtdb_compacted')
            OR v_request.worker_cache_state <> 'active'
            OR v_request.worker_cache_kms_key_reference IS NULL THEN
            RAISE EXCEPTION 'organization cache key destruction receipt requires an active cache and KMS key reference' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET
            worker_cache_state = 'destroyed',
            worker_cache_inventory_completed_at = p_verified_at,
            worker_cache_keys_destroyed_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 's3_cleaned' THEN
        IF (v_request.subject_kind = 'organization_purge' AND v_request.status <> 'xtdb_erased')
            OR (v_request.subject_kind <> 'organization_purge' AND v_request.status <> 'pg_cleaned') THEN
            RAISE EXCEPTION 'S3 cleanup stage is out of order' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 's3_cleaned', s3_cleaned_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'xtdb_compacted' THEN
        IF v_request.status <> 's3_cleaned' THEN
            RAISE EXCEPTION 'XTDB compaction stage is out of order' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 'xtdb_compacted', xtdb_compacted_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'storage_detached' THEN
        IF v_request.subject_kind <> 'organization_purge' OR v_request.status <> 'xtdb_compacted' THEN
            RAISE EXCEPTION 'DETACH teardown stage is invalid' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 'storage_detached', storage_detached_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'xtdb_storage_key_destroyed' THEN
        IF v_request.subject_kind <> 'organization_purge'
            OR v_request.status <> 'storage_detached'
            OR v_request.xtdb_storage_kms_key_reference IS NULL THEN
            RAISE EXCEPTION 'XTDB storage-key destruction requires a captured key reference and confirmed DETACH' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET xtdb_storage_key_destroyed_at = p_verified_at
        WHERE id = p_request_id;
    ELSIF p_stage = 'completed' THEN
        IF v_request.status NOT IN ('xtdb_compacted', 'storage_detached')
            OR v_request.ledger_requested_at IS NULL
            OR v_request.s3_cleaned_at IS NULL
            OR v_request.xtdb_compacted_at IS NULL
            OR (v_request.subject_kind <> 'organization_purge' AND v_request.pg_cleaned_at IS NULL)
            OR (v_request.subject_kind = 'user_pii' AND v_request.worker_cache_purged_at IS NULL)
            OR (v_request.subject_kind IN ('user_pii', 'organization_purge') AND v_request.telemetry_purged_at IS NULL)
            OR (
                v_request.subject_kind = 'organization_purge'
                AND (
                    v_request.storage_detached_at IS NULL
                    OR v_request.xtdb_storage_kms_key_reference IS NULL
                    OR v_request.xtdb_storage_key_destroyed_at IS NULL
                    OR v_request.worker_cache_inventory_completed_at IS NULL
                    OR v_request.worker_cache_state NOT IN ('not_provisioned', 'destroyed')
                    OR (
                        v_request.worker_cache_state = 'not_provisioned'
                        AND (
                            v_request.worker_cache_kms_key_reference IS NOT NULL
                            OR v_request.worker_cache_keys_destroyed_at IS NOT NULL
                        )
                    )
                    OR (
                        v_request.worker_cache_state = 'destroyed'
                        AND (
                            v_request.worker_cache_kms_key_reference IS NULL
                            OR v_request.worker_cache_keys_destroyed_at IS NULL
                        )
                    )
                )
            ) THEN
            RAISE EXCEPTION 'required erasure receipts or lifecycle stages are missing' USING ERRCODE = '55000';
        END IF;
        UPDATE erasure_requests
        SET status = 'completed', ledger_completed_at = p_verified_at, completed_at = p_verified_at
        WHERE id = p_request_id;
    ELSE
        RAISE EXCEPTION 'unknown erasure stage: %', p_stage USING ERRCODE = '22023';
    END IF;

    UPDATE erasure_requests
    SET stage_receipts = jsonb_set(
        stage_receipts,
        ARRAY[p_stage],
        jsonb_build_object('sha256', encode(p_receipt_sha256, 'hex'), 'verified_at', p_verified_at),
        true
    )
    WHERE id = p_request_id;
END;
$$;

REVOKE ALL ON FUNCTION create_erasure_request(UUID, TEXT, UUID[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION advance_erasure_request(UUID, TEXT, BYTEA, TIMESTAMPTZ, BIGINT) FROM PUBLIC;

-- 6.8. Organization deletion: transition to purging on owner request and final cleanup by a background process
CREATE FUNCTION mark_organization_purging()
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_organization_id UUID := app.tenant_organization_id();
    v_user_id UUID := app.tenant_user_id();
    v_request_id UUID := gen_random_uuid();
BEGIN
    IF v_organization_id IS NULL OR v_user_id IS NULL OR NOT app.tenant_context_is_valid() THEN
        RAISE EXCEPTION 'valid signed organization and user context is required' USING ERRCODE = '42501';
    END IF;
    -- Lock the parent organization row. Child creation must take FOR KEY SHARE on the same row.
    PERFORM 1
    FROM organizations
    WHERE id = v_organization_id AND provisioning_status = 'active'
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Organization is not active or is already purging' USING ERRCODE = '55000';
    END IF;
    PERFORM 1
    FROM user_organization_lookup
    WHERE user_id = v_user_id AND organization_id = v_organization_id AND role = 'organization_owner'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Only organization_owner may purge organization' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT 1 FROM organizations WHERE parent_organization_id = v_organization_id) THEN
        RAISE EXCEPTION 'Cannot purge organization while any child organization exists' USING ERRCODE = '23503';
    END IF;
    -- Request row is the transactional outbox. The WORM dispatcher writes the `requested` event
    -- idempotently and sets ledger_requested_at only after it verifies the external receipt.
    INSERT INTO erasure_requests (id, organization_id, requested_by_user_id, subject_kind, target_ids, status)
    VALUES (v_request_id, v_organization_id, v_user_id, 'organization_purge', ARRAY[]::UUID[], 'pending');
    UPDATE organizations
    SET provisioning_status = 'purging'
    WHERE id = v_organization_id;
    RETURN v_request_id;
END;
$$;

-- Capture the per-organization XTDB storage key reference BEFORE ERASE removes the
-- organization control document. It is an opaque reference, never key material; only the
-- signed organization_purge principal may persist it. The same value is retry-idempotent.
CREATE FUNCTION record_organization_xtdb_storage_kms_key_reference(
    p_erasure_request_id UUID,
    p_xtdb_storage_kms_key_reference TEXT
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT app.tenant_context_is_valid()
        OR app.tenant_organization_id() IS NULL
        OR app.tenant_principal() IS DISTINCT FROM 'organization_purge'
        OR p_xtdb_storage_kms_key_reference IS NULL
        OR length(p_xtdb_storage_kms_key_reference) = 0 THEN
        RAISE EXCEPTION 'signed organization_purge service context and non-empty XTDB storage key reference required' USING ERRCODE = '42501';
    END IF;
    UPDATE erasure_requests
    SET xtdb_storage_kms_key_reference = p_xtdb_storage_kms_key_reference
    WHERE id = p_erasure_request_id
        AND organization_id = app.tenant_organization_id()
        AND subject_kind = 'organization_purge'
        AND status = 'pending'
        AND ledger_requested_at IS NOT NULL
        AND (
            xtdb_storage_kms_key_reference IS NULL
            OR xtdb_storage_kms_key_reference = p_xtdb_storage_kms_key_reference
        );
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1
            FROM erasure_requests
            WHERE id = p_erasure_request_id
                AND organization_id = app.tenant_organization_id()
                AND subject_kind = 'organization_purge'
                AND xtdb_storage_kms_key_reference = p_xtdb_storage_kms_key_reference
        ) THEN
            RETURN;
        END IF;
        RAISE EXCEPTION 'organization purge request missing, too advanced, or conflicting XTDB storage key reference' USING ERRCODE = '55000';
    END IF;
END;
$$;

-- The worker-cache KMS reference is captured from the XTDB organization document by the
-- trusted purge orchestrator before XTDB ERASE can remove that document. Only the signed xfeat_admin service principal can persist it;
-- the public request body and xfeat_app role cannot choose or overwrite this reference. Repeating the same call is idempotent;
CREATE FUNCTION record_organization_worker_cache_kms_key_reference(
    p_erasure_request_id UUID,
    p_worker_cache_kms_key_reference TEXT
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT app.tenant_context_is_valid()
        OR app.tenant_organization_id() IS NULL
        OR app.tenant_principal() IS DISTINCT FROM 'organization_purge'
        OR p_worker_cache_kms_key_reference IS NULL
        OR length(p_worker_cache_kms_key_reference) = 0 THEN
        RAISE EXCEPTION 'signed organization_purge service context and non-empty KMS key reference required' USING ERRCODE = '42501';
    END IF;
    UPDATE erasure_requests
    SET worker_cache_kms_key_reference = p_worker_cache_kms_key_reference, worker_cache_state = 'active'
    WHERE id = p_erasure_request_id
        AND organization_id = app.tenant_organization_id()
        AND subject_kind = 'organization_purge'
        AND status = 'pending'
        AND ledger_requested_at IS NOT NULL
        AND worker_cache_state IN ('unknown', 'active')
        AND (
            worker_cache_kms_key_reference IS NULL
            OR worker_cache_kms_key_reference = p_worker_cache_kms_key_reference
        );
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1
            FROM erasure_requests
            WHERE id = p_erasure_request_id
                AND organization_id = app.tenant_organization_id()
                AND subject_kind = 'organization_purge'
                AND worker_cache_state IN ('active', 'destroyed')
                AND worker_cache_kms_key_reference = p_worker_cache_kms_key_reference
        ) THEN
            RETURN; -- repeating the same reference after confirmed destruction does not change state
        END IF;
        RAISE EXCEPTION 'organization purge request missing, too advanced, or conflicting cache KMS reference' USING ERRCODE = '55000';
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION record_organization_xtdb_storage_kms_key_reference(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION record_organization_worker_cache_kms_key_reference(UUID, TEXT) FROM PUBLIC;

CREATE FUNCTION purge_organization(p_organization_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_member_user_ids UUID[];
    v_uid UUID;
BEGIN
    -- Called only through the xfeat_admin service pool with a KMS-signed TenantTx context:
    -- principal='organization_purge', organization_id=p_organization_id. Never mint authority
    -- by setting a caller-controlled custom GUC inside this function.
    IF NOT app.tenant_context_is_valid()
        OR app.tenant_organization_id() IS DISTINCT FROM p_organization_id
        OR app.tenant_principal() IS DISTINCT FROM 'organization_purge' THEN
        RAISE EXCEPTION 'signed organization_purge service context required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM organizations
        WHERE id = p_organization_id AND provisioning_status = 'purging'
    ) THEN
        RAISE EXCEPTION 'Organization % is not in purging state', p_organization_id;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM erasure_requests
        WHERE organization_id = p_organization_id
            AND subject_kind = 'organization_purge'
            AND status = 'completed'
            AND erasure_tx_id IS NOT NULL
            AND completed_at IS NOT NULL
            AND ledger_requested_at IS NOT NULL
            AND s3_cleaned_at IS NOT NULL
            AND xtdb_compacted_at IS NOT NULL
            AND ledger_completed_at IS NOT NULL
            AND storage_detached_at IS NOT NULL
            AND xtdb_storage_kms_key_reference IS NOT NULL
            AND xtdb_storage_key_destroyed_at IS NOT NULL
            AND worker_cache_inventory_completed_at IS NOT NULL
            AND worker_cache_state IN ('not_provisioned', 'destroyed')
            AND (
                (
                    worker_cache_state = 'not_provisioned'
                    AND worker_cache_kms_key_reference IS NULL
                    AND worker_cache_keys_destroyed_at IS NULL
                )
                OR (
                    worker_cache_state = 'destroyed'
                    AND worker_cache_kms_key_reference IS NOT NULL
                    AND worker_cache_keys_destroyed_at IS NOT NULL
                )
            )
            AND telemetry_purged_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Organization % purge requires requested/completed WORM receipts, confirmed S3 deletion, XTDB ERASE+compaction, DETACH teardown, worker-cache inventory receipt and, when provisioned, key-erasure receipt and telemetry cleanup', p_organization_id USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(array_agg(DISTINCT user_id), ARRAY[]::UUID[])
    INTO v_member_user_ids
    FROM organization_memberships
    WHERE organization_id = p_organization_id;
    EXECUTE format(
        'DROP TABLE IF EXISTS public.%I',
        'projection_memory_entries_' || replace(p_organization_id::text, '-', '')
    );
    DELETE FROM organizations
    WHERE id = p_organization_id;
    FOREACH v_uid IN ARRAY v_member_user_ids LOOP
        PERFORM 1
        FROM users
        WHERE id = v_uid
        FOR UPDATE;
        IF NOT EXISTS (SELECT 1 FROM user_organization_lookup WHERE user_id = v_uid) THEN
            UPDATE users
            SET oidc_issuer = NULL, oidc_subject = NULL, is_disabled = true
            WHERE id = v_uid;
            DELETE FROM bff_sessions
            WHERE user_id = v_uid;
            DELETE FROM local_user_credentials
            WHERE user_id = v_uid;
            DELETE FROM user_device_tokens
            WHERE user_id = v_uid;
        END IF;
    END LOOP;
END;
$$;

-- =====================================================================
-- 7. ROLE PRIVILEGE MATRIX (GRANT / REVOKE / ALTER DEFAULT PRIVILEGES)
-- =====================================================================

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public, extensions, app TO xfeat_app, xfeat_projector, xfeat_admin;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, xfeat_app, xfeat_projector, xfeat_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

-- xfeat_app: access ONLY to tenant tables (under FORCE RLS), bff_sessions (write/delete only; reads with the is_disabled check strictly via get_active_bff_session),
-- bootstrap_idempotency_keys, leader_leases (for /readyz) and the explicitly listed SECURITY DEFINER functions;
-- direct access to organizations, users, local_bootstrap_tokens, local_user_credentials, user_device_tokens and lookup tables is CLOSED.
GRANT SELECT ON leader_leases, xtdb_clusters TO xfeat_app; -- xtdb_clusters is needed by the tenant router
GRANT UPDATE (
    updated_at
) ON leader_leases TO xfeat_app; -- column-only UPDATE enables SELECT ... FOR SHARE epoch fencing without granting lease control
GRANT INSERT, UPDATE, DELETE ON bff_sessions TO xfeat_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON bootstrap_idempotency_keys, organization_user_profiles, organization_memberships, organization_membership_projects, organization_invitations, team_memberships, node_join_tokens, worker_nodes, agent_grants, secrets, user_provider_credentials, run_queue, run_leases, idempotency_keys, budgets, usage_events, webhooks, webhook_deliveries, trusted_surfaces, a2ui_action_deduplication, s3_blob_references, subject_s3_keys TO xfeat_app;
GRANT SELECT ON erasure_requests TO xfeat_app; -- status is visible to the API; writes/transitions only via SECURITY DEFINER

GRANT SELECT ON sync_watermarks, projector_dead_letter, team_closure, erasure_tombstones, projection_projects, projection_tasks, projection_runs, projection_memory_entries, projection_repositories, projection_agent_profiles TO xfeat_app;

GRANT EXECUTE ON FUNCTION runtime_isolation_tier(TEXT), isolation_tier_rank(TEXT), immutable_text_array_to_string(
    TEXT[],
    TEXT
), resolve_or_create_user_by_oidc(TEXT, TEXT, UUID), consume_local_bootstrap_and_create_owner(
    TEXT,
    UUID,
    TEXT,
    TEXT
), create_local_bootstrap_token(TEXT, TIMESTAMPTZ), resolve_local_user_credentials(
    TEXT
), get_current_local_user_credentials(), reset_local_user_password(TEXT, TEXT), create_local_user_for_invitation(
    TEXT,
    UUID,
    TEXT,
    TEXT
), update_local_user_password(TEXT, TEXT), authenticate_device_token(TEXT), create_user_device_token(
    UUID,
    TEXT,
    TEXT,
    TIMESTAMPTZ
), list_user_device_tokens(), revoke_user_device_token(UUID), get_active_bff_session(TEXT), rotate_bff_session(
    TEXT,
    TEXT,
    BYTEA,
    BYTEA,
    INT,
    TIMESTAMPTZ
), delete_bff_session(TEXT), resolve_join_token_organization(TEXT), resolve_inbound_webhook_organization(
    TEXT
), resolve_invitation_token_organization(
    TEXT
), list_user_organizations(), get_organization_summary(), update_organization_settings(
    TEXT,
    JSONB,
    INT
), list_child_organizations(), update_child_policy_floor(UUID, JSONB), finalize_erased_user_if_orphaned(
    UUID
), create_erasure_request(UUID, TEXT, UUID[]), mark_organization_purging() TO xfeat_app;
GRANT EXECUTE ON FUNCTION finalize_erased_user_if_orphaned(UUID), advance_erasure_request(
    UUID,
    TEXT,
    BYTEA,
    TIMESTAMPTZ,
    BIGINT
) TO xfeat_projector; -- signed principal=gdpr_projector for non-organization requests
GRANT EXECUTE ON FUNCTION advance_erasure_request(UUID, TEXT, BYTEA, TIMESTAMPTZ, BIGINT), purge_organization(
    UUID
), record_organization_xtdb_storage_kms_key_reference(UUID, TEXT), record_organization_worker_cache_kms_key_reference(
    UUID,
    TEXT
) TO xfeat_admin; -- signed principal=organization_purge only

-- xfeat_projector: read of the organization/cluster registry + leadership + projections, watermarks, dead-letter, outbox, GDPR ERASE and GC
GRANT SELECT (
    id,
    xtdb_cluster_id,
    xtdb_database_name,
    provisioning_status,
    projection_status,
    active_embedding_model,
    retention_days,
    policy
) ON organizations TO xfeat_projector;
GRANT UPDATE (projection_status) ON organizations TO xfeat_projector;
GRANT SELECT ON xtdb_clusters TO xfeat_projector;
GRANT SELECT ON secrets TO xfeat_projector; -- webhook_signing for HMAC in WebhookDispatcher (table under FORCE RLS)
GRANT SELECT, INSERT, UPDATE, DELETE ON leader_leases, run_queue, run_leases, sync_watermarks, projector_dead_letter, team_closure, webhook_deliveries, trusted_surfaces, erasure_tombstones, s3_blob_references, subject_s3_keys, idempotency_keys, bootstrap_idempotency_keys, organization_invitations, usage_events, budgets, projection_projects, projection_tasks, projection_runs, projection_memory_entries, projection_repositories, projection_agent_profiles TO xfeat_projector; -- erasure_requests is intentionally excluded from the DML set
GRANT SELECT (session_id_sha256, expires_at), DELETE ON bff_sessions TO xfeat_projector;
GRANT SELECT (id, expires_at, revoked_at), DELETE ON user_device_tokens TO xfeat_projector;
GRANT SELECT (token_sha256, expires_at, consumed_at), DELETE ON local_bootstrap_tokens TO xfeat_projector;
GRANT SELECT, DELETE ON node_join_tokens, a2ui_action_deduplication, organization_memberships, team_memberships, user_provider_credentials TO xfeat_projector;
GRANT SELECT, UPDATE ON worker_nodes, organization_user_profiles TO xfeat_projector;
GRANT SELECT ON webhooks, organization_membership_projects, erasure_requests TO xfeat_projector; -- statuses/receipts are read-only; mutations only via advance_erasure_request()
GRANT EXECUTE ON FUNCTION runtime_isolation_tier(TEXT), isolation_tier_rank(TEXT), immutable_text_array_to_string(
    TEXT[],
    TEXT
) TO xfeat_projector;

-- xfeat_admin: provisioning saga only (no BYPASSRLS and no access to credentials/session/lookup tables;
-- DDL migrations are performed under xfeat_owner). DELETE on organizations is intentionally not granted: deletion only via purge_organization().
GRANT SELECT, INSERT, UPDATE ON organizations, sync_watermarks TO xfeat_admin;
GRANT SELECT ON xtdb_clusters TO xfeat_admin;
GRANT EXECUTE ON FUNCTION runtime_isolation_tier(TEXT), isolation_tier_rank(TEXT), immutable_text_array_to_string(
    TEXT[],
    TEXT
), provision_organization_memory_partition(UUID) TO xfeat_admin;

-- Existing public-schema functions are private by default; only the role-specific grants above
-- remain. This also covers SECURITY DEFINER functions created before ALTER DEFAULT PRIVILEGES.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
-- Without IN SCHEMA: per-schema REVOKE does not cancel the global default EXECUTE for PUBLIC.
-- Executed under the role owning the objects, which applies all migrations.
ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
