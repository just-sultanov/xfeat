-- XF-19: narrow SECURITY DEFINER functions for auth_mode = 'local'.
-- Direct access of xfeat_app to users, local_bootstrap_tokens,
-- local_user_credentials, user_device_tokens and bff_sessions reads stays
-- closed; every new operation goes through a fixed-search_path function.

-- One-time startup bootstrap token issuance (CLI `xfeat-server init-owner`).
-- Allowed only while no local user exists yet and only for a 256-bit token
-- hash whose TTL does not exceed 30 minutes.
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

-- Credentials of the signed current user for POST /v1/auth/local/password.
-- Requires a signed interactive-user TenantTx context and refuses disabled users.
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

-- Administrative CLI `xfeat-server reset-password <login>`: replaces the
-- Argon2id hash, deletes all BFF sessions and revokes all device tokens.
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

-- Device token functions additionally check users.is_disabled on every call.
CREATE OR REPLACE FUNCTION create_user_device_token(
    p_id UUID,
    p_token_sha256 TEXT,
    p_label TEXT,
    p_expires_at TIMESTAMPTZ
)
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

CREATE OR REPLACE FUNCTION list_user_device_tokens()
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

CREATE OR REPLACE FUNCTION revoke_user_device_token(p_token_id UUID)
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

REVOKE ALL ON FUNCTION create_local_bootstrap_token(
    TEXT,
    TIMESTAMPTZ
), get_current_local_user_credentials(), reset_local_user_password(TEXT, TEXT) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION create_local_bootstrap_token(
    TEXT,
    TIMESTAMPTZ
), get_current_local_user_credentials(), reset_local_user_password(TEXT, TEXT) TO xfeat_app;
-- xfeat_app has no SELECT privilege on bff_sessions (reads strictly through
-- get_active_bff_session, which checks users.is_disabled), but PostgreSQL
-- requires column SELECT privileges for UPDATE/DELETE WHERE clauses. These
-- narrow SECURITY DEFINER functions perform the authenticated rotation and
-- logout deletion without opening direct session reads.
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

REVOKE ALL ON FUNCTION rotate_bff_session(TEXT, TEXT, BYTEA, BYTEA, INT, TIMESTAMPTZ), delete_bff_session(
    TEXT
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION rotate_bff_session(TEXT, TEXT, BYTEA, BYTEA, INT, TIMESTAMPTZ), delete_bff_session(
    TEXT
) TO xfeat_app;
