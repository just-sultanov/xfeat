-- XF-21: keep the authenticated identity email for OIDC invitation email
-- matching and the bootstrap-admin email policy without opening direct reads
-- of `users`. The email is a nullable non-secret session attribute and is
-- still only returned through the narrow `get_active_bff_session()` function.

ALTER TABLE bff_sessions ADD COLUMN user_email TEXT CHECK (user_email IS NULL OR user_email <> '');

DROP FUNCTION get_active_bff_session(TEXT);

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

REVOKE ALL ON FUNCTION get_active_bff_session(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION get_active_bff_session(TEXT) TO xfeat_app;
