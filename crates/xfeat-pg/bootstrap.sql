-- XFeat PostgreSQL 19 bootstrap — run once by the superuser BEFORE migrations.
--
-- Required psql variables (deployment secrets; never commit real values):
--   xfeat_owner_password
--   xfeat_app_login_password
--   xfeat_projector_login_password
--   xfeat_admin_login_password
--
-- This file creates:
--   * xfeat_owner (LOGIN, NOBYPASSRLS, NOSUPERUSER, NOCREATEDB, NOCREATEROLE):
--     the schema/migration owner. Migrations are applied as xfeat_owner
--     without the superuser.
--   * three NOLOGIN group roles xfeat_app, xfeat_projector, xfeat_admin
--     (NOBYPASSRLS, NOSUPERUSER, NOCREATEDB, NOCREATEROLE);
--   * three LOGIN pool roles xfeat_app_login, xfeat_projector_login,
--     xfeat_admin_login, each a member of its group role;
--   * schemas extensions and app owned by xfeat_owner, extensions vector
--     and pgcrypto in schema extensions, schema public and the database
--     owned by xfeat_owner, and ALTER DATABASE ... SET search_path =
--     public, extensions.
--
-- Deployment scripts register xtdb_clusters rows with the actual log_backend
-- and pgwire_dsn_secret_name after migrations (see seed-xtdb-cluster.sql).

\set ON_ERROR_STOP on

\if :{?xfeat_owner_password}
\else
\echo 'bootstrap.sql requires -v xfeat_owner_password=...'
\quit 3
\endif
\if :{?xfeat_app_login_password}
\else
\echo 'bootstrap.sql requires -v xfeat_app_login_password=...'
\quit 3
\endif
\if :{?xfeat_projector_login_password}
\else
\echo 'bootstrap.sql requires -v xfeat_projector_login_password=...'
\quit 3
\endif
\if :{?xfeat_admin_login_password}
\else
\echo 'bootstrap.sql requires -v xfeat_admin_login_password=...'
\quit 3
\endif

SELECT format(
    'CREATE ROLE xfeat_owner LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',
    :'xfeat_owner_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_owner')
\gexec

SELECT format('CREATE ROLE %I NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE', role_name)
FROM (VALUES ('xfeat_app'), ('xfeat_projector'), ('xfeat_admin')) AS groups (role_name)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name)
\gexec

SELECT format(
    'CREATE ROLE xfeat_app_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',
    :'xfeat_app_login_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_app_login')
\gexec

SELECT format(
    'CREATE ROLE xfeat_projector_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',
    :'xfeat_projector_login_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_projector_login')
\gexec

SELECT format(
    'CREATE ROLE xfeat_admin_login LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',
    :'xfeat_admin_login_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xfeat_admin_login')
\gexec

GRANT xfeat_app TO xfeat_app_login;
GRANT xfeat_projector TO xfeat_projector_login;
GRANT xfeat_admin TO xfeat_admin_login;

-- The pgvector extension goes in a separate extensions schema so that a later
-- REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC does not revoke
-- EXECUTE from pgvector functions and operators (<=>, <->, <#>).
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
