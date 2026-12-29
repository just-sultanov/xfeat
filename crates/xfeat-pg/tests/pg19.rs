//! PostgreSQL 19 integration test for the XF-16 schema, roles, `FORCE RLS`,
//! signed tenant context, triggers and organization purge state machine.
//!
//! Run with `mise run spike:xf16:test` against the pinned `pgvector/pgvector:1.0.0-pg19`
//! image; the task bootstraps roles as superuser and the test applies sqlx
//! migrations as `xfeat_owner` without the superuser.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;

use sqlx::postgres::PgPoolOptions;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{
    MIGRATOR, PgError, PgPools, PgPoolsConfig, TenantEnvelope, TenantPrincipal, TenantSigner,
    TenantTx,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf16-k1";
const KEY: [u8; 32] = [0x42; 32];
const OLD_KEY_ID: &str = "xf16-old";
const OLD_KEY: [u8; 32] = [0x24; 32];

const ORGANIZATION_A: &str = "01900000-0000-7000-8000-000000000001";
const ORGANIZATION_B: &str = "01900000-0000-7000-8000-000000000002";
const ORGANIZATION_PARENT: &str = "01900000-0000-7000-8000-000000000003";
const ORGANIZATION_CHILD: &str = "01900000-0000-7000-8000-000000000004";
const ORGANIZATION_PURGE: &str = "01900000-0000-7000-8000-000000000005";
const ORGANIZATION_PARTITION: &str = "01900000-0000-7000-8000-000000000007";

const USER_OWNER_A: &str = "01900000-0000-7000-8000-000000000101";
const USER_ADMIN_A: &str = "01900000-0000-7000-8000-000000000102";
const USER_MEMBER_A: &str = "01900000-0000-7000-8000-000000000103";
const USER_AUDITOR_A: &str = "01900000-0000-7000-8000-000000000104";
const USER_LOCAL_A: &str = "01900000-0000-7000-8000-000000000105";
const USER_RENAME_A: &str = "01900000-0000-7000-8000-000000000106";
const USER_RENAME_TARGET_A: &str = "01900000-0000-7000-8000-000000000107";
const USER_LOCAL_AUTH_A: &str = "01900000-0000-7000-8000-000000000108";
const USER_ORPHAN_OWNER: &str = "01900000-0000-7000-8000-000000000151";
const USER_ORPHAN_PROJECTOR: &str = "01900000-0000-7000-8000-000000000152";
const USER_OWNER_B: &str = "01900000-0000-7000-8000-000000000201";
const USER_OWNER_PARENT: &str = "01900000-0000-7000-8000-000000000301";
const USER_OWNER_PURGE: &str = "01900000-0000-7000-8000-000000000401";

const NODE_PERSONAL_A: &str = "01900000-0000-7000-8000-000000000502";

const TENANT_TABLES: [&str; 32] = [
    "organization_user_profiles",
    "organization_memberships",
    "organization_membership_projects",
    "organization_invitations",
    "team_memberships",
    "node_join_tokens",
    "worker_nodes",
    "agent_grants",
    "secrets",
    "user_provider_credentials",
    "run_queue",
    "run_leases",
    "sync_watermarks",
    "projector_dead_letter",
    "idempotency_keys",
    "budgets",
    "usage_events",
    "team_closure",
    "webhooks",
    "webhook_deliveries",
    "trusted_surfaces",
    "a2ui_action_deduplication",
    "erasure_requests",
    "erasure_tombstones",
    "s3_blob_references",
    "subject_s3_keys",
    "projection_projects",
    "projection_tasks",
    "projection_runs",
    "projection_memory_entries",
    "projection_repositories",
    "projection_agent_profiles",
];

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .map(|code| code.into_owned())
}

fn parse_uuid(value: &str) -> TestResult<Uuid> {
    Ok(Uuid::parse_str(value)?)
}

fn late_failing<T: fmt::Debug>(result: Result<T, sqlx::Error>, expected: &str) {
    match result {
        Ok(value) => panic!("expected SQLSTATE {expected}, got Ok({value:?})"),
        Err(error) => assert_eq!(
            sqlstate(&error).as_deref(),
            Some(expected),
            "unexpected error: {error}"
        ),
    }
}

fn parse_organization_id(value: &str) -> TestResult<OrganizationId> {
    let parsed = Uuid::parse_str(value)?;
    OrganizationId::from_uuid(parsed).map_err(|error| test_error(format!("{error:?}")))
}

fn user_id(value: &str) -> TestResult<UserId> {
    let parsed = Uuid::parse_str(value)?;
    UserId::from_uuid(parsed).map_err(|error| test_error(format!("{error:?}")))
}

fn signer() -> TenantSigner {
    TenantSigner::new(KEY_ID, KEY)
}

fn projector_tables() -> Vec<&'static str> {
    TENANT_TABLES
        .iter()
        .copied()
        .filter(|table| *table != "agent_grants")
        .collect()
}

async fn count_rows(connection: &mut PgConnection, table: &str) -> Result<i64, sqlx::Error> {
    let sql = format!("SELECT count(*) FROM public.{table}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(&mut *connection)
        .await
}

async fn count_rows_for_organization(
    connection: &mut PgConnection,
    table: &str,
    organization_id: Uuid,
) -> Result<i64, sqlx::Error> {
    let sql = format!("SELECT count(*) FROM public.{table} WHERE organization_id = $1");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .fetch_one(&mut *connection)
        .await
}

async fn tx_identity(connection: &mut PgConnection) -> Result<(i32, String), sqlx::Error> {
    sqlx::query_as("SELECT pg_backend_pid(), txid_current()::TEXT")
        .fetch_one(&mut *connection)
        .await
}

async fn set_context_fields(
    connection: &mut PgConnection,
    envelope: &TenantEnvelope,
    signature: &str,
) -> Result<(), sqlx::Error> {
    let organization = envelope.organization_id.to_string();
    let user = envelope
        .user_id
        .map(|value| value.to_string())
        .unwrap_or_default();
    sqlx::query(
        "SELECT set_config('app.organization_id', $1, true), \
         set_config('app.user_id', $2, true), \
         set_config('app.principal', $3, true), \
         set_config('app.context_key_id', $4, true), \
         set_config('app.context_nonce', $5, true), \
         set_config('app.context_signature', $6, true)",
    )
    .bind(&organization)
    .bind(&user)
    .bind(&envelope.principal)
    .bind(&envelope.key_id)
    .bind(&envelope.nonce)
    .bind(signature)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

async fn context_is_valid(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT app.tenant_context_is_valid()")
        .fetch_one(&mut *connection)
        .await
}

async fn tenant_keyring(owner_pool: &PgPool) -> TestResult {
    sqlx::query("DELETE FROM tenant_context_keyring WHERE key_id <> $1")
        .bind(KEY_ID)
        .execute(owner_pool)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE \
         SET key_material = EXCLUDED.key_material, is_active = true",
    )
    .bind(KEY_ID)
    .bind(KEY.as_slice())
    .execute(owner_pool)
    .await?;
    Ok(())
}

async fn advance_erasure(
    pools: &PgPools,
    signer: &TenantSigner,
    organization: OrganizationId,
    request_id: Uuid,
    stage: &str,
    receipt: [u8; 32],
    erasure_tx_id: Option<i64>,
) -> TestResult {
    let mut tx = pools
        .begin_tenant_tx(organization, TenantPrincipal::OrganizationPurge, signer)
        .await?;
    let receipt_bytes: &[u8] = &receipt;
    sqlx::query(
        "SELECT advance_erasure_request($1::UUID, $2::TEXT, $3::BYTEA, to_timestamp(1700000000), $4::BIGINT)",
    )
    .bind(request_id)
    .bind(stage)
    .bind(receipt_bytes)
    .bind(erasure_tx_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[ignore = "requires PostgreSQL 19; run mise run spike:xf16:test"]
#[tokio::test]
async fn schema_roles_rls_context_purge_and_triggers() -> TestResult {
    let owner_url = required_env("XFEAT_PG_TEST_OWNER_URL")?;
    let app_url = required_env("XFEAT_PG_TEST_APP_URL")?;
    let projector_url = required_env("XFEAT_PG_TEST_PROJECTOR_URL")?;
    let admin_url = required_env("XFEAT_PG_TEST_ADMIN_URL")?;
    let superuser_url = required_env("XFEAT_PG_TEST_SUPERUSER_URL")?;

    // 1. Migrations are applied as xfeat_owner without the superuser.
    let owner_pool = xfeat_pg::connect_owner(&owner_url).await?;
    let (current_role, is_superuser, can_bypass_rls, can_login): (String, bool, bool, bool) =
        sqlx::query_as(
            "SELECT current_user, r.rolsuper, r.rolbypassrls, r.rolcanlogin \
             FROM pg_roles r WHERE r.rolname = current_user",
        )
        .fetch_one(&owner_pool)
        .await?;
    assert_eq!(current_role, "xfeat_owner");
    assert!(!is_superuser);
    assert!(!can_bypass_rls);
    assert!(can_login);

    let migration_result = MIGRATOR.run(&owner_pool).await;
    if let Err(error) = migration_result {
        return Err(test_error(format!("migration failed: {error}")));
    }

    for (role, should_login) in [
        ("xfeat_owner", true),
        ("xfeat_app", false),
        ("xfeat_projector", false),
        ("xfeat_admin", false),
        ("xfeat_app_login", true),
        ("xfeat_projector_login", true),
        ("xfeat_admin_login", true),
    ] {
        let row: Option<(bool, bool, bool)> = sqlx::query_as(
            "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1",
        )
        .bind(role)
        .fetch_optional(&owner_pool)
        .await?;
        let Some((can_login, superuser, bypass_rls)) = row else {
            return Err(test_error(format!("missing role {role}")));
        };
        assert_eq!(can_login, should_login, "login flag for {role}");
        assert!(!superuser, "role {role} must not be superuser");
        assert!(!bypass_rls, "role {role} must not bypass RLS");
    }
    let memberships: (bool, bool, bool) = sqlx::query_as(
        "SELECT pg_has_role('xfeat_app_login', 'xfeat_app', 'MEMBER'), \
                pg_has_role('xfeat_projector_login', 'xfeat_projector', 'MEMBER'), \
                pg_has_role('xfeat_admin_login', 'xfeat_admin', 'MEMBER')",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(memberships, (true, true, true));

    let extensions: Vec<(String, String)> = sqlx::query_as(
        "SELECT n.nspname, e.extversion FROM pg_extension e \
         JOIN pg_namespace n ON n.oid = e.extnamespace \
         WHERE e.extname IN ('vector', 'pgcrypto') ORDER BY e.extname",
    )
    .fetch_all(&owner_pool)
    .await?;
    assert_eq!(extensions.len(), 2);
    for (schema, version) in &extensions {
        assert_eq!(schema, "extensions");
        if version.starts_with("1.0") {
            continue;
        }
        assert!(!version.is_empty(), "extension version must be reported");
    }
    let vector_version: String =
        sqlx::query_scalar("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            .fetch_one(&owner_pool)
            .await?;
    assert!(
        vector_version.starts_with("1.0"),
        "unexpected pgvector version {vector_version}"
    );

    let schema_owners: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT nspname, pg_get_userbyid(nspowner) FROM pg_namespace \
         WHERE nspname IN ('public', 'extensions', 'app')",
    )
    .fetch_all(&owner_pool)
    .await?
    .into_iter()
    .collect();
    for schema in ["public", "extensions", "app"] {
        assert_eq!(
            schema_owners.get(schema).map(String::as_str),
            Some("xfeat_owner"),
            "owner of schema {schema}"
        );
    }
    let (database_owner, search_path): (String, String) = sqlx::query_as(
        "SELECT pg_get_userbyid(datdba), current_setting('search_path') \
         FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(database_owner, "xfeat_owner");
    assert!(search_path.contains("public"));
    assert!(search_path.contains("extensions"));

    let table_rows: Vec<(String, bool, bool, String, bool)> = sqlx::query_as(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, \
                pg_get_userbyid(c.relowner), \
                EXISTS (SELECT 1 FROM pg_policies p \
                        WHERE p.schemaname = 'public' AND p.tablename = c.relname \
                          AND p.policyname = 'tenant_isolation' \
                          AND p.qual LIKE '%app.tenant_organization_id()%' \
                          AND p.with_check LIKE '%app.tenant_organization_id()%') \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')",
    )
    .fetch_all(&owner_pool)
    .await?;
    let tables: HashMap<String, (bool, bool, String, bool)> = table_rows
        .into_iter()
        .map(|(name, rls, force, owner, policy)| (name, (rls, force, owner, policy)))
        .collect();
    for table in TENANT_TABLES {
        let Some((rls, force, owner, policy)) = tables.get(table) else {
            return Err(test_error(format!("missing tenant table {table}")));
        };
        assert!(*rls, "RLS enabled on {table}");
        assert!(*force, "FORCE RLS on {table}");
        assert_eq!(owner, "xfeat_owner", "owner of {table}");
        assert!(*policy, "tenant_isolation policy on {table}");
    }
    for required_global in [
        "leader_leases",
        "xtdb_clusters",
        "organizations",
        "users",
        "local_bootstrap_tokens",
        "local_user_credentials",
        "user_device_tokens",
        "user_organization_lookup",
        "node_join_token_lookup",
        "webhook_inbound_lookup",
        "bootstrap_idempotency_keys",
        "bff_sessions",
        "invitation_token_lookup",
        "tenant_context_keyring",
    ] {
        assert!(
            tables.contains_key(required_global),
            "missing global table {required_global}"
        );
    }
    assert_eq!(
        TENANT_TABLES.len(),
        32,
        "the schema must contain exactly 32 tenant tables"
    );

    let non_owner_functions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname IN ('public', 'app') AND pg_get_userbyid(p.proowner) <> 'xfeat_owner'",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(non_owner_functions, 0);
    let non_owner_tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname IN ('public', 'app') AND c.relkind IN ('r', 'p') \
           AND pg_get_userbyid(c.relowner) <> 'xfeat_owner'",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(non_owner_tables, 0);
    let public_execute_functions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname IN ('public', 'app') \
           AND (p.proacl IS NULL OR EXISTS ( \
               SELECT 1 FROM aclexplode(p.proacl) a \
               WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'))",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(
        public_execute_functions, 0,
        "PUBLIC must not have EXECUTE on migration functions"
    );
    let function_grants: (bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege('xfeat_app_login', 'mark_organization_purging()', 'EXECUTE'), \
                has_function_privilege('xfeat_admin_login', 'mark_organization_purging()', 'EXECUTE'), \
                has_function_privilege('xfeat_admin_login', 'purge_organization(uuid)', 'EXECUTE'), \
                has_function_privilege('xfeat_app_login', 'purge_organization(uuid)', 'EXECUTE'), \
                has_function_privilege('xfeat_projector_login', 'advance_erasure_request(uuid, text, bytea, timestamptz, bigint)', 'EXECUTE')",
    )
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(function_grants, (true, false, true, false, true));

    let tiers: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT runtime, runtime_isolation_tier(runtime) \
         FROM unnest(ARRAY['kata', 'libkrun', 'docker_sandbox', 'podman_microvm', 'windows_whp', 'gvisor']) AS runtime",
    )
    .fetch_all(&owner_pool)
    .await?
    .into_iter()
    .collect();
    for runtime in [
        "kata",
        "libkrun",
        "docker_sandbox",
        "podman_microvm",
        "windows_whp",
    ] {
        assert_eq!(tiers.get(runtime).map(String::as_str), Some("microvm"));
    }
    assert_eq!(
        tiers.get("gvisor").map(String::as_str),
        Some("userspace_kernel")
    );
    let rank_microvm: i32 = sqlx::query_scalar("SELECT isolation_tier_rank('microvm')")
        .fetch_one(&owner_pool)
        .await?;
    let rank_userspace: i32 = sqlx::query_scalar("SELECT isolation_tier_rank('userspace_kernel')")
        .fetch_one(&owner_pool)
        .await?;
    assert_eq!((rank_microvm, rank_userspace), (2, 1));
    late_failing(
        sqlx::query_scalar::<_, String>("SELECT runtime_isolation_tier('bogus')")
            .fetch_one(&owner_pool)
            .await,
        "22023",
    );
    late_failing(
        sqlx::query_scalar::<_, i32>("SELECT isolation_tier_rank('bogus')")
            .fetch_one(&owner_pool)
            .await,
        "22023",
    );

    // 2. Three pools connect via the three LOGIN roles.
    let pools = PgPools::connect(
        &PgPoolsConfig::new(app_url.clone(), projector_url.clone(), admin_url.clone())
            .with_max_connections(1),
    )
    .await?;
    let superuser_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&superuser_url)
        .await?;

    // 3. Fixtures: base global rows, memory partitions (created as xfeat_admin),
    //    then tenant rows for organizations A and B.
    {
        let mut connection = superuser_pool.acquire().await?;
        sqlx::raw_sql(include_str!("fixtures/base.sql"))
            .execute(&mut *connection)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, slug, display_name, xtdb_isolation_mode, \
             xtdb_cluster_id, xtdb_database_name, provisioning_status) \
             VALUES ($1::UUID, 'organization-partition', 'Organization Partition', 'shared_cluster', 'shared-test', \
                     'organization_' || replace($1::UUID::TEXT, '-', '_'), 'active')",
        )
        .bind(parse_uuid(ORGANIZATION_PARTITION)?)
        .execute(&mut *connection)
        .await?;
    }
    {
        let mut admin = pools.admin().acquire().await?;
        let partition_a: String =
            sqlx::query_scalar("SELECT provision_organization_memory_partition($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_A)?)
                .fetch_one(&mut *admin)
                .await?;
        let partition_b: String =
            sqlx::query_scalar("SELECT provision_organization_memory_partition($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_B)?)
                .fetch_one(&mut *admin)
                .await?;
        assert_eq!(
            partition_a,
            format!(
                "projection_memory_entries_{}",
                ORGANIZATION_A.replace('-', "")
            )
        );
        assert_eq!(
            partition_b,
            format!(
                "projection_memory_entries_{}",
                ORGANIZATION_B.replace('-', "")
            )
        );
    }
    {
        let mut connection = superuser_pool.acquire().await?;
        sqlx::raw_sql(include_str!("fixtures/tenant.sql"))
            .execute(&mut *connection)
            .await?;
    }

    tenant_keyring(&owner_pool).await?;

    // 4. Rust/PG HMAC golden vectors and byte identity.
    let signing = signer();
    let organization_a_id = parse_organization_id(ORGANIZATION_A)?;
    let owner_a_id = user_id(USER_OWNER_A)?;
    let golden_user = "01900000-0000-7000-8000-000000000002";
    let envelope = TenantEnvelope {
        organization_id: organization_a_id,
        user_id: Some(user_id(golden_user)?),
        principal: "interactive_user".to_string(),
        key_id: KEY_ID.to_string(),
        backend_pid: 4242,
        txid: "987654".to_string(),
        nonce: "nonce-0123456789abcdef".to_string(),
    };
    let rust_payload = envelope.canonical_json();
    let rust_signature = signing.sign_envelope(&envelope)?;
    let (pg_payload, pg_signature): (String, String) = sqlx::query_as(
        "SELECT jsonb_build_array('v1', $1::TEXT, $2::TEXT, $3::TEXT, $4::TEXT, 4242, $5::TEXT, $6::TEXT)::TEXT, \
                encode(extensions.hmac( \
                    convert_to(jsonb_build_array('v1', $1::TEXT, $2::TEXT, $3::TEXT, $4::TEXT, 4242, $5::TEXT, $6::TEXT)::TEXT, 'UTF8'), \
                    $7::BYTEA, 'sha256'), 'hex')",
    )
    .bind(ORGANIZATION_A)
    .bind(golden_user)
    .bind("interactive_user")
    .bind(KEY_ID)
    .bind("987654")
    .bind("nonce-0123456789abcdef")
    .bind(KEY.as_slice())
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(pg_payload, rust_payload);
    assert_eq!(pg_signature, rust_signature);
    assert_eq!(
        pg_signature,
        "b2a6a49d1073b8da676e97a10a577f28995166a0254a3e15b0450690fa1c65a0"
    );

    let service_payload_envelope = TenantEnvelope {
        organization_id: organization_a_id,
        user_id: None,
        principal: "projector".to_string(),
        key_id: "xf16\"k1".to_string(),
        backend_pid: 7,
        txid: "42".to_string(),
        nonce: "line\n\u{0001}".to_string(),
    };
    let (pg_service_payload, pg_service_signature): (String, String) = sqlx::query_as(
        "SELECT jsonb_build_array('v1', $1::TEXT, '', 'projector', $2::TEXT, 7, '42', $3::TEXT)::TEXT, \
                encode(extensions.hmac( \
                    convert_to(jsonb_build_array('v1', $1::TEXT, '', 'projector', $2::TEXT, 7, '42', $3::TEXT)::TEXT, 'UTF8'), \
                    $4::BYTEA, 'sha256'), 'hex')",
    )
    .bind(ORGANIZATION_A)
    .bind("xf16\"k1")
    .bind("line\n\u{0001}")
    .bind(KEY.as_slice())
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(
        pg_service_payload,
        service_payload_envelope.canonical_json()
    );
    assert_eq!(
        pg_service_signature,
        signing.sign_envelope(&service_payload_envelope)?
    );

    // 5. TenantTx works for every allow-listed principal on its pool and fails
    //    closed when a principal is signed for the wrong LOGIN role.
    let interactive = TenantPrincipal::InteractiveUser(owner_a_id);
    let mut tx = pools
        .begin_tenant_tx(organization_a_id, interactive, &signing)
        .await?;
    let (valid, context_organization, context_user): (bool, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT app.tenant_context_is_valid(), \
                app.tenant_organization_id()::TEXT, \
                app.tenant_user_id()::TEXT",
        )
        .fetch_one(&mut *tx)
        .await?;
    assert!(valid);
    assert_eq!(context_organization.as_deref(), Some(ORGANIZATION_A));
    assert_eq!(context_user.as_deref(), Some(USER_OWNER_A));
    let memberships_visible: i64 = count_rows(&mut tx, "organization_memberships").await?;
    assert!(memberships_visible > 0);
    tx.commit().await?;

    for principal in [TenantPrincipal::RunWorker, TenantPrincipal::WebhookIngress] {
        let tx = pools
            .begin_tenant_tx(organization_a_id, principal, &signing)
            .await?;
        tx.rollback().await?;
    }
    for principal in [TenantPrincipal::Projector, TenantPrincipal::GdprProjector] {
        let tx = pools
            .begin_tenant_tx(organization_a_id, principal, &signing)
            .await?;
        tx.rollback().await?;
    }
    let tx = pools
        .begin_tenant_tx(
            organization_a_id,
            TenantPrincipal::OrganizationPurge,
            &signing,
        )
        .await?;
    tx.rollback().await?;

    match TenantTx::begin(
        pools.app(),
        organization_a_id,
        TenantPrincipal::Projector,
        &signing,
    )
    .await
    {
        Err(PgError::InvalidTenantContext) => {}
        other => {
            return Err(test_error(format!(
                "expected invalid context, got {:?}",
                other.map(|_| ())
            )));
        }
    }
    match TenantTx::begin(pools.projector(), organization_a_id, interactive, &signing).await {
        Err(PgError::InvalidTenantContext) => {}
        other => {
            return Err(test_error(format!(
                "expected invalid context, got {:?}",
                other.map(|_| ())
            )));
        }
    }
    match TenantTx::begin(
        pools.admin(),
        organization_a_id,
        TenantPrincipal::Projector,
        &signing,
    )
    .await
    {
        Err(PgError::InvalidTenantContext) => {}
        other => {
            return Err(test_error(format!(
                "expected invalid context, got {:?}",
                other.map(|_| ())
            )));
        }
    }

    // Rollback/commit reset leaves no GUC context on the reused connection.
    let tx = pools
        .begin_tenant_tx(organization_a_id, interactive, &signing)
        .await?;
    tx.rollback().await?;
    {
        let mut connection = pools.app().acquire().await?;
        let (organization_guc, user_guc, principal_guc, key_guc, nonce_guc, signature_guc, valid): (
            String,
            String,
            String,
            String,
            String,
            String,
            bool,
        ) = sqlx::query_as(
            "SELECT COALESCE(current_setting('app.organization_id', true), ''), \
                    COALESCE(current_setting('app.user_id', true), ''), \
                    COALESCE(current_setting('app.principal', true), ''), \
                    COALESCE(current_setting('app.context_key_id', true), ''), \
                    COALESCE(current_setting('app.context_nonce', true), ''), \
                    COALESCE(current_setting('app.context_signature', true), ''), \
                    app.tenant_context_is_valid()",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert!(organization_guc.is_empty());
        assert!(user_guc.is_empty());
        assert!(principal_guc.is_empty());
        assert!(key_guc.is_empty());
        assert!(nonce_guc.is_empty());
        assert!(signature_guc.is_empty());
        assert!(!valid);
    }
    let tx = pools
        .begin_tenant_tx(organization_a_id, interactive, &signing)
        .await?;
    tx.commit().await?;
    {
        let mut connection = pools.app().acquire().await?;
        let (organization_guc, valid): (String, bool) = sqlx::query_as(
            "SELECT COALESCE(current_setting('app.organization_id', true), ''), \
                    app.tenant_context_is_valid()",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert!(organization_guc.is_empty());
        assert!(!valid);
    }

    // 6. Replay/tamper binding: PID, txid, nonce, organization, principal, key.
    let replay_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&app_url)
        .await?;
    let mut connection_one = replay_pool.acquire().await?;
    let mut connection_two = replay_pool.acquire().await?;
    sqlx::query("BEGIN").execute(&mut *connection_one).await?;
    let (pid_one, tx_one) = tx_identity(&mut connection_one).await?;
    let first_envelope = TenantEnvelope {
        organization_id: organization_a_id,
        user_id: Some(owner_a_id),
        principal: "interactive_user".to_string(),
        key_id: KEY_ID.to_string(),
        backend_pid: pid_one,
        txid: tx_one.clone(),
        nonce: "replay-nonce-one".to_string(),
    };
    let first_signature = signing.sign_envelope(&first_envelope)?;
    set_context_fields(&mut connection_one, &first_envelope, &first_signature).await?;
    assert!(context_is_valid(&mut connection_one).await?);

    sqlx::query("SELECT set_config('app.organization_id', $1, true)")
        .bind(ORGANIZATION_B)
        .execute(&mut *connection_one)
        .await?;
    assert!(!context_is_valid(&mut connection_one).await?);
    let tampered_organization: Option<Uuid> =
        sqlx::query_scalar("SELECT app.tenant_organization_id()")
            .fetch_one(&mut *connection_one)
            .await?;
    assert_eq!(tampered_organization, None);
    let tampered_rows: i64 = count_rows(&mut connection_one, "organization_memberships").await?;
    assert_eq!(tampered_rows, 0);
    sqlx::query("ROLLBACK")
        .execute(&mut *connection_one)
        .await?;

    sqlx::query("BEGIN").execute(&mut *connection_two).await?;
    let (pid_two, tx_two) = tx_identity(&mut connection_two).await?;
    set_context_fields(&mut connection_two, &first_envelope, &first_signature).await?;
    assert!(!context_is_valid(&mut connection_two).await?);

    let wrong_pid_envelope = TenantEnvelope {
        backend_pid: pid_one,
        txid: tx_two.clone(),
        ..first_envelope.clone()
    };
    let wrong_pid_signature = signing.sign_envelope(&wrong_pid_envelope)?;
    set_context_fields(
        &mut connection_two,
        &wrong_pid_envelope,
        &wrong_pid_signature,
    )
    .await?;
    assert!(!context_is_valid(&mut connection_two).await?);

    let wrong_txid_envelope = TenantEnvelope {
        backend_pid: pid_two,
        txid: tx_one.clone(),
        ..first_envelope.clone()
    };
    let wrong_txid_signature = signing.sign_envelope(&wrong_txid_envelope)?;
    set_context_fields(
        &mut connection_two,
        &wrong_txid_envelope,
        &wrong_txid_signature,
    )
    .await?;
    assert!(!context_is_valid(&mut connection_two).await?);

    let second_envelope = TenantEnvelope {
        organization_id: organization_a_id,
        user_id: Some(owner_a_id),
        principal: "interactive_user".to_string(),
        key_id: KEY_ID.to_string(),
        backend_pid: pid_two,
        txid: tx_two,
        nonce: "replay-nonce-two".to_string(),
    };
    let second_signature = signing.sign_envelope(&second_envelope)?;
    set_context_fields(&mut connection_two, &second_envelope, &second_signature).await?;
    assert!(context_is_valid(&mut connection_two).await?);
    sqlx::query("SET LOCAL app.context_nonce = 'different-nonce'")
        .execute(&mut *connection_two)
        .await?;
    assert!(!context_is_valid(&mut connection_two).await?);
    sqlx::query("ROLLBACK")
        .execute(&mut *connection_two)
        .await?;

    // Replay on the same connection in a later transaction (txid changes).
    sqlx::query("BEGIN").execute(&mut *connection_one).await?;
    set_context_fields(&mut connection_one, &first_envelope, &first_signature).await?;
    assert!(!context_is_valid(&mut connection_one).await?);
    sqlx::query("ROLLBACK")
        .execute(&mut *connection_one)
        .await?;

    // 7. Key rotation: old verify-only key accepted until verify_until, rejected after.
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active, verify_until) \
         VALUES ($1, $2, false, now() + interval '10 minutes') \
         ON CONFLICT (key_id) DO UPDATE \
         SET key_material = EXCLUDED.key_material, is_active = false, \
             verify_until = now() + interval '10 minutes'",
    )
    .bind(OLD_KEY_ID)
    .bind(OLD_KEY.as_slice())
    .execute(&owner_pool)
    .await?;
    let old_signer = TenantSigner::new(OLD_KEY_ID, OLD_KEY);
    sqlx::query("BEGIN").execute(&mut *connection_one).await?;
    let (pid_old, tx_old) = tx_identity(&mut connection_one).await?;
    let old_envelope = TenantEnvelope {
        organization_id: organization_a_id,
        user_id: Some(owner_a_id),
        principal: "interactive_user".to_string(),
        key_id: OLD_KEY_ID.to_string(),
        backend_pid: pid_old,
        txid: tx_old,
        nonce: "rotation-nonce".to_string(),
    };
    let old_signature = old_signer.sign_envelope(&old_envelope)?;
    set_context_fields(&mut connection_one, &old_envelope, &old_signature).await?;
    assert!(context_is_valid(&mut connection_one).await?);
    sqlx::query("ROLLBACK")
        .execute(&mut *connection_one)
        .await?;
    sqlx::query(
        "UPDATE tenant_context_keyring SET verify_until = now() - interval '1 second' \
         WHERE key_id = $1",
    )
    .bind(OLD_KEY_ID)
    .execute(&owner_pool)
    .await?;
    sqlx::query("BEGIN").execute(&mut *connection_one).await?;
    let (pid_old, tx_old) = tx_identity(&mut connection_one).await?;
    let expired_envelope = TenantEnvelope {
        backend_pid: pid_old,
        txid: tx_old,
        ..old_envelope
    };
    let expired_signature = old_signer.sign_envelope(&expired_envelope)?;
    set_context_fields(&mut connection_one, &expired_envelope, &expired_signature).await?;
    assert!(!context_is_valid(&mut connection_one).await?);
    sqlx::query("ROLLBACK")
        .execute(&mut *connection_one)
        .await?;
    drop(connection_one);
    drop(connection_two);
    replay_pool.close().await;
    sqlx::query("DELETE FROM tenant_context_keyring WHERE key_id = $1")
        .bind(OLD_KEY_ID)
        .execute(&owner_pool)
        .await?;

    // 8. Privilege and isolation matrices.
    {
        let mut connection = pools.app().acquire().await?;
        for table in TENANT_TABLES {
            assert_eq!(
                count_rows(&mut connection, table).await?,
                0,
                "xfeat_app must see 0 rows without context on {table}"
            );
        }
    }
    {
        let mut connection = pools.projector().acquire().await?;
        for table in projector_tables() {
            assert_eq!(
                count_rows(&mut connection, table).await?,
                0,
                "xfeat_projector must see 0 rows without context on {table}"
            );
        }
        late_failing(count_rows(&mut connection, "agent_grants").await, "42501");
    }
    {
        let mut connection = pools.admin().acquire().await?;
        assert_eq!(count_rows(&mut connection, "sync_watermarks").await?, 0);
        for table in TENANT_TABLES
            .iter()
            .copied()
            .filter(|table| *table != "sync_watermarks")
        {
            late_failing(count_rows(&mut connection, table).await, "42501");
        }
    }

    // App signed context sees only organization A on all 32 tables.
    let organization_b_uuid = Uuid::parse_str(ORGANIZATION_B)?;
    {
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        for table in TENANT_TABLES {
            let visible = count_rows(&mut tx, table).await?;
            assert!(
                visible > 0,
                "xfeat_app signed context A must see rows in {table}"
            );
            assert_eq!(
                count_rows_for_organization(&mut tx, table, organization_b_uuid).await?,
                0,
                "cross-tenant read of {table} must return 0 rows"
            );
        }
        tx.commit().await?;
    }

    // Projector signed context sees only organization A on 31 granted tables.
    {
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, TenantPrincipal::Projector, &signing)
            .await?;
        for table in projector_tables() {
            let visible = count_rows(&mut tx, table).await?;
            assert!(
                visible > 0,
                "xfeat_projector signed context A must see rows in {table}"
            );
            assert_eq!(
                count_rows_for_organization(&mut tx, table, organization_b_uuid).await?,
                0,
                "projector cross-tenant read of {table} must return 0 rows"
            );
        }
        tx.commit().await?;
    }

    // Admin sees sync_watermarks only with the signed organization_purge principal.
    {
        let mut tx = pools
            .begin_tenant_tx(
                organization_a_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        assert_eq!(count_rows(&mut tx, "sync_watermarks").await?, 1);
        assert_eq!(
            count_rows_for_organization(&mut tx, "sync_watermarks", organization_b_uuid).await?,
            0
        );
        tx.commit().await?;
    }

    // Global table privileges remain closed for xfeat_app; bff_sessions is write-only.
    {
        let mut connection = pools.app().acquire().await?;
        for table in [
            "organizations",
            "users",
            "local_bootstrap_tokens",
            "local_user_credentials",
            "user_device_tokens",
            "user_organization_lookup",
            "node_join_token_lookup",
            "webhook_inbound_lookup",
            "invitation_token_lookup",
            "tenant_context_keyring",
            "bff_sessions",
        ] {
            late_failing(count_rows(&mut connection, table).await, "42501");
        }
        late_failing(
            sqlx::query("INSERT INTO erasure_requests (id, organization_id, requested_by_user_id, subject_kind, target_ids, status) \
                         VALUES (gen_random_uuid(), $1::UUID, $2::UUID, 'memory_entry', ARRAY[gen_random_uuid()], 'pending')")
                .bind(parse_uuid(ORGANIZATION_A)?)
                .bind(parse_uuid(USER_OWNER_A)?)
                .execute(&mut *connection)
                .await
                .map(|_| ()),
            "42501",
        );
    }

    // Unsigned GUC substitution fails closed.
    {
        let mut connection = pools.app().acquire().await?;
        sqlx::query("BEGIN").execute(&mut *connection).await?;
        sqlx::query("SELECT set_config('app.organization_id', $1, true)")
            .bind(ORGANIZATION_B)
            .execute(&mut *connection)
            .await?;
        assert!(!context_is_valid(&mut connection).await?);
        assert_eq!(
            count_rows(&mut connection, "organization_memberships").await?,
            0
        );
        sqlx::query("ROLLBACK").execute(&mut *connection).await?;
    }

    // 9. Memory partition properties and pgvector operator access.
    {
        let mut admin = pools.admin().acquire().await?;
        let partition: String =
            sqlx::query_scalar("SELECT provision_organization_memory_partition($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_PARTITION)?)
                .fetch_one(&mut *admin)
                .await?;
        let expected_hex = ORGANIZATION_PARTITION.replace('-', "");
        assert_eq!(
            partition,
            format!("projection_memory_entries_{expected_hex}")
        );
        let again: String =
            sqlx::query_scalar("SELECT provision_organization_memory_partition($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_PARTITION)?)
                .fetch_one(&mut *admin)
                .await?;
        assert_eq!(again, partition);

        let (rls, force_rls): (bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'public' AND c.relname = $1",
        )
        .bind(&partition)
        .fetch_one(&mut *admin)
        .await?;
        assert!(rls);
        assert!(force_rls);
        let policy_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_policies WHERE schemaname = 'public' \
             AND tablename = $1 AND policyname = 'tenant_isolation' \
             AND qual LIKE '%app.tenant_organization_id()%' \
             AND with_check LIKE '%app.tenant_organization_id()%'",
        )
        .bind(&partition)
        .fetch_one(&mut *admin)
        .await?;
        assert_eq!(policy_count, 1);
        let index_names: Vec<String> = sqlx::query_scalar(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND tablename = $1",
        )
        .bind(&partition)
        .fetch_all(&mut *admin)
        .await?;
        let expected_indexes = [
            format!("index_pme_{expected_hex}_fts"),
            format!("index_pme_{expected_hex}_hnsw"),
            format!("index_pme_{expected_hex}_temporal"),
        ];
        for index in &expected_indexes {
            assert!(
                index_names.iter().any(|name| name == index),
                "missing partition index {index}; got {index_names:?}"
            );
            assert!(
                index.len() <= 63,
                "index name {index} is longer than 63 bytes"
            );
        }
    }
    {
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        let candidates: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM ( \
                SELECT id FROM projection_memory_entries \
                ORDER BY embedding <=> (array_fill(0.01::real, ARRAY[1536]))::extensions.vector(1536) \
                LIMIT 5) AS candidates",
        )
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(candidates, 1);
        tx.commit().await?;
    }
    {
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, TenantPrincipal::Projector, &signing)
            .await?;
        let candidates: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM ( \
                SELECT id FROM projection_memory_entries \
                ORDER BY embedding <=> (array_fill(0.01::real, ARRAY[1536]))::extensions.vector(1536) \
                LIMIT 5) AS candidates",
        )
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(candidates, 1);
        tx.commit().await?;
    }

    // 10. Trigger and function assertions.
    {
        let admin_a = user_id(USER_ADMIN_A)?;
        let mut tx = pools
            .begin_tenant_tx(
                organization_a_id,
                TenantPrincipal::InteractiveUser(admin_a),
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query(
                "SELECT update_organization_settings('Admin Rename Rejected', \
                 '{\"allow_self_approval\": true}'::JSONB, NULL)",
            )
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;

        let mut tx = pools
            .begin_tenant_tx(
                organization_a_id,
                TenantPrincipal::InteractiveUser(admin_a),
                &signing,
            )
            .await?;
        sqlx::query(
            "SELECT update_organization_settings('Organization A Admin Rename', \
             '{\"allow_self_approval\": false}'::JSONB, NULL)",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        sqlx::query(
            "SELECT update_organization_settings(NULL, \
             '{\"allow_self_approval\": true}'::JSONB, NULL)",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let allow_self_approval: Option<bool> = sqlx::query_scalar(
            "SELECT (policy->>'allow_self_approval')::BOOLEAN FROM organizations WHERE id = $1",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .fetch_one(&owner_pool)
        .await?;
        assert_eq!(allow_self_approval, Some(true));
    }

    // Auditor cannot receive project/team roles directly.
    {
        let auditor_a = user_id(USER_AUDITOR_A)?;
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        late_failing(
            sqlx::query(
                "INSERT INTO organization_membership_projects \
                 (organization_id, user_id, project_id, project_role) \
                 VALUES ($1::UUID, $2::UUID, '01900000-0000-7000-8000-000000000321', 'project_member')",
            )
            .bind(parse_uuid(ORGANIZATION_A)?)
            .bind(auditor_a.as_uuid())
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;

        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        late_failing(
            sqlx::query(
                "INSERT INTO team_memberships \
                 (organization_id, team_id, user_id, team_role) \
                 VALUES ($1::UUID, '01900000-0000-7000-8000-000000000421', $2::UUID, 'team_member')",
            )
            .bind(parse_uuid(ORGANIZATION_A)?)
            .bind(auditor_a.as_uuid())
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;

        // Changing a membership to auditor clears project and team roles.
        let member_a = user_id(USER_MEMBER_A)?;
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        sqlx::query(
            "UPDATE organization_memberships SET role = 'organization_auditor' \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(parse_uuid(USER_MEMBER_A)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut su = superuser_pool.acquire().await?;
        let (project_roles, team_roles): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM organization_membership_projects \
                     WHERE organization_id = $1::UUID AND user_id = $2::UUID), \
                    (SELECT count(*) FROM team_memberships \
                     WHERE organization_id = $1::UUID AND user_id = $2::UUID)",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(member_a.as_uuid())
        .fetch_one(&mut *su)
        .await?;
        assert_eq!((project_roles, team_roles), (0, 0));
    }

    // finalize_erased_user_if_orphaned: wrong principal/target refused, owner and
    // signed gdpr_projector branches null identity claims and delete sessions/tokens.
    {
        let mut su = superuser_pool.acquire().await?;
        for user in [USER_ORPHAN_OWNER, USER_ORPHAN_PROJECTOR] {
            sqlx::query(
                "INSERT INTO local_user_credentials (user_id, password_hash) VALUES ($1::UUID, 'hash')",
            )
            .bind(parse_uuid(user)?)
            .execute(&mut *su)
            .await?;
            sqlx::query(
                "INSERT INTO bff_sessions (session_id_sha256, user_id, csrf_token_sha256, expires_at) \
                 VALUES ($1, $2::UUID, $1, now() + interval '1 hour')",
            )
            .bind(format!("session-{user}"))
            .bind(parse_uuid(user)?)
            .execute(&mut *su)
            .await?;
            sqlx::query(
                "INSERT INTO user_device_tokens (id, token_sha256, user_id, label) \
                 VALUES (gen_random_uuid(), $1, $2::UUID, 'orphan')",
            )
            .bind(format!("device-{user}"))
            .bind(parse_uuid(user)?)
            .execute(&mut *su)
            .await?;
        }
    }
    {
        let auditor_a = user_id(USER_AUDITOR_A)?;
        let mut tx = pools
            .begin_tenant_tx(
                organization_a_id,
                TenantPrincipal::InteractiveUser(auditor_a),
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query("SELECT finalize_erased_user_if_orphaned($1::UUID)")
                .bind(parse_uuid(USER_ORPHAN_OWNER)?)
                .execute(&mut *tx)
                .await
                .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;

        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        late_failing(
            sqlx::query("SELECT finalize_erased_user_if_orphaned($1::UUID)")
                .bind(parse_uuid(USER_OWNER_B)?)
                .execute(&mut *tx)
                .await
                .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;

        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        let finalized: bool =
            sqlx::query_scalar("SELECT finalize_erased_user_if_orphaned($1::UUID)")
                .bind(parse_uuid(USER_ORPHAN_OWNER)?)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        assert!(finalized);

        let mut tx = pools
            .begin_tenant_tx(organization_a_id, TenantPrincipal::GdprProjector, &signing)
            .await?;
        let finalized_gdpr: bool =
            sqlx::query_scalar("SELECT finalize_erased_user_if_orphaned($1::UUID)")
                .bind(parse_uuid(USER_ORPHAN_PROJECTOR)?)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        assert!(finalized_gdpr);
    }
    for user in [USER_ORPHAN_OWNER, USER_ORPHAN_PROJECTOR] {
        let (issuer, subject, disabled, sessions, credentials, devices): (
            Option<String>,
            Option<String>,
            bool,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            "SELECT u.oidc_issuer, u.oidc_subject, u.is_disabled, \
                    (SELECT count(*) FROM bff_sessions s WHERE s.user_id = u.id), \
                    (SELECT count(*) FROM local_user_credentials c WHERE c.user_id = u.id), \
                    (SELECT count(*) FROM user_device_tokens t WHERE t.user_id = u.id) \
             FROM users u WHERE u.id = $1::UUID",
        )
        .bind(parse_uuid(user)?)
        .fetch_one(&owner_pool)
        .await?;
        assert_eq!(issuer, None);
        assert_eq!(subject, None);
        assert!(disabled);
        assert_eq!((sessions, credentials, devices), (0, 0, 0));
    }

    // Removing a member with a personal_local node revokes the node first.
    {
        let local_node_a = user_id(USER_LOCAL_A)?;
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        sqlx::query(
            "DELETE FROM organization_memberships \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(local_node_a.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut su = superuser_pool.acquire().await?;
        let node: (String, Option<Uuid>, String, String, String) = sqlx::query_as(
            "SELECT status, owner_user_id, name, labels::TEXT, cert_fingerprint \
             FROM worker_nodes WHERE id = $1::UUID",
        )
        .bind(parse_uuid(NODE_PERSONAL_A)?)
        .fetch_one(&mut *su)
        .await?;
        assert_eq!(node.0, "revoked");
        assert_eq!(node.1, None);
        assert_eq!(node.2, "revoked");
        assert_eq!(node.3, "{}");
        assert_eq!(node.4, format!("erased:{NODE_PERSONAL_A}"));
        let lookup: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_organization_lookup \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(local_node_a.as_uuid())
        .fetch_one(&owner_pool)
        .await?;
        assert_eq!(lookup, 0);
    }

    // Changing a membership key clears the old user_organization_lookup row.
    {
        let (before_old, before_new): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM user_organization_lookup WHERE organization_id = $1::UUID AND user_id = $2::UUID), \
                    (SELECT count(*) FROM user_organization_lookup WHERE organization_id = $1::UUID AND user_id = $3::UUID)",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(parse_uuid(USER_RENAME_A)?)
        .bind(parse_uuid(USER_RENAME_TARGET_A)?)
        .fetch_one(&owner_pool)
        .await?;
        assert_eq!((before_old, before_new), (1, 0));
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        sqlx::query(
            "UPDATE organization_memberships SET user_id = $3::UUID \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(parse_uuid(USER_RENAME_A)?)
        .bind(parse_uuid(USER_RENAME_TARGET_A)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let (after_old, after_new): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM user_organization_lookup WHERE organization_id = $1::UUID AND user_id = $2::UUID), \
                    (SELECT count(*) FROM user_organization_lookup WHERE organization_id = $1::UUID AND user_id = $3::UUID)",
        )
        .bind(parse_uuid(ORGANIZATION_A)?)
        .bind(parse_uuid(USER_RENAME_A)?)
        .bind(parse_uuid(USER_RENAME_TARGET_A)?)
        .fetch_one(&owner_pool)
        .await?;
        assert_eq!((after_old, after_new), (0, 1));
    }

    // OIDC resolution, local auth functions and bff session check.
    {
        let mut connection = pools.app().acquire().await?;
        let null_result: Option<Uuid> = sqlx::query_scalar(
            "SELECT resolve_or_create_user_by_oidc(NULL, 'sub', gen_random_uuid())",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(null_result, None);
        for (issuer, subject) in [
            ("local", "sub"),
            (" LOCAL ", "sub"),
            ("", "sub"),
            ("issuer", ""),
        ] {
            late_failing(
                sqlx::query_scalar::<_, Uuid>(
                    "SELECT resolve_or_create_user_by_oidc($1::TEXT, $2::TEXT, gen_random_uuid())",
                )
                .bind(issuer)
                .bind(subject)
                .fetch_one(&mut *connection)
                .await,
                "22023",
            );
        }
        let new_user: Uuid = Uuid::now_v7();
        let created: Uuid = sqlx::query_scalar(
            "SELECT resolve_or_create_user_by_oidc('https://idp.example', 'new-oidc-user', $1::UUID)",
        )
        .bind(new_user)
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(created, new_user);
        let existing: Uuid = sqlx::query_scalar(
            "SELECT resolve_or_create_user_by_oidc('https://idp.example', 'new-oidc-user', gen_random_uuid())",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(existing, new_user);

        let mut su = superuser_pool.acquire().await?;
        sqlx::query(
            "INSERT INTO users (id, oidc_issuer, oidc_subject, is_disabled) \
             VALUES (gen_random_uuid(), 'https://idp.example', 'disabled-oidc-user', true)",
        )
        .execute(&mut *su)
        .await?;
        drop(su);
        late_failing(
            sqlx::query_scalar::<_, Uuid>(
                "SELECT resolve_or_create_user_by_oidc('https://idp.example', 'disabled-oidc-user', gen_random_uuid())",
            )
            .fetch_one(&mut *connection)
            .await,
            "42501",
        );

        let active_sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM get_active_bff_session('session-hash-local-a')",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(active_sessions, 1);
        let disabled_sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM get_active_bff_session('session-hash-local-disabled-a')",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(disabled_sessions, 0);
        let credentials: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM resolve_local_user_credentials(' LOCAL-AUTH-A ')",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(credentials, 1);
        let disabled_credentials: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM resolve_local_user_credentials('local-disabled-a')",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(disabled_credentials, 0);
        let authenticated: Option<Uuid> =
            sqlx::query_scalar("SELECT authenticate_device_token('device-token-hash-local-a')")
                .fetch_one(&mut *connection)
                .await?;
        assert_eq!(
            authenticated.map(|value| value.to_string()).as_deref(),
            Some(USER_LOCAL_AUTH_A)
        );
        let disabled_token: Option<Uuid> = sqlx::query_scalar(
            "SELECT authenticate_device_token('device-token-hash-local-disabled-a')",
        )
        .fetch_one(&mut *connection)
        .await?;
        assert_eq!(disabled_token, None);
        drop(connection);
    }
    {
        let mut tx = pools
            .begin_tenant_tx(organization_a_id, interactive, &signing)
            .await?;
        let organization_rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM list_user_organizations()")
                .fetch_one(&mut *tx)
                .await?;
        assert!(organization_rows >= 1);
        let summary_rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM get_organization_summary()")
                .fetch_one(&mut *tx)
                .await?;
        assert_eq!(summary_rows, 1);
        tx.commit().await?;
    }

    // 11. Organization purge state machine and receipt barrier.
    // Child organization guard.
    {
        let owner_parent = user_id(USER_OWNER_PARENT)?;
        let parent_id = parse_organization_id(ORGANIZATION_PARENT)?;
        let mut tx = pools
            .begin_tenant_tx(
                parent_id,
                TenantPrincipal::InteractiveUser(owner_parent),
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query_scalar::<_, Uuid>("SELECT mark_organization_purging()")
                .fetch_one(&mut *tx)
                .await,
            "23503",
        );
        tx.rollback().await?;
        let status: String =
            sqlx::query_scalar("SELECT provisioning_status FROM organizations WHERE id = $1::UUID")
                .bind(parse_uuid(ORGANIZATION_PARENT)?)
                .fetch_one(&owner_pool)
                .await?;
        assert_eq!(status, "active");
        let child_exists: i64 =
            sqlx::query_scalar("SELECT count(*) FROM organizations WHERE id = $1::UUID")
                .bind(parse_uuid(ORGANIZATION_CHILD)?)
                .fetch_one(&owner_pool)
                .await?;
        assert_eq!(child_exists, 1);

        // Non-owner cannot mark the organization purging.
        let auditor_a = user_id(USER_AUDITOR_A)?;
        let mut tx = pools
            .begin_tenant_tx(
                organization_a_id,
                TenantPrincipal::InteractiveUser(auditor_a),
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query_scalar::<_, Uuid>("SELECT mark_organization_purging()")
                .fetch_one(&mut *tx)
                .await,
            "42501",
        );
        tx.rollback().await?;
    }

    // Successful purge through the signed organization_purge principal.
    let owner_purge = user_id(USER_OWNER_PURGE)?;
    let purge_organization_id = parse_organization_id(ORGANIZATION_PURGE)?;
    {
        let mut su = superuser_pool.acquire().await?;
        sqlx::query(
            "INSERT INTO local_user_credentials (user_id, password_hash) VALUES ($1::UUID, 'hash')",
        )
        .bind(parse_uuid(USER_OWNER_PURGE)?)
        .execute(&mut *su)
        .await?;
        sqlx::query(
            "INSERT INTO bff_sessions (session_id_sha256, user_id, csrf_token_sha256, expires_at) \
             VALUES ($1, $2::UUID, $1, now() + interval '1 hour')",
        )
        .bind("session-owner-purge")
        .bind(parse_uuid(USER_OWNER_PURGE)?)
        .execute(&mut *su)
        .await?;
        sqlx::query(
            "INSERT INTO user_device_tokens (id, token_sha256, user_id, label) \
             VALUES (gen_random_uuid(), 'device-owner-purge', $1::UUID, 'owner purge')",
        )
        .bind(parse_uuid(USER_OWNER_PURGE)?)
        .execute(&mut *su)
        .await?;
    }
    let request_id: Uuid = {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::InteractiveUser(owner_purge),
                &signing,
            )
            .await?;
        let request_id: Uuid = sqlx::query_scalar("SELECT mark_organization_purging()")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        request_id
    };
    let mut su = superuser_pool.acquire().await?;
    let (status, subject_kind, request_status, ledger_requested): (
        String,
        String,
        String,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as(
        "SELECT o.provisioning_status, r.subject_kind, r.status, r.ledger_requested_at \
         FROM organizations o JOIN erasure_requests r ON r.organization_id = o.id \
         WHERE o.id = $1::UUID AND r.id = $2::UUID",
    )
    .bind(parse_uuid(ORGANIZATION_PURGE)?)
    .bind(request_id)
    .fetch_one(&mut *su)
    .await?;
    assert_eq!(status, "purging");
    assert_eq!(subject_kind, "organization_purge");
    assert_eq!(request_status, "pending");
    assert_eq!(ledger_requested, None);
    drop(su);

    // purge_organization refuses until completed; stage ordering is enforced.
    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query("SELECT purge_organization($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_PURGE)?)
                .execute(&mut *tx)
                .await
                .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;
    }
    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query(
                "SELECT record_organization_xtdb_storage_kms_key_reference($1::UUID, 'kms://xtdb/organization-purge')",
            )
            .bind(request_id)
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "55000",
        );
        tx.rollback().await?;
    }
    {
        let receipt = [2_u8; 32];
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        let receipt_bytes: &[u8] = &receipt;
        late_failing(
            sqlx::query(
                "SELECT advance_erasure_request($1::UUID, 'xtdb_erased', $2::BYTEA, now(), 777)",
            )
            .bind(request_id)
            .bind(receipt_bytes)
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "55000",
        );
        tx.rollback().await?;
    }

    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "requested",
        [1_u8; 32],
        None,
    )
    .await?;
    // Idempotent duplicate receipt; conflicting duplicate rejected.
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "requested",
        [1_u8; 32],
        None,
    )
    .await?;
    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        let receipt = [99_u8; 32];
        let receipt_bytes: &[u8] = &receipt;
        late_failing(
            sqlx::query(
                "SELECT advance_erasure_request($1::UUID, 'requested', $2::BYTEA, now(), NULL)",
            )
            .bind(request_id)
            .bind(receipt_bytes)
            .execute(&mut *tx)
            .await
            .map(|_| ()),
            "55000",
        );
        tx.rollback().await?;
    }

    for (function, reference) in [
        (
            "record_organization_xtdb_storage_kms_key_reference",
            "kms://xtdb/organization-purge",
        ),
        (
            "record_organization_worker_cache_kms_key_reference",
            "kms://cache/organization-purge",
        ),
    ] {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        let sql = format!("SELECT {function}($1::UUID, $2::TEXT)");
        sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(request_id)
            .bind(reference)
            .execute(&mut *tx)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(request_id)
            .bind(reference)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "xtdb_erased",
        [2_u8; 32],
        Some(777),
    )
    .await?;
    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query("SELECT purge_organization($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_PURGE)?)
                .execute(&mut *tx)
                .await
                .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;
    }
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "s3_cleaned",
        [3_u8; 32],
        None,
    )
    .await?;
    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        late_failing(
            sqlx::query("SELECT purge_organization($1::UUID)")
                .bind(parse_uuid(ORGANIZATION_PURGE)?)
                .execute(&mut *tx)
                .await
                .map(|_| ()),
            "42501",
        );
        tx.rollback().await?;
    }
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "xtdb_compacted",
        [4_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "worker_cache_keys_destroyed",
        [5_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "storage_detached",
        [6_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "xtdb_storage_key_destroyed",
        [7_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "telemetry_purged",
        [8_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "completed",
        [9_u8; 32],
        None,
    )
    .await?;
    advance_erasure(
        &pools,
        &signing,
        purge_organization_id,
        request_id,
        "completed",
        [9_u8; 32],
        None,
    )
    .await?;

    let mut su = superuser_pool.acquire().await?;
    let (completed_status, erasure_tx_id, ledger_completed, receipts): (
        String,
        Option<i64>,
        Option<chrono::DateTime<chrono::Utc>>,
        sqlx::types::Json<serde_json::Value>,
    ) = sqlx::query_as(
        "SELECT status, erasure_tx_id, ledger_completed_at, stage_receipts \
         FROM erasure_requests WHERE id = $1::UUID",
    )
    .bind(request_id)
    .fetch_one(&mut *su)
    .await?;
    assert_eq!(completed_status, "completed");
    assert_eq!(erasure_tx_id, Some(777));
    assert!(ledger_completed.is_some());
    assert!(receipts.0.get("requested").is_some());
    assert!(receipts.0.get("completed").is_some());
    drop(su);

    {
        let mut tx = pools
            .begin_tenant_tx(
                purge_organization_id,
                TenantPrincipal::OrganizationPurge,
                &signing,
            )
            .await?;
        sqlx::query("SELECT purge_organization($1::UUID)")
            .bind(parse_uuid(ORGANIZATION_PURGE)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let mut su = superuser_pool.acquire().await?;
    let (organization_count, erasure_count, profile_count, membership_count): (i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM organizations WHERE id = $1::UUID), \
                    (SELECT count(*) FROM erasure_requests WHERE organization_id = $1::UUID), \
                    (SELECT count(*) FROM organization_user_profiles WHERE organization_id = $1::UUID), \
                    (SELECT count(*) FROM organization_memberships WHERE organization_id = $1::UUID)",
        )
        .bind(parse_uuid(ORGANIZATION_PURGE)?)
        .fetch_one(&mut *su)
        .await?;
    assert_eq!(
        (
            organization_count,
            erasure_count,
            profile_count,
            membership_count
        ),
        (0, 0, 0, 0)
    );
    let (issuer, subject, disabled, sessions, credentials, devices): (
        Option<String>,
        Option<String>,
        bool,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT u.oidc_issuer, u.oidc_subject, u.is_disabled, \
                (SELECT count(*) FROM bff_sessions s WHERE s.user_id = u.id), \
                (SELECT count(*) FROM local_user_credentials c WHERE c.user_id = u.id), \
                (SELECT count(*) FROM user_device_tokens t WHERE t.user_id = u.id) \
         FROM users u WHERE u.id = $1::UUID",
    )
    .bind(parse_uuid(USER_OWNER_PURGE)?)
    .fetch_one(&owner_pool)
    .await?;
    assert_eq!(issuer, None);
    assert_eq!(subject, None);
    assert!(disabled);
    assert_eq!((sessions, credentials, devices), (0, 0, 0));
    let organization_b_preserved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM organizations WHERE id = $1::UUID")
            .bind(parse_uuid(ORGANIZATION_B)?)
            .fetch_one(&owner_pool)
            .await?;
    assert_eq!(organization_b_preserved, 1);

    // Keep the owner connection alive until the end and close pools cleanly.
    drop(superuser_pool);
    pools.close().await;
    owner_pool.close().await;
    Ok(())
}
