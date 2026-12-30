#![allow(dead_code)]

use std::sync::Arc;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use xfeat_pg::{PgPools, PgPoolsConfig, TenantSigner};

use super::{TestResult, required_env, test_error};

pub(crate) async fn connect_owner(owner_url_env: &str, max_connections: u32) -> TestResult<PgPool> {
    let owner = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(&required_env(owner_url_env)?)
        .await?;
    xfeat_pg::MIGRATOR
        .run(&owner)
        .await
        .map_err(|error| test_error(format!("migration failed: {error}")))?;
    Ok(owner)
}

pub(crate) async fn connect_superuser(
    superuser_url_env: &str,
    max_connections: u32,
) -> TestResult<PgPool> {
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(&required_env(superuser_url_env)?)
        .await?)
}

pub(crate) async fn connect_pools(
    app_url_env: &str,
    projector_url_env: &str,
    admin_url_env: &str,
    max_connections: u32,
) -> TestResult<Arc<PgPools>> {
    let pools = PgPools::connect(
        &PgPoolsConfig::new(
            required_env(app_url_env)?,
            required_env(projector_url_env)?,
            required_env(admin_url_env)?,
        )
        .with_max_connections(max_connections),
    )
    .await
    .map_err(|error| test_error(error.to_string()))?;
    Ok(Arc::new(pools))
}

pub(crate) async fn reset_database(owner: &PgPool, key_id: &str, key: [u8; 32]) -> TestResult {
    sqlx::query(
        "TRUNCATE TABLE users, organizations, bff_sessions, local_bootstrap_tokens, \
         local_user_credentials, user_device_tokens, user_organization_lookup, \
         invitation_token_lookup, node_join_token_lookup, webhook_inbound_lookup, \
         bootstrap_idempotency_keys, leader_leases, tenant_context_keyring, xtdb_clusters CASCADE",
    )
    .execute(owner)
    .await?;
    sqlx::query("UPDATE tenant_context_keyring SET is_active = false WHERE key_id <> $1")
        .bind(key_id)
        .execute(owner)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE SET key_material = EXCLUDED.key_material, is_active = true",
    )
    .bind(key_id)
    .bind(key.as_slice())
    .execute(owner)
    .await?;
    Ok(())
}

pub(crate) fn signer(key_id: &str, key: [u8; 32]) -> Arc<TenantSigner> {
    Arc::new(TenantSigner::new(key_id, key))
}
