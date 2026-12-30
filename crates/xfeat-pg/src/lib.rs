#![forbid(unsafe_code)]

//! PostgreSQL 19 schema, privilege matrix, signed tenant context and role pools.
//!
//! The crate owns the sqlx migration for the revision-7 §5.4 schema
//! (32 tenant tables under `FORCE RLS`, `SECURITY DEFINER` functions,
//! triggers and grants), the one-time superuser `bootstrap.sql`, the
//! deployment `xtdb_clusters` seed template, and the Rust `TenantTx::begin`
//! signer that produces the HMAC-bound transaction context consumed by
//! `app.tenant_context_is_valid()`.

pub mod context;
pub mod pools;
pub mod tenant_tx;

use std::error::Error;
use std::fmt;

use sqlx::PgPool;
use sqlx::migrate::MigrateError;
use sqlx::postgres::PgPoolOptions;

pub use context::{TenantEnvelope, TenantPrincipal, TenantSigner, sign_tenant_payload};
pub use pools::{PgPools, PgPoolsConfig};
pub use tenant_tx::TenantTx;

/// Embedded sqlx migrations for the PostgreSQL schema.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
pub enum PgError {
    Database(sqlx::Error),
    Migrate(MigrateError),
    Crypto(String),
    Random(String),
    InvalidTenantContext,
}

impl fmt::Display for PgError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "PostgreSQL error: {error}"),
            Self::Migrate(error) => write!(formatter, "PostgreSQL migration error: {error}"),
            Self::Crypto(reason) => write!(formatter, "tenant context signing error: {reason}"),
            Self::Random(reason) => write!(formatter, "nonce generation error: {reason}"),
            Self::InvalidTenantContext => {
                write!(formatter, "PostgreSQL rejected the signed tenant context")
            }
        }
    }
}

impl Error for PgError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Migrate(error) => Some(error),
            Self::Crypto(_) | Self::Random(_) | Self::InvalidTenantContext => None,
        }
    }
}

impl From<sqlx::Error> for PgError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<MigrateError> for PgError {
    fn from(error: MigrateError) -> Self {
        Self::Migrate(error)
    }
}

/// Applies the embedded sqlx migrations using the `xfeat_owner` connection.
///
/// The caller must connect with the migration owner credentials (created by
/// `bootstrap.sql`) rather than the superuser or any pool role.
pub async fn migrate_owner(owner_database_url: &str) -> Result<(), PgError> {
    let pool = connect_pool(owner_database_url, 1).await?;
    let result = MIGRATOR.run(&pool).await;
    pool.close().await;
    result.map_err(PgError::Migrate)
}

/// Returns a pool for a standalone owner connection (migrations/tests).
pub async fn connect_owner(owner_database_url: &str) -> Result<PgPool, PgError> {
    connect_pool(owner_database_url, 1).await
}

pub(crate) async fn connect_pool(url: &str, max_connections: u32) -> Result<PgPool, PgError> {
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await?)
}

#[cfg(test)]
mod tests {
    const AUTH_MIGRATION: &str = include_str!("../migrations/0003_auth.sql");
    const REFERENCE_SCHEMA: &str =
        include_str!("../../../docs/reference/database/postgres-schema.sql");

    #[test]
    fn plpgsql_variable_conflict_directive_stays_on_its_own_line() {
        for schema in [AUTH_MIGRATION, REFERENCE_SCHEMA] {
            assert!(
                schema.contains("\n#variable_conflict use_column\nDECLARE\n"),
                "PL/pgSQL #variable_conflict directive must stay on its own line before DECLARE"
            );
        }
    }
}
