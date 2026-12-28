//! Three PostgreSQL connection pools: API (`xfeat_app`), background loops
//! (`xfeat_projector`) and provisioning (`xfeat_admin`).

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use xfeat_core::OrganizationId;

use crate::PgError;
use crate::context::{TenantPrincipal, TenantSigner};
use crate::tenant_tx::TenantTx;

#[derive(Clone, Debug)]
pub struct PgPoolsConfig {
    pub app_url: String,
    pub projector_url: String,
    pub admin_url: String,
    pub max_connections: u32,
}

impl PgPoolsConfig {
    pub fn new(
        app_url: impl Into<String>,
        projector_url: impl Into<String>,
        admin_url: impl Into<String>,
    ) -> Self {
        Self {
            app_url: app_url.into(),
            projector_url: projector_url.into(),
            admin_url: admin_url.into(),
            max_connections: 8,
        }
    }

    pub fn with_max_connections(mut self, max_connections: u32) -> Self {
        self.max_connections = max_connections;
        self
    }
}

/// Separate connection pools for the three NOLOGIN group roles' LOGIN roles.
pub struct PgPools {
    app: PgPool,
    projector: PgPool,
    admin: PgPool,
}

impl PgPools {
    pub async fn connect(config: &PgPoolsConfig) -> Result<Self, PgError> {
        let app = connect_pool(&config.app_url, config.max_connections).await?;
        let projector = match connect_pool(&config.projector_url, config.max_connections).await {
            Ok(pool) => pool,
            Err(error) => {
                app.close().await;
                return Err(error);
            }
        };
        let admin = match connect_pool(&config.admin_url, config.max_connections).await {
            Ok(pool) => pool,
            Err(error) => {
                app.close().await;
                projector.close().await;
                return Err(error);
            }
        };
        Ok(Self {
            app,
            projector,
            admin,
        })
    }

    pub fn app(&self) -> &PgPool {
        &self.app
    }

    pub fn projector(&self) -> &PgPool {
        &self.projector
    }

    pub fn admin(&self) -> &PgPool {
        &self.admin
    }

    pub fn pool_for(&self, principal: TenantPrincipal) -> &PgPool {
        match principal.required_group() {
            "xfeat_app" => &self.app,
            "xfeat_projector" => &self.projector,
            _ => &self.admin,
        }
    }

    /// Opens a signed tenant transaction on the pool matching the principal.
    /// The database verifier additionally rejects a principal whose group does
    /// not match the actual LOGIN role, so a swapped pool URL fails closed.
    pub async fn begin_tenant_tx(
        &self,
        organization_id: OrganizationId,
        principal: TenantPrincipal,
        signer: &TenantSigner,
    ) -> Result<TenantTx, PgError> {
        TenantTx::begin(self.pool_for(principal), organization_id, principal, signer).await
    }

    pub async fn close(&self) {
        self.app.close().await;
        self.projector.close().await;
        self.admin.close().await;
    }
}

async fn connect_pool(url: &str, max_connections: u32) -> Result<PgPool, PgError> {
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await?)
}
