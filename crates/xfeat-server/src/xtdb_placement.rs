//! Shared XTDB tenant placement lookup, registration and retry.
//!
//! Resolution order: router placement, organization placement lookup on a
//! `Config` error, registration, and a single retry. Transport layers map the
//! typed errors to their own HTTP/gRPC envelopes.

use sqlx::PgPool;
use uuid::Uuid;
use xfeat_xtdb::{XtdbClient, XtdbError, XtdbTenantRouter};

#[derive(Debug)]
pub(crate) enum XtdbPlacementError {
    RouterNotConfigured,
    OrganizationNotFound,
    Lookup(sqlx::Error),
    Register(XtdbError),
    Retry(XtdbError),
    Client(XtdbError),
}

pub(crate) async fn xtdb_client_for(
    router: Option<&XtdbTenantRouter>,
    admin_pool: &PgPool,
    organization_id: Uuid,
) -> Result<XtdbClient, XtdbPlacementError> {
    let Some(router) = router else {
        return Err(XtdbPlacementError::RouterNotConfigured);
    };
    match router.client_for(organization_id).await {
        Ok(client) => Ok(client),
        Err(XtdbError::Config(_)) => {
            let row: Option<(String, String)> = sqlx::query_as(
                "SELECT xtdb_cluster_id, xtdb_database_name FROM organizations WHERE id = $1::UUID",
            )
            .bind(organization_id)
            .fetch_optional(admin_pool)
            .await
            .map_err(XtdbPlacementError::Lookup)?;
            let Some((cluster_id, database_name)) = row else {
                return Err(XtdbPlacementError::OrganizationNotFound);
            };
            router
                .register_organization(organization_id, &cluster_id, &database_name)
                .map_err(XtdbPlacementError::Register)?;
            router
                .client_for(organization_id)
                .await
                .map_err(XtdbPlacementError::Retry)
        }
        Err(error) => Err(XtdbPlacementError::Client(error)),
    }
}
