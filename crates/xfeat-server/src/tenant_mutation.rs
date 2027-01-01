//! Shared PG tenant-mutation lifecycle plumbing.
//!
//! Host and domain handlers begin an idempotent tenant transaction through this
//! module, run their handler body, and finish through `TenantMutation::finish`
//! so idempotency persistence and commit ordering stay identical everywhere.

use axum::http::HeaderMap;
use axum::response::Response;
use sqlx::PgConnection;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{TenantPrincipal, TenantTx};

use crate::auth::AuthError;
use crate::http_response::{JsonResponseEnvelope, NoContentBehavior, build_json_response};
use crate::iam::IamService;
use crate::idempotency::{
    HttpReply, IdempotentOutcome, PendingTenantIdempotency, TenantIdempotencyStart,
    begin_tenant_pg_idempotency, begin_tenant_pg_idempotency_with_request_hash,
    finish_tenant_pg_idempotency, idempotency_key,
};

fn reply_response(outcome: IdempotentOutcome) -> Response {
    let replayed = outcome.replayed();
    let reply = outcome.into_reply();
    build_json_response(JsonResponseEnvelope {
        status: reply.status,
        body: reply.body,
        replayed,
        cache_control_no_store: false,
        tx_id: None,
        no_content: NoContentBehavior::EmptyBody,
    })
}

pub(crate) enum MutationStart {
    Execute {
        tx: TenantTx,
        pending: Option<PendingTenantIdempotency>,
    },
    Replayed(Response),
}

pub(crate) async fn begin_tenant_mutation(
    service: &IamService,
    identity_user_id: UserId,
    organization_id: OrganizationId,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<MutationStart, AuthError> {
    begin_tenant_mutation_internal(
        service,
        identity_user_id,
        organization_id,
        method,
        path,
        headers,
        body,
        None,
    )
    .await
}

/// Begins a tenant mutation whose idempotency request hash is computed by the
/// caller (for secret routes this is a keyed HMAC rather than plain SHA-256).
pub(crate) async fn begin_tenant_mutation_with_request_hash(
    service: &IamService,
    identity_user_id: UserId,
    organization_id: OrganizationId,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    request_hash: &str,
) -> Result<MutationStart, AuthError> {
    begin_tenant_mutation_internal(
        service,
        identity_user_id,
        organization_id,
        method,
        path,
        headers,
        &[],
        Some(request_hash),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared tenant mutation implementation for plain and keyed request hashes"
)]
async fn begin_tenant_mutation_internal(
    service: &IamService,
    identity_user_id: UserId,
    organization_id: OrganizationId,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
    request_hash: Option<&str>,
) -> Result<MutationStart, AuthError> {
    let key = idempotency_key(headers)?;
    let mut tx = service
        .pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(identity_user_id),
            &service.signer,
        )
        .await?;
    let start = match request_hash {
        Some(request_hash) => {
            begin_tenant_pg_idempotency_with_request_hash(
                &mut tx,
                organization_id,
                identity_user_id,
                method,
                path,
                key.as_deref(),
                request_hash,
                service.idempotency_ttl,
            )
            .await?
        }
        None => {
            begin_tenant_pg_idempotency(
                &mut tx,
                organization_id,
                identity_user_id,
                method,
                path,
                key.as_deref(),
                body,
                service.idempotency_ttl,
            )
            .await?
        }
    };
    let pending = match start {
        TenantIdempotencyStart::Execute(pending) => pending,
        TenantIdempotencyStart::Replayed(reply) => {
            tx.rollback().await?;
            return Ok(MutationStart::Replayed(reply_response(
                IdempotentOutcome::Replayed(reply),
            )));
        }
    };
    Ok(MutationStart::Execute { tx, pending })
}

pub(crate) struct TenantMutation {
    tx: TenantTx,
    pending: Option<PendingTenantIdempotency>,
}

impl TenantMutation {
    pub(crate) fn new(tx: TenantTx, pending: Option<PendingTenantIdempotency>) -> Self {
        Self { tx, pending }
    }

    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        self.tx.connection()
    }

    pub(crate) fn transaction(&mut self) -> &mut TenantTx {
        &mut self.tx
    }

    pub(crate) async fn finish(mut self, reply: HttpReply) -> Result<Response, AuthError> {
        finish_tenant_pg_idempotency(&mut self.tx, &self.pending, &reply).await?;
        self.tx.commit().await?;
        Ok(reply_response(IdempotentOutcome::Executed(reply)))
    }
}
