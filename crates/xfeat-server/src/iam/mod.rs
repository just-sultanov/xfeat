//! IAM REST API and request policy middleware (RBAC/ABAC, idempotency,
//! `X-Min-Tx-Id` read barrier).

pub mod http;

use std::sync::Arc;
use std::time::Duration;

use xfeat_pg::{PgPools, TenantSigner};

use crate::auth::AuthService;
use crate::idempotency::DEFAULT_IDEMPOTENCY_TTL;
use crate::stale_read::{DEFAULT_STALE_READ_TIMEOUT, WatermarkGate};

pub use http::{ApiServerHandle, api_router, iam_router, spawn_api_server};

#[derive(Clone)]
pub struct IamService {
    pub auth: AuthService,
    pub pools: Arc<PgPools>,
    pub signer: Arc<TenantSigner>,
    pub watermark_gate: Arc<WatermarkGate>,
    pub stale_read_timeout: Duration,
    pub idempotency_ttl: Duration,
}

impl IamService {
    pub fn new(auth: AuthService) -> Self {
        let pools = Arc::clone(auth.pools());
        let signer = Arc::clone(auth.signer());
        let watermark_gate = Arc::new(WatermarkGate::new(pools.app().clone(), Arc::clone(&signer)));
        Self {
            auth,
            pools,
            signer,
            watermark_gate,
            stale_read_timeout: DEFAULT_STALE_READ_TIMEOUT,
            idempotency_ttl: DEFAULT_IDEMPOTENCY_TTL,
        }
    }

    pub fn with_stale_read_timeout(mut self, timeout: Duration) -> Self {
        self.stale_read_timeout = timeout;
        self
    }

    pub fn with_idempotency_ttl(mut self, ttl: Duration) -> Self {
        self.idempotency_ttl = ttl;
        self
    }
}
