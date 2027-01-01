//! IAM REST API and request policy middleware (RBAC/ABAC, idempotency,
//! `X-Min-Tx-Id` read barrier).

pub mod http;

use std::sync::Arc;
use std::time::Duration;

use xfeat_core::egress::PlatformEgressPolicy;
use xfeat_pg::{PgPools, TenantSigner};
use xfeat_secrets::SecretBackend;
use xfeat_xtdb::XtdbTenantRouter;

use crate::auth::AuthService;
use crate::idempotency::DEFAULT_IDEMPOTENCY_TTL;
use crate::stale_read::{DEFAULT_STALE_READ_TIMEOUT, WatermarkGate};

pub use http::{ApiServerHandle, api_router, iam_router, spawn_api_server};

/// Instance-level policy for `POST /v1/organizations` bootstrap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapPolicy {
    pub allow_self_serve_organization_creation: bool,
    pub bootstrap_admin_emails: Vec<String>,
}

impl BootstrapPolicy {
    pub fn from_env() -> Self {
        let allow_self_serve_organization_creation =
            std::env::var("XFEAT_ALLOW_SELF_SERVE_ORGANIZATION_CREATION")
                .ok()
                .is_some_and(|value| {
                    let value = value.trim();
                    value.eq_ignore_ascii_case("true") || value == "1"
                });
        let bootstrap_admin_emails = std::env::var("XFEAT_BOOTSTRAP_ADMIN_EMAILS")
            .ok()
            .map(|list| {
                list.split(',')
                    .map(str::trim)
                    .filter(|email| !email.is_empty())
                    .map(str::to_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            allow_self_serve_organization_creation,
            bootstrap_admin_emails,
        }
    }

    pub fn allows(&self, email: Option<&str>) -> bool {
        if self.allow_self_serve_organization_creation {
            return true;
        }
        match email {
            Some(email) => {
                let email = email.trim().to_lowercase();
                !email.is_empty() && self.bootstrap_admin_emails.contains(&email)
            }
            None => false,
        }
    }
}

#[derive(Clone)]
pub struct IamService {
    pub auth: AuthService,
    pub pools: Arc<PgPools>,
    pub signer: Arc<TenantSigner>,
    pub watermark_gate: Arc<WatermarkGate>,
    pub stale_read_timeout: Duration,
    pub idempotency_ttl: Duration,
    pub xtdb: Option<Arc<XtdbTenantRouter>>,
    pub bootstrap: BootstrapPolicy,
    pub audit_ip_hmac_key: [u8; 32],
    pub secret_backend: Option<Arc<dyn SecretBackend>>,
    pub platform_egress_policy: PlatformEgressPolicy,
}

impl IamService {
    pub fn new(auth: AuthService) -> Self {
        let pools = Arc::clone(auth.pools());
        let signer = Arc::clone(auth.signer());
        let watermark_gate = Arc::new(WatermarkGate::new(pools.app().clone(), Arc::clone(&signer)));
        let audit_ip_hmac_key = std::env::var("XFEAT_AUDIT_IP_HMAC_KEY")
            .ok()
            .and_then(|value| {
                let trimmed = value.trim();
                if trimmed.len() != 64 {
                    return None;
                }
                let mut key = [0_u8; 32];
                for (index, byte) in key.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&trimmed[index * 2..index * 2 + 2], 16).ok()?;
                }
                Some(key)
            })
            .unwrap_or([0x3C; 32]);
        Self {
            auth,
            pools,
            signer,
            watermark_gate,
            stale_read_timeout: DEFAULT_STALE_READ_TIMEOUT,
            idempotency_ttl: DEFAULT_IDEMPOTENCY_TTL,
            xtdb: None,
            bootstrap: BootstrapPolicy::from_env(),
            audit_ip_hmac_key,
            secret_backend: None,
            platform_egress_policy: PlatformEgressPolicy::mandatory_only(),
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

    pub fn with_xtdb(mut self, xtdb: Arc<XtdbTenantRouter>) -> Self {
        self.xtdb = Some(xtdb);
        self
    }

    pub fn with_bootstrap_policy(mut self, bootstrap: BootstrapPolicy) -> Self {
        self.bootstrap = bootstrap;
        self
    }

    pub fn with_audit_ip_hmac_key(mut self, key: [u8; 32]) -> Self {
        self.audit_ip_hmac_key = key;
        self
    }

    pub fn with_secret_backend(mut self, backend: Arc<dyn SecretBackend>) -> Self {
        self.secret_backend = Some(backend);
        self
    }

    pub fn with_platform_egress_policy(mut self, policy: PlatformEgressPolicy) -> Self {
        self.platform_egress_policy = policy;
        self
    }
}
