//! Request-path hooks for future budget reservation and audit integration.
//!
//! XF-26 provides only this minimal seam. `XF-40` (budget) and `XF-42`
//! (audit/outbound policy) implement the trait; the default is a no-op. Hook
//! metadata never includes request headers or secret values.

use crate::EgressError;

/// Non-secret metadata available to hooks before an upstream request is
/// dialed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMetadata {
    pub run_id: String,
    pub binding_id: String,
    pub secret_id: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub method: String,
    pub path: String,
}

/// Non-secret metadata available to hooks after a response has been safely
/// written back to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseMetadata {
    pub run_id: String,
    pub binding_id: String,
    pub secret_id: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub response_bytes: usize,
}

/// Request-path hook seam called around an upstream request.
///
/// `before_request` runs before DNS resolution and upstream dialing; returning
/// any error aborts the request without dialing. `after_response` runs once
/// after a complete response is written to the guest and has no return value.
pub trait EgressRequestHooks: Send + Sync {
    fn before_request(&self, metadata: &RequestMetadata) -> Result<(), EgressError> {
        let _ = metadata;
        Ok(())
    }

    fn after_response(&self, metadata: &ResponseMetadata) {
        let _ = metadata;
    }
}

/// Default hook implementation: allows every request and records nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEgressHooks;

impl EgressRequestHooks for NoopEgressHooks {}

#[cfg(test)]
mod tests {
    use super::{EgressRequestHooks, NoopEgressHooks, RequestMetadata, ResponseMetadata};

    fn request_metadata() -> RequestMetadata {
        RequestMetadata {
            run_id: "run-1".to_string(),
            binding_id: "binding-1".to_string(),
            secret_id: "secret-1".to_string(),
            upstream_host: "api.example.test".to_string(),
            upstream_port: 443,
            method: "POST".to_string(),
            path: "/v1/messages".to_string(),
        }
    }

    #[test]
    fn noop_hooks_allow_and_record_nothing() {
        let hooks = NoopEgressHooks;
        let metadata = request_metadata();
        assert!(hooks.before_request(&metadata).is_ok());
        let debug = format!("{metadata:?}");
        assert!(debug.contains("api.example.test"));
        assert!(!debug.contains("authorization"));
        hooks.after_response(&ResponseMetadata {
            run_id: metadata.run_id,
            binding_id: metadata.binding_id,
            secret_id: metadata.secret_id,
            upstream_host: metadata.upstream_host,
            upstream_port: metadata.upstream_port,
            method: metadata.method,
            path: metadata.path,
            status: 200,
            response_bytes: 16,
        });
    }
}
