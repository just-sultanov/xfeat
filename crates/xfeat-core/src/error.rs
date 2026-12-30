//! Unified API error type matching the revision-7 error envelope:
//! `{ "error": { "code", "message", "retryable", "request_id", "details" } }`.

use std::fmt;

use serde::{Serialize, Serializer};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq)]
struct AppErrorInner {
    http_status: u16,
    code: String,
    message: String,
    retryable: bool,
    request_id: Option<String>,
    details: Value,
}

/// Error returned by `xfeat-core` validation and by API boundaries.
///
/// The payload is boxed so `Result<T, AppError>` keeps a compact Err variant
/// across server and worker call sites. `details` may be empty but must never
/// contain secrets or personal data.
#[derive(Debug, Clone, PartialEq)]
pub struct AppError {
    inner: Box<AppErrorInner>,
}

impl AppError {
    pub fn new(
        http_status: u16,
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            inner: Box::new(AppErrorInner {
                http_status,
                code: code.into(),
                message: message.into(),
                retryable,
                request_id: None,
                details: json!({}),
            }),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(422, "VALIDATION_FAILED", message, false)
    }

    pub fn unprocessable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(422, code, message, false)
    }

    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(409, code, message, false)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "NOT_FOUND", message, false)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "FORBIDDEN", message, false)
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(401, "UNAUTHENTICATED", message, false)
    }

    pub fn gone(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(410, code, message, false)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "UNAVAILABLE", message, true)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "INTERNAL_ERROR", message, false)
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.inner.request_id = Some(request_id.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.inner.details = details;
        self
    }

    pub fn http_status(&self) -> u16 {
        self.inner.http_status
    }

    pub fn code(&self) -> &str {
        &self.inner.code
    }

    pub fn message(&self) -> &str {
        &self.inner.message
    }

    pub fn is_retryable(&self) -> bool {
        self.inner.retryable
    }

    pub fn request_id(&self) -> Option<&str> {
        self.inner.request_id.as_deref()
    }

    pub fn details(&self) -> &Value {
        &self.inner.details
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}, HTTP {}): {}",
            self.inner.code, self.inner.retryable, self.inner.http_status, self.inner.message
        )
    }
}

impl std::error::Error for AppError {}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    retryable: bool,
    request_id: Option<&'a str>,
    details: &'a Value,
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        ErrorEnvelope {
            error: ErrorBody {
                code: &self.inner.code,
                message: &self.inner.message,
                retryable: self.inner.retryable,
                request_id: self.inner.request_id.as_deref(),
                details: &self.inner.details,
            },
        }
        .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_unified_error_envelope() {
        let error = AppError::unprocessable("NODE_SELECTOR_EMPTY_INTERSECTION", "no runtime")
            .with_request_id("req-1")
            .with_details(json!({ "fields": ["allowed_sandbox_runtimes"] }));

        assert_eq!(error.http_status(), 422);
        assert_eq!(error.code(), "NODE_SELECTOR_EMPTY_INTERSECTION");
        assert!(!error.is_retryable());

        let serialized = serde_json::to_value(&error);
        let Ok(value) = serialized else {
            panic!("error envelope should serialize");
        };
        let Some(body) = value["error"].as_object() else {
            panic!("error envelope should contain an object");
        };
        assert_eq!(body.len(), 5);
        assert!(body.contains_key("code"));
        assert!(body.contains_key("message"));
        assert!(body.contains_key("retryable"));
        assert!(body.contains_key("request_id"));
        assert!(body.contains_key("details"));
        assert_eq!(value["error"]["code"], "NODE_SELECTOR_EMPTY_INTERSECTION");
        assert_eq!(value["error"]["message"], "no runtime");
        assert_eq!(value["error"]["retryable"], false);
        assert_eq!(value["error"]["request_id"], "req-1");
        assert_eq!(
            value["error"]["details"]["fields"][0],
            "allowed_sandbox_runtimes"
        );
    }

    #[test]
    fn serializes_exact_envelope_bytes_in_documented_key_order() {
        let error = AppError::validation("bad input");
        let serialized = serde_json::to_string(&error);
        let Ok(serialized) = serialized else {
            panic!("error envelope should serialize");
        };
        assert_eq!(
            serialized,
            r#"{"error":{"code":"VALIDATION_FAILED","message":"bad input","retryable":false,"request_id":null,"details":{}}}"#
        );
    }

    #[test]
    fn default_details_are_an_empty_object() {
        let error = AppError::validation("bad input");
        assert_eq!(error.details(), &json!({}));
        assert_eq!(AppError::unavailable("try later").http_status(), 503);
        assert!(AppError::unavailable("try later").is_retryable());
    }
}
