//! Authentication errors mapped to the unified API error envelope.

use std::error::Error;
use std::fmt;

use xfeat_core::AppError;
use xfeat_pg::PgError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    status: u16,
    code: String,
    message: String,
    retryable: bool,
    retry_after_seconds: Option<u64>,
    reason: Option<String>,
}

impl AuthError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            retryable: false,
            retry_after_seconds: None,
            reason: None,
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(422, "VALIDATION_FAILED", message)
    }

    pub fn unauthenticated(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(401, code, message)
    }

    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(403, code, message)
    }

    pub fn invalid_credentials() -> Self {
        Self::unauthenticated("INVALID_CREDENTIALS", "invalid login or password")
    }

    pub fn invalid_token() -> Self {
        Self::unauthenticated("INVALID_TOKEN", "invalid or expired authentication token")
    }

    pub fn invalid_session() -> Self {
        Self::unauthenticated("UNAUTHENTICATED", "a valid BFF session is required")
    }

    pub fn csrf_origin() -> Self {
        Self::forbidden("CSRF_ORIGIN_REJECTED", "request origin is not allowed")
    }

    pub fn csrf_token() -> Self {
        Self::forbidden("CSRF_TOKEN_INVALID", "missing or invalid CSRF token")
    }

    pub fn rate_limited(retry_after_seconds: u64) -> Self {
        let mut error = Self::new(
            429,
            "RATE_LIMITED",
            "too many authentication attempts; retry later",
        );
        error.retryable = true;
        error.retry_after_seconds = Some(retry_after_seconds);
        error
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "NOT_FOUND", message)
    }

    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(409, code, message)
    }

    pub fn internal(reason: impl Into<String>) -> Self {
        Self {
            status: 500,
            code: "INTERNAL_ERROR".to_string(),
            message: "authentication service error".to_string(),
            retryable: false,
            retry_after_seconds: None,
            reason: Some(reason.into()),
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        let mut error = Self::new(503, "UNAVAILABLE", "authentication service unavailable");
        error.retryable = true;
        error.reason = Some(reason.into());
        error
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn retryable(&self) -> bool {
        self.retryable
    }

    pub fn retry_after_seconds(&self) -> Option<u64> {
        self.retry_after_seconds
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn to_app_error(&self) -> AppError {
        AppError::new(
            self.status,
            self.code.clone(),
            self.message.clone(),
            self.retryable,
        )
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            Some(reason) => write!(
                formatter,
                "{} (HTTP {}): {} [{reason}]",
                self.code, self.status, self.message
            ),
            None => write!(
                formatter,
                "{} (HTTP {}): {}",
                self.code, self.status, self.message
            ),
        }
    }
}

impl Error for AuthError {}

impl From<AuthError> for AppError {
    fn from(error: AuthError) -> Self {
        error.to_app_error()
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(code) = error
            .as_database_error()
            .and_then(|database_error| database_error.code())
        {
            if code == "42501" {
                return Self::forbidden("AUTH_DENIED", "authentication operation was denied")
                    .with_reason(error.to_string());
            }
            if code == "22023" {
                return Self::validation("invalid authentication input")
                    .with_reason(error.to_string());
            }
        }
        Self::unavailable(error.to_string())
    }
}

impl From<PgError> for AuthError {
    fn from(error: PgError) -> Self {
        match error {
            PgError::Database(database) => Self::from(database),
            other => Self::unavailable(other.to_string()),
        }
    }
}

impl From<reqwest::Error> for AuthError {
    fn from(error: reqwest::Error) -> Self {
        Self::unavailable(error.to_string())
    }
}

impl From<serde_json::Error> for AuthError {
    fn from(error: serde_json::Error) -> Self {
        Self::internal(error.to_string())
    }
}

pub fn is_sqlstate_denied(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .is_some_and(|code| code == "42501")
}
