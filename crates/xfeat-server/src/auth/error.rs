//! Authentication errors mapped to the unified API error envelope.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use serde_json::Value;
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
    details: Box<Value>,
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
            details: Box::new(Value::Object(serde_json::Map::new())),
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

    pub(crate) fn invalid_invitation_token() -> Self {
        Self::unauthenticated(
            "INVALID_INVITATION_TOKEN",
            "invalid or expired invitation token",
        )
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
            details: Box::new(Value::Object(serde_json::Map::new())),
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

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Box::new(details);
        self
    }

    pub fn details(&self) -> &Value {
        self.details.as_ref()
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
        .with_details(self.details.as_ref().clone())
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

const SQLSTATE_INSUFFICIENT_PRIVILEGE: &str = "42501";
const SQLSTATE_INVALID_PARAMETER_VALUE: &str = "22023";

fn sqlstate(error: &sqlx::Error) -> Option<Cow<'_, str>> {
    error
        .as_database_error()
        .and_then(|database_error| database_error.code())
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        match sqlstate(&error).as_deref() {
            Some(SQLSTATE_INSUFFICIENT_PRIVILEGE) => {
                Self::forbidden("AUTH_DENIED", "authentication operation was denied")
                    .with_reason(error.to_string())
            }
            Some(SQLSTATE_INVALID_PARAMETER_VALUE) => {
                Self::validation("invalid authentication input").with_reason(error.to_string())
            }
            _ => Self::unavailable(error.to_string()),
        }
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
    sqlstate(error).is_some_and(|code| code == SQLSTATE_INSUFFICIENT_PRIVILEGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::error::DatabaseError;
    use sqlx::error::ErrorKind;

    #[derive(Debug)]
    struct StubDatabaseError {
        code: Option<String>,
    }

    impl fmt::Display for StubDatabaseError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "stub database failure")
        }
    }

    impl Error for StubDatabaseError {}

    impl DatabaseError for StubDatabaseError {
        fn code(&self) -> Option<Cow<'_, str>> {
            self.code.as_deref().map(Cow::Borrowed)
        }

        fn message(&self) -> &str {
            "stub database failure"
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }

        fn as_error(&self) -> &(dyn Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn Error + Send + Sync + 'static> {
            self
        }
    }

    fn database_error(code: Option<&str>) -> sqlx::Error {
        sqlx::Error::Database(Box::new(StubDatabaseError {
            code: code.map(str::to_string),
        }))
    }

    #[test]
    fn insufficient_privilege_maps_to_forbidden() {
        let error = AuthError::from(database_error(Some("42501")));
        assert_eq!(error.status(), 403);
        assert_eq!(error.code(), "AUTH_DENIED");
        assert_eq!(error.message(), "authentication operation was denied");
        assert!(!error.retryable());
        assert!(
            error
                .reason()
                .is_some_and(|reason| reason.contains("stub database failure"))
        );
        assert!(is_sqlstate_denied(&database_error(Some("42501"))));
    }

    #[test]
    fn invalid_parameter_value_maps_to_validation() {
        let error = AuthError::from(database_error(Some("22023")));
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(error.message(), "invalid authentication input");
        assert!(!error.retryable());
        assert!(
            error
                .reason()
                .is_some_and(|reason| reason.contains("stub database failure"))
        );
    }

    #[test]
    fn unknown_or_missing_sqlstate_maps_to_unavailable() {
        for code in [Some("99999"), None] {
            let error = AuthError::from(database_error(code));
            assert_eq!(error.status(), 503);
            assert_eq!(error.code(), "UNAVAILABLE");
            assert_eq!(error.message(), "authentication service unavailable");
            assert!(error.retryable());
        }
    }

    #[test]
    fn only_insufficient_privilege_is_sqlstate_denied() {
        assert!(is_sqlstate_denied(&database_error(Some("42501"))));
        assert!(!is_sqlstate_denied(&database_error(Some("22023"))));
        assert!(!is_sqlstate_denied(&database_error(Some("99999"))));
        assert!(!is_sqlstate_denied(&database_error(None)));
        let non_database = sqlx::Error::PoolClosed;
        assert!(!is_sqlstate_denied(&non_database));
    }

    #[test]
    fn conflict_details_serialize_without_changing_default_envelope() {
        let default_error = AuthError::conflict("CONFLICT", "conflict");
        assert_eq!(default_error.details(), &serde_json::json!({}));
        let serialized = match serde_json::to_value(default_error.to_app_error()) {
            Ok(value) => value,
            Err(error) => panic!("default error must serialize: {error}"),
        };
        assert_eq!(serialized["error"]["details"], serde_json::json!({}));

        let detailed = AuthError::conflict("SECRET_REFERENCES_EXIST", "secret referenced")
            .with_details(serde_json::json!({
                "dependencies": [
                    {"store": "postgresql", "entity_type": "webhook", "entity_id": "id-1", "field": "signing_secret_id"}
                ]
            }));
        assert_eq!(detailed.status(), 409);
        assert_eq!(detailed.code(), "SECRET_REFERENCES_EXIST");
        let serialized = match serde_json::to_value(detailed.to_app_error()) {
            Ok(value) => value,
            Err(error) => panic!("detailed error must serialize: {error}"),
        };
        assert_eq!(serialized["error"]["code"], "SECRET_REFERENCES_EXIST");
        assert_eq!(
            serialized["error"]["details"]["dependencies"][0]["entity_type"],
            "webhook"
        );
        assert_eq!(serialized["error"]["retryable"], false);
        assert!(serialized["error"]["request_id"].is_null());
    }

    #[test]
    fn pg_error_reuses_database_mapping_and_non_database_is_unavailable() {
        let database = AuthError::from(PgError::Database(database_error(Some("42501"))));
        assert_eq!(database.status(), 403);
        assert_eq!(database.code(), "AUTH_DENIED");
        assert!(!database.retryable());
        assert!(
            database
                .reason()
                .is_some_and(|reason| reason.contains("stub database failure"))
        );

        let non_database = AuthError::from(PgError::InvalidTenantContext);
        assert_eq!(non_database.status(), 503);
        assert_eq!(non_database.code(), "UNAVAILABLE");
        assert!(non_database.retryable());
    }
}
