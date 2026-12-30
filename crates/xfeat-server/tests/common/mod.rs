#![allow(dead_code)]

pub(crate) mod auth;
pub(crate) mod http;
pub(crate) mod mock_s3;
pub(crate) mod nodes;
pub(crate) mod postgres;

use std::error::Error;

pub(crate) type TestError = Box<dyn Error + Send + Sync>;
pub(crate) type TestResult<T = ()> = Result<T, TestError>;

pub(crate) const SESSION_COOKIE: &str = "xfeat_bff_session";
pub(crate) const CSRF_COOKIE: &str = "xfeat_csrf";
pub(crate) const PUBLIC_ORIGIN: &str = "https://app.example";

pub(crate) fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

pub(crate) fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

pub(crate) fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}
