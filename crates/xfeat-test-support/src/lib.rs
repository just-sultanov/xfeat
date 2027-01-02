#![forbid(unsafe_code)]

//! Shared test support for XFeat integration fixtures.
//!
//! This crate is test-only and provides pinned container image references,
//! shared fallible result helpers and, in later modules, container fixtures
//! for PostgreSQL, XTDB, SeaweedFS and Kafka.

use std::error::Error;

pub mod git_fixture;
pub mod images;
pub mod kafka;
pub mod postgres;
pub mod seaweedfs;
pub mod stacks;
pub mod xtdb;

/// Shared fallible error type for test support helpers.
pub type TestError = Box<dyn Error + Send + Sync>;

/// Shared fallible result type for test support helpers.
pub type TestResult<T = ()> = Result<T, TestError>;

/// Builds a [`TestError`] from a static or owned message.
pub fn test_error(message: impl Into<String>) -> TestError {
    let message: String = message.into();
    Box::new(std::io::Error::other(message))
}
