#![forbid(unsafe_code)]

pub mod attach;
pub mod client;
pub mod pgwire_router;

pub use attach::{
    KafkaS3Config, LocalConfig, SecondaryDatabaseConfig, organization_database_name,
    organization_storage_prefix,
};
pub use client::{SqlValidator, XtdbClient, XtdbError};
pub use pgwire_router::{DatabaseAllowlist, PgwireRouter};
