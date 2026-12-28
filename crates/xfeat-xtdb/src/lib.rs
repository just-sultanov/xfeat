#![forbid(unsafe_code)]

pub mod attach;
pub mod client;
pub mod pgwire_router;
pub mod repository;
pub mod router;

pub use attach::{
    KafkaS3Config, LocalConfig, SecondaryDatabaseConfig, organization_database_name,
    organization_kafka_replica_topic, organization_kafka_topic, organization_local_log_path,
    organization_local_storage_path, organization_storage_prefix,
};
pub use client::{
    SqlValidator, XtdbClient, XtdbError, is_assert_failed, xtdb_error_code, xtdb_error_message,
};
pub use pgwire_router::{DatabaseAllowlist, PgwireRouter};
pub use repository::{
    AuditEventInput, DomainEventInput, DomainMutationOutcome, DomainMutationRequest,
    IdempotencyRequest, RunTransitionOutcome, RunTransitionRequest, TaskDependencyOutcome,
    TaskDependencyRequest, add_task_dependency, execute_domain_mutation, idempotency_record_id,
    lookup_idempotency_record, record_run_transition,
};
pub use router::{
    AttachOutcome, IsolationMode, KafkaClusterSettings, LocalClusterSettings, LogBackend,
    OrganizationPlacement, ProvisionOutcome, RollbackOutcome, XtdbClusterConfig,
    XtdbClusterConnection, XtdbClusterRow, XtdbTenantRouter,
};
