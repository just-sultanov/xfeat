#![forbid(unsafe_code)]

pub mod attach;
pub mod client;
pub mod pgwire_router;
pub mod repository;
pub mod router;
pub mod schema;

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
    IdempotencyRequest, IdempotentTaskDependencyOutcome, IdempotentTaskDependencyRemovalOutcome,
    MAX_DAG_CAS_ATTEMPTS, RunTransitionOutcome, RunTransitionRequest, TaskDependencyOutcome,
    TaskDependencyRemovalOutcome, TaskDependencyRemovalRequest, TaskDependencyRequest,
    add_task_dependency, add_task_dependency_idempotent, dag_cas_backoff, execute_domain_mutation,
    execute_domain_operation, format_xtdb_timestamp, idempotency_record_id,
    lookup_idempotency_record, optional_uuid_literal, record_run_transition,
    remove_task_dependency, remove_task_dependency_idempotent, sql_literal, uuid_literal,
};
pub use router::{
    AttachOutcome, IsolationMode, KafkaClusterSettings, LocalClusterSettings, LogBackend,
    OrganizationPlacement, ProvisionOutcome, RollbackOutcome, XtdbClusterConfig,
    XtdbClusterConnection, XtdbClusterRow, XtdbTenantRouter,
};
pub use schema::organization_database_initialization_sql;
