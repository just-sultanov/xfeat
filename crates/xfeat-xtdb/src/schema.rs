//! XTDB 2.2.1 organization database initialization DDL for the `XF-21` domain
//! entities. These statements are executed once after a successful fresh
//! `ATTACH DATABASE` during the organization provisioning saga.

pub fn organization_database_initialization_sql() -> Vec<String> {
    vec![
        "CREATE TABLE organization_controls (_id, organization_id, xtdb_storage_kms_key_reference, \
         worker_cache_kms_key_reference, cache_epoch);"
            .to_string(),
        "CREATE TABLE projects (_id, organization_id, owner_team_id, slug, display_name, \
         status, require_attested_sandbox, sandbox_policy, \
         created_by_organization_member_id);"
            .to_string(),
        "CREATE TABLE teams (_id, organization_id, parent_team_id, slug, display_name, \
         default_skill_bundles, approval_escalation_timeout_sec);"
            .to_string(),
        "CREATE TABLE agents (_id, organization_id, owner_team_id, project_id, name, \
         profile_version, gitops_source_url, agent_runtime_kind, model_id, sandbox_image, \
         node_selector, sandbox_policy, skill_references, skills_lock_sha256, \
         default_repositories, capabilities, delegation_policy, \
         allowed_caller_project_ids, system_prompt_sha256, is_active);"
            .to_string(),
        "CREATE TABLE tasks (_id, organization_id, project_id, parent_task_id, title, \
         description, status, priority, assigned_agent_id, node_selector, \
         retry_on_agent_error, created_by_organization_member_id, version);"
            .to_string(),
        "CREATE TABLE task_dependencies (_id, organization_id, project_id, task_id, \
         blocked_by_task_id);"
            .to_string(),
        "CREATE TABLE runs (_id, organization_id, project_id, task_id, agent_id, \
         triggered_by_organization_member_id, assigned_node_id, selected_sandbox_runtime, \
         effective_node_selector, execution_mode, replay_of_run_id, replay_mode, \
         source_erased, status, fencing_token, snapshot_system_time, snapshot_valid_time, \
         snapshot_tx_id, context_manifest_id, pty_recording_s3_key, pty_recording_sha256, \
         pty_recording_size_bytes, workspace_snapshot_s3_key, workspace_snapshot_sha256, \
         workspace_snapshot_size_bytes, exit_code, error_summary);"
            .to_string(),
        "CREATE TABLE run_transitions (_id, organization_id, run_id, transition_id, \
         from_status, to_status, resulting_fencing_token, response);"
            .to_string(),
        "CREATE TABLE context_manifests (_id, organization_id, run_id, assigned_node_id, \
         snapshot_system_time, snapshot_tx_id, snapshot_valid_time, task_version, \
         agent_profile_version, skill_bundles_pinned, skills_lock_sha256, \
         agent_config_snapshot_s3_key, agent_config_sha256, required_isolation_tier, \
         selected_sandbox_runtime, sandbox_attestation_status, \
         effective_sandbox_policy_s3_key, sandbox_policy_sha256, \
         workspace_repositories, sandbox_image_digest, memory_references, \
         secret_ids_bound, secret_names_bound, prompt_bundle_s3_key, \
         prompt_bundle_sha256, prompt_bundle_size_bytes);"
            .to_string(),
        "CREATE TABLE context_manifest_events (_id, organization_id, run_id, \
         context_manifest_id, event_kind, payload);"
            .to_string(),
        "CREATE TABLE approvals (_id, organization_id, project_id, target_project_id, \
         run_id, approval_kind, target_resource_type, target_resource_id, owner_team_id, \
         escalated_to_team_id, escalation_level, context_sha256, status, created_at, \
         escalated_at, decided_by_organization_member_id, expires_at);"
            .to_string(),
        "CREATE TABLE domain_events (_id, organization_id, entity_type, entity_id, \
         event_type, actor_type, actor_id, payload, event_batch_id);"
            .to_string(),
        "CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, action, \
         resource_type, resource_id, decision, client_ip_hmac, metadata);"
            .to_string(),
        "CREATE TABLE dag_versions (_id, organization_id, version);".to_string(),
        "CREATE TABLE idempotency_records (_id, organization_id, principal_id, method, path, \
         request_hash, result_entity_type, result_entity_id, response_status, \
         response_body, expires_at);"
            .to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::organization_database_initialization_sql;

    fn table_columns<'a>(statements: &'a [String], table: &str) -> Vec<&'a str> {
        let prefix = format!("CREATE TABLE {table} (");
        let statement = statements
            .iter()
            .find(|sql| sql.starts_with(&prefix))
            .unwrap_or_else(|| panic!("missing CREATE TABLE {table}"));
        statement[prefix.len()..]
            .trim_end_matches(");")
            .split(',')
            .map(str::trim)
            .collect()
    }

    #[test]
    fn initialization_sql_declares_reference_approvals_columns() {
        let statements = organization_database_initialization_sql();
        assert_eq!(
            table_columns(&statements, "approvals"),
            [
                "_id",
                "organization_id",
                "project_id",
                "target_project_id",
                "run_id",
                "approval_kind",
                "target_resource_type",
                "target_resource_id",
                "owner_team_id",
                "escalated_to_team_id",
                "escalation_level",
                "context_sha256",
                "status",
                "created_at",
                "escalated_at",
                "decided_by_organization_member_id",
                "expires_at",
            ]
        );
    }

    #[test]
    fn initialization_sql_declares_each_table_once() {
        let statements = organization_database_initialization_sql();
        let mut tables: Vec<&str> = statements
            .iter()
            .filter_map(|sql| {
                sql.strip_prefix("CREATE TABLE ")
                    .and_then(|rest| rest.split_once(" ("))
                    .map(|(table, _)| table)
            })
            .collect();
        let count = tables.len();
        tables.sort_unstable();
        tables.dedup();
        assert_eq!(tables.len(), count, "duplicate CREATE TABLE declaration");
    }
}
