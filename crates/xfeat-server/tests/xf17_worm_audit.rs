//! XF-17 integration test for `WormAuditExporter`: deterministic zstd JSONL
//! segments ordered by `(tx_id, _id)`, Ed25519-signed manifests with key
//! rotation, Object Lock upload into `xfeat-audit-worm`, signature/chain
//! verification and idempotency on exporter restart.
//!
//! Run with `mise run spike:xf17:test` against the pinned XTDB 2.2.1, PostgreSQL 19
//! and SeaweedFS 4.59 images.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use xfeat_server::{
    AUDIT_GENESIS_HASH, AuditError, AuditExportPass, AuditKeyRing, WormAuditExporter,
    audit_manifest_key, audit_segment_key, verify_exported_chain, verify_segment,
};
use xfeat_store::{S3Client, S3Config};
use xfeat_xtdb::{
    KafkaClusterSettings, XtdbClusterConfig, XtdbClusterConnection, XtdbTenantRouter,
    organization_database_name,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn required_env(name: &str) -> TestResult<String> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_u16(name: &str, default: u16) -> u16 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(default)
}

fn test_signing_key(seed: u8) -> SigningKey {
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = seed
            .wrapping_add(index as u8)
            .wrapping_mul(17)
            .wrapping_add(3);
    }
    SigningKey::from_bytes(&bytes)
}

async fn audit_object_snapshot(
    s3: &S3Client,
    prefix: &str,
) -> TestResult<BTreeMap<String, Vec<u8>>> {
    let listed = s3.list_objects(prefix).await?;
    let mut snapshot = BTreeMap::new();
    for key in listed.keys {
        let response = s3.get_object(&key).await?;
        snapshot.insert(key, response.body);
    }
    Ok(snapshot)
}

#[ignore = "requires XTDB/PostgreSQL/SeaweedFS XF-17 stack; run mise run spike:xf17:test"]
#[tokio::test]
async fn worm_audit_export_verify_rotation_and_restart_idempotency() -> TestResult {
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF17_OWNER_URL")?)
        .await?;
    xfeat_pg::MIGRATOR.run(&owner).await?;
    let projector_pg = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_env("XFEAT_XF17_PROJECTOR_URL")?)
        .await?;

    let organization_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO xtdb_clusters \
         (id, isolation_mode, log_backend, pgwire_dsn_secret_name, max_databases, is_active) \
         VALUES ('xf17-shared', 'shared_cluster', 'kafka', 'xf17-shared-dsn', 100, true) \
         ON CONFLICT (id) DO NOTHING",
    )
    .execute(&owner)
    .await?;
    sqlx::query(
        "INSERT INTO organizations \
         (id, slug, display_name, xtdb_isolation_mode, xtdb_cluster_id, \
          xtdb_database_name, provisioning_status) \
         VALUES ($1, $2, 'XF-17 Worm Audit', 'shared_cluster', 'xf17-shared', $3, 'active')",
    )
    .bind(organization_id)
    .bind(format!("xf17-audit-{organization_id}"))
    .bind(organization_database_name(organization_id))
    .execute(&owner)
    .await?;
    // Keep this pass focused on the organization created by this test even if
    // earlier integration test binaries left other organizations in the same
    // ephemeral PostgreSQL instance.
    sqlx::query("UPDATE organizations SET provisioning_status = 'provisioning' WHERE id <> $1")
        .bind(organization_id)
        .execute(&owner)
        .await?;

    let kafka_port = env_u16("XFEAT_XF17_XTDB_KAFKA_PORT", 35436);
    let router = XtdbTenantRouter::new(vec![XtdbClusterConfig::shared_kafka(
        "xf17-shared",
        XtdbClusterConnection::new("127.0.0.1", kafka_port, "xtdb"),
        KafkaClusterSettings {
            cluster_alias: "kafkaCluster".to_string(),
            remote_alias: "s3Remote".to_string(),
            bucket: "xfeat-xtdb".to_string(),
            endpoint: "http://seaweedfs:8333".to_string(),
            region: "us-east-1".to_string(),
            path_style_access_enabled: true,
            auto_create_topic: true,
            preflight_s3_endpoint: Some(env_or("XFEAT_XF17_S3_DATA_URL", "http://127.0.0.1:38333")),
            preflight_kafka_bootstrap_servers: Some(env_or(
                "XFEAT_XF17_KAFKA_BOOTSTRAP_SERVERS",
                "127.0.0.1:39092",
            )),
        },
        100,
    )])?;
    let router = Arc::new(router);
    let provisioned = router
        .provision_organization_database(
            organization_id,
            "xf17-shared",
            &[
                "CREATE TABLE audit_events (_id, organization_id, actor_type, actor_id, \
                action, resource_type, resource_id, decision, client_ip_hmac, metadata);"
                    .to_string(),
            ],
        )
        .await?;
    assert!(provisioned.initialized);
    let xtdb = router.client_for(organization_id).await?;

    let member_id = Uuid::parse_str("01900000-4100-7000-8000-000000000001")?;
    let resource_id = Uuid::parse_str("01900000-4200-7000-8000-000000000001")?;
    let event_one = Uuid::parse_str("01900000-4300-7000-8000-000000000001")?;
    let event_two = Uuid::parse_str("01900000-4300-7000-8000-000000000002")?;
    let event_three = Uuid::parse_str("01900000-4300-7000-8000-000000000003")?;
    let event_four = Uuid::parse_str("01900000-4300-7000-8000-000000000004")?;

    // Two events in one transaction, inserted in reverse `_id` order: the
    // exporter must order by `(tx_id, _id)`.
    let first_request_id = Uuid::now_v7();
    let first_batch_id = Uuid::now_v7();
    xtdb.batch_execute(&format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{first_request_id}', event_batch_id: '{first_batch_id}' }}); \
         INSERT INTO audit_events RECORDS {{ \
           _id: UUID '{event_two}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{member_id}', \
           action: 'task.update', resource_type: 'task', resource_id: UUID '{resource_id}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf17-audit', \
           metadata: '{{\"order\":2}}' \
         }}, {{ \
           _id: UUID '{event_one}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{member_id}', \
           action: 'task.create', resource_type: 'task', resource_id: UUID '{resource_id}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf17-audit', \
           metadata: '{{\"order\":1}}' \
         }}; \
         COMMIT;"
    ))
    .await?;
    let second_request_id = Uuid::now_v7();
    let second_batch_id = Uuid::now_v7();
    xtdb.batch_execute(&format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{second_request_id}', event_batch_id: '{second_batch_id}' }}); \
         INSERT INTO audit_events RECORDS {{ \
           _id: UUID '{event_three}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{member_id}', \
           action: 'task.complete', resource_type: 'task', resource_id: UUID '{resource_id}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf17-audit', \
           metadata: '{{\"order\":3}}' \
         }}; \
         COMMIT;"
    ))
    .await?;

    let worm = S3Client::new(S3Config {
        endpoint: env_or("XFEAT_XF17_S3_WORM_URL", "http://127.0.0.1:38334"),
        region: "us-east-1".to_string(),
        access_key_id: env_or("XFEAT_XF17_S3_ACCESS_KEY", "xfeat-dev-s3-access-key"),
        secret_access_key: env_or("XFEAT_XF17_S3_SECRET_KEY", "xfeat-dev-s3-secret-key"),
        bucket: "xfeat-audit-worm".to_string(),
    })?;
    let key_one = test_signing_key(11);
    let key_one_verifying = key_one.verifying_key();
    let key_two = test_signing_key(29);
    let ring_one = AuditKeyRing::new("xf17-audit-k1", key_one);
    let exporter_one = WormAuditExporter::new(
        worm.clone(),
        router.clone(),
        projector_pg.clone(),
        ring_one.clone(),
    )
    .with_retention_days(30)
    .with_max_events_per_segment(2);
    assert_eq!(exporter_one.max_events_per_segment(), 2);

    let first_pass = exporter_one.run_pass().await?;
    let report = first_pass
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("exporter pass did not report the test organization"))?;
    assert_eq!(report.events_written, 3);
    assert_eq!(report.segments_written.len(), 2);
    assert_eq!(report.last_seq, 3);
    let first_segment_key = audit_segment_key(organization_id, 1, 2);
    let second_segment_key = audit_segment_key(organization_id, 3, 3);
    assert_eq!(report.segments_written[0].segment_key, first_segment_key);
    assert_eq!(report.segments_written[1].segment_key, second_segment_key);
    assert_eq!(
        report.segments_written[0].manifest_key,
        audit_manifest_key(organization_id, 1, 2)
    );

    let prefix = format!("organizations/{organization_id}/audit/segments/");
    let snapshot_before_restart = audit_object_snapshot(&worm, &prefix).await?;
    assert_eq!(snapshot_before_restart.len(), 4);
    assert!(snapshot_before_restart.contains_key(&first_segment_key));
    assert!(snapshot_before_restart.contains_key(&format!("{first_segment_key}.sig.json")));
    assert!(snapshot_before_restart.contains_key(&second_segment_key));
    assert!(snapshot_before_restart.contains_key(&format!("{second_segment_key}.sig.json")));

    let retention = worm.get_object_retention(&first_segment_key, None).await?;
    assert_eq!(retention.mode, "COMPLIANCE");
    assert!(!retention.retain_until_date.is_empty());

    // Ordering and hash-chain check on the exported first segment.
    let segment_one_bytes = snapshot_before_restart
        .get(&first_segment_key)
        .ok_or_else(|| test_error("missing exported first segment"))?;
    let jsonl = zstd::stream::decode_all(segment_one_bytes.as_slice())?;
    let mut records = Vec::new();
    for line in jsonl.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: xfeat_server::AuditChainRecord = serde_json::from_slice(line)?;
        records.push(record);
    }
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].event.event_id, event_one.to_string());
    assert_eq!(records[1].event.event_id, event_two.to_string());
    assert_eq!(records[0].prev_hash, AUDIT_GENESIS_HASH);
    assert_eq!(records[1].prev_hash, records[0].event_hash);
    assert!(records[0].event.tx_id <= records[1].event.tx_id);
    assert_eq!(records[0].event.action, "task.create");
    assert_eq!(records[1].event.action, "task.update");

    let chain_one = verify_exported_chain(&worm, &ring_one, organization_id).await?;
    assert_eq!(chain_one.segment_count, 2);
    assert_eq!(chain_one.event_count, 3);
    assert_eq!(chain_one.last_seq, 3);
    assert_eq!(chain_one.segments[0].key_id, "xf17-audit-k1");
    assert_eq!(chain_one.segments[1].key_id, "xf17-audit-k1");

    // Restart: a fresh exporter instance with the same events is a no-op and
    // leaves the WORM objects byte-identical.
    let exporter_restarted = WormAuditExporter::new(
        worm.clone(),
        router.clone(),
        projector_pg.clone(),
        ring_one.clone(),
    )
    .with_retention_days(30)
    .with_max_events_per_segment(2);
    let restart_pass: AuditExportPass = exporter_restarted.run_pass().await?;
    assert_eq!(restart_pass.segments_written, 0);
    assert_eq!(restart_pass.events_written, 0);
    let report_after_restart = restart_pass
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("restarted exporter pass omitted the test organization"))?;
    assert_eq!(report_after_restart.events_written, 0);
    assert!(report_after_restart.segments_written.is_empty());
    let snapshot_after_restart = audit_object_snapshot(&worm, &prefix).await?;
    assert_eq!(snapshot_after_restart, snapshot_before_restart);

    // New event after key rotation: next segment is signed by the new active
    // key while the old key remains accepted for verification.
    let third_request_id = Uuid::now_v7();
    let third_batch_id = Uuid::now_v7();
    xtdb.batch_execute(&format!(
        "BEGIN READ WRITE WITH (METADATA = {{ xfeat_request_id: '{third_request_id}', event_batch_id: '{third_batch_id}' }}); \
         INSERT INTO audit_events RECORDS {{ \
           _id: UUID '{event_four}', organization_id: UUID '{organization_id}', \
           actor_type: 'organization_member', actor_id: UUID '{member_id}', \
           action: 'task.archive', resource_type: 'task', resource_id: UUID '{resource_id}', \
           decision: 'allow', client_ip_hmac: 'hmac-sha256:xf17-audit', \
           metadata: '{{\"order\":4}}' \
         }}; \
         COMMIT;"
    ))
    .await?;
    let ring_two = AuditKeyRing::new("xf17-audit-k2", key_two)
        .with_verification_key("xf17-audit-k1", key_one_verifying);
    let exporter_rotated = WormAuditExporter::new(
        worm.clone(),
        router.clone(),
        projector_pg.clone(),
        ring_two.clone(),
    )
    .with_retention_days(30)
    .with_max_events_per_segment(2);
    let rotated_pass = exporter_rotated.run_pass().await?;
    let rotated_report = rotated_pass
        .organizations
        .iter()
        .find(|report| report.organization_id == organization_id)
        .ok_or_else(|| test_error("rotated exporter pass omitted the test organization"))?;
    assert_eq!(rotated_report.events_written, 1);
    assert_eq!(rotated_report.segments_written.len(), 1);
    let third_segment_key = audit_segment_key(organization_id, 4, 4);
    assert_eq!(
        rotated_report.segments_written[0].segment_key,
        third_segment_key
    );
    assert_eq!(rotated_report.segments_written[0].key_id, "xf17-audit-k2");

    let chain_two = verify_exported_chain(&worm, &ring_two, organization_id).await?;
    assert_eq!(chain_two.segment_count, 3);
    assert_eq!(chain_two.event_count, 4);
    assert_eq!(chain_two.last_seq, 4);
    assert_eq!(chain_two.segments[0].key_id, "xf17-audit-k1");
    assert_eq!(chain_two.segments[1].key_id, "xf17-audit-k1");
    assert_eq!(chain_two.segments[2].key_id, "xf17-audit-k2");
    assert_eq!(
        chain_two.segments[2].prev_hash,
        chain_two.segments[1].last_event_hash
    );
    let final_snapshot = audit_object_snapshot(&worm, &prefix).await?;
    assert_eq!(final_snapshot.len(), 6);
    for (key, body) in &snapshot_before_restart {
        assert_eq!(
            final_snapshot.get(key),
            Some(body),
            "existing WORM object {key} changed after rotation"
        );
    }

    // Signature and chain verifier detect tampering and unknown/absent old keys.
    let segment_three = final_snapshot
        .get(&third_segment_key)
        .ok_or_else(|| test_error("missing rotated segment"))?;
    let manifest_three = final_snapshot
        .get(&format!("{third_segment_key}.sig.json"))
        .ok_or_else(|| test_error("missing rotated manifest"))?;
    let verified = verify_segment(segment_three, manifest_three, &ring_two)?;
    assert_eq!(verified.key_id, "xf17-audit-k2");
    let mut tampered_segment = segment_three.clone();
    if tampered_segment.is_empty() {
        return Err(test_error("empty exported segment"));
    }
    tampered_segment[0] ^= 0x01;
    assert!(matches!(
        verify_segment(&tampered_segment, manifest_three, &ring_two),
        Err(AuditError::Signature(_))
    ));
    let mut manifest_value: serde_json::Value = serde_json::from_slice(manifest_three)?;
    if let Some(object) = manifest_value.as_object_mut() {
        object.insert(
            "last_event_hash".to_string(),
            serde_json::Value::String("f".repeat(64)),
        );
    }
    let tampered_manifest = serde_json::to_vec(&manifest_value)?;
    assert!(verify_segment(segment_three, &tampered_manifest, &ring_two).is_err());

    let ring_new_only = AuditKeyRing::new("xf17-audit-k2", test_signing_key(29));
    let segment_one = snapshot_before_restart
        .get(&first_segment_key)
        .ok_or_else(|| test_error("missing first segment after restart"))?;
    let manifest_one = snapshot_before_restart
        .get(&format!("{first_segment_key}.sig.json"))
        .ok_or_else(|| test_error("missing first manifest after restart"))?;
    assert!(matches!(
        verify_segment(segment_one, manifest_one, &ring_new_only),
        Err(AuditError::Signature(_))
    ));

    eprintln!(
        "xf17 worm audit: segment_key={first_segment_key} segments={} events={} \
         first_key=k1 rotated_key=k2 chain_verified=true restart_idempotent=true \
         tamper_rejected=true",
        chain_two.segment_count, chain_two.event_count
    );
    Ok(())
}
