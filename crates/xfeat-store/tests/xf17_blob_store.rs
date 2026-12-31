//! XF-17 integration test for `S3BlobStore`: tenant-prefixed SeaweedFS upload
//! and two-phase `s3_blob_references` `pending -> pinned`.
//!
//! Run with `mise run test:integration -- -p xfeat-store` against the pinned
//! SeaweedFS 4.59 and PostgreSQL 19 images.

use std::error::Error;
use std::sync::Arc;

use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::TenantSigner;
use xfeat_store::{
    BlobStoreContext, BlobStoreError, S3BlobStore, S3Client, S3Config, S3Error,
    organization_blob_prefix,
};
use xfeat_test_support::seaweedfs::{BLOBS_BUCKET, SeaweedFsRole};
use xfeat_test_support::stacks::{PostgresXtdbKafkaS3Stack, SharedStack};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;

const KEY_ID: &str = "xf17-store-k1";
const KEY: [u8; 32] = [0x55; 32];

static STACK: SharedStack<PostgresXtdbKafkaS3Stack> = SharedStack::new();

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::new();
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

#[tokio::test]
async fn two_phase_blob_references_are_tenant_isolated() -> TestResult {
    let stack = STACK
        .get_or_try_init(PostgresXtdbKafkaS3Stack::start)
        .await?;
    let database = stack.create_isolated_database().await?;
    let configuration = database.config();
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&configuration.owner_url)
        .await?;
    xfeat_pg::MIGRATOR.run(&owner).await?;
    let app = PgPoolOptions::new()
        .max_connections(4)
        .connect(&configuration.application_url)
        .await?;

    let organization_uuid = Uuid::now_v7();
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
         VALUES ($1, $2, 'XF-17 Blob Store', 'shared_cluster', 'xf17-shared', $3, 'active')",
    )
    .bind(organization_uuid)
    .bind(format!("xf17-blob-{organization_uuid}"))
    .bind(format!(
        "organization_{}",
        organization_uuid.to_string().replace('-', "_")
    ))
    .execute(&owner)
    .await?;

    sqlx::query("UPDATE tenant_context_keyring SET is_active = false WHERE key_id <> $1")
        .bind(KEY_ID)
        .execute(&owner)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_context_keyring (key_id, key_material, is_active) \
         VALUES ($1, $2, true) \
         ON CONFLICT (key_id) DO UPDATE SET key_material = EXCLUDED.key_material, is_active = true",
    )
    .bind(KEY_ID)
    .bind(KEY.as_slice())
    .execute(&owner)
    .await?;

    let organization_id = OrganizationId::from_uuid(organization_uuid)?;
    let user_id = UserId::from_uuid(Uuid::now_v7())?;
    let context = BlobStoreContext::interactive_user(organization_id, user_id);
    let signer = Arc::new(TenantSigner::new(KEY_ID, KEY));
    let data_perimeter = stack.seaweedfs().perimeter(SeaweedFsRole::Data);
    let s3 = S3Client::new(S3Config {
        endpoint: data_perimeter.s3_endpoint.clone(),
        region: data_perimeter.region.clone(),
        access_key_id: data_perimeter.credentials.access_key_id.clone(),
        secret_access_key: data_perimeter.credentials.secret_access_key.clone(),
        bucket: BLOBS_BUCKET.to_string(),
    })?;
    let store = S3BlobStore::new(s3, app.clone(), signer.clone());

    let run_id = Uuid::now_v7();
    let payload = b"xf17 pty recording bytes \x00\x01\x02";
    let stored = store
        .put_pending(
            context,
            "run",
            run_id,
            &format!("runs/{run_id}/pty.cast.zst"),
            payload,
        )
        .await?;
    let expected_prefix = organization_blob_prefix(organization_uuid);
    assert_eq!(
        stored.s3_key,
        format!("{expected_prefix}runs/{run_id}/pty.cast.zst")
    );
    assert_eq!(stored.state, "pending");
    assert_eq!(stored.size_bytes as usize, payload.len());
    assert_eq!(stored.sha256_hex, sha256_hex(payload));
    let pending_window = stored.pending_expires_at - Utc::now();
    assert!(
        pending_window > Duration::hours(23) && pending_window < Duration::hours(25),
        "pending TTL should be about 24h, got {pending_window}"
    );

    let uploaded = store.get_object(organization_id, &stored.s3_key).await?;
    assert_eq!(uploaded, payload);

    let pending_reference = store
        .get_reference(context, "run", run_id, &stored.s3_key)
        .await?
        .ok_or_else(|| test_error("pending s3_blob_references row missing"))?;
    assert_eq!(pending_reference.state, "pending");
    assert!(pending_reference.pending_expires_at.is_some());
    assert!(pending_reference.pinned_until.is_none());

    let pinned_until =
        chrono::DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")?.with_timezone(&Utc);
    let pinned = store
        .pin_reference(context, "run", run_id, &stored.s3_key, pinned_until)
        .await?;
    assert_eq!(pinned.state, "pinned");
    assert_eq!(pinned.pinned_until, pinned_until);

    let pinned_reference = store
        .get_reference(context, "run", run_id, &stored.s3_key)
        .await?
        .ok_or_else(|| test_error("pinned s3_blob_references row missing"))?;
    assert_eq!(pinned_reference.state, "pinned");
    assert!(pinned_reference.pending_expires_at.is_none());
    assert_eq!(pinned_reference.pinned_until, Some(pinned_until));

    // Repeated pinning is idempotent and never shortens the existing pin.
    let earlier = chrono::DateTime::parse_from_rfc3339("2029-01-01T00:00:00Z")?.with_timezone(&Utc);
    let repeated = store
        .pin_reference(context, "run", run_id, &stored.s3_key, earlier)
        .await?;
    assert_eq!(repeated.state, "pinned");
    assert_eq!(repeated.pinned_until, pinned_until);

    // Cross-tenant keys are rejected before any SQL/S3 operation.
    let foreign_key = format!("organizations/{}/secret.bin", Uuid::now_v7());
    let cross_pin = store
        .pin_reference(context, "run", run_id, &foreign_key, pinned_until)
        .await;
    assert!(matches!(cross_pin, Err(BlobStoreError::InvalidKey(_))));
    let cross_get = store.get_object(organization_id, &foreign_key).await;
    assert!(matches!(cross_get, Err(BlobStoreError::InvalidKey(_))));
    let traversal = store
        .put_pending(
            context,
            "run",
            run_id,
            &format!("../{}/escape.bin", Uuid::now_v7()),
            b"must not upload",
        )
        .await;
    assert!(matches!(traversal, Err(BlobStoreError::InvalidKey(_))));

    // A failed S3 upload must surface immediately and must not create a
    // `pending` reference for an object that does not exist.
    let fake_s3 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fake_s3_port = fake_s3.local_addr()?.port();
    let fake_s3_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = fake_s3.accept().await {
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.flush().await;
        }
    });
    let failing_s3 = S3Client::new(S3Config {
        endpoint: format!("http://127.0.0.1:{fake_s3_port}"),
        region: data_perimeter.region.clone(),
        access_key_id: data_perimeter.credentials.access_key_id.clone(),
        secret_access_key: data_perimeter.credentials.secret_access_key.clone(),
        bucket: BLOBS_BUCKET.to_string(),
    })?;
    let failing_store = S3BlobStore::new(failing_s3, app.clone(), signer.clone());
    let failed_upload_run_id = Uuid::now_v7();
    let failed_upload_key = format!("{expected_prefix}runs/{failed_upload_run_id}/pty.cast.zst");
    let failed_upload = failing_store
        .put_pending(
            context,
            "run",
            failed_upload_run_id,
            &format!("runs/{failed_upload_run_id}/pty.cast.zst"),
            b"must not persist",
        )
        .await;
    match failed_upload {
        Err(BlobStoreError::S3(S3Error::Http { status, .. })) => {
            assert_eq!(status, 500, "expected the fake server's HTTP 500 status");
        }
        other => {
            return Err(test_error(format!(
                "expected S3 HTTP error for a failed upload, got {other:?}"
            )));
        }
    }
    fake_s3_server.await?;
    assert!(
        store
            .get_reference(context, "run", failed_upload_run_id, &failed_upload_key)
            .await?
            .is_none(),
        "failed upload must not create a pending reference"
    );

    eprintln!(
        "xf17 blob store: prefix={expected_prefix} pending_expires_hours=24 \
         state_pending=true state_pinned=true pinned_until_kept=true cross_tenant_rejected=true \
         sha256={}",
        stored.sha256_hex
    );
    Ok(())
}
