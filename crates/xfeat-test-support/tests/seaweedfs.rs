use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Output};

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};
use xfeat_test_support::seaweedfs::{
    AUDIT_WORM_BUCKET, BLOBS_BUCKET, DATA_NETWORK_ALIAS, FILER_PORT, S3_REGION,
    SeaweedFsCredentials, SeaweedFsFixture, SeaweedFsPerimeter, SeaweedFsRole, WORM_NETWORK_ALIAS,
    XTDB_BUCKET,
};
use xfeat_test_support::{TestResult, test_error};

type HmacSha256 = Hmac<Sha256>;

const DATA_OBJECT_KEY: &str = "seaweedfs/data-object.bin";
const WORM_OBJECT_KEY: &str = "audit/worm-object.jsonl";
const DATA_PAYLOAD: &[u8] = b"seaweedfs data perimeter payload";
const WORM_PAYLOAD: &[u8] = b"seaweedfs worm perimeter payload";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seaweedfs_fixture_provides_isolated_perimeters_and_cleans_up() -> TestResult<()> {
    assert_eq!(BLOBS_BUCKET, "xfeat-blobs");
    assert_eq!(XTDB_BUCKET, "xfeat-xtdb");
    assert_eq!(AUDIT_WORM_BUCKET, "xfeat-audit-worm");
    assert_eq!(DATA_NETWORK_ALIAS, "seaweedfs");
    assert_eq!(WORM_NETWORK_ALIAS, "s3worm");
    assert_eq!(S3_REGION, "us-east-1");

    let http = reqwest::Client::builder().no_proxy().build()?;

    // Owned network: full fixture contract, signed S3 operations and cleanup.
    let fixture = SeaweedFsFixture::start().await?;
    let validated = validate_fixture(&fixture)?;
    let network_token = validated
        .network_name
        .strip_prefix("xfeat-seaweedfs-net-")
        .ok_or_else(|| test_error("owned fixture network must use the fixture prefix"))?;
    assert_eq!(
        network_token, validated.instance_token,
        "owned fixture network must embed the instance token"
    );

    assert_unauthenticated_forbidden(&http, &validated.data_perimeter).await?;
    assert_unauthenticated_forbidden(&http, &validated.worm_perimeter).await?;
    verify_data_perimeter_operations(&http, &validated.data_perimeter).await?;
    verify_worm_perimeter_operations(&http, &validated.worm_perimeter).await?;
    verify_negative_credentials(&http, &validated).await?;
    verify_weed_shell(&fixture, &validated).await?;

    let owned_network = validated.network_name.clone();
    let data_id = validated.data_id.clone();
    let worm_id = validated.worm_id.clone();
    let data_name = validated.data_name.clone();
    let worm_name = validated.worm_name.clone();
    let instance_token = validated.instance_token.clone();
    let volume_names = validated.volume_names.clone();
    drop(fixture);
    verify_fixture_cleanup(
        &data_id,
        &worm_id,
        &data_name,
        &worm_name,
        &instance_token,
        &volume_names,
    )?;
    verify_network_absent(&owned_network)?;

    // Caller-owned external network: preserved on drop, caller removes it.
    let external_network_name = format!("xfeat-seaweedfs-external-{network_token}");
    let mut caller_network = CallerNetwork::create(external_network_name.clone())?;
    let external_fixture = SeaweedFsFixture::start_on_network(caller_network.name()?).await?;
    let external_validated = validate_fixture(&external_fixture)?;
    assert_eq!(
        external_validated.network_name, external_network_name,
        "fixture must report the caller-provided network name"
    );
    assert!(
        external_validated.instance_token != validated.instance_token,
        "external fixture must use a distinct instance token"
    );
    assert_unauthenticated_forbidden(&http, &external_validated.data_perimeter).await?;
    assert_unauthenticated_forbidden(&http, &external_validated.worm_perimeter).await?;
    let external_list = signed_request(
        &http,
        Method::GET,
        &external_validated.data_perimeter,
        "/",
        &[],
        &[],
    )
    .await?;
    assert_eq!(
        external_list.status().as_u16(),
        200,
        "external network fixture signed data request must succeed"
    );
    let external_list_body = external_list.text().await?;
    assert!(
        external_list_body.contains(BLOBS_BUCKET) && external_list_body.contains(XTDB_BUCKET),
        "external network fixture must expose both data buckets"
    );

    let external_data_id = external_validated.data_id.clone();
    let external_worm_id = external_validated.worm_id.clone();
    let external_data_name = external_validated.data_name.clone();
    let external_worm_name = external_validated.worm_name.clone();
    let external_instance_token = external_validated.instance_token.clone();
    let external_volume_names = external_validated.volume_names.clone();
    drop(external_fixture);
    verify_fixture_cleanup(
        &external_data_id,
        &external_worm_id,
        &external_data_name,
        &external_worm_name,
        &external_instance_token,
        &external_volume_names,
    )?;
    assert_eq!(
        docker_network_attached_count(&external_network_name)?,
        0,
        "caller-owned network must remain attached to no containers"
    );
    caller_network.remove()?;
    verify_network_absent(&external_network_name)?;

    // Concurrent fixtures: unique instances, ports, networks and credentials.
    let (first, second) = tokio::try_join!(SeaweedFsFixture::start(), SeaweedFsFixture::start())?;
    let first_validated = validate_fixture(&first)?;
    let second_validated = validate_fixture(&second)?;
    assert_concurrent_instances(&first_validated, &second_validated)?;
    for perimeter in [
        &first_validated.data_perimeter,
        &first_validated.worm_perimeter,
        &second_validated.data_perimeter,
        &second_validated.worm_perimeter,
    ] {
        assert_unauthenticated_forbidden(&http, perimeter).await?;
    }
    for perimeter in [
        &first_validated.data_perimeter,
        &second_validated.data_perimeter,
    ] {
        let response = signed_request(&http, Method::GET, perimeter, "/", &[], &[]).await?;
        assert_eq!(
            response.status().as_u16(),
            200,
            "concurrent fixture signed data request must succeed"
        );
        let body = response.text().await?;
        assert!(
            body.contains(BLOBS_BUCKET) && body.contains(XTDB_BUCKET),
            "concurrent fixture must expose both data buckets"
        );
    }

    drop(first);
    drop(second);
    verify_validated_cleanup(&first_validated)?;
    verify_validated_cleanup(&second_validated)?;

    Ok(())
}

struct ValidatedFixture {
    data_id: String,
    worm_id: String,
    data_name: String,
    worm_name: String,
    instance_token: String,
    network_name: String,
    data_endpoint: ParsedEndpoint,
    data_filer_endpoint: SocketAddr,
    worm_endpoint: ParsedEndpoint,
    data_perimeter: SeaweedFsPerimeter,
    worm_perimeter: SeaweedFsPerimeter,
    volume_names: Vec<String>,
}

fn validate_fixture(fixture: &SeaweedFsFixture) -> TestResult<ValidatedFixture> {
    let data_id = fixture.container_id(SeaweedFsRole::Data).to_owned();
    let worm_id = fixture.container_id(SeaweedFsRole::Worm).to_owned();
    assert!(!data_id.is_empty(), "data container id must be available");
    assert!(!worm_id.is_empty(), "worm container id must be available");
    assert!(data_id != worm_id, "container ids must be distinct");

    let data_perimeter = fixture.perimeter(SeaweedFsRole::Data).clone();
    let worm_perimeter = fixture.perimeter(SeaweedFsRole::Worm).clone();
    assert_eq!(data_perimeter.region, S3_REGION);
    assert_eq!(worm_perimeter.region, S3_REGION);
    verify_perimeter_consistency(
        fixture.config().perimeter(SeaweedFsRole::Data),
        &data_perimeter,
    )?;
    verify_perimeter_consistency(
        fixture.config().perimeter(SeaweedFsRole::Worm),
        &worm_perimeter,
    )?;

    let data_endpoint = parse_s3_endpoint(&data_perimeter.s3_endpoint)?;
    let worm_endpoint = parse_s3_endpoint(&worm_perimeter.s3_endpoint)?;
    assert!(
        data_endpoint.host.is_loopback(),
        "data endpoint must use a loopback host"
    );
    assert!(
        worm_endpoint.host.is_loopback(),
        "worm endpoint must use a loopback host"
    );
    assert!(
        data_endpoint.port != 0 && worm_endpoint.port != 0,
        "endpoint ports must be dynamically assigned"
    );
    assert!(
        data_endpoint.port != worm_endpoint.port,
        "perimeter endpoints must use distinct host ports"
    );
    assert!(
        data_perimeter.s3_endpoint != worm_perimeter.s3_endpoint,
        "perimeter endpoints must be distinct"
    );
    let data_filer_endpoint = fixture.data_filer_endpoint();
    assert!(
        data_filer_endpoint.ip().is_loopback(),
        "data filer endpoint must use a loopback host"
    );
    assert_eq!(
        data_filer_endpoint.ip().to_string(),
        "127.0.0.1",
        "data filer endpoint must bind IPv4 loopback"
    );
    assert_ne!(
        data_filer_endpoint.port(),
        0,
        "data filer host port must be dynamically assigned"
    );
    assert_ne!(
        data_filer_endpoint.port(),
        data_endpoint.port,
        "data filer port must be distinct from the data S3 port"
    );
    assert_ne!(
        data_filer_endpoint.port(),
        worm_endpoint.port,
        "data filer port must be distinct from the worm S3 port"
    );

    let network_name = fixture.network_name().to_owned();
    let initial_inspection = inspect_container(&data_id)?;
    let instance_token = initial_inspection.instance_label;
    assert_lowercase_hex_tokens(
        &[
            data_perimeter.credentials.access_key_id.as_str(),
            data_perimeter.credentials.secret_access_key.as_str(),
            worm_perimeter.credentials.access_key_id.as_str(),
            worm_perimeter.credentials.secret_access_key.as_str(),
            instance_token.as_str(),
        ],
        "generated credential or instance token",
    );

    verify_debug_redaction(
        fixture,
        &data_perimeter,
        &worm_perimeter,
        &[
            data_perimeter.credentials.access_key_id.as_str(),
            data_perimeter.credentials.secret_access_key.as_str(),
            worm_perimeter.credentials.access_key_id.as_str(),
            worm_perimeter.credentials.secret_access_key.as_str(),
        ],
    );
    let fixture_debug = format!("{fixture:?}");
    assert!(
        fixture_debug.contains(&data_id),
        "fixture debug output must include the data container id"
    );
    assert!(
        fixture_debug.contains(&worm_id),
        "fixture debug output must include the worm container id"
    );

    let data_inspection = verify_role_container(
        &data_id,
        SeaweedFsRole::Data,
        &network_name,
        RolePortExpectation {
            s3_port: data_endpoint.port,
            filer_endpoint: Some(data_filer_endpoint),
        },
        &instance_token,
        &data_perimeter.credentials,
        &worm_perimeter.credentials,
    )?;
    let worm_inspection = verify_role_container(
        &worm_id,
        SeaweedFsRole::Worm,
        &network_name,
        RolePortExpectation {
            s3_port: worm_endpoint.port,
            filer_endpoint: None,
        },
        &instance_token,
        &worm_perimeter.credentials,
        &data_perimeter.credentials,
    )?;
    assert_eq!(
        docker_network_attached_count(&network_name)?,
        2,
        "both containers must attach to the shared network"
    );

    let data_name = data_inspection.name;
    let worm_name = worm_inspection.name;
    let mut volume_names = data_inspection.volume_names;
    volume_names.extend(worm_inspection.volume_names);

    Ok(ValidatedFixture {
        data_id,
        worm_id,
        data_name,
        worm_name,
        instance_token,
        network_name,
        data_endpoint,
        data_filer_endpoint,
        worm_endpoint,
        data_perimeter,
        worm_perimeter,
        volume_names,
    })
}

fn verify_perimeter_consistency(
    perimeter: &SeaweedFsPerimeter,
    reference: &SeaweedFsPerimeter,
) -> TestResult<()> {
    assert_eq!(
        perimeter.s3_endpoint, reference.s3_endpoint,
        "perimeter endpoint accessor must match config"
    );
    assert_eq!(
        perimeter.region, reference.region,
        "perimeter region accessor must match config"
    );
    assert!(
        perimeter.credentials.access_key_id == reference.credentials.access_key_id,
        "perimeter access key accessor must match config"
    );
    assert!(
        perimeter.credentials.secret_access_key == reference.credentials.secret_access_key,
        "perimeter secret access key accessor must match config"
    );
    Ok(())
}

fn verify_debug_redaction(
    fixture: &SeaweedFsFixture,
    data_perimeter: &SeaweedFsPerimeter,
    worm_perimeter: &SeaweedFsPerimeter,
    credentials_values: &[&str],
) {
    let outputs = [
        format!("{:?}", data_perimeter.credentials),
        format!("{}", data_perimeter.credentials),
        format!("{:?}", worm_perimeter.credentials),
        format!("{}", worm_perimeter.credentials),
        format!("{data_perimeter:?}"),
        format!("{data_perimeter}"),
        format!("{worm_perimeter:?}"),
        format!("{worm_perimeter}"),
        format!("{:?}", fixture.config()),
        format!("{}", fixture.config()),
        format!("{fixture:?}"),
        format!("{fixture}"),
    ];
    for output in &outputs {
        assert!(
            output.contains("<redacted>"),
            "redacted output must include the redaction marker"
        );
        for value in credentials_values {
            assert!(
                !output.contains(value),
                "redacted output must not contain generated credentials"
            );
        }
        for forbidden in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "ContainerAsync",
            "ContainerRequest",
        ] {
            assert!(
                !output.contains(forbidden),
                "redacted output must not contain container internals or environment names"
            );
        }
    }
}

struct RolePortExpectation {
    s3_port: u16,
    filer_endpoint: Option<SocketAddr>,
}

fn verify_role_container(
    container_id: &str,
    role: SeaweedFsRole,
    network_name: &str,
    ports: RolePortExpectation,
    instance_token: &str,
    expected_credentials: &SeaweedFsCredentials,
    other_credentials: &SeaweedFsCredentials,
) -> TestResult<ContainerInspection> {
    let inspection = inspect_container(container_id)?;
    assert_eq!(
        inspection.name,
        format!("xfeat-seaweedfs-{}-{instance_token}", role.label_value()),
        "container name must match role and instance token"
    );
    assert_eq!(
        inspection.service_label, "seaweedfs",
        "container service label must be exact"
    );
    assert_eq!(
        inspection.instance_label, instance_token,
        "container instance label must match the fixture token"
    );
    assert_eq!(
        inspection.role_label,
        role.label_value(),
        "container role label must match the role"
    );

    let expected_access = format!("AWS_ACCESS_KEY_ID={}", expected_credentials.access_key_id);
    let expected_secret = format!(
        "AWS_SECRET_ACCESS_KEY={}",
        expected_credentials.secret_access_key
    );
    let expected_region = format!("S3_REGION={S3_REGION}");
    assert!(
        inspection
            .environment
            .iter()
            .any(|entry| entry == &expected_access),
        "container must receive its generated access key id"
    );
    assert!(
        inspection
            .environment
            .iter()
            .any(|entry| entry == &expected_secret),
        "container must receive its generated secret access key"
    );
    assert!(
        inspection
            .environment
            .iter()
            .any(|entry| entry == &expected_region),
        "container must receive S3_REGION"
    );
    for entry in &inspection.environment {
        assert!(
            !entry.contains(&other_credentials.access_key_id),
            "container environment must not contain the other perimeter access key id"
        );
        assert!(
            !entry.contains(&other_credentials.secret_access_key),
            "container environment must not contain the other perimeter secret access key"
        );
    }

    assert_eq!(
        inspection.networks.len(),
        1,
        "container must attach only to the shared fixture network"
    );
    let Some((attached_network, aliases)) = inspection.networks.first() else {
        return Err(test_error("container network must be present"));
    };
    assert_eq!(
        attached_network, network_name,
        "container must attach to the shared fixture network"
    );
    assert!(
        aliases.iter().any(|alias| alias == role.network_alias()),
        "container must expose its role network alias"
    );
    let other_alias = match role {
        SeaweedFsRole::Data => WORM_NETWORK_ALIAS,
        SeaweedFsRole::Worm => DATA_NETWORK_ALIAS,
    };
    assert!(
        !aliases.iter().any(|alias| alias == other_alias),
        "container must not expose the other role alias"
    );

    assert!(
        inspection
            .exposed_ports
            .iter()
            .any(|port| port == "8333/tcp"),
        "the S3 container port must be exposed"
    );
    if role == SeaweedFsRole::Data {
        assert!(
            inspection
                .exposed_ports
                .iter()
                .any(|port| port == &format!("{FILER_PORT}/tcp")),
            "the data filer port must be exposed for the data perimeter"
        );
    }
    let mut published_bindings = Vec::new();
    for (port_key, bindings) in &inspection.port_bindings {
        for (host_ip, host_port) in bindings {
            published_bindings.push((port_key.as_str(), host_ip.as_str(), host_port.as_str()));
        }
    }
    let mut expected_ports = vec![(8333_u16, ports.s3_port)];
    if let Some(filer_endpoint) = ports.filer_endpoint {
        expected_ports.push((FILER_PORT, filer_endpoint.port()));
    }
    assert_eq!(
        published_bindings.len(),
        expected_ports.len(),
        "only the expected role ports may be published with one binding each"
    );
    if let Some(filer_endpoint) = ports.filer_endpoint {
        assert_eq!(
            filer_endpoint.ip().to_string(),
            "127.0.0.1",
            "data filer accessor must use IPv4 loopback"
        );
    }
    for (container_port, expected_host_port) in expected_ports {
        let port_key = format!("{container_port}/tcp");
        let mut matching = Vec::new();
        for &(published_port, host_ip, host_port) in &published_bindings {
            if published_port == port_key.as_str() {
                matching.push((host_ip, host_port));
            }
        }
        assert_eq!(
            matching.len(),
            1,
            "published port {port_key} must have exactly one binding"
        );
        let Some((host_ip, host_port)) = matching.first().copied() else {
            return Err(test_error(format!(
                "published port {port_key} binding must be present"
            )));
        };
        assert_eq!(
            host_ip, "127.0.0.1",
            "published port {port_key} must bind to loopback"
        );
        let mapped_port = host_port
            .parse::<u16>()
            .map_err(|error| test_error(format!("published port is invalid: {error}")))?;
        assert_eq!(
            mapped_port, expected_host_port,
            "published port {port_key} must match the typed endpoint port"
        );
    }

    assert!(
        inspection.data_volume_present,
        "container must mount an anonymous /data volume"
    );
    assert!(
        !inspection.volume_names.is_empty(),
        "container must report its anonymous volume name"
    );
    Ok(inspection)
}

async fn assert_unauthenticated_forbidden(
    http: &reqwest::Client,
    perimeter: &SeaweedFsPerimeter,
) -> TestResult<()> {
    let response = http
        .get(format!("{}/", perimeter.s3_endpoint))
        .send()
        .await?;
    assert_eq!(
        response.status().as_u16(),
        403,
        "unauthenticated GET / must return HTTP 403"
    );
    Ok(())
}

async fn verify_data_perimeter_operations(
    http: &reqwest::Client,
    perimeter: &SeaweedFsPerimeter,
) -> TestResult<()> {
    let list_response = signed_request(http, Method::GET, perimeter, "/", &[], &[]).await?;
    assert_eq!(
        list_response.status().as_u16(),
        200,
        "signed data list buckets must succeed"
    );
    let list_body = list_response.text().await?;
    assert!(
        list_body.contains(BLOBS_BUCKET),
        "data bucket list must include xfeat-blobs"
    );
    assert!(
        list_body.contains(XTDB_BUCKET),
        "data bucket list must include xfeat-xtdb"
    );
    assert!(
        !list_body.contains(AUDIT_WORM_BUCKET),
        "data perimeter must not include the WORM bucket"
    );

    let object_path = format!("/{BLOBS_BUCKET}/{DATA_OBJECT_KEY}");
    let put_response = signed_request(
        http,
        Method::PUT,
        perimeter,
        &object_path,
        &[],
        DATA_PAYLOAD,
    )
    .await?;
    assert_eq!(
        put_response.status().as_u16(),
        200,
        "signed data PUT must succeed"
    );
    let get_response = signed_request(http, Method::GET, perimeter, &object_path, &[], &[]).await?;
    assert_eq!(
        get_response.status().as_u16(),
        200,
        "signed data GET must succeed"
    );
    let body = get_response.bytes().await?;
    assert!(
        body.as_ref() == DATA_PAYLOAD,
        "stored data object bytes must match the uploaded payload"
    );
    Ok(())
}

async fn verify_worm_perimeter_operations(
    http: &reqwest::Client,
    perimeter: &SeaweedFsPerimeter,
) -> TestResult<()> {
    let list_response = signed_request(http, Method::GET, perimeter, "/", &[], &[]).await?;
    assert_eq!(
        list_response.status().as_u16(),
        200,
        "signed worm list buckets must succeed"
    );
    let list_body = list_response.text().await?;
    assert!(
        list_body.contains(AUDIT_WORM_BUCKET),
        "worm bucket list must include xfeat-audit-worm"
    );
    assert!(
        !list_body.contains(BLOBS_BUCKET) && !list_body.contains(XTDB_BUCKET),
        "worm perimeter must not include data buckets"
    );

    let object_path = format!("/{AUDIT_WORM_BUCKET}/{WORM_OBJECT_KEY}");
    let put_response = signed_request(
        http,
        Method::PUT,
        perimeter,
        &object_path,
        &[],
        WORM_PAYLOAD,
    )
    .await?;
    assert_eq!(
        put_response.status().as_u16(),
        200,
        "signed worm PUT must succeed"
    );
    let get_response = signed_request(http, Method::GET, perimeter, &object_path, &[], &[]).await?;
    assert_eq!(
        get_response.status().as_u16(),
        200,
        "signed worm GET must succeed"
    );
    let body = get_response.bytes().await?;
    assert!(
        body.as_ref() == WORM_PAYLOAD,
        "stored worm object bytes must match the uploaded payload"
    );

    let bucket_path = format!("/{AUDIT_WORM_BUCKET}");
    let object_lock_response = signed_request(
        http,
        Method::GET,
        perimeter,
        &bucket_path,
        &[("object-lock", "")],
        &[],
    )
    .await?;
    assert_eq!(
        object_lock_response.status().as_u16(),
        200,
        "bucket object-lock query must succeed"
    );
    let object_lock_body = object_lock_response.text().await?;
    assert_eq!(
        xml_tag_value(&object_lock_body, "ObjectLockEnabled").as_deref(),
        Some("Enabled"),
        "WORM bucket must report ObjectLockEnabled Enabled"
    );

    let versioning_response = signed_request(
        http,
        Method::GET,
        perimeter,
        &bucket_path,
        &[("versioning", "")],
        &[],
    )
    .await?;
    assert_eq!(
        versioning_response.status().as_u16(),
        200,
        "bucket versioning query must succeed"
    );
    let versioning_body = versioning_response.text().await?;
    assert_eq!(
        xml_tag_value(&versioning_body, "Status").as_deref(),
        Some("Enabled"),
        "WORM bucket must report versioning Enabled"
    );
    Ok(())
}

async fn verify_negative_credentials(
    http: &reqwest::Client,
    validated: &ValidatedFixture,
) -> TestResult<()> {
    let wrong_secret_perimeter = SeaweedFsPerimeter {
        s3_endpoint: validated.data_perimeter.s3_endpoint.clone(),
        region: validated.data_perimeter.region.clone(),
        credentials: SeaweedFsCredentials {
            access_key_id: validated.data_perimeter.credentials.access_key_id.clone(),
            secret_access_key: mutate_secret(
                &validated.data_perimeter.credentials.secret_access_key,
            )?,
        },
    };
    let wrong_secret_response =
        signed_request(http, Method::GET, &wrong_secret_perimeter, "/", &[], &[]).await?;
    assert_eq!(
        wrong_secret_response.status().as_u16(),
        403,
        "wrong secret must return HTTP 403"
    );

    let data_credentials_on_worm = SeaweedFsPerimeter {
        s3_endpoint: validated.worm_perimeter.s3_endpoint.clone(),
        region: validated.worm_perimeter.region.clone(),
        credentials: validated.data_perimeter.credentials.clone(),
    };
    let bucket_path = format!("/{AUDIT_WORM_BUCKET}");
    let data_on_worm_response = signed_request(
        http,
        Method::GET,
        &data_credentials_on_worm,
        &bucket_path,
        &[("versioning", "")],
        &[],
    )
    .await?;
    assert_eq!(
        data_on_worm_response.status().as_u16(),
        403,
        "data credentials must return HTTP 403 on the WORM endpoint"
    );

    let worm_credentials_on_data = SeaweedFsPerimeter {
        s3_endpoint: validated.data_perimeter.s3_endpoint.clone(),
        region: validated.data_perimeter.region.clone(),
        credentials: validated.worm_perimeter.credentials.clone(),
    };
    let worm_on_data_response =
        signed_request(http, Method::GET, &worm_credentials_on_data, "/", &[], &[]).await?;
    assert_eq!(
        worm_on_data_response.status().as_u16(),
        403,
        "worm credentials must return HTTP 403 on the data endpoint"
    );
    Ok(())
}

async fn verify_weed_shell(
    fixture: &SeaweedFsFixture,
    validated: &ValidatedFixture,
) -> TestResult<()> {
    let data_buckets = fixture
        .weed_shell(SeaweedFsRole::Data, "s3.bucket.list")
        .await?;
    assert_eq!(
        data_buckets,
        data_buckets.trim(),
        "weed shell output must be trimmed"
    );
    assert!(
        !data_buckets.is_empty(),
        "weed shell data bucket list must not be empty"
    );
    assert!(
        data_buckets.contains(BLOBS_BUCKET),
        "data weed shell bucket list must include xfeat-blobs"
    );
    assert!(
        data_buckets.contains(XTDB_BUCKET),
        "data weed shell bucket list must include xfeat-xtdb"
    );
    assert!(
        !data_buckets.contains(AUDIT_WORM_BUCKET),
        "data weed shell bucket list must not include the WORM bucket"
    );

    let worm_buckets = fixture
        .weed_shell(SeaweedFsRole::Worm, "s3.bucket.list")
        .await?;
    assert_eq!(
        worm_buckets,
        worm_buckets.trim(),
        "weed shell output must be trimmed"
    );
    assert!(
        worm_buckets.contains(AUDIT_WORM_BUCKET),
        "worm weed shell bucket list must include xfeat-audit-worm"
    );
    assert!(
        !worm_buckets.contains(BLOBS_BUCKET) && !worm_buckets.contains(XTDB_BUCKET),
        "worm weed shell bucket list must not include data buckets"
    );

    let shell_error = fixture
        .weed_shell(SeaweedFsRole::Data, "s3.bucket.create -name")
        .await
        .err()
        .ok_or_else(|| test_error("failing weed shell script must return an error"))?;
    let shell_error_message = shell_error.to_string();
    assert!(
        !shell_error_message.is_empty(),
        "weed shell error must include a message"
    );
    for key in [
        validated.data_perimeter.credentials.access_key_id.as_str(),
        validated
            .data_perimeter
            .credentials
            .secret_access_key
            .as_str(),
        validated.worm_perimeter.credentials.access_key_id.as_str(),
        validated
            .worm_perimeter
            .credentials
            .secret_access_key
            .as_str(),
    ] {
        assert!(
            !shell_error_message.contains(key),
            "weed shell error must redact all generated credentials"
        );
    }
    Ok(())
}

fn assert_concurrent_instances(
    first: &ValidatedFixture,
    second: &ValidatedFixture,
) -> TestResult<()> {
    let ids = [
        &first.data_id,
        &first.worm_id,
        &second.data_id,
        &second.worm_id,
    ];
    assert_distinct_strings(&ids, "concurrent container ids must be distinct");
    let names = [
        &first.data_name,
        &first.worm_name,
        &second.data_name,
        &second.worm_name,
    ];
    assert_distinct_strings(&names, "concurrent container names must be distinct");
    assert!(
        first.instance_token != second.instance_token,
        "concurrent fixture instance tokens must be distinct"
    );
    assert!(
        first.network_name != second.network_name,
        "concurrent fixture networks must be distinct"
    );
    assert_eq!(
        first.network_name,
        format!("xfeat-seaweedfs-net-{}", first.instance_token)
    );
    assert_eq!(
        second.network_name,
        format!("xfeat-seaweedfs-net-{}", second.instance_token)
    );

    let ports = [
        first.data_endpoint.port,
        first.data_filer_endpoint.port(),
        first.worm_endpoint.port,
        second.data_endpoint.port,
        second.data_filer_endpoint.port(),
        second.worm_endpoint.port,
    ];
    for (index, port) in ports.iter().enumerate() {
        for other in &ports[index + 1..] {
            assert!(port != other, "concurrent fixture ports must be distinct");
        }
    }

    assert_lowercase_hex_tokens(
        &[
            first.data_perimeter.credentials.access_key_id.as_str(),
            first.data_perimeter.credentials.secret_access_key.as_str(),
            first.worm_perimeter.credentials.access_key_id.as_str(),
            first.worm_perimeter.credentials.secret_access_key.as_str(),
            second.data_perimeter.credentials.access_key_id.as_str(),
            second.data_perimeter.credentials.secret_access_key.as_str(),
            second.worm_perimeter.credentials.access_key_id.as_str(),
            second.worm_perimeter.credentials.secret_access_key.as_str(),
            first.instance_token.as_str(),
            second.instance_token.as_str(),
        ],
        "concurrent generated credential or instance token",
    );
    Ok(())
}

fn assert_distinct_strings(values: &[&String], message: &str) {
    for (index, value) in values.iter().enumerate() {
        for other in &values[index + 1..] {
            assert!(value != other, "{message}");
        }
    }
}

fn assert_lowercase_hex_tokens(values: &[&str], description: &str) {
    for value in values {
        assert_eq!(value.len(), 32, "{description} must be 32 hex characters");
        assert!(
            is_lowercase_hex(value),
            "{description} must be lowercase hexadecimal"
        );
    }
    for (index, value) in values.iter().enumerate() {
        for other in &values[index + 1..] {
            assert!(value != other, "{description} values must be distinct");
        }
    }
}

fn verify_fixture_cleanup(
    data_id: &str,
    worm_id: &str,
    data_name: &str,
    worm_name: &str,
    instance_token: &str,
    volume_names: &[String],
) -> TestResult<()> {
    verify_container_removed(data_id, data_name)?;
    verify_container_removed(worm_id, worm_name)?;
    let remaining_by_instance = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("label=xfeat.test.instance={instance_token}"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_instance.trim().is_empty(),
        "no container may remain for the fixture instance label"
    );
    for volume_name in volume_names {
        verify_volume_removed(volume_name)?;
    }
    Ok(())
}

fn verify_validated_cleanup(validated: &ValidatedFixture) -> TestResult<()> {
    verify_fixture_cleanup(
        &validated.data_id,
        &validated.worm_id,
        &validated.data_name,
        &validated.worm_name,
        &validated.instance_token,
        &validated.volume_names,
    )?;
    verify_network_absent(&validated.network_name)?;
    Ok(())
}

fn verify_container_removed(container_id: &str, container_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["inspect", container_id])?;
    assert!(
        !inspect.status.success(),
        "docker inspect must fail after fixture drop"
    );
    let remaining_by_id = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("id={container_id}"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_id.trim().is_empty(),
        "container id must be absent after fixture drop"
    );
    let remaining_by_name = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("name=^/{container_name}$"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_name.trim().is_empty(),
        "container name must be absent after fixture drop"
    );
    Ok(())
}

fn verify_volume_removed(volume_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["volume", "inspect", volume_name])?;
    assert!(
        !inspect.status.success(),
        "anonymous volume must be removed after fixture drop"
    );
    Ok(())
}

fn verify_network_absent(network_name: &str) -> TestResult<()> {
    let inspect = docker_output(&["network", "inspect", network_name])?;
    assert!(
        !inspect.status.success(),
        "network must not exist at this point"
    );
    Ok(())
}

fn docker_network_attached_count(network_name: &str) -> TestResult<usize> {
    let count = docker_stdout(&[
        "network",
        "inspect",
        "--format",
        "{{len .Containers}}",
        network_name,
    ])?;
    count
        .trim()
        .parse::<usize>()
        .map_err(|error| test_error(format!("invalid network container count: {error}")))
}

struct CallerNetwork {
    name: Option<String>,
}

impl CallerNetwork {
    fn create(name: String) -> TestResult<Self> {
        docker_stdout(&["network", "create", &name])?;
        Ok(Self { name: Some(name) })
    }

    fn name(&self) -> TestResult<&str> {
        self.name
            .as_deref()
            .ok_or_else(|| test_error("caller network is already removed"))
    }

    fn remove(&mut self) -> TestResult<()> {
        let Some(name) = self.name.take() else {
            return Ok(());
        };
        docker_stdout(&["network", "rm", &name])?;
        Ok(())
    }
}

impl Drop for CallerNetwork {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = Command::new("docker")
                .args(["network", "rm", &name])
                .output();
        }
    }
}

struct ContainerInspection {
    name: String,
    service_label: String,
    instance_label: String,
    role_label: String,
    environment: Vec<String>,
    networks: Vec<(String, Vec<String>)>,
    port_bindings: Vec<(String, Vec<(String, String)>)>,
    exposed_ports: Vec<String>,
    volume_names: Vec<String>,
    data_volume_present: bool,
}

fn inspect_container(container_id: &str) -> TestResult<ContainerInspection> {
    let metadata = docker_stdout(&[
        "inspect",
        "--format",
        "{{.Name}}|{{index .Config.Labels \"xfeat.test.service\"}}|{{index .Config.Labels \"xfeat.test.instance\"}}|{{index .Config.Labels \"xfeat.test.role\"}}",
        container_id,
    ])?;
    let metadata = metadata.trim();
    let (name_field, remainder) = metadata
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container metadata"))?;
    let (service_label, remainder) = remainder
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container service label"))?;
    let (instance_label, role_label) = remainder
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container instance label"))?;
    let name = name_field
        .strip_prefix('/')
        .ok_or_else(|| test_error("docker inspect returned an unexpected container name"))?
        .to_owned();

    let environment = docker_stdout(&[
        "inspect",
        "--format",
        "{{range .Config.Env}}{{.}};{{end}}",
        container_id,
    ])?
    .trim()
    .split(';')
    .filter(|entry| !entry.is_empty())
    .map(str::to_owned)
    .collect();

    let networks_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $name, $network := .NetworkSettings.Networks}}{{$name}}#{{range $i, $alias := $network.Aliases}}{{if $i}},{{end}}{{$alias}}{{end}};{{end}}",
        container_id,
    ])?;
    let mut networks = Vec::new();
    for entry in networks_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let (network_name, aliases_text) = entry
            .split_once('#')
            .ok_or_else(|| test_error("docker inspect returned malformed network data"))?;
        let aliases = aliases_text
            .split(',')
            .map(str::trim)
            .filter(|alias| !alias.is_empty())
            .map(str::to_owned)
            .collect();
        networks.push((network_name.to_owned(), aliases));
    }

    let port_bindings_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $port, $bindings := .NetworkSettings.Ports}}{{$port}}#{{range $i, $binding := $bindings}}{{if $i}},{{end}}{{$binding.HostIp}}~{{$binding.HostPort}}{{end}};{{end}}",
        container_id,
    ])?;
    let mut port_bindings = Vec::new();
    for entry in port_bindings_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let (port_key, bindings_text) = entry
            .split_once('#')
            .ok_or_else(|| test_error("docker inspect returned malformed port data"))?;
        let mut bindings = Vec::new();
        for binding_text in bindings_text
            .split(',')
            .map(str::trim)
            .filter(|binding| !binding.is_empty())
        {
            let (host_ip, host_port) = binding_text
                .split_once('~')
                .ok_or_else(|| test_error("docker inspect returned malformed port binding"))?;
            bindings.push((host_ip.to_owned(), host_port.to_owned()));
        }
        port_bindings.push((port_key.to_owned(), bindings));
    }

    let exposed_ports = docker_stdout(&[
        "inspect",
        "--format",
        "{{range $port, $_ := .Config.ExposedPorts}}{{$port}};{{end}}",
        container_id,
    ])?
    .trim()
    .split(';')
    .filter(|entry| !entry.is_empty())
    .map(str::to_owned)
    .collect();

    let mounts_text = docker_stdout(&[
        "inspect",
        "--format",
        "{{range .Mounts}}{{.Type}}~{{.Destination}}~{{.Name}};{{end}}",
        container_id,
    ])?;
    let mut volume_names = Vec::new();
    let mut data_volume_present = false;
    for entry in mounts_text
        .trim()
        .split(';')
        .filter(|entry| !entry.is_empty())
    {
        let mut fields = entry.split('~');
        let mount_type = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount data"))?;
        let destination = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount destination"))?;
        let volume_name = fields
            .next()
            .ok_or_else(|| test_error("docker inspect returned malformed mount name"))?;
        if mount_type == "volume" && !volume_name.is_empty() {
            if destination == "/data" {
                data_volume_present = true;
            }
            volume_names.push(volume_name.to_owned());
        }
    }

    Ok(ContainerInspection {
        name,
        service_label: service_label.to_owned(),
        instance_label: instance_label.to_owned(),
        role_label: role_label.to_owned(),
        environment,
        networks,
        port_bindings,
        exposed_ports,
        volume_names,
        data_volume_present,
    })
}

fn docker_output(arguments: &[&str]) -> TestResult<Output> {
    Command::new("docker")
        .args(arguments)
        .output()
        .map_err(|error| test_error(format!("failed to run docker command: {error}")))
}

fn docker_stdout(arguments: &[&str]) -> TestResult<String> {
    let output = docker_output(arguments)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(test_error(format!(
            "docker command failed: {}",
            stderr.trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| test_error(format!("docker output was not valid utf-8: {error}")))
}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct ParsedEndpoint {
    host: IpAddr,
    port: u16,
}

fn parse_s3_endpoint(endpoint: &str) -> TestResult<ParsedEndpoint> {
    let remainder = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| test_error("s3 endpoint must use the http scheme"))?;
    if remainder.contains('/') {
        return Err(test_error("s3 endpoint must not contain a path"));
    }
    let (host_text, port_text) = if let Some(without_open) = remainder.strip_prefix('[') {
        let (host, tail) = without_open
            .split_once(']')
            .ok_or_else(|| test_error("ipv6 s3 endpoint host must be bracketed"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| test_error("s3 endpoint must contain a port"))?;
        (host, port)
    } else {
        remainder
            .rsplit_once(':')
            .ok_or_else(|| test_error("s3 endpoint must contain a host and port"))?
    };
    let host = host_text
        .parse::<IpAddr>()
        .map_err(|error| test_error(format!("s3 endpoint host is invalid: {error}")))?;
    let port = port_text
        .parse::<u16>()
        .map_err(|error| test_error(format!("s3 endpoint port is invalid: {error}")))?;
    Ok(ParsedEndpoint { host, port })
}

fn host_header_from_endpoint(endpoint: &str) -> TestResult<String> {
    let host_header = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| test_error("s3 endpoint must use the http scheme"))?
        .trim_end_matches('/');
    if host_header.is_empty() {
        return Err(test_error("s3 endpoint host must not be empty"));
    }
    Ok(host_header.to_owned())
}

fn xml_tag_value(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)?;
    let after_open = &body[start + open.len()..];
    let end = after_open.find(&close)?;
    Some(after_open[..end].to_owned())
}

fn mutate_secret(secret: &str) -> TestResult<String> {
    let mut characters = secret.chars().collect::<Vec<char>>();
    let Some(first) = characters.first_mut() else {
        return Err(test_error("secret must not be empty"));
    };
    *first = if *first == '0' { '1' } else { '0' };
    Ok(characters.into_iter().collect())
}

async fn signed_request(
    client: &reqwest::Client,
    method: Method,
    perimeter: &SeaweedFsPerimeter,
    path: &str,
    query: &[(&str, &str)],
    body: &[u8],
) -> TestResult<reqwest::Response> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let host_header = host_header_from_endpoint(&perimeter.s3_endpoint)?;
    let canonical_uri = encode_path(path);
    let canonical_query = canonical_query_string(query);
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers_text =
        format!("host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers_text}\n{signed_headers}\n{payload_hash}",
        method.as_str()
    );
    let scope = format!("{date_stamp}/{}/s3/aws4_request", perimeter.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(
        &perimeter.credentials.secret_access_key,
        &date_stamp,
        &perimeter.region,
    )?;
    let signature = hex_encode(&hmac_sha256(&key, string_to_sign.as_bytes())?);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        perimeter.credentials.access_key_id
    );

    let mut url = format!("{}{canonical_uri}", perimeter.s3_endpoint);
    if !canonical_query.is_empty() {
        url.push('?');
        url.push_str(&canonical_query);
    }
    let mut request = client
        .request(method, url)
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header("authorization", authorization);
    if !body.is_empty() {
        request = request.body(body.to_vec());
    }
    let response = request.send().await?;
    Ok(response)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> TestResult<Vec<u8>> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| test_error("invalid hmac key length"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn signing_key(secret_access_key: &str, date_stamp: &str, region: &str) -> TestResult<Vec<u8>> {
    let initial = format!("AWS4{secret_access_key}");
    let date_key = hmac_sha256(initial.as_bytes(), date_stamp.as_bytes())?;
    let region_key = hmac_sha256(&date_key, region.as_bytes())?;
    let service_key = hmac_sha256(&region_key, b"s3")?;
    hmac_sha256(&service_key, b"aws4_request")
}

fn encode_path(path: &str) -> String {
    let mut encoded = String::new();
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            encoded.push('/');
        }
        encoded.push_str(&encode_segment(segment));
    }
    if encoded.is_empty() {
        "/".to_owned()
    } else {
        encoded
    }
}

fn encode_segment(value: &str) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(*byte));
            }
            _ => {
                encoded.push('%');
                encoded.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
                encoded.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
            }
        }
    }
    encoded
}

fn canonical_query_string(query: &[(&str, &str)]) -> String {
    let mut pairs = query
        .iter()
        .map(|(key, value)| (encode_segment(key), encode_segment(value)))
        .collect::<Vec<(String, String)>>();
    pairs.sort();
    let mut output = String::new();
    for (key, value) in pairs {
        if !output.is_empty() {
            output.push('&');
        }
        output.push_str(&key);
        output.push('=');
        output.push_str(&value);
    }
    output
}
