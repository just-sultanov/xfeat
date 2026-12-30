#![allow(dead_code)]

use rcgen::{CertificateParams, KeyPair};
use reqwest::StatusCode;
use serde_json::Value;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;

use super::http::{ApiSession, rest_json, session_headers};
use super::{TestResult, test_error};

pub(crate) struct SeededNode {
    pub(crate) node_id: Uuid,
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
}

pub(crate) fn generate_csr() -> TestResult<(KeyPair, String)> {
    let key = KeyPair::generate()?;
    let parameters = CertificateParams::new(Vec::new())?;
    let csr = parameters.serialize_request(&key)?.pem()?;
    Ok((key, csr))
}

pub(crate) async fn public_tls_channel(port: u16, ca_pem: &str) -> TestResult<Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .domain_name("localhost");
    let endpoint = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .map_err(|error| test_error(error.to_string()))?
        .tls_config(tls)
        .map_err(|error| test_error(error.to_string()))?;
    endpoint
        .connect()
        .await
        .map_err(|error| test_error(error.to_string()))
}

pub(crate) async fn mtls_channel(
    port: u16,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> TestResult<Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .identity(Identity::from_pem(cert_pem, key_pem))
        .domain_name("localhost");
    let endpoint = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .map_err(|error| test_error(error.to_string()))?
        .tls_config(tls)
        .map_err(|error| test_error(error.to_string()))?;
    endpoint
        .connect()
        .await
        .map_err(|error| test_error(error.to_string()))
}

pub(crate) async fn create_join_token(
    http: &reqwest::Client,
    base: &str,
    session: &ApiSession,
    body: &Value,
) -> TestResult<String> {
    let (status, value) = rest_json(
        http,
        reqwest::Method::POST,
        &format!("{base}/v1/nodes/join-tokens"),
        &session_headers(session),
        Some(body),
    )
    .await?;
    if status != StatusCode::CREATED {
        return Err(test_error(format!("join token failed: {status} {value}")));
    }
    value["token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| test_error("join token response missing token"))
}
