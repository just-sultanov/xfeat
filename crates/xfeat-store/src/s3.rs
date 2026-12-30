//! Minimal AWS SigV4 S3 client over plain HTTP for the pinned SeaweedFS spike.
//!
//! Production `xfeat-store` will use `object_store` with TLS (XF-17/XF-60);
//! this prototype keeps the cryptographic signing and the Object Lock /
//! versioning API explicit so the XF-9 spike can verify WORM semantics.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Write as _};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tenant_context::hex_encode;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Put,
    Head,
    Delete,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
        }
    }

    fn includes_content_length(self, body_length: usize) -> bool {
        // The previous `method == "POST"` branch had no callers; `PUT` is the
        // only method that sends a content-length for an empty body.
        body_length > 0 || matches!(self, Self::Put)
    }
}

#[derive(Debug)]
pub enum S3Error {
    Config(String),
    Network(String),
    Protocol(String),
    Http { status: u16, body: String },
    Xml(String),
    Crypto(String),
    Io(std::io::Error),
}

impl fmt::Display for S3Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(reason) => write!(formatter, "S3 configuration error: {reason}"),
            Self::Network(reason) => write!(formatter, "S3 network error: {reason}"),
            Self::Protocol(reason) => write!(formatter, "S3 protocol error: {reason}"),
            Self::Http { status, body } => {
                write!(formatter, "S3 HTTP error {status}: {body}")
            }
            Self::Xml(reason) => write!(formatter, "S3 XML error: {reason}"),
            Self::Crypto(reason) => write!(formatter, "crypto error: {reason}"),
            Self::Io(error) => write!(formatter, "S3 I/O error: {error}"),
        }
    }
}

impl Error for S3Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for S3Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    /// Plain `http://host:port` endpoint of the local SeaweedFS S3 gateway.
    pub endpoint: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub bucket: String,
}

#[derive(Debug, Clone)]
pub struct S3Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl S3Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(&lower))
            .map(|(_, value)| value.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsResult {
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersion {
    pub key: String,
    pub version_id: String,
    pub is_latest: bool,
    pub is_delete_marker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRetention {
    pub mode: String,
    pub retain_until_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLockConfiguration {
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct S3Client {
    config: S3Config,
    host: String,
    port: u16,
}

impl S3Client {
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        let endpoint = config.endpoint.strip_prefix("http://").ok_or_else(|| {
            S3Error::Config(format!(
                "only plain http:// endpoints are supported by the local spike: {}",
                config.endpoint
            ))
        })?;
        let endpoint = endpoint.trim_end_matches('/');
        let (host, port) = match endpoint.rsplit_once(':') {
            Some((host, port)) => {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| S3Error::Config(format!("invalid endpoint port: {port}")))?;
                (host.to_string(), port)
            }
            None => (endpoint.to_string(), 80),
        };
        if host.is_empty() {
            return Err(S3Error::Config("endpoint host is empty".to_string()));
        }
        Ok(Self { config, host, port })
    }

    pub fn bucket(&self) -> &str {
        &self.config.bucket
    }

    pub async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<S3Response, S3Error> {
        self.put_object_in_bucket(&self.config.bucket, key, body, headers)
            .await
    }

    /// Builds a SigV4 query-authenticated PUT URL for `key`.
    ///
    /// `signed_headers` are included in `X-Amz-SignedHeaders` and must be sent
    /// by the uploader exactly as given; `Content-Length` binding is used by
    /// `GetArtifactUploadUrl` so a staged upload cannot change size.
    pub fn presigned_put_url(
        &self,
        key: &str,
        expires: std::time::Duration,
        signed_headers: &[(&str, &str)],
    ) -> Result<String, S3Error> {
        self.presigned_put_url_at(now_utc(), key, expires, signed_headers)
    }

    fn presigned_put_url_at(
        &self,
        now: DateTime<Utc>,
        key: &str,
        expires: std::time::Duration,
        signed_headers: &[(&str, &str)],
    ) -> Result<String, S3Error> {
        let timestamp = request_timestamp(now);
        let host_header = host_header(&self.host, self.port);
        let path = self.object_path(key);
        let scope = scope_for(&timestamp.date_stamp, &self.config.region);
        let expires_seconds = expires.as_secs().clamp(1, 604_800);
        let mut names = vec!["host".to_string()];
        for (name, _) in signed_headers {
            let lower = name.to_ascii_lowercase();
            if !names.contains(&lower) {
                names.push(lower);
            }
        }
        names.sort();
        let signed_headers_text = names.join(";");
        let mut query: Vec<(String, String)> = vec![
            (
                "X-Amz-Algorithm".to_string(),
                "AWS4-HMAC-SHA256".to_string(),
            ),
            (
                "X-Amz-Credential".to_string(),
                format!("{}/{scope}", self.config.access_key_id),
            ),
            ("X-Amz-Date".to_string(), timestamp.amz_date.clone()),
            ("X-Amz-Expires".to_string(), expires_seconds.to_string()),
            (
                "X-Amz-SignedHeaders".to_string(),
                signed_headers_text.clone(),
            ),
        ];
        query.sort();
        let mut canonical_query = String::new();
        for (key, value) in &query {
            push_query_pair(
                &mut canonical_query,
                &encode_segment(key),
                &encode_segment(value),
            );
        }
        let mut canonical_headers: BTreeMap<String, String> = BTreeMap::new();
        canonical_headers.insert("host".to_string(), host_header.clone());
        for (name, value) in signed_headers {
            canonical_headers.insert(name.to_ascii_lowercase(), collapse_whitespace(value.trim()));
        }
        let canonical_request = build_canonical_request(
            Method::Put,
            &path,
            &canonical_query,
            &canonical_headers,
            &signed_headers_text,
            "UNSIGNED-PAYLOAD",
        );
        let string_to_sign = string_to_sign(&timestamp.amz_date, &scope, &canonical_request);
        let signature = signature_for(
            &self.config.secret_access_key,
            &timestamp.date_stamp,
            &self.config.region,
            &string_to_sign,
        )?;
        Ok(format!(
            "http://{host_header}{path}?{canonical_query}&X-Amz-Signature={signature}"
        ))
    }

    pub async fn put_object_in_bucket(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<S3Response, S3Error> {
        let mut extra: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        extra.push((
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ));
        self.send(Method::Put, &object_path(bucket, key), &[], &extra, body)
            .await
    }

    pub async fn get_object(&self, key: &str) -> Result<S3Response, S3Error> {
        expect_ok(
            self.send(Method::Get, &self.object_path(key), &[], &[], &[])
                .await?,
        )
    }

    pub async fn get_object_in_bucket(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<S3Response, S3Error> {
        let query = version_query(None, version_id);
        expect_ok(
            self.send(Method::Get, &object_path(bucket, key), &query, &[], &[])
                .await?,
        )
    }

    pub async fn get_object_in_bucket_optional(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<S3Response>, S3Error> {
        let query = version_query(None, version_id);
        let response = self
            .send(Method::Get, &object_path(bucket, key), &query, &[], &[])
            .await?;
        if response.status == 404 {
            return Ok(None);
        }
        expect_ok(response).map(Some)
    }

    pub async fn head_object(&self, key: &str) -> Result<S3Response, S3Error> {
        expect_ok(
            self.send(Method::Head, &self.object_path(key), &[], &[], &[])
                .await?,
        )
    }

    pub async fn head_object_in_bucket(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<S3Response, S3Error> {
        let query = version_query(None, version_id);
        expect_ok(
            self.send(Method::Head, &object_path(bucket, key), &query, &[], &[])
                .await?,
        )
    }

    pub async fn delete_object(&self, key: &str) -> Result<S3Response, S3Error> {
        self.send(Method::Delete, &self.object_path(key), &[], &[], &[])
            .await
    }

    pub async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        bypass_governance: bool,
    ) -> Result<S3Response, S3Error> {
        let extra = if bypass_governance {
            vec![(
                "x-amz-bypass-governance-retention".to_string(),
                "true".to_string(),
            )]
        } else {
            Vec::new()
        };
        let query = version_query(None, Some(version_id));
        self.send(
            Method::Delete,
            &object_path(bucket, key),
            &query,
            &extra,
            &[],
        )
        .await
    }

    pub async fn list_objects(&self, prefix: &str) -> Result<ListObjectsResult, S3Error> {
        self.list_objects_in_bucket(&self.config.bucket, prefix)
            .await
    }

    pub async fn list_objects_in_bucket(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<ListObjectsResult, S3Error> {
        let response = expect_ok(
            self.send(
                Method::Get,
                &format!("/{}", encode_segment(bucket)),
                &[("list-type", "2"), ("prefix", prefix)],
                &[],
                &[],
            )
            .await?,
        )?;
        let text = response.body_text();
        let keys = xml_values(&text, "Key")?;
        Ok(ListObjectsResult { keys })
    }

    pub async fn list_object_versions(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<ListedVersion>, S3Error> {
        let response = expect_ok(
            self.send(
                Method::Get,
                &format!("/{}", encode_segment(bucket)),
                &[("versions", ""), ("prefix", prefix)],
                &[],
                &[],
            )
            .await?,
        )?;
        let text = response.body_text();
        let mut versions = Vec::new();
        for block in xml_blocks(&text, "Version") {
            let key = first_xml_value(&block, "Key")?;
            let version_id = first_xml_value(&block, "VersionId")?;
            let is_latest = first_xml_value(&block, "IsLatest")? == "true";
            versions.push(ListedVersion {
                key,
                version_id,
                is_latest,
                is_delete_marker: false,
            });
        }
        for block in xml_blocks(&text, "DeleteMarker") {
            let key = first_xml_value(&block, "Key")?;
            let version_id = first_xml_value(&block, "VersionId")?;
            let is_latest = first_xml_value(&block, "IsLatest")? == "true";
            versions.push(ListedVersion {
                key,
                version_id,
                is_latest,
                is_delete_marker: true,
            });
        }
        Ok(versions)
    }

    pub async fn get_bucket_object_lock(
        &self,
        bucket: &str,
    ) -> Result<ObjectLockConfiguration, S3Error> {
        let response = expect_ok(
            self.send(
                Method::Get,
                &format!("/{}", encode_segment(bucket)),
                &[("object-lock", "")],
                &[],
                &[],
            )
            .await?,
        )?;
        let text = response.body_text();
        let enabled = first_xml_value(&text, "ObjectLockEnabled")? == "Enabled";
        Ok(ObjectLockConfiguration { enabled })
    }

    pub async fn get_bucket_versioning(&self, bucket: &str) -> Result<String, S3Error> {
        let response = expect_ok(
            self.send(
                Method::Get,
                &format!("/{}", encode_segment(bucket)),
                &[("versioning", "")],
                &[],
                &[],
            )
            .await?,
        )?;
        let text = response.body_text();
        if let Ok(status) = first_xml_value(&text, "Status") {
            return Ok(status);
        }
        Ok(String::new())
    }

    pub async fn get_object_retention(
        &self,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectRetention, S3Error> {
        let query = version_query(Some("retention"), version_id);
        let response = expect_ok(
            self.send(Method::Get, &self.object_path(key), &query, &[], &[])
                .await?,
        )?;
        let text = response.body_text();
        Ok(ObjectRetention {
            mode: first_xml_value(&text, "Mode")?,
            retain_until_date: first_xml_value(&text, "RetainUntilDate")?,
        })
    }

    pub async fn get_object_legal_hold(
        &self,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<String, S3Error> {
        let query = version_query(Some("legal-hold"), version_id);
        let response = expect_ok(
            self.send(Method::Get, &self.object_path(key), &query, &[], &[])
                .await?,
        )?;
        let text = response.body_text();
        first_xml_value(&text, "Status")
    }

    pub async fn put_object_retention(
        &self,
        key: &str,
        mode: &str,
        retain_until: &str,
    ) -> Result<S3Response, S3Error> {
        let body = format!(
            "<Retention><Mode>{mode}</Mode><RetainUntilDate>{retain_until}</RetainUntilDate></Retention>"
        );
        self.send(
            Method::Put,
            &self.object_path(key),
            &[("retention", "")],
            &[("content-type".to_string(), "application/xml".to_string())],
            body.as_bytes(),
        )
        .await
    }

    pub async fn put_object_legal_hold(
        &self,
        key: &str,
        status: &str,
    ) -> Result<S3Response, S3Error> {
        let body = format!("<LegalHold><Status>{status}</Status></LegalHold>");
        self.send(
            Method::Put,
            &self.object_path(key),
            &[("legal-hold", "")],
            &[("content-type".to_string(), "application/xml".to_string())],
            body.as_bytes(),
        )
        .await
    }

    fn object_path(&self, key: &str) -> String {
        object_path(&self.config.bucket, key)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<S3Response, S3Error> {
        self.send_at(now_utc(), method, path, query, headers, body)
            .await
    }

    async fn send_at(
        &self,
        now: DateTime<Utc>,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<S3Response, S3Error> {
        let request = self.build_signed_request(now, method, path, query, headers, body)?;
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|error| {
                S3Error::Network(format!("connect {}:{}: {error}", self.host, self.port))
            })?;
        stream.write_all(request.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        parse_http_response(&raw)
    }

    fn build_signed_request(
        &self,
        now: DateTime<Utc>,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<String, S3Error> {
        let timestamp = request_timestamp(now);
        let payload_hash = sha256_hex(body);
        let host_header = host_header(&self.host, self.port);
        let mut canonical_headers = BTreeMap::new();
        canonical_headers.insert("host".to_string(), host_header.clone());
        canonical_headers.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        canonical_headers.insert("x-amz-date".to_string(), timestamp.amz_date.clone());
        for (name, value) in headers {
            canonical_headers.insert(name.to_ascii_lowercase(), collapse_whitespace(value.trim()));
        }
        let signed_headers_text = canonical_headers
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(";");
        let canonical_query = canonical_query_string(query);
        let canonical_request = build_canonical_request(
            method,
            path,
            &canonical_query,
            &canonical_headers,
            &signed_headers_text,
            &payload_hash,
        );
        let scope = scope_for(&timestamp.date_stamp, &self.config.region);
        let string_to_sign = string_to_sign(&timestamp.amz_date, &scope, &canonical_request);
        let signature = signature_for(
            &self.config.secret_access_key,
            &timestamp.date_stamp,
            &self.config.region,
            &string_to_sign,
        )?;
        let authorization = authorization_header(
            &self.config.access_key_id,
            &scope,
            &signed_headers_text,
            &signature,
        );
        Ok(serialize_request(&HttpRequestParts {
            method,
            path,
            canonical_query: &canonical_query,
            host_header: &host_header,
            amz_date: &timestamp.amz_date,
            payload_hash: &payload_hash,
            headers,
            body_length: body.len(),
            authorization: &authorization,
        }))
    }
}

fn expect_ok(response: S3Response) -> Result<S3Response, S3Error> {
    if (200..300).contains(&response.status) {
        Ok(response)
    } else {
        Err(S3Error::Http {
            status: response.status,
            body: response.body_text(),
        })
    }
}

fn version_query<'a>(
    subresource: Option<&'a str>,
    version_id: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut query = Vec::new();
    if let Some(subresource) = subresource {
        query.push((subresource, ""));
    }
    if let Some(version_id) = version_id {
        query.push(("versionId", version_id));
    }
    query
}

fn object_path(bucket: &str, key: &str) -> String {
    let mut path = String::with_capacity(1 + bucket.len() + 1 + key.len());
    path.push('/');
    path.push_str(&encode_segment(bucket));
    path.push('/');
    for (index, segment) in key.split('/').enumerate() {
        if index > 0 {
            path.push('/');
        }
        path.push_str(&encode_segment(segment));
    }
    path
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn encode_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char);
            }
            _ => {
                encoded.push('%');
                encoded.push(HEX_UPPER[usize::from(byte >> 4)] as char);
                encoded.push(HEX_UPPER[usize::from(byte & 0x0f)] as char);
            }
        }
    }
    encoded
}

fn push_query_pair(output: &mut String, key: &str, value: &str) {
    if !output.is_empty() {
        output.push('&');
    }
    output.push_str(key);
    output.push('=');
    output.push_str(value);
}

fn canonical_query_string(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(key, value)| (encode_segment(key), encode_segment(value)))
        .collect();
    pairs.sort();
    let mut output = String::new();
    for (key, value) in &pairs {
        push_query_pair(&mut output, key, value);
    }
    output
}

fn collapse_whitespace(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for (index, part) in value.split_whitespace().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push_str(part);
    }
    output
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, S3Error> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| S3Error::Crypto("invalid HMAC key length".to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn signing_key(secret: &str, date_stamp: &str, region: &str) -> Result<Vec<u8>, S3Error> {
    let mut initial = String::with_capacity(4 + secret.len());
    initial.push_str("AWS4");
    initial.push_str(secret);
    let date_key = hmac_sha256(initial.as_bytes(), date_stamp.as_bytes())?;
    let region_key = hmac_sha256(&date_key, region.as_bytes())?;
    let service_key = hmac_sha256(&region_key, b"s3")?;
    hmac_sha256(&service_key, b"aws4_request")
}

fn signature_for(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<String, S3Error> {
    let signing_key = signing_key(secret_access_key, date_stamp, region)?;
    Ok(hex_encode(&hmac_sha256(
        &signing_key,
        string_to_sign.as_bytes(),
    )?))
}

fn now_utc() -> DateTime<Utc> {
    Utc::now()
}

struct RequestTimestamp {
    amz_date: String,
    date_stamp: String,
}

fn request_timestamp(now: DateTime<Utc>) -> RequestTimestamp {
    RequestTimestamp {
        amz_date: now.format("%Y%m%dT%H%M%SZ").to_string(),
        date_stamp: now.format("%Y%m%d").to_string(),
    }
}

fn host_header(host: &str, port: u16) -> String {
    if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn scope_for(date_stamp: &str, region: &str) -> String {
    format!("{date_stamp}/{region}/s3/aws4_request")
}

fn canonical_headers_text(canonical_headers: &BTreeMap<String, String>) -> String {
    let mut text = String::new();
    for (name, value) in canonical_headers {
        text.push_str(name);
        text.push(':');
        text.push_str(value);
        text.push('\n');
    }
    text
}

fn build_canonical_request(
    method: Method,
    path: &str,
    canonical_query: &str,
    canonical_headers: &BTreeMap<String, String>,
    signed_headers_text: &str,
    payload_hash: &str,
) -> String {
    let canonical_headers_text = canonical_headers_text(canonical_headers);
    let mut canonical_request = String::new();
    canonical_request.push_str(method.as_str());
    canonical_request.push('\n');
    canonical_request.push_str(path);
    canonical_request.push('\n');
    canonical_request.push_str(canonical_query);
    canonical_request.push('\n');
    canonical_request.push_str(&canonical_headers_text);
    canonical_request.push('\n');
    canonical_request.push_str(signed_headers_text);
    canonical_request.push('\n');
    canonical_request.push_str(payload_hash);
    canonical_request
}

fn string_to_sign(amz_date: &str, scope: &str, canonical_request: &str) -> String {
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let mut output = String::with_capacity(
        "AWS4-HMAC-SHA256\n".len()
            + amz_date.len()
            + 1
            + scope.len()
            + 1
            + canonical_request_hash.len(),
    );
    output.push_str("AWS4-HMAC-SHA256\n");
    output.push_str(amz_date);
    output.push('\n');
    output.push_str(scope);
    output.push('\n');
    output.push_str(&canonical_request_hash);
    output
}

fn authorization_header(
    access_key_id: &str,
    scope: &str,
    signed_headers_text: &str,
    signature: &str,
) -> String {
    let mut authorization = String::new();
    authorization.push_str("AWS4-HMAC-SHA256 Credential=");
    authorization.push_str(access_key_id);
    authorization.push('/');
    authorization.push_str(scope);
    authorization.push_str(", SignedHeaders=");
    authorization.push_str(signed_headers_text);
    authorization.push_str(", Signature=");
    authorization.push_str(signature);
    authorization
}

struct HttpRequestParts<'a> {
    method: Method,
    path: &'a str,
    canonical_query: &'a str,
    host_header: &'a str,
    amz_date: &'a str,
    payload_hash: &'a str,
    headers: &'a [(String, String)],
    body_length: usize,
    authorization: &'a str,
}

fn serialize_request(parts: &HttpRequestParts<'_>) -> String {
    let mut request = String::new();
    request.push_str(parts.method.as_str());
    request.push(' ');
    request.push_str(parts.path);
    if !parts.canonical_query.is_empty() {
        request.push('?');
        request.push_str(parts.canonical_query);
    }
    request.push_str(" HTTP/1.1\r\n");
    request.push_str("host: ");
    request.push_str(parts.host_header);
    request.push_str("\r\n");
    request.push_str("x-amz-date: ");
    request.push_str(parts.amz_date);
    request.push_str("\r\n");
    request.push_str("x-amz-content-sha256: ");
    request.push_str(parts.payload_hash);
    request.push_str("\r\n");
    for (name, value) in parts.headers {
        request.push_str(&name.to_ascii_lowercase());
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if parts.method.includes_content_length(parts.body_length) {
        request.push_str("content-length: ");
        let _ = write!(&mut request, "{}", parts.body_length);
        request.push_str("\r\n");
    }
    request.push_str("authorization: ");
    request.push_str(parts.authorization);
    request.push_str("\r\n");
    request.push_str("connection: close\r\n\r\n");
    request
}

fn parse_http_response(raw: &[u8]) -> Result<S3Response, S3Error> {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| S3Error::Protocol("response headers are not terminated".to_string()))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| S3Error::Protocol("response headers are not UTF-8".to_string()))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| S3Error::Protocol("missing status line".to_string()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| S3Error::Protocol(format!("malformed status line: {status_line}")))?
        .parse::<u16>()
        .map_err(|_| S3Error::Protocol(format!("invalid status code: {status_line}")))?;
    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| S3Error::Protocol(format!("malformed header: {line}")))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
        headers.push((name, value));
    }
    let body_bytes = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok(S3Response {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, S3Error> {
    let mut output = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| S3Error::Protocol("malformed chunked response".to_string()))?;
        let size_line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| S3Error::Protocol("non-UTF-8 chunk size".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line);
        let size = usize::from_str_radix(size_hex.trim(), 16)
            .map_err(|_| S3Error::Protocol(format!("invalid chunk size: {size_line}")))?;
        if size == 0 {
            break;
        }
        let rest = &input[line_end + 2..];
        if rest.len() < size + 2 {
            return Err(S3Error::Protocol("truncated chunk".to_string()));
        }
        output.extend_from_slice(&rest[..size]);
        input = &rest[size + 2..];
    }
    Ok(output)
}

fn xml_blocks(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        blocks.push(after_open[..end].to_string());
        rest = &after_open[end + close.len()..];
    }
    blocks
}

fn xml_values(xml: &str, tag: &str) -> Result<Vec<String>, S3Error> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let end = after_open
            .find(&close)
            .ok_or_else(|| S3Error::Xml(format!("missing closing tag {close}")))?;
        values.push(unescape_xml(&after_open[..end])?);
        rest = &after_open[end + close.len()..];
    }
    Ok(values)
}

fn first_xml_value(xml: &str, tag: &str) -> Result<String, S3Error> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml
        .find(&open)
        .ok_or_else(|| S3Error::Xml(format!("missing tag {open}")))?;
    let after_open = &xml[start + open.len()..];
    let end = after_open
        .find(&close)
        .ok_or_else(|| S3Error::Xml(format!("missing closing tag {close}")))?;
    unescape_xml(&after_open[..end])
}

fn unescape_xml(value: &str) -> Result<String, S3Error> {
    let mut output = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('&') {
        output.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(';') else {
            return Err(S3Error::Xml("unterminated XML entity".to_string()));
        };
        let entity = &after[1..end];
        match entity {
            "amp" => output.push('&'),
            "lt" => output.push('<'),
            "gt" => output.push('>'),
            "quot" => output.push('"'),
            "apos" => output.push('\''),
            less if less.starts_with("#34") => output.push('"'),
            less if less.starts_with("#x22") => output.push('"'),
            other => {
                return Err(S3Error::Xml(format!("unsupported XML entity: &{other};")));
            }
        }
        rest = &after[end + 1..];
    }
    output.push_str(rest);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_timestamp() -> DateTime<Utc> {
        let Ok(parsed) = DateTime::parse_from_rfc3339("2026-12-30T12:34:56Z") else {
            panic!("fixed test timestamp must parse");
        };
        parsed.with_timezone(&Utc)
    }

    fn test_client_with_endpoint(endpoint: &str) -> S3Client {
        let config = S3Config {
            endpoint: endpoint.to_string(),
            region: "us-east-1".to_string(),
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: "xfeat-test-s3-secret-key".to_string(),
            bucket: "test-bucket".to_string(),
        };
        let Ok(client) = S3Client::new(config) else {
            panic!("test S3 configuration must build a client");
        };
        client
    }

    fn test_client() -> S3Client {
        test_client_with_endpoint("http://s3.local:9000")
    }

    fn presigned_url_for(
        client: &S3Client,
        key: &str,
        expires: std::time::Duration,
        signed_headers: &[(&str, &str)],
    ) -> String {
        match client.presigned_put_url_at(fixed_timestamp(), key, expires, signed_headers) {
            Ok(url) => url,
            Err(error) => panic!("presigning must succeed: {error}"),
        }
    }

    #[test]
    fn header_auth_request_matches_known_answer_vector() {
        let client = test_client();
        let headers = vec![(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        )];
        let request = match client.build_signed_request(
            fixed_timestamp(),
            Method::Put,
            "/test-bucket/prefix/hello.txt",
            &[],
            &headers,
            b"hello world",
        ) {
            Ok(request) => request,
            Err(error) => panic!("signing must succeed: {error}"),
        };
        let expected_request = concat!(
            "PUT /test-bucket/prefix/hello.txt HTTP/1.1\r\n",
            "host: s3.local:9000\r\n",
            "x-amz-date: 20261230T123456Z\r\n",
            "x-amz-content-sha256: b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9\r\n",
            "content-type: application/octet-stream\r\n",
            "content-length: 11\r\n",
            "authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261230/us-east-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=047640465cb878bffb88b0fa05a0eeb2b6b7e05769ce295b165bf0ebc4f3c552\r\n",
            "connection: close\r\n\r\n",
        );
        assert_eq!(request, expected_request);

        let canonical_headers = BTreeMap::from([
            (
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("host".to_string(), "s3.local:9000".to_string()),
            (
                "x-amz-content-sha256".to_string(),
                "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9".to_string(),
            ),
            ("x-amz-date".to_string(), "20261230T123456Z".to_string()),
        ]);
        let canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello.txt",
            "",
            &canonical_headers,
            "content-type;host;x-amz-content-sha256;x-amz-date",
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        );
        let expected_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello.txt\n",
            "\n",
            "content-type:application/octet-stream\n",
            "host:s3.local:9000\n",
            "x-amz-content-sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9\n",
            "x-amz-date:20261230T123456Z\n",
            "\n",
            "content-type;host;x-amz-content-sha256;x-amz-date\n",
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        );
        assert_eq!(canonical_request, expected_canonical_request);
    }

    #[test]
    fn query_auth_presigned_url_matches_known_answer_vector() {
        let client = test_client();
        let signed_headers = [
            ("Content-Type", " application/octet-stream "),
            ("content-length", "11"),
        ];
        let url = match client.presigned_put_url_at(
            fixed_timestamp(),
            "prefix/hello world.txt",
            std::time::Duration::from_secs(900),
            &signed_headers,
        ) {
            Ok(url) => url,
            Err(error) => panic!("presigning must succeed: {error}"),
        };
        let expected_url = "http://s3.local:9000/test-bucket/prefix/hello%20world.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost&X-Amz-Signature=a7d13f762b26545d7207738d2faa439066c8c8792c096c7f11ae0bc229bb89d1";
        assert_eq!(url, expected_url);

        let canonical_headers = BTreeMap::from([
            ("content-length".to_string(), "11".to_string()),
            (
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("host".to_string(), "s3.local:9000".to_string()),
        ]);
        let canonical_query = concat!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20261230T123456Z",
            "&X-Amz-Expires=900",
            "&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost",
        );
        let canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello%20world.txt",
            canonical_query,
            &canonical_headers,
            "content-length;content-type;host",
            "UNSIGNED-PAYLOAD",
        );
        let expected_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello%20world.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost\n",
            "content-length:11\n",
            "content-type:application/octet-stream\n",
            "host:s3.local:9000\n",
            "\n",
            "content-length;content-type;host\n",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(canonical_request, expected_canonical_request);
    }

    #[test]
    fn presign_clamps_expiry_to_one_second_and_seven_days() {
        let client = test_client();
        let signed_headers = [
            ("Content-Type", " application/octet-stream "),
            ("content-length", "11"),
        ];
        let zero_expiry_url = presigned_url_for(
            &client,
            "prefix/hello world.txt",
            std::time::Duration::ZERO,
            &signed_headers,
        );
        assert_eq!(
            zero_expiry_url,
            "http://s3.local:9000/test-bucket/prefix/hello%20world.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=1&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost&X-Amz-Signature=358f9eb41c9a4cf731801f69cb7d81a5896425657dab0e528fab816e7982652c"
        );
        let clamped_expiry_url = presigned_url_for(
            &client,
            "prefix/hello world.txt",
            std::time::Duration::from_secs(604_801),
            &signed_headers,
        );
        assert_eq!(
            clamped_expiry_url,
            "http://s3.local:9000/test-bucket/prefix/hello%20world.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=604800&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost&X-Amz-Signature=00b45bb895ba0606162179d5bfc2fd1ded05ddb77d5351df97f0acb4a7f99351"
        );

        let canonical_headers = BTreeMap::from([
            ("content-length".to_string(), "11".to_string()),
            (
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("host".to_string(), "s3.local:9000".to_string()),
        ]);
        let zero_expiry_canonical_query = concat!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20261230T123456Z",
            "&X-Amz-Expires=1",
            "&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost",
        );
        let zero_expiry_canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello%20world.txt",
            zero_expiry_canonical_query,
            &canonical_headers,
            "content-length;content-type;host",
            "UNSIGNED-PAYLOAD",
        );
        let expected_zero_expiry_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello%20world.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=1&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost\n",
            "content-length:11\n",
            "content-type:application/octet-stream\n",
            "host:s3.local:9000\n",
            "\n",
            "content-length;content-type;host\n",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(
            zero_expiry_canonical_request,
            expected_zero_expiry_canonical_request
        );

        let clamped_expiry_canonical_query = concat!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20261230T123456Z",
            "&X-Amz-Expires=604800",
            "&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost",
        );
        let clamped_expiry_canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello%20world.txt",
            clamped_expiry_canonical_query,
            &canonical_headers,
            "content-length;content-type;host",
            "UNSIGNED-PAYLOAD",
        );
        let expected_clamped_expiry_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello%20world.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=604800&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost\n",
            "content-length:11\n",
            "content-type:application/octet-stream\n",
            "host:s3.local:9000\n",
            "\n",
            "content-length;content-type;host\n",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(
            clamped_expiry_canonical_request,
            expected_clamped_expiry_canonical_request
        );
    }

    #[test]
    fn presign_deduplicates_case_varied_signed_headers_and_keeps_host() {
        let client = test_client();
        let signed_headers = [
            ("Host", "s3.local:9000"),
            ("Content-Length", "11"),
            ("content-length", "11"),
        ];
        let url = presigned_url_for(
            &client,
            "prefix/hello world.txt",
            std::time::Duration::from_secs(900),
            &signed_headers,
        );
        assert_eq!(
            url,
            "http://s3.local:9000/test-bucket/prefix/hello%20world.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bhost&X-Amz-Signature=2a76ad0a69863d16ecbbb1c49c46a892499287c44f203efb5e9417342e3a76ac"
        );

        let canonical_headers = BTreeMap::from([
            ("content-length".to_string(), "11".to_string()),
            ("host".to_string(), "s3.local:9000".to_string()),
        ]);
        let canonical_query = concat!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20261230T123456Z",
            "&X-Amz-Expires=900",
            "&X-Amz-SignedHeaders=content-length%3Bhost",
        );
        let canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello%20world.txt",
            canonical_query,
            &canonical_headers,
            "content-length;host",
            "UNSIGNED-PAYLOAD",
        );
        let expected_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello%20world.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bhost\n",
            "content-length:11\n",
            "host:s3.local:9000\n",
            "\n",
            "content-length;host\n",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(canonical_request, expected_canonical_request);
    }

    #[test]
    fn presign_omits_default_port_80_from_host_header() {
        let client = test_client_with_endpoint("http://s3.local");
        let signed_headers = [
            ("Content-Type", " application/octet-stream "),
            ("content-length", "11"),
        ];
        let url = presigned_url_for(
            &client,
            "prefix/hello world.txt",
            std::time::Duration::from_secs(900),
            &signed_headers,
        );
        assert_eq!(
            url,
            "http://s3.local/test-bucket/prefix/hello%20world.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost&X-Amz-Signature=6b413883870f1d8a2a2aac0060a43fdb4092f2ef34d4450e63056f8d8a65413e"
        );

        let canonical_headers = BTreeMap::from([
            ("content-length".to_string(), "11".to_string()),
            (
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("host".to_string(), "s3.local".to_string()),
        ]);
        let canonical_query = concat!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20261230T123456Z",
            "&X-Amz-Expires=900",
            "&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost",
        );
        let canonical_request = build_canonical_request(
            Method::Put,
            "/test-bucket/prefix/hello%20world.txt",
            canonical_query,
            &canonical_headers,
            "content-length;content-type;host",
            "UNSIGNED-PAYLOAD",
        );
        let expected_canonical_request = concat!(
            "PUT\n",
            "/test-bucket/prefix/hello%20world.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261230%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261230T123456Z&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost\n",
            "content-length:11\n",
            "content-type:application/octet-stream\n",
            "host:s3.local\n",
            "\n",
            "content-length;content-type;host\n",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(canonical_request, expected_canonical_request);
    }

    #[test]
    fn encode_segment_handles_unreserved_space_slash_uppercase_hex_and_utf8() {
        let cases = [
            ("", ""),
            ("abcXYZ012-_.~", "abcXYZ012-_.~"),
            ("hello world", "hello%20world"),
            ("a/b", "a%2Fb"),
            ("!*'()", "%21%2A%27%28%29"),
            ("é", "%C3%A9"),
            ("\u{1F600}", "%F0%9F%98%80"),
        ];
        for (input, expected) in cases {
            assert_eq!(encode_segment(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn canonical_query_string_sorts_after_encoding() {
        assert_eq!(
            canonical_query_string(&[("b", "2"), ("a", "x y"), ("a", "1")]),
            "a=1&a=x%20y&b=2"
        );
        assert_eq!(
            canonical_query_string(&[("-", "1"), ("/", "2")]),
            "%2F=2&-=1"
        );
        assert_eq!(
            canonical_query_string(&[("list-type", "2"), ("prefix", "a b/")]),
            "list-type=2&prefix=a%20b%2F"
        );
    }

    #[test]
    fn collapse_whitespace_trims_and_squashes_runs() {
        assert_eq!(collapse_whitespace("  hello \t world \n"), "hello world");
        assert_eq!(collapse_whitespace("a   b\tc"), "a b c");
        assert_eq!(collapse_whitespace("   "), "");
        assert_eq!(collapse_whitespace("single"), "single");
    }

    #[test]
    fn method_as_str_returns_uppercase_http_verbs() {
        assert_eq!(Method::Get.as_str(), "GET");
        assert_eq!(Method::Put.as_str(), "PUT");
        assert_eq!(Method::Head.as_str(), "HEAD");
        assert_eq!(Method::Delete.as_str(), "DELETE");
    }

    #[test]
    fn content_length_is_always_sent_for_put_and_for_nonempty_bodies() {
        assert!(Method::Put.includes_content_length(0));
        assert!(Method::Put.includes_content_length(11));
        assert!(!Method::Get.includes_content_length(0));
        assert!(!Method::Head.includes_content_length(0));
        assert!(!Method::Delete.includes_content_length(0));
        assert!(Method::Get.includes_content_length(5));
        assert!(Method::Head.includes_content_length(5));
        assert!(Method::Delete.includes_content_length(5));
    }

    #[test]
    fn version_query_includes_subresource_and_optional_version_id() {
        assert!(version_query(None, None).is_empty());
        assert_eq!(version_query(None, Some("v1")), vec![("versionId", "v1")]);
        assert_eq!(
            version_query(Some("retention"), Some("v1")),
            vec![("retention", ""), ("versionId", "v1")]
        );
        assert_eq!(
            version_query(Some("legal-hold"), None),
            vec![("legal-hold", "")]
        );
    }
}
