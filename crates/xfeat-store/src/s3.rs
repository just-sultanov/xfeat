//! Minimal AWS SigV4 S3 client over plain HTTP for the pinned SeaweedFS spike.
//!
//! Production `xfeat-store` will use `object_store` with TLS (XF-17/XF-60);
//! this prototype keeps the cryptographic signing and the Object Lock /
//! versioning API explicit so the XF-9 spike can verify WORM semantics.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type HmacSha256 = Hmac<Sha256>;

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
        let mut extra: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        extra.push((
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ));
        self.send("PUT", &self.object_path(key), &[], &extra, body)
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
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let host_header = if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let path = self.object_path(key);
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let expires_seconds = expires.as_secs().clamp(1, 604_800);
        let mut query: Vec<(String, String)> = vec![
            (
                "X-Amz-Algorithm".to_string(),
                "AWS4-HMAC-SHA256".to_string(),
            ),
            (
                "X-Amz-Credential".to_string(),
                format!("{}/{scope}", self.config.access_key_id),
            ),
            ("X-Amz-Date".to_string(), amz_date.clone()),
            ("X-Amz-Expires".to_string(), expires_seconds.to_string()),
            ("X-Amz-SignedHeaders".to_string(), {
                let mut names = vec!["host".to_string()];
                for (name, _) in signed_headers {
                    let lower = name.to_ascii_lowercase();
                    if !names.contains(&lower) {
                        names.push(lower);
                    }
                }
                names.sort();
                names.join(";")
            }),
        ];
        query.sort();
        let canonical_query = query
            .iter()
            .map(|(key, value)| format!("{}={}", encode_segment(key), encode_segment(value)))
            .collect::<Vec<_>>()
            .join("&");
        let signed_headers_text = query
            .iter()
            .find(|(key, _)| key == "X-Amz-SignedHeaders")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let mut canonical_headers: BTreeMap<String, String> = BTreeMap::new();
        canonical_headers.insert("host".to_string(), host_header.clone());
        for (name, value) in signed_headers {
            canonical_headers.insert(name.to_ascii_lowercase(), collapse_whitespace(value.trim()));
        }
        let canonical_headers_text: String = canonical_headers
            .iter()
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect();
        let canonical_request = format!(
            "PUT\n{path}\n{canonical_query}\n{canonical_headers_text}\n{signed_headers_text}\nUNSIGNED-PAYLOAD"
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = signing_key(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
        )?;
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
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
        self.send("PUT", &object_path(bucket, key), &[], &extra, body)
            .await
    }

    pub async fn get_object(&self, key: &str) -> Result<S3Response, S3Error> {
        self.expect_ok(
            self.send("GET", &self.object_path(key), &[], &[], &[])
                .await?,
        )
    }

    pub async fn get_object_in_bucket(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<S3Response, S3Error> {
        let query = version_id
            .map(|version_id| vec![("versionId", version_id)])
            .unwrap_or_default();
        self.expect_ok(
            self.send("GET", &object_path(bucket, key), &query, &[], &[])
                .await?,
        )
    }

    pub async fn get_object_in_bucket_optional(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<S3Response>, S3Error> {
        let query = version_id
            .map(|version_id| vec![("versionId", version_id)])
            .unwrap_or_default();
        let response = self
            .send("GET", &object_path(bucket, key), &query, &[], &[])
            .await?;
        if response.status == 404 {
            return Ok(None);
        }
        self.expect_ok(response).map(Some)
    }

    pub async fn head_object(&self, key: &str) -> Result<S3Response, S3Error> {
        self.expect_ok(
            self.send("HEAD", &self.object_path(key), &[], &[], &[])
                .await?,
        )
    }

    pub async fn head_object_in_bucket(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<S3Response, S3Error> {
        let query = version_id
            .map(|version_id| vec![("versionId", version_id)])
            .unwrap_or_default();
        self.expect_ok(
            self.send("HEAD", &object_path(bucket, key), &query, &[], &[])
                .await?,
        )
    }

    pub async fn delete_object(&self, key: &str) -> Result<S3Response, S3Error> {
        self.send("DELETE", &self.object_path(key), &[], &[], &[])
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
        self.send(
            "DELETE",
            &object_path(bucket, key),
            &[("versionId", version_id)],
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
        let response = self.expect_ok(
            self.send(
                "GET",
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
        let response = self.expect_ok(
            self.send(
                "GET",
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
        let response = self.expect_ok(
            self.send(
                "GET",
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
        let response = self.expect_ok(
            self.send(
                "GET",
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
        let mut query = vec![("retention", "")];
        if let Some(version_id) = version_id {
            query.push(("versionId", version_id));
        }
        let response = self.expect_ok(
            self.send("GET", &self.object_path(key), &query, &[], &[])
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
        let mut query = vec![("legal-hold", "")];
        if let Some(version_id) = version_id {
            query.push(("versionId", version_id));
        }
        let response = self.expect_ok(
            self.send("GET", &self.object_path(key), &query, &[], &[])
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
            "PUT",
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
            "PUT",
            &self.object_path(key),
            &[("legal-hold", "")],
            &[("content-type".to_string(), "application/xml".to_string())],
            body.as_bytes(),
        )
        .await
    }

    fn expect_ok(&self, response: S3Response) -> Result<S3Response, S3Error> {
        if (200..300).contains(&response.status) {
            Ok(response)
        } else {
            Err(S3Error::Http {
                status: response.status,
                body: response.body_text(),
            })
        }
    }

    fn object_path(&self, key: &str) -> String {
        object_path(&self.config.bucket, key)
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<S3Response, S3Error> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = sha256_hex(body);
        let host_header = if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };

        let mut canonical_headers = BTreeMap::new();
        canonical_headers.insert("host".to_string(), host_header.clone());
        canonical_headers.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        canonical_headers.insert("x-amz-date".to_string(), amz_date.clone());
        for (name, value) in headers {
            canonical_headers.insert(name.to_ascii_lowercase(), collapse_whitespace(value.trim()));
        }
        let signed_headers: Vec<String> = canonical_headers.keys().cloned().collect();
        let signed_headers_text = signed_headers.join(";");
        let canonical_headers_text: String = canonical_headers
            .iter()
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect();
        let canonical_query = canonical_query_string(query);
        let canonical_request = format!(
            "{method}\n{path}\n{canonical_query}\n{canonical_headers_text}\n{signed_headers_text}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = signing_key(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
        )?;
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers_text}, Signature={signature}",
            self.config.access_key_id
        );

        let mut request = format!("{method} {path}");
        if !canonical_query.is_empty() {
            request.push('?');
            request.push_str(&canonical_query);
        }
        request.push_str(" HTTP/1.1\r\n");
        request.push_str(&format!("host: {host_header}\r\n"));
        request.push_str(&format!("x-amz-date: {amz_date}\r\n"));
        request.push_str(&format!("x-amz-content-sha256: {payload_hash}\r\n"));
        for (name, value) in headers {
            request.push_str(&format!("{}: {}\r\n", name.to_ascii_lowercase(), value));
        }
        if !body.is_empty() || method == "PUT" || method == "POST" {
            request.push_str(&format!("content-length: {}\r\n", body.len()));
        }
        request.push_str(&format!("authorization: {authorization}\r\n"));
        request.push_str("connection: close\r\n\r\n");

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
}

fn object_path(bucket: &str, key: &str) -> String {
    let encoded_key: Vec<String> = key.split('/').map(encode_segment).collect();
    format!("/{}/{}", encode_segment(bucket), encoded_key.join("/"))
}

fn encode_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn canonical_query_string(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(key, value)| (encode_segment(key), encode_segment(value)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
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
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes())?;
    let region_key = hmac_sha256(&date_key, region.as_bytes())?;
    let service_key = hmac_sha256(&region_key, b"s3")?;
    hmac_sha256(&service_key, b"aws4_request")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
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
