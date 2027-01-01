use std::error::Error;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use xfeat_secrets::{
    CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, EgressError, EgressRequestHooks, EphemeralCaMitm,
    IpResolver, ListenerBinding, PeerIdentity, RequestMetadata, ResponseMetadata, SecretHeader,
    SecretValue, SecretlessProxy, SocketDialer, TlsClient, TransportPeer, UpstreamTarget,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const TEST_SECRET: &str = "sk-ant-test-fixture-only-0123456789abcdef";
/// Legacy public IPv4 address of `example.com` (the IANA example domain).
///
/// It is used only as the scripted DNS answer for the allowed upstream test:
/// `MappingDialer` asserts the proxy dials this pinned numeric address and
/// redirects the connection to the local loopback TLS mock, so no packet is
/// ever sent to this third-party address.
const EXAMPLE_COM_IPV4: &str = "93.184.216.34";
const UPSTREAM_HOST: &str = "api.anthropic.com";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn generate_certificate(
    server_name: &str,
) -> Result<
    (
        CertificateDer<'static>,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ),
    TestError,
> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec![server_name.to_string()])?;
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    Ok((ca_cert.der().clone(), leaf_cert.der().clone(), key_der))
}

#[derive(Debug, Default)]
struct UpstreamRecord {
    requests: Vec<Vec<u8>>,
    sni: Vec<Option<String>>,
}

#[derive(Default)]
struct ResolverCalls {
    hosts: Vec<String>,
}

struct ScriptedResolver {
    answers: Mutex<Vec<Vec<IpAddr>>>,
    calls: Arc<Mutex<ResolverCalls>>,
}

impl ScriptedResolver {
    fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers),
            calls: Arc::new(Mutex::new(ResolverCalls::default())),
        })
    }

    fn call_count(&self) -> usize {
        self.calls
            .lock()
            .map(|calls| calls.hosts.len())
            .unwrap_or(0)
    }
}

impl IpResolver for ScriptedResolver {
    fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
        let mut calls = self
            .calls
            .lock()
            .map_err(|_| EgressError::ResolveFailed("poisoned calls".to_string()))?;
        calls.hosts.push(host.to_string());
        let mut answers = self
            .answers
            .lock()
            .map_err(|_| EgressError::ResolveFailed("poisoned resolver".to_string()))?;
        if answers.is_empty() {
            return Err(EgressError::NoGlobalAddress);
        }
        Ok(answers.remove(0))
    }
}

struct MappingDialer {
    expected: SocketAddr,
    local: Option<SocketAddr>,
    calls: Arc<Mutex<Vec<SocketAddr>>>,
}

impl MappingDialer {
    fn new(expected: SocketAddr, local: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            expected,
            local,
            calls: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn calls(&self) -> Vec<SocketAddr> {
        self.calls
            .lock()
            .map(|calls| calls.clone())
            .unwrap_or_default()
    }
}

impl SocketDialer for MappingDialer {
    fn connect(&self, address: SocketAddr, timeout: Duration) -> Result<TcpStream, EgressError> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(address);
        }
        if address != self.expected {
            return Err(EgressError::ConnectFailed(format!(
                "unexpected dial target {address}"
            )));
        }
        let Some(local) = self.local else {
            return Err(EgressError::ConnectFailed("dialer blocked".to_string()));
        };
        TcpStream::connect_timeout(&local, timeout)
            .map_err(|error| EgressError::ConnectFailed(error.to_string()))
    }
}

struct RecordingResolver {
    certified: Arc<CertifiedKey>,
    sni: Arc<Mutex<Vec<Option<String>>>>,
}

impl fmt::Debug for RecordingResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordingResolver")
    }
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Ok(mut sni) = self.sni.lock() {
            sni.push(client_hello.server_name().map(str::to_string));
        }
        Some(self.certified.clone())
    }
}

type UpstreamHandle = (SocketAddr, Arc<Mutex<UpstreamRecord>>, JoinHandle<()>);

#[allow(deprecated)]
fn spawn_tls_upstream(
    certificate_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    response: Vec<u8>,
    expected_connections: usize,
) -> Result<UpstreamHandle, TestError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = CertifiedKey::from_der(vec![certificate_der], key_der, &provider)?;
    let record = Arc::new(Mutex::new(UpstreamRecord::default()));
    let sni = Arc::new(Mutex::new(Vec::new()));
    let resolver = Arc::new(RecordingResolver {
        certified: Arc::new(certified),
        sni: sni.clone(),
    });
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let response = Arc::new(response);
    let record_for_thread = record.clone();
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(connection) = ServerConnection::new(config.clone()) else {
                break;
            };
            let mut tls = StreamOwned::new(connection, stream);
            let request = match read_http_request(&mut tls) {
                Ok(request) => request,
                Err(_) => {
                    // TLS handshake/certificate mismatch or client abort.
                    if let Ok(mut sni_state) = sni.lock()
                        && let Ok(mut record_state) = record_for_thread.lock()
                    {
                        for value in sni_state.drain(..) {
                            record_state.sni.push(value);
                        }
                    }
                    continue;
                }
            };
            if let Ok(mut record_state) = record_for_thread.lock() {
                record_state.requests.push(request);
            }
            let _ = tls.write_all(&response);
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
        if let (Ok(mut sni_state), Ok(mut record_state)) = (sni.lock(), record_for_thread.lock()) {
            for value in sni_state.drain(..) {
                record_state.sni.push(value);
            }
        }
    });
    Ok((address, record, handle))
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<Vec<u8>, TestError> {
    let mut buffer = Vec::new();
    let mut header_end = None;
    while header_end.is_none() {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(test_error("upstream connection closed before headers"));
        }
        buffer.extend_from_slice(&chunk[..read]);
        header_end = buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| position + 4);
    }
    let header_end = header_end.ok_or_else(|| test_error("missing header end"))?;
    let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
    let mut content_length = 0usize;
    for line in headers.split("\r\n") {
        if let Some(value) = line.strip_prefix("content-length:") {
            content_length = value.trim().parse::<usize>()?;
        }
    }
    while buffer.len() < header_end + content_length {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(test_error("upstream connection closed before body"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Ok(buffer)
}

fn response_ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn sample_binding(
    host: &str,
    secret_header: &str,
    secret_prefix: &str,
) -> Result<ListenerBinding, TestError> {
    Ok(ListenerBinding {
        run_id: "run-xf6".to_string(),
        binding_id: "binding-anthropic".to_string(),
        fencing_token: "fence-epoch-7".to_string(),
        peer_identity: PeerIdentity::VsockGuestCid(1450570227),
        upstream: UpstreamTarget::https(host, 443)?,
        secret_id: "secret-xf6".to_string(),
        secret_header: SecretHeader::new(secret_header, secret_prefix)?,
        secret: SecretValue::new(TEST_SECRET)?,
        allowed_methods: vec!["POST".to_string()],
        allowed_path_prefixes: vec!["/v1/messages".to_string()],
    })
}

fn sample_peer() -> TransportPeer {
    TransportPeer {
        identity: PeerIdentity::VsockGuestCid(1450570227),
        fencing_token: "fence-epoch-7".to_string(),
    }
}

fn spawn_proxy_listener(
    proxy: Arc<SecretlessProxy>,
    peer: TransportPeer,
    expected_connections: usize,
) -> Result<(SocketAddr, JoinHandle<()>), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = proxy.handle_connection(stream, &peer);
                }
                Err(_) => break,
            }
        }
    });
    Ok((address, handle))
}

fn guest_request(proxy_address: SocketAddr, raw_request: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut stream = TcpStream::connect(proxy_address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(raw_request)?;
    stream.flush()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}

fn assert_contains(haystack: &str, needle: &str, label: &str) -> TestResult {
    if !haystack.contains(needle) {
        return Err(test_error(format!(
            "{label} missing {needle:?}:\n{haystack}"
        )));
    }
    Ok(())
}

fn assert_absent(haystack: &[u8], needle: &str, label: &str) -> TestResult {
    if haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
    {
        return Err(test_error(format!(
            "{label} unexpectedly contains {needle:?}"
        )));
    }
    Ok(())
}

fn anthropic_guest_request() -> Vec<u8> {
    let body =
        r#"{"model":"claude-test","max_tokens":1,"messages":[{"role":"user","content":"ping"}]}"#;
    format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 169.254.169.254\r\nAuthorization: Bearer guest-planted-token\r\nx-api-key: guest-planted-key\r\nProxy-Authorization: Basic guest-planted\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn anthropic_base_url_rewrite_injects_api_key_without_raw_key_in_guest() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let response_body = r#"{"id":"msg_test","type":"message","content":[]}"#;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(response_body),
        1,
    )?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));

    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;

    let request = anthropic_guest_request();
    assert_absent(&request, TEST_SECRET, "guest request")?;
    let response = guest_request(proxy_address, &request)?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "guest response")?;
    assert_contains(&response_text, "msg_test", "guest response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;

    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error(format!(
            "expected one upstream request, got {}",
            record.requests.len()
        )));
    }
    let upstream_request = &record.requests[0];
    let upstream_text = String::from_utf8_lossy(upstream_request);
    let expected_header = format!("x-api-key: {TEST_SECRET}\r\n");
    assert_contains(&upstream_text, &expected_header, "upstream request")?;
    assert_contains(
        &upstream_text,
        "POST /v1/messages HTTP/1.1\r\n",
        "upstream request",
    )?;
    assert_contains(
        &upstream_text,
        "Host: api.anthropic.com\r\n",
        "upstream request",
    )?;
    assert_contains(
        &upstream_text,
        "anthropic-version: 2023-06-01\r\n",
        "upstream request",
    )?;
    let api_key_occurrences = upstream_text.matches("x-api-key:").count();
    if api_key_occurrences != 1 {
        return Err(test_error(format!(
            "expected one injected x-api-key header, got {api_key_occurrences}"
        )));
    }
    for planted in [
        "guest-planted-token",
        "guest-planted-key",
        "Basic guest-planted",
    ] {
        assert_absent(upstream_request, planted, "upstream request")?;
    }
    if record.sni != vec![Some(UPSTREAM_HOST.to_string())] {
        return Err(test_error(format!(
            "unexpected SNI record: {:?}",
            record.sni
        )));
    }
    if dialer.calls() != vec![expected_dial] {
        return Err(test_error(format!(
            "unexpected dial calls: {:?}",
            dialer.calls()
        )));
    }
    if resolver.call_count() != 1 {
        return Err(test_error(format!(
            "expected one DNS resolution per connection, got {}",
            resolver.call_count()
        )));
    }

    println!(
        "xf6: base_url_rewrite host={UPSTREAM_HOST} pinned_ip={EXAMPLE_COM_IPV4} sni={UPSTREAM_HOST} \
         injected_header=x-api-key guest_auth_headers_stripped=true raw_key_in_guest_request=false \
         raw_key_in_guest_response=false redirects_followed=0"
    );
    Ok(())
}

#[test]
fn dns_rebinding_to_metadata_and_mapped_ipv6_is_blocked() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(r#"{"id":"msg_first","ok":true}"#),
        1,
    )?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let metadata_ip: IpAddr = "169.254.169.254".parse()?;
    let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse()?;
    let resolver = ScriptedResolver::new(vec![
        vec![global_ip],
        vec![metadata_ip],
        vec![mapped_loopback],
    ]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));

    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 3)?;

    let first = guest_request(proxy_address, &anthropic_guest_request())?;
    let second = guest_request(proxy_address, &anthropic_guest_request())?;
    let third = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let first_text = String::from_utf8_lossy(&first);
    let second_text = String::from_utf8_lossy(&second);
    let third_text = String::from_utf8_lossy(&third);
    assert_contains(&first_text, "HTTP/1.1 200 OK", "first guest response")?;
    assert_contains(
        &second_text,
        "HTTP/1.1 502 Bad Gateway",
        "second guest response",
    )?;
    assert_contains(&second_text, "non_global_address", "second guest response")?;
    assert_contains(&second_text, "169.254.169.254", "second guest response")?;
    assert_contains(
        &third_text,
        "HTTP/1.1 502 Bad Gateway",
        "third guest response",
    )?;
    assert_contains(&third_text, "non_global_address", "third guest response")?;
    for response in [&first, &second, &third] {
        assert_absent(response, TEST_SECRET, "guest response")?;
    }
    if dialer.calls() != vec![expected_dial] {
        return Err(test_error(format!(
            "rebinding must not dial non-global target: {:?}",
            dialer.calls()
        )));
    }
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error(format!(
            "rebinding must not reach upstream twice: {}",
            record.requests.len()
        )));
    }
    if resolver.call_count() != 3 {
        return Err(test_error(format!(
            "DNS must be re-resolved on every connection, got {}",
            resolver.call_count()
        )));
    }

    println!(
        "xf6: dns_rebinding resolution_count={} allowed_global_pins=1 blocked_metadata_169.254.169.254=true \
         blocked_mapped_ipv6=true dial_calls={} upstream_requests={}",
        resolver.call_count(),
        dialer.calls().len(),
        record.requests.len()
    );
    Ok(())
}

#[test]
fn http_redirect_to_internal_ip_is_blocked_without_following() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let redirect_response = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (upstream_address, record, upstream_handle) =
        spawn_tls_upstream(leaf_der.clone(), key_der.clone_key(), redirect_response, 1)?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));

    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;

    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 502 Bad Gateway", "guest response")?;
    assert_contains(
        &response_text,
        "upstream_redirect_blocked",
        "guest response",
    )?;
    assert_absent(&response, TEST_SECRET, "guest response")?;
    if dialer.calls() != vec![expected_dial] {
        return Err(test_error(format!(
            "redirect target must not be dialed: {:?}",
            dialer.calls()
        )));
    }
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error(format!(
            "redirect must not cause a second upstream request: {}",
            record.requests.len()
        )));
    }

    println!(
        "xf6: redirect blocked=true upstream_status=302 location_host=169.254.169.254 \
         followed=false dial_calls={} upstream_requests={}",
        dialer.calls().len(),
        record.requests.len()
    );
    Ok(())
}

#[test]
fn certificate_and_binding_mismatches_are_rejected() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate("wrong.example")?;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(r#"{"id":"should_not_arrive"}"#),
        1,
    )?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(
        &response_text,
        "HTTP/1.1 502 Bad Gateway",
        "cert mismatch response",
    )?;
    assert_contains(&response_text, "tls_failed", "cert mismatch response")?;
    assert_absent(&response, TEST_SECRET, "cert mismatch response")?;
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if !record.requests.is_empty() {
        return Err(test_error(format!(
            "certificate mismatch must not send an upstream request: {}",
            record.requests.len()
        )));
    }

    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let dialer = MappingDialer::new(expected_dial, None);
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(Vec::new())?,
        dialer.clone(),
    )?);
    let wrong_peer = TransportPeer {
        identity: PeerIdentity::VsockGuestCid(1450570228),
        fencing_token: "fence-epoch-7".to_string(),
    };
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, wrong_peer, 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(
        &response_text,
        "HTTP/1.1 403 Forbidden",
        "binding mismatch response",
    )?;
    assert_contains(
        &response_text,
        "binding_mismatch",
        "binding mismatch response",
    )?;
    assert_absent(&response, TEST_SECRET, "binding mismatch response")?;
    if resolver.call_count() != 0 || !dialer.calls().is_empty() {
        return Err(test_error(
            "binding mismatch must be rejected before DNS and dial",
        ));
    }

    let stale_fence_peer = TransportPeer {
        identity: PeerIdentity::VsockGuestCid(1450570227),
        fencing_token: "fence-epoch-6".to_string(),
    };
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let dialer = MappingDialer::new(expected_dial, None);
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(Vec::new())?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, stale_fence_peer, 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(
        &response_text,
        "HTTP/1.1 403 Forbidden",
        "stale fence response",
    )?;
    assert_contains(&response_text, "fencing token", "stale fence response")?;
    if resolver.call_count() != 0 || !dialer.calls().is_empty() {
        return Err(test_error(
            "stale fencing token must be rejected before DNS and dial",
        ));
    }

    println!(
        "xf6: tls_cert_hostname_mismatch_blocked=true upstream_requests=0 \
         binding_peer_mismatch_rejected=true stale_fencing_token_rejected=true \
         pre_dns_rejections=2"
    );
    Ok(())
}

#[test]
fn compressed_and_chunked_upstream_echoes_are_rejected() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let expected_dial = SocketAddr::new(global_ip, 443);
    // Real gzip stream (mtime 0) whose decompressed body is
    // `{"echo":"sk-ant-test-fixture-only-0123456789abcdef"}`.
    const GZIP_CANARY_BODY: [u8; 72] = [
        31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 171, 86, 74, 77, 206, 200, 87, 178, 82, 42, 206, 214,
        77, 204, 43, 209, 45, 73, 45, 46, 209, 77, 203, 172, 40, 41, 45, 74, 213, 205, 207, 203,
        169, 212, 53, 48, 52, 50, 54, 49, 53, 51, 183, 176, 76, 76, 74, 78, 73, 77, 83, 170, 5, 0,
        21, 189, 130, 253, 52, 0, 0, 0,
    ];
    let mut gzip_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        GZIP_CANARY_BODY.len()
    )
    .into_bytes();
    gzip_response.extend_from_slice(&GZIP_CANARY_BODY);
    let chunked_response = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Connection: close\r\n\r\n",
        "7\r\nsk-ant-\r\n",
        "12\r\ntest-fixture-only-\r\n",
        "10\r\n0123456789abcdef\r\n",
        "0\r\n\r\n"
    )
    .as_bytes()
    .to_vec();
    let responses = [gzip_response, chunked_response];
    for response in responses {
        let (upstream_address, record, upstream_handle) =
            spawn_tls_upstream(leaf_der.clone(), key_der.clone_key(), response, 1)?;
        let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
        let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
        let proxy = Arc::new(SecretlessProxy::new(
            sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
            resolver,
            TlsClient::with_roots(vec![ca_der.clone()])?,
            dialer,
        )?);
        let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
        let request = b"POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\nAccept-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}";
        let response = guest_request(proxy_address, request)?;
        let _ = proxy_handle.join();
        let _ = upstream_handle.join();
        let response_text = String::from_utf8_lossy(&response);
        assert_contains(
            &response_text,
            "HTTP/1.1 502 Bad Gateway",
            "encoded echo response",
        )?;
        assert_contains(
            &response_text,
            "secret_leak_blocked",
            "encoded echo response",
        )?;
        assert_absent(&response, TEST_SECRET, "encoded echo guest response")?;
        let record = record.lock().map_err(|_| test_error("poisoned record"))?;
        if record.requests.len() != 1 {
            return Err(test_error("expected one upstream request"));
        }
        let upstream_text = String::from_utf8_lossy(&record.requests[0]).to_ascii_lowercase();
        if upstream_text.contains("accept-encoding") {
            return Err(test_error(
                "guest accept-encoding must be stripped before upstream",
            ));
        }
    }
    Ok(())
}

#[test]
fn rejected_encoded_response_with_canary_in_remainder_does_not_leak_to_guest() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let expected_dial = SocketAddr::new(global_ip, 443);
    let responses = [
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{TEST_SECRET}"
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n{TEST_SECRET}"
        ),
    ];
    for response in responses {
        let (upstream_address, _record, upstream_handle) = spawn_tls_upstream(
            leaf_der.clone(),
            key_der.clone_key(),
            response.into_bytes(),
            1,
        )?;
        let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
        let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
        let proxy = Arc::new(SecretlessProxy::new(
            sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
            resolver,
            TlsClient::with_roots(vec![ca_der.clone()])?,
            dialer,
        )?);
        let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
        let response = guest_request(proxy_address, &anthropic_guest_request())?;
        let _ = proxy_handle.join();
        let _ = upstream_handle.join();
        let response_text = String::from_utf8_lossy(&response);
        assert_contains(
            &response_text,
            "HTTP/1.1 502 Bad Gateway",
            "encoded rejection response",
        )?;
        assert_contains(
            &response_text,
            "secret_leak_blocked",
            "encoded rejection response",
        )?;
        assert_absent(&response, TEST_SECRET, "encoded rejection guest response")?;
    }
    Ok(())
}

#[test]
fn malformed_upstream_status_line_injection_is_rejected_without_guest_leak() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let expected_dial = SocketAddr::new(global_ip, 443);
    let malformed_response = concat!(
        "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 0\r\nConnection: close\r\n\r\n",
        "7\r\nsk-ant-\r\n",
        "12\r\ntest-fixture-only-\r\n",
        "10\r\n0123456789abcdef\r\n",
        "0\r\n\r\n"
    )
    .as_bytes()
    .to_vec();
    let (upstream_address, _record, upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, malformed_response, 1)?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver,
        TlsClient::with_roots(vec![ca_der])?,
        dialer,
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let request =
        b"POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 2\r\n\r\n{}";
    let response = guest_request(proxy_address, request)?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(
        &response_text,
        "HTTP/1.1 502 Bad Gateway",
        "malformed upstream response",
    )?;
    assert_contains(
        &response_text,
        "invalid_upstream_response",
        "malformed upstream response",
    )?;
    assert_absent(&response, TEST_SECRET, "malformed upstream guest response")?;
    assert_absent(
        &response,
        "Transfer-Encoding",
        "malformed upstream injected header",
    )?;
    Ok(())
}

#[test]
fn partial_request_is_rejected_within_absolute_deadline() -> TestResult {
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let expected_dial = SocketAddr::new(global_ip, 443);
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let dialer = MappingDialer::new(expected_dial, None);
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver,
        TlsClient::with_roots(Vec::new())?,
        dialer,
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let mut stream = TcpStream::connect(proxy_address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let started = std::time::Instant::now();
    stream.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\n")?;
    stream.flush()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let elapsed = started.elapsed();
    let _ = proxy_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(
        &response_text,
        "HTTP/1.1 400 Bad Request",
        "timed out request response",
    )?;
    assert_contains(
        &response_text,
        "invalid_request",
        "timed out request response",
    )?;
    if elapsed > Duration::from_secs(7) {
        return Err(test_error(format!(
            "partial request deadline took {elapsed:?}"
        )));
    }
    Ok(())
}

#[test]
fn upstream_response_echoing_secret_is_blocked() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let leaked_body = format!(r#"{{"error":"echo","key":"{TEST_SECRET}"}}"#);
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(&leaked_body),
        1,
    )?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 502 Bad Gateway", "leak response")?;
    assert_contains(&response_text, "secret_leak_blocked", "leak response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error("expected one upstream request"));
    }
    println!("xf6: response_secret_leak_blocked=true raw_key_in_guest_response=false");
    Ok(())
}

fn spawn_mitm_listener(
    mitm: Arc<EphemeralCaMitm>,
    peer: TransportPeer,
    expected_connections: usize,
) -> Result<(SocketAddr, JoinHandle<()>), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = mitm.handle_connection(stream, &peer);
                }
                Err(_) => break,
            }
        }
    });
    Ok((address, handle))
}

#[test]
fn optional_ephemeral_ca_mitm_terminates_and_still_injects_header() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let response_body = r#"{"id":"msg_mitm","type":"message","content":[]}"#;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(response_body),
        1,
    )?;

    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver.clone(),
        TlsClient::with_roots(vec![ca_der])?,
        dialer.clone(),
    )?);
    let mitm = Arc::new(EphemeralCaMitm::new(proxy)?);
    let ca_bundle = mitm.ca_bundle_pem().to_string();
    if !ca_bundle.starts_with("-----BEGIN CERTIFICATE-----") {
        return Err(test_error("ephemeral CA bundle is not PEM"));
    }
    if CA_BUNDLE_MOUNT_PATH != "/run/xfeat/ca-bundle.pem" {
        return Err(test_error("unexpected CA bundle mount path"));
    }
    for expected_env in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"] {
        if !CA_BUNDLE_ENV_VARS.contains(&expected_env) {
            return Err(test_error(format!("missing CA env {expected_env}")));
        }
    }

    let (mitm_address, mitm_handle) = spawn_mitm_listener(mitm, sample_peer(), 1)?;

    let ca_certificates: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca_bundle.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let guest_tls = TlsClient::with_roots(ca_certificates)?;
    let guest_tcp = TcpStream::connect(mitm_address)?;
    guest_tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    guest_tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut guest_tls_stream = guest_tls.connect(guest_tcp, UPSTREAM_HOST)?;
    let request = anthropic_guest_request();
    guest_tls_stream.write_all(&request)?;
    guest_tls_stream.flush()?;
    let mut response = Vec::new();
    guest_tls_stream.read_to_end(&mut response)?;
    let _ = mitm_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "MITM guest response")?;
    assert_contains(&response_text, "msg_mitm", "MITM guest response")?;
    assert_absent(&response, TEST_SECRET, "MITM guest response")?;
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error("expected one MITM upstream request"));
    }
    let upstream_text = String::from_utf8_lossy(&record.requests[0]);
    assert_contains(
        &upstream_text,
        &format!("x-api-key: {TEST_SECRET}\r\n"),
        "MITM upstream request",
    )?;
    for planted in ["guest-planted-token", "guest-planted-key"] {
        assert_absent(&record.requests[0], planted, "MITM upstream request")?;
    }
    if dialer.calls() != vec![expected_dial] {
        return Err(test_error(format!(
            "unexpected MITM dial calls: {:?}",
            dialer.calls()
        )));
    }

    println!(
        "xf6: ephemeral_ca_mitm ca_bundle=mounted-ro ca_env_forwarded={} \
         guest_tls_terminated=true upstream_header_injected=true raw_key_in_guest=false",
        CA_BUNDLE_ENV_VARS.len()
    );
    Ok(())
}

struct DenyHook;

impl EgressRequestHooks for DenyHook {
    fn before_request(&self, _metadata: &RequestMetadata) -> Result<(), EgressError> {
        Err(EgressError::RequestDenied)
    }
}

struct RecordingHook {
    before: Mutex<Vec<RequestMetadata>>,
    after: Mutex<Vec<ResponseMetadata>>,
}

impl RecordingHook {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            before: Mutex::new(Vec::new()),
            after: Mutex::new(Vec::new()),
        })
    }
}

impl EgressRequestHooks for RecordingHook {
    fn before_request(&self, metadata: &RequestMetadata) -> Result<(), EgressError> {
        if let Ok(mut before) = self.before.lock() {
            before.push(metadata.clone());
        }
        Ok(())
    }

    fn after_response(&self, metadata: &ResponseMetadata) {
        if let Ok(mut after) = self.after.lock() {
            after.push(metadata.clone());
        }
    }
}

#[test]
fn request_hook_denial_blocks_before_resolution_and_dial() -> TestResult {
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let dialer = MappingDialer::new(SocketAddr::new(global_ip, 443), None);
    let proxy = Arc::new(
        SecretlessProxy::new(
            sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
            resolver.clone(),
            TlsClient::with_roots(Vec::new())?,
            dialer.clone(),
        )?
        .with_hooks(Arc::new(DenyHook)),
    );
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 502 Bad Gateway", "deny response")?;
    assert_contains(&response_text, "request_denied", "deny response")?;
    assert_absent(&response, TEST_SECRET, "deny response")?;
    if resolver.call_count() != 0 {
        return Err(test_error("denied request must not resolve DNS"));
    }
    if !dialer.calls().is_empty() {
        return Err(test_error("denied request must not dial upstream"));
    }
    Ok(())
}

#[test]
fn request_hooks_receive_non_secret_metadata_around_successful_response() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let response_body = r#"{"id":"msg_hook","type":"message"}"#;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(response_body),
        1,
    )?;
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let hook = RecordingHook::new();
    let proxy = Arc::new(
        SecretlessProxy::new(
            sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
            resolver,
            TlsClient::with_roots(vec![ca_der])?,
            dialer.clone(),
        )?
        .with_hooks(hook.clone()),
    );
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let response = guest_request(proxy_address, &anthropic_guest_request())?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "guest response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;

    let before = hook
        .before
        .lock()
        .map_err(|_| test_error("poisoned hook"))?;
    if before.len() != 1 {
        return Err(test_error("before_request must be called once"));
    }
    assert_eq!(before[0].run_id, "run-xf6");
    assert_eq!(before[0].binding_id, "binding-anthropic");
    assert_eq!(before[0].secret_id, "secret-xf6");
    assert_eq!(before[0].upstream_host, UPSTREAM_HOST);
    assert_eq!(before[0].upstream_port, 443);
    assert_eq!(before[0].method, "POST");
    assert_eq!(before[0].path, "/v1/messages");
    let metadata_debug = format!("{:?}", before[0]);
    if metadata_debug.contains(TEST_SECRET) || metadata_debug.contains("guest-planted") {
        return Err(test_error(
            "hook metadata must not contain headers or secret",
        ));
    }
    let after = hook.after.lock().map_err(|_| test_error("poisoned hook"))?;
    if after.len() != 1 {
        return Err(test_error("after_response must be called once"));
    }
    assert_eq!(after[0].status, 200);
    assert_eq!(after[0].response_bytes, response_body.len());
    assert!(
        !format!("{:?}", after[0]).contains(TEST_SECRET),
        "response metadata must not contain the secret"
    );
    if dialer.calls() != vec![expected_dial] {
        return Err(test_error("unexpected dial calls"));
    }
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    assert_eq!(record.requests.len(), 1);
    Ok(())
}

#[test]
fn all_3xx_redirect_statuses_are_blocked_without_follow_or_second_dial() -> TestResult {
    for status in [300u16, 301, 302, 303, 304, 305, 306, 307, 308] {
        let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
        let redirect_response = format!(
            "HTTP/1.1 {status} Redirect\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let (upstream_address, record, upstream_handle) =
            spawn_tls_upstream(leaf_der.clone(), key_der.clone_key(), redirect_response, 1)?;
        let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
        let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
        let expected_dial = SocketAddr::new(global_ip, 443);
        let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
        let proxy = Arc::new(SecretlessProxy::new(
            sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
            resolver,
            TlsClient::with_roots(vec![ca_der])?,
            dialer.clone(),
        )?);
        let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
        let response = guest_request(proxy_address, &anthropic_guest_request())?;
        let _ = proxy_handle.join();
        let _ = upstream_handle.join();
        let response_text = String::from_utf8_lossy(&response);
        assert_contains(
            &response_text,
            "HTTP/1.1 502 Bad Gateway",
            "redirect response",
        )?;
        assert_contains(
            &response_text,
            "upstream_redirect_blocked",
            "redirect response",
        )?;
        assert_absent(&response, TEST_SECRET, "redirect response")?;
        if dialer.calls() != vec![expected_dial] {
            return Err(test_error(format!(
                "status {status} redirect must not dial a second target: {:?}",
                dialer.calls()
            )));
        }
        let record = record.lock().map_err(|_| test_error("poisoned record"))?;
        if record.requests.len() != 1 {
            return Err(test_error(format!(
                "status {status} redirect must not cause a second upstream request"
            )));
        }
    }
    Ok(())
}

#[test]
fn guest_header_case_variants_are_stripped_and_fixed_host_used() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let (upstream_address, record, upstream_handle) = spawn_tls_upstream(
        leaf_der.clone(),
        key_der.clone_key(),
        response_ok(r#"{"id":"msg_case"}"#),
        1,
    )?;
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver,
        TlsClient::with_roots(vec![ca_der])?,
        dialer,
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let request = b"POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\naUTHORIZATION: Bearer planted\r\nX-API-KEY: planted-case\r\nproxy-authorization: Basic planted\r\ncontent-length: 0\r\n\r\n";
    let response = guest_request(proxy_address, request)?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "guest response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;
    let record = record.lock().map_err(|_| test_error("poisoned record"))?;
    if record.requests.len() != 1 {
        return Err(test_error("expected one upstream request"));
    }
    let upstream_text = String::from_utf8_lossy(&record.requests[0]);
    assert_contains(
        &upstream_text,
        &format!("Host: {UPSTREAM_HOST}\r\n"),
        "upstream request",
    )?;
    assert_contains(
        &upstream_text,
        &format!("x-api-key: {TEST_SECRET}\r\n"),
        "upstream request",
    )?;
    for planted in ["evil.example", "planted", "planted-case"] {
        assert_absent(&record.requests[0], planted, "upstream request")?;
    }
    Ok(())
}

#[test]
fn malformed_and_over_limit_requests_are_rejected_without_secret_leak() -> TestResult {
    let global_ip: IpAddr = EXAMPLE_COM_IPV4.parse()?;
    let resolver = ScriptedResolver::new(vec![vec![global_ip]; 10]);
    let expected_dial = SocketAddr::new(global_ip, 443);
    let dialer = MappingDialer::new(expected_dial, None);
    let proxy = Arc::new(SecretlessProxy::new(
        sample_binding(UPSTREAM_HOST, "x-api-key", "")?,
        resolver,
        TlsClient::with_roots(Vec::new())?,
        dialer.clone(),
    )?);
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 13)?;

    let large_header = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "a".repeat(70 * 1024)
    );
    let large_body = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: x\r\ncontent-length: {}\r\n\r\n",
        8 * 1024 * 1024 + 1
    );
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            b"POST https://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages HTTP/1.1\r\nHost: x\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (large_body.into_bytes(), "invalid_request"),
        (large_header.into_bytes(), "invalid_request"),
        (
            b"GET /v1/messages HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            "method_not_allowed",
        ),
        (
            b"POST /v1/messagesevil HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n".to_vec(),
            "path_not_allowed",
        ),
        (
            b"POST /v1/messages/../admin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages/%2e%2e/admin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages/%2fadmin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages/%252e%252e/admin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages/%252fadmin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages/%255cadmin HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
        (
            b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nHost: b\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            "invalid_request",
        ),
    ];
    for (request, expected_code) in cases {
        let response = guest_request(proxy_address, &request)?;
        let response_text = String::from_utf8_lossy(&response);
        if !response_text.contains(expected_code) {
            return Err(test_error(format!(
                "expected {expected_code} in response:\n{response_text}"
            )));
        }
        assert_absent(&response, TEST_SECRET, "error response")?;
        if !response_text.starts_with("HTTP/1.1 4") && !response_text.starts_with("HTTP/1.1 502") {
            return Err(test_error(format!(
                "unexpected error status:\n{response_text}"
            )));
        }
    }
    let _ = proxy_handle.join();
    if !dialer.calls().is_empty() {
        return Err(test_error("rejected requests must not dial upstream"));
    }
    Ok(())
}
