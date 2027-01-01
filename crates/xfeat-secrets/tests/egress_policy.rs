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
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use xfeat_core::egress::{
    InternalEgressAllowlistEntry, MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS, PlatformEgressPolicy,
};
use xfeat_secrets::{
    DestinationPolicy, EgressError, IpResolver, ListenerBinding, PeerIdentity, SecretHeader,
    SecretValue, SecretlessProxy, SocketDialer, TlsClient, TransportPeer, UpstreamTarget,
    resolve_and_pin_with_policy,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const TEST_SECRET: &str = "sk-ant-test-fixture-only-0123456789abcdef";
const INTERNAL_HOST: &str = "api.internal.test";
const EXAMPLE_COM_IPV4: &str = "93.184.216.34";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

struct ScriptedResolver {
    answers: Mutex<Vec<Vec<IpAddr>>>,
    calls: Mutex<usize>,
}

impl ScriptedResolver {
    fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers),
            calls: Mutex::new(0),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.lock().map(|calls| *calls).unwrap_or(0)
    }
}

impl IpResolver for ScriptedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
        if let Ok(mut calls) = self.calls.lock() {
            *calls += 1;
        }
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
}

impl fmt::Debug for RecordingResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordingResolver")
    }
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified.clone())
    }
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

#[allow(deprecated, clippy::type_complexity)]
fn spawn_tls_upstream(
    certificate_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    response: Vec<u8>,
) -> Result<(SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, JoinHandle<()>), TestError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = CertifiedKey::from_der(vec![certificate_der], key_der, &provider)?;
    let resolver = Arc::new(RecordingResolver {
        certified: Arc::new(certified),
    });
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_for_thread = requests.clone();
    let handle = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            if let Ok(connection) = ServerConnection::new(config) {
                let mut tls = StreamOwned::new(connection, stream);
                if let Ok(request) = read_http_request(&mut tls) {
                    if let Ok(mut recorded) = requests_for_thread.lock() {
                        recorded.push(request);
                    }
                    let _ = tls.write_all(&response);
                    let _ = tls.flush();
                }
            }
        }
    });
    Ok((address, requests, handle))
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

fn sample_binding(host: &str) -> Result<ListenerBinding, TestError> {
    Ok(ListenerBinding {
        run_id: "run-policy".to_string(),
        binding_id: "binding-internal".to_string(),
        fencing_token: "fence-epoch-7".to_string(),
        peer_identity: PeerIdentity::VsockGuestCid(1450570227),
        upstream: UpstreamTarget::https(host, 443)?,
        secret_id: "secret-policy".to_string(),
        secret_header: SecretHeader::new("x-api-key", "")?,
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

fn guest_request(proxy_address: SocketAddr) -> Result<Vec<u8>, TestError> {
    let body =
        r#"{"model":"claude-test","max_tokens":1,"messages":[{"role":"user","content":"ping"}]}"#;
    let raw = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {INTERNAL_HOST}\r\nAuthorization: Bearer guest-planted\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(proxy_address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(raw.as_bytes())?;
    stream.flush()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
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

fn assert_contains(haystack: &str, needle: &str, label: &str) -> TestResult {
    if !haystack.contains(needle) {
        return Err(test_error(format!(
            "{label} missing {needle:?}:\n{haystack}"
        )));
    }
    Ok(())
}

fn ip(value: &str) -> Result<IpAddr, TestError> {
    Ok(value.parse::<IpAddr>()?)
}

fn allowlist_entry(hostname: &str, cidr: &str, port: u16) -> InternalEgressAllowlistEntry {
    InternalEgressAllowlistEntry {
        hostname: hostname.to_string(),
        pinned_ip_cidr: cidr.to_string(),
        port,
    }
}

fn policy_with_entry(
    hostname: &str,
    cidr: &str,
    port: u16,
) -> Result<DestinationPolicy, TestError> {
    let entries = vec![allowlist_entry(hostname, cidr, port)];
    Ok(DestinationPolicy::from_allowlist_entries(
        PlatformEgressPolicy::mandatory_only(),
        &entries,
    )?)
}

#[test]
fn policy_resolution_allows_matching_internal_allowlist_and_pins_internal_ip() -> TestResult {
    let policy = policy_with_entry(INTERNAL_HOST, "10.0.0.0/8", 443)?;
    let internal_ip = ip("10.0.0.5")?;
    let resolver = ScriptedResolver::new(vec![vec![internal_ip]]);
    let pinned = resolve_and_pin_with_policy(INTERNAL_HOST, 443, resolver.as_ref(), &policy)?;
    assert_eq!(pinned, internal_ip);
    assert_eq!(resolver.call_count(), 1);

    let upper = resolve_and_pin_with_policy(
        "API.INTERNAL.TEST",
        443,
        ScriptedResolver::new(vec![vec![internal_ip]]).as_ref(),
        &policy,
    )?;
    assert_eq!(upper, internal_ip);
    Ok(())
}

#[test]
fn policy_resolution_rejects_internal_host_port_or_cidr_mismatches() -> TestResult {
    let policy = policy_with_entry(INTERNAL_HOST, "10.0.0.0/8", 443)?;
    let internal_ip = ip("10.0.0.5")?;

    let wrong_host = resolve_and_pin_with_policy(
        "other.internal.test",
        443,
        ScriptedResolver::new(vec![vec![internal_ip]]).as_ref(),
        &policy,
    );
    assert!(
        matches!(wrong_host, Err(EgressError::NonGlobalAddress(ref address)) if address == "10.0.0.5")
    );

    let wrong_port = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        8443,
        ScriptedResolver::new(vec![vec![internal_ip]]).as_ref(),
        &policy,
    );
    assert!(matches!(wrong_port, Err(EgressError::NonGlobalAddress(_))));

    let outside_cidr = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![ip("192.168.5.5")?]]).as_ref(),
        &policy,
    );
    assert!(matches!(
        outside_cidr,
        Err(EgressError::NonGlobalAddress(_))
    ));

    let mapped_ipv6 = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![ip("::ffff:10.0.0.5")?]]).as_ref(),
        &policy,
    );
    assert!(matches!(mapped_ipv6, Err(EgressError::NonGlobalAddress(_))));

    for error in [wrong_host, wrong_port, outside_cidr, mapped_ipv6] {
        if let Err(error) = error {
            assert!(!error.to_string().contains(TEST_SECRET));
        }
    }
    Ok(())
}

#[test]
fn policy_resolution_rejects_whole_mixed_answer_set_without_pinning() -> TestResult {
    let policy = policy_with_entry(INTERNAL_HOST, "10.0.0.0/8", 443)?;
    let global = ip(EXAMPLE_COM_IPV4)?;
    let internal = ip("10.0.0.5")?;
    let denied_internal = ip("192.168.1.10")?;
    let metadata = ip("169.254.169.254")?;

    let mixed_global_non_global = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![global, denied_internal]]).as_ref(),
        &policy,
    );
    assert!(matches!(
        mixed_global_non_global,
        Err(EgressError::NonGlobalAddress(ref address)) if address == "192.168.1.10"
    ));

    let mixed_allowlisted_and_metadata = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![internal, metadata]]).as_ref(),
        &policy,
    );
    assert!(matches!(
        mixed_allowlisted_and_metadata,
        Err(EgressError::NonGlobalAddress(ref address)) if address == "169.254.169.254"
    ));

    let empty = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![]]).as_ref(),
        &policy,
    );
    assert!(matches!(empty, Err(EgressError::NoGlobalAddress)));
    Ok(())
}

#[test]
fn policy_resolution_re_resolves_each_call_and_blocks_rebinding() -> TestResult {
    let strict = DestinationPolicy::strict_global();
    let resolver = ScriptedResolver::new(vec![
        vec![ip(EXAMPLE_COM_IPV4)?],
        vec![ip("10.0.0.5")?],
        vec![ip("169.254.169.254")?],
    ]);
    assert_eq!(
        resolve_and_pin_with_policy(INTERNAL_HOST, 443, resolver.as_ref(), &strict)?,
        ip(EXAMPLE_COM_IPV4)?
    );
    let rebound = resolve_and_pin_with_policy(INTERNAL_HOST, 443, resolver.as_ref(), &strict);
    assert!(matches!(rebound, Err(EgressError::NonGlobalAddress(_))));
    let rebounded_metadata =
        resolve_and_pin_with_policy(INTERNAL_HOST, 443, resolver.as_ref(), &strict);
    assert!(matches!(
        rebounded_metadata,
        Err(EgressError::NonGlobalAddress(_))
    ));
    assert_eq!(resolver.call_count(), 3);
    Ok(())
}

#[test]
fn mandatory_denylist_wins_over_matching_internal_allowlist() -> TestResult {
    let cases = [
        ("0.0.0.0", "0.0.0.0/8"),
        ("100.100.100.200", "100.64.0.0/10"),
        ("127.0.0.1", "127.0.0.0/8"),
        ("169.254.169.254", "169.254.0.0/16"),
        ("192.88.99.1", "192.88.99.0/24"),
        ("64:ff9b::a9fe:a9fe", "64:ff9b::/96"),
        ("64:ff9b:1::1", "64:ff9b:1::/48"),
        ("2001::1", "2001::/32"),
        ("2002:a00:1::1", "2002::/16"),
        ("::", "::/128"),
        ("::1", "::1/128"),
        ("fe80::1", "fe80::/10"),
        ("fd00:ec2::254", "fd00:ec2::254/128"),
        ("::ffff:10.0.0.5", "::ffff:0:0/96"),
    ];
    assert_eq!(cases.len(), MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS.len());
    for (address, cidr) in cases {
        let policy = policy_with_entry(INTERNAL_HOST, cidr, 443)?;
        let result = resolve_and_pin_with_policy(
            INTERNAL_HOST,
            443,
            ScriptedResolver::new(vec![vec![ip(address)?]]).as_ref(),
            &policy,
        );
        assert!(
            matches!(result, Err(EgressError::PlatformDeniedAddress(_))),
            "{address} with allowlist {cidr} must be platform-denied: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn platform_denylist_beats_global_and_operator_allowlist_intersection_applies() -> TestResult {
    let operator_denied = "93.184.216.34/32";
    let platform = PlatformEgressPolicy::parse_config(Some(operator_denied), Some("10.5.0.0/16"))?;
    let entries = vec![
        allowlist_entry(INTERNAL_HOST, "10.0.0.0/8", 443),
        allowlist_entry("global.denied.test", "198.51.100.0/24", 443),
    ];
    let policy = DestinationPolicy::from_allowlist_entries(platform.clone(), &entries)?;

    let denied_global = resolve_and_pin_with_policy(
        "global.denied.test",
        443,
        ScriptedResolver::new(vec![vec![ip(EXAMPLE_COM_IPV4)?]]).as_ref(),
        &policy,
    );
    assert!(matches!(
        denied_global,
        Err(EgressError::PlatformDeniedAddress(_))
    ));

    let global_outside_operator_allowlist = resolve_and_pin_with_policy(
        "other.example.test",
        443,
        ScriptedResolver::new(vec![vec![ip("8.8.8.8")?]]).as_ref(),
        &policy,
    )?;
    assert_eq!(global_outside_operator_allowlist, ip("8.8.8.8")?);

    let internal_outside_operator_allowlist = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![ip("10.0.0.5")?]]).as_ref(),
        &policy,
    );
    assert!(matches!(
        internal_outside_operator_allowlist,
        Err(EgressError::PlatformDeniedAddress(_))
    ));

    let internal_inside_operator_allowlist = resolve_and_pin_with_policy(
        INTERNAL_HOST,
        443,
        ScriptedResolver::new(vec![vec![ip("10.5.1.9")?]]).as_ref(),
        &policy,
    )?;
    assert_eq!(internal_inside_operator_allowlist, ip("10.5.1.9")?);
    Ok(())
}

#[test]
fn proxy_allows_matching_internal_destination_without_exposing_secret() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(INTERNAL_HOST)?;
    let (upstream_address, requests, upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(r#"{"id":"msg_internal"}"#))?;
    let internal_ip = ip("10.0.0.5")?;
    let resolver = ScriptedResolver::new(vec![vec![internal_ip]]);
    let expected_dial = SocketAddr::new(internal_ip, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let policy = policy_with_entry(INTERNAL_HOST, "10.0.0.0/8", 443)?;
    let proxy = Arc::new(
        SecretlessProxy::new(
            sample_binding(INTERNAL_HOST)?,
            resolver.clone(),
            TlsClient::with_roots(vec![ca_der])?,
            dialer.clone(),
        )?
        .with_destination_policy(policy),
    );
    let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
    let response = guest_request(proxy_address)?;
    let _ = proxy_handle.join();
    let _ = upstream_handle.join();

    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "guest response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;
    assert_eq!(dialer.calls(), vec![expected_dial]);
    let recorded = requests
        .lock()
        .map_err(|_| test_error("poisoned requests"))?;
    assert_eq!(recorded.len(), 1);
    let upstream_text = String::from_utf8_lossy(&recorded[0]);
    assert_contains(
        &upstream_text,
        &format!("x-api-key: {TEST_SECRET}\r\n"),
        "upstream request",
    )?;
    assert_contains(
        &upstream_text,
        &format!("Host: {INTERNAL_HOST}\r\n"),
        "upstream request",
    )?;
    Ok(())
}

#[test]
fn proxy_blocks_platform_denied_and_mismatched_internal_destinations_before_dial() -> TestResult {
    let (ca_der, leaf_der, key_der) = generate_certificate(INTERNAL_HOST)?;
    let (upstream_address, _requests, _upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(r#"{"ok":true}"#))?;

    let cases = [
        (
            vec![allowlist_entry(INTERNAL_HOST, "169.254.0.0/16", 443)],
            "169.254.169.254",
            "platform_denied_address",
        ),
        (
            vec![allowlist_entry(INTERNAL_HOST, "10.0.0.0/8", 443)],
            "192.168.5.5",
            "non_global_address",
        ),
        (
            vec![allowlist_entry("other.internal.test", "10.0.0.0/8", 443)],
            "10.0.0.5",
            "non_global_address",
        ),
    ];
    for (entries, address, expected_code) in cases {
        let resolver = ScriptedResolver::new(vec![vec![ip(address)?]]);
        let dialer = MappingDialer::new(SocketAddr::new(ip(address)?, 443), Some(upstream_address));
        let policy = DestinationPolicy::from_allowlist_entries(
            PlatformEgressPolicy::mandatory_only(),
            &entries,
        )?;
        let proxy = Arc::new(
            SecretlessProxy::new(
                sample_binding(INTERNAL_HOST)?,
                resolver,
                TlsClient::with_roots(vec![ca_der.clone()])?,
                dialer.clone(),
            )?
            .with_destination_policy(policy),
        );
        let (proxy_address, proxy_handle) = spawn_proxy_listener(proxy, sample_peer(), 1)?;
        let response = guest_request(proxy_address)?;
        let _ = proxy_handle.join();
        let response_text = String::from_utf8_lossy(&response);
        assert_contains(&response_text, "HTTP/1.1 502 Bad Gateway", "guest response")?;
        assert_contains(&response_text, expected_code, "guest response")?;
        assert_absent(&response, TEST_SECRET, "guest response")?;
        assert!(dialer.calls().is_empty(), "blocked destination was dialed");
    }
    Ok(())
}
