use std::error::Error;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject,
};

use xfeat_secrets::dns::DestinationPolicy;
use xfeat_secrets::{
    CA_BUNDLE_ENV_VARS, CA_BUNDLE_FILE_NAME, CA_BUNDLE_MOUNT_PATH, EgressError, EphemeralCaMitm,
    IpResolver, ListenerBinding, ListenerKey, NoopEgressHooks, PeerIdentity, RunBindingConfig,
    RunCaAuthority, RunProxyConfig, RunProxyRuntime, SecretHeader, SecretProxyMode, SecretValue,
    SecretlessProxy, SocketDialer, TlsClient, TransportKind, TransportPeer, UpstreamTarget,
    materialize_ca_bundle,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const SECRET_A: &str = "sk-ant-test-fixture-only-mitm-a-0123456789";
const SECRET_B: &str = "sk-ant-test-fixture-only-mitm-b-0123456789";
const UPSTREAM_HOST: &str = "api.example.test";
const SECOND_HOST: &str = "svc.example.test";
const EXAMPLE_COM_IPV4: &str = "93.184.216.34";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

struct FixedResolver;

impl IpResolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
        EXAMPLE_COM_IPV4
            .parse::<IpAddr>()
            .map(|address| vec![address])
            .map_err(|error| EgressError::ResolveFailed(error.to_string()))
    }
}

struct LocalDialer {
    expected: SocketAddr,
    local: Option<SocketAddr>,
    calls: Arc<Mutex<Vec<SocketAddr>>>,
}

impl LocalDialer {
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

impl SocketDialer for LocalDialer {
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

struct AcceptAnyCert {
    certified: Arc<CertifiedKey>,
}

impl std::fmt::Debug for AcceptAnyCert {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AcceptAnyCert")
    }
}

impl ResolvesServerCert for AcceptAnyCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified.clone())
    }
}

#[allow(deprecated, clippy::type_complexity)]
fn spawn_tls_upstream(
    certificate_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    body: &str,
    expected_connections: usize,
) -> Result<(SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, JoinHandle<()>), TestError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = CertifiedKey::from_der(vec![certificate_der], key_der, &provider)?;
    let resolver = Arc::new(AcceptAnyCert {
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
    let response = response_ok(body);
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            if let Ok(connection) = ServerConnection::new(config.clone()) {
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

fn response_ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<Vec<u8>, TestError> {
    let mut buffer = Vec::new();
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(test_error("upstream connection closed before headers"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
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

fn binding(
    run_id: &str,
    binding_id: &str,
    peer_identity: PeerIdentity,
    host: &str,
    header: &str,
    secret: &str,
) -> Result<ListenerBinding, TestError> {
    Ok(ListenerBinding {
        run_id: run_id.to_string(),
        binding_id: binding_id.to_string(),
        fencing_token: "fence-1".to_string(),
        peer_identity,
        upstream: UpstreamTarget::https(host, 443)?,
        secret_id: format!("secret-{binding_id}"),
        secret_header: SecretHeader::new(header, "")?,
        secret: SecretValue::new(secret)?,
        allowed_methods: vec!["POST".to_string()],
        allowed_path_prefixes: vec!["/v1/messages".to_string()],
    })
}

fn peer_for(binding: &ListenerBinding) -> TransportPeer {
    TransportPeer {
        identity: binding.peer_identity.clone(),
        fencing_token: binding.fencing_token.clone(),
    }
}

fn guest_request(body: &str) -> String {
    format!(
        "POST /v1/messages HTTP/1.1\r\nHost: ignored.example\r\nAuthorization: Bearer guest-planted\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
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
            "{label} missing {needle:?}: {haystack}"
        )));
    }
    Ok(())
}

#[test]
fn materialize_ca_bundle_enforces_private_file_directory_and_cleanup() -> TestResult {
    let temp = tempfile::tempdir()?;
    let authority = RunCaAuthority::generate()?;
    let pem = authority.ca_bundle_pem().to_string();
    let debug = format!("{authority:?}");
    if !debug.contains("<redacted>") || debug.contains("PRIVATE KEY") {
        return Err(test_error(
            "RunCaAuthority Debug must not expose key material",
        ));
    }

    let created_directory = temp.path().join("created-ca");
    let bundle = materialize_ca_bundle(&created_directory, &pem)?;
    assert_eq!(bundle.path(), created_directory.join(CA_BUNDLE_FILE_NAME));
    let dir_metadata = std::fs::symlink_metadata(&created_directory)?;
    assert_eq!(dir_metadata.permissions().mode() & 0o777, 0o700);
    let file_metadata = std::fs::symlink_metadata(bundle.path())?;
    assert!(file_metadata.file_type().is_file());
    assert_eq!(file_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(bundle.path())?, pem);
    let parsed = CertificateDer::from_pem_slice(pem.as_bytes())?;
    assert!(!parsed.as_ref().is_empty());
    let bundle_path = bundle.path().to_path_buf();
    bundle.cleanup()?;
    assert!(std::fs::symlink_metadata(&bundle_path).is_err());
    assert!(std::fs::symlink_metadata(&created_directory).is_err());

    let second_authority = RunCaAuthority::generate()?;
    assert_ne!(second_authority.ca_bundle_pem(), pem);
    assert_eq!(
        authority.ca_certificate().as_ref(),
        CertificateDer::from_pem_slice(pem.as_bytes())?.as_ref()
    );

    let existing = temp.path().join("existing-ca");
    std::fs::create_dir(&existing)?;
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o700))?;
    let existing_bundle = materialize_ca_bundle(&existing, &pem)?;
    let existing_path = existing_bundle.path().to_path_buf();
    {
        let guard = existing_bundle;
        assert!(existing_path.exists());
        let duplicate = materialize_ca_bundle(&existing, &pem);
        assert!(duplicate.is_err(), "existing bundle file must be refused");
        drop(guard);
    }
    assert!(std::fs::symlink_metadata(&existing_path).is_err());
    assert!(
        existing_exists(&existing),
        "pre-existing caller-owned directory must remain"
    );

    let symlink_directory = temp.path().join("symlink-ca");
    std::os::unix::fs::symlink(&created_directory, &symlink_directory)?;
    let rejected_symlink = materialize_ca_bundle(&symlink_directory, &pem);
    assert!(rejected_symlink.is_err());

    let loose = temp.path().join("loose-ca");
    std::fs::create_dir(&loose)?;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755))?;
    let rejected_loose = materialize_ca_bundle(&loose, &pem);
    assert!(rejected_loose.is_err());

    let target = temp.path().join("target-file");
    std::fs::write(&target, b"do not overwrite")?;
    let symlink_dir = temp.path().join("symlink-file-ca");
    std::fs::create_dir(&symlink_dir)?;
    std::fs::set_permissions(&symlink_dir, std::fs::Permissions::from_mode(0o700))?;
    std::os::unix::fs::symlink(&target, symlink_dir.join(CA_BUNDLE_FILE_NAME))?;
    let rejected_file_symlink = materialize_ca_bundle(&symlink_dir, &pem);
    assert!(rejected_file_symlink.is_err());
    assert_eq!(std::fs::read(&target)?, b"do not overwrite");

    let rejected_empty = materialize_ca_bundle(&temp.path().join("empty-ca"), "");
    assert!(rejected_empty.is_err());
    Ok(())
}

fn existing_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn attempt_mitm_handshake(
    mitm: Arc<EphemeralCaMitm>,
    peer: TransportPeer,
    ca_certificate: CertificateDer<'static>,
    host: &str,
) -> Result<bool, TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = mitm.handle_connection(stream, &peer);
        }
    });
    let client_tls = TlsClient::with_roots(vec![ca_certificate])?;
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut tls = client_tls.connect(stream, host)?;
    let outcome = tls
        .conn
        .complete_io(&mut tls.sock)
        .map(|_| ())
        .map_err(|error| error.to_string());
    drop(tls);
    let _ = server.join();
    Ok(outcome.is_ok())
}

#[test]
fn shared_run_ca_issues_host_limited_leaves_for_each_binding() -> TestResult {
    let authority = RunCaAuthority::generate()?;
    let ca_certificate = authority.ca_certificate();
    let binding_a = binding(
        "run-ca",
        "binding-a",
        PeerIdentity::UnixGatewayUid(501),
        UPSTREAM_HOST,
        "x-api-key",
        SECRET_A,
    )?;
    let binding_b = binding(
        "run-ca",
        "binding-b",
        PeerIdentity::UnixGatewayUid(501),
        SECOND_HOST,
        "x-api-key",
        SECRET_B,
    )?;
    let proxy_a = Arc::new(SecretlessProxy::new(
        binding_a.clone(),
        Arc::new(FixedResolver),
        TlsClient::with_roots(Vec::new())?,
        LocalDialer::new(SocketAddr::new(EXAMPLE_COM_IPV4.parse()?, 443), None),
    )?);
    let proxy_b = Arc::new(SecretlessProxy::new(
        binding_b.clone(),
        Arc::new(FixedResolver),
        TlsClient::with_roots(Vec::new())?,
        LocalDialer::new(SocketAddr::new(EXAMPLE_COM_IPV4.parse()?, 443), None),
    )?);
    let mitm_a = Arc::new(EphemeralCaMitm::with_authority(&authority, proxy_a)?);
    let mitm_b = Arc::new(EphemeralCaMitm::with_authority(&authority, proxy_b)?);
    assert_eq!(mitm_a.ca_bundle_pem(), authority.ca_bundle_pem());
    assert_eq!(mitm_b.ca_bundle_pem(), authority.ca_bundle_pem());
    assert_eq!(
        mitm_a.ca_bundle_pem(),
        mitm_b.ca_bundle_pem(),
        "both bindings share one per-run CA bundle"
    );

    assert!(
        attempt_mitm_handshake(
            mitm_a.clone(),
            peer_for(&binding_a),
            ca_certificate.clone(),
            UPSTREAM_HOST
        )?,
        "binding A must terminate TLS for its configured host"
    );
    assert!(
        !attempt_mitm_handshake(
            mitm_a.clone(),
            peer_for(&binding_a),
            ca_certificate.clone(),
            SECOND_HOST
        )?,
        "binding A must not issue a valid certificate for another host"
    );
    assert!(
        attempt_mitm_handshake(
            mitm_b.clone(),
            peer_for(&binding_b),
            ca_certificate.clone(),
            SECOND_HOST
        )?,
        "binding B must terminate TLS for its configured host"
    );
    assert!(
        !attempt_mitm_handshake(
            mitm_b.clone(),
            peer_for(&binding_b),
            ca_certificate,
            UPSTREAM_HOST
        )?,
        "binding B must not issue a valid certificate for another host"
    );

    let separate = RunCaAuthority::generate()?;
    let separate_bundle = separate.ca_bundle_pem();
    assert_ne!(separate_bundle, authority.ca_bundle_pem());
    assert!(
        !attempt_mitm_handshake(
            mitm_a,
            peer_for(&binding_a),
            separate.ca_certificate(),
            UPSTREAM_HOST
        )?,
        "a different run CA must not verify the first run's leaf"
    );
    Ok(())
}

#[allow(deprecated)]
fn unix_tls_request(
    socket_path: &Path,
    token: &str,
    host: &str,
    ca_certificate: CertificateDer<'static>,
    request: &str,
) -> Result<Vec<u8>, TestError> {
    let mut raw = UnixStream::connect(socket_path)?;
    raw.set_read_timeout(Some(Duration::from_secs(10)))?;
    raw.set_write_timeout(Some(Duration::from_secs(10)))?;
    raw.write_all(format!("XFEAT-GATEWAY-TOKEN {token}\n").as_bytes())?;
    raw.flush()?;

    let mut roots = RootCertStore::empty();
    roots.add(ca_certificate)?;
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_string())?;
    let connection = ClientConnection::new(Arc::new(config), server_name)?;
    let mut tls = StreamOwned::new(connection, raw);
    tls.write_all(request.as_bytes())?;
    tls.flush()?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response)?;
    Ok(response)
}

#[test]
fn run_proxy_runtime_shares_run_ca_across_mitm_bindings_and_cleans_up() -> TestResult {
    let temp = tempfile::tempdir()?;
    let gateway_directory = temp.path().join("gateway");
    let ca_directory = temp.path().join("ca");

    let (upstream_ca, leaf_certificate, leaf_key) = generate_certificate(UPSTREAM_HOST)?;
    let body = r#"{"id":"msg_runtime_mitm"}"#;
    let (upstream_address, requests, upstream_handle) =
        spawn_tls_upstream(leaf_certificate, leaf_key, body, 2)?;
    let expected_dial = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = LocalDialer::new(expected_dial, Some(upstream_address));
    let destination = DestinationPolicy::strict_global();

    let binding_a = binding(
        "run-mitm",
        "binding-a",
        PeerIdentity::IsolatedGatewayToken("mitm-token-a".to_string()),
        UPSTREAM_HOST,
        "x-api-key",
        SECRET_A,
    )?;
    let binding_b = binding(
        "run-mitm",
        "binding-b",
        PeerIdentity::IsolatedGatewayToken("mitm-token-b".to_string()),
        UPSTREAM_HOST,
        "x-secret-key",
        SECRET_B,
    )?;
    let runtime = RunProxyRuntime::prepare_run(RunProxyConfig {
        run_id: "run-mitm".to_string(),
        bindings: vec![
            RunBindingConfig {
                binding: binding_a.clone(),
                mode: SecretProxyMode::EphemeralCaMitm,
                transport: TransportKind::UnixGateway {
                    directory: gateway_directory.clone(),
                    socket_name: "a.sock".to_string(),
                },
            },
            RunBindingConfig {
                binding: binding_b.clone(),
                mode: SecretProxyMode::EphemeralCaMitm,
                transport: TransportKind::UnixGateway {
                    directory: gateway_directory.clone(),
                    socket_name: "b.sock".to_string(),
                },
            },
        ],
        ca_bundle_directory: Some(ca_directory.clone()),
        destination_policy: destination.clone(),
        resolver: Arc::new(FixedResolver),
        tls: TlsClient::with_roots(vec![upstream_ca])?,
        dialer: dialer.clone(),
        hooks: Arc::new(NoopEgressHooks),
    })?;
    let bundle_path = runtime
        .ca_bundle_path()
        .ok_or_else(|| test_error("runtime must expose materialized CA bundle path"))?
        .to_path_buf();
    assert_eq!(bundle_path, ca_directory.join(CA_BUNDLE_FILE_NAME));
    let pem = std::fs::read_to_string(&bundle_path)?;
    let guest_ca = CertificateDer::from_pem_slice(pem.as_bytes())?;
    assert_eq!(
        std::fs::symlink_metadata(&ca_directory)?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&bundle_path)?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(runtime.ca_bundle_pem().is_some());
    assert_eq!(CA_BUNDLE_MOUNT_PATH, "/run/xfeat/ca-bundle.pem");
    assert_eq!(CA_BUNDLE_ENV_VARS.len(), 3);

    let mut runtime = runtime;
    runtime.start()?;
    assert_eq!(
        runtime.active_keys(),
        vec![
            ListenerKey::new("run-mitm", "binding-a"),
            ListenerKey::new("run-mitm", "binding-b"),
        ]
    );
    assert!(runtime.start().is_err(), "repeated start must error");

    let socket_a = gateway_directory.join("a.sock");
    let socket_b = gateway_directory.join("b.sock");
    let request_body = r#"{"model":"claude-test","max_tokens":1}"#;
    let request = guest_request(request_body);
    let response_a = unix_tls_request(
        &socket_a,
        "mitm-token-a",
        UPSTREAM_HOST,
        guest_ca.clone(),
        &request,
    )?;
    let response_b =
        unix_tls_request(&socket_b, "mitm-token-b", UPSTREAM_HOST, guest_ca, &request)?;
    let response_text_a = String::from_utf8_lossy(&response_a);
    let response_text_b = String::from_utf8_lossy(&response_b);
    assert_contains(&response_text_a, "HTTP/1.1 200 OK", "MITM response A")?;
    assert_contains(&response_text_a, body, "MITM response A")?;
    assert_contains(&response_text_b, "HTTP/1.1 200 OK", "MITM response B")?;
    assert_contains(&response_text_b, body, "MITM response B")?;
    assert_absent(&response_a, SECRET_A, "MITM response A")?;
    assert_absent(&response_a, SECRET_B, "MITM response A")?;
    assert_absent(&response_b, SECRET_A, "MITM response B")?;
    assert_absent(&response_b, SECRET_B, "MITM response B")?;

    let _ = upstream_handle.join();
    let recorded = requests
        .lock()
        .map_err(|_| test_error("poisoned request log"))?;
    if recorded.len() != 2 {
        return Err(test_error(format!(
            "expected two upstream requests, got {}",
            recorded.len()
        )));
    }
    let mut saw_a = false;
    let mut saw_b = false;
    for request in recorded.iter() {
        let text = String::from_utf8_lossy(request);
        assert_absent(request, "guest-planted", "upstream request")?;
        assert_contains(
            &text,
            &format!("Host: {UPSTREAM_HOST}\r\n"),
            "upstream request",
        )?;
        if text.contains(&format!("x-api-key: {SECRET_A}\r\n")) {
            saw_a = true;
            assert_absent(request, SECRET_B, "upstream request A")?;
        } else if text.contains(&format!("x-secret-key: {SECRET_B}\r\n")) {
            saw_b = true;
            assert_absent(request, SECRET_A, "upstream request B")?;
        } else {
            return Err(test_error(
                "upstream request missing expected injected header",
            ));
        }
    }
    assert!(saw_a && saw_b, "both bindings must reach the upstream");
    drop(recorded);
    assert_eq!(dialer.calls(), vec![expected_dial, expected_dial]);

    runtime.stop()?;
    runtime.stop()?;
    assert!(runtime.active_keys().is_empty());
    assert!(std::fs::symlink_metadata(&bundle_path).is_err());
    assert!(std::fs::symlink_metadata(&ca_directory).is_err());
    assert!(std::fs::symlink_metadata(&socket_a).is_err());
    assert!(std::fs::symlink_metadata(&socket_b).is_err());
    assert!(std::fs::symlink_metadata(&gateway_directory).is_err());
    assert!(UnixStream::connect(&socket_a).is_err());
    Ok(())
}

#[test]
fn run_proxy_runtime_rejects_invalid_mitm_configuration() -> TestResult {
    let temp = tempfile::tempdir()?;
    let binding = binding(
        "run-invalid",
        "binding-a",
        PeerIdentity::IsolatedGatewayToken("token".to_string()),
        UPSTREAM_HOST,
        "x-api-key",
        SECRET_A,
    )?;
    let config = RunProxyConfig {
        run_id: "run-invalid".to_string(),
        bindings: vec![RunBindingConfig {
            binding: binding.clone(),
            mode: SecretProxyMode::EphemeralCaMitm,
            transport: TransportKind::UnixGateway {
                directory: temp.path().join("gateway"),
                socket_name: "a.sock".to_string(),
            },
        }],
        ca_bundle_directory: None,
        destination_policy: DestinationPolicy::strict_global(),
        resolver: Arc::new(FixedResolver),
        tls: TlsClient::with_roots(Vec::new())?,
        dialer: LocalDialer::new(SocketAddr::new(EXAMPLE_COM_IPV4.parse()?, 443), None),
        hooks: Arc::new(NoopEgressHooks),
    };
    assert!(RunProxyRuntime::prepare_run(config).is_err());

    let duplicate_config = RunProxyConfig {
        run_id: "run-invalid".to_string(),
        bindings: vec![
            RunBindingConfig {
                binding: binding.clone(),
                mode: SecretProxyMode::BaseUrlRewrite,
                transport: TransportKind::UnixGateway {
                    directory: temp.path().join("gateway"),
                    socket_name: "same.sock".to_string(),
                },
            },
            RunBindingConfig {
                binding,
                mode: SecretProxyMode::BaseUrlRewrite,
                transport: TransportKind::UnixGateway {
                    directory: temp.path().join("gateway"),
                    socket_name: "same.sock".to_string(),
                },
            },
        ],
        ca_bundle_directory: None,
        destination_policy: DestinationPolicy::strict_global(),
        resolver: Arc::new(FixedResolver),
        tls: TlsClient::with_roots(Vec::new())?,
        dialer: LocalDialer::new(SocketAddr::new(EXAMPLE_COM_IPV4.parse()?, 443), None),
        hooks: Arc::new(NoopEgressHooks),
    };
    assert!(RunProxyRuntime::prepare_run(duplicate_config).is_err());
    Ok(())
}

#[test]
fn run_proxy_runtime_stop_propagates_ca_cleanup_error() -> TestResult {
    let temp = tempfile::tempdir()?;
    let ca_directory = temp.path().join("ca");
    let binding = binding(
        "run-stop-error",
        "binding-a",
        PeerIdentity::IsolatedGatewayToken("token".to_string()),
        UPSTREAM_HOST,
        "x-api-key",
        SECRET_A,
    )?;
    let mut runtime = RunProxyRuntime::prepare_run(RunProxyConfig {
        run_id: "run-stop-error".to_string(),
        bindings: vec![RunBindingConfig {
            binding,
            mode: SecretProxyMode::EphemeralCaMitm,
            transport: TransportKind::UnixGateway {
                directory: temp.path().join("gateway"),
                socket_name: "a.sock".to_string(),
            },
        }],
        ca_bundle_directory: Some(ca_directory.clone()),
        destination_policy: DestinationPolicy::strict_global(),
        resolver: Arc::new(FixedResolver),
        tls: TlsClient::with_roots(Vec::new())?,
        dialer: LocalDialer::new(SocketAddr::new(EXAMPLE_COM_IPV4.parse()?, 443), None),
        hooks: Arc::new(NoopEgressHooks),
    })?;
    let bundle_path = runtime
        .ca_bundle_path()
        .ok_or_else(|| test_error("runtime must expose materialized CA bundle path"))?
        .to_path_buf();
    std::fs::remove_file(&bundle_path)?;
    std::fs::write(&bundle_path, b"replacement")?;
    let error = runtime
        .stop()
        .err()
        .ok_or_else(|| test_error("stop must propagate CA cleanup error"))?;
    assert!(matches!(error, xfeat_secrets::ListenerError::Egress(_)));
    assert_eq!(std::fs::read(&bundle_path)?, b"replacement");
    std::fs::remove_file(&bundle_path)?;
    std::fs::remove_dir(&ca_directory)?;
    Ok(())
}

#[test]
fn materialize_ca_bundle_cleanup_refuses_replaced_path() -> TestResult {
    let temp = tempfile::tempdir()?;
    let authority = RunCaAuthority::generate()?;
    let directory = temp.path().join("created-ca");
    let bundle = materialize_ca_bundle(&directory, authority.ca_bundle_pem())?;
    let path = bundle.path().to_path_buf();
    std::fs::remove_file(&path)?;
    std::fs::write(&path, b"replacement")?;
    let cleanup = bundle.cleanup();
    assert!(
        cleanup.is_err(),
        "cleanup must refuse a path whose inode changed"
    );
    assert_eq!(std::fs::read(&path)?, b"replacement");
    std::fs::remove_file(&path)?;
    std::fs::remove_dir(&directory)?;
    Ok(())
}
