use std::error::Error;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use xfeat_secrets::transport::TransportListener;
use xfeat_secrets::{
    DestinationPolicy, EgressError, EgressRequestHooks, IpResolver, ListenerBinding, ListenerError,
    ListenerKey, ListenerManager, NoopEgressHooks, PeerIdentity, ProxyFrontend, RunBindingPlan,
    SecretHeader, SecretValue, SecretlessProxy, SocketDialer, TlsClient, TransportError,
    TransportKind, TransportPeer, UnixGatewayListener, UpstreamTarget, bind_transport,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;
type TestResult2 = Result<RunBindingPlan, TestError>;

const TEST_SECRET: &str = "sk-ant-test-fixture-only-0123456789abcdef";
const UPSTREAM_HOST: &str = "api.example.test";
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

fn binding(
    run_id: &str,
    binding_id: &str,
    fencing_token: &str,
    peer_identity: PeerIdentity,
    secret_id: &str,
) -> Result<ListenerBinding, TestError> {
    Ok(ListenerBinding {
        run_id: run_id.to_string(),
        binding_id: binding_id.to_string(),
        fencing_token: fencing_token.to_string(),
        peer_identity,
        upstream: UpstreamTarget::https(UPSTREAM_HOST, 443)?,
        secret_id: secret_id.to_string(),
        secret_header: SecretHeader::new("x-api-key", "")?,
        secret: SecretValue::new(TEST_SECRET)?,
        allowed_methods: vec!["POST".to_string()],
        allowed_path_prefixes: vec!["/v1/messages".to_string()],
    })
}

fn proxy_for(
    binding: ListenerBinding,
    ca_der: CertificateDer<'static>,
    dialer: Arc<MappingDialer>,
) -> Result<Arc<SecretlessProxy>, TestError> {
    Ok(Arc::new(SecretlessProxy::new(
        binding,
        Arc::new(FixedResolver),
        TlsClient::with_roots(vec![ca_der])?,
        dialer,
    )?))
}

fn token_line(token: &str) -> String {
    format!("XFEAT-GATEWAY-TOKEN {token}\n")
}

fn unix_request(path: &Path, preface: &str, request: &str) -> Result<Vec<u8>, TestError> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(preface.as_bytes())?;
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}

/// Sends a request expected to be rejected before proxying. A peer that closes
/// after reading only the token preface leaves the request body unread, which
/// Linux reports to the writer as ECONNRESET/EPIPE while other Unix hosts
/// report EOF; both mean the connection was closed without a response.
fn unix_request_rejected(path: &Path, preface: &str, request: &str) -> Result<Vec<u8>, TestError> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let write_outcome = stream
        .write_all(preface.as_bytes())
        .and_then(|()| stream.write_all(request.as_bytes()))
        .and_then(|()| stream.flush());
    if let Err(error) = write_outcome
        && !matches!(
            error.kind(),
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
        )
    {
        return Err(Box::new(error));
    }
    let mut response = Vec::new();
    let mut buffer = [0u8; 256];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Box::new(error)),
        }
    }
    Ok(response)
}

fn assert_live_private_socket(path: &Path) -> TestResult {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(test_error(format!(
            "endpoint {} is not a Unix socket",
            path.display()
        )));
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(test_error(format!(
            "endpoint {} socket mode is not 0600",
            path.display()
        )));
    }
    // A stale socket path refuses connections; dropping the probe leaves the
    // accept loop with an immediate EOF/missing-token rejection.
    drop(UnixStream::connect(path)?);
    Ok(())
}

fn guest_request() -> String {
    let body =
        r#"{"model":"claude-test","max_tokens":1,"messages":[{"role":"user","content":"ping"}]}"#;
    format!(
        "POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer guest-planted\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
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
fn unix_gateway_listener_enforces_private_directory_and_socket_modes() -> TestResult {
    let temp = tempfile::tempdir()?;
    let missing = temp.path().join("created-private");
    let listener = UnixGatewayListener::bind(&missing, "egress.sock")?;
    let dir_metadata = std::fs::symlink_metadata(&missing)?;
    assert_eq!(dir_metadata.permissions().mode() & 0o777, 0o700);
    let socket_metadata = std::fs::symlink_metadata(listener.socket_path())?;
    assert_eq!(socket_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        listener.endpoint(),
        listener.socket_path().display().to_string()
    );

    let loose = temp.path().join("loose");
    std::fs::create_dir(&loose)?;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755))?;
    let rejected = UnixGatewayListener::bind(&loose, "egress.sock");
    assert!(matches!(
        rejected,
        Err(xfeat_secrets::TransportError::NotPrivateDirectory)
    ));

    let private = temp.path().join("private");
    std::fs::create_dir(&private)?;
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))?;
    let regular_file = private.join("egress.sock");
    std::fs::write(&regular_file, b"not a socket")?;
    let rejected_file = UnixGatewayListener::bind(&private, "egress.sock");
    assert!(matches!(
        rejected_file,
        Err(xfeat_secrets::TransportError::StaleSocketNotOwned)
    ));
    std::fs::remove_file(&regular_file)?;

    let stale = UnixListener::bind(private.join("stale.sock"))?;
    let stale_path = private.join("stale.sock");
    drop(stale);
    assert!(Path::new(&stale_path).exists());
    let listener = UnixGatewayListener::bind(&private, "stale.sock")?;
    let live_conflict = UnixGatewayListener::bind(&private, "stale.sock");
    assert!(
        matches!(
            live_conflict,
            Err(xfeat_secrets::TransportError::LiveSocketExists)
        ),
        "a live socket path must fail closed without unlinking the active listener"
    );
    let binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-1".to_string()),
        "secret-1",
    )?;
    // The live-conflict liveness probe queued a closed connection; reject it
    // without authorizing before the real token peer connects.
    let probe = listener.accept_authorized(&binding);
    assert!(matches!(
        probe,
        Err(xfeat_secrets::TransportError::TokenMissing)
    ));
    // Stale socket was replaced by a live listener that accepts a token peer.
    let mut client = UnixStream::connect(listener.socket_path())?;
    client.write_all(token_line("token-1").as_bytes())?;
    let accepted = listener.accept_authorized(&binding)?;
    assert_eq!(
        accepted.peer,
        TransportPeer {
            identity: PeerIdentity::IsolatedGatewayToken("token-1".to_string()),
            fencing_token: "fence-1".to_string(),
        }
    );
    assert_eq!(
        accepted.observation.observed_uid, None,
        "token peers must not fabricate an observed UID"
    );
    drop(accepted);
    drop(client);
    drop(listener);
    assert!(std::fs::symlink_metadata(&stale_path).is_err());
    assert!(std::fs::symlink_metadata(&private).is_err());

    let symlink_root = temp.path().join("symlink-root");
    std::os::unix::fs::symlink(&missing, &symlink_root)?;
    let rejected_symlink = UnixGatewayListener::bind(&symlink_root, "x.sock");
    assert!(matches!(
        rejected_symlink,
        Err(xfeat_secrets::TransportError::NotPrivateDirectory)
    ));
    Ok(())
}

#[test]
fn unix_gateway_listener_authorizes_tokens_and_owner_uid() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("gateway");
    let listener = UnixGatewayListener::bind(&directory, "egress.sock")?;
    let token_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("gateway-secret-token".to_string()),
        "secret-1",
    )?;

    let mut client = UnixStream::connect(listener.socket_path())?;
    client.write_all(token_line("wrong-token").as_bytes())?;
    let mismatch = listener.accept_authorized(&token_binding);
    assert!(matches!(
        mismatch,
        Err(xfeat_secrets::TransportError::TokenMismatch)
    ));
    if let Err(error) = mismatch {
        assert!(!error.to_string().contains("gateway-secret-token"));
        assert!(!error.to_string().contains("wrong-token"));
    }
    drop(client);

    let mut client = UnixStream::connect(listener.socket_path())?;
    client.write_all(b"not-the-prefix value\n")?;
    let malformed = listener.accept_authorized(&token_binding);
    assert!(matches!(
        malformed,
        Err(xfeat_secrets::TransportError::TokenMismatch)
    ));
    drop(client);

    let mut client = UnixStream::connect(listener.socket_path())?;
    client.write_all(&vec![b'a'; 300])?;
    let oversized = listener.accept_authorized(&token_binding);
    assert!(matches!(
        oversized,
        Err(xfeat_secrets::TransportError::TokenTooLong)
    ));
    drop(client);

    let client = UnixStream::connect(listener.socket_path())?;
    client.shutdown(std::net::Shutdown::Write)?;
    let missing = listener.accept_authorized(&token_binding);
    assert!(matches!(
        missing,
        Err(xfeat_secrets::TransportError::TokenMissing)
    ));
    drop(client);

    let uid_binding = binding(
        "run-1",
        "binding-uid",
        "fence-1",
        PeerIdentity::UnixGatewayUid(listener.owner_uid()),
        "secret-1",
    )?;
    #[cfg(target_os = "linux")]
    {
        let _client = UnixStream::connect(listener.socket_path())?;
        let accepted = listener.accept_authorized(&uid_binding)?;
        assert_eq!(
            accepted.peer.identity,
            PeerIdentity::UnixGatewayUid(listener.owner_uid())
        );
        assert_eq!(
            accepted.observation.observed_uid,
            Some(listener.owner_uid())
        );
        drop(accepted);
        drop(_client);

        let wrong_uid_binding = binding(
            "run-1",
            "binding-uid-wrong",
            "fence-1",
            PeerIdentity::UnixGatewayUid(listener.owner_uid().wrapping_add(1)),
            "secret-1",
        )?;
        let _client = UnixStream::connect(listener.socket_path())?;
        let denied = listener.accept_authorized(&wrong_uid_binding);
        assert!(matches!(
            denied,
            Err(xfeat_secrets::TransportError::PeerUnauthorized)
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _client = UnixStream::connect(listener.socket_path())?;
        let denied = listener.accept_authorized(&uid_binding);
        assert!(
            matches!(denied, Err(xfeat_secrets::TransportError::Unsupported(_))),
            "UnixGatewayUid must fail closed when kernel peer credentials are unavailable"
        );
    }
    Ok(())
}

#[test]
fn listener_manager_starts_dispatches_and_cleans_up_one_listener_per_binding() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("run-gateway");
    let listener = UnixGatewayListener::bind(&directory, "egress.sock")?;
    let socket_path = listener.socket_path().to_path_buf();
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let body = r#"{"id":"msg_listener"}"#;
    let (upstream_address, requests, upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(body))?;
    let expected_dial = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = MappingDialer::new(expected_dial, Some(upstream_address));
    let plan_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("listener-token".to_string()),
        "secret-1",
    )?;
    let proxy = proxy_for(plan_binding.clone(), ca_der, dialer.clone())?;
    let manager = ListenerManager::new();
    manager.start_binding(
        plan_binding,
        ProxyFrontend::BaseUrlRewrite(proxy),
        Box::new(listener),
    )?;
    let key = ListenerKey::new("run-1", "binding-1");
    assert_eq!(manager.active_keys(), vec![key.clone()]);
    assert_eq!(
        manager.binding_endpoint(&key),
        Some(socket_path.display().to_string())
    );

    let duplicate_listener = UnixGatewayListener::bind(&directory, "duplicate.sock")?;
    let duplicate_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("listener-token".to_string()),
        "secret-1",
    )?;
    let duplicate_proxy = proxy_for(
        duplicate_binding.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        dialer.clone(),
    )?;
    let duplicate = manager.start_binding(
        duplicate_binding,
        ProxyFrontend::BaseUrlRewrite(duplicate_proxy),
        Box::new(duplicate_listener),
    );
    assert!(matches!(duplicate, Err(ListenerError::DuplicateKey(_))));
    assert_eq!(manager.active_keys(), vec![key.clone()]);
    assert!(!directory.join("duplicate.sock").exists());

    let response = unix_request(
        &socket_path,
        &token_line("listener-token"),
        &guest_request(),
    )?;
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "guest response")?;
    assert_contains(&response_text, body, "guest response")?;
    assert_absent(&response, TEST_SECRET, "guest response")?;
    let _ = upstream_handle.join();
    assert_eq!(dialer.calls(), vec![expected_dial]);
    let recorded = requests
        .lock()
        .map_err(|_| test_error("poisoned requests"))?;
    if recorded.len() != 1 {
        return Err(test_error(format!(
            "expected one upstream request, got {}",
            recorded.len()
        )));
    }
    let upstream_text = String::from_utf8_lossy(&recorded[0]);
    assert_contains(
        &upstream_text,
        &format!("x-api-key: {TEST_SECRET}\r\n"),
        "upstream request",
    )?;
    assert_contains(
        &upstream_text,
        &format!("Host: {UPSTREAM_HOST}\r\n"),
        "upstream request",
    )?;
    assert_absent(&recorded[0], "guest-planted", "upstream request")?;
    drop(recorded);

    manager.stop_binding(&key)?;
    assert!(manager.active_keys().is_empty());
    assert!(std::fs::symlink_metadata(&socket_path).is_err());
    assert!(std::fs::symlink_metadata(&directory).is_err());
    assert!(UnixStream::connect(&socket_path).is_err());
    Ok(())
}

#[test]
fn listener_manager_isolates_bindings_and_runs() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("gateway");
    let (ca_a, leaf_a, key_a) = generate_certificate(UPSTREAM_HOST)?;
    let (ca_b, leaf_b, key_b) = generate_certificate(UPSTREAM_HOST)?;
    let body_a = r#"{"id":"msg_a"}"#;
    let body_b = r#"{"id":"msg_b"}"#;
    let (upstream_a, requests_a, handle_a) =
        spawn_tls_upstream(leaf_a, key_a, response_ok(body_a))?;
    let (upstream_b, requests_b, handle_b) =
        spawn_tls_upstream(leaf_b, key_b, response_ok(body_b))?;
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer_a = MappingDialer::new(expected, Some(upstream_a));
    let dialer_b = MappingDialer::new(expected, Some(upstream_b));

    let binding_a = binding(
        "run-1",
        "binding-a",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-a".to_string()),
        "secret-a",
    )?;
    let binding_b = binding(
        "run-1",
        "binding-b",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-b".to_string()),
        "secret-b",
    )?;
    let binding_other_run = binding(
        "run-2",
        "binding-a",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-other".to_string()),
        "secret-other",
    )?;
    let listener_a = UnixGatewayListener::bind(&directory, "a.sock")?;
    let listener_b = UnixGatewayListener::bind(&directory, "b.sock")?;
    let listener_other = UnixGatewayListener::bind(&directory, "other.sock")?;
    let socket_a = listener_a.socket_path().to_path_buf();
    let socket_b = listener_b.socket_path().to_path_buf();
    let socket_other = listener_other.socket_path().to_path_buf();

    let manager = ListenerManager::new();
    let proxy_a = proxy_for(binding_a.clone(), ca_a, dialer_a.clone())?;
    let proxy_b = proxy_for(binding_b.clone(), ca_b, dialer_b.clone())?;
    let proxy_other = proxy_for(
        binding_other_run.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        dialer_a.clone(),
    )?;
    manager.start_binding(
        binding_a.clone(),
        ProxyFrontend::BaseUrlRewrite(proxy_a),
        Box::new(listener_a),
    )?;
    manager.start_binding(
        binding_b.clone(),
        ProxyFrontend::BaseUrlRewrite(proxy_b),
        Box::new(listener_b),
    )?;
    manager.start_binding(
        binding_other_run,
        ProxyFrontend::BaseUrlRewrite(proxy_other),
        Box::new(listener_other),
    )?;

    let keys: Vec<ListenerKey> = manager.active_keys();
    assert_eq!(
        keys,
        vec![
            ListenerKey::new("run-1", "binding-a"),
            ListenerKey::new("run-1", "binding-b"),
            ListenerKey::new("run-2", "binding-a"),
        ]
    );

    let response_a = unix_request(&socket_a, &token_line("token-a"), &guest_request())?;
    let response_b = unix_request(&socket_b, &token_line("token-b"), &guest_request())?;
    let response_text_a = String::from_utf8_lossy(&response_a);
    let response_text_b = String::from_utf8_lossy(&response_b);
    assert_contains(&response_text_a, body_a, "guest response A")?;
    assert_contains(&response_text_b, body_b, "guest response B")?;
    assert_absent(&response_a, TEST_SECRET, "guest response A")?;
    assert_absent(&response_b, TEST_SECRET, "guest response B")?;
    let _ = handle_a.join();
    let _ = handle_b.join();
    assert_eq!(dialer_a.calls(), vec![expected]);
    assert_eq!(dialer_b.calls(), vec![expected]);
    if let Ok(recorded) = requests_a.lock()
        && recorded.len() != 1
    {
        return Err(test_error("binding A expected one upstream request"));
    }
    if let Ok(recorded) = requests_b.lock()
        && recorded.len() != 1
    {
        return Err(test_error("binding B expected one upstream request"));
    }

    // Wrong token on listener B is rejected and does not reach upstream A.
    let wrong_token = unix_request_rejected(&socket_b, &token_line("token-a"), &guest_request())?;
    assert!(
        wrong_token.is_empty(),
        "wrong token must not receive a response"
    );

    manager.stop_run("run-1")?;
    assert_eq!(
        manager.active_keys(),
        vec![ListenerKey::new("run-2", "binding-a")]
    );
    assert!(std::fs::symlink_metadata(&socket_a).is_err());
    assert!(std::fs::symlink_metadata(&socket_b).is_err());
    assert!(std::fs::symlink_metadata(&socket_other).is_ok());
    manager.shutdown()?;
    assert!(manager.active_keys().is_empty());
    assert!(std::fs::symlink_metadata(&socket_other).is_err());
    assert!(std::fs::symlink_metadata(&directory).is_err());
    Ok(())
}

#[test]
fn concurrent_sync_run_and_stop_run_leave_no_active_listener() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("race-gateway");
    let manager = Arc::new(ListenerManager::new());
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let (ca_der, _leaf_der, _key_der) = generate_certificate(UPSTREAM_HOST)?;
    let old_binding = binding(
        "run-1",
        "old-binding",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-old".to_string()),
        "secret-1",
    )?;
    let old_proxy = proxy_for(
        old_binding.clone(),
        ca_der.clone(),
        MappingDialer::new(expected, None),
    )?;
    let old_listener = UnixGatewayListener::bind(&directory, "old.sock")?;
    manager.start_binding(
        old_binding,
        ProxyFrontend::BaseUrlRewrite(old_proxy),
        Box::new(old_listener),
    )?;

    let mut plans = Vec::new();
    for index in 0..8 {
        let binding_id = format!("race-{index}");
        let race_binding = binding(
            "run-1",
            &binding_id,
            "fence-2",
            PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
            "secret-1",
        )?;
        let proxy = proxy_for(
            race_binding.clone(),
            ca_der.clone(),
            MappingDialer::new(expected, None),
        )?;
        plans.push(RunBindingPlan {
            binding: race_binding,
            frontend: ProxyFrontend::BaseUrlRewrite(proxy),
            transport: TransportKind::UnixGateway {
                directory: directory.clone(),
                socket_name: format!("{binding_id}.sock"),
            },
        });
    }

    let sync_manager = manager.clone();
    let sync_thread = thread::spawn(move || sync_manager.sync_run("run-1", plans));
    for _ in 0..2000 {
        if manager
            .active_keys()
            .iter()
            .any(|key| key.binding_id.starts_with("race-"))
        {
            break;
        }
        thread::yield_now();
    }
    let stop_result = manager.stop_run("run-1");
    let sync_result = sync_thread
        .join()
        .map_err(|_| test_error("sync thread panicked"))?;
    assert!(stop_result.is_ok(), "stop_run failed: {stop_result:?}");
    if let Err(error) = sync_result {
        assert!(
            matches!(error, ListenerError::ConcurrentStop),
            "concurrent sync must either bind before stop or fail closed: {error:?}"
        );
    }
    assert!(
        manager.active_keys().is_empty(),
        "no listener may remain active after stop_run: {:?}",
        manager.active_keys()
    );
    assert!(std::fs::symlink_metadata(&directory).is_err());
    Ok(())
}

#[test]
fn sync_run_rotates_binding_after_stopping_old_listener() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("gateway");
    let old_listener = UnixGatewayListener::bind(&directory, "old.sock")?;
    let old_socket = old_listener.socket_path().to_path_buf();
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let (upstream_address, requests, upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(r#"{"id":"msg_rotated"}"#))?;
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = MappingDialer::new(expected, Some(upstream_address));
    let old_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-old".to_string()),
        "secret-1",
    )?;
    let old_proxy = proxy_for(old_binding.clone(), ca_der.clone(), dialer.clone())?;
    let manager = ListenerManager::new();
    manager.start_binding(
        old_binding,
        ProxyFrontend::BaseUrlRewrite(old_proxy),
        Box::new(old_listener),
    )?;

    let new_socket = directory.join("new.sock");
    let new_binding = binding(
        "run-1",
        "binding-1",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let new_proxy = proxy_for(new_binding.clone(), ca_der, dialer)?;
    manager.sync_run(
        "run-1",
        vec![RunBindingPlan {
            binding: new_binding,
            frontend: ProxyFrontend::BaseUrlRewrite(new_proxy),
            transport: TransportKind::UnixGateway {
                directory: directory.clone(),
                socket_name: "new.sock".to_string(),
            },
        }],
    )?;

    assert_eq!(
        manager.active_keys(),
        vec![ListenerKey::new("run-1", "binding-1")]
    );
    assert!(std::fs::symlink_metadata(&old_socket).is_err());
    assert!(UnixStream::connect(&old_socket).is_err());
    let response = unix_request(&new_socket, &token_line("token-new"), &guest_request())?;
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "rotated response")?;
    assert_absent(&response, TEST_SECRET, "rotated response")?;
    let _ = upstream_handle.join();
    if let Ok(recorded) = requests.lock()
        && recorded.len() != 1
    {
        return Err(test_error("rotated binding expected one upstream request"));
    }

    // Duplicate key inside a sync plan list is rejected before any listener changes.
    let duplicate_binding_a = binding(
        "run-1",
        "binding-1",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let duplicate_binding_b = binding(
        "run-1",
        "binding-1",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let proxy_dup_a = proxy_for(
        duplicate_binding_a.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        MappingDialer::new(expected, None),
    )?;
    let proxy_dup_b = proxy_for(
        duplicate_binding_b.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        MappingDialer::new(expected, None),
    )?;
    let rejected = manager.sync_run(
        "run-1",
        vec![
            RunBindingPlan {
                binding: duplicate_binding_a,
                frontend: ProxyFrontend::BaseUrlRewrite(proxy_dup_a),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "dup-a.sock".to_string(),
                },
            },
            RunBindingPlan {
                binding: duplicate_binding_b,
                frontend: ProxyFrontend::BaseUrlRewrite(proxy_dup_b),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "dup-b.sock".to_string(),
                },
            },
        ],
    );
    assert!(matches!(rejected, Err(ListenerError::DuplicateKey(_))));
    assert_eq!(
        manager.active_keys(),
        vec![ListenerKey::new("run-1", "binding-1")]
    );
    let duplicate_endpoint_binding_a = binding(
        "run-1",
        "binding-endpoint-a",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let duplicate_endpoint_binding_b = binding(
        "run-1",
        "binding-endpoint-b",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let endpoint_proxy_a = proxy_for(
        duplicate_endpoint_binding_a.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        MappingDialer::new(expected, None),
    )?;
    let endpoint_proxy_b = proxy_for(
        duplicate_endpoint_binding_b.clone(),
        generate_certificate(UPSTREAM_HOST)?.0,
        MappingDialer::new(expected, None),
    )?;
    let rejected_endpoint = manager.sync_run(
        "run-1",
        vec![
            RunBindingPlan {
                binding: duplicate_endpoint_binding_a,
                frontend: ProxyFrontend::BaseUrlRewrite(endpoint_proxy_a),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "dup-endpoint.sock".to_string(),
                },
            },
            RunBindingPlan {
                binding: duplicate_endpoint_binding_b,
                frontend: ProxyFrontend::BaseUrlRewrite(endpoint_proxy_b),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "dup-endpoint.sock".to_string(),
                },
            },
        ],
    );
    assert!(matches!(
        rejected_endpoint,
        Err(ListenerError::DuplicateEndpoint(_))
    ));
    assert_eq!(
        manager.active_keys(),
        vec![ListenerKey::new("run-1", "binding-1")]
    );
    manager.shutdown()?;
    Ok(())
}

#[test]
fn listener_manager_stop_terminates_active_idle_connection_within_bound() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("gateway");
    let listener = UnixGatewayListener::bind(&directory, "egress.sock")?;
    let socket_path = listener.socket_path().to_path_buf();
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let (upstream_address, _requests, _upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok("{}"))?;
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = MappingDialer::new(expected, Some(upstream_address));
    let binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("idle-token".to_string()),
        "secret-1",
    )?;
    let proxy = proxy_for(binding.clone(), ca_der, dialer)?;
    let manager = Arc::new(ListenerManager::new());
    manager.start_binding(
        binding,
        ProxyFrontend::BaseUrlRewrite(proxy),
        Box::new(listener),
    )?;

    let mut idle = UnixStream::connect(&socket_path)?;
    idle.write_all(token_line("idle-token").as_bytes())?;
    idle.set_read_timeout(Some(Duration::from_millis(100)))?;
    // Give the accept loop time to dispatch the connection to the proxy.
    thread::sleep(Duration::from_millis(100));

    let manager_for_stop = manager.clone();
    let (sender, receiver) = mpsc::channel();
    let stopper = thread::spawn(move || {
        let result = manager_for_stop.stop_binding(&ListenerKey::new("run-1", "binding-1"));
        let _ = sender.send(result.is_ok());
    });
    let stopped = receiver.recv_timeout(Duration::from_secs(3))?;
    if !stopped {
        return Err(test_error("stop_binding failed"));
    }
    stopper.join().map_err(|_| test_error("stopper panicked"))?;
    assert!(manager.active_keys().is_empty());
    let mut buffer = [0u8; 16];
    match idle.read(&mut buffer) {
        Ok(0) => {}
        Ok(_) => return Err(test_error("expected closed connection after stop")),
        Err(_) => {}
    }
    Ok(())
}

#[test]
fn bind_transport_builds_unix_gateway_and_reports_vsock_on_this_platform() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("kind");
    let kind = TransportKind::UnixGateway {
        directory: directory.clone(),
        socket_name: "egress.sock".to_string(),
    };
    let encoded = serde_json::to_string(&kind)?;
    let decoded: TransportKind = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, kind);
    let listener = bind_transport(&kind)?;
    assert!(listener.endpoint().ends_with("egress.sock"));
    listener.shutdown();
    listener.cleanup();

    let vsock = bind_transport(&TransportKind::Vsock { port: 5000 });
    #[cfg(target_os = "linux")]
    assert!(vsock.is_ok());
    #[cfg(not(target_os = "linux"))]
    assert!(matches!(
        vsock,
        Err(xfeat_secrets::TransportError::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn sync_run_same_endpoint_rotation_preserves_new_socket_and_rejects_stale_token() -> TestResult {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("same-endpoint");
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let body = r#"{"id":"msg_same_endpoint"}"#;
    let (upstream_address, requests, upstream_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(body))?;
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = MappingDialer::new(expected, Some(upstream_address));
    let resolver: Arc<dyn IpResolver> = Arc::new(FixedResolver);
    let tls = TlsClient::with_roots(vec![ca_der])?;
    let hooks: Arc<dyn EgressRequestHooks> = Arc::new(NoopEgressHooks);
    let transport = TransportKind::UnixGateway {
        directory: directory.clone(),
        socket_name: "same.sock".to_string(),
    };
    let socket_path = directory.join("same.sock");
    let manager = ListenerManager::new();

    let old_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-old".to_string()),
        "secret-1",
    )?;
    let old_proxy = Arc::new(
        SecretlessProxy::new(
            old_binding.clone(),
            resolver.clone(),
            tls.clone(),
            dialer.clone(),
        )?
        .with_hooks(hooks.clone()),
    );
    manager.sync_run(
        "run-1",
        vec![RunBindingPlan {
            binding: old_binding,
            frontend: ProxyFrontend::BaseUrlRewrite(old_proxy),
            transport: transport.clone(),
        }],
    )?;
    assert_live_private_socket(&socket_path)?;

    let new_binding = binding(
        "run-1",
        "binding-1",
        "fence-2",
        PeerIdentity::IsolatedGatewayToken("token-new".to_string()),
        "secret-1",
    )?;
    let new_proxy = Arc::new(
        SecretlessProxy::new(new_binding.clone(), resolver, tls, dialer)?.with_hooks(hooks),
    );
    manager.sync_run(
        "run-1",
        vec![RunBindingPlan {
            binding: new_binding,
            frontend: ProxyFrontend::BaseUrlRewrite(new_proxy),
            transport,
        }],
    )?;
    // Filesystems may reuse an inode number immediately after unlink/rebind,
    // so live-socket identity is asserted by socket metadata plus behavior:
    // the old token is rejected and the replacement token is served.
    assert_live_private_socket(&socket_path)?;
    let stale = unix_request_rejected(&socket_path, &token_line("token-old"), &guest_request())?;
    assert!(
        stale.is_empty(),
        "stale token from the previous fencing epoch must be rejected"
    );
    let response = unix_request(&socket_path, &token_line("token-new"), &guest_request())?;
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, "HTTP/1.1 200 OK", "rotated response")?;
    assert_contains(&response_text, body, "rotated response")?;
    assert_absent(&response, TEST_SECRET, "rotated response")?;
    let _ = upstream_handle.join();
    if let Ok(recorded) = requests.lock()
        && recorded.len() != 1
    {
        return Err(test_error(
            "same-endpoint rotation expected one upstream request",
        ));
    }
    manager.shutdown()?;
    Ok(())
}

#[test]
fn sync_run_unchanged_plan_keeps_endpoint_and_config_change_rebuilds() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("unchanged");
    let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
    let body = r#"{"id":"msg_unchanged"}"#;
    let (upstream_address, _requests, upstream_handle) =
        spawn_tls_upstream(leaf_der.clone(), key_der.clone_key(), response_ok(body))?;
    let expected = SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443);
    let dialer = MappingDialer::new(expected, Some(upstream_address));
    let resolver: Arc<dyn IpResolver> = Arc::new(FixedResolver);
    let tls = TlsClient::with_roots(vec![ca_der.clone()])?;
    let hooks: Arc<dyn EgressRequestHooks> = Arc::new(NoopEgressHooks);
    let binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("token-unchanged".to_string()),
        "secret-1",
    )?;
    let transport = TransportKind::UnixGateway {
        directory: directory.clone(),
        socket_name: "same.sock".to_string(),
    };
    let socket_path = directory.join("same.sock");
    let manager = ListenerManager::new();
    let make_plan =
        |dialer: Arc<MappingDialer>, hooks: Arc<dyn EgressRequestHooks>| -> TestResult2 {
            let proxy = Arc::new(
                SecretlessProxy::new(
                    binding.clone(),
                    resolver.clone(),
                    tls.clone(),
                    dialer.clone() as Arc<dyn SocketDialer>,
                )?
                .with_destination_policy(DestinationPolicy::strict_global())
                .with_hooks(hooks),
            );
            Ok(RunBindingPlan {
                binding: binding.clone(),
                frontend: ProxyFrontend::BaseUrlRewrite(proxy),
                transport: transport.clone(),
            })
        };
    let first = make_plan(dialer.clone(), hooks.clone())?;
    manager.sync_run("run-1", vec![first])?;
    let inode_before = std::fs::symlink_metadata(&socket_path)?.ino();

    let second = make_plan(dialer, hooks)?;
    manager.sync_run("run-1", vec![second])?;
    let inode_unchanged = std::fs::symlink_metadata(&socket_path)?.ino();
    assert_eq!(
        inode_before, inode_unchanged,
        "unchanged plan must keep the live endpoint inode"
    );
    let response = unix_request(
        &socket_path,
        &token_line("token-unchanged"),
        &guest_request(),
    )?;
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, body, "unchanged endpoint response")?;
    let _ = upstream_handle.join();

    let (upstream_two, _requests_two, upstream_two_handle) =
        spawn_tls_upstream(leaf_der, key_der, response_ok(body))?;
    let changed_dialer = MappingDialer::new(expected, Some(upstream_two));
    let changed = make_plan(changed_dialer, Arc::new(NoopEgressHooks))?;
    manager.sync_run("run-1", vec![changed])?;
    // Inode numbers can be reused on unlink/rebind; the rebuilt listener's
    // live socket plus the new dialer serving the request proves replacement.
    assert_live_private_socket(&socket_path)?;
    let response = unix_request(
        &socket_path,
        &token_line("token-unchanged"),
        &guest_request(),
    )?;
    let response_text = String::from_utf8_lossy(&response);
    assert_contains(&response_text, body, "rebuilt endpoint response")?;
    let _ = upstream_two_handle.join();
    manager.shutdown()?;
    Ok(())
}

#[test]
fn partial_token_preface_hits_absolute_deadline_and_stop_binding_is_bounded() -> TestResult {
    use std::sync::Arc as StdArc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("timeout");
    let listener = UnixGatewayListener::bind(&directory, "egress.sock")?;
    let socket_path = listener.socket_path().to_path_buf();
    let timeout_binding = binding(
        "run-1",
        "binding-1",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("timeout-token-0123456789".to_string()),
        "secret-1",
    )?;
    let mut client = UnixStream::connect(&socket_path)?;
    let stop_writer = StdArc::new(AtomicBool::new(false));
    let stop_writer_thread = stop_writer.clone();
    let writer = thread::spawn(move || {
        for byte in b"XFEAT-GATEWAY-TOKEN slow-slow-slow" {
            if stop_writer_thread.load(Ordering::SeqCst) {
                break;
            }
            if client.write_all(&[*byte]).is_err() {
                break;
            }
            let _ = client.flush();
            thread::sleep(Duration::from_millis(400));
        }
    });
    let started = std::time::Instant::now();
    let outcome = listener.accept_authorized(&timeout_binding);
    let elapsed = started.elapsed();
    stop_writer.store(true, Ordering::SeqCst);
    let _ = writer.join();
    assert!(
        matches!(outcome, Err(TransportError::TokenTimeout)),
        "trickled partial preface must hit the absolute deadline"
    );
    assert!(
        elapsed < Duration::from_secs(7),
        "absolute token deadline took {elapsed:?}"
    );
    drop(listener);

    let directory_two = temp.path().join("stop");
    let listener_two = UnixGatewayListener::bind(&directory_two, "egress.sock")?;
    let socket_two = listener_two.socket_path().to_path_buf();
    let binding_two = binding(
        "run-1",
        "binding-2",
        "fence-1",
        PeerIdentity::IsolatedGatewayToken("stop-token-0123456789".to_string()),
        "secret-1",
    )?;
    let (ca_der, _, _) = generate_certificate(UPSTREAM_HOST)?;
    let proxy = proxy_for(
        binding_two.clone(),
        ca_der,
        MappingDialer::new(
            SocketAddr::new(EXAMPLE_COM_IPV4.parse::<IpAddr>()?, 443),
            None,
        ),
    )?;
    let manager = Arc::new(ListenerManager::new());
    manager.start_binding(
        binding_two,
        ProxyFrontend::BaseUrlRewrite(proxy),
        Box::new(listener_two),
    )?;
    let mut partial = UnixStream::connect(&socket_two)?;
    partial.write_all(b"XFEAT-GATEWAY-TOKEN partial")?;
    partial.flush()?;
    thread::sleep(Duration::from_millis(150));
    let manager_for_stop = manager.clone();
    let (sender, receiver) = mpsc::channel();
    let stopper = thread::spawn(move || {
        let result = manager_for_stop.stop_binding(&ListenerKey::new("run-1", "binding-2"));
        let _ = sender.send(result.is_ok());
    });
    let stopped = receiver.recv_timeout(Duration::from_secs(2))?;
    assert!(stopped, "stop_binding must complete within the bound");
    stopper.join().map_err(|_| test_error("stopper panicked"))?;
    assert!(manager.active_keys().is_empty());
    drop(partial);
    Ok(())
}
