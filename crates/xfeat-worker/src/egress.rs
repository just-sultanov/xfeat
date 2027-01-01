//! Worker-side conversion adapter from `FetchRunSecrets` responses to host-side
//! per-binding listener plans and `xfeat-secrets` runtime instances.
//!
//! This is a library-only adapter: it does not implement the gRPC client,
//! claim/launch orchestration or sandbox driver integration (`XF-30`/`XF-51`).
//! Secret material stays in host-side proxy memory; the converted metadata
//! structs and errors never include secret values or gateway tokens.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use xfeat_core::egress::{PlatformEgressPolicy, allowed_hosts_allows};
use xfeat_proto::worker_v1::{FetchRunSecretsResponse, SecretDeliveryMode, SecretProxyBindingMode};
use xfeat_secrets::{
    DestinationPolicy, EgressRequestHooks, IpResolver, ListenerBinding, ListenerError, ListenerKey,
    PeerIdentity, RunBindingConfig, RunProxyConfig, RunProxyRuntime, SecretHeader, SecretProxyMode,
    SecretValue, SocketDialer, TlsClient, TransportKind, UpstreamTarget,
};
use zeroize::Zeroizing;

/// Production default HTTP methods allowed for worker-created bindings.
pub const DEFAULT_ALLOWED_METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
/// Production default path prefix allowed for worker-created bindings.
pub const DEFAULT_ALLOWED_PATH_PREFIXES: [&str; 1] = ["/"];

/// Stable, secret-free worker egress adapter errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressRuntimeError {
    InvalidInput(&'static str),
    UnsupportedDeliveryMode,
    InvalidBinding(&'static str),
    DuplicateBindingId(String),
    InvalidPlatformPolicy,
    InvalidInternalAllowlist,
    Listener(String),
}

impl fmt::Display for EgressRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(formatter, "invalid egress input: {reason}"),
            Self::UnsupportedDeliveryMode => {
                formatter.write_str("secret delivery mode is not supported by the egress runtime")
            }
            Self::InvalidBinding(reason) => write!(formatter, "invalid egress binding: {reason}"),
            Self::DuplicateBindingId(binding_id) => {
                write!(formatter, "duplicate egress binding id: {binding_id}")
            }
            Self::InvalidPlatformPolicy => {
                formatter.write_str("invalid platform egress policy snapshot")
            }
            Self::InvalidInternalAllowlist => {
                formatter.write_str("invalid internal egress allowlist")
            }
            Self::Listener(reason) => write!(formatter, "egress listener failed: {reason}"),
        }
    }
}

impl std::error::Error for EgressRuntimeError {}

impl From<ListenerError> for EgressRuntimeError {
    fn from(error: ListenerError) -> Self {
        Self::Listener(error.to_string())
    }
}

/// Transport assignment supplied by the future run lifecycle owner
/// (`XF-30`/`XF-51`) for one binding id.
#[derive(Clone)]
pub struct RunBindingTransport {
    pub binding_id: String,
    pub peer_identity: PeerIdentity,
    pub transport: TransportKind,
}

impl fmt::Debug for RunBindingTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunBindingTransport")
            .field("binding_id", &self.binding_id)
            .field("transport", &self.transport)
            .finish()
    }
}

/// Shared dependencies for preparing a run's egress runtime.
pub struct RunEgressDependencies {
    pub resolver: Arc<dyn IpResolver>,
    pub tls: TlsClient,
    pub dialer: Arc<dyn SocketDialer>,
    pub hooks: Arc<dyn EgressRequestHooks>,
    pub ca_bundle_directory: Option<std::path::PathBuf>,
}

/// Secret-free metadata for one prepared binding.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedRunBinding {
    pub binding_id: String,
    pub secret_id: String,
    pub mode: SecretProxyMode,
    pub local_upstream_env: String,
    pub upstream_url: String,
    pub inject_header: String,
    pub allowed_hosts: Vec<String>,
    pub transport: TransportKind,
    pub peer_identity: PeerIdentity,
}

impl fmt::Debug for PreparedRunBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedRunBinding")
            .field("binding_id", &self.binding_id)
            .field("secret_id", &self.secret_id)
            .field("mode", &self.mode)
            .field("local_upstream_env", &self.local_upstream_env)
            .field("upstream_url", &self.upstream_url)
            .field("inject_header", &self.inject_header)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// Prepared per-run egress runtime owning the listeners and materialized CA.
pub struct RunEgressRuntime {
    run_id: String,
    prepared: Vec<PreparedRunBinding>,
    destination_policy: DestinationPolicy,
    runtime: RunProxyRuntime,
}

impl fmt::Debug for RunEgressRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunEgressRuntime")
            .field("run_id", &self.run_id)
            .field(
                "bindings",
                &self
                    .prepared
                    .iter()
                    .map(|binding| binding.binding_id.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("destination_policy", &self.destination_policy)
            .finish_non_exhaustive()
    }
}

impl RunEgressRuntime {
    /// Converts a `FetchRunSecretsResponse` into per-binding frontend plans
    /// and materializes the run CA bundle; `start` lazily binds the transports.
    pub fn from_fetch_response(
        run_id: &str,
        fencing_token: &str,
        mut response: FetchRunSecretsResponse,
        transports: Vec<RunBindingTransport>,
        dependencies: RunEgressDependencies,
    ) -> Result<Self, EgressRuntimeError> {
        // Move every secret value into zeroizing storage before any fallible
        // validation so every early return drops only zeroized buffers.
        let secret_values: Vec<Zeroizing<Vec<u8>>> = response
            .secrets
            .iter_mut()
            .map(|secret| Zeroizing::new(std::mem::take(&mut secret.secret_value)))
            .collect();
        if run_id.is_empty() {
            return Err(EgressRuntimeError::InvalidInput("run_id is required"));
        }
        if fencing_token.is_empty() {
            return Err(EgressRuntimeError::InvalidInput(
                "fencing_token is required",
            ));
        }
        let destination_policy = build_destination_policy(&response)?;
        let mut transport_map: HashMap<String, RunBindingTransport> =
            HashMap::with_capacity(transports.len());
        for transport in transports {
            if transport.binding_id.is_empty() {
                return Err(EgressRuntimeError::InvalidInput(
                    "transport binding_id is required",
                ));
            }
            if transport_map
                .insert(transport.binding_id.clone(), transport)
                .is_some()
            {
                return Err(EgressRuntimeError::InvalidInput(
                    "duplicate transport binding_id",
                ));
            }
        }

        let mut seen_binding_ids = HashSet::new();
        let mut prepared = Vec::new();
        let mut binding_configs = Vec::new();
        for (secret_index, secret) in response.secrets.iter().enumerate() {
            let delivery_mode = SecretDeliveryMode::try_from(secret.delivery_mode)
                .map_err(|_| EgressRuntimeError::InvalidBinding("unknown delivery mode"))?;
            if delivery_mode != SecretDeliveryMode::EgressProxy {
                return Err(EgressRuntimeError::UnsupportedDeliveryMode);
            }
            if secret.secret_id.is_empty() {
                return Err(EgressRuntimeError::InvalidBinding("secret_id is required"));
            }
            if secret.secret_proxy_bindings.is_empty() {
                return Err(EgressRuntimeError::InvalidBinding(
                    "egress proxy secret requires at least one secret_proxy_binding",
                ));
            }
            let secret_bytes = secret_values
                .get(secret_index)
                .ok_or(EgressRuntimeError::InvalidBinding("secret value missing"))?;
            let text = std::str::from_utf8(secret_bytes.as_slice())
                .map_err(|_| EgressRuntimeError::InvalidBinding("secret value is not UTF-8"))?;
            let secret_value = SecretValue::new(text)
                .map_err(|_| EgressRuntimeError::InvalidBinding("invalid secret value"))?;
            for binding in &secret.secret_proxy_bindings {
                if binding.binding_id.is_empty()
                    || binding.local_upstream_env.is_empty()
                    || binding.upstream_url.is_empty()
                    || binding.inject_header.is_empty()
                {
                    return Err(EgressRuntimeError::InvalidBinding(
                        "binding_id, local_upstream_env, upstream_url and inject_header are required",
                    ));
                }
                if binding.binding_id != binding.local_upstream_env {
                    return Err(EgressRuntimeError::InvalidBinding(
                        "binding_id must equal local_upstream_env",
                    ));
                }
                if !seen_binding_ids.insert(binding.binding_id.clone()) {
                    return Err(EgressRuntimeError::DuplicateBindingId(
                        binding.binding_id.clone(),
                    ));
                }
                let mode = match SecretProxyBindingMode::try_from(binding.mode) {
                    Ok(SecretProxyBindingMode::BaseUrlRewrite) => SecretProxyMode::BaseUrlRewrite,
                    Ok(SecretProxyBindingMode::EphemeralCaMitm) => SecretProxyMode::EphemeralCaMitm,
                    _ => {
                        return Err(EgressRuntimeError::InvalidBinding(
                            "unsupported secret proxy binding mode",
                        ));
                    }
                };
                let upstream = UpstreamTarget::from_url(&binding.upstream_url)
                    .map_err(|_| EgressRuntimeError::InvalidBinding("invalid upstream_url"))?;
                if !allowed_hosts_allows(
                    &secret.allowed_hosts,
                    upstream.scheme(),
                    upstream.host(),
                    upstream.port(),
                ) {
                    return Err(EgressRuntimeError::InvalidBinding(
                        "binding target is not allowed by secret allowed_hosts",
                    ));
                }
                let Some(transport) = transport_map.remove(&binding.binding_id) else {
                    return Err(EgressRuntimeError::InvalidInput(
                        "missing transport assignment for binding",
                    ));
                };
                let secret_header = SecretHeader::new(&binding.inject_header, "")
                    .map_err(|_| EgressRuntimeError::InvalidBinding("invalid inject_header"))?;
                let listener_binding = ListenerBinding {
                    run_id: run_id.to_string(),
                    binding_id: binding.binding_id.clone(),
                    fencing_token: fencing_token.to_string(),
                    peer_identity: transport.peer_identity.clone(),
                    upstream,
                    secret_id: secret.secret_id.clone(),
                    secret_header,
                    secret: secret_value.clone(),
                    allowed_methods: DEFAULT_ALLOWED_METHODS
                        .iter()
                        .map(|method| (*method).to_string())
                        .collect(),
                    allowed_path_prefixes: DEFAULT_ALLOWED_PATH_PREFIXES
                        .iter()
                        .map(|prefix| (*prefix).to_string())
                        .collect(),
                };
                prepared.push(PreparedRunBinding {
                    binding_id: binding.binding_id.clone(),
                    secret_id: secret.secret_id.clone(),
                    mode,
                    local_upstream_env: binding.local_upstream_env.clone(),
                    upstream_url: binding.upstream_url.clone(),
                    inject_header: binding.inject_header.clone(),
                    allowed_hosts: secret.allowed_hosts.clone(),
                    transport: transport.transport.clone(),
                    peer_identity: transport.peer_identity,
                });
                binding_configs.push(RunBindingConfig {
                    binding: listener_binding,
                    mode,
                    transport: transport.transport,
                });
            }
        }
        if !transport_map.is_empty() {
            return Err(EgressRuntimeError::InvalidInput(
                "transport assignment references an unknown binding_id",
            ));
        }
        let runtime = RunProxyRuntime::prepare_run(RunProxyConfig {
            run_id: run_id.to_string(),
            bindings: binding_configs,
            ca_bundle_directory: dependencies.ca_bundle_directory,
            destination_policy: destination_policy.clone(),
            resolver: dependencies.resolver,
            tls: dependencies.tls,
            dialer: dependencies.dialer,
            hooks: dependencies.hooks,
        })?;
        Ok(Self {
            run_id: run_id.to_string(),
            prepared,
            destination_policy,
            runtime,
        })
    }

    /// Starts every prepared listener under the manager.
    pub fn start(&mut self) -> Result<(), EgressRuntimeError> {
        self.runtime.start().map_err(EgressRuntimeError::from)
    }

    /// Stops all listeners and removes sockets and the materialized CA bundle.
    pub fn stop(&mut self) -> Result<(), EgressRuntimeError> {
        self.runtime.stop().map_err(EgressRuntimeError::from)
    }

    /// Alias for [`Self::stop`] used on worker shutdown.
    pub fn shutdown(&mut self) -> Result<(), EgressRuntimeError> {
        self.stop()
    }

    /// Secret-free prepared binding metadata.
    pub fn prepared_bindings(&self) -> &[PreparedRunBinding] {
        &self.prepared
    }

    /// Effective destination policy applied to every proxy connection.
    pub fn destination_policy(&self) -> &DestinationPolicy {
        &self.destination_policy
    }

    /// Materialized read-only CA bundle path while the run is active.
    pub fn ca_bundle_path(&self) -> Option<&Path> {
        self.runtime.ca_bundle_path()
    }

    /// Active listener keys (empty before `start` or after `stop`).
    pub fn active_keys(&self) -> Vec<ListenerKey> {
        self.runtime.active_keys()
    }

    /// Endpoint string for an active binding id.
    pub fn binding_endpoint(&self, binding_id: &str) -> Option<String> {
        self.runtime
            .binding_endpoint(&ListenerKey::new(self.run_id.clone(), binding_id))
    }
}

fn build_destination_policy(
    response: &FetchRunSecretsResponse,
) -> Result<DestinationPolicy, EgressRuntimeError> {
    let snapshot = response
        .platform_egress_policy
        .as_ref()
        .ok_or(EgressRuntimeError::InvalidPlatformPolicy)?;
    let platform =
        PlatformEgressPolicy::from_cidr_lists(&snapshot.denylist_cidrs, &snapshot.allowlist_cidrs)
            .map_err(|_| EgressRuntimeError::InvalidPlatformPolicy)?;
    let mut entries = Vec::with_capacity(response.internal_egress_allowlist.len());
    for entry in &response.internal_egress_allowlist {
        let port =
            u16::try_from(entry.port).map_err(|_| EgressRuntimeError::InvalidInternalAllowlist)?;
        entries.push(xfeat_core::egress::InternalEgressAllowlistEntry {
            hostname: entry.hostname.clone(),
            pinned_ip_cidr: entry.pinned_ip_cidr.clone(),
            port,
        });
    }
    DestinationPolicy::from_allowlist_entries(platform, &entries)
        .map_err(|_| EgressRuntimeError::InvalidInternalAllowlist)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use xfeat_proto::worker_v1::{
        FetchRunSecretsResponse, InternalEgressAllowlistEntry, PlatformEgressPolicySnapshot,
        RunSecret, RunSecretBinding, SecretDeliveryMode, SecretProxyBindingMode,
    };
    use xfeat_secrets::{
        EgressError, IpResolver, NoopEgressHooks, PeerIdentity, SocketDialer, TlsClient,
        TransportKind,
    };

    use super::{
        DEFAULT_ALLOWED_METHODS, EgressRuntimeError, RunBindingTransport, RunEgressDependencies,
        RunEgressRuntime,
    };

    type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

    const TEST_SECRET: &str = "sk-ant-test-fixture-only-worker-0123456789abcdef";
    const UPSTREAM_HOST: &str = "api.example.test";
    const EXAMPLE_IP: &str = "93.184.216.34";

    fn test_error(message: impl Into<String>) -> Box<dyn Error + Send + Sync> {
        Box::new(std::io::Error::other(message.into()))
    }

    struct FixedResolver;

    impl IpResolver for FixedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
            EXAMPLE_IP
                .parse::<IpAddr>()
                .map(|address| vec![address])
                .map_err(|error| EgressError::ResolveFailed(error.to_string()))
        }
    }

    struct MappingDialer {
        expected: SocketAddr,
        local: SocketAddr,
        calls: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl SocketDialer for MappingDialer {
        fn connect(
            &self,
            address: SocketAddr,
            timeout: Duration,
        ) -> Result<TcpStream, EgressError> {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push(address);
            }
            if address != self.expected {
                return Err(EgressError::ConnectFailed(
                    "unexpected dial target".to_string(),
                ));
            }
            TcpStream::connect_timeout(&self.local, timeout)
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

    fn generate_certificate(
        host: &str,
    ) -> Result<
        (
            CertificateDer<'static>,
            CertificateDer<'static>,
            PrivateKeyDer<'static>,
        ),
        Box<dyn Error + Send + Sync>,
    > {
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate()?;
        let mut leaf_params = CertificateParams::new(vec![host.to_string()])?;
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        Ok((ca_cert.der().clone(), leaf_cert.der().clone(), key))
    }

    #[allow(deprecated, clippy::type_complexity)]
    fn spawn_tls_upstream(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        body: &str,
    ) -> Result<(SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, JoinHandle<()>), Box<dyn Error + Send + Sync>>
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certified = CertifiedKey::from_der(vec![certificate], key, &provider)?;
        let config = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(AcceptAnyCert {
                    certified: Arc::new(certified),
                })),
        );
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let handle = thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            let Ok(connection) = ServerConnection::new(config) else {
                return;
            };
            let mut tls = StreamOwned::new(connection, stream);
            if let Ok(request) = read_http_request(&mut tls) {
                if let Ok(mut recorded) = recorded.lock() {
                    recorded.push(request);
                }
                let _ = tls.write_all(&response);
                let _ = tls.flush();
            }
        });
        Ok((address, requests, handle))
    }

    fn read_http_request<R: Read>(stream: &mut R) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut buffer = Vec::new();
        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(test_error("upstream closed before headers"));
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
                return Err(test_error("upstream closed before body"));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        Ok(buffer)
    }

    fn binding_json(id: &str, mode: SecretProxyBindingMode, host: &str) -> RunSecretBinding {
        RunSecretBinding {
            binding_id: id.to_string(),
            mode: mode as i32,
            local_upstream_env: id.to_string(),
            upstream_url: format!("https://{host}"),
            inject_header: "x-api-key".to_string(),
        }
    }

    fn response_with(secret: RunSecret) -> FetchRunSecretsResponse {
        FetchRunSecretsResponse {
            secrets: vec![secret],
            platform_egress_policy: Some(PlatformEgressPolicySnapshot {
                denylist_cidrs: Vec::new(),
                allowlist_cidrs: Vec::new(),
            }),
            internal_egress_allowlist: Vec::new(),
        }
    }

    fn base_response_ok(
        bindings: Vec<RunSecretBinding>,
        allowed_hosts: Vec<String>,
    ) -> FetchRunSecretsResponse {
        response_with(RunSecret {
            secret_id: "0193f1a0-7000-7000-8000-000000000002".to_string(),
            delivery_mode: SecretDeliveryMode::EgressProxy as i32,
            secret_value: TEST_SECRET.as_bytes().to_vec(),
            allowed_hosts,
            local_upstream_env: None,
            upstream_url: None,
            inject_header: None,
            expires_at: None,
            key_version: 1,
            secret_proxy_bindings: bindings,
        })
    }

    fn deps(
        ca_bundle_directory: Option<std::path::PathBuf>,
        local_upstream: Option<SocketAddr>,
        ca_der: Option<CertificateDer<'static>>,
    ) -> Result<RunEgressDependencies, Box<dyn Error + Send + Sync>> {
        let expected = SocketAddr::new(EXAMPLE_IP.parse::<IpAddr>()?, 443);
        let local = local_upstream.unwrap_or(expected);
        Ok(RunEgressDependencies {
            resolver: Arc::new(FixedResolver),
            tls: TlsClient::with_roots(ca_der.into_iter().collect())?,
            dialer: Arc::new(MappingDialer {
                expected,
                local,
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            hooks: Arc::new(NoopEgressHooks),
            ca_bundle_directory,
        })
    }

    #[test]
    fn conversion_maps_multiple_bindings_modes_and_policy_snapshot() -> TestResult {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("gateway");
        let response = FetchRunSecretsResponse {
            secrets: vec![RunSecret {
                secret_id: "0193f1a0-7000-7000-8000-000000000002".to_string(),
                delivery_mode: SecretDeliveryMode::EgressProxy as i32,
                secret_value: TEST_SECRET.as_bytes().to_vec(),
                allowed_hosts: vec![
                    "api.example.test".to_string(),
                    "svc.example.test".to_string(),
                ],
                local_upstream_env: None,
                upstream_url: None,
                inject_header: None,
                expires_at: None,
                key_version: 1,
                secret_proxy_bindings: vec![
                    binding_json(
                        "ANTHROPIC_BASE_URL",
                        SecretProxyBindingMode::BaseUrlRewrite,
                        "api.example.test",
                    ),
                    binding_json(
                        "OPENAI_BASE_URL",
                        SecretProxyBindingMode::EphemeralCaMitm,
                        "svc.example.test",
                    ),
                ],
            }],
            platform_egress_policy: Some(PlatformEgressPolicySnapshot {
                denylist_cidrs: vec!["93.184.216.34/32".to_string()],
                allowlist_cidrs: vec!["10.5.0.0/16".to_string()],
            }),
            internal_egress_allowlist: vec![InternalEgressAllowlistEntry {
                hostname: "internal.example.test".to_string(),
                pinned_ip_cidr: "10.0.0.0/8".to_string(),
                port: 443,
            }],
        };
        let transports = vec![
            RunBindingTransport {
                binding_id: "ANTHROPIC_BASE_URL".to_string(),
                peer_identity: PeerIdentity::IsolatedGatewayToken("token-a".to_string()),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "a.sock".to_string(),
                },
            },
            RunBindingTransport {
                binding_id: "OPENAI_BASE_URL".to_string(),
                peer_identity: PeerIdentity::IsolatedGatewayToken("token-b".to_string()),
                transport: TransportKind::UnixGateway {
                    directory: directory.clone(),
                    socket_name: "b.sock".to_string(),
                },
            },
        ];
        let ca_directory = temp.path().join("ca");
        let runtime = RunEgressRuntime::from_fetch_response(
            "run-worker",
            "fence-1",
            response,
            transports,
            deps(Some(ca_directory.clone()), None, None)?,
        )?;
        let prepared = runtime.prepared_bindings();
        assert_eq!(prepared.len(), 2);
        assert_eq!(prepared[0].binding_id, "ANTHROPIC_BASE_URL");
        assert_eq!(prepared[0].local_upstream_env, "ANTHROPIC_BASE_URL");
        assert_eq!(
            prepared[0].mode,
            xfeat_secrets::SecretProxyMode::BaseUrlRewrite
        );
        assert_eq!(prepared[0].upstream_url, "https://api.example.test");
        assert_eq!(prepared[1].binding_id, "OPENAI_BASE_URL");
        assert_eq!(
            prepared[1].mode,
            xfeat_secrets::SecretProxyMode::EphemeralCaMitm
        );
        assert_eq!(DEFAULT_ALLOWED_METHODS.len(), 6);
        let debug = format!("{runtime:?}");
        assert!(!debug.contains(TEST_SECRET));
        assert!(!debug.contains("token-a"));
        assert!(!format!("{prepared:?}").contains(TEST_SECRET));

        let policy = runtime.destination_policy();
        assert!(policy.platform().denied("169.254.169.254".parse()?));
        assert!(policy.platform().denied("93.184.216.34".parse()?));
        assert!(!policy.platform().denied("8.8.8.8".parse()?));
        assert!(
            policy
                .platform()
                .operator_allows_internal("10.5.1.1".parse()?)
        );
        assert!(
            !policy
                .platform()
                .operator_allows_internal("10.6.1.1".parse()?)
        );
        assert_eq!(policy.internal_allowlist().len(), 1);
        assert!(runtime.ca_bundle_path().is_some());
        let bundle_path = runtime
            .ca_bundle_path()
            .ok_or_else(|| test_error("MITM runtime must materialize a CA bundle"))?
            .to_path_buf();
        assert!(bundle_path.exists());
        drop(runtime);
        assert!(!bundle_path.exists());
        assert!(!ca_directory.exists());
        Ok(())
    }

    #[test]
    fn missing_snapshot_fails_closed_and_partial_unions_mandatory_denylist() -> TestResult {
        let temp = tempfile::tempdir()?;
        let mut response = base_response_ok(Vec::new(), Vec::new());
        response.platform_egress_policy = None;
        let error = RunEgressRuntime::from_fetch_response(
            "run-old-server",
            "fence-1",
            response,
            Vec::new(),
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("missing platform egress snapshot must fail closed"))?;
        assert_eq!(error, EgressRuntimeError::InvalidPlatformPolicy);

        let directory = temp.path().join("gateway");
        let mut partial = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                UPSTREAM_HOST,
            )],
            vec![UPSTREAM_HOST.to_string()],
        );
        partial.platform_egress_policy = Some(PlatformEgressPolicySnapshot {
            denylist_cidrs: vec!["8.8.8.8/32".to_string()],
            allowlist_cidrs: Vec::new(),
        });
        let transports = vec![RunBindingTransport {
            binding_id: "ANTHROPIC_BASE_URL".to_string(),
            peer_identity: PeerIdentity::IsolatedGatewayToken("token".to_string()),
            transport: TransportKind::UnixGateway {
                directory,
                socket_name: "a.sock".to_string(),
            },
        }];
        let runtime = RunEgressRuntime::from_fetch_response(
            "run-partial",
            "fence-1",
            partial,
            transports,
            deps(None, None, None)?,
        )?;
        assert!(
            runtime
                .destination_policy()
                .platform()
                .denied("169.254.169.254".parse()?)
        );
        assert!(
            runtime
                .destination_policy()
                .platform()
                .denied("8.8.8.8".parse()?)
        );
        Ok(())
    }

    #[test]
    fn early_validation_errors_only_drop_zeroizing_secret_values() -> TestResult {
        let run_id_error = RunEgressRuntime::from_fetch_response(
            "",
            "fence-1",
            base_response_ok(Vec::new(), Vec::new()),
            Vec::new(),
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("empty run_id must fail"))?;
        assert_eq!(
            run_id_error,
            EgressRuntimeError::InvalidInput("run_id is required")
        );
        assert!(!run_id_error.to_string().contains(TEST_SECRET));

        let mut response = base_response_ok(Vec::new(), Vec::new());
        response.platform_egress_policy = None;
        let snapshot_error = RunEgressRuntime::from_fetch_response(
            "run-early",
            "fence-1",
            response,
            Vec::new(),
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("missing snapshot must fail"))?;
        assert_eq!(snapshot_error, EgressRuntimeError::InvalidPlatformPolicy);
        assert!(!snapshot_error.to_string().contains(TEST_SECRET));

        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("early-gateway");
        let duplicate_transport = || RunBindingTransport {
            binding_id: "ANTHROPIC_BASE_URL".to_string(),
            peer_identity: PeerIdentity::IsolatedGatewayToken("token".to_string()),
            transport: TransportKind::UnixGateway {
                directory: directory.clone(),
                socket_name: "a.sock".to_string(),
            },
        };
        let duplicate_error = RunEgressRuntime::from_fetch_response(
            "run-early",
            "fence-1",
            base_response_ok(Vec::new(), Vec::new()),
            vec![duplicate_transport(), duplicate_transport()],
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("duplicate transport must fail"))?;
        assert_eq!(
            duplicate_error,
            EgressRuntimeError::InvalidInput("duplicate transport binding_id")
        );
        assert!(!duplicate_error.to_string().contains(TEST_SECRET));
        Ok(())
    }

    #[test]
    fn conversion_rejects_malformed_bindings_modes_policy_and_delivery() -> TestResult {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("gateway");
        let valid_transport = || RunBindingTransport {
            binding_id: "ANTHROPIC_BASE_URL".to_string(),
            peer_identity: PeerIdentity::IsolatedGatewayToken("token".to_string()),
            transport: TransportKind::UnixGateway {
                directory: directory.clone(),
                socket_name: "a.sock".to_string(),
            },
        };

        let unspecified = base_response_ok(
            vec![RunSecretBinding {
                mode: 0,
                ..binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                )
            }],
            vec!["api.example.test".to_string()],
        );
        let error = RunEgressRuntime::from_fetch_response(
            "run-bad",
            "fence-1",
            unspecified,
            vec![valid_transport()],
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("unspecified mode must fail"))?;
        assert_eq!(
            error,
            EgressRuntimeError::InvalidBinding("unsupported secret proxy binding mode")
        );

        let duplicate = base_response_ok(
            vec![
                binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                ),
                binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                ),
            ],
            vec!["api.example.test".to_string()],
        );
        let error = RunEgressRuntime::from_fetch_response(
            "run-bad",
            "fence-1",
            duplicate,
            vec![valid_transport()],
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("duplicate binding id must fail"))?;
        assert_eq!(
            error,
            EgressRuntimeError::DuplicateBindingId("ANTHROPIC_BASE_URL".to_string())
        );

        for bad_binding in [
            RunSecretBinding {
                binding_id: String::new(),
                ..binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                )
            },
            RunSecretBinding {
                upstream_url: "http://api.example.test".to_string(),
                ..binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                )
            },
            RunSecretBinding {
                binding_id: "OTHER_ENV".to_string(),
                ..binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                )
            },
            RunSecretBinding {
                inject_header: String::new(),
                ..binding_json(
                    "ANTHROPIC_BASE_URL",
                    SecretProxyBindingMode::BaseUrlRewrite,
                    "api.example.test",
                )
            },
        ] {
            let response =
                base_response_ok(vec![bad_binding], vec!["api.example.test".to_string()]);
            assert!(
                RunEgressRuntime::from_fetch_response(
                    "run-bad",
                    "fence-1",
                    response,
                    vec![valid_transport()],
                    deps(None, None, None)?,
                )
                .is_err()
            );
        }

        let empty_bindings = base_response_ok(Vec::new(), Vec::new());
        let error = RunEgressRuntime::from_fetch_response(
            "run-bad",
            "fence-1",
            empty_bindings,
            Vec::new(),
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("egress secret without bindings must fail"))?;
        assert_eq!(
            error,
            EgressRuntimeError::InvalidBinding(
                "egress proxy secret requires at least one secret_proxy_binding"
            )
        );

        let allowed_hosts_mismatch = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                "api.example.test",
            )],
            vec!["other.example.test".to_string()],
        );
        assert!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                allowed_hosts_mismatch,
                vec![valid_transport()],
                deps(None, None, None)?,
            )
            .is_err()
        );

        let git_gateway = response_with(RunSecret {
            delivery_mode: SecretDeliveryMode::GitGateway as i32,
            ..match base_response_ok(Vec::new(), Vec::new())
                .secrets
                .into_iter()
                .next()
            {
                Some(secret) => secret,
                None => return Err(test_error("fixture secret missing")),
            }
        });
        assert_eq!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                git_gateway,
                Vec::new(),
                deps(None, None, None)?,
            )
            .err(),
            Some(EgressRuntimeError::UnsupportedDeliveryMode)
        );

        let mut invalid_platform = base_response_ok(Vec::new(), Vec::new());
        invalid_platform.platform_egress_policy = Some(PlatformEgressPolicySnapshot {
            denylist_cidrs: vec!["not-a-cidr".to_string()],
            allowlist_cidrs: Vec::new(),
        });
        assert_eq!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                invalid_platform,
                Vec::new(),
                deps(None, None, None)?,
            )
            .err(),
            Some(EgressRuntimeError::InvalidPlatformPolicy)
        );

        let mut invalid_allowlist = base_response_ok(Vec::new(), Vec::new());
        invalid_allowlist.internal_egress_allowlist = vec![InternalEgressAllowlistEntry {
            hostname: "UPPER.internal.test".to_string(),
            pinned_ip_cidr: "10.0.0.0/8".to_string(),
            port: 443,
        }];
        assert_eq!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                invalid_allowlist,
                Vec::new(),
                deps(None, None, None)?,
            )
            .err(),
            Some(EgressRuntimeError::InvalidInternalAllowlist)
        );

        let missing_transport = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                "api.example.test",
            )],
            vec!["api.example.test".to_string()],
        );
        assert!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                missing_transport,
                Vec::new(),
                deps(None, None, None)?,
            )
            .is_err()
        );

        let extra_transport = base_response_ok(Vec::new(), Vec::new());
        assert!(
            RunEgressRuntime::from_fetch_response(
                "run-bad",
                "fence-1",
                extra_transport,
                vec![valid_transport()],
                deps(None, None, None)?,
            )
            .is_err()
        );

        let mut bad = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                "api.example.test",
            )],
            vec!["api.example.test".to_string()],
        );
        if let Some(secret) = bad.secrets.first_mut() {
            secret.secret_value = vec![0xff, 0xfe];
        }
        let error = RunEgressRuntime::from_fetch_response(
            "run-bad",
            "fence-1",
            bad,
            vec![valid_transport()],
            deps(None, None, None)?,
        )
        .err()
        .ok_or_else(|| test_error("non-UTF8 secret must fail"))?;
        assert!(!error.to_string().contains("sk-ant"));
        let _ = temp;
        Ok(())
    }

    #[test]
    fn runtime_starts_unix_listener_delivers_injected_header_without_raw_key() -> TestResult {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("gateway");
        let (ca_der, leaf_der, key_der) = generate_certificate(UPSTREAM_HOST)?;
        let body = r#"{"id":"msg_worker"}"#;
        let (upstream_address, requests, upstream_handle) =
            spawn_tls_upstream(leaf_der, key_der, body)?;
        let response = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                UPSTREAM_HOST,
            )],
            vec![UPSTREAM_HOST.to_string()],
        );
        let transports = vec![RunBindingTransport {
            binding_id: "ANTHROPIC_BASE_URL".to_string(),
            peer_identity: PeerIdentity::IsolatedGatewayToken("worker-token".to_string()),
            transport: TransportKind::UnixGateway {
                directory: directory.clone(),
                socket_name: "anthropic.sock".to_string(),
            },
        }];
        let mut runtime = RunEgressRuntime::from_fetch_response(
            "run-live",
            "fence-7",
            response,
            transports,
            deps(None, Some(upstream_address), Some(ca_der))?,
        )?;
        runtime.start()?;
        assert_eq!(runtime.active_keys().len(), 1);
        let endpoint = runtime
            .binding_endpoint("ANTHROPIC_BASE_URL")
            .ok_or_else(|| test_error("binding endpoint missing"))?;
        let mut stream = UnixStream::connect(&endpoint)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(b"XFEAT-GATEWAY-TOKEN worker-token\n")?;
        let guest_body = r#"{"model":"claude-test","max_tokens":1}"#;
        let request = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer guest-planted\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{guest_body}",
            guest_body.len()
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut guest_response = Vec::new();
        stream.read_to_end(&mut guest_response)?;
        let response_text = String::from_utf8_lossy(&guest_response);
        assert!(response_text.contains("HTTP/1.1 200 OK"));
        assert!(response_text.contains(body));
        assert!(
            !guest_response
                .windows(TEST_SECRET.len())
                .any(|window| window == TEST_SECRET.as_bytes())
        );
        let _ = upstream_handle.join();
        assert!(
            !requests
                .lock()
                .map_err(|_| test_error("poisoned requests"))?
                .is_empty()
        );
        if let Ok(recorded) = requests.lock() {
            let upstream_text = String::from_utf8_lossy(&recorded[0]);
            assert!(upstream_text.contains(&format!("x-api-key: {TEST_SECRET}\r\n")));
            assert!(upstream_text.contains(&format!("Host: {UPSTREAM_HOST}\r\n")));
            assert!(!upstream_text.contains("guest-planted"));
            assert!(!upstream_text.contains("evil.example"));
        }
        runtime.stop()?;
        assert!(runtime.active_keys().is_empty());
        assert!(!std::path::Path::new(&endpoint).exists());
        assert!(!directory.exists());
        // Repeated stop is idempotent.
        runtime.stop()?;
        Ok(())
    }

    #[test]
    fn token_identity_and_secret_value_are_redacted_from_debug() -> TestResult {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("gateway");
        let response = base_response_ok(
            vec![binding_json(
                "ANTHROPIC_BASE_URL",
                SecretProxyBindingMode::BaseUrlRewrite,
                UPSTREAM_HOST,
            )],
            vec![UPSTREAM_HOST.to_string()],
        );
        let transport = RunBindingTransport {
            binding_id: "ANTHROPIC_BASE_URL".to_string(),
            peer_identity: PeerIdentity::IsolatedGatewayToken("gateway-secret-token".to_string()),
            transport: TransportKind::UnixGateway {
                directory,
                socket_name: "a.sock".to_string(),
            },
        };
        let transport_debug = format!("{transport:?}");
        assert!(!transport_debug.contains("gateway-secret-token"));
        let runtime = RunEgressRuntime::from_fetch_response(
            "run-debug",
            "fence-1",
            response,
            vec![transport],
            deps(None, None, None)?,
        )?;
        let debug = format!("{runtime:?}");
        assert!(!debug.contains(TEST_SECRET));
        assert!(!debug.contains("gateway-secret-token"));
        let _ = temp;
        Ok(())
    }
}
