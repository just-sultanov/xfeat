use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::EgressError;
use crate::dns::{DestinationPolicy, IpResolver, resolve_and_pin_with_policy};
use crate::hooks::{EgressRequestHooks, NoopEgressHooks, RequestMetadata, ResponseMetadata};
use crate::tls::TlsClient;
use crate::transport::ProxyStream;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const READ_POLL_INTERVAL: Duration = Duration::from_millis(100);
const ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const CRLFCRLF: &[u8] = b"\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamScheme {
    Https,
}

impl UpstreamScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
        }
    }
}

/// Fixed upstream target configured for one listener binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    scheme: UpstreamScheme,
    host: String,
    port: u16,
}

impl UpstreamTarget {
    /// Creates a validated HTTPS upstream target.
    ///
    /// The target is fixed by the host-side binding and is never selected from
    /// the guest `Host` header or request target.
    pub fn https(host: impl Into<String>, port: u16) -> Result<Self, EgressError> {
        let host = host.into().to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 {
            return Err(EgressError::InvalidUpstream("invalid host length"));
        }
        if host.starts_with('.')
            || host.ends_with('.')
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
        {
            return Err(EgressError::InvalidUpstream("invalid host characters"));
        }
        if port == 0 {
            return Err(EgressError::InvalidUpstream("port must be non-zero"));
        }
        Ok(Self {
            scheme: UpstreamScheme::Https,
            host,
            port,
        })
    }

    /// Parses a single policy `upstream_url` into a fixed HTTPS target.
    ///
    /// The policy parser already enforces the single-origin HTTPS contract;
    /// this keeps the proxy-side construction on the same code path.
    pub fn from_url(value: &str) -> Result<Self, EgressError> {
        let parsed = xfeat_core::egress::parse_secret_proxy_upstream_url(value)
            .map_err(|_| EgressError::InvalidUpstream("invalid upstream_url"))?;
        if !parsed.scheme.eq_ignore_ascii_case("https") {
            return Err(EgressError::InvalidUpstream("invalid upstream_url scheme"));
        }
        Self::https(parsed.host, parsed.port)
    }

    pub fn scheme(&self) -> &str {
        self.scheme.as_str()
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Header injected by the proxy, replacing any guest-supplied value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHeader {
    name: String,
    value_prefix: String,
}

impl SecretHeader {
    pub fn new(
        name: impl Into<String>,
        value_prefix: impl Into<String>,
    ) -> Result<Self, EgressError> {
        let name = name.into().to_ascii_lowercase();
        let value_prefix = value_prefix.into();
        if name.is_empty() || !name.bytes().all(is_header_token_char) {
            return Err(EgressError::InvalidUpstream("invalid secret header name"));
        }
        if xfeat_core::egress::is_reserved_secret_header_name(&name) {
            return Err(EgressError::InvalidUpstream(
                "reserved framing or hop-by-hop secret header name",
            ));
        }
        if value_prefix.contains('\r') || value_prefix.contains('\n') {
            return Err(EgressError::InvalidUpstream("invalid secret header prefix"));
        }
        Ok(Self { name, value_prefix })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value_prefix(&self) -> &str {
        &self.value_prefix
    }
}

/// Secret value held only by the host-side proxy; `Debug` never reveals it.
#[derive(Clone)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Result<Self, EgressError> {
        let value = value.into();
        if value.is_empty() || value.contains('\r') || value.contains('\n') {
            return Err(EgressError::InvalidUpstream("invalid secret value"));
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretValue(<redacted>)")
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

/// Transport-level peer identity bound to a listener.
#[derive(Clone, PartialEq, Eq)]
pub enum PeerIdentity {
    /// Linux/Kata `AF_VSOCK` peer CID (`sockaddr_vm.svm_cid == guest_cid`).
    VsockGuestCid(u32),
    /// Host Unix-socket gateway peer UID verified from kernel peer credentials
    /// (Linux `SO_PEERCRED`; unsupported/fail-closed on other platforms).
    UnixGatewayUid(u32),
    /// Isolated point-to-point gateway token or socket identity.
    IsolatedGatewayToken(String),
}

impl fmt::Debug for PeerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VsockGuestCid(cid) => write!(formatter, "VsockGuestCid({cid})"),
            Self::UnixGatewayUid(uid) => write!(formatter, "UnixGatewayUid({uid})"),
            Self::IsolatedGatewayToken(_) => {
                formatter.write_str("IsolatedGatewayToken(<redacted>)")
            }
        }
    }
}

/// Peer credentials observed by the transport adapter on each connection.
#[derive(Clone, PartialEq, Eq)]
pub struct TransportPeer {
    pub identity: PeerIdentity,
    pub fencing_token: String,
}

impl fmt::Debug for TransportPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportPeer")
            .field("identity", &self.identity)
            .field("fencing_token", &"<redacted>")
            .finish()
    }
}

/// One dedicated listener binding: `(run_id, binding_id)` plus fencing and peer identity.
#[derive(Clone)]
pub struct ListenerBinding {
    pub run_id: String,
    pub binding_id: String,
    pub fencing_token: String,
    pub peer_identity: PeerIdentity,
    pub upstream: UpstreamTarget,
    pub secret_id: String,
    pub secret_header: SecretHeader,
    pub secret: SecretValue,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
}

impl fmt::Debug for ListenerBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListenerBinding")
            .field("run_id", &self.run_id)
            .field("binding_id", &self.binding_id)
            .field("fencing_token", &"<redacted>")
            .field("peer_identity", &self.peer_identity)
            .field("upstream", &self.upstream)
            .field("secret_id", &self.secret_id)
            .field("secret_header", &self.secret_header)
            .field("secret", &"<redacted>")
            .field("allowed_methods", &self.allowed_methods)
            .field("allowed_path_prefixes", &self.allowed_path_prefixes)
            .finish()
    }
}

impl ListenerBinding {
    /// Listener key: exactly one listener per `(run_id, binding_id)`.
    pub fn listener_key(&self) -> (&str, &str) {
        (&self.run_id, &self.binding_id)
    }

    /// Compares two binding plans without exposing the secret value in a
    /// comparison result.
    pub(crate) fn same_plan(&self, other: &Self) -> bool {
        self.run_id == other.run_id
            && self.binding_id == other.binding_id
            && self.fencing_token == other.fencing_token
            && self.peer_identity == other.peer_identity
            && self.upstream == other.upstream
            && self.secret_id == other.secret_id
            && self.secret_header == other.secret_header
            && self.secret.expose() == other.secret.expose()
            && self.allowed_methods == other.allowed_methods
            && self.allowed_path_prefixes == other.allowed_path_prefixes
    }

    /// Checks the fencing epoch and transport peer identity for a connection.
    pub fn allows(&self, peer: &TransportPeer) -> Result<(), EgressError> {
        if peer.identity != self.peer_identity {
            return Err(EgressError::BindingMismatch("peer identity"));
        }
        if peer.fencing_token != self.fencing_token {
            return Err(EgressError::BindingMismatch("fencing token"));
        }
        Ok(())
    }

    pub(crate) fn validate_binding(&self) -> Result<(), EgressError> {
        self.validate()
    }

    fn validate(&self) -> Result<(), EgressError> {
        if self.run_id.is_empty() || self.binding_id.is_empty() {
            return Err(EgressError::InvalidUpstream("empty run_id or binding_id"));
        }
        if self.fencing_token.is_empty() || self.secret_id.is_empty() {
            return Err(EgressError::InvalidUpstream(
                "empty fencing_token or secret_id",
            ));
        }
        if matches!(&self.peer_identity, PeerIdentity::IsolatedGatewayToken(token) if token.is_empty())
        {
            return Err(EgressError::InvalidUpstream("empty gateway token"));
        }
        if self.allowed_methods.is_empty() || self.allowed_path_prefixes.is_empty() {
            return Err(EgressError::InvalidUpstream(
                "empty method or path allowlist",
            ));
        }
        if self
            .allowed_path_prefixes
            .iter()
            .any(|prefix| !prefix.starts_with('/'))
        {
            return Err(EgressError::InvalidUpstream(
                "path prefix must start with /",
            ));
        }
        Ok(())
    }

    fn check_method(&self, method: &str) -> Result<(), EgressError> {
        let method_allowed = self
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(method));
        if !method_allowed {
            return Err(EgressError::MethodNotAllowed);
        }
        Ok(())
    }

    fn check_allowed_path(&self, path: &str) -> Result<(), EgressError> {
        let path_allowed = self
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix));
        if !path_allowed {
            return Err(EgressError::PathNotAllowed);
        }
        Ok(())
    }

    #[cfg(test)]
    fn check_method_and_path(&self, method: &str, target: &str) -> Result<(), EgressError> {
        self.check_method(method)?;
        let path = target.split('?').next().unwrap_or(target);
        if validate_request_path(path).is_err() {
            return Err(EgressError::PathNotAllowed);
        }
        self.check_allowed_path(path)
    }

    /// Path validity was already enforced by `read_request`; only check the
    /// method and path allowlist here.
    fn check_method_and_validated_path(
        &self,
        method: &str,
        target: &str,
    ) -> Result<(), EgressError> {
        self.check_method(method)?;
        let path = target.split('?').next().unwrap_or(target);
        self.check_allowed_path(path)
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return prefix.ends_with('/') || rest.starts_with('/');
    }
    false
}

fn is_dangerous_decoded_path_byte(byte: u8) -> bool {
    byte == b'.' || byte == b'/' || byte == b'\\' || byte == 0 || byte < 0x20 || byte == 0x7f
}

fn validate_request_path(path: &str) -> Result<(), ()> {
    if path.is_empty() || !path.starts_with('/') || path.contains('\\') {
        return Err(());
    }
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            return Err(());
        }
    }
    let bytes = path.as_bytes();
    let mut index = 0;
    let mut decoded = Vec::with_capacity(bytes.len());
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let high = hex_value(bytes[index + 1]).ok_or(())?;
            let low = hex_value(bytes[index + 2]).ok_or(())?;
            let value = (high << 4) | low;
            if is_dangerous_decoded_path_byte(value) {
                return Err(());
            }
            decoded.push(value);
            index += 3;
        } else {
            let value = bytes[index];
            if value < 0x20 || value == 0x7f {
                return Err(());
            }
            decoded.push(value);
            index += 1;
        }
    }
    // Fail closed on any remaining percent-encoded triplet after one decode
    // layer instead of recursively decoding nested layers (linear CPU/alloc).
    let mut scan = 0usize;
    while scan + 2 < decoded.len() {
        if decoded[scan] == b'%'
            && hex_value(decoded[scan + 1]).is_some()
            && hex_value(decoded[scan + 2]).is_some()
        {
            return Err(());
        }
        scan += 1;
    }
    Ok(())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Opaque configuration identity for listener reconciliation: equal values
/// mean a rebuild of the frontend has the same destination policy, dependency
/// instances and TLS root configuration. Pointer identities make a new
/// dependency instance trigger a fail-closed listener rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyConfigFingerprint {
    pub destination_policy: DestinationPolicy,
    pub hooks: usize,
    pub resolver: usize,
    pub dialer: usize,
    pub tls: usize,
    pub timeout: Duration,
}

/// Transport for the pinned upstream IP address.
pub trait SocketDialer: Send + Sync {
    fn connect(&self, address: SocketAddr, timeout: Duration) -> Result<TcpStream, EgressError>;
}

/// Production dialer: connects only to the numeric `SocketAddr` resolved and pinned by the proxy.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSocketDialer;

impl SocketDialer for SystemSocketDialer {
    fn connect(&self, address: SocketAddr, timeout: Duration) -> Result<TcpStream, EgressError> {
        TcpStream::connect_timeout(&address, timeout)
            .map_err(|error| EgressError::ConnectFailed(error.to_string()))
    }
}

/// Host-side Secretless Proxy for one `(run_id, binding_id)` listener.
pub struct SecretlessProxy {
    binding: Arc<ListenerBinding>,
    resolver: Arc<dyn IpResolver>,
    tls: TlsClient,
    dialer: Arc<dyn SocketDialer>,
    timeout: Duration,
    destination_policy: DestinationPolicy,
    hooks: Arc<dyn EgressRequestHooks>,
}

impl SecretlessProxy {
    pub fn new(
        binding: ListenerBinding,
        resolver: Arc<dyn IpResolver>,
        tls: TlsClient,
        dialer: Arc<dyn SocketDialer>,
    ) -> Result<Self, EgressError> {
        binding.validate()?;
        Ok(Self {
            binding: Arc::new(binding),
            resolver,
            tls,
            dialer,
            timeout: DEFAULT_TIMEOUT,
            destination_policy: DestinationPolicy::strict_global(),
            hooks: Arc::new(NoopEgressHooks),
        })
    }

    /// Sets the destination policy applied to every new connection's DNS
    /// resolution (strict global + mandatory denylist by default).
    #[must_use]
    pub fn with_destination_policy(mut self, policy: DestinationPolicy) -> Self {
        self.destination_policy = policy;
        self
    }

    /// Sets the request-path hook implementation (no-op by default).
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn EgressRequestHooks>) -> Self {
        self.hooks = hooks;
        self
    }

    pub fn binding(&self) -> &ListenerBinding {
        &self.binding
    }

    pub fn destination_policy(&self) -> &DestinationPolicy {
        &self.destination_policy
    }

    pub(crate) fn config_fingerprint(&self) -> ProxyConfigFingerprint {
        ProxyConfigFingerprint {
            destination_policy: self.destination_policy.clone(),
            hooks: Arc::as_ptr(&self.hooks) as *const () as usize,
            resolver: Arc::as_ptr(&self.resolver) as *const () as usize,
            dialer: Arc::as_ptr(&self.dialer) as *const () as usize,
            tls: self.tls.config_fingerprint(),
            timeout: self.timeout,
        }
    }

    /// Handles one guest connection with transport-provided peer identity and fencing token.
    pub fn handle_connection<S: ProxyStream>(
        &self,
        mut stream: S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        let _ = stream.set_read_timeout(Some(READ_POLL_INTERVAL));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let outcome = self.handle_stream(&mut stream, peer);
        if outcome.is_err() {
            drain_after_error(&mut stream);
        }
        outcome
    }

    /// Handles one accepted proxy stream (base_url_rewrite frontend).
    pub(crate) fn handle_accepted_stream(
        &self,
        stream: &mut dyn ProxyStream,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        let _ = stream.set_read_timeout(Some(READ_POLL_INTERVAL));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let outcome = self.handle_stream(stream, peer);
        if outcome.is_err() {
            drain_after_error(stream);
        }
        outcome
    }

    /// Handles one request on an already-established guest stream (plain TCP or ephemeral-CA TLS).
    pub(crate) fn handle_stream<S: Read + Write + ?Sized>(
        &self,
        stream: &mut S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        let outcome = self.process_request(stream, peer);
        if let Err(error) = &outcome {
            let reply = error_reply(error);
            let message = Zeroizing::new(error.to_string());
            // Best-effort write of the error response; the original error is returned.
            let _ = write_error_response(stream, reply.status, reply.reason, reply.code, &message);
        }
        outcome
    }

    fn process_request<S: Read + Write + ?Sized>(
        &self,
        guest: &mut S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        self.binding.allows(peer)?;
        let request_deadline = Instant::now() + self.timeout;
        let request = read_request(guest, request_deadline)?;
        self.binding
            .check_method_and_validated_path(request.method.as_str(), request.target.as_str())?;
        let request_metadata = self.request_metadata(&request.method, &request.target);
        self.hooks.before_request(&request_metadata)?;

        let pinned_ip = resolve_and_pin_with_policy(
            self.binding.upstream.host(),
            self.binding.upstream.port(),
            self.resolver.as_ref(),
            &self.destination_policy,
        )?;
        let address = SocketAddr::new(pinned_ip, self.binding.upstream.port());
        let upstream_tcp = self.dialer.connect(address, self.timeout)?;
        configure_timeouts(&upstream_tcp, self.timeout);

        let upstream_request = build_upstream_request(&self.binding, &request)?;
        let mut upstream = self
            .tls
            .connect(upstream_tcp, self.binding.upstream.host())?;
        upstream
            .write_all(upstream_request.as_slice())
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        upstream
            .flush()
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        configure_read_timeout(&upstream.sock, READ_POLL_INTERVAL);

        let response_deadline = Instant::now() + self.timeout;
        let response = read_response(&mut upstream, response_deadline)?;
        write_guest_response(guest, &response, self.binding.secret.expose())?;
        self.hooks.after_response(&ResponseMetadata {
            run_id: request_metadata.run_id,
            binding_id: request_metadata.binding_id,
            secret_id: request_metadata.secret_id,
            upstream_host: request_metadata.upstream_host,
            upstream_port: request_metadata.upstream_port,
            method: request_metadata.method,
            path: request_metadata.path,
            status: response.status,
            response_bytes: response.body.len(),
        });
        Ok(())
    }

    fn request_metadata(&self, method: &str, target: &str) -> RequestMetadata {
        let path = target.split('?').next().unwrap_or(target).to_string();
        RequestMetadata {
            run_id: self.binding.run_id.clone(),
            binding_id: self.binding.binding_id.clone(),
            secret_id: self.binding.secret_id.clone(),
            upstream_host: self.binding.upstream.host().to_string(),
            upstream_port: self.binding.upstream.port(),
            method: method.to_string(),
            path,
        }
    }
}

struct Request {
    method: Zeroizing<String>,
    target: Zeroizing<String>,
    headers: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    body: Zeroizing<Vec<u8>>,
    had_content_length: bool,
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("method", &self.method.as_str())
            .field("target", &self.target.as_str())
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("had_content_length", &self.had_content_length)
            .finish()
    }
}

struct Response {
    version: Zeroizing<String>,
    status: u16,
    reason: Zeroizing<String>,
    headers: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Response {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Response")
            .field("version", &self.version.as_str())
            .field("status", &self.status)
            .field("reason", &self.reason.as_str())
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

fn read_request<R: Read + ?Sized>(
    stream: &mut R,
    deadline: Instant,
) -> Result<Request, EgressError> {
    let (head, remainder) =
        read_head(stream, MAX_HEADER_BYTES, deadline).map_err(|error| match error {
            EgressError::Io(message) => {
                EgressError::InvalidRequest(if message.contains("timed out") {
                    "request timed out"
                } else {
                    "request read failed"
                })
            }
            other => other,
        })?;
    let (start_line, headers) = parse_header_block(&head).map_err(EgressError::InvalidRequest)?;
    let mut parts = start_line.as_str().split(' ');
    let method = parts
        .next()
        .ok_or(EgressError::InvalidRequest("missing method"))?;
    let target = parts
        .next()
        .ok_or(EgressError::InvalidRequest("missing target"))?;
    let version = parts
        .next()
        .ok_or(EgressError::InvalidRequest("missing version"))?;
    if parts.next().is_some() {
        return Err(EgressError::InvalidRequest("malformed request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(EgressError::InvalidRequest("unsupported HTTP version"));
    }
    if method.is_empty() || !method.bytes().all(is_header_token_char) {
        return Err(EgressError::InvalidRequest("malformed method"));
    }
    if !target.starts_with('/')
        || target.starts_with("//")
        || target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(EgressError::InvalidRequest(
            "only origin-form targets are allowed",
        ));
    }
    let target_path = target.split('?').next().unwrap_or(target);
    if validate_request_path(target_path).is_err() {
        return Err(EgressError::InvalidRequest(
            "invalid request path traversal or encoding",
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut saw_host = false;
    for (name, value) in &headers {
        if name.as_str() == "transfer-encoding" {
            return Err(EgressError::InvalidRequest(
                "transfer-encoding is not supported",
            ));
        }
        if name.as_str() == "host" {
            if saw_host {
                return Err(EgressError::InvalidRequest("duplicate host header"));
            }
            saw_host = true;
        }
        if name.as_str() == "content-length" {
            if content_length.is_some() {
                return Err(EgressError::InvalidRequest("duplicate content-length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| EgressError::InvalidRequest("invalid content-length"))?;
            if parsed > MAX_REQUEST_BODY_BYTES {
                return Err(EgressError::InvalidRequest("request body too large"));
            }
            content_length = Some(parsed);
        }
    }

    let length = content_length.unwrap_or(0);
    if remainder.len() > length {
        return Err(EgressError::InvalidRequest(
            "unexpected bytes after request body",
        ));
    }
    let mut body = remainder;
    if body.len() < length {
        let missing = length - body.len();
        let mut tail = Zeroizing::new(vec![0u8; missing]);
        let mut filled = 0usize;
        while filled < missing {
            let read = read_some_until(stream, &mut tail[filled..], deadline)
                .map_err(|_| EgressError::InvalidRequest("incomplete request body"))?;
            if read == 0 {
                return Err(EgressError::InvalidRequest("incomplete request body"));
            }
            filled += read;
        }
        body.extend_from_slice(&tail);
    }

    Ok(Request {
        method: Zeroizing::new(method.to_ascii_uppercase()),
        target: Zeroizing::new(target.to_string()),
        headers,
        body,
        had_content_length: content_length.is_some(),
    })
}

fn build_upstream_request(
    binding: &ListenerBinding,
    request: &Request,
) -> Result<Zeroizing<Vec<u8>>, EgressError> {
    let mut output = Zeroizing::new(Vec::new());
    let write_failed = |error: std::io::Error| EgressError::Io(error.to_string());
    write!(
        &mut *output,
        "{} {} HTTP/1.1\r\n",
        request.method.as_str(),
        request.target.as_str()
    )
    .map_err(write_failed)?;
    if binding.upstream.port() == 443 {
        write!(&mut *output, "Host: {}\r\n", binding.upstream.host()).map_err(write_failed)?;
    } else {
        write!(
            &mut *output,
            "Host: {}:{}\r\n",
            binding.upstream.host(),
            binding.upstream.port()
        )
        .map_err(write_failed)?;
    }
    for (name, value) in &request.headers {
        if name.as_str() == "host"
            || name.as_str() == "content-length"
            || name.as_str() == "accept-encoding"
            || name.as_str() == binding.secret_header.name()
            || is_stripped_guest_header(name.as_str())
            || is_hop_by_hop_header(name.as_str())
        {
            continue;
        }
        write!(&mut *output, "{}: {}\r\n", name.as_str(), value.as_str()).map_err(write_failed)?;
    }
    if request.had_content_length || !request.body.is_empty() {
        write!(&mut *output, "Content-Length: {}\r\n", request.body.len()).map_err(write_failed)?;
    }
    write!(
        &mut *output,
        "{}: {}{}\r\n",
        binding.secret_header.name(),
        binding.secret_header.value_prefix(),
        binding.secret.expose()
    )
    .map_err(write_failed)?;
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    output.extend_from_slice(&request.body);
    Ok(output)
}

fn is_stripped_guest_header(name: &str) -> bool {
    matches!(name, "authorization" | "x-api-key" | "proxy-authorization")
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn read_response<R: Read>(stream: &mut R, deadline: Instant) -> Result<Response, EgressError> {
    let (head, remainder) =
        read_head(stream, MAX_HEADER_BYTES, deadline).map_err(|error| match error {
            EgressError::Io(message) => EgressError::Tls(message),
            EgressError::InvalidRequest(reason) => EgressError::InvalidUpstreamResponse(reason),
            other => other,
        })?;
    let (start_line, headers) =
        parse_header_block(&head).map_err(EgressError::InvalidUpstreamResponse)?;
    let mut parts = start_line.as_str().splitn(3, ' ');
    let version = parts.next().ok_or(EgressError::InvalidUpstreamResponse(
        "missing response version",
    ))?;
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(EgressError::InvalidUpstreamResponse(
            "unsupported response version",
        ));
    }
    let status_text = parts
        .next()
        .ok_or(EgressError::InvalidUpstreamResponse("missing status"))?;
    if status_text.len() != 3 || !status_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(EgressError::InvalidUpstreamResponse("invalid status"));
    }
    let status = status_text
        .parse::<u16>()
        .map_err(|_| EgressError::InvalidUpstreamResponse("invalid status"))?;
    if !(100..=599).contains(&status) {
        return Err(EgressError::InvalidUpstreamResponse("status out of range"));
    }
    if (300..=399).contains(&status) {
        return Err(EgressError::RedirectBlocked(status));
    }
    for (name, value) in &headers {
        if name.as_str() == "transfer-encoding" {
            return Err(EgressError::SecretLeakBlocked);
        }
        if name.as_str() == "content-encoding"
            && !value.is_empty()
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err(EgressError::SecretLeakBlocked);
        }
    }
    let reason_text = parts.next().unwrap_or("");
    if !reason_text
        .bytes()
        .all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(EgressError::InvalidUpstreamResponse(
            "invalid reason phrase",
        ));
    }
    let reason = Zeroizing::new(reason_text.to_string());

    let mut body = remainder;
    loop {
        if body.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(EgressError::ResponseTooLarge);
        }
        let mut chunk = Zeroizing::new([0u8; 8192]);
        match read_some_until(stream, &mut chunk[..], deadline) {
            Ok(0) => break,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(EgressError::Tls("upstream response timed out".to_string()));
            }
            Err(error) => return Err(EgressError::Tls(error.to_string())),
        }
    }
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return Err(EgressError::ResponseTooLarge);
    }
    let version = if version == "HTTP/1.0" {
        Zeroizing::new("HTTP/1.0".to_string())
    } else {
        Zeroizing::new("HTTP/1.1".to_string())
    };
    Ok(Response {
        version,
        status,
        reason,
        headers,
        body,
    })
}

fn write_guest_response<W: Write + ?Sized>(
    stream: &mut W,
    response: &Response,
    secret: &str,
) -> Result<(), EgressError> {
    let mut output = Zeroizing::new(Vec::new());
    let write_failed = |error: std::io::Error| EgressError::Io(error.to_string());
    write!(
        &mut *output,
        "{} {} {}\r\n",
        response.version.as_str(),
        response.status,
        response.reason.as_str()
    )
    .map_err(write_failed)?;
    for (name, value) in &response.headers {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        write!(&mut *output, "{}: {}\r\n", name.as_str(), value.as_str()).map_err(write_failed)?;
    }
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    output.extend_from_slice(&response.body);
    if contains_secret(&output, secret) {
        return Err(EgressError::SecretLeakBlocked);
    }
    stream.write_all(output.as_slice())?;
    stream.flush()?;
    Ok(())
}

fn contains_secret(bytes: &[u8], secret: &str) -> bool {
    let needle = secret.as_bytes();
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

type HeadRead = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn read_head<R: Read + ?Sized>(
    stream: &mut R,
    max_header: usize,
    deadline: Instant,
) -> Result<HeadRead, EgressError> {
    let mut buffer = Zeroizing::new(Vec::new());
    loop {
        if let Some(position) = find_header_end(buffer.as_slice()) {
            if position + 4 > max_header {
                return Err(EgressError::InvalidRequest("header block too large"));
            }
            let head = Zeroizing::new(buffer[..position + 4].to_vec());
            let remainder = Zeroizing::new(buffer[position + 4..].to_vec());
            return Ok((head, remainder));
        }
        if buffer.len() > max_header {
            return Err(EgressError::InvalidRequest("header block too large"));
        }
        let mut chunk = Zeroizing::new([0u8; 4096]);
        let read = read_some_until(stream, &mut chunk[..], deadline)?;
        if read == 0 {
            return Err(EgressError::InvalidRequest(
                "connection closed before headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > max_header && find_header_end(buffer.as_slice()).is_none() {
            return Err(EgressError::InvalidRequest("header block too large"));
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(CRLFCRLF.len())
        .position(|window| window == CRLFCRLF)
}

type HeaderBlock = (
    Zeroizing<String>,
    Vec<(Zeroizing<String>, Zeroizing<String>)>,
);

fn parse_header_block(head: &[u8]) -> Result<HeaderBlock, &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "header block is not UTF-8")?;
    for line in text.split("\r\n") {
        if line
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || byte >= 0x80)
        {
            return Err("header block contains control or non-ASCII bytes");
        }
    }
    let mut lines = text.split("\r\n");
    let start_line = lines.next().ok_or("missing start line")?;
    if start_line.is_empty() {
        return Err("empty start line");
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("obsolete header folding");
        }
        let (raw_name, value) = line.split_once(':').ok_or("malformed header")?;
        if raw_name.is_empty() || !raw_name.bytes().all(is_header_token_char) {
            return Err("malformed header name");
        }
        if value
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || byte >= 0x80)
        {
            return Err("malformed header value");
        }
        headers.push((
            Zeroizing::new(raw_name.to_ascii_lowercase()),
            Zeroizing::new(value.trim().to_string()),
        ));
    }
    Ok((Zeroizing::new(start_line.to_string()), headers))
}

fn is_header_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn configure_timeouts(stream: &TcpStream, timeout: Duration) {
    // Timeout configuration is best-effort; failures are intentionally ignored
    // because the stream remains usable with OS defaults.
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
}

fn configure_read_timeout(stream: &TcpStream, timeout: Duration) {
    let _ = stream.set_read_timeout(Some(timeout));
}

fn read_some_until<R: Read + ?Sized>(
    stream: &mut R,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<usize, io::Error> {
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "read deadline exceeded",
            ));
        }
        match stream.read(buffer) {
            Ok(0) => return Ok(0),
            Ok(read) => return Ok(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error),
        }
    }
}

fn drain_after_error(stream: &mut dyn ProxyStream) {
    let _ = stream.shutdown_write();
    let deadline = Instant::now() + ERROR_DRAIN_TIMEOUT;
    let mut sink = Zeroizing::new([0u8; 1024]);
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining.min(READ_POLL_INTERVAL)));
        match stream.read(&mut sink[..]) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

struct ErrorReply {
    status: u16,
    reason: &'static str,
    code: &'static str,
}

fn error_reply(error: &EgressError) -> ErrorReply {
    match error {
        EgressError::InvalidRequest(_) => ErrorReply {
            status: 400,
            reason: "Bad Request",
            code: "invalid_request",
        },
        EgressError::BindingMismatch(_) => ErrorReply {
            status: 403,
            reason: "Forbidden",
            code: "binding_mismatch",
        },
        EgressError::MethodNotAllowed => ErrorReply {
            status: 403,
            reason: "Forbidden",
            code: "method_not_allowed",
        },
        EgressError::PathNotAllowed => ErrorReply {
            status: 403,
            reason: "Forbidden",
            code: "path_not_allowed",
        },
        EgressError::InvalidUpstream(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "invalid_upstream",
        },
        EgressError::ResolveFailed(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "resolve_failed",
        },
        EgressError::NoGlobalAddress => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "no_global_address",
        },
        EgressError::NonGlobalAddress(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "non_global_address",
        },
        EgressError::PlatformDeniedAddress(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "platform_denied_address",
        },
        EgressError::RequestDenied => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "request_denied",
        },
        EgressError::ConnectFailed(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "connect_failed",
        },
        EgressError::Tls(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "tls_failed",
        },
        EgressError::InvalidUpstreamResponse(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "invalid_upstream_response",
        },
        EgressError::RedirectBlocked(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "upstream_redirect_blocked",
        },
        EgressError::SecretLeakBlocked => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "secret_leak_blocked",
        },
        EgressError::ResponseTooLarge => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "response_too_large",
        },
        EgressError::Io(_) => ErrorReply {
            status: 502,
            reason: "Bad Gateway",
            code: "io_error",
        },
    }
}

fn write_error_response<W: Write + ?Sized>(
    stream: &mut W,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
) -> Result<(), EgressError> {
    let sanitized = Zeroizing::new(message.replace(['\r', '\n'], " "));
    let body = Zeroizing::new(format!("{code}: {}\n", sanitized.as_str()));
    let response = Zeroizing::new(format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body.as_str()
    ));
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use std::time::{Duration, Instant};

    use super::{
        ListenerBinding, PeerIdentity, SecretHeader, SecretValue, TransportPeer, UpstreamTarget,
        build_upstream_request, error_reply, path_matches_prefix, read_request,
        validate_request_path,
    };
    use crate::EgressError;
    use crate::dns::{IpResolver, SystemIpResolver};
    use crate::tls::TlsClient;

    fn sample_binding() -> Result<ListenerBinding, EgressError> {
        Ok(ListenerBinding {
            run_id: "run-1".to_string(),
            binding_id: "binding-1".to_string(),
            fencing_token: "fence-7".to_string(),
            peer_identity: PeerIdentity::VsockGuestCid(1001),
            upstream: UpstreamTarget::https("api.anthropic.com", 443)?,
            secret_id: "secret-1".to_string(),
            secret_header: SecretHeader::new("x-api-key", "")?,
            secret: SecretValue::new("test-secret-value")?,
            allowed_methods: vec!["POST".to_string()],
            allowed_path_prefixes: vec!["/v1/messages".to_string()],
        })
    }

    #[test]
    fn listener_binding_is_keyed_and_checks_fencing_and_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        let binding = sample_binding()?;
        let other_binding = ListenerBinding {
            binding_id: "binding-2".to_string(),
            ..sample_binding()?
        };
        assert_eq!(binding.listener_key(), ("run-1", "binding-1"));
        assert_ne!(binding.listener_key(), other_binding.listener_key());

        let good_peer = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(1001),
            fencing_token: "fence-7".to_string(),
        };
        assert!(binding.allows(&good_peer).is_ok());

        let wrong_cid = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(1002),
            fencing_token: "fence-7".to_string(),
        };
        assert!(matches!(
            binding.allows(&wrong_cid),
            Err(EgressError::BindingMismatch("peer identity"))
        ));

        let stale_fence = TransportPeer {
            identity: PeerIdentity::VsockGuestCid(1001),
            fencing_token: "fence-6".to_string(),
        };
        assert!(matches!(
            binding.allows(&stale_fence),
            Err(EgressError::BindingMismatch("fencing token"))
        ));

        let proxy = super::SecretlessProxy::new(
            binding,
            Arc::new(SystemIpResolver),
            TlsClient::with_roots(Vec::new())?,
            Arc::new(super::SystemSocketDialer),
        )?;
        assert_eq!(proxy.binding().secret_id, "secret-1");
        Ok(())
    }

    #[test]
    fn upstream_target_rejects_unvalidated_values() {
        assert!(UpstreamTarget::https("", 443).is_err());
        assert!(UpstreamTarget::https("api.example.test", 0).is_err());
        assert!(UpstreamTarget::https("api.example.test/path", 443).is_err());
        assert!(UpstreamTarget::https("api.example.test:443", 443).is_err());
        assert!(UpstreamTarget::https("api.example.test", 443).is_ok());
    }

    #[test]
    fn upstream_target_from_url_matches_policy_parser() -> Result<(), Box<dyn std::error::Error>> {
        let target = UpstreamTarget::from_url("https://API.Example.Test")?;
        assert_eq!(target.scheme(), "https");
        assert_eq!(target.host(), "api.example.test");
        assert_eq!(target.port(), 443);
        let explicit = UpstreamTarget::from_url("https://api.example.test:443")?;
        assert_eq!(explicit, target);
        let custom = UpstreamTarget::from_url("https://api.example.test:8443")?;
        assert_eq!(custom.port(), 8443);
        for invalid in [
            "",
            "http://api.example.test",
            "https://api.example.test/v1",
            "https://api.example.test?x=1",
            "https://api.example.test#fragment",
            "https://user:pass@api.example.test", // betterleaks:allow
            "https://api.example.test:0",
            " https://api.example.test",
        ] {
            assert!(
                UpstreamTarget::from_url(invalid).is_err(),
                "{invalid:?} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn secret_debug_is_redacted() -> Result<(), Box<dyn std::error::Error>> {
        let secret = SecretValue::new("super-secret-test-value")?;
        let debug = format!("{secret:?}");
        assert!(!debug.contains("super-secret-test-value"));
        assert!(debug.contains("<redacted>"));
        Ok(())
    }

    #[test]
    fn method_and_path_allowlist_uses_segment_boundaries() -> Result<(), Box<dyn std::error::Error>>
    {
        assert!(path_matches_prefix("/v1/messages", "/v1/messages"));
        assert!(path_matches_prefix(
            "/v1/messages/count_tokens",
            "/v1/messages"
        ));
        assert!(!path_matches_prefix("/v1/messagesevil", "/v1/messages"));
        assert!(!path_matches_prefix("/v1/models", "/v1/messages"));

        let binding = sample_binding()?;
        assert!(
            binding
                .check_method_and_path("POST", "/v1/messages?beta=true")
                .is_ok()
        );
        assert!(matches!(
            binding.check_method_and_path("GET", "/v1/messages"),
            Err(EgressError::MethodNotAllowed)
        ));
        assert!(matches!(
            binding.check_method_and_path("POST", "/v1/models"),
            Err(EgressError::PathNotAllowed)
        ));
        for traversal in [
            "/v1/messages/../admin",
            "/v1/messages/%2e%2e/admin",
            "/v1/messages/%2E%2E/admin",
            "/v1/messages/%2fadmin",
            "/v1/messages/%252e%252e/admin",
            "/v1/messages/%252fadmin",
            "/v1/messages/%255cadmin",
            "/v1/messages/%25%32%65%25%32%65/admin",
            "/v1/messages\\..\\admin",
        ] {
            assert!(
                matches!(
                    binding.check_method_and_path("POST", traversal),
                    Err(EgressError::PathNotAllowed)
                ),
                "traversal {traversal:?} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn percent_decode_path_validation_is_single_layer_and_bounded()
    -> Result<(), Box<dyn std::error::Error>> {
        let binding = sample_binding()?;
        assert!(
            binding
                .check_method_and_path("POST", "/v1/messages/%61bc")
                .is_ok()
        );
        assert!(validate_request_path("/v1/messages/plain/path").is_ok());
        for double_encoded in [
            "/v1/messages/%252e%252e/admin",
            "/v1/messages/%252fadmin",
            "/v1/messages/%255cadmin",
            "/v1/messages/%25%32%65%25%32%65/admin",
            "/v1/messages/%2561",
        ] {
            assert!(
                validate_request_path(double_encoded).is_err(),
                "{double_encoded:?} must be rejected"
            );
        }
        let layers = 32_760usize;
        for hex in ["61", "2e"] {
            let mut nested = String::with_capacity(2 * layers + 1);
            nested.push('%');
            for _ in 1..layers {
                nested.push_str("25");
            }
            nested.push_str(hex);
            let path = format!("/v1/messages/{nested}");
            assert!(path.len() <= 64 * 1024);
            assert!(path.len() >= 64 * 1024 - 8);
            let started = Instant::now();
            assert!(
                validate_request_path(&path).is_err(),
                "deep nested encoded path must be rejected fail-closed"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "deep nested path validation took {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    #[test]
    fn binding_peer_and_token_debug_are_redacted() -> Result<(), Box<dyn std::error::Error>> {
        let mut binding = sample_binding()?;
        binding.fencing_token = "fence-secret-token".to_string();
        binding.peer_identity =
            PeerIdentity::IsolatedGatewayToken("gateway-bearer-token".to_string());
        let binding_debug = format!("{binding:?}");
        let identity_debug = format!("{:?}", binding.peer_identity);
        let peer = TransportPeer {
            identity: binding.peer_identity.clone(),
            fencing_token: "fence-secret-token".to_string(),
        };
        let peer_debug = format!("{peer:?}");
        for rendered in [binding_debug, identity_debug, peer_debug] {
            assert!(!rendered.contains("gateway-bearer-token"));
            assert!(!rendered.contains("fence-secret-token"));
            assert!(rendered.contains("<redacted>"));
        }
        assert!(!format!("{binding:?}").contains("test-secret-value"));
        Ok(())
    }

    #[test]
    fn reserved_secret_header_names_are_rejected() {
        for name in [
            "host",
            "Content-Length",
            "transfer-encoding",
            "connection",
            "keep-alive",
            "proxy-connection",
            "te",
            "trailer",
            "upgrade",
        ] {
            assert!(
                SecretHeader::new(name, "").is_err(),
                "header {name:?} must be rejected"
            );
        }
        assert!(SecretHeader::new("x-api-key", "").is_ok());
        assert!(SecretHeader::new("Authorization", "Bearer ").is_ok());
    }

    #[test]
    fn request_parser_rejects_duplicate_host_and_strips_accept_encoding()
    -> Result<(), Box<dyn std::error::Error>> {
        let deadline = Instant::now() + Duration::from_secs(1);
        let duplicate =
            b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Length: 0\r\n\r\n";
        let mut reader = duplicate.as_slice();
        assert!(matches!(
            read_request(&mut reader, deadline),
            Err(EgressError::InvalidRequest(_))
        ));
        let encoded = b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\nContent-Length: 0\r\n\r\n";
        let mut reader = encoded.as_slice();
        let request = read_request(&mut reader, deadline)?;
        let upstream = build_upstream_request(&sample_binding()?, &request)?;
        let text = String::from_utf8_lossy(&upstream).to_ascii_lowercase();
        assert!(!text.contains("accept-encoding"));
        assert!(text.contains("x-api-key: test-secret-value"));
        Ok(())
    }

    #[test]
    fn error_reply_maps_every_egress_error_variant() {
        let cases = [
            (
                EgressError::InvalidRequest("bad"),
                400,
                "Bad Request",
                "invalid_request",
            ),
            (
                EgressError::BindingMismatch("field"),
                403,
                "Forbidden",
                "binding_mismatch",
            ),
            (
                EgressError::MethodNotAllowed,
                403,
                "Forbidden",
                "method_not_allowed",
            ),
            (
                EgressError::PathNotAllowed,
                403,
                "Forbidden",
                "path_not_allowed",
            ),
            (
                EgressError::InvalidUpstream("reason"),
                502,
                "Bad Gateway",
                "invalid_upstream",
            ),
            (
                EgressError::ResolveFailed("reason".to_string()),
                502,
                "Bad Gateway",
                "resolve_failed",
            ),
            (
                EgressError::NoGlobalAddress,
                502,
                "Bad Gateway",
                "no_global_address",
            ),
            (
                EgressError::NonGlobalAddress("127.0.0.1".to_string()),
                502,
                "Bad Gateway",
                "non_global_address",
            ),
            (
                EgressError::PlatformDeniedAddress("93.184.216.34".to_string()),
                502,
                "Bad Gateway",
                "platform_denied_address",
            ),
            (
                EgressError::RequestDenied,
                502,
                "Bad Gateway",
                "request_denied",
            ),
            (
                EgressError::ConnectFailed("reason".to_string()),
                502,
                "Bad Gateway",
                "connect_failed",
            ),
            (
                EgressError::Tls("reason".to_string()),
                502,
                "Bad Gateway",
                "tls_failed",
            ),
            (
                EgressError::InvalidUpstreamResponse("reason"),
                502,
                "Bad Gateway",
                "invalid_upstream_response",
            ),
            (
                EgressError::RedirectBlocked(302),
                502,
                "Bad Gateway",
                "upstream_redirect_blocked",
            ),
            (
                EgressError::SecretLeakBlocked,
                502,
                "Bad Gateway",
                "secret_leak_blocked",
            ),
            (
                EgressError::ResponseTooLarge,
                502,
                "Bad Gateway",
                "response_too_large",
            ),
            (
                EgressError::Io("reason".to_string()),
                502,
                "Bad Gateway",
                "io_error",
            ),
        ];
        for (error, status, reason, code) in cases {
            let reply = error_reply(&error);
            assert_eq!(reply.status, status, "{error:?}");
            assert_eq!(reply.reason, reason, "{error:?}");
            assert_eq!(reply.code, code, "{error:?}");
        }
    }

    struct FixedResolver(IpAddr);

    impl IpResolver for FixedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
            Ok(vec![self.0])
        }
    }

    #[test]
    fn proxy_accepts_global_resolver() -> Result<(), Box<dyn std::error::Error>> {
        // Legacy example.com address used only as a scripted resolver answer.
        let ip: IpAddr = "93.184.216.34".parse()?;
        let resolver = Arc::new(FixedResolver(ip));
        let proxy = super::SecretlessProxy::new(
            sample_binding()?,
            resolver,
            TlsClient::with_roots(Vec::new())?,
            Arc::new(super::SystemSocketDialer),
        )?;
        assert_eq!(proxy.binding().upstream.host(), "api.anthropic.com");
        Ok(())
    }
}
