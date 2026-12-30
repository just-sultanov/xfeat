use std::fmt;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use crate::EgressError;
use crate::dns::{IpResolver, resolve_and_pin};
use crate::tls::TlsClient;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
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

/// Transport-level peer identity bound to a listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdentity {
    /// Linux/Kata `AF_VSOCK` peer CID (`sockaddr_vm.svm_cid == guest_cid`).
    VsockGuestCid(u32),
    /// gVisor host Unix-socket gateway peer UID.
    UnixGatewayUid(u32),
    /// Isolated point-to-point gateway token or socket identity.
    IsolatedGatewayToken(String),
}

/// Peer credentials observed by the transport adapter on each connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPeer {
    pub identity: PeerIdentity,
    pub fencing_token: String,
}

/// One dedicated listener binding: `(run_id, binding_id)` plus fencing and peer identity.
#[derive(Debug, Clone)]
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

impl ListenerBinding {
    /// Listener key: exactly one listener per `(run_id, binding_id)`.
    pub fn listener_key(&self) -> (&str, &str) {
        (&self.run_id, &self.binding_id)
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

    fn check_method_and_path(&self, method: &str, target: &str) -> Result<(), EgressError> {
        let method_allowed = self
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(method));
        if !method_allowed {
            return Err(EgressError::MethodNotAllowed);
        }
        let path = target.split('?').next().unwrap_or(target);
        let path_allowed = self
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix));
        if !path_allowed {
            return Err(EgressError::PathNotAllowed);
        }
        Ok(())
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
        })
    }

    pub fn binding(&self) -> &ListenerBinding {
        &self.binding
    }

    /// Handles one guest connection with transport-provided peer identity and fencing token.
    pub fn handle_connection(
        &self,
        mut stream: TcpStream,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        configure_timeouts(&stream, self.timeout);
        let outcome = self.handle_stream(&mut stream, peer);
        if outcome.is_err() {
            let _ = stream.shutdown(Shutdown::Write);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
            let mut sink = [0u8; 1024];
            while matches!(stream.read(&mut sink), Ok(read) if read > 0) {}
        }
        outcome
    }

    /// Handles one request on an already-established guest stream (plain TCP or ephemeral-CA TLS).
    pub(crate) fn handle_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        let outcome = self.process_request(stream, peer);
        if let Err(error) = &outcome {
            let reply = error_reply(error);
            // Best-effort write of the error response; the original error is returned.
            let _ = write_error_response(
                stream,
                reply.status,
                reply.reason,
                reply.code,
                &error.to_string(),
            );
        }
        outcome
    }

    fn process_request<S: Read + Write>(
        &self,
        guest: &mut S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        self.binding.allows(peer)?;
        let request = read_request(guest)?;
        self.binding
            .check_method_and_path(&request.method, &request.target)?;

        let pinned_ip = resolve_and_pin(
            self.binding.upstream.host(),
            self.binding.upstream.port(),
            self.resolver.as_ref(),
        )?;
        let address = SocketAddr::new(pinned_ip, self.binding.upstream.port());
        let upstream_tcp = self.dialer.connect(address, self.timeout)?;
        configure_timeouts(&upstream_tcp, self.timeout);

        let upstream_request = build_upstream_request(&self.binding, &request)?;
        let mut upstream = self
            .tls
            .connect(upstream_tcp, self.binding.upstream.host())?;
        upstream
            .write_all(&upstream_request)
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        upstream
            .flush()
            .map_err(|error| EgressError::Tls(error.to_string()))?;

        let response = read_response(&mut upstream)?;
        write_guest_response(guest, &response, self.binding.secret.expose())
    }
}

#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    had_content_length: bool,
}

#[derive(Debug)]
struct Response {
    version: String,
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_request<R: Read>(stream: &mut R) -> Result<Request, EgressError> {
    let (head, remainder) = read_head(stream, MAX_HEADER_BYTES)?;
    let (start_line, headers) = parse_header_block(&head).map_err(EgressError::InvalidRequest)?;
    let mut parts = start_line.split(' ');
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

    let mut content_length: Option<usize> = None;
    for (name, value) in &headers {
        if name == "transfer-encoding" {
            return Err(EgressError::InvalidRequest(
                "transfer-encoding is not supported",
            ));
        }
        if name == "content-length" {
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
        let mut tail = vec![0u8; missing];
        stream
            .read_exact(&mut tail)
            .map_err(|_| EgressError::InvalidRequest("incomplete request body"))?;
        body.extend_from_slice(&tail);
    }

    Ok(Request {
        method: method.to_ascii_uppercase(),
        target: target.to_string(),
        headers,
        body,
        had_content_length: content_length.is_some(),
    })
}

fn build_upstream_request(
    binding: &ListenerBinding,
    request: &Request,
) -> Result<Vec<u8>, EgressError> {
    let mut output = Vec::new();
    output.extend_from_slice(
        format!("{} {} HTTP/1.1\r\n", request.method, request.target).as_bytes(),
    );
    let host_header = if binding.upstream.port() == 443 {
        binding.upstream.host().to_string()
    } else {
        format!("{}:{}", binding.upstream.host(), binding.upstream.port())
    };
    output.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    for (name, value) in &request.headers {
        if name == "host"
            || name == "content-length"
            || name == binding.secret_header.name()
            || is_stripped_guest_header(name)
            || is_hop_by_hop_header(name)
        {
            continue;
        }
        output.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if request.had_content_length || !request.body.is_empty() {
        output.extend_from_slice(format!("Content-Length: {}\r\n", request.body.len()).as_bytes());
    }
    output.extend_from_slice(
        format!(
            "{}: {}{}\r\n",
            binding.secret_header.name(),
            binding.secret_header.value_prefix(),
            binding.secret.expose()
        )
        .as_bytes(),
    );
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

fn read_response<R: Read>(stream: &mut R) -> Result<Response, EgressError> {
    let (head, remainder) = read_head(stream, MAX_HEADER_BYTES).map_err(|error| match error {
        EgressError::Io(message) => EgressError::Tls(message),
        EgressError::InvalidRequest(reason) => EgressError::InvalidUpstreamResponse(reason),
        other => other,
    })?;
    let (start_line, headers) =
        parse_header_block(&head).map_err(EgressError::InvalidUpstreamResponse)?;
    let mut parts = start_line.splitn(3, ' ');
    let version = parts.next().ok_or(EgressError::InvalidUpstreamResponse(
        "missing response version",
    ))?;
    if !version.starts_with("HTTP/1.") {
        return Err(EgressError::InvalidUpstreamResponse(
            "unsupported response version",
        ));
    }
    let status_text = parts
        .next()
        .ok_or(EgressError::InvalidUpstreamResponse("missing status"))?;
    let status = status_text
        .parse::<u16>()
        .map_err(|_| EgressError::InvalidUpstreamResponse("invalid status"))?;
    if !(100..=599).contains(&status) {
        return Err(EgressError::InvalidUpstreamResponse("status out of range"));
    }
    if (300..=399).contains(&status) {
        return Err(EgressError::RedirectBlocked(status));
    }
    let reason = parts.next().unwrap_or("").to_string();

    let mut body = remainder;
    loop {
        if body.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(EgressError::ResponseTooLarge);
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(EgressError::Tls(error.to_string())),
        }
    }
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return Err(EgressError::ResponseTooLarge);
    }
    Ok(Response {
        version: version.to_string(),
        status,
        reason,
        headers,
        body,
    })
}

fn write_guest_response<W: Write>(
    stream: &mut W,
    response: &Response,
    secret: &str,
) -> Result<(), EgressError> {
    let mut output = Vec::new();
    output.extend_from_slice(
        format!(
            "{} {} {}\r\n",
            response.version, response.status, response.reason
        )
        .as_bytes(),
    );
    for (name, value) in &response.headers {
        if is_hop_by_hop_header(name) {
            continue;
        }
        output.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    output.extend_from_slice(&response.body);
    if contains_secret(&output, secret) {
        return Err(EgressError::SecretLeakBlocked);
    }
    stream.write_all(&output)?;
    stream.flush()?;
    Ok(())
}

fn contains_secret(bytes: &[u8], secret: &str) -> bool {
    let needle = secret.as_bytes();
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

fn read_head<R: Read>(
    stream: &mut R,
    max_header: usize,
) -> Result<(Vec<u8>, Vec<u8>), EgressError> {
    let mut buffer = Vec::new();
    loop {
        if let Some(position) = find_header_end(&buffer) {
            let head = buffer[..position + 4].to_vec();
            let remainder = buffer[position + 4..].to_vec();
            return Ok((head, remainder));
        }
        if buffer.len() > max_header {
            return Err(EgressError::InvalidRequest("header block too large"));
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(EgressError::InvalidRequest(
                "connection closed before headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(CRLFCRLF.len())
        .position(|window| window == CRLFCRLF)
}

type HeaderBlock = (String, Vec<(String, String)>);

fn parse_header_block(head: &[u8]) -> Result<HeaderBlock, &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "header block is not UTF-8")?;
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
        if value.contains('\r') || value.contains('\n') {
            return Err("malformed header value");
        }
        headers.push((raw_name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok((start_line.to_string(), headers))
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

fn write_error_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
) -> Result<(), EgressError> {
    let sanitized = message.replace(['\r', '\n'], " ");
    let body = format!("{code}: {sanitized}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use super::{
        ListenerBinding, PeerIdentity, SecretHeader, SecretValue, TransportPeer, UpstreamTarget,
        error_reply, path_matches_prefix,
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
