//! Transport adapters for per-binding egress listeners.
//!
//! XF-26 provides two concrete transports:
//!
//! * `UnixGatewayListener`: a private `0700` per-run directory holding a
//!   `0600` Unix domain socket. Peers are authorized either by a bounded
//!   `XFEAT-GATEWAY-TOKEN <token>\n` preface or, on Linux only, by the actual
//!   kernel peer UID (`SO_PEERCRED`). On non-Linux Unix hosts the UID path is
//!   fail-closed unsupported and the per-run token preface is required.
//! * `VsockListener` (Linux only): an `AF_VSOCK` listener that checks the
//!   kernel-reported peer CID (`sockaddr_vm.svm_cid`) on every accept before
//!   reading any bytes from the guest.
//!
//! The pure `authorize_vsock_peer` check is available on every platform so it
//! can be unit tested without `AF_VSOCK`.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::proxy::{ListenerBinding, PeerIdentity, TransportPeer};

/// Prefix of the Unix gateway token preface line.
pub const GATEWAY_TOKEN_PREFIX: &str = "XFEAT-GATEWAY-TOKEN ";
/// `VMADDR_CID_ANY` reserved by the Linux vsock ABI.
pub const VSOCK_CID_ANY: u32 = u32::MAX;
/// `VMADDR_CID_HYPERVISOR` reserved by the Linux vsock ABI.
pub const VSOCK_CID_HYPERVISOR: u32 = 0;
/// `VMADDR_CID_LOCAL` reserved by the Linux vsock ABI.
pub const VSOCK_CID_LOCAL: u32 = 1;
/// `VMADDR_CID_HOST` reserved by the Linux vsock ABI.
pub const VSOCK_CID_HOST: u32 = 2;

const POLL_INTERVAL: Duration = Duration::from_millis(5);
const TOKEN_PREFACE_MAX_BYTES: usize = 256;
const TOKEN_PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_POLL_SLEEP: Duration = Duration::from_millis(10);

/// Stable, secret-free transport error categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Io(String),
    NotPrivateDirectory,
    InvalidSocketName,
    StaleSocketNotOwned,
    LiveSocketExists,
    TokenMissing,
    TokenMismatch,
    TokenTooLong,
    TokenTimeout,
    PeerUnauthorized,
    Shutdown,
    Unsupported(&'static str),
    InvalidConfiguration(&'static str),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(reason) => write!(formatter, "transport io error: {reason}"),
            Self::NotPrivateDirectory => {
                formatter.write_str("transport directory is not private (0700)")
            }
            Self::InvalidSocketName => formatter.write_str("invalid socket name"),
            Self::StaleSocketNotOwned => {
                formatter.write_str("existing path is not an owned stale socket")
            }
            Self::LiveSocketExists => {
                formatter.write_str("existing socket path has a live listener")
            }
            Self::TokenMissing => formatter.write_str("gateway token preface is missing"),
            Self::TokenMismatch => formatter.write_str("gateway token mismatch"),
            Self::TokenTooLong => formatter.write_str("gateway token preface too long"),
            Self::TokenTimeout => formatter.write_str("gateway token preface timed out"),
            Self::PeerUnauthorized => formatter.write_str("transport peer is not authorized"),
            Self::Shutdown => formatter.write_str("transport listener is shut down"),
            Self::Unsupported(reason) => write!(formatter, "transport unsupported: {reason}"),
            Self::InvalidConfiguration(reason) => {
                write!(formatter, "invalid transport configuration: {reason}")
            }
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// Generic bidirectional stream accepted by the egress proxy.
pub trait ProxyStream: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn shutdown_write(&self) -> io::Result<()>;
    fn shutdown_both(&self) -> io::Result<()>;
    fn try_clone_stream(&self) -> io::Result<Box<dyn ProxyStream>>;
}

impl ProxyStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn shutdown_both(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Both)
    }

    fn try_clone_stream(&self) -> io::Result<Box<dyn ProxyStream>> {
        self.try_clone()
            .map(|stream| Box::new(stream) as Box<dyn ProxyStream>)
    }
}

#[cfg(unix)]
impl ProxyStream for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_write_timeout(self, timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn shutdown_both(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Both)
    }

    fn try_clone_stream(&self) -> io::Result<Box<dyn ProxyStream>> {
        self.try_clone()
            .map(|stream| Box::new(stream) as Box<dyn ProxyStream>)
    }
}

/// Linux `AF_VSOCK` stream wrapping a `socket2::Socket`.
#[cfg(target_os = "linux")]
pub struct VsockStream {
    socket: socket2::Socket,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    fn new(socket: socket2::Socket) -> Self {
        Self { socket }
    }
}

#[cfg(target_os = "linux")]
impl Read for VsockStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buffer)
    }
}

#[cfg(target_os = "linux")]
impl Write for VsockStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(target_os = "linux")]
impl ProxyStream for VsockStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Write)
    }

    fn shutdown_both(&self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Both)
    }

    fn try_clone_stream(&self) -> io::Result<Box<dyn ProxyStream>> {
        self.socket
            .try_clone()
            .map(|socket| Box::new(VsockStream::new(socket)) as Box<dyn ProxyStream>)
    }
}

/// Pure peer-CID check used by `VsockListener` on every accept.
///
/// Only a concrete (non-reserved) expected guest CID may match an observed
/// kernel-reported CID. `0` (hypervisor), `1` (local), `2` (host), and
/// `u32::MAX` (`VMADDR_CID_ANY`) are always rejected.
pub fn authorize_vsock_peer(expected_cid: u32, observed_cid: u32) -> Result<(), TransportError> {
    if is_reserved_vsock_cid(expected_cid) || is_reserved_vsock_cid(observed_cid) {
        return Err(TransportError::PeerUnauthorized);
    }
    if observed_cid != expected_cid {
        return Err(TransportError::PeerUnauthorized);
    }
    Ok(())
}

fn is_reserved_vsock_cid(cid: u32) -> bool {
    cid <= VSOCK_CID_HOST || cid == VSOCK_CID_ANY
}

/// Non-secret observation recorded by the transport for a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPeerObservation {
    pub transport: &'static str,
    pub observed_cid: Option<u32>,
    pub observed_uid: Option<u32>,
}

/// Authorized connection returned by a `TransportListener`.
pub struct AcceptedConnection {
    pub stream: Box<dyn ProxyStream>,
    pub peer: TransportPeer,
    pub observation: TransportPeerObservation,
}

/// Transport listener contract: authorize the peer before any HTTP bytes are
/// parsed or dialed.
pub trait TransportListener: Send + Sync {
    fn accept_authorized(
        &self,
        binding: &ListenerBinding,
    ) -> Result<AcceptedConnection, TransportError>;

    fn shutdown(&self);

    /// Human-readable endpoint (socket path or vsock port); contains no
    /// secret values.
    fn endpoint(&self) -> String;

    /// Removes transport-owned artifacts (socket files and an empty private
    /// directory). Idempotent.
    fn cleanup(&self) {}
}

/// Serializable worker-facing transport configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportKind {
    Vsock {
        port: u32,
    },
    UnixGateway {
        directory: std::path::PathBuf,
        socket_name: String,
    },
}

/// Binds a concrete transport listener for `kind`.
///
/// `Vsock` returns `TransportError::Unsupported` on non-Linux hosts. The
/// caller is responsible for choosing a per-run private directory under a
/// worker-owned root.
pub fn bind_transport(kind: &TransportKind) -> Result<Box<dyn TransportListener>, TransportError> {
    match kind {
        #[cfg(unix)]
        TransportKind::UnixGateway {
            directory,
            socket_name,
        } => UnixGatewayListener::bind(directory, socket_name)
            .map(|listener| Box::new(listener) as Box<dyn TransportListener>),
        #[cfg(not(unix))]
        TransportKind::UnixGateway { .. } => Err(TransportError::Unsupported(
            "Unix gateway listener requires a Unix host",
        )),
        TransportKind::Vsock { port } => {
            #[cfg(target_os = "linux")]
            {
                VsockListener::bind(*port)
                    .map(|listener| Box::new(listener) as Box<dyn TransportListener>)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = port;
                Err(TransportError::Unsupported(
                    "AF_VSOCK listener requires Linux",
                ))
            }
        }
    }
}

/// Private Unix-domain-socket gateway listener.
#[cfg(unix)]
pub struct UnixGatewayListener {
    directory: std::path::PathBuf,
    socket_path: std::path::PathBuf,
    socket_name: String,
    listener: std::os::unix::net::UnixListener,
    directory_fd: std::os::fd::OwnedFd,
    parent_directory_fd: std::os::fd::OwnedFd,
    directory_name: std::ffi::OsString,
    owner_uid: u32,
    directory_device: u64,
    directory_inode: u64,
    socket_device: u64,
    socket_inode: u64,
    shutdown: AtomicBool,
    cleaned: AtomicBool,
}

/// Device identifier in the stable `u64` form used by listener cleanup checks.
/// Linux exposes `st_dev` as a 64-bit value already; macOS exposes `dev_t` as
/// `i32`. `st_ino` is already 64-bit on both hosts.
#[cfg(unix)]
fn stat_device(metadata: &rustix::fs::Stat) -> u64 {
    #[cfg(target_os = "linux")]
    {
        metadata.st_dev
    }
    #[cfg(not(target_os = "linux"))]
    {
        metadata.st_dev as u64
    }
}

#[cfg(unix)]
fn stat_inode(metadata: &rustix::fs::Stat) -> u64 {
    metadata.st_ino
}

#[cfg(unix)]
fn open_private_directory(
    directory: &std::path::Path,
) -> Result<(std::os::fd::OwnedFd, u32, u64, u64), TransportError> {
    use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};

    let created = match std::fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(TransportError::NotPrivateDirectory);
            }
            false
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(directory)?;
            true
        }
        Err(error) => return Err(TransportError::Io(error.to_string())),
    };
    let directory_fd = open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| TransportError::Io(error.to_string()))?;
    if created {
        fchmod(&directory_fd, Mode::from_bits_truncate(0o700))
            .map_err(|error| TransportError::Io(error.to_string()))?;
    }
    let metadata = fstat(&directory_fd).map_err(|error| TransportError::Io(error.to_string()))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_dir() || (metadata.st_mode & 0o777) != 0o700 {
        return Err(TransportError::NotPrivateDirectory);
    }
    Ok((
        directory_fd,
        metadata.st_uid,
        stat_device(&metadata),
        stat_inode(&metadata),
    ))
}

#[cfg(unix)]
impl UnixGatewayListener {
    /// Creates a private per-run gateway listener using directory-fd-relative
    /// Unix operations.
    ///
    /// The directory must either not exist (created `0700` and `fchmod`ed via
    /// its opened fd) or already be a non-symlink directory with mode `0700`.
    /// An existing socket at the target path is removed only when it is a dead
    /// socket owned by the directory owner; a live socket (or any
    /// non-socket/symlink/foreign-owned path) is refused fail-closed without
    /// unlinking it. Check-then-act operations still assume the private `0700`
    /// parent directory is not writable by another UID (documented residual).
    pub fn bind(directory: &std::path::Path, socket_name: &str) -> Result<Self, TransportError> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, chmodat, open, statat, unlinkat};

        validate_socket_name(socket_name)?;
        let (directory_fd, owner_uid, directory_device, directory_inode) =
            open_private_directory(directory)?;
        let parent_path = directory
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let directory_name = directory
            .file_name()
            .ok_or(TransportError::NotPrivateDirectory)?
            .to_os_string();
        let parent_directory_fd = open(
            parent_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| TransportError::Io(error.to_string()))?;
        let socket_path = directory.join(socket_name);
        match statat(&directory_fd, socket_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(existing) => {
                if !FileType::from_raw_mode(existing.st_mode).is_socket()
                    || existing.st_uid != owner_uid
                {
                    return Err(TransportError::StaleSocketNotOwned);
                }
                match std::os::unix::net::UnixStream::connect(&socket_path) {
                    Ok(_) => return Err(TransportError::LiveSocketExists),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::NotFound
                                | io::ErrorKind::InvalidInput
                        ) || error.raw_os_error() == Some(22) =>
                    {
                        let current = statat(&directory_fd, socket_name, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|error| TransportError::Io(error.to_string()))?;
                        if current.st_dev != existing.st_dev
                            || current.st_ino != existing.st_ino
                            || !FileType::from_raw_mode(current.st_mode).is_socket()
                            || current.st_uid != owner_uid
                        {
                            return Err(TransportError::StaleSocketNotOwned);
                        }
                        unlinkat(&directory_fd, socket_name, AtFlags::empty())
                            .map_err(|error| TransportError::Io(error.to_string()))?;
                    }
                    Err(_) => return Err(TransportError::StaleSocketNotOwned),
                }
            }
            Err(error) if error == rustix::io::Errno::NOENT => {}
            Err(error) => return Err(TransportError::Io(error.to_string())),
        }
        let listener = std::os::unix::net::UnixListener::bind(&socket_path)?;
        listener.set_nonblocking(true)?;
        let bound_metadata = statat(&directory_fd, socket_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| TransportError::Io(error.to_string()))?;
        if !FileType::from_raw_mode(bound_metadata.st_mode).is_socket()
            || bound_metadata.st_uid != owner_uid
        {
            return Err(TransportError::Io(
                "socket metadata verification failed".to_string(),
            ));
        }
        chmodat(
            &directory_fd,
            socket_name,
            Mode::from_bits_truncate(0o600),
            AtFlags::empty(),
        )
        .map_err(|error| TransportError::Io(error.to_string()))?;
        let socket_metadata = statat(&directory_fd, socket_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| TransportError::Io(error.to_string()))?;
        if !FileType::from_raw_mode(socket_metadata.st_mode).is_socket()
            || socket_metadata.st_dev != bound_metadata.st_dev
            || socket_metadata.st_ino != bound_metadata.st_ino
            || (socket_metadata.st_mode & 0o777) != 0o600
            || socket_metadata.st_uid != owner_uid
        {
            return Err(TransportError::Io(
                "socket metadata verification failed".to_string(),
            ));
        }
        let socket_device = stat_device(&socket_metadata);
        let socket_inode = stat_inode(&socket_metadata);

        Ok(Self {
            directory: directory.to_path_buf(),
            socket_path,
            socket_name: socket_name.to_string(),
            listener,
            directory_fd,
            parent_directory_fd,
            directory_name,
            owner_uid,
            directory_device,
            directory_inode,
            socket_device,
            socket_inode,
            shutdown: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
        })
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    pub fn directory(&self) -> &std::path::Path {
        &self.directory
    }

    /// Owner UID of the private socket directory.
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }
}

#[cfg(unix)]
impl TransportListener for UnixGatewayListener {
    fn accept_authorized(
        &self,
        binding: &ListenerBinding,
    ) -> Result<AcceptedConnection, TransportError> {
        let mut stream = loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(TransportError::Shutdown);
            }
            match self.listener.accept() {
                Ok((stream, _address)) => {
                    stream.set_nonblocking(false)?;
                    break stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(TransportError::Io(error.to_string())),
            }
        };

        let (identity, observation) = match &binding.peer_identity {
            PeerIdentity::IsolatedGatewayToken(expected_token) => {
                authorize_gateway_token(&mut stream, expected_token, &self.shutdown)?;
                (
                    PeerIdentity::IsolatedGatewayToken(expected_token.clone()),
                    TransportPeerObservation {
                        transport: "unix_gateway_token",
                        observed_cid: None,
                        observed_uid: None,
                    },
                )
            }
            PeerIdentity::UnixGatewayUid(expected_uid) => {
                let observed_uid = observed_peer_uid(&stream)?;
                authorize_unix_gateway_uid(*expected_uid, observed_uid)?;
                (
                    PeerIdentity::UnixGatewayUid(observed_uid),
                    TransportPeerObservation {
                        transport: "unix_gateway_uid",
                        observed_cid: None,
                        observed_uid: Some(observed_uid),
                    },
                )
            }
            PeerIdentity::VsockGuestCid(_) => return Err(TransportError::PeerUnauthorized),
        };

        Ok(AcceptedConnection {
            stream: Box::new(stream),
            peer: TransportPeer {
                identity,
                fencing_token: binding.fencing_token.clone(),
            },
            observation,
        })
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    fn endpoint(&self) -> String {
        self.socket_path.display().to_string()
    }

    fn cleanup(&self) {
        use rustix::fs::{AtFlags, FileType, statat, unlinkat};

        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(metadata) = statat(
            &self.directory_fd,
            self.socket_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) && stat_device(&metadata) == self.socket_device
            && stat_inode(&metadata) == self.socket_inode
            && FileType::from_raw_mode(metadata.st_mode).is_socket()
        {
            let _ = unlinkat(
                &self.directory_fd,
                self.socket_name.as_str(),
                AtFlags::empty(),
            );
        }
        if let Ok(metadata) = statat(
            &self.parent_directory_fd,
            self.directory_name.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) && stat_device(&metadata) == self.directory_device
            && stat_inode(&metadata) == self.directory_inode
            && FileType::from_raw_mode(metadata.st_mode).is_dir()
        {
            // Only removes the directory when this listener was its last user;
            // shared per-run directories stay until the final socket is gone.
            let _ = unlinkat(
                &self.parent_directory_fd,
                self.directory_name.as_os_str(),
                AtFlags::REMOVEDIR,
            );
        }
    }
}

#[cfg(unix)]
impl Drop for UnixGatewayListener {
    fn drop(&mut self) {
        self.shutdown();
        self.cleanup();
    }
}

fn validate_socket_name(socket_name: &str) -> Result<(), TransportError> {
    if socket_name.is_empty()
        || socket_name == "."
        || socket_name == ".."
        || socket_name.len() > 100
        || socket_name.contains('/')
        || socket_name.contains('\\')
        || socket_name.contains('\0')
    {
        return Err(TransportError::InvalidSocketName);
    }
    Ok(())
}

/// Pure UID authorization: the configured expected UID must equal the actual
/// kernel-observed peer UID. Callers are responsible for obtaining the peer UID
/// from kernel credentials (`SO_PEERCRED` on Linux); the listener fails closed
/// when credentials are unavailable on the host platform.
pub fn authorize_unix_gateway_uid(
    expected_uid: u32,
    observed_uid: u32,
) -> Result<(), TransportError> {
    if expected_uid == observed_uid {
        Ok(())
    } else {
        Err(TransportError::PeerUnauthorized)
    }
}

#[cfg(all(unix, target_os = "linux"))]
fn observed_peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, TransportError> {
    use std::os::fd::AsFd;

    let credentials = rustix::net::sockopt::socket_peercred(stream.as_fd())
        .map_err(|error| TransportError::Io(error.to_string()))?;
    Ok(credentials.uid.as_raw())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn observed_peer_uid(_stream: &std::os::unix::net::UnixStream) -> Result<u32, TransportError> {
    Err(TransportError::Unsupported(
        "UnixGatewayUid requires Linux SO_PEERCRED peer credentials; configure IsolatedGatewayToken",
    ))
}

fn constant_time_token_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut difference = left.len() ^ right.len();
    let maximum = left.len().max(right.len());
    for index in 0..maximum {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(left_byte ^ right_byte);
    }
    difference == 0
}

#[cfg(unix)]
fn authorize_gateway_token(
    stream: &mut std::os::unix::net::UnixStream,
    expected_token: &str,
    shutdown: &AtomicBool,
) -> Result<(), TransportError> {
    if expected_token.is_empty() {
        return Err(TransportError::PeerUnauthorized);
    }
    let deadline = Instant::now() + TOKEN_PREFACE_TIMEOUT;
    let mut preface = Zeroizing::new(Vec::new());
    stream
        .set_nonblocking(true)
        .map_err(|error| TransportError::Io(error.to_string()))?;
    let outcome = loop {
        if shutdown.load(Ordering::SeqCst) {
            break Err(TransportError::Shutdown);
        }
        if Instant::now() >= deadline {
            break Err(TransportError::TokenTimeout);
        }
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => break Err(TransportError::TokenMissing),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break Ok(());
                }
                if preface.len() >= TOKEN_PREFACE_MAX_BYTES {
                    break Err(TransportError::TokenTooLong);
                }
                preface.push(byte[0]);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                std::thread::sleep(TOKEN_POLL_SLEEP);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(TransportError::Io(error.to_string())),
        }
    };
    if outcome.is_ok() {
        stream
            .set_nonblocking(false)
            .map_err(|error| TransportError::Io(error.to_string()))?;
    }
    outcome?;
    if preface.last() == Some(&b'\r') {
        preface.pop();
    }
    let Ok(text) = std::str::from_utf8(&preface) else {
        return Err(TransportError::TokenMismatch);
    };
    let Some(token) = text.strip_prefix(GATEWAY_TOKEN_PREFIX) else {
        return Err(TransportError::TokenMismatch);
    };
    if token.is_empty() || !constant_time_token_eq(token, expected_token) {
        return Err(TransportError::TokenMismatch);
    }
    Ok(())
}
/// Linux `AF_VSOCK` listener for one binding port.
#[cfg(target_os = "linux")]
pub struct VsockListener {
    socket: socket2::Socket,
    port: u32,
    shutdown: AtomicBool,
}

#[cfg(target_os = "linux")]
impl VsockListener {
    /// Binds `VMADDR_CID_ANY:port` and listens for guest connections.
    pub fn bind(port: u32) -> Result<Self, TransportError> {
        use socket2::{Domain, SockAddr, Socket, Type};

        if port == 0 {
            return Err(TransportError::InvalidConfiguration(
                "vsock port must be non-zero",
            ));
        }
        let socket = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
        socket.bind(&SockAddr::vsock(VSOCK_CID_ANY, port))?;
        socket.listen(128)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            port,
            shutdown: AtomicBool::new(false),
        })
    }

    pub fn port(&self) -> u32 {
        self.port
    }
}

#[cfg(target_os = "linux")]
impl TransportListener for VsockListener {
    fn accept_authorized(
        &self,
        binding: &ListenerBinding,
    ) -> Result<AcceptedConnection, TransportError> {
        let expected_cid = match binding.peer_identity {
            PeerIdentity::VsockGuestCid(cid) => cid,
            _ => return Err(TransportError::PeerUnauthorized),
        };
        let (socket, address) = loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(TransportError::Shutdown);
            }
            match self.socket.accept() {
                Ok((socket, address)) => break (socket, address),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(TransportError::Io(error.to_string())),
            }
        };
        let observed_cid = address.as_vsock_address().map(|(cid, _port)| cid).ok_or(
            TransportError::InvalidConfiguration("accepted address is not AF_VSOCK"),
        )?;
        // Reject a neighboring microVM before reading any guest bytes.
        authorize_vsock_peer(expected_cid, observed_cid)?;
        socket.set_nonblocking(false)?;
        let stream = VsockStream::new(socket);
        Ok(AcceptedConnection {
            stream: Box::new(stream),
            peer: TransportPeer {
                identity: PeerIdentity::VsockGuestCid(observed_cid),
                fencing_token: binding.fencing_token.clone(),
            },
            observation: TransportPeerObservation {
                transport: "vsock",
                observed_cid: Some(observed_cid),
                observed_uid: None,
            },
        })
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.socket.shutdown(Shutdown::Both);
    }

    fn endpoint(&self) -> String {
        format!("vsock:{}", self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        GATEWAY_TOKEN_PREFIX, TOKEN_PREFACE_MAX_BYTES, TransportError, VSOCK_CID_ANY,
        VSOCK_CID_HOST, VSOCK_CID_HYPERVISOR, VSOCK_CID_LOCAL, authorize_unix_gateway_uid,
        authorize_vsock_peer, validate_socket_name,
    };

    #[test]
    fn authorize_vsock_peer_accepts_only_exact_non_reserved_cid() {
        assert!(authorize_vsock_peer(3, 3).is_ok());
        assert!(authorize_vsock_peer(1450570227, 1450570227).is_ok());

        for rejected in [
            authorize_vsock_peer(3, 4),
            authorize_vsock_peer(3, VSOCK_CID_ANY),
            authorize_vsock_peer(3, VSOCK_CID_HYPERVISOR),
            authorize_vsock_peer(3, VSOCK_CID_LOCAL),
            authorize_vsock_peer(3, VSOCK_CID_HOST),
            authorize_vsock_peer(0, 0),
            authorize_vsock_peer(1, 1),
            authorize_vsock_peer(2, 2),
            authorize_vsock_peer(VSOCK_CID_ANY, VSOCK_CID_ANY),
        ] {
            assert!(
                matches!(rejected, Err(TransportError::PeerUnauthorized)),
                "unexpected result: {rejected:?}"
            );
            if let Err(error) = rejected {
                let rendered = error.to_string();
                assert!(!rendered.contains("token"));
                assert!(!rendered.contains("secret"));
            }
        }
    }

    #[test]
    fn authorize_unix_gateway_uid_requires_exact_match() {
        assert!(authorize_unix_gateway_uid(501, 501).is_ok());
        assert!(matches!(
            authorize_unix_gateway_uid(501, 502),
            Err(TransportError::PeerUnauthorized)
        ));
    }

    #[test]
    fn transport_constants_and_socket_name_validation_are_bounded() {
        assert_eq!(GATEWAY_TOKEN_PREFIX, "XFEAT-GATEWAY-TOKEN ");
        assert_eq!(TOKEN_PREFACE_MAX_BYTES, 256);
        assert!(validate_socket_name("egress.sock").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "nul\0", &"x".repeat(101)] {
            assert!(
                matches!(
                    validate_socket_name(bad),
                    Err(TransportError::InvalidSocketName)
                ),
                "{bad:?} must be rejected"
            );
        }
    }
}
