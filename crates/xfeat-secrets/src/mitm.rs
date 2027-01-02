use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SigningKey, date_time_ymd,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::{Zeroize, Zeroizing};

use crate::proxy::READ_POLL_INTERVAL;
use crate::tls::tls13_provider;
use crate::transport::ProxyStream;
use crate::{EgressError, SecretlessProxy, TransportPeer};

const HANDLER_TIMEOUT: Duration = Duration::from_secs(5);
/// Fixed file name materialized for the ephemeral run CA bundle.
pub const CA_BUNDLE_FILE_NAME: &str = "ca-bundle.pem";

/// One ephemeral CA per run, shared by every `ephemeral_ca_mitm` binding of
/// that run. `Drop` calls `KeyPair::zeroize()`, which zeroizes rcgen's
/// serialized DER buffer only; the ring-backed `KeyPairKind` private key
/// material is not reachable for zeroization by rcgen 0.14.12 and is a
/// documented residual. The signing key is never exposed.
pub struct RunCaAuthority {
    ca_params: CertificateParams,
    ca_key: Option<KeyPair>,
    ca_certificate: CertificateDer<'static>,
    ca_bundle_pem: String,
}

impl std::fmt::Debug for RunCaAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunCaAuthority")
            .field("ca_bundle_pem", &"<redacted>")
            .finish()
    }
}

impl RunCaAuthority {
    /// Generates a fresh per-run CA inside the process.
    pub fn generate() -> Result<Self, EgressError> {
        let ca_key = KeyPair::generate()
            .map_err(|error| EgressError::Tls(format!("ephemeral CA key: {error}")))?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|error| EgressError::Tls(format!("ephemeral CA params: {error}")))?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.not_before = date_time_ymd(2020, 1, 1);
        ca_params.not_after = date_time_ymd(2099, 12, 31);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "XFeat Ephemeral Run CA");
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|error| EgressError::Tls(format!("ephemeral CA cert: {error}")))?;
        let ca_bundle_pem = ca_cert.pem();
        let ca_certificate = ca_cert.der().clone();
        Ok(Self {
            ca_params,
            ca_key: Some(ca_key),
            ca_certificate,
            ca_bundle_pem,
        })
    }

    /// PEM bundle shared by every MITM binding in this run.
    pub fn ca_bundle_pem(&self) -> &str {
        &self.ca_bundle_pem
    }

    /// DER certificate for the run CA (public material).
    pub fn ca_certificate(&self) -> CertificateDer<'static> {
        self.ca_certificate.clone()
    }

    fn issue_leaf(
        &self,
        host: &str,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), EgressError> {
        let Some(key_pair) = self.ca_key.as_ref() else {
            return Err(EgressError::Tls(
                "run CA authority key is unavailable".to_string(),
            ));
        };
        let issuer = Issuer::from_params(&self.ca_params, key_pair);
        issue_leaf(&issuer, host)
    }
}

impl Drop for RunCaAuthority {
    fn drop(&mut self) {
        if let Some(mut key_pair) = self.ca_key.take() {
            key_pair.zeroize();
        }
    }
}

fn issue_leaf<S: SigningKey>(
    issuer: &Issuer<'_, S>,
    host: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), EgressError> {
    let mut leaf_key = KeyPair::generate()
        .map_err(|error| EgressError::Tls(format!("ephemeral leaf key: {error}")))?;
    let mut leaf_params = match CertificateParams::new(vec![host.to_string()]) {
        Ok(params) => params,
        Err(error) => {
            leaf_key.zeroize();
            return Err(EgressError::Tls(format!("ephemeral leaf params: {error}")));
        }
    };
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2099, 12, 31);
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, host);
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf_cert = match leaf_params.signed_by(&leaf_key, issuer) {
        Ok(certificate) => certificate,
        Err(error) => {
            leaf_key.zeroize();
            return Err(EgressError::Tls(format!("ephemeral leaf cert: {error}")));
        }
    };
    let serialized = Zeroizing::new(leaf_key.serialize_der());
    // rcgen has no Drop zeroization; immediately zeroize the leaf KeyPair after
    // serialization. The rustls ServerConfig keeps its own non-zeroizing copy
    // of the PKCS#8 key bytes (documented residual).
    leaf_key.zeroize();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serialized.to_vec()));
    Ok((leaf_cert.der().clone(), key_der))
}

fn build_server_config(
    leaf_certificate: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, EgressError> {
    let provider = tls13_provider();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| EgressError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![leaf_certificate], leaf_key)
        .map_err(|error| EgressError::Tls(error.to_string()))?;
    Ok(Arc::new(server_config))
}

fn apply_handshake_timeouts<S: ProxyStream + ?Sized>(stream: &S) {
    // Timeout setup is best-effort; read timeouts use the short poll interval
    // so the proxy's absolute-deadline reader can bound handshake/request time.
    let _ = stream.set_read_timeout(Some(READ_POLL_INTERVAL));
    let _ = stream.set_write_timeout(Some(HANDLER_TIMEOUT));
}

/// Environment variables and mount path are single-sourced from `xfeat-core`.
pub use xfeat_core::{CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH};

/// Optional `ephemeral_ca_mitm` front-end for HTTP clients that cannot use `BASE_URL`.
///
/// A fresh per-run CA and a leaf certificate for the single upstream host of
/// the listener binding are generated in memory. TLS termination happens
/// strictly for that configured host; the re-originated upstream connection
/// still goes through the same Secretless Proxy checks (DNS pinning, TLS
/// validation, header injection, redirect blocking). The caller writes
/// [`Self::ca_bundle_pem`] to the read-only path [`CA_BUNDLE_MOUNT_PATH`] and
/// forwards [`CA_BUNDLE_ENV_VARS`].
pub struct EphemeralCaMitm {
    ca_bundle_pem: String,
    server_config: Arc<ServerConfig>,
    proxy: Arc<SecretlessProxy>,
}

impl EphemeralCaMitm {
    /// Single-binding wrapper that creates a fresh CA for this binding.
    ///
    /// Callers that run several MITM bindings in one run should build one
    /// [`RunCaAuthority`] and use [`Self::with_authority`] so every binding
    /// shares the same run CA and materialized bundle.
    pub fn new(proxy: Arc<SecretlessProxy>) -> Result<Self, EgressError> {
        let authority = RunCaAuthority::generate()?;
        Self::with_authority(&authority, proxy)
    }

    /// Builds a MITM frontend for `proxy` using a shared per-run CA and
    /// issuing a leaf certificate only for the binding upstream host.
    pub fn with_authority(
        authority: &RunCaAuthority,
        proxy: Arc<SecretlessProxy>,
    ) -> Result<Self, EgressError> {
        let host = proxy.binding().upstream.host();
        let (leaf_certificate, leaf_key) = authority.issue_leaf(host)?;
        let server_config = build_server_config(leaf_certificate, leaf_key)?;
        Ok(Self {
            ca_bundle_pem: authority.ca_bundle_pem().to_string(),
            server_config,
            proxy,
        })
    }

    /// PEM bundle to mount read-only inside the sandbox.
    pub fn ca_bundle_pem(&self) -> &str {
        &self.ca_bundle_pem
    }

    /// Proxy binding served by this MITM frontend.
    pub fn binding(&self) -> &crate::ListenerBinding {
        self.proxy.binding()
    }

    pub(crate) fn proxy_config_fingerprint(&self) -> crate::proxy::ProxyConfigFingerprint {
        self.proxy.config_fingerprint()
    }

    /// Accepts one TLS connection, terminates it with the ephemeral leaf, and
    /// forwards the HTTP request through the Secretless Proxy.
    pub fn handle_connection<S: ProxyStream>(
        &self,
        mut stream: S,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        apply_handshake_timeouts(&stream);
        let connection = ServerConnection::new(self.server_config.clone())
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        let mut tls = StreamOwned::new(connection, &mut stream);
        let outcome = self.proxy.handle_stream(&mut tls, peer);
        tls.conn.send_close_notify();
        // Flush errors after close_notify are intentionally discarded; the connection is finished.
        let _ = tls.flush();
        outcome
    }

    /// Accepts one boxed transport stream and terminates TLS on it.
    pub fn handle_boxed_connection(
        &self,
        mut stream: Box<dyn ProxyStream>,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        apply_handshake_timeouts(stream.as_ref());
        let connection = ServerConnection::new(self.server_config.clone())
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        let mut tls = StreamOwned::new(connection, stream.as_mut());
        let outcome = self.proxy.handle_stream(&mut tls, peer);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        outcome
    }
}

/// Guard for a materialized `ca-bundle.pem` file.
///
/// The file is created `0600` inside a private `0700` directory and removed on
/// drop or [`Self::cleanup`]. Cleanup unlinks only the file inode it created
/// and removes the directory only when this call created it and it is still
/// the same inode. The open file descriptor stays alive until cleanup so the
/// owned inode cannot be freed and its number reused by a replacement path.
/// The final path is opened with `O_NOFOLLOW`; parent-path traversal races are
/// not fully eliminated on platforms without a safe `openat` chain.
#[derive(Debug)]
pub struct CaBundleFile {
    path: PathBuf,
    directory: PathBuf,
    created_directory: bool,
    directory_device: u64,
    directory_inode: u64,
    #[cfg(unix)]
    file: std::fs::File,
    removed: bool,
}

impl CaBundleFile {
    /// Returns the absolute or caller-relative path to the materialized PEM.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the materialized file (and a directory this call created) now,
    /// reporting any I/O error from the owned-path cleanup.
    pub fn cleanup(mut self) -> Result<(), EgressError> {
        self.remove()
    }

    #[cfg(unix)]
    fn remove(&mut self) -> Result<(), EgressError> {
        use std::os::unix::fs::MetadataExt;

        if self.removed {
            return Ok(());
        }
        self.removed = true;
        let owned_metadata = self.file.metadata().map_err(|error| {
            EgressError::Io(format!("CA bundle file metadata during cleanup: {error}"))
        })?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.dev() == owned_metadata.dev()
                    && metadata.ino() == owned_metadata.ino() =>
            {
                std::fs::remove_file(&self.path)
                    .map_err(|error| EgressError::Io(format!("CA bundle file remove: {error}")))?;
            }
            Ok(_) => {
                return Err(EgressError::Io(
                    "CA bundle file path changed ownership; refusing cleanup".to_string(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(EgressError::Io(format!(
                    "CA bundle file metadata before cleanup: {error}"
                )));
            }
        }
        if self.created_directory {
            match std::fs::symlink_metadata(&self.directory) {
                Ok(metadata)
                    if metadata.dev() == self.directory_device
                        && metadata.ino() == self.directory_inode =>
                {
                    match std::fs::remove_dir(&self.directory) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(EgressError::Io(format!(
                                "CA bundle directory remove: {error}"
                            )));
                        }
                    }
                }
                Ok(_) => {
                    return Err(EgressError::Io(
                        "CA bundle directory path changed ownership; refusing cleanup".to_string(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(EgressError::Io(format!(
                        "CA bundle directory metadata before cleanup: {error}"
                    )));
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn remove(&mut self) -> Result<(), EgressError> {
        self.removed = true;
        Ok(())
    }
}

impl Drop for CaBundleFile {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(unix)]
const O_NOFOLLOW_FLAG: i32 = if cfg!(target_os = "linux") {
    0o400000
} else if cfg!(target_os = "macos") {
    0x0100
} else {
    0
};

fn validate_ca_directory_metadata(
    is_directory: bool,
    mode: u32,
    owner_uid: u32,
    effective_uid: u32,
) -> Result<(), EgressError> {
    if !is_directory || (mode & 0o777) != 0o700 || owner_uid != effective_uid {
        return Err(EgressError::Io(
            "CA bundle directory must be a private (0700) directory owned by the effective uid"
                .to_string(),
        ));
    }
    Ok(())
}

/// Materializes a run CA PEM at `<directory>/ca-bundle.pem`.
///
/// The caller must place `directory` outside the sandbox work directory and
/// rootfs so the existing sandbox launch validation accepts `ca_bundle_source`
/// as a read-only mount source. The directory must be private (`0700`) and
/// owned by the effective UID (or absent and created `0700` by this call); an
/// existing file, symlink, foreign-owned directory or non-private directory is
/// refused. The file is opened with `create_new` and `O_NOFOLLOW` in mode
/// `0600`, verified via file metadata, and cleanup/error paths unlink/remove
/// only paths whose recorded `(device, inode)` still matches (check-then-act,
/// under the documented private-parent assumption). Unix only; non-Unix hosts
/// fail closed.
#[cfg(unix)]
pub fn materialize_ca_bundle(directory: &Path, pem: &str) -> Result<CaBundleFile, EgressError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if pem.is_empty() || !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(EgressError::Io(
            "CA bundle must be a PEM certificate bundle".to_string(),
        ));
    }
    let effective_uid = rustix::process::geteuid().as_raw();
    let mut created_directory = false;
    let directory_metadata = match std::fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(directory)
                .map_err(|error| EgressError::Io(format!("CA bundle directory: {error}")))?;
            created_directory = true;
            std::fs::symlink_metadata(directory).map_err(|error| {
                EgressError::Io(format!("CA bundle directory metadata: {error}"))
            })?
        }
        Err(error) => {
            return Err(EgressError::Io(format!(
                "CA bundle directory metadata: {error}"
            )));
        }
    };
    let directory_device = directory_metadata.dev();
    let directory_inode = directory_metadata.ino();
    if let Err(error) = validate_ca_directory_metadata(
        directory_metadata.file_type().is_dir(),
        directory_metadata.permissions().mode(),
        directory_metadata.uid(),
        effective_uid,
    ) {
        if created_directory {
            let _ = remove_owned_path(directory, directory_device, directory_inode, false);
        }
        return Err(error);
    }
    match materialize_in_directory(
        directory,
        pem,
        created_directory,
        directory_device,
        directory_inode,
    ) {
        Ok(bundle) => Ok(bundle),
        Err(error) => {
            if created_directory {
                let _ = remove_owned_path(directory, directory_device, directory_inode, false);
            }
            Err(error)
        }
    }
}

/// Materialization requires Unix `O_NOFOLLOW`/mode semantics; non-Unix hosts
/// fail closed until a platform-specific implementation exists.
#[cfg(not(unix))]
pub fn materialize_ca_bundle(directory: &Path, pem: &str) -> Result<CaBundleFile, EgressError> {
    let _ = (directory, pem);
    Err(EgressError::Io(
        "CA bundle materialization requires a Unix host".to_string(),
    ))
}

#[cfg(unix)]
fn materialize_in_directory(
    directory: &Path,
    pem: &str,
    created_directory: bool,
    directory_device: u64,
    directory_inode: u64,
) -> Result<CaBundleFile, EgressError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let path = directory.join(CA_BUNDLE_FILE_NAME);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(&path)
        .map_err(|error| EgressError::Io(format!("CA bundle file create: {error}")))?;
    let file_metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            drop(file);
            // No recorded (device, inode) exists for this partial file, so do
            // not path-unlink blindly; refuse cleanup instead of racing a
            // replaced path.
            return Err(EgressError::Io(format!("CA bundle file metadata: {error}")));
        }
    };
    let file_device = file_metadata.dev();
    let file_inode = file_metadata.ino();
    let write_result = file
        .write_all(pem.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
        .and_then(|()| {
            let metadata = file.metadata()?;
            if !metadata.is_file() || (metadata.permissions().mode() & 0o777) != 0o600 {
                return Err(std::io::Error::other(
                    "CA bundle file is not a private regular file (0600)",
                ));
            }
            Ok(())
        });
    if let Err(error) = write_result {
        let _ = remove_owned_path(&path, file_device, file_inode, true);
        drop(file);
        if created_directory {
            let _ = remove_owned_path(directory, directory_device, directory_inode, false);
        }
        return Err(EgressError::Io(format!("CA bundle file write: {error}")));
    }
    Ok(CaBundleFile {
        path,
        directory: directory.to_path_buf(),
        created_directory,
        directory_device,
        directory_inode,
        file,
        removed: false,
    })
}

#[cfg(unix)]
fn remove_owned_path(
    path: &Path,
    expected_device: u64,
    expected_inode: u64,
    is_file: bool,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.dev() == expected_device
        && metadata.ino() == expected_inode
    {
        if is_file {
            std::fs::remove_file(path)?;
        } else {
            std::fs::remove_dir(path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    use super::{
        CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, RunCaAuthority, apply_handshake_timeouts,
        build_server_config, materialize_ca_bundle, validate_ca_directory_metadata,
    };
    use crate::TlsClient;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::parse_x509_certificate;

    fn attempt_loopback_handshake(
        client: &TlsClient,
        server_config: &Arc<ServerConfig>,
        host: &str,
    ) -> Result<bool, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        let server_config = Arc::clone(server_config);
        let server = thread::spawn(move || -> Result<(), String> {
            let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
            apply_handshake_timeouts(&stream);
            let connection =
                ServerConnection::new(server_config).map_err(|error| error.to_string())?;
            let mut tls = StreamOwned::new(connection, stream);
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(|error| error.to_string())?;
            Ok(())
        });

        let stream = TcpStream::connect(address).map_err(|error| error.to_string())?;
        apply_handshake_timeouts(&stream);
        let mut tls = client
            .connect(stream, host)
            .map_err(|error| error.to_string())?;
        let client_outcome = tls
            .conn
            .complete_io(&mut tls.sock)
            .map(|_| ())
            .map_err(|error| error.to_string());
        drop(tls);
        let Ok(server_outcome) = server.join() else {
            return Err("server thread panicked".to_string());
        };
        match client_outcome {
            Ok(()) => {
                server_outcome?;
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    #[test]
    fn ephemeral_ca_and_leaf_generate_valid_material() -> Result<(), Box<dyn std::error::Error>> {
        let Ok(authority) = RunCaAuthority::generate() else {
            panic!("ephemeral CA generation should succeed");
        };
        let ca_bundle_pem = authority.ca_bundle_pem().to_string();
        assert!(ca_bundle_pem.contains("BEGIN CERTIFICATE"));
        let ca_certificate = CertificateDer::from_pem_slice(ca_bundle_pem.as_bytes())
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let Ok((leaf_certificate, leaf_key)) = authority.issue_leaf("api.example.test") else {
            panic!("ephemeral leaf generation should succeed");
        };
        assert!(!leaf_certificate.as_ref().is_empty());
        assert!(matches!(&leaf_key, PrivateKeyDer::Pkcs8(_)));
        let server_config = build_server_config(leaf_certificate, leaf_key)?;
        let client = TlsClient::with_roots(vec![ca_certificate])?;

        assert!(
            attempt_loopback_handshake(&client, &server_config, "api.example.test")
                .map_err(std::io::Error::other)?,
            "configured host must complete a TLS 1.3 handshake"
        );
        assert!(
            !attempt_loopback_handshake(&client, &server_config, "other.example.test")
                .map_err(std::io::Error::other)?,
            "different host must fail certificate hostname verification"
        );
        Ok(())
    }
    #[test]
    fn ca_bundle_constants_are_single_sourced_from_core() {
        assert_eq!(CA_BUNDLE_MOUNT_PATH, xfeat_core::CA_BUNDLE_MOUNT_PATH);
        assert_eq!(CA_BUNDLE_ENV_VARS, xfeat_core::CA_BUNDLE_ENV_VARS);
        assert_eq!(
            CA_BUNDLE_ENV_VARS,
            ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"]
        );
        assert_eq!(CA_BUNDLE_MOUNT_PATH, "/run/xfeat/ca-bundle.pem");
    }
    #[test]
    fn ephemeral_ca_and_leaf_constraints_are_verified() -> Result<(), Box<dyn std::error::Error>> {
        let authority = RunCaAuthority::generate()?;
        let ca_der = authority.ca_certificate();
        let (remaining, ca) = parse_x509_certificate(ca_der.as_ref())?;
        assert!(remaining.is_empty());
        let ca_extensions = ca.extensions();
        let mut ca_basic = false;
        let mut ca_key_usage = false;
        for extension in ca_extensions {
            match extension.parsed_extension() {
                ParsedExtension::BasicConstraints(constraints) => {
                    assert!(constraints.ca);
                    assert_eq!(constraints.path_len_constraint, Some(0));
                    ca_basic = true;
                }
                ParsedExtension::KeyUsage(usage) => {
                    assert!(usage.key_cert_sign());
                    assert!(usage.crl_sign());
                    ca_key_usage = true;
                }
                _ => {}
            }
        }
        assert!(ca_basic, "CA basic constraints missing");
        assert!(ca_key_usage, "CA key usage missing");
        let ca_not_before = ca.validity().not_before.timestamp();
        let ca_not_after = ca.validity().not_after.timestamp();
        assert!(ca_not_before >= 1_577_836_800, "CA notBefore before 2020");
        assert!(ca_not_after <= 4_102_444_800, "CA notAfter after 2100");
        assert!(ca_not_after > ca_not_before);

        let host = "api.example.test";
        let (leaf_der, _leaf_key) = authority.issue_leaf(host)?;
        let (remaining, leaf) = parse_x509_certificate(leaf_der.as_ref())?;
        assert!(remaining.is_empty());
        let mut leaf_key_usage = false;
        let mut leaf_server_auth = false;
        let mut leaf_san = false;
        for extension in leaf.extensions() {
            match extension.parsed_extension() {
                ParsedExtension::BasicConstraints(constraints) => {
                    assert!(!constraints.ca);
                    assert_eq!(constraints.path_len_constraint, None);
                }
                ParsedExtension::KeyUsage(usage) => {
                    assert!(usage.digital_signature());
                    assert!(!usage.key_cert_sign());
                    leaf_key_usage = true;
                }
                ParsedExtension::ExtendedKeyUsage(usage) => {
                    assert!(usage.server_auth);
                    leaf_server_auth = true;
                }
                ParsedExtension::SubjectAlternativeName(san) => {
                    assert!(
                        san.general_names.iter().any(
                            |name| matches!(name, GeneralName::DNSName(value) if *value == host)
                        )
                    );
                    leaf_san = true;
                }
                _ => {}
            }
        }
        assert!(!leaf.is_ca(), "leaf must not be a CA");
        assert!(leaf_key_usage, "leaf key usage missing");
        assert!(leaf_server_auth, "leaf serverAuth EKU missing");
        assert!(leaf_san, "leaf SAN missing");
        let common_names: Vec<String> = leaf
            .subject()
            .iter_common_name()
            .filter_map(|attribute| attribute.as_str().ok().map(str::to_string))
            .collect();
        assert_eq!(common_names, vec![host.to_string()]);
        let leaf_not_before = leaf.validity().not_before.timestamp();
        let leaf_not_after = leaf.validity().not_after.timestamp();
        assert!(leaf_not_before >= 1_577_836_800);
        assert!(leaf_not_after <= 4_102_444_800);
        assert!(leaf_not_after > leaf_not_before);
        Ok(())
    }

    #[test]
    fn ca_directory_privacy_and_cleanup_are_enforced() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("ca-owned");
        std::fs::create_dir(&directory)?;
        let authority = RunCaAuthority::generate()?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777))?;
        assert!(materialize_ca_bundle(&directory, authority.ca_bundle_pem()).is_err());
        assert!(std::fs::symlink_metadata(directory.join("ca-bundle.pem")).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let bundle = materialize_ca_bundle(&directory, authority.ca_bundle_pem())?;
        assert_eq!(bundle.path(), directory.join("ca-bundle.pem"));
        bundle.cleanup()?;
        assert!(std::fs::symlink_metadata(directory.join("ca-bundle.pem")).is_err());
        assert!(directory.is_dir());
        std::fs::remove_dir(&directory)?;
        Ok(())
    }

    #[test]
    fn ca_directory_metadata_rejects_non_directory_mode_and_foreign_owner() {
        assert!(validate_ca_directory_metadata(true, 0o700, 1000, 1000).is_ok());
        assert!(validate_ca_directory_metadata(true, 0o040_700, 1000, 1000).is_ok());
        for (is_directory, mode, owner_uid, effective_uid) in [
            (false, 0o700, 1000, 1000),
            (true, 0o777, 1000, 1000),
            (true, 0o755, 1000, 1000),
            (true, 0o600, 1000, 1000),
            (true, 0o700, 1001, 1000),
            (true, 0o700, 0, 1000),
        ] {
            assert!(
                validate_ca_directory_metadata(is_directory, mode, owner_uid, effective_uid)
                    .is_err(),
                "is_dir={is_directory} mode={mode:o} owner={owner_uid} euid={effective_uid}"
            );
        }
    }
}
