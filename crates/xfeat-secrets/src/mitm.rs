use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::tls::tls13_provider;
use crate::{EgressError, SecretlessProxy, TransportPeer};

const HANDLER_TIMEOUT: Duration = Duration::from_secs(5);

fn generate_ca() -> Result<(String, Issuer<'static, KeyPair>), EgressError> {
    let ca_key = KeyPair::generate()
        .map_err(|error| EgressError::Tls(format!("ephemeral CA key: {error}")))?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| EgressError::Tls(format!("ephemeral CA params: {error}")))?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|error| EgressError::Tls(format!("ephemeral CA cert: {error}")))?;
    let ca_bundle_pem = ca_cert.pem();
    let issuer = Issuer::new(ca_params, ca_key);
    Ok((ca_bundle_pem, issuer))
}

fn issue_leaf(
    issuer: &Issuer<'_, KeyPair>,
    host: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), EgressError> {
    let leaf_key = KeyPair::generate()
        .map_err(|error| EgressError::Tls(format!("ephemeral leaf key: {error}")))?;
    let mut leaf_params = CertificateParams::new(vec![host.to_string()])
        .map_err(|error| EgressError::Tls(format!("ephemeral leaf params: {error}")))?;
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, issuer)
        .map_err(|error| EgressError::Tls(format!("ephemeral leaf cert: {error}")))?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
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

fn apply_handshake_timeouts(stream: &TcpStream) {
    // Timeout setup is best-effort; failures fall back to OS defaults.
    let _ = stream.set_read_timeout(Some(HANDLER_TIMEOUT));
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
    pub fn new(proxy: Arc<SecretlessProxy>) -> Result<Self, EgressError> {
        let (ca_bundle_pem, issuer) = generate_ca()?;
        let host = proxy.binding().upstream.host();
        let (leaf_certificate, leaf_key) = issue_leaf(&issuer, host)?;
        let server_config = build_server_config(leaf_certificate, leaf_key)?;

        Ok(Self {
            ca_bundle_pem,
            server_config,
            proxy,
        })
    }

    /// PEM bundle to mount read-only inside the sandbox.
    pub fn ca_bundle_pem(&self) -> &str {
        &self.ca_bundle_pem
    }

    /// Accepts one TLS connection, terminates it with the ephemeral leaf, and
    /// forwards the HTTP request through the Secretless Proxy.
    pub fn handle_connection(
        &self,
        stream: TcpStream,
        peer: &TransportPeer,
    ) -> Result<(), EgressError> {
        apply_handshake_timeouts(&stream);
        let connection = ServerConnection::new(self.server_config.clone())
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        let mut tls = StreamOwned::new(connection, stream);
        let outcome = self.proxy.handle_stream(&mut tls, peer);
        tls.conn.send_close_notify();
        // Flush errors after close_notify are intentionally discarded; the connection is finished.
        let _ = tls.flush();
        outcome
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    use super::{
        CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, apply_handshake_timeouts, build_server_config,
        generate_ca, issue_leaf,
    };
    use crate::TlsClient;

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
        let Ok((ca_bundle_pem, issuer)) = generate_ca() else {
            panic!("ephemeral CA generation should succeed");
        };
        assert!(ca_bundle_pem.contains("BEGIN CERTIFICATE"));
        let ca_certificate = CertificateDer::from_pem_slice(ca_bundle_pem.as_bytes())
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let Ok((leaf_certificate, leaf_key)) = issue_leaf(&issuer, "api.example.test") else {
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
}
