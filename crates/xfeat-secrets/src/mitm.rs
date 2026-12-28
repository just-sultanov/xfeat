use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{EgressError, SecretlessProxy, TransportPeer};

const HANDLER_TIMEOUT: Duration = Duration::from_secs(5);

/// Environment variables that point guest clients at the mounted ephemeral CA bundle.
pub const CA_BUNDLE_ENV_VARS: &[&str] =
    &["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"];

/// Mount path inside the sandbox for the read-only ephemeral CA bundle.
pub const CA_BUNDLE_MOUNT_PATH: &str = "/run/xfeat/ca-bundle.pem";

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
    #[allow(deprecated)]
    pub fn new(proxy: Arc<SecretlessProxy>) -> Result<Self, EgressError> {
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

        let leaf_key = KeyPair::generate()
            .map_err(|error| EgressError::Tls(format!("ephemeral leaf key: {error}")))?;
        let host = proxy.binding().upstream.host().to_string();
        let mut leaf_params = CertificateParams::new(vec![host])
            .map_err(|error| EgressError::Tls(format!("ephemeral leaf params: {error}")))?;
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .map_err(|error| EgressError::Tls(format!("ephemeral leaf cert: {error}")))?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| EgressError::Tls(error.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert.der().clone()], key_der)
            .map_err(|error| EgressError::Tls(error.to_string()))?;

        Ok(Self {
            ca_bundle_pem,
            server_config: Arc::new(server_config),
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
        let _ = stream.set_read_timeout(Some(HANDLER_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HANDLER_TIMEOUT));
        let connection = ServerConnection::new(self.server_config.clone())
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        let mut tls = StreamOwned::new(connection, stream);
        let outcome = self.proxy.handle_stream(&mut tls, peer);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        outcome
    }
}
