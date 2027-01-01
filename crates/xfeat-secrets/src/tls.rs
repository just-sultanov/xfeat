use std::net::TcpStream;
use std::sync::Arc;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};

use crate::EgressError;

#[expect(
    deprecated,
    reason = "XF-6 pins the rustls ring provider; post-quantum migration is tracked separately"
)]
pub(crate) fn tls13_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Host-side TLS client with certificate and hostname validation.
#[derive(Debug, Clone)]
pub struct TlsClient {
    config: Arc<ClientConfig>,
}

impl TlsClient {
    /// Builds a TLS client using the Mozilla root store from `webpki-roots`.
    pub fn webpki_roots() -> Result<Self, EgressError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::from_root_store(roots)
    }

    /// Builds a TLS client trusting only the supplied root certificates.
    pub fn with_roots(certificates: Vec<CertificateDer<'static>>) -> Result<Self, EgressError> {
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|error| EgressError::Tls(error.to_string()))?;
        }
        Self::from_root_store(roots)
    }

    fn from_root_store(roots: RootCertStore) -> Result<Self, EgressError> {
        let provider = tls13_provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| EgressError::Tls(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Opaque identity of the root-store configuration used for change
    /// detection in listener reconciliation (not a secret).
    pub(crate) fn config_fingerprint(&self) -> usize {
        Arc::as_ptr(&self.config) as usize
    }

    /// Performs the TLS handshake against the pinned TCP connection.
    ///
    /// `host` is used both as SNI and for certificate hostname verification;
    /// it comes from the listener binding, never from the guest request.
    pub fn connect(
        &self,
        stream: TcpStream,
        host: &str,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, EgressError> {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| EgressError::Tls("invalid server name".to_string()))?;
        let connection = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|error| EgressError::Tls(error.to_string()))?;
        Ok(StreamOwned::new(connection, stream))
    }
}
