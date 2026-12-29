//! Internal Control Plane mTLS CA for worker node certificates.
//!
//! The CA issues 30-day client certificates bound to
//! `(organization_id, node_id, scope)` through a SPIFFE URI SAN. Private CA
//! material is kept in memory and never logged.

use std::error::Error;
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

pub const NODE_CERT_TTL_DAYS: i64 = 30;
pub const NODE_CERT_RENEW_BEFORE_DAYS: i64 = 7;
pub const NODE_SPIFFE_PREFIX: &str = "spiffe://xfeat/organization";

#[derive(Debug)]
pub enum CaError {
    Rcgen(rcgen::Error),
    InvalidCsr(String),
    InvalidCertificate(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rcgen(error) => write!(formatter, "certificate authority error: {error}"),
            Self::InvalidCsr(reason) => write!(formatter, "invalid CSR: {reason}"),
            Self::InvalidCertificate(reason) => {
                write!(formatter, "invalid node certificate: {reason}")
            }
        }
    }
}

impl Error for CaError {}

impl From<rcgen::Error> for CaError {
    fn from(error: rcgen::Error) -> Self {
        Self::Rcgen(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedNodeCertificate {
    pub certificate_pem: String,
    pub ca_chain_pem: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub cert_fingerprint: String,
    pub spiffe_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedServerCertificate {
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub ca_certificate_pem: String,
    pub expires_at: DateTime<Utc>,
}

/// In-memory internal CA. Cloned handles share the same immutable CA material.
#[derive(Clone)]
pub struct NodeCertAuthority {
    ca_certificate_pem: String,
    ca_private_key_pem: String,
}

impl fmt::Debug for NodeCertAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NodeCertAuthority")
            .field("ca_private_key_pem", &"<redacted>")
            .finish()
    }
}

impl NodeCertAuthority {
    /// Generates a fresh internal CA (development/single-process bootstrap).
    pub fn generate() -> Result<Self, CaError> {
        let key = KeyPair::generate()?;
        let mut parameters = CertificateParams::new(vec!["xfeat-internal-node-ca".to_string()])?;
        parameters.distinguished_name = DistinguishedName::new();
        parameters
            .distinguished_name
            .push(DnType::CommonName, "XFeat Internal Node CA");
        parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        parameters.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        parameters.not_before = OffsetDateTime::now_utc() - time::Duration::minutes(5);
        parameters.not_after = OffsetDateTime::now_utc() + time::Duration::days(3650);
        let cert = parameters.self_signed(&key)?;
        Ok(Self {
            ca_certificate_pem: cert.pem(),
            ca_private_key_pem: key.serialize_pem(),
        })
    }

    pub fn from_pem(
        ca_certificate_pem: impl Into<String>,
        ca_private_key_pem: impl Into<String>,
    ) -> Self {
        Self {
            ca_certificate_pem: ca_certificate_pem.into(),
            ca_private_key_pem: ca_private_key_pem.into(),
        }
    }

    pub fn ca_certificate_pem(&self) -> &str {
        &self.ca_certificate_pem
    }

    pub fn node_spiffe_id(organization_id: Uuid, node_id: Uuid, scope: &str) -> String {
        format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/{scope}")
    }

    /// Signs a node CSR, overwriting all identity-bearing fields so the
    /// server controls the SAN, lifetime, CA flag and key usages.
    pub fn issue_node_certificate(
        &self,
        csr_pem: &str,
        organization_id: Uuid,
        node_id: Uuid,
        scope: &str,
    ) -> Result<IssuedNodeCertificate, CaError> {
        let mut certificate_signing_request = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|error| CaError::InvalidCsr(error.to_string()))?;
        let spiffe_id = Self::node_spiffe_id(organization_id, node_id, scope);
        let ia5: rcgen::string::Ia5String = spiffe_id
            .as_str()
            .try_into()
            .map_err(|error: rcgen::Error| CaError::InvalidCsr(error.to_string()))?;
        let mut parameters = certificate_signing_request.params;
        parameters.distinguished_name = DistinguishedName::new();
        parameters
            .distinguished_name
            .push(DnType::CommonName, format!("xfeat-node-{node_id}"));
        parameters.subject_alt_names = vec![SanType::URI(ia5)];
        parameters.is_ca = IsCa::NoCa;
        parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let now = OffsetDateTime::now_utc();
        let expires = now + time::Duration::days(NODE_CERT_TTL_DAYS);
        parameters.not_before = now - time::Duration::minutes(5);
        parameters.not_after = expires;
        parameters.serial_number = Some(SerialNumber::from_slice(&Uuid::now_v7().into_bytes()));
        certificate_signing_request.params = parameters;

        let ca_key = KeyPair::from_pem(&self.ca_private_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_certificate_pem, ca_key)?;
        let certificate = certificate_signing_request.signed_by(&issuer)?;
        let der = certificate.der();
        let fingerprint = sha256_hex(der.as_ref());
        let expires_at =
            DateTime::<Utc>::from_timestamp(expires.unix_timestamp(), 0).ok_or_else(|| {
                CaError::InvalidCertificate("certificate expiry overflow".to_string())
            })?;
        Ok(IssuedNodeCertificate {
            certificate_pem: certificate.pem(),
            ca_chain_pem: vec![self.ca_certificate_pem.clone()],
            expires_at,
            cert_fingerprint: fingerprint,
            spiffe_id,
        })
    }

    /// Issues a server certificate signed by this CA for local/test TLS.
    pub fn issue_server_certificate(
        &self,
        dns_names: &[String],
    ) -> Result<IssuedServerCertificate, CaError> {
        let key = KeyPair::generate()?;
        let mut parameters = CertificateParams::new(dns_names.to_vec())?;
        parameters.distinguished_name = DistinguishedName::new();
        parameters
            .distinguished_name
            .push(DnType::CommonName, "xfeat-server");
        parameters.is_ca = IsCa::NoCa;
        parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        let expires = now + time::Duration::days(NODE_CERT_TTL_DAYS);
        parameters.not_before = now - time::Duration::minutes(5);
        parameters.not_after = expires;
        parameters.serial_number = Some(SerialNumber::from_slice(&Uuid::now_v7().into_bytes()));
        let ca_key = KeyPair::from_pem(&self.ca_private_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_certificate_pem, ca_key)?;
        let certificate = parameters.signed_by(&key, &issuer)?;
        let expires_at =
            DateTime::<Utc>::from_timestamp(expires.unix_timestamp(), 0).ok_or_else(|| {
                CaError::InvalidCertificate("certificate expiry overflow".to_string())
            })?;
        Ok(IssuedServerCertificate {
            certificate_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
            ca_certificate_pem: self.ca_certificate_pem.clone(),
            expires_at,
        })
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Parsed peer certificate identity extracted from a validated node leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedNodeCertificate {
    pub spiffe_id: String,
    pub organization_id: Uuid,
    pub node_id: Uuid,
    pub scope: String,
    pub fingerprint: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

pub fn parse_node_certificate(der: &[u8]) -> Result<ParsedNodeCertificate, CaError> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| CaError::InvalidCertificate(error.to_string()))?;
    let fingerprint = sha256_hex(der);
    let not_before =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_before.timestamp(), 0)
            .ok_or_else(|| CaError::InvalidCertificate("invalid not_before".to_string()))?;
    let not_after =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .ok_or_else(|| CaError::InvalidCertificate("invalid not_after".to_string()))?;
    let mut spiffe_id: Option<String> = None;
    for extension in certificate.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            extension.parsed_extension()
        {
            for name in &san.general_names {
                if let x509_parser::extensions::GeneralName::URI(uri) = name {
                    spiffe_id = Some((*uri).to_string());
                }
            }
        }
    }
    let spiffe_id = spiffe_id.ok_or_else(|| {
        CaError::InvalidCertificate("node certificate is missing a SPIFFE URI SAN".to_string())
    })?;
    let spiffe_owned = spiffe_id.clone();
    let rest = spiffe_owned
        .strip_prefix(&format!("{NODE_SPIFFE_PREFIX}/"))
        .ok_or_else(|| CaError::InvalidCertificate("unexpected SPIFFE trust domain".to_string()))?;
    let mut parts = rest.split('/');
    let organization_text = parts.next().ok_or_else(|| {
        CaError::InvalidCertificate("SPIFFE SAN missing organization".to_string())
    })?;
    if parts.next() != Some("node") {
        return Err(CaError::InvalidCertificate(
            "SPIFFE SAN missing node marker".to_string(),
        ));
    }
    let node_text = parts
        .next()
        .ok_or_else(|| CaError::InvalidCertificate("SPIFFE SAN missing node id".to_string()))?;
    let scope = parts
        .next()
        .ok_or_else(|| CaError::InvalidCertificate("SPIFFE SAN missing scope".to_string()))?;
    if parts.next().is_some() {
        return Err(CaError::InvalidCertificate(
            "SPIFFE SAN has trailing segments".to_string(),
        ));
    }
    let organization_id = Uuid::parse_str(organization_text).map_err(|error| {
        CaError::InvalidCertificate(format!("invalid organization id in SAN: {error}"))
    })?;
    let node_id = Uuid::parse_str(node_text)
        .map_err(|error| CaError::InvalidCertificate(format!("invalid node id in SAN: {error}")))?;
    if !matches!(
        scope,
        "shared_organization" | "project_dedicated" | "personal_local"
    ) {
        return Err(CaError::InvalidCertificate(format!(
            "unknown node scope in SAN: {scope}"
        )));
    }
    Ok(ParsedNodeCertificate {
        spiffe_id,
        organization_id,
        node_id,
        scope: scope.to_string(),
        fingerprint,
        not_before,
        not_after,
    })
}

pub fn certificate_is_current(certificate: &ParsedNodeCertificate, now: DateTime<Utc>) -> bool {
    certificate.not_before <= now && now <= certificate.not_after
}

pub fn renewal_due(not_after: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    not_after - now <= Duration::days(NODE_CERT_RENEW_BEFORE_DAYS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_and_parses_csr_bound_certificate() -> Result<(), Box<dyn std::error::Error>> {
        let ca = NodeCertAuthority::generate()?;
        let node_key = KeyPair::generate()?;
        let parameters = CertificateParams::new(Vec::new())?;
        let certificate_request_pem = parameters.serialize_request(&node_key)?.pem()?;
        let organization = Uuid::now_v7();
        let node = Uuid::now_v7();
        let issued = ca.issue_node_certificate(
            &certificate_request_pem,
            organization,
            node,
            "personal_local",
        )?;
        assert!(issued.spiffe_id.contains(&organization.to_string()));
        assert_eq!(issued.cert_fingerprint.len(), 64);
        let der = pem_parse(&issued.certificate_pem)?;
        let parsed = parse_node_certificate(&der)?;
        assert_eq!(parsed.organization_id, organization);
        assert_eq!(parsed.node_id, node);
        assert_eq!(parsed.scope, "personal_local");
        assert_eq!(parsed.fingerprint, issued.cert_fingerprint);
        assert!(certificate_is_current(&parsed, Utc::now()));
        Ok(())
    }

    fn pem_parse(pem_text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let body: String = pem_text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        use base64::Engine as _;
        Ok(base64::engine::general_purpose::STANDARD.decode(body)?)
    }
}
