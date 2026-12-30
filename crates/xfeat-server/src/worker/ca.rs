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

impl Error for CaError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rcgen(error) => Some(error),
            Self::InvalidCsr(_) | Self::InvalidCertificate(_) => None,
        }
    }
}

impl From<rcgen::Error> for CaError {
    fn from(error: rcgen::Error) -> Self {
        Self::Rcgen(error)
    }
}

fn utc_from_unix(timestamp: i64) -> Option<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp(timestamp, 0)
}

fn apply_leaf_policy(parameters: &mut CertificateParams, now: OffsetDateTime) -> OffsetDateTime {
    parameters.is_ca = IsCa::NoCa;
    parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    parameters.not_before = now - time::Duration::minutes(5);
    let expires = now + time::Duration::days(NODE_CERT_TTL_DAYS);
    parameters.not_after = expires;
    parameters.serial_number = Some(SerialNumber::from_slice(&Uuid::now_v7().into_bytes()));
    expires
}

fn spiffe_uri_san(certificate: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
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
    spiffe_id
}

fn parse_spiffe_identity(spiffe_id: &str) -> Result<(Uuid, Uuid, String), CaError> {
    let rest = spiffe_id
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
    Ok((organization_id, node_id, scope.to_string()))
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
    ///
    /// # Errors
    ///
    /// Returns [`CaError::Rcgen`] if key generation, certificate parameter
    /// construction or self-signing fails.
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

    fn ca_issuer(&self) -> Result<Issuer<'static, KeyPair>, CaError> {
        let ca_key = KeyPair::from_pem(&self.ca_private_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_certificate_pem, ca_key)?;
        Ok(issuer)
    }

    pub fn node_spiffe_id(organization_id: Uuid, node_id: Uuid, scope: &str) -> String {
        format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/{scope}")
    }

    /// Signs a node CSR, overwriting all identity-bearing fields so the
    /// server controls the SAN, lifetime, CA flag and key usages.
    ///
    /// # Errors
    ///
    /// Returns [`CaError::InvalidCsr`] if the CSR cannot be parsed or the
    /// SPIFFE ID cannot be encoded as an IA5 string, [`CaError::Rcgen`] if the
    /// CA key or certificate cannot be loaded or signing fails, and
    /// [`CaError::InvalidCertificate`] if the certificate expiry cannot be
    /// represented as a UTC timestamp.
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
        // Non-ASCII SPIFFE IDs are rejected by `Ia5String`. Callers in
        // `grpc.rs` treat every `InvalidCsr` uniformly (one discards the
        // variant and one stringifies it), so keep mapping this failure to
        // `InvalidCsr` rather than introducing a dedicated variant.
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
        parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let now = OffsetDateTime::now_utc();
        let expires = apply_leaf_policy(&mut parameters, now);
        certificate_signing_request.params = parameters;

        let issuer = self.ca_issuer()?;
        let certificate = certificate_signing_request.signed_by(&issuer)?;
        let der = certificate.der();
        let fingerprint = sha256_hex(der.as_ref());
        let expires_at = utc_from_unix(expires.unix_timestamp()).ok_or_else(|| {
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
    ///
    /// # Errors
    ///
    /// Returns [`CaError::Rcgen`] if key generation, certificate parameter
    /// construction, CA loading or signing fails, and
    /// [`CaError::InvalidCertificate`] if the certificate expiry cannot be
    /// represented as a UTC timestamp.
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
        parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        let expires = apply_leaf_policy(&mut parameters, now);
        let issuer = self.ca_issuer()?;
        let certificate = parameters.signed_by(&key, &issuer)?;
        let expires_at = utc_from_unix(expires.unix_timestamp()).ok_or_else(|| {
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

/// Encodes the SHA-256 digest of `bytes` as a 64-character lowercase hex string.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    // Push hex digits directly instead of discarding the infallible `write!`
    // result from `std::fmt::Write`.
    for byte in digest {
        output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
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

/// Parses and extracts the identity fields of a node leaf certificate.
///
/// # Errors
///
/// Returns [`CaError::InvalidCertificate`] if the DER cannot be parsed, a
/// validity timestamp cannot be represented, the certificate has no SPIFFE URI
/// SAN, or the SPIFFE identity has an unexpected trust domain, structure, UUID
/// or scope.
pub fn parse_node_certificate(der: &[u8]) -> Result<ParsedNodeCertificate, CaError> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| CaError::InvalidCertificate(error.to_string()))?;
    let fingerprint = sha256_hex(der);
    let not_before = utc_from_unix(certificate.validity().not_before.timestamp())
        .ok_or_else(|| CaError::InvalidCertificate("invalid not_before".to_string()))?;
    let not_after = utc_from_unix(certificate.validity().not_after.timestamp())
        .ok_or_else(|| CaError::InvalidCertificate("invalid not_after".to_string()))?;
    let spiffe_id = spiffe_uri_san(&certificate).ok_or_else(|| {
        CaError::InvalidCertificate("node certificate is missing a SPIFFE URI SAN".to_string())
    })?;
    let (organization_id, node_id, scope) = parse_spiffe_identity(&spiffe_id)?;
    Ok(ParsedNodeCertificate {
        spiffe_id,
        organization_id,
        node_id,
        scope,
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

    struct LeafExtensions {
        basic_constraints_present: bool,
        key_usage_flags: Option<u16>,
        extended_key_usage: Option<LeafExtendedKeyUsage>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct LeafExtendedKeyUsage {
        any: bool,
        server_auth: bool,
        client_auth: bool,
        code_signing: bool,
        email_protection: bool,
        time_stamping: bool,
        ocsp_signing: bool,
        other_count: usize,
    }

    #[test]
    fn sha256_hex_matches_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn error_source_and_display_preserve_existing_contract() {
        let Err(rcgen_error) = KeyPair::from_pem("not a pem key") else {
            panic!("invalid PEM key unexpectedly parsed");
        };
        let rcgen_ca_error = CaError::from(rcgen_error);
        assert!(std::error::Error::source(&rcgen_ca_error).is_some());
        assert!(std::error::Error::source(&CaError::InvalidCsr("reason".to_string())).is_none());
        assert!(
            std::error::Error::source(&CaError::InvalidCertificate("reason".to_string())).is_none()
        );
        assert!(
            rcgen_ca_error
                .to_string()
                .starts_with("certificate authority error: ")
        );
        assert_eq!(
            CaError::InvalidCsr("reason".to_string()).to_string(),
            "invalid CSR: reason"
        );
        assert_eq!(
            CaError::InvalidCertificate("reason".to_string()).to_string(),
            "invalid node certificate: reason"
        );
    }

    #[test]
    fn issues_csr_bound_node_certificate_with_pinned_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let authority = NodeCertAuthority::generate()?;
        let node_key = KeyPair::generate()?;
        let parameters = CertificateParams::new(Vec::new())?;
        let certificate_request_pem = parameters.serialize_request(&node_key)?.pem()?;
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let issued = authority.issue_node_certificate(
            &certificate_request_pem,
            organization_id,
            node_id,
            "personal_local",
        )?;
        let expected_spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/personal_local");
        assert_eq!(issued.spiffe_id, expected_spiffe_id);
        assert_eq!(issued.cert_fingerprint.len(), 64);
        assert_eq!(
            issued.ca_chain_pem,
            vec![authority.ca_certificate_pem().to_string()]
        );
        let certificate_der = pem_parse(&issued.certificate_pem)?;
        assert_eq!(issued.cert_fingerprint, sha256_hex(&certificate_der));
        assert_node_leaf_certificate(
            &certificate_der,
            &expected_spiffe_id,
            &format!("xfeat-node-{node_id}"),
        )?;
        let parsed = parse_node_certificate(&certificate_der)?;
        assert_eq!(parsed.spiffe_id, expected_spiffe_id);
        assert_eq!(parsed.organization_id, organization_id);
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.scope, "personal_local");
        assert_eq!(parsed.fingerprint, issued.cert_fingerprint);
        assert_eq!(parsed.not_after, issued.expires_at);
        let now = Utc::now();
        assert!(parsed.not_before <= now);
        assert!(now <= parsed.not_after);
        assert_eq!(
            parsed.not_after - parsed.not_before,
            Duration::days(NODE_CERT_TTL_DAYS) + Duration::minutes(5)
        );
        Ok(())
    }

    #[test]
    fn issued_node_certificate_serial_is_nonzero_random_16_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let authority = NodeCertAuthority::generate()?;
        let node_key = KeyPair::generate()?;
        let parameters = CertificateParams::new(Vec::new())?;
        let certificate_request_pem = parameters.serialize_request(&node_key)?.pem()?;
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();

        let first_issued = authority.issue_node_certificate(
            &certificate_request_pem,
            organization_id,
            node_id,
            "personal_local",
        )?;
        let second_issued = authority.issue_node_certificate(
            &certificate_request_pem,
            organization_id,
            node_id,
            "personal_local",
        )?;

        let first_der = pem_parse(&first_issued.certificate_pem)?;
        let (_, first_certificate) = x509_parser::parse_x509_certificate(&first_der)?;
        let first_serial = first_certificate.tbs_certificate.raw_serial();
        assert_eq!(first_serial.len(), 16);
        assert!(first_serial.iter().any(|byte| *byte != 0));

        let second_der = pem_parse(&second_issued.certificate_pem)?;
        let (_, second_certificate) = x509_parser::parse_x509_certificate(&second_der)?;
        let second_serial = second_certificate.tbs_certificate.raw_serial();
        assert_eq!(second_serial.len(), 16);
        assert!(second_serial.iter().any(|byte| *byte != 0));
        assert_ne!(first_serial, second_serial);
        Ok(())
    }

    #[test]
    fn generates_ca_certificate_with_pinned_profile() -> Result<(), Box<dyn std::error::Error>> {
        let authority = NodeCertAuthority::generate()?;
        let ca_der = pem_parse(authority.ca_certificate_pem())?;
        let (_, ca_certificate) = x509_parser::parse_x509_certificate(&ca_der)?;

        let Some(common_name) = ca_certificate.subject().iter_common_name().next() else {
            panic!("issued CA certificate is missing a common name");
        };
        assert_eq!(common_name.as_str()?, "XFeat Internal Node CA");

        let (dns_sans, uri_sans) = san_names(&ca_certificate);
        assert_eq!(dns_sans, vec!["xfeat-internal-node-ca".to_string()]);
        assert!(uri_sans.is_empty());

        let mut basic_constraints_ca = None;
        let mut basic_constraints_path_len = None;
        let mut key_usage_flags = None;
        for extension in ca_certificate.extensions() {
            match extension.parsed_extension() {
                x509_parser::extensions::ParsedExtension::BasicConstraints(constraints) => {
                    basic_constraints_ca = Some(constraints.ca);
                    basic_constraints_path_len = Some(constraints.path_len_constraint);
                }
                x509_parser::extensions::ParsedExtension::KeyUsage(usage) => {
                    key_usage_flags = Some(usage.flags);
                }
                _ => {}
            }
        }
        assert_eq!(basic_constraints_ca, Some(true));
        assert_eq!(basic_constraints_path_len, Some(None));
        assert_eq!(key_usage_flags, Some(1 | (1 << 5) | (1 << 6)));

        let validity = ca_certificate.validity();
        let validity_seconds = validity.not_after.timestamp() - validity.not_before.timestamp();
        let expected_seconds = 3650 * 86_400;
        assert!(validity_seconds >= expected_seconds);
        assert!(validity_seconds <= expected_seconds + 360);

        let node_key = KeyPair::generate()?;
        let parameters = CertificateParams::new(Vec::new())?;
        let certificate_request_pem = parameters.serialize_request(&node_key)?.pem()?;
        let issued = authority.issue_node_certificate(
            &certificate_request_pem,
            Uuid::now_v7(),
            Uuid::now_v7(),
            "personal_local",
        )?;
        let leaf_der = pem_parse(&issued.certificate_pem)?;
        let (_, leaf_certificate) = x509_parser::parse_x509_certificate(&leaf_der)?;
        assert_eq!(
            leaf_certificate.issuer().as_raw(),
            ca_certificate.subject().as_raw()
        );
        Ok(())
    }

    #[test]
    fn issued_node_certificate_overwrites_hostile_csr_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let authority = NodeCertAuthority::generate()?;
        let node_key = KeyPair::generate()?;
        let mut parameters = CertificateParams::new(vec!["hostile.example".to_string()])?;
        parameters.distinguished_name = DistinguishedName::new();
        parameters
            .distinguished_name
            .push(DnType::CommonName, "hostile-cn");
        let hostile_uri: rcgen::string::Ia5String =
            "spiffe://evil.example/organization/x/node/y/personal_local".try_into()?;
        parameters.subject_alt_names = vec![SanType::URI(hostile_uri)];
        parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate_request_pem = parameters.serialize_request(&node_key)?.pem()?;
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let issued = authority.issue_node_certificate(
            &certificate_request_pem,
            organization_id,
            node_id,
            "shared_organization",
        )?;
        let expected_spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/shared_organization");
        let certificate_der = pem_parse(&issued.certificate_pem)?;
        assert_node_leaf_certificate(
            &certificate_der,
            &expected_spiffe_id,
            &format!("xfeat-node-{node_id}"),
        )?;
        Ok(())
    }

    #[test]
    fn issues_server_certificate_with_expected_identity() -> Result<(), Box<dyn std::error::Error>>
    {
        let authority = NodeCertAuthority::generate()?;
        let dns_names = vec!["worker.example.test".to_string(), "localhost".to_string()];
        let issued = authority.issue_server_certificate(&dns_names)?;
        assert_eq!(
            issued.ca_certificate_pem,
            authority.ca_certificate_pem().to_string()
        );
        assert!(!issued.private_key_pem.is_empty());
        let certificate_der = pem_parse(&issued.certificate_pem)?;
        let (_, certificate) = x509_parser::parse_x509_certificate(&certificate_der)?;
        let Some(common_name) = certificate.subject().iter_common_name().next() else {
            panic!("issued server certificate is missing a common name");
        };
        assert_eq!(common_name.as_str()?, "xfeat-server");
        let (dns_sans, uri_sans) = san_names(&certificate);
        assert_eq!(dns_sans, dns_names);
        assert!(uri_sans.is_empty());
        let extensions = leaf_extensions(&certificate);
        assert!(!extensions.basic_constraints_present);
        assert_eq!(extensions.key_usage_flags, Some(1));
        assert_eq!(
            extensions.extended_key_usage,
            Some(LeafExtendedKeyUsage {
                any: false,
                server_auth: true,
                client_auth: false,
                code_signing: false,
                email_protection: false,
                time_stamping: false,
                ocsp_signing: false,
                other_count: 0,
            })
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_malformed_der() {
        match parse_node_certificate(b"not a certificate") {
            Err(CaError::InvalidCertificate(reason)) => {
                assert_eq!(reason, "Parsing Error: NomError(Eof)");
            }
            other => panic!("expected InvalidCertificate, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_missing_spiffe_uri_san() -> Result<(), Box<dyn std::error::Error>> {
        let certificate_der = self_signed_der_with_uris(&["worker.example.test"], &[])?;
        assert_invalid_certificate_reason(
            &certificate_der,
            "node certificate is missing a SPIFFE URI SAN",
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_wrong_trust_domain() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let spiffe_id = format!(
            "spiffe://other.example/organization/{organization_id}/node/{node_id}/personal_local"
        );
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(&certificate_der, "unexpected SPIFFE trust domain");
        Ok(())
    }

    #[test]
    fn parse_rejects_missing_node_marker() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let spiffe_id = format!("{NODE_SPIFFE_PREFIX}/{organization_id}");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(&certificate_der, "SPIFFE SAN missing node marker");
        let empty_suffix_id = format!("{NODE_SPIFFE_PREFIX}/");
        let certificate_der = self_signed_der_with_uris(&[], &[&empty_suffix_id])?;
        assert_invalid_certificate_reason(&certificate_der, "SPIFFE SAN missing node marker");
        Ok(())
    }

    #[test]
    fn parse_rejects_missing_node_id() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let spiffe_id = format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(&certificate_der, "SPIFFE SAN missing node id");
        Ok(())
    }

    #[test]
    fn parse_rejects_missing_scope() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let spiffe_id = format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(&certificate_der, "SPIFFE SAN missing scope");
        Ok(())
    }

    #[test]
    fn parse_rejects_trailing_segments() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/personal_local/extra");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(&certificate_der, "SPIFFE SAN has trailing segments");
        Ok(())
    }

    #[test]
    fn parse_rejects_invalid_organization_id() -> Result<(), Box<dyn std::error::Error>> {
        let node_id = Uuid::now_v7();
        let spiffe_id = format!("{NODE_SPIFFE_PREFIX}/not-a-uuid/node/{node_id}/personal_local");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(
            &certificate_der,
            "invalid organization id in SAN: invalid character: found `n` at 0",
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_invalid_node_id() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/not-a-uuid/personal_local");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(
            &certificate_der,
            "invalid node id in SAN: invalid character: found `n` at 0",
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_unknown_scope() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/personal_cloud");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        assert_invalid_certificate_reason(
            &certificate_der,
            "unknown node scope in SAN: personal_cloud",
        );
        Ok(())
    }

    #[test]
    fn parse_accepts_all_known_scopes() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        for scope in ["shared_organization", "project_dedicated", "personal_local"] {
            let spiffe_id =
                format!("{NODE_SPIFFE_PREFIX}/{organization_id}/node/{node_id}/{scope}");
            let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
            let parsed = parse_node_certificate(&certificate_der)?;
            assert_eq!(parsed.spiffe_id, spiffe_id);
            assert_eq!(parsed.organization_id, organization_id);
            assert_eq!(parsed.node_id, node_id);
            assert_eq!(parsed.scope, scope);
        }
        Ok(())
    }

    #[test]
    fn parse_uses_last_uri_san_and_tolerates_other_sans() -> Result<(), Box<dyn std::error::Error>>
    {
        let first_organization_id = Uuid::now_v7();
        let last_organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let first_spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{first_organization_id}/node/{node_id}/personal_local");
        let last_spiffe_id =
            format!("{NODE_SPIFFE_PREFIX}/{last_organization_id}/node/{node_id}/project_dedicated");
        let certificate_der = self_signed_der_with_uris(
            &["worker.example.test"],
            &[&first_spiffe_id, &last_spiffe_id],
        )?;
        let parsed = parse_node_certificate(&certificate_der)?;
        assert_eq!(parsed.spiffe_id, last_spiffe_id);
        assert_eq!(parsed.organization_id, last_organization_id);
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.scope, "project_dedicated");
        Ok(())
    }

    #[test]
    fn certificate_is_current_includes_both_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        let organization_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let spiffe_id =
            NodeCertAuthority::node_spiffe_id(organization_id, node_id, "personal_local");
        let certificate_der = self_signed_der_with_uris(&[], &[&spiffe_id])?;
        let parsed = parse_node_certificate(&certificate_der)?;
        assert!(certificate_is_current(&parsed, parsed.not_before));
        assert!(certificate_is_current(&parsed, parsed.not_after));
        assert!(!certificate_is_current(
            &parsed,
            parsed.not_before - Duration::nanoseconds(1)
        ));
        assert!(!certificate_is_current(
            &parsed,
            parsed.not_after + Duration::nanoseconds(1)
        ));
        Ok(())
    }

    #[test]
    fn renewal_due_triggers_at_seven_day_boundary() {
        let now = Utc::now();
        assert!(renewal_due(
            now + Duration::days(NODE_CERT_RENEW_BEFORE_DAYS),
            now
        ));
        assert!(renewal_due(now + Duration::days(6), now));
        assert!(renewal_due(now - Duration::seconds(1), now));
        assert!(!renewal_due(
            now + Duration::days(NODE_CERT_RENEW_BEFORE_DAYS) + Duration::nanoseconds(1),
            now
        ));
    }

    fn assert_node_leaf_certificate(
        certificate_der: &[u8],
        expected_spiffe_id: &str,
        expected_common_name: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der)?;
        let Some(common_name) = certificate.subject().iter_common_name().next() else {
            panic!("issued node certificate is missing a common name");
        };
        assert_eq!(common_name.as_str()?, expected_common_name);
        let (dns_names, uri_sans) = san_names(&certificate);
        assert!(dns_names.is_empty(), "unexpected DNS SANs: {dns_names:?}");
        assert_eq!(uri_sans, vec![expected_spiffe_id.to_string()]);
        let extensions = leaf_extensions(&certificate);
        assert!(!extensions.basic_constraints_present);
        assert_eq!(extensions.key_usage_flags, Some(1));
        assert_eq!(
            extensions.extended_key_usage,
            Some(LeafExtendedKeyUsage {
                any: false,
                server_auth: false,
                client_auth: true,
                code_signing: false,
                email_protection: false,
                time_stamping: false,
                ocsp_signing: false,
                other_count: 0,
            })
        );
        Ok(())
    }

    fn leaf_extensions(
        certificate: &x509_parser::certificate::X509Certificate<'_>,
    ) -> LeafExtensions {
        let mut basic_constraints_present = false;
        let mut key_usage_flags = None;
        let mut extended_key_usage = None;
        for extension in certificate.extensions() {
            match extension.parsed_extension() {
                x509_parser::extensions::ParsedExtension::BasicConstraints(_) => {
                    basic_constraints_present = true;
                }
                x509_parser::extensions::ParsedExtension::KeyUsage(usage) => {
                    key_usage_flags = Some(usage.flags);
                }
                x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(usage) => {
                    extended_key_usage = Some(LeafExtendedKeyUsage {
                        any: usage.any,
                        server_auth: usage.server_auth,
                        client_auth: usage.client_auth,
                        code_signing: usage.code_signing,
                        email_protection: usage.email_protection,
                        time_stamping: usage.time_stamping,
                        ocsp_signing: usage.ocsp_signing,
                        other_count: usage.other.len(),
                    });
                }
                _ => {}
            }
        }
        LeafExtensions {
            basic_constraints_present,
            key_usage_flags,
            extended_key_usage,
        }
    }

    fn san_names(
        certificate: &x509_parser::certificate::X509Certificate<'_>,
    ) -> (Vec<String>, Vec<String>) {
        let mut dns_names = Vec::new();
        let mut uris = Vec::new();
        for extension in certificate.extensions() {
            if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
                extension.parsed_extension()
            {
                for name in &san.general_names {
                    match name {
                        x509_parser::extensions::GeneralName::DNSName(dns_name) => {
                            dns_names.push((*dns_name).to_string());
                        }
                        x509_parser::extensions::GeneralName::URI(uri) => {
                            uris.push((*uri).to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
        (dns_names, uris)
    }

    fn self_signed_der_with_uris(
        dns_names: &[&str],
        uris: &[&str],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let mut parameters = CertificateParams::new(
            dns_names
                .iter()
                .map(|dns_name| (*dns_name).to_string())
                .collect::<Vec<_>>(),
        )?;
        for uri in uris {
            let ia5: rcgen::string::Ia5String = (*uri).try_into()?;
            parameters.subject_alt_names.push(SanType::URI(ia5));
        }
        let certificate = parameters.self_signed(&key)?;
        Ok(certificate.der().as_ref().to_vec())
    }

    fn assert_invalid_certificate_reason(certificate_der: &[u8], expected_reason: &str) {
        match parse_node_certificate(certificate_der) {
            Err(CaError::InvalidCertificate(reason)) => assert_eq!(reason, expected_reason),
            other => panic!("expected InvalidCertificate({expected_reason:?}), got {other:?}"),
        }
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
