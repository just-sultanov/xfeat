//! Typed egress policy shared by the server, worker and host-side proxy.
//!
//! This module owns four related pieces of the XF-26 contract:
//!
//! * the typed `InternalEgressAllowlistEntry` stored in
//!   `organizations.policy.internal_egress_allowlist`;
//! * the mandatory `platform_egress_denylist` plus operator-configured
//!   denylist/allowlist (`PlatformEgressPolicy`);
//! * `SecretProxyUpstream` parsing for `secret_proxy_bindings[*].upstream_url`;
//! * `allowed_hosts_allows` matching for `secrets.allowed_hosts`.
//!
//! All parsing here is strict and fail-closed: malformed input returns a `422`
//! `AppError` or a server configuration error, never a silently ignored entry.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::AppError;

/// Built-in platform egress denylist CIDRs that can never be removed or
/// overridden by organization or operator configuration.
pub const MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS: [&str; 14] = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.88.99.0/24",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2001::/32",
    "2002::/16",
    "::/128",
    "::1/128",
    "fe80::/10",
    "fd00:ec2::254/128",
    "::ffff:0:0/96",
];

/// Header names that cannot be selected as `secret_proxy_bindings[*].inject_header`
/// because they control request framing, routing or hop-by-hop connection
/// semantics and would let a binding duplicate or replace the proxy's own
/// `Host`/`Content-Length`/framing headers.
pub fn is_reserved_secret_header_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// Typed entry of `organizations.policy.internal_egress_allowlist`.
///
/// `hostname` is stored and matched in canonical lowercase ASCII: non-lowercase
/// input is rejected rather than normalized, so a stored entry has a single
/// identity. `pinned_ip_cidr` must be a canonical CIDR with zero network bits
/// and a non-zero prefix length. `port` is an exact `1..=65535` match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalEgressAllowlistEntry {
    pub hostname: String,
    pub pinned_ip_cidr: String,
    pub port: u16,
}

/// Validated internal egress allowlist entry with parsed CIDR network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedInternalEgressEntry {
    pub hostname: String,
    pub network: IpNet,
    pub port: u16,
}

impl ValidatedInternalEgressEntry {
    /// Returns whether `host`, `port` and resolved `ip` match this entry.
    ///
    /// Host comparison is exact ASCII case-insensitive; port comparison is
    /// exact. An IPv4-mapped IPv6 address does not match an IPv4 CIDR because
    /// CIDR membership is family-strict.
    pub fn matches(&self, host: &str, port: u16, ip: IpAddr) -> bool {
        self.port == port && self.hostname.eq_ignore_ascii_case(host) && self.network.contains(&ip)
    }
}

impl InternalEgressAllowlistEntry {
    /// Validates this entry's shape and canonical form.
    pub fn validate(&self) -> Result<ValidatedInternalEgressEntry, AppError> {
        validate_entry(self, "internal_egress_allowlist")
    }
}

fn validate_entry(
    entry: &InternalEgressAllowlistEntry,
    field: &str,
) -> Result<ValidatedInternalEgressEntry, AppError> {
    validate_internal_hostname(&entry.hostname)
        .map_err(|reason| AppError::validation(format!("{field}.hostname {reason}")))?;
    let network = parse_canonical_network(&entry.pinned_ip_cidr)
        .map_err(|reason| AppError::validation(format!("{field}.pinned_ip_cidr {reason}")))?;
    if network.prefix_len() == 0 {
        return Err(AppError::validation(format!(
            "{field}.pinned_ip_cidr must not use a zero-length prefix"
        )));
    }
    if entry.port == 0 {
        return Err(AppError::validation(format!(
            "{field}.port must be between 1 and 65535"
        )));
    }
    Ok(ValidatedInternalEgressEntry {
        hostname: entry.hostname.clone(),
        network,
        port: entry.port,
    })
}

/// Validates a stored or submitted `internal_egress_allowlist` array.
///
/// Exact duplicate `(hostname, pinned_ip_cidr, port)` triples are rejected;
/// multiple entries may share `(hostname, port)` with distinct CIDRs.
pub fn validate_internal_egress_allowlist(
    entries: &[InternalEgressAllowlistEntry],
) -> Result<Vec<ValidatedInternalEgressEntry>, AppError> {
    let mut validated = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let field = format!("internal_egress_allowlist[{index}]");
        let validated_entry = validate_entry(entry, &field)?;
        let key = (
            validated_entry.hostname.clone(),
            validated_entry.network,
            validated_entry.port,
        );
        if !seen.insert(key) {
            return Err(AppError::validation(format!(
                "{field} duplicates another internal egress allowlist entry"
            )));
        }
        validated.push(validated_entry);
    }
    Ok(validated)
}

fn validate_internal_hostname(hostname: &str) -> Result<(), &'static str> {
    if hostname.is_empty() || hostname.len() > 253 {
        return Err("must be 1..=253 characters");
    }
    if hostname.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err("must be lowercase ASCII");
    }
    if !hostname.is_ascii() {
        return Err("must be ASCII");
    }
    if hostname.ends_with('.') || hostname.starts_with('.') {
        return Err("must not start or end with a dot");
    }
    if hostname.contains('*') {
        return Err("must not contain a wildcard");
    }
    if hostname.parse::<IpAddr>().is_ok() {
        return Err("must not be an IP literal");
    }
    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("must contain labels of 1..=63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("labels must not start or end with a hyphen");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err("must contain only lowercase letters, digits, hyphens and dots");
        }
    }
    Ok(())
}

/// Parses a CIDR and requires canonical zero network bits.
fn parse_canonical_network(value: &str) -> Result<IpNet, &'static str> {
    if value.trim() != value || value.is_empty() {
        return Err("must be a canonical CIDR without surrounding whitespace");
    }
    let network = IpNet::from_str(value).map_err(|_| "must be a valid IPv4 or IPv6 CIDR")?;
    if network.addr() != network.network() {
        return Err("must have zero network bits set");
    }
    Ok(network)
}

fn mandatory_denylist() -> BTreeSet<IpNet> {
    let mut nets = BTreeSet::new();
    for cidr in MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS {
        if let Ok(net) = IpNet::from_str(cidr) {
            nets.insert(net);
        }
    }
    if nets.len() != MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS.len() {
        // Fail closed if the built-in constant were ever corrupted.
        nets.clear();
        for ip in [
            IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ]
        .into_iter()
        .flatten()
        {
            nets.insert(ip);
        }
    }
    nets
}

/// Effective platform egress policy: mandatory denylist plus operator
/// denylist, and an optional operator allowlist that constrains internal
/// (non-global) destinations only.
///
/// Precedence at resolution time: denylist wins over everything; a strict
/// `is_global` address is allowed unless denied; a non-global address is
/// allowed only when the organization allowlist matches and the operator
/// allowlist (when configured) contains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformEgressPolicy {
    denylist: BTreeSet<IpNet>,
    operator_allowlist: BTreeSet<IpNet>,
}

impl Default for PlatformEgressPolicy {
    fn default() -> Self {
        Self {
            denylist: mandatory_denylist(),
            operator_allowlist: BTreeSet::new(),
        }
    }
}

impl PlatformEgressPolicy {
    /// Returns the policy with only the mandatory built-in denylist and no
    /// operator allowlist restriction.
    pub fn mandatory_only() -> Self {
        Self::default()
    }

    /// Parses operator configuration strings into a platform policy.
    ///
    /// `denylist` is a comma-separated list of additional CIDRs. `allowlist`
    /// is a comma-separated list of CIDRs; `None`, empty or whitespace-only
    /// means no operator allowlist restriction. Entries are trimmed, parsed
    /// as canonical CIDRs, and deduplicated/sorted deterministically. Empty
    /// comma segments and malformed CIDRs fail closed.
    pub fn parse_config(denylist: Option<&str>, allowlist: Option<&str>) -> Result<Self, AppError> {
        let operator_denylist =
            parse_operator_cidr_list("XFEAT_PLATFORM_EGRESS_DENYLIST_CIDRS", denylist)?;
        let operator_allowlist =
            parse_operator_cidr_list("XFEAT_PLATFORM_EGRESS_ALLOWLIST_CIDRS", allowlist)?;
        let mut effective = mandatory_denylist();
        effective.extend(operator_denylist);
        Ok(Self {
            denylist: effective,
            operator_allowlist,
        })
    }

    /// Builds a policy from already-decoded CIDR string lists (for example a
    /// worker consuming a server snapshot). The mandatory denylist is always
    /// unioned in as defense in depth, even if the snapshot omits it.
    pub fn from_cidr_lists(denylist: &[String], allowlist: &[String]) -> Result<Self, AppError> {
        let mut effective = mandatory_denylist();
        for (index, cidr) in denylist.iter().enumerate() {
            let net = parse_canonical_network(cidr).map_err(|reason| {
                AppError::validation(format!("platform denylist_cidrs[{index}] {reason}"))
            })?;
            effective.insert(net);
        }
        let mut operator_allowlist = BTreeSet::new();
        for (index, cidr) in allowlist.iter().enumerate() {
            let net = parse_canonical_network(cidr).map_err(|reason| {
                AppError::validation(format!("platform allowlist_cidrs[{index}] {reason}"))
            })?;
            operator_allowlist.insert(net);
        }
        Ok(Self {
            denylist: effective,
            operator_allowlist,
        })
    }

    /// Returns whether `ip` is denied by the mandatory or operator denylist.
    pub fn denied(&self, ip: IpAddr) -> bool {
        self.denylist.iter().any(|network| network.contains(&ip))
    }

    /// Returns whether `ip` passes the optional operator allowlist. When the
    /// operator allowlist is unset/empty, every non-denied address passes.
    pub fn operator_allows_internal(&self, ip: IpAddr) -> bool {
        self.operator_allowlist.is_empty()
            || self
                .operator_allowlist
                .iter()
                .any(|network| network.contains(&ip))
    }

    /// Canonical sorted effective denylist CIDRs (mandatory + operator).
    pub fn effective_denylist_cidrs(&self) -> Vec<String> {
        self.denylist
            .iter()
            .map(|network| cidr_string(*network))
            .collect()
    }

    /// Canonical sorted operator allowlist CIDRs (empty means no restriction).
    pub fn operator_allowlist_cidrs(&self) -> Vec<String> {
        self.operator_allowlist
            .iter()
            .map(|network| cidr_string(*network))
            .collect()
    }
}

fn cidr_string(network: IpNet) -> String {
    match network {
        IpNet::V4(v4) => format!("{}/{}", v4.network(), v4.prefix_len()),
        IpNet::V6(v6) => format!("{}/{}", format_ipv6_hex(&v6.network()), v6.prefix_len()),
    }
}

fn format_ipv6_hex(address: &Ipv6Addr) -> String {
    let segments = address.segments();
    let mut best_start = 0;
    let mut best_len = 0;
    let mut index = 0;
    while index < segments.len() {
        if segments[index] != 0 {
            index += 1;
            continue;
        }
        let start = index;
        while index < segments.len() && segments[index] == 0 {
            index += 1;
        }
        let length = index - start;
        if length >= 2 && length > best_len {
            best_start = start;
            best_len = length;
        }
    }
    let mut output = String::new();
    let mut position = 0;
    while position < segments.len() {
        if best_len >= 2 && position == best_start {
            output.push_str("::");
            position += best_len;
            if position == segments.len() {
                break;
            }
            continue;
        }
        if !output.is_empty() && !output.ends_with(':') {
            output.push(':');
        }
        output.push_str(&format!("{:x}", segments[position]));
        position += 1;
    }
    if output.is_empty() {
        output.push_str("::");
    }
    output
}

fn parse_operator_cidr_list(
    variable: &str,
    value: Option<&str>,
) -> Result<BTreeSet<IpNet>, AppError> {
    let Some(raw) = value else {
        return Ok(BTreeSet::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut networks = BTreeSet::new();
    for segment in trimmed.split(',') {
        let entry = segment.trim();
        if entry.is_empty() {
            return Err(AppError::validation(format!(
                "{variable} contains an empty CIDR entry"
            )));
        }
        let network = parse_canonical_network(entry)
            .map_err(|reason| AppError::validation(format!("{variable} entry {reason}")))?;
        networks.insert(network);
    }
    Ok(networks)
}

/// Parsed `secret_proxy_bindings[*].upstream_url`: a single HTTPS origin with
/// no path, query, fragment or userinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretProxyUpstream {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl SecretProxyUpstream {
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Parses and validates a Secretless Proxy binding `upstream_url`.
///
/// Only a single `https://host[:port]` URL is accepted. The host is
/// lowercased/canonical; an omitted port means `443`. Whitespace, userinfo,
/// paths other than `/`, queries, fragments, non-HTTPS schemes and port `0`
/// are rejected.
pub fn parse_secret_proxy_upstream_url(value: &str) -> Result<SecretProxyUpstream, AppError> {
    if value.trim() != value || value.is_empty() {
        return Err(AppError::validation(
            "upstream_url must be a non-empty https URL without surrounding whitespace",
        ));
    }
    let parsed = Url::parse(value).map_err(|_| {
        AppError::validation(
            "upstream_url must be a valid https URL with a host and no path, query, fragment or userinfo",
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(AppError::validation(
            "upstream_url must use the https scheme",
        ));
    }
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| AppError::validation("upstream_url must include a host"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::validation(
            "upstream_url must not include userinfo",
        ));
    }
    if parsed.port().is_some_and(|port| port == 0) {
        return Err(AppError::validation("upstream_url port must be valid"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::validation(
            "upstream_url must not include a query or fragment",
        ));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(AppError::validation("upstream_url must not include a path"));
    }
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err(AppError::validation("upstream_url port must be valid"));
    }
    Ok(SecretProxyUpstream {
        scheme: "https".to_string(),
        host: host.to_ascii_lowercase(),
        port,
    })
}

/// Checks whether a binding target `(scheme, host, port)` is allowed by a
/// secret's `allowed_hosts` list.
///
/// * Only the `https` scheme is allowed; every other scheme is denied.
/// * Host comparison is exact ASCII case-insensitive; IPv6 brackets are
///   accepted in both the entry and the queried host.
/// * A bare host entry matches only port `443`; a `host:port` entry matches
///   only that exact port. `[ipv6]:port` is supported.
/// * Wildcard entries (any `*`) match nothing, and there is no suffix or
///   substring matching. An empty list denies.
pub fn allowed_hosts_allows(allowed_hosts: &[String], scheme: &str, host: &str, port: u16) -> bool {
    if !scheme.eq_ignore_ascii_case("https") || port == 0 {
        return false;
    }
    let Some(query_host) = normalize_host(host) else {
        return false;
    };
    allowed_hosts.iter().any(|entry| {
        let Some((entry_host, entry_port)) = parse_allowed_host_entry(entry) else {
            return false;
        };
        entry_port == port && entry_host.eq_ignore_ascii_case(&query_host)
    })
}

fn normalize_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed != host || trimmed.contains('*') {
        return None;
    }
    if trimmed.contains(char::is_whitespace) || trimmed.contains('/') {
        return None;
    }
    let unbracketed = if trimmed.starts_with('[') && trimmed.ends_with(']') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if unbracketed.is_empty() {
        return None;
    }
    Some(unbracketed.to_ascii_lowercase())
}

fn parse_allowed_host_entry(entry: &str) -> Option<(String, u16)> {
    if entry.is_empty() || entry.trim() != entry || entry.contains('*') {
        return None;
    }
    if entry.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let host = normalize_host(host)?;
        if suffix.is_empty() {
            return Some((host, 443));
        }
        let port_text = suffix.strip_prefix(':')?;
        let port = parse_allowed_port(port_text)?;
        return Some((host, port));
    }
    let colon_count = entry.bytes().filter(|byte| *byte == b':').count();
    let (host_text, port) = match colon_count {
        0 => (entry, 443),
        1 => {
            let (host, port_text) = entry.rsplit_once(':')?;
            (host, parse_allowed_port(port_text)?)
        }
        _ => (entry, 443),
    };
    let host = normalize_host(host_text)?;
    Some((host, port))
}

fn parse_allowed_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = text.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use serde_json::json;

    use super::{
        InternalEgressAllowlistEntry, MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS,
        PlatformEgressPolicy, allowed_hosts_allows, parse_secret_proxy_upstream_url,
        validate_internal_egress_allowlist,
    };

    fn ip(value: &str) -> Result<IpAddr, std::net::AddrParseError> {
        value.parse::<IpAddr>()
    }

    fn entry(hostname: &str, cidr: &str, port: u16) -> InternalEgressAllowlistEntry {
        InternalEgressAllowlistEntry {
            hostname: hostname.to_string(),
            pinned_ip_cidr: cidr.to_string(),
            port,
        }
    }

    #[test]
    fn parse_upstream_url_accepts_single_https_origin_and_defaults_port()
    -> Result<(), Box<dyn std::error::Error>> {
        let bare = parse_secret_proxy_upstream_url("https://api.example.test")?;
        assert_eq!(bare.scheme(), "https");
        assert_eq!(bare.host(), "api.example.test");
        assert_eq!(bare.port(), 443);

        let explicit_default = parse_secret_proxy_upstream_url("https://API.Example.Test:443")?;
        assert_eq!(explicit_default.host(), "api.example.test");
        assert_eq!(explicit_default.port(), 443);

        let custom = parse_secret_proxy_upstream_url("https://api.example.test:8443")?;
        assert_eq!(custom.port(), 8443);

        let trailing_slash = parse_secret_proxy_upstream_url("https://api.example.test/")?;
        assert_eq!(trailing_slash.port(), 443);
        Ok(())
    }

    #[test]
    fn parse_upstream_url_rejects_invalid_forms_without_echoing_userinfo() {
        let mut userinfo = String::from("https://");
        userinfo.push_str("fixture-login:fixture-secret@api.example.test");
        for bad in [
            "",
            "   ",
            "/v1",
            "https://",
            "://host",
            "file:///etc/passwd",
            "http://api.example.test",
            "https://api.example.test/v1",
            "https://api.example.test?x=1",
            "https://api.example.test#frag",
            userinfo.as_str(),
            "https://api.example.test:0",
            "https://api.example.test:99999",
            " https://api.example.test",
            "https://api.example.test ",
        ] {
            let error = parse_secret_proxy_upstream_url(bad);
            assert!(error.is_err(), "expected rejection for {bad:?}");
            if let Err(error) = error {
                assert_eq!(error.http_status(), 422);
                assert!(!error.message().contains("fixture-login"));
                assert!(!error.message().contains("fixture-secret"));
            }
        }
    }

    #[test]
    fn allowed_hosts_matches_bare_host_only_on_443_and_host_port_exactly() {
        let hosts = vec![
            "api.example.test".to_string(),
            "svc.example.test:8443".to_string(),
        ];
        assert!(allowed_hosts_allows(
            &hosts,
            "https",
            "api.example.test",
            443
        ));
        assert!(allowed_hosts_allows(
            &hosts,
            "HTTPS",
            "API.EXAMPLE.TEST",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "api.example.test",
            8443
        ));
        assert!(allowed_hosts_allows(
            &hosts,
            "https",
            "svc.example.test",
            8443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "svc.example.test",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "http",
            "api.example.test",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "api.example.test.evil",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "evil-api.example.test",
            443
        ));
        assert!(!allowed_hosts_allows(&[], "https", "api.example.test", 443));
    }

    #[test]
    fn allowed_hosts_treats_wildcards_as_match_nothing() {
        let hosts = vec![
            "*.example.test".to_string(),
            "api.example.test:*".to_string(),
            "*".to_string(),
        ];
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "api.example.test",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "anything.example.test",
            443
        ));
    }

    #[test]
    fn allowed_hosts_handles_ip_literals_and_invalid_entries() {
        let hosts = vec![
            "203.0.113.10".to_string(),
            "203.0.113.11:9443".to_string(),
            "[2001:db8::1]:443".to_string(),
            "bad.example.test:notaport".to_string(),
            "bad.example.test:0".to_string(),
            "".to_string(),
            " trailing.example.test".to_string(),
        ];
        assert!(allowed_hosts_allows(&hosts, "https", "203.0.113.10", 443));
        assert!(!allowed_hosts_allows(&hosts, "https", "203.0.113.10", 8443));
        assert!(allowed_hosts_allows(&hosts, "https", "203.0.113.11", 9443));
        assert!(allowed_hosts_allows(&hosts, "https", "2001:db8::1", 443));
        assert!(allowed_hosts_allows(&hosts, "https", "[2001:db8::1]", 443));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            "bad.example.test",
            443
        ));
        assert!(!allowed_hosts_allows(
            &hosts,
            "https",
            " trailing.example.test",
            443
        ));
    }

    #[test]
    fn internal_allowlist_entry_validates_shape_and_canonical_forms()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = entry("api.internal.test", "10.0.0.0/8", 443);
        let validated = valid.validate()?;
        assert_eq!(validated.hostname, "api.internal.test");
        assert_eq!(validated.port, 443);
        assert!(validated.matches("API.INTERNAL.TEST", 443, ip("10.1.2.3")?));
        assert!(!validated.matches("api.internal.test", 8443, ip("10.1.2.3")?));
        assert!(!validated.matches("api.internal.test", 443, ip("192.168.1.1")?));
        assert!(!validated.matches("api.internal.test", 443, ip("::ffff:10.1.2.3")?));

        let ipv6 = entry("svc.internal.test", "fd00:1::/48", 8443).validate()?;
        assert!(ipv6.matches("svc.internal.test", 8443, ip("fd00:1::5")?));

        assert!(
            entry("api.internal.test", "10.0.0.0/8", 65535)
                .validate()
                .is_ok()
        );
        assert!(entry("a", "10.0.0.0/8", 1).validate().is_ok());
        Ok(())
    }

    #[test]
    fn internal_allowlist_entry_rejects_invalid_host_cidr_and_port() {
        let bad_hosts = [
            "",
            "API.internal.test",
            "api.internal.test.",
            ".api.internal.test",
            "api..internal.test",
            "*.internal.test",
            "10.0.0.1",
            "2001:db8::1",
            "bad_label.test",
            "bad host.test",
            "-bad.test",
            "bad-.test",
        ];
        for host in bad_hosts {
            let result = entry(host, "10.0.0.0/8", 443).validate();
            assert!(result.is_err(), "host {host:?} must be rejected");
            if let Err(error) = result {
                assert_eq!(error.http_status(), 422);
                assert_eq!(error.code(), "VALIDATION_FAILED");
            }
        }
        let long_label = "a".repeat(64);
        assert!(entry(&long_label, "10.0.0.0/8", 443).validate().is_err());
        let long_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(long_host.len(), 254);
        assert!(entry(&long_host, "10.0.0.0/8", 443).validate().is_err());

        for cidr in [
            "",
            "10.0.0.1/8",
            "10.0.0.0",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/33",
            "not-a-cidr",
            " 10.0.0.0/8",
            "fc00::/7 trailing",
        ] {
            assert!(
                entry("api.internal.test", cidr, 443).validate().is_err(),
                "cidr {cidr:?} must be rejected"
            );
        }
        assert!(
            entry("api.internal.test", "10.0.0.0/8", 0)
                .validate()
                .is_err()
        );
        assert!(entry("api.internal.test", "::/128", 443).validate().is_ok());
    }

    #[test]
    fn internal_allowlist_serde_rejects_unknown_fields_and_bad_shapes() {
        let parsed: Result<InternalEgressAllowlistEntry, _> = serde_json::from_value(json!({
            "hostname": "api.internal.test",
            "pinned_ip_cidr": "10.0.0.0/8",
            "port": 443
        }));
        assert!(parsed.is_ok());

        let unknown_field: Result<InternalEgressAllowlistEntry, _> =
            serde_json::from_value(json!({
                "hostname": "api.internal.test",
                "pinned_ip_cidr": "10.0.0.0/8",
                "port": 443,
                "extra": true
            }));
        assert!(unknown_field.is_err());

        let string_port: Result<InternalEgressAllowlistEntry, _> = serde_json::from_value(json!({
            "hostname": "api.internal.test",
            "pinned_ip_cidr": "10.0.0.0/8",
            "port": "443"
        }));
        assert!(string_port.is_err());

        let over_port: Result<InternalEgressAllowlistEntry, _> = serde_json::from_value(json!({
            "hostname": "api.internal.test",
            "pinned_ip_cidr": "10.0.0.0/8",
            "port": 65536
        }));
        assert!(over_port.is_err());
    }

    #[test]
    fn internal_allowlist_validation_rejects_exact_duplicates_but_allows_distinct_cidrs()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = vec![
            entry("api.internal.test", "10.0.0.0/8", 443),
            entry("api.internal.test", "10.1.0.0/16", 443),
            entry("api.internal.test", "10.0.0.0/8", 8443),
        ];
        let validated = validate_internal_egress_allowlist(&valid)?;
        assert_eq!(validated.len(), 3);

        let duplicate = vec![
            entry("api.internal.test", "10.0.0.0/8", 443),
            entry("api.internal.test", "10.0.0.0/8", 443),
        ];
        let result = validate_internal_egress_allowlist(&duplicate);
        assert!(result.is_err());
        if let Err(error) = result {
            assert_eq!(error.http_status(), 422);
            assert_eq!(error.code(), "VALIDATION_FAILED");
        }
        Ok(())
    }

    #[test]
    fn platform_policy_default_has_exact_mandatory_denylist() {
        let policy = PlatformEgressPolicy::default();
        let mut expected: Vec<String> = MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS
            .iter()
            .map(|cidr| cidr.to_string())
            .collect();
        expected.sort();
        let mut actual = policy.effective_denylist_cidrs();
        actual.sort();
        assert_eq!(actual, expected);
        assert!(policy.operator_allowlist_cidrs().is_empty());
        assert!(policy.denied(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(policy.denied(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(policy.denied(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn platform_policy_denied_and_operator_allowlist_truth_table()
    -> Result<(), Box<dyn std::error::Error>> {
        let mandatory = PlatformEgressPolicy::parse_config(None, None)?;
        for denied in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:93.184.216.34",
        ] {
            assert!(mandatory.denied(ip(denied)?), "{denied} must be denied");
        }
        for allowed in ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(
                !mandatory.denied(ip(allowed)?),
                "{allowed} must not be denied"
            );
            assert!(mandatory.operator_allows_internal(ip(allowed)?));
        }
        assert!(mandatory.operator_allows_internal(ip("10.0.0.1")?));

        let configured = PlatformEgressPolicy::parse_config(
            Some("93.184.216.34/32, 10.20.0.0/16"),
            Some("10.5.0.0/16,fd00:1::/48"),
        )?;
        assert!(configured.denied(ip("93.184.216.34")?));
        assert!(configured.denied(ip("10.20.1.1")?));
        assert!(configured.denied(ip("127.0.0.1")?));
        assert!(!configured.denied(ip("8.8.8.8")?));
        assert!(configured.operator_allows_internal(ip("10.5.1.1")?));
        assert!(configured.operator_allows_internal(ip("fd00:1::5")?));
        assert!(!configured.operator_allows_internal(ip("10.6.0.1")?));
        assert!(!configured.operator_allows_internal(ip("8.8.8.8")?));
        let denylist = configured.effective_denylist_cidrs();
        assert!(denylist.contains(&"93.184.216.34/32".to_string()));
        assert!(denylist.contains(&"10.20.0.0/16".to_string()));
        assert_eq!(
            configured.operator_allowlist_cidrs(),
            vec!["10.5.0.0/16".to_string(), "fd00:1::/48".to_string()]
        );
        Ok(())
    }

    #[test]
    fn platform_policy_config_parsing_rejects_malformed_and_deduplicates() {
        let empty = PlatformEgressPolicy::parse_config(Some("  "), Some(""));
        assert!(empty.is_ok());
        if let Ok(policy) = empty {
            assert!(policy.operator_allowlist_cidrs().is_empty());
        }

        let duplicated = PlatformEgressPolicy::parse_config(
            Some("93.184.216.34/32,93.184.216.34/32"),
            Some("10.0.0.0/8, 10.0.0.0/8"),
        );
        assert!(duplicated.is_ok());
        if let Ok(policy) = duplicated {
            assert_eq!(
                policy.operator_allowlist_cidrs(),
                vec!["10.0.0.0/8".to_string()]
            );
        }

        for bad in [
            "not-a-cidr",
            "93.184.216.34",
            "93.184.216.34/33",
            "93.184.216.34/32,",
            ",93.184.216.34/32",
            "93.184.216.34/32,,8.8.8.8/32",
            "10.0.0.1/8",
            "93.184.216.34/32 8.8.8.8/32",
        ] {
            assert!(
                PlatformEgressPolicy::parse_config(Some(bad), None).is_err(),
                "denylist {bad:?} must fail"
            );
            assert!(
                PlatformEgressPolicy::parse_config(None, Some(bad)).is_err(),
                "allowlist {bad:?} must fail"
            );
        }
    }

    #[test]
    fn platform_policy_from_cidr_lists_unions_mandatory() -> Result<(), Box<dyn std::error::Error>>
    {
        let policy = PlatformEgressPolicy::from_cidr_lists(
            &["93.184.216.34/32".to_string()],
            &["10.5.0.0/16".to_string()],
        )?;
        assert!(policy.denied(ip("169.254.169.254")?));
        assert!(policy.denied(ip("93.184.216.34")?));
        assert!(policy.operator_allows_internal(ip("10.5.0.1")?));
        assert!(!policy.operator_allows_internal(ip("10.4.0.1")?));

        assert!(PlatformEgressPolicy::from_cidr_lists(&["bad".to_string()], &[]).is_err());
        Ok(())
    }
}
