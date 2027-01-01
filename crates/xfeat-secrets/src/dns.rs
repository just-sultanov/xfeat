use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use xfeat_core::egress::{
    InternalEgressAllowlistEntry, PlatformEgressPolicy, ValidatedInternalEgressEntry,
    validate_internal_egress_allowlist,
};

use crate::EgressError;

/// Resolves a host name to candidate IP addresses.
pub trait IpResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, EgressError>;
}

/// System resolver used by the host-side proxy.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemIpResolver;

impl IpResolver for SystemIpResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, EgressError> {
        let addresses = (host, port)
            .to_socket_addrs()
            .map_err(|error| EgressError::ResolveFailed(error.to_string()))?;
        Ok(deduplicate_ips(addresses.map(|address| address.ip())))
    }
}

fn deduplicate_ips(addresses: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    let mut ips = Vec::new();
    for ip in addresses {
        if seen.insert(ip) {
            ips.push(ip);
        }
    }
    ips
}

/// Destination policy applied to every resolved address of a new connection.
///
/// The default policy is strict `is_global` plus the mandatory platform
/// denylist and no internal allowlist entries. A run's policy adds the
/// organization's validated internal egress allowlist and the effective
/// platform policy snapshot from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationPolicy {
    internal_allowlist: Vec<ValidatedInternalEgressEntry>,
    platform: PlatformEgressPolicy,
}

impl Default for DestinationPolicy {
    fn default() -> Self {
        Self::strict_global()
    }
}

impl DestinationPolicy {
    /// Builds a policy from already-validated internal entries and a platform
    /// policy.
    pub fn new(
        platform: PlatformEgressPolicy,
        internal_allowlist: Vec<ValidatedInternalEgressEntry>,
    ) -> Self {
        Self {
            internal_allowlist,
            platform,
        }
    }

    /// Builds a policy from raw internal allowlist entries, validating their
    /// shape and canonical form first.
    pub fn from_allowlist_entries(
        platform: PlatformEgressPolicy,
        entries: &[InternalEgressAllowlistEntry],
    ) -> Result<Self, EgressError> {
        let validated = validate_internal_egress_allowlist(entries)
            .map_err(|_| EgressError::InvalidUpstream("invalid internal egress allowlist"))?;
        Ok(Self::new(platform, validated))
    }

    /// Strict `is_global` policy with the mandatory denylist and no internal
    /// allowlist entries.
    pub fn strict_global() -> Self {
        Self {
            internal_allowlist: Vec::new(),
            platform: PlatformEgressPolicy::mandatory_only(),
        }
    }

    pub fn platform(&self) -> &PlatformEgressPolicy {
        &self.platform
    }

    pub fn internal_allowlist(&self) -> &[ValidatedInternalEgressEntry] {
        &self.internal_allowlist
    }

    fn internal_allows(&self, host: &str, port: u16, address: IpAddr) -> bool {
        self.internal_allowlist
            .iter()
            .any(|entry| entry.matches(host, port, address))
    }
}

/// Resolves the upstream name and pins the single verified IP address.
///
/// A response containing any non-global address is rejected as a whole, so a
/// mixed DNS answer cannot be used to bypass the check by ordering.
pub fn resolve_and_pin(
    host: &str,
    port: u16,
    resolver: &dyn IpResolver,
) -> Result<IpAddr, EgressError> {
    let policy = DestinationPolicy::strict_global();
    resolve_and_pin_with_policy(host, port, resolver, &policy)
}

/// Resolves `host` with `resolver` and validates every answer against
/// `policy` before pinning the first verified address.
///
/// Resolution happens on every call (no TTL cache), so a later connection
/// re-resolves and cannot reuse a previously pinned answer. Every answer must
/// pass the policy; one rejected answer rejects the whole answer set.
///
/// Error categorization:
/// * a mandatory or operator platform-denied address returns
///   `PlatformDeniedAddress` when it would otherwise be allowed by
///   `is_global` or by a matching organization allowlist entry, and
///   `NonGlobalAddress` otherwise;
/// * an internal address excluded by the operator allowlist returns
///   `PlatformDeniedAddress`;
/// * any other non-global address returns `NonGlobalAddress`.
pub fn resolve_and_pin_with_policy(
    host: &str,
    port: u16,
    resolver: &dyn IpResolver,
    policy: &DestinationPolicy,
) -> Result<IpAddr, EgressError> {
    if host.is_empty() || host.len() > 253 {
        return Err(EgressError::InvalidUpstream("invalid host length"));
    }
    let addresses = deduplicate_ips(resolver.resolve(host, port)?);
    let Some(&first) = addresses.first() else {
        return Err(EgressError::NoGlobalAddress);
    };
    for &address in &addresses {
        evaluate_address(host, port, address, policy)?;
    }
    Ok(first)
}

fn evaluate_address(
    host: &str,
    port: u16,
    address: IpAddr,
    policy: &DestinationPolicy,
) -> Result<(), EgressError> {
    let internal_match = policy.internal_allows(host, port, address);
    let global = is_global_ip(address);
    if policy.platform.denied(address) {
        if global || internal_match {
            return Err(EgressError::PlatformDeniedAddress(address.to_string()));
        }
        return Err(EgressError::NonGlobalAddress(address.to_string()));
    }
    if global {
        return Ok(());
    }
    if !internal_match {
        return Err(EgressError::NonGlobalAddress(address.to_string()));
    }
    if policy.platform.operator_allows_internal(address) {
        Ok(())
    } else {
        Err(EgressError::PlatformDeniedAddress(address.to_string()))
    }
}

/// Strict `is_global` filter for IPv4 and IPv6 addresses.
///
/// Rejects private, loopback, link-local, metadata, CGNAT, multicast,
/// documentation/benchmark/reserved ranges, IPv4-mapped IPv6, NAT64, 6to4
/// and Teredo addresses.
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_global_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_global_ipv6(ipv6),
    }
}

const FORBIDDEN_IPV4_PREFIXES: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),       // unspecified / "this network"
    ([10, 0, 0, 0], 8),      // private
    ([100, 64, 0, 0], 10),   // CGNAT
    ([127, 0, 0, 0], 8),     // loopback
    ([169, 254, 0, 0], 16),  // link-local
    ([172, 16, 0, 0], 12),   // private
    ([192, 0, 0, 0], 24),    // reserved
    ([192, 0, 2, 0], 24),    // documentation
    ([192, 88, 99, 0], 24),  // 6to4 relay anycast
    ([192, 168, 0, 0], 16),  // private
    ([198, 18, 0, 0], 15),   // benchmark
    ([198, 51, 100, 0], 24), // documentation
    ([203, 0, 113, 0], 24),  // documentation
    ([224, 0, 0, 0], 4),     // multicast
    ([240, 0, 0, 0], 4),     // reserved / broadcast
];

const FORBIDDEN_IPV6_PREFIXES: &[([u16; 8], u32)] = &[
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),           // IPv4-mapped IPv6
    ([0x0064, 0xff9b, 0, 0, 0, 0, 0, 0], 96),      // NAT64 well-known
    ([0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0], 48), // NAT64 local-use
    ([0x0100, 0, 0, 0, 0, 0, 0, 0], 64),           // discard-only
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32),           // Teredo
    ([0x2001, 0x0010, 0, 0, 0, 0, 0, 0], 28),      // ORCHID
    ([0x2001, 0x0020, 0, 0, 0, 0, 0, 0], 28),      // ORCHIDv2
    ([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32),      // documentation
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),           // 6to4
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),           // documentation (RFC 9637)
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),            // unique local (0xfe00 mask)
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),           // link-local (0xffc0 mask)
    ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),           // site-local (0xffc0 mask)
];

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    !FORBIDDEN_IPV4_PREFIXES
        .iter()
        .any(|(network, prefix_length)| in_ipv4_prefix(ip, *network, *prefix_length))
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let value = u128::from(ip);
    // Only global unicast (2000::/3) may pass.
    if (value >> 125) != 0b001 {
        return false;
    }
    !FORBIDDEN_IPV6_PREFIXES
        .iter()
        .any(|(network, prefix_length)| in_ipv6_prefix(ip, *network, *prefix_length))
}

fn in_ipv4_prefix(ip: Ipv4Addr, network: [u8; 4], prefix_length: u32) -> bool {
    if prefix_length == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix_length);
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(network)) & mask)
}

fn in_ipv6_prefix(ip: Ipv6Addr, network: [u16; 8], prefix_length: u32) -> bool {
    if prefix_length == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix_length);
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(network)) & mask)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    use super::{IpResolver, deduplicate_ips, is_global_ip, resolve_and_pin};
    use crate::EgressError;

    fn ipv4(value: &str) -> Result<IpAddr, std::net::AddrParseError> {
        value.parse::<Ipv4Addr>().map(IpAddr::V4)
    }

    fn ipv6(value: &str) -> Result<IpAddr, std::net::AddrParseError> {
        value.parse::<Ipv6Addr>().map(IpAddr::V6)
    }

    #[test]
    fn ipv4_filter_rejects_non_global_ranges() -> Result<(), Box<dyn std::error::Error>> {
        for forbidden in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !is_global_ip(ipv4(forbidden)?),
                "{forbidden} must be blocked"
            );
        }
        // 93.184.216.34 is the legacy example.com address; filter input only.
        for allowed in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            assert!(is_global_ip(ipv4(allowed)?), "{allowed} must be global");
        }
        Ok(())
    }

    #[test]
    fn ipv6_filter_rejects_mapped_nat64_6to4_teredo_and_private()
    -> Result<(), Box<dyn std::error::Error>> {
        for forbidden in [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(
                !is_global_ip(ipv6(forbidden)?),
                "{forbidden} must be blocked"
            );
        }
        for allowed in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(is_global_ip(ipv6(allowed)?), "{allowed} must be global");
        }
        Ok(())
    }

    #[test]
    fn ipv4_filter_boundaries_match_prefix_table_exactly() -> Result<(), Box<dyn std::error::Error>>
    {
        let cases = [
            // 0.0.0.0/8
            ("0.255.255.255", false),
            ("1.0.0.0", true),
            // 10.0.0.0/8
            ("9.255.255.255", true),
            ("10.0.0.0", false),
            ("10.255.255.255", false),
            ("11.0.0.0", true),
            // 100.64.0.0/10
            ("100.63.255.255", true),
            ("100.64.0.0", false),
            ("100.127.255.255", false),
            ("100.128.0.0", true),
            // 127.0.0.0/8
            ("126.255.255.255", true),
            ("127.0.0.0", false),
            ("127.255.255.255", false),
            ("128.0.0.0", true),
            // 169.254.0.0/16
            ("169.253.255.255", true),
            ("169.254.0.0", false),
            ("169.254.255.255", false),
            ("169.255.0.0", true),
            // 172.16.0.0/12
            ("172.15.255.255", true),
            ("172.16.0.0", false),
            ("172.31.255.255", false),
            ("172.32.0.0", true),
            // 192.0.0.0/24 and 192.0.2.0/24
            ("192.0.0.0", false),
            ("192.0.0.255", false),
            ("192.0.1.0", true),
            ("192.0.2.0", false),
            ("192.0.2.255", false),
            ("192.0.3.0", true),
            // 192.88.99.0/24
            ("192.88.98.255", true),
            ("192.88.99.0", false),
            ("192.88.99.255", false),
            ("192.88.100.0", true),
            // 192.168.0.0/16
            ("192.167.255.255", true),
            ("192.168.0.0", false),
            ("192.168.255.255", false),
            ("192.169.0.0", true),
            // 198.18.0.0/15
            ("198.17.255.255", true),
            ("198.18.0.0", false),
            ("198.19.255.255", false),
            ("198.20.0.0", true),
            // 198.51.100.0/24
            ("198.51.99.255", true),
            ("198.51.100.0", false),
            ("198.51.100.255", false),
            ("198.51.101.0", true),
            // 203.0.113.0/24
            ("203.0.112.255", true),
            ("203.0.113.0", false),
            ("203.0.113.255", false),
            ("203.0.114.0", true),
            // 224.0.0.0/4 and 240.0.0.0/4
            ("223.255.255.255", true),
            ("224.0.0.0", false),
            ("239.255.255.255", false),
            ("240.0.0.0", false),
            ("255.255.255.255", false),
        ];
        for (address, expected_global) in cases {
            assert_eq!(
                is_global_ip(ipv4(address)?),
                expected_global,
                "{address} global expectation mismatch"
            );
        }
        Ok(())
    }

    #[test]
    fn ipv6_filter_boundaries_match_prefix_table_exactly() -> Result<(), Box<dyn std::error::Error>>
    {
        let cases = [
            // Global unicast gate (2000::/3)
            ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2000::1", true),
            ("3ffe::1", true),
            ("4000::1", false),
            // 3fff::/20
            ("3ffe::", true),
            ("3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("3fff:1000::", true),
            // 2001::/32 Teredo
            ("2001:0000:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:0001::1", true),
            // 2001:10::/28 ORCHID and 2001:20::/28 ORCHIDv2
            ("2001:000f::", true),
            ("2001:0010::", false),
            ("2001:001f:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:0020::", false),
            ("2001:002f:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:0030::", true),
            // 2001:db8::/32 documentation
            ("2001:0db8::", false),
            ("2001:0db8:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:0db9::", true),
            // 2002::/16 6to4
            ("2002:a9fe:a9fe::1", false),
            ("2003::1", true),
            // Mapped, NAT64, discard-only
            ("::ffff:8.8.8.8", false),
            ("64:ff9b::a9fe:a9fe", false),
            ("64:ff9b:1::1", false),
            ("100::1", false),
            // ULA, link-local, site-local
            ("fc00::1", false),
            ("fd00:ec2::254", false),
            ("fe80::1", false),
            ("fec0::1", false),
        ];
        for (address, expected_global) in cases {
            assert_eq!(
                is_global_ip(ipv6(address)?),
                expected_global,
                "{address} global expectation mismatch"
            );
        }
        Ok(())
    }

    struct ScriptedResolver {
        answers: Mutex<Vec<Vec<IpAddr>>>,
    }

    impl IpResolver for ScriptedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
            let mut answers = self
                .answers
                .lock()
                .map_err(|_| EgressError::ResolveFailed("poisoned resolver".to_string()))?;
            if answers.is_empty() {
                return Err(EgressError::NoGlobalAddress);
            }
            Ok(answers.remove(0))
        }
    }

    #[test]
    fn resolver_blocks_rebinding_and_mapped_ipv6() -> Result<(), Box<dyn std::error::Error>> {
        let resolver = ScriptedResolver {
            answers: Mutex::new(vec![
                vec![ipv4("93.184.216.34")?],
                vec![ipv4("169.254.169.254")?],
                vec![ipv6("::ffff:127.0.0.1")?],
            ]),
        };
        let pinned = resolve_and_pin("api.example.test", 443, &resolver)?;
        assert_eq!(pinned, ipv4("93.184.216.34")?);
        let rebound = resolve_and_pin("api.example.test", 443, &resolver);
        assert!(matches!(rebound, Err(EgressError::NonGlobalAddress(_))));
        let mapped = resolve_and_pin("api.example.test", 443, &resolver);
        assert!(matches!(mapped, Err(EgressError::NonGlobalAddress(_))));
        Ok(())
    }

    #[test]
    fn resolve_and_pin_rejects_empty_and_mixed_answers() -> Result<(), Box<dyn std::error::Error>> {
        let resolver = ScriptedResolver {
            answers: Mutex::new(vec![
                vec![],
                vec![ipv4("93.184.216.34")?, ipv4("169.254.169.254")?],
                vec![ipv4("169.254.169.254")?, ipv4("93.184.216.34")?],
                vec![ipv4("93.184.216.34")?, ipv6("2606:4700:4700::1111")?],
            ]),
        };
        assert!(matches!(
            resolve_and_pin("api.example.test", 443, &resolver),
            Err(EgressError::NoGlobalAddress)
        ));
        for _ in 0..2 {
            assert!(matches!(
                resolve_and_pin("api.example.test", 443, &resolver),
                Err(EgressError::NonGlobalAddress(_))
            ));
        }
        assert_eq!(
            resolve_and_pin("api.example.test", 443, &resolver)?,
            ipv4("93.184.216.34")?
        );
        Ok(())
    }

    #[test]
    fn deduplicate_ips_preserves_first_seen_order() -> Result<(), Box<dyn std::error::Error>> {
        let first = ipv4("93.184.216.34")?;
        let second = ipv6("2606:4700:4700::1111")?;
        let third = ipv4("8.8.8.8")?;
        let deduplicated = deduplicate_ips([second, first, second, third, first]);
        assert_eq!(deduplicated, vec![second, first, third]);
        assert!(deduplicate_ips([]).is_empty());
        Ok(())
    }
}
