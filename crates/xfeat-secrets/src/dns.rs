use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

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

/// Resolves the upstream name and pins the single verified IP address.
///
/// A response containing any non-global address is rejected as a whole, so a
/// mixed DNS answer cannot be used to bypass the check by ordering.
pub fn resolve_and_pin(
    host: &str,
    port: u16,
    resolver: &dyn IpResolver,
) -> Result<IpAddr, EgressError> {
    if host.is_empty() || host.len() > 253 {
        return Err(EgressError::InvalidUpstream("invalid host length"));
    }
    let addresses = resolver.resolve(host, port)?;
    let Some(&first) = addresses.first() else {
        return Err(EgressError::NoGlobalAddress);
    };
    if let Some(address) = addresses.iter().find(|address| !is_global_ip(**address)) {
        return Err(EgressError::NonGlobalAddress(address.to_string()));
    }
    Ok(first)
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

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    let octets = ip.octets();
    !(octets[0] == 0
        || octets[0] >= 240
        || in_ipv4_prefix(ip, [100, 64, 0, 0], 10)
        || in_ipv4_prefix(ip, [192, 0, 0, 0], 24)
        || in_ipv4_prefix(ip, [192, 0, 2, 0], 24)
        || in_ipv4_prefix(ip, [192, 88, 99, 0], 24)
        || in_ipv4_prefix(ip, [198, 18, 0, 0], 15)
        || in_ipv4_prefix(ip, [198, 51, 100, 0], 24)
        || in_ipv4_prefix(ip, [203, 0, 113, 0], 24))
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
    let forbidden_prefixes: &[([u16; 8], u32)] = &[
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
    ];
    for (prefix, length) in forbidden_prefixes {
        if in_ipv6_prefix(ip, *prefix, *length) {
            return false;
        }
    }
    let first = ip.segments()[0];
    !((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 || (first & 0xffc0) == 0xfec0)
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
