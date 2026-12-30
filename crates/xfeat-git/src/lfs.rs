//! Git LFS `href` SSRF filter and credential-stripping policy (`XF-7` spike).
//!
//! The prototype validates every LFS action/download `href` with the strict
//! `is_global` IP filter and IP pinning from `xfeat-secrets`, rejects redirects
//! instead of following them, and sends Git credentials only to the configured
//! origin host (never to third-party LFS object hosts).

use std::net::SocketAddr;

use xfeat_secrets::{IpResolver, resolve_and_pin};

use crate::GitError;

const DEFAULT_HTTPS_PORT: u16 = 443;

/// Host-side policy for the LFS HTTP client prototype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsPolicy {
    /// Git server origin allowed to receive Git credentials.
    pub git_origin_host: String,
    pub git_origin_port: u16,
}

impl LfsPolicy {
    pub fn new(git_origin_host: impl Into<String>, git_origin_port: u16) -> Result<Self, GitError> {
        let host = git_origin_host.into().to_ascii_lowercase();
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
        {
            return Err(GitError::InvalidLfsHref(
                "invalid Git origin host".to_string(),
            ));
        }
        if git_origin_port == 0 {
            return Err(GitError::InvalidLfsHref(
                "invalid Git origin port".to_string(),
            ));
        }
        Ok(Self {
            git_origin_host: host,
            git_origin_port,
        })
    }
}

/// Validated and pinned LFS HTTPS target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedLfsHref {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub pinned_address: SocketAddr,
}

/// Parses and authorizes one LFS `href`.
pub fn authorize_lfs_href(
    href: &str,
    resolver: &dyn IpResolver,
) -> Result<AuthorizedLfsHref, GitError> {
    let ParsedHref {
        host,
        port,
        path_and_query,
    } = parse_https_href(href)?;
    let pinned_ip = resolve_and_pin(&host, port, resolver)
        .map_err(|error| GitError::LfsSsrfBlocked(error.to_string()))?;
    Ok(AuthorizedLfsHref {
        host,
        port,
        path_and_query,
        pinned_address: SocketAddr::new(pinned_ip, port),
    })
}

struct ParsedHref {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_https_href(href: &str) -> Result<ParsedHref, GitError> {
    let rest = href
        .strip_prefix("https://")
        .ok_or_else(|| GitError::InvalidLfsHref("only https hrefs are allowed".to_string()))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || path_and_query
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(GitError::InvalidLfsHref(
            "credentials, whitespace and absolute-path escapes are rejected".to_string(),
        ));
    }
    let (host, port) = parse_authority(authority)?;
    if host.is_empty() || port == 0 {
        return Err(GitError::InvalidLfsHref("invalid host or port".to_string()));
    }
    let path_and_query = normalize_https_path(path_and_query)?;
    Ok(ParsedHref {
        host,
        port,
        path_and_query,
    })
}

fn parse_port(port_text: &str) -> Result<u16, GitError> {
    port_text
        .parse::<u16>()
        .map_err(|_| GitError::InvalidLfsHref("invalid port".to_string()))
}

fn parse_authority(authority: &str) -> Result<(String, u16), GitError> {
    if let Some(inner) = authority.strip_prefix('[') {
        let close = inner
            .find(']')
            .ok_or_else(|| GitError::InvalidLfsHref("unterminated IPv6 literal".to_string()))?;
        let host = &inner[..close];
        let remainder = &inner[close + 1..];
        let port = if remainder.is_empty() {
            DEFAULT_HTTPS_PORT
        } else if let Some(value) = remainder.strip_prefix(':') {
            parse_port(value)?
        } else {
            return Err(GitError::InvalidLfsHref(
                "invalid IPv6 authority".to_string(),
            ));
        };
        Ok((host.to_ascii_lowercase(), port))
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        let port = parse_port(port_text)?;
        if host.is_empty() || host.contains(':') {
            return Err(GitError::InvalidLfsHref("invalid host".to_string()));
        }
        Ok((host.to_ascii_lowercase(), port))
    } else {
        Ok((authority.to_ascii_lowercase(), DEFAULT_HTTPS_PORT))
    }
}

fn normalize_https_path(path_and_query: &str) -> Result<String, GitError> {
    if path_and_query.is_empty() {
        Ok("/".to_string())
    } else if path_and_query.starts_with('/') {
        Ok(path_and_query.to_string())
    } else {
        Err(GitError::InvalidLfsHref("invalid path".to_string()))
    }
}

/// Builds request headers, keeping Git `Authorization` only on the configured origin.
pub fn lfs_request_headers(
    policy: &LfsPolicy,
    target: &AuthorizedLfsHref,
    git_authorization: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Host".to_string(), host_header(&target.host, target.port)),
        (
            "Accept".to_string(),
            "application/vnd.git-lfs+json".to_string(),
        ),
    ];
    let same_origin =
        target.host == policy.git_origin_host && target.port == policy.git_origin_port;
    if same_origin && let Some(value) = git_authorization {
        headers.push(("Authorization".to_string(), value.to_string()));
    }
    headers
}

fn host_header(host: &str, port: u16) -> String {
    if host.contains(':') {
        if port == DEFAULT_HTTPS_PORT {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == DEFAULT_HTTPS_PORT {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Rejects every `3xx` response; the LFS client never follows redirects.
pub fn check_lfs_response_status(status: u16) -> Result<(), GitError> {
    if (300..400).contains(&status) {
        return Err(GitError::LfsRedirectBlocked(status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use xfeat_secrets::EgressError;

    use super::{LfsPolicy, authorize_lfs_href, check_lfs_response_status, lfs_request_headers};
    use crate::GitError;
    use xfeat_secrets::IpResolver;

    struct ScriptedResolver {
        answers: Vec<Vec<IpAddr>>,
    }

    impl IpResolver for ScriptedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressError> {
            if self.answers.is_empty() {
                return Err(EgressError::NoGlobalAddress);
            }
            Ok(self.answers[0].clone())
        }
    }

    fn resolver(answers: &[&str]) -> Result<ScriptedResolver, Box<dyn std::error::Error>> {
        let mut vectors = Vec::new();
        for answer in answers {
            vectors.push(vec![answer.parse::<IpAddr>()?]);
        }
        Ok(ScriptedResolver { answers: vectors })
    }

    #[test]
    fn valid_global_href_pins_ip_and_strips_third_party_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let resolver = resolver(&["93.184.216.34"])?;
        let url = authorize_lfs_href("https://cdn.example/objects/abc?sig=1", &resolver)?;
        assert_eq!(url.host, "cdn.example");
        assert_eq!(url.pinned_address.to_string(), "93.184.216.34:443");
        let policy = LfsPolicy::new("git.internal.example", 443)?;
        let headers = lfs_request_headers(&policy, &url, Some("Basic ZmFrZS1naXQtdG9rZW4="));
        assert!(!headers.iter().any(|(name, _)| name == "Authorization"));
        Ok(())
    }

    #[test]
    fn same_origin_href_can_receive_git_authorization() -> Result<(), Box<dyn std::error::Error>> {
        let resolver = resolver(&["93.184.216.34"])?;
        let url = authorize_lfs_href("https://git.example/objects/abc", &resolver)?;
        let policy = LfsPolicy::new("git.example", 443)?;
        let headers = lfs_request_headers(&policy, &url, Some("Basic ZmFrZS1naXQtdG9rZW4="));
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "Authorization"
                    && value.contains("ZmFrZS1naXQtdG9rZW4="))
        );
        Ok(())
    }

    #[test]
    fn metadata_loopback_and_mapped_ipv6_lfs_hrefs_are_blocked()
    -> Result<(), Box<dyn std::error::Error>> {
        for address in [
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.5",
            "::ffff:127.0.0.1",
            "fc00::1",
        ] {
            let resolver = resolver(&[address])?;
            let result = authorize_lfs_href("https://lfs.attacker.example/object", &resolver);
            assert!(
                matches!(result, Err(GitError::LfsSsrfBlocked(_))),
                "expected SSRF block for {address}, got {result:?}"
            );
        }
        let resolver = resolver(&["93.184.216.34"])?;
        for bad in [
            "http://cdn.example/object",
            "https://user:pass@cdn.example/object",
            "https://cdn.example:0/object",
            "https://cdn.example/object with space",
        ] {
            assert!(matches!(
                authorize_lfs_href(bad, &resolver),
                Err(GitError::InvalidLfsHref(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn redirects_are_blocked_for_lfs() -> Result<(), GitError> {
        for status in [301, 302, 303, 307, 308] {
            assert_eq!(
                check_lfs_response_status(status),
                Err(GitError::LfsRedirectBlocked(status))
            );
        }
        check_lfs_response_status(200)?;
        check_lfs_response_status(404)?;
        Ok(())
    }
}
