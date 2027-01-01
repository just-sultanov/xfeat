//! Server deployment configuration for the platform egress denylist and
//! operator allowlist.
//!
//! The mandatory built-in denylist always applies. Operator configuration is
//! supplied through `XFEAT_PLATFORM_EGRESS_DENYLIST_CIDRS` (comma-separated
//! additional CIDRs) and `XFEAT_PLATFORM_EGRESS_ALLOWLIST_CIDRS` (comma-
//! separated CIDRs; unset or empty means no operator allowlist restriction).
//! Parsing is strict and fail-closed: malformed CIDRs, empty comma segments and
//! unknown variables in the `XFEAT_PLATFORM_EGRESS_` namespace are rejected.

use std::error::Error;
use std::fmt;

use xfeat_core::egress::PlatformEgressPolicy;

/// Operator platform egress denylist environment variable.
pub const PLATFORM_EGRESS_DENYLIST_ENV: &str = "XFEAT_PLATFORM_EGRESS_DENYLIST_CIDRS";
/// Operator internal egress allowlist environment variable.
pub const PLATFORM_EGRESS_ALLOWLIST_ENV: &str = "XFEAT_PLATFORM_EGRESS_ALLOWLIST_CIDRS";
const PLATFORM_EGRESS_NAMESPACE_PREFIX: &str = "XFEAT_PLATFORM_EGRESS_";

/// Strict platform egress configuration error (contains no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressConfigError {
    message: String,
}

impl EgressConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for EgressConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for EgressConfigError {}

/// Parses explicit configuration values.
pub fn parse_platform_egress_config(
    denylist: Option<&str>,
    allowlist: Option<&str>,
) -> Result<PlatformEgressPolicy, EgressConfigError> {
    PlatformEgressPolicy::parse_config(denylist, allowlist)
        .map_err(|error| EgressConfigError::new(error.message()))
}

/// Parses an environment snapshot restricted to the platform-egress namespace.
///
/// Unrelated variables are ignored. Unknown variables inside
/// `XFEAT_PLATFORM_EGRESS_`, duplicate definitions and malformed values fail
/// closed.
pub fn parse_platform_egress_environment(
    entries: &[(String, String)],
) -> Result<PlatformEgressPolicy, EgressConfigError> {
    let mut denylist: Option<&str> = None;
    let mut allowlist: Option<&str> = None;
    for (name, value) in entries {
        if !name.starts_with(PLATFORM_EGRESS_NAMESPACE_PREFIX) {
            continue;
        }
        match name.as_str() {
            PLATFORM_EGRESS_DENYLIST_ENV => {
                if denylist.replace(value.as_str()).is_some() {
                    return Err(EgressConfigError::new(format!(
                        "{PLATFORM_EGRESS_DENYLIST_ENV} is configured more than once"
                    )));
                }
            }
            PLATFORM_EGRESS_ALLOWLIST_ENV => {
                if allowlist.replace(value.as_str()).is_some() {
                    return Err(EgressConfigError::new(format!(
                        "{PLATFORM_EGRESS_ALLOWLIST_ENV} is configured more than once"
                    )));
                }
            }
            other => {
                return Err(EgressConfigError::new(format!(
                    "unknown platform egress environment variable {other}"
                )));
            }
        }
    }
    parse_platform_egress_config(denylist, allowlist)
}

/// Loads the platform egress policy from the process environment.
pub fn platform_egress_policy_from_env() -> Result<PlatformEgressPolicy, EgressConfigError> {
    let mut entries = Vec::new();
    for (key, value) in std::env::vars_os() {
        let Some(name) = key.to_str() else {
            continue;
        };
        if !name.starts_with(PLATFORM_EGRESS_NAMESPACE_PREFIX) {
            continue;
        }
        let text = value
            .into_string()
            .map_err(|_| EgressConfigError::new(format!("{name} is not valid Unicode")))?;
        entries.push((name.to_string(), text));
    }
    parse_platform_egress_environment(&entries)
}

#[cfg(test)]
mod tests {
    use super::{
        PLATFORM_EGRESS_ALLOWLIST_ENV, PLATFORM_EGRESS_DENYLIST_ENV, parse_platform_egress_config,
        parse_platform_egress_environment,
    };

    fn entries(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn unset_configuration_returns_mandatory_only() {
        let policy = match parse_platform_egress_environment(&entries(&[("PATH", "/usr/bin")])) {
            Ok(policy) => policy,
            Err(error) => panic!("unrelated env must be ignored: {error}"),
        };
        let mut expected: Vec<String> = xfeat_core::MANDATORY_PLATFORM_EGRESS_DENYLIST_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_string())
            .collect();
        expected.sort();
        let mut actual = policy.effective_denylist_cidrs();
        actual.sort();
        assert_eq!(actual, expected);
        assert!(policy.operator_allowlist_cidrs().is_empty());
        assert!(parse_platform_egress_config(None, None).is_ok());
        assert!(parse_platform_egress_config(Some("  "), Some("")).is_ok());
    }

    #[test]
    fn valid_operator_denylist_and_allowlist_parse_deterministically() {
        let entries = entries(&[
            (
                PLATFORM_EGRESS_DENYLIST_ENV,
                "93.184.216.34/32, 10.60.0.0/16",
            ),
            (PLATFORM_EGRESS_ALLOWLIST_ENV, "10.5.0.0/16, fd00:1::/48"),
        ]);
        let policy = match parse_platform_egress_environment(&entries) {
            Ok(policy) => policy,
            Err(error) => panic!("valid platform egress env must parse: {error}"),
        };
        let denylist = policy.effective_denylist_cidrs();
        assert!(denylist.contains(&"93.184.216.34/32".to_string()));
        assert!(denylist.contains(&"10.60.0.0/16".to_string()));
        assert!(denylist.contains(&"169.254.0.0/16".to_string()));
        assert_eq!(
            policy.operator_allowlist_cidrs(),
            vec!["10.5.0.0/16".to_string(), "fd00:1::/48".to_string()]
        );
    }

    #[test]
    fn malformed_duplicate_and_unknown_platform_env_fail_closed() {
        for bad in [
            "not-a-cidr",
            "93.184.216.34",
            "93.184.216.34/32,",
            ",93.184.216.34/32",
            "93.184.216.34/32,,8.8.8.8/32",
            "10.0.0.1/8",
        ] {
            assert!(parse_platform_egress_config(Some(bad), None).is_err());
            assert!(parse_platform_egress_config(None, Some(bad)).is_err());
            assert!(
                parse_platform_egress_environment(&entries(&[(PLATFORM_EGRESS_DENYLIST_ENV, bad)]))
                    .is_err()
            );
        }
        assert!(
            parse_platform_egress_environment(&entries(&[
                (PLATFORM_EGRESS_DENYLIST_ENV, "93.184.216.34/32"),
                (PLATFORM_EGRESS_DENYLIST_ENV, "93.184.216.35/32"),
            ]))
            .is_err()
        );
        assert!(
            parse_platform_egress_environment(&entries(&[(
                "XFEAT_PLATFORM_EGRESS_UNKNOWN",
                "10.0.0.0/8"
            )]))
            .is_err()
        );
    }
}
