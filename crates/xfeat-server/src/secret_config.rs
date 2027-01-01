//! Environment configuration for the `PgEnvelopeSecretBackend` keyring.
//!
//! The deployment supplies `XFEAT_SECRET_KEK_ACTIVE_VERSION` and one or more
//! `XFEAT_SECRET_KEK_V<version>` variables, each containing a base64-encoded
//! 32-byte KEK. There is no default or hardcoded key: a missing configuration
//! leaves the secret backend unconfigured (REST `503`, gRPC `UNAVAILABLE`),
//! while a partial or malformed configuration is an explicit startup error.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use xfeat_secrets::{AES_256_KEY_BYTES, PgEnvelopeSecretBackend, SecretBackend};
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_KEK_ACTIVE_VERSION_ENV: &str = "XFEAT_SECRET_KEK_ACTIVE_VERSION";
pub const SECRET_KEK_VERSION_PREFIX: &str = "XFEAT_SECRET_KEK_V";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKekConfigError {
    message: String,
}

impl SecretKekConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SecretKekConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for SecretKekConfigError {}

fn parse_version(text: &str, source: &str) -> Result<u32, SecretKekConfigError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || text.starts_with('0') {
        return Err(SecretKekConfigError::new(format!(
            "{source} has an invalid key version '{text}'"
        )));
    }
    let version = text.parse::<u32>().map_err(|_| {
        SecretKekConfigError::new(format!("{source} has an invalid key version '{text}'"))
    })?;
    if version == 0 || i32::try_from(version).is_err() {
        return Err(SecretKekConfigError::new(format!(
            "{source} key version must be a positive 32-bit integer"
        )));
    }
    Ok(version)
}

fn decode_kek(
    env_name: &str,
    value: &str,
) -> Result<[u8; AES_256_KEY_BYTES], SecretKekConfigError> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|_| SecretKekConfigError::new(format!("{env_name} is not valid base64")))?,
    );
    if decoded.len() != AES_256_KEY_BYTES {
        return Err(SecretKekConfigError::new(format!(
            "{env_name} must decode to exactly {AES_256_KEY_BYTES} bytes"
        )));
    }
    let mut key = [0_u8; AES_256_KEY_BYTES];
    key.copy_from_slice(decoded.as_slice());
    Ok(key)
}

struct KeyringBuilder {
    keys: BTreeMap<u32, [u8; AES_256_KEY_BYTES]>,
}

impl KeyringBuilder {
    fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn contains_version(&self, version: u32) -> bool {
        self.keys.contains_key(&version)
    }

    fn insert(
        &mut self,
        version: u32,
        mut key: [u8; AES_256_KEY_BYTES],
    ) -> Result<(), SecretKekConfigError> {
        if self.keys.contains_key(&version) {
            key.zeroize();
            return Err(SecretKekConfigError::new(format!(
                "duplicate secret KEK configuration for version {version}"
            )));
        }
        self.keys.insert(version, key);
        Ok(())
    }

    fn take(mut self) -> BTreeMap<u32, [u8; AES_256_KEY_BYTES]> {
        std::mem::take(&mut self.keys)
    }
}

impl Drop for KeyringBuilder {
    fn drop(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
        self.keys.clear();
    }
}

fn parse_secret_kek_entries<I>(
    entries: I,
) -> Result<Option<Arc<dyn SecretBackend>>, SecretKekConfigError>
where
    I: IntoIterator<Item = (String, Zeroizing<String>)>,
{
    let mut builder = KeyringBuilder::new();
    let mut active_version: Option<u32> = None;
    let mut active_count = 0_usize;
    let mut saw_secret_kek_variable = false;
    for (name, value) in entries {
        if name == SECRET_KEK_ACTIVE_VERSION_ENV {
            saw_secret_kek_variable = true;
            active_count += 1;
            if active_count > 1 {
                return Err(SecretKekConfigError::new(format!(
                    "{SECRET_KEK_ACTIVE_VERSION_ENV} is configured more than once"
                )));
            }
            active_version = Some(parse_version(value.as_str(), &name)?);
            continue;
        }
        if let Some(suffix) = name.strip_prefix(SECRET_KEK_VERSION_PREFIX) {
            saw_secret_kek_variable = true;
            let version = parse_version(suffix, &name)?;
            let key = decode_kek(&name, value.as_str())?;
            builder.insert(version, key)?;
            continue;
        }
        if name.starts_with("XFEAT_SECRET_KEK_") {
            return Err(SecretKekConfigError::new(format!(
                "unknown secret KEK environment variable {name}"
            )));
        }
    }
    if !saw_secret_kek_variable {
        return Ok(None);
    }
    if active_count == 0 {
        return Err(SecretKekConfigError::new(format!(
            "{SECRET_KEK_ACTIVE_VERSION_ENV} is required when secret KEKs are configured"
        )));
    }
    let Some(active_version) = active_version else {
        return Err(SecretKekConfigError::new(format!(
            "{SECRET_KEK_ACTIVE_VERSION_ENV} is required when secret KEKs are configured"
        )));
    };
    if builder.is_empty() {
        return Err(SecretKekConfigError::new(format!(
            "no {SECRET_KEK_VERSION_PREFIX}<version> secret KEK is configured"
        )));
    }
    if !builder.contains_version(active_version) {
        return Err(SecretKekConfigError::new(format!(
            "active secret KEK version {active_version} is not configured"
        )));
    }
    let keys = builder.take();
    let backend = PgEnvelopeSecretBackend::new(keys, active_version)
        .map_err(|error| SecretKekConfigError::new(format!("invalid secret KEK ring: {error}")))?;
    Ok(Some(Arc::new(backend)))
}

/// Parses an explicit environment snapshot.
///
/// Returns `Ok(None)` only when no secret KEK variable is configured. Any
/// partial or malformed configuration fails with an explicit error that never
/// includes key material. Values are copied into `Zeroizing` buffers during
/// parsing so decoded and partially built key material is zeroized on every
/// error path.
pub fn parse_secret_kek_environment(
    entries: &[(String, String)],
) -> Result<Option<Arc<dyn SecretBackend>>, SecretKekConfigError> {
    let owned = entries
        .iter()
        .map(|(name, value)| (name.clone(), Zeroizing::new(value.clone())));
    parse_secret_kek_entries(owned)
}

fn is_secret_kek_environment_name(name: &str) -> bool {
    name == SECRET_KEK_ACTIVE_VERSION_ENV
        || name.starts_with(SECRET_KEK_VERSION_PREFIX)
        || name.starts_with("XFEAT_SECRET_KEK_")
}

/// Loads the secret backend from the process environment.
///
/// Only names in the secret KEK namespace are retained and converted to
/// zeroizing buffers; unrelated process environment variables are never
/// collected into parser state.
pub fn secret_backend_from_env() -> Result<Option<Arc<dyn SecretBackend>>, SecretKekConfigError> {
    let mut selected: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (key, value) in std::env::vars_os() {
        let Some(name) = key.to_str() else {
            continue;
        };
        if !is_secret_kek_environment_name(name) {
            continue;
        }
        let text = value
            .into_string()
            .map_err(|_| SecretKekConfigError::new(format!("{name} is not valid Unicode")))?;
        selected.push((name.to_string(), Zeroizing::new(text)));
    }
    parse_secret_kek_entries(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_entries(active: Option<&str>, keys: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut entries = Vec::new();
        if let Some(active) = active {
            entries.push((
                SECRET_KEK_ACTIVE_VERSION_ENV.to_string(),
                active.to_string(),
            ));
        }
        for (name, value) in keys {
            entries.push(((*name).to_string(), (*value).to_string()));
        }
        entries
    }

    fn encoded_key(fill: u8) -> String {
        STANDARD.encode([fill; AES_256_KEY_BYTES])
    }

    #[test]
    fn parses_valid_multi_version_keyring_without_defaults() {
        let key_v1 = encoded_key(0x11);
        let key_v2 = encoded_key(0x22);
        let entries = key_entries(
            Some("2"),
            &[
                ("XFEAT_SECRET_KEK_V1", key_v1.as_str()),
                ("XFEAT_SECRET_KEK_V2", key_v2.as_str()),
            ],
        );
        let parsed = match parse_secret_kek_environment(&entries) {
            Ok(value) => value,
            Err(error) => panic!("valid keyring must parse: {error}"),
        };
        let Some(backend) = parsed else {
            panic!("configured keyring must return Some");
        };
        assert_eq!(backend.active_key_version(), 2);
        assert!(format!("{backend:?}").contains("key_versions"));
        assert!(!format!("{backend:?}").contains(&key_v1));
        assert!(!format!("{backend:?}").contains(&key_v2));
    }

    #[test]
    fn unconfigured_environment_returns_none() {
        let entries = vec![("PATH".to_string(), "/usr/bin".to_string())];
        let parsed = match parse_secret_kek_environment(&entries) {
            Ok(value) => value,
            Err(error) => panic!("unrelated env must be ignored: {error}"),
        };
        assert!(parsed.is_none());
    }

    #[test]
    fn missing_active_version_or_key_fails_explicitly() {
        let key = encoded_key(0x11);
        let missing_active = key_entries(None, &[("XFEAT_SECRET_KEK_V1", key.as_str())]);
        assert!(matches!(
            parse_secret_kek_environment(&missing_active),
            Err(SecretKekConfigError { .. })
        ));
        let missing_key = key_entries(Some("1"), &[]);
        assert!(matches!(
            parse_secret_kek_environment(&missing_key),
            Err(SecretKekConfigError { .. })
        ));
        let active_not_present = key_entries(Some("2"), &[("XFEAT_SECRET_KEK_V1", key.as_str())]);
        assert!(matches!(
            parse_secret_kek_environment(&active_not_present),
            Err(SecretKekConfigError { .. })
        ));
    }

    #[test]
    fn invalid_base64_length_and_versions_are_rejected_without_key_material() {
        let short = STANDARD.encode([0x33_u8; 31]);
        let invalid_base64 = key_entries(Some("1"), &[("XFEAT_SECRET_KEK_V1", "***not-base64***")]);
        let error = match parse_secret_kek_environment(&invalid_base64) {
            Err(error) => error,
            Ok(_) => panic!("invalid base64 must fail"),
        };
        assert!(!error.to_string().contains("***not-base64***"));
        assert!(matches!(
            parse_secret_kek_environment(&key_entries(
                Some("1"),
                &[("XFEAT_SECRET_KEK_V1", short.as_str())]
            )),
            Err(SecretKekConfigError { .. })
        ));
        let valid = encoded_key(0x44);
        for (active, version_name) in [
            ("zero", "XFEAT_SECRET_KEK_V1"),
            ("0", "XFEAT_SECRET_KEK_V1"),
            ("1", "XFEAT_SECRET_KEK_Vabc"),
            ("1", "XFEAT_SECRET_KEK_V"),
            ("1", "XFEAT_SECRET_KEK_V01"),
            ("999999999999", "XFEAT_SECRET_KEK_V1"),
        ] {
            let entries = key_entries(Some(active), &[(version_name, valid.as_str())]);
            assert!(
                parse_secret_kek_environment(&entries).is_err(),
                "invalid configuration must fail: active={active}, version={version_name}"
            );
        }
        let duplicate_active = vec![
            (SECRET_KEK_ACTIVE_VERSION_ENV.to_string(), "1".to_string()),
            (SECRET_KEK_ACTIVE_VERSION_ENV.to_string(), "1".to_string()),
            ("XFEAT_SECRET_KEK_V1".to_string(), valid.clone()),
        ];
        assert!(parse_secret_kek_environment(&duplicate_active).is_err());
        let duplicate_version = vec![
            (SECRET_KEK_ACTIVE_VERSION_ENV.to_string(), "1".to_string()),
            ("XFEAT_SECRET_KEK_V1".to_string(), valid.clone()),
            ("XFEAT_SECRET_KEK_V1".to_string(), valid.clone()),
        ];
        assert!(parse_secret_kek_environment(&duplicate_version).is_err());
        let unknown = key_entries(Some("1"), &[("XFEAT_SECRET_KEK_OTHER", valid.as_str())]);
        assert!(parse_secret_kek_environment(&unknown).is_err());
    }

    #[test]
    fn partial_decode_failure_and_unknown_names_fail_closed() {
        let valid = encoded_key(0x55);
        let partial = key_entries(
            Some("1"),
            &[
                ("XFEAT_SECRET_KEK_V1", valid.as_str()),
                ("XFEAT_SECRET_KEK_V2", "***not-base64***"),
            ],
        );
        let error = match parse_secret_kek_environment(&partial) {
            Err(error) => error,
            Ok(_) => panic!("partially decoded keyring must fail"),
        };
        assert!(!error.to_string().contains(&valid));
        assert!(!error.to_string().contains("***not-base64***"));
        let unknown = vec![
            (SECRET_KEK_ACTIVE_VERSION_ENV.to_string(), "1".to_string()),
            ("XFEAT_SECRET_KEK_OTHER".to_string(), valid),
        ];
        assert!(parse_secret_kek_environment(&unknown).is_err());
        assert!(parse_secret_kek_environment(&[]).is_ok());
    }
}
