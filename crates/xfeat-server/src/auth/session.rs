//! BFF cookie sessions, CSRF checks and database session helpers.

use std::sync::PoisonError;
use std::time::Duration;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use xfeat_core::UserId;

use super::config::SessionConfig;
use super::crypto::{
    REFRESH_TOKEN_KEY_VERSION, constant_time_equals_hex, random_token, sha256_hex,
};
use super::error::AuthError;

pub const CSRF_TOKEN_HEADER: &str = "X-CSRF-Token";

#[derive(Clone, Debug)]
pub struct SessionMaterial {
    pub session_token: String,
    pub session_id_sha256: String,
    pub csrf_token: String,
    pub csrf_token_sha256: String,
}

impl SessionMaterial {
    pub fn generate() -> Result<Self, AuthError> {
        let session_token = random_token()?;
        let csrf_token = random_token()?;
        let session_id_sha256 = sha256_hex(session_token.as_bytes());
        let csrf_token_sha256 = sha256_hex(csrf_token.as_bytes());
        Ok(Self {
            session_token,
            session_id_sha256,
            csrf_token,
            csrf_token_sha256,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BffSessionRecord {
    pub session_id_sha256: String,
    pub user_id: UserId,
    pub csrf_token_sha256: String,
    pub refresh_token_encrypted: Option<Vec<u8>>,
    pub refresh_token_nonce: Option<Vec<u8>>,
    pub key_version: i32,
    pub expires_at: DateTime<Utc>,
    pub user_email: Option<String>,
}

impl BffSessionRecord {
    pub fn has_refresh_token(&self) -> bool {
        self.refresh_token_encrypted.is_some()
    }
}

pub fn cookie_header_name() -> axum::http::HeaderName {
    axum::http::header::COOKIE
}

pub fn parse_cookie(headers: &HeaderMap, name: &str) -> Result<Option<String>, AuthError> {
    let Some(value) = headers.get(cookie_header_name()) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::unauthorized_cookie())?;
    for part in value.split(';') {
        let part = part.trim();
        if let Some((key, value)) = part.split_once('=')
            && key.trim() == name
        {
            let value = value.trim();
            if !value.is_empty() {
                return Ok(Some(value.to_string()));
            }
        }
    }
    Ok(None)
}

impl AuthError {
    fn unauthorized_cookie() -> Self {
        Self::invalid_session().with_reason("invalid Cookie header")
    }
}

pub fn format_session_cookie(config: &SessionConfig, value: &str, max_age: Duration) -> String {
    let mut cookie = format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        config.cookie_name,
        max_age.as_secs()
    );
    if config.secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn format_csrf_cookie(config: &SessionConfig, value: &str, max_age: Duration) -> String {
    let mut cookie = format!(
        "{}={value}; Path=/; SameSite=Strict; Max-Age={}",
        config.csrf_cookie_name,
        max_age.as_secs()
    );
    if config.secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn clear_cookie(config: &SessionConfig, name: &str, http_only: bool) -> String {
    let mut cookie = format!("{name}=; Path=/; SameSite=Strict; Max-Age=0");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if config.secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Validates the origin-bound half of double CSRF protection:
/// `Origin` must match the configured public origin; when `Origin` is absent
/// `Sec-Fetch-Site` must be `same-origin`. A cross-site fetch metadata value
/// is always rejected.
pub fn validate_csrf_origin(headers: &HeaderMap, public_origin: &str) -> Result<(), AuthError> {
    let origin = headers
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    if let Some(site) = fetch_site.as_deref()
        && (site == "cross-site" || site == "same-site")
    {
        return Err(AuthError::csrf_origin());
    }
    match origin {
        Some(origin) => {
            if origin.trim_end_matches('/') != public_origin.trim_end_matches('/') {
                return Err(AuthError::csrf_origin());
            }
            Ok(())
        }
        None => match fetch_site.as_deref() {
            Some("same-origin") => Ok(()),
            _ => Err(AuthError::csrf_origin()),
        },
    }
}

/// Validates the token half of double CSRF protection against
/// `bff_sessions.csrf_token_sha256`.
pub fn validate_csrf_token(headers: &HeaderMap, expected_sha256: &str) -> Result<(), AuthError> {
    let token = headers
        .get(CSRF_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(AuthError::csrf_token)?;
    if !constant_time_equals_hex(&sha256_hex(token.as_bytes()), expected_sha256) {
        return Err(AuthError::csrf_token());
    }
    Ok(())
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, AuthError> {
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::invalid_token().with_reason("invalid Authorization header"))?;
    let mut parts = value.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Ok(None);
    }
    let token = parts
        .next()
        .map(str::trim)
        .filter(|token| !token.is_empty());
    match token {
        Some(token) => Ok(Some(token.to_string())),
        None => Err(AuthError::invalid_token().with_reason("empty Bearer token")),
    }
}

#[derive(sqlx::FromRow)]
struct BffSessionRow {
    session_id_sha256: String,
    user_id: Uuid,
    csrf_token_sha256: String,
    refresh_token_encrypted: Option<Vec<u8>>,
    refresh_token_nonce: Option<Vec<u8>>,
    key_version: i32,
    expires_at: DateTime<Utc>,
    user_email: Option<String>,
}

impl TryFrom<BffSessionRow> for BffSessionRecord {
    type Error = AuthError;

    fn try_from(row: BffSessionRow) -> Result<Self, Self::Error> {
        let user_id = UserId::from_uuid(row.user_id)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        Ok(Self {
            session_id_sha256: row.session_id_sha256,
            user_id,
            csrf_token_sha256: row.csrf_token_sha256,
            refresh_token_encrypted: row.refresh_token_encrypted,
            refresh_token_nonce: row.refresh_token_nonce,
            key_version: row.key_version,
            expires_at: row.expires_at,
            user_email: row.user_email,
        })
    }
}

pub async fn fetch_active_bff_session(
    pool: &PgPool,
    session_id_sha256: &str,
) -> Result<Option<BffSessionRecord>, AuthError> {
    let row = sqlx::query_as::<_, BffSessionRow>(
        "SELECT session_id_sha256, user_id, csrf_token_sha256, \
                    refresh_token_encrypted, refresh_token_nonce, key_version, expires_at, user_email \
             FROM get_active_bff_session($1)",
    )
    .bind(session_id_sha256)
    .fetch_optional(pool)
    .await?;
    row.map(BffSessionRecord::try_from).transpose()
}

pub async fn insert_bff_session(
    connection: &mut PgConnection,
    user_id: UserId,
    material: &SessionMaterial,
    refresh_token_encrypted: Option<(&[u8], &[u8], i32)>,
    expires_at: DateTime<Utc>,
    user_email: Option<&str>,
) -> Result<(), AuthError> {
    let (encrypted, nonce, key_version) = match refresh_token_encrypted {
        Some((encrypted, nonce, key_version)) => (Some(encrypted), Some(nonce), key_version),
        None => (None, None, REFRESH_TOKEN_KEY_VERSION),
    };
    sqlx::query(
        "INSERT INTO bff_sessions \
         (session_id_sha256, user_id, csrf_token_sha256, refresh_token_encrypted, \
          refresh_token_nonce, key_version, expires_at, user_email) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&material.session_id_sha256)
    .bind(user_id.as_uuid())
    .bind(&material.csrf_token_sha256)
    .bind(encrypted)
    .bind(nonce)
    .bind(key_version)
    .bind(expires_at)
    .bind(user_email)
    .execute(connection)
    .await?;
    Ok(())
}

pub struct RotatedSessionUpdate<'a> {
    pub old_session_id_sha256: &'a str,
    pub new_session_id_sha256: &'a str,
    pub refresh_token_encrypted: Option<&'a [u8]>,
    pub refresh_token_nonce: Option<&'a [u8]>,
    pub key_version: i32,
    pub expires_at: DateTime<Utc>,
}

pub async fn rotate_bff_session(
    pool: &PgPool,
    update: RotatedSessionUpdate<'_>,
) -> Result<bool, AuthError> {
    let rotated: bool = sqlx::query_scalar(
        "SELECT rotate_bff_session($1::TEXT, $2::TEXT, $3::BYTEA, $4::BYTEA, $5::INT, $6::TIMESTAMPTZ)",
    )
    .bind(update.old_session_id_sha256)
    .bind(update.new_session_id_sha256)
    .bind(update.refresh_token_encrypted)
    .bind(update.refresh_token_nonce)
    .bind(update.key_version)
    .bind(update.expires_at)
    .fetch_one(pool)
    .await?;
    Ok(rotated)
}

pub async fn delete_bff_session(pool: &PgPool, session_id_sha256: &str) -> Result<(), AuthError> {
    let _: bool = sqlx::query_scalar("SELECT delete_bff_session($1::TEXT)")
        .bind(session_id_sha256)
        .fetch_one(pool)
        .await?;
    Ok(())
}

pub fn parse_session_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

pub fn session_mutex_guard<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn session_cookie_has_required_attributes() {
        let config = SessionConfig::default();
        let cookie = format_session_cookie(&config, "abc", Duration::from_secs(60));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Max-Age=60"));
        let csrf = format_csrf_cookie(&config, "def", Duration::from_secs(60));
        assert!(!csrf.contains("HttpOnly"));
        assert!(csrf.contains("SameSite=Strict"));
    }

    #[test]
    fn csrf_origin_and_token_checks() {
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("https://app.example"));
        assert!(validate_csrf_origin(&headers, "https://app.example").is_ok());
        assert!(validate_csrf_origin(&headers, "https://evil.example").is_err());

        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(validate_csrf_origin(&headers, "https://app.example").is_ok());
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(validate_csrf_origin(&headers, "https://app.example").is_err());

        let token = "csrf-token-value";
        let hash = sha256_hex(token.as_bytes());
        headers.insert(CSRF_TOKEN_HEADER, HeaderValue::from_static(token));
        assert!(validate_csrf_token(&headers, &hash).is_ok());
        headers.insert(CSRF_TOKEN_HEADER, HeaderValue::from_static("wrong"));
        assert!(validate_csrf_token(&headers, &hash).is_err());
    }

    #[test]
    fn bff_session_row_maps_all_fields_and_rejects_non_v7_user_id() {
        let Some(expires_at) = DateTime::from_timestamp(1_700_000_000, 0) else {
            panic!("test timestamp must be valid");
        };
        let user_id = Uuid::now_v7();
        let record = match BffSessionRecord::try_from(BffSessionRow {
            session_id_sha256: "session-hash".to_string(),
            user_id,
            csrf_token_sha256: "csrf-hash".to_string(),
            refresh_token_encrypted: Some(vec![1, 2, 3]),
            refresh_token_nonce: Some(vec![4, 5, 6]),
            key_version: 7,
            expires_at,
            user_email: Some("alice@example.test".to_string()),
        }) {
            Ok(record) => record,
            Err(error) => panic!("valid session row must map: {error}"),
        };
        assert_eq!(record.session_id_sha256, "session-hash");
        assert_eq!(record.user_id.as_uuid(), user_id);
        assert_eq!(record.csrf_token_sha256, "csrf-hash");
        assert_eq!(record.refresh_token_encrypted, Some(vec![1, 2, 3]));
        assert_eq!(record.refresh_token_nonce, Some(vec![4, 5, 6]));
        assert_eq!(record.key_version, 7);
        assert_eq!(record.expires_at, expires_at);
        assert_eq!(record.user_email.as_deref(), Some("alice@example.test"));

        let invalid = BffSessionRecord::try_from(BffSessionRow {
            session_id_sha256: "session-hash".to_string(),
            user_id: Uuid::nil(),
            csrf_token_sha256: "csrf-hash".to_string(),
            refresh_token_encrypted: None,
            refresh_token_nonce: None,
            key_version: 0,
            expires_at,
            user_email: None,
        });
        let Err(error) = invalid else {
            panic!("non-v7 user id must be rejected");
        };
        assert_eq!(error.status(), 500);
        assert_eq!(error.code(), "INTERNAL_ERROR");
        assert!(!error.retryable());
        assert!(
            error
                .reason()
                .is_some_and(|reason| reason.contains("UserId") && reason.contains("UUIDv7"))
        );
    }

    #[test]
    fn cookie_parser_reads_named_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("other=1; xfeat_bff_session=token-1; x=2"),
        );
        assert_eq!(
            parse_cookie(&headers, "xfeat_bff_session").ok().flatten(),
            Some("token-1".to_string())
        );
        assert_eq!(parse_cookie(&headers, "missing").ok().flatten(), None);
    }
}
