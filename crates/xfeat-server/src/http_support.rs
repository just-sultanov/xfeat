//! Neutral internal HTTP plumbing shared by the IAM and domain routers.
//!
//! Preserves exact error, header, middleware-resolution and response behavior
//! for the shared `X-Min-Tx-Id` / `X-Allow-Stale-Read` plumbing.

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use uuid::Uuid;
use xfeat_core::{OrganizationId, UserId};
use xfeat_pg::{TenantPrincipal, TenantTx};
use xfeat_proto::{
    X_ALLOW_STALE_READ_HEADER, X_MIN_TX_ID_HEADER, X_STALE_READ_HEADER, X_WATERMARK_TX_ID_HEADER,
};
use xfeat_xtdb::{XtdbClient, XtdbError};

use crate::auth::AuthError;
use crate::auth_context::{
    AuthContext, list_user_organizations, parse_organization_id, resolve_project_organization,
    resolve_run_organization,
};
use crate::iam::IamService;
use crate::stale_read::{STALE_READ_TIMEOUT_HTTP_STATUS, StaleReadOutcome};
use crate::xtdb_placement::XtdbPlacementError;

pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, AuthError> {
    let text = std::str::from_utf8(bytes.as_ref())
        .map_err(|error| AuthError::validation(format!("invalid JSON request body: {error}")))?;
    let value = xfeat_core::parse_strict_json_value(text).map_err(|error| {
        AuthError::validation(format!("invalid JSON request body: {}", error.message()))
    })?;
    serde_json::from_value(value)
        .map_err(|error| AuthError::validation(format!("invalid JSON request body: {error}")))
}

pub(crate) fn map_db_error(error: sqlx::Error) -> AuthError {
    if let Some(code) = error
        .as_database_error()
        .and_then(|database_error| database_error.code())
    {
        if code == "23505" {
            return AuthError::conflict("RESOURCE_ALREADY_EXISTS", "resource already exists");
        }
        if code == "23503" {
            return AuthError::validation("referenced entity does not exist");
        }
        if code == "23514" {
            return AuthError::validation("request violates a database constraint");
        }
    }
    AuthError::from(error)
}

pub(crate) async fn load_context(
    tx: &mut TenantTx,
    user_id: UserId,
    organization_id: OrganizationId,
) -> Result<AuthContext, AuthError> {
    AuthContext::load(tx.connection(), user_id, organization_id).await
}

pub(crate) fn map_xtdb_error(error: XtdbError) -> AuthError {
    match error {
        XtdbError::DagCycle => AuthError::new(
            422,
            "DAG_CYCLE",
            "the task dependency would create a DAG cycle",
        ),
        XtdbError::NotFound(reason) => AuthError::new(404, "NOT_FOUND", reason),
        XtdbError::Validation(reason) => AuthError::validation(reason),
        XtdbError::AssertConflict(_) => AuthError::conflict(
            "RESOURCE_CONFLICT",
            "the XTDB mutation conflicted with concurrent state",
        ),
        XtdbError::SqlValidation { reason, .. } => {
            AuthError::internal(format!("XTDB SQL validation failed: {reason}"))
        }
        other => AuthError::unavailable(other.to_string()),
    }
}

fn map_xtdb_placement_error(error: XtdbPlacementError) -> AuthError {
    match error {
        XtdbPlacementError::RouterNotConfigured => {
            AuthError::unavailable("XTDB tenant router is not configured on this server")
        }
        XtdbPlacementError::OrganizationNotFound => AuthError::not_found("organization not found"),
        XtdbPlacementError::Lookup(error) => map_db_error(error),
        XtdbPlacementError::Register(error)
        | XtdbPlacementError::Retry(error)
        | XtdbPlacementError::Client(error) => map_xtdb_error(error),
    }
}

pub(crate) async fn xtdb_client_for(
    service: &IamService,
    organization_id: Uuid,
) -> Result<XtdbClient, AuthError> {
    crate::xtdb_placement::xtdb_client_for(
        service.xtdb.as_deref(),
        service.pools.admin(),
        organization_id,
    )
    .await
    .map_err(map_xtdb_placement_error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordTable {
    Agents,
    Approvals,
    Projects,
    Runs,
    Tasks,
    Teams,
}

impl RecordTable {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "agents" => Some(Self::Agents),
            "approvals" => Some(Self::Approvals),
            "projects" => Some(Self::Projects),
            "runs" => Some(Self::Runs),
            "tasks" => Some(Self::Tasks),
            "teams" => Some(Self::Teams),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Approvals => "approvals",
            Self::Projects => "projects",
            Self::Runs => "runs",
            Self::Tasks => "tasks",
            Self::Teams => "teams",
        }
    }

    fn lookup_by_id_sql(self) -> String {
        format!(
            "SELECT CAST(_id AS VARCHAR) AS id FROM {} WHERE _id = $1::UUID",
            self.as_str()
        )
    }
}

pub(crate) async fn find_record_organization(
    service: &IamService,
    user_id: UserId,
    table: &str,
    record_id: Uuid,
) -> Result<Option<(OrganizationId, XtdbClient)>, AuthError> {
    let Some(table) = RecordTable::from_name(table) else {
        return Err(AuthError::internal(format!(
            "unknown record table '{table}'"
        )));
    };
    find_record_organization_in_table(service, user_id, table, record_id).await
}

pub(crate) async fn find_record_organization_in_table(
    service: &IamService,
    user_id: UserId,
    table: RecordTable,
    record_id: Uuid,
) -> Result<Option<(OrganizationId, XtdbClient)>, AuthError> {
    let sql = table.lookup_by_id_sql();
    for entry in list_user_organizations(&service.pools, &service.signer, user_id).await? {
        let Ok(client) = xtdb_client_for(service, entry.organization_id.as_uuid()).await else {
            continue;
        };
        let rows = match client.query(&sql, &[&record_id.to_string()]).await {
            Ok(rows) => rows,
            Err(XtdbError::Postgres(_)) => continue,
            Err(error) => return Err(map_xtdb_error(error)),
        };
        if !rows.is_empty() {
            return Ok(Some((entry.organization_id, client)));
        }
    }
    Ok(None)
}

fn header_i64(headers: &HeaderMap, name: &str) -> Result<Option<i64>, AuthError> {
    let Some(value) = headers.get(name) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AuthError::validation(format!("{name} must be valid ASCII")))?;
    let parsed = value
        .trim()
        .parse::<i64>()
        .map_err(|_| AuthError::validation(format!("{name} must be an integer")))?;
    Ok(Some(parsed))
}

fn allow_stale_read(headers: &HeaderMap) -> bool {
    headers
        .get(X_ALLOW_STALE_READ_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

fn parse_path_uuid(path: &str, prefix: &str) -> Option<Uuid> {
    let remainder = path.strip_prefix(prefix)?;
    let segment = remainder.split('/').next()?;
    Uuid::parse_str(segment).ok()
}

async fn resolve_middleware_organization(
    service: &IamService,
    user_id: UserId,
    path: &str,
    query: Option<&str>,
) -> Result<Option<OrganizationId>, AuthError> {
    if let Some(uuid) = parse_path_uuid(path, "/v1/organizations/") {
        return Ok(Some(parse_organization_id(uuid)?));
    }
    if let Some(uuid) = parse_path_uuid(path, "/v1/projects/") {
        if let Some((organization_id, _)) =
            resolve_project_organization(&service.pools, &service.signer, user_id, uuid).await?
        {
            return Ok(Some(organization_id));
        }
        return Ok(find_record_organization(service, user_id, "projects", uuid)
            .await?
            .map(|(organization_id, _)| organization_id));
    }
    if let Some(uuid) = parse_path_uuid(path, "/v1/runs/") {
        if let Some((organization_id, _)) =
            resolve_run_organization(&service.pools, &service.signer, user_id, uuid).await?
        {
            return Ok(Some(organization_id));
        }
        return Ok(find_record_organization(service, user_id, "runs", uuid)
            .await?
            .map(|(organization_id, _)| organization_id));
    }
    for (prefix, table) in [
        ("/v1/tasks/", "tasks"),
        ("/v1/teams/", "teams"),
        ("/v1/agents/", "agents"),
    ] {
        if let Some(uuid) = parse_path_uuid(path, prefix) {
            return Ok(find_record_organization(service, user_id, table, uuid)
                .await?
                .map(|(organization_id, _)| organization_id));
        }
    }
    if let Some(query) = query {
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("organization_id=")
                && let Ok(uuid) = Uuid::parse_str(value)
            {
                return Ok(Some(parse_organization_id(uuid)?));
            }
        }
    }
    Ok(None)
}

fn insert_watermark_tx_id_header(response: &mut Response, watermark_tx_id: i64) {
    response.headers_mut().insert(
        X_WATERMARK_TX_ID_HEADER,
        HeaderValue::from_str(&watermark_tx_id.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
}

pub(crate) async fn min_tx_id_middleware(
    State(service): State<IamService>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers().clone();
    let path = request.uri().path().to_string();
    let query = request.uri().query().map(str::to_string);
    let Some(min_tx_id) = (match header_i64(&headers, X_MIN_TX_ID_HEADER) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    }) else {
        return next.run(request).await;
    };
    if min_tx_id < 0 {
        return AuthError::validation("X-Min-Tx-Id must be non-negative").into_response();
    }
    let identity = match service.auth.authenticate_any(&headers).await {
        Ok(identity) => identity,
        Err(error) => return error.into_response(),
    };
    let organization_id =
        match resolve_middleware_organization(&service, identity.user_id, &path, query.as_deref())
            .await
        {
            Ok(Some(organization_id)) => organization_id,
            Ok(None) => return next.run(request).await,
            Err(error) => return error.into_response(),
        };
    let allow_stale = allow_stale_read(&headers);
    let outcome = match service
        .watermark_gate
        .check_read(
            organization_id,
            TenantPrincipal::InteractiveUser(identity.user_id),
            min_tx_id,
            allow_stale,
            service.stale_read_timeout,
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return AuthError::unavailable(error.to_string()).into_response();
        }
    };
    match outcome {
        StaleReadOutcome::Fresh { watermark_tx_id } => {
            let mut response = next.run(request).await;
            insert_watermark_tx_id_header(&mut response, watermark_tx_id);
            response
        }
        StaleReadOutcome::StaleAllowed { watermark_tx_id } => {
            let mut response = next.run(request).await;
            response
                .headers_mut()
                .insert(X_STALE_READ_HEADER, HeaderValue::from_static("true"));
            insert_watermark_tx_id_header(&mut response, watermark_tx_id);
            response
        }
        StaleReadOutcome::StaleTimeout { watermark_tx_id } => {
            let error = AuthError::new(
                STALE_READ_TIMEOUT_HTTP_STATUS,
                "STALE_READ_TIMEOUT",
                "projection watermark did not reach X-Min-Tx-Id within the configured timeout",
            );
            let mut response = error.into_response();
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(crate::stale_read::STALE_READ_RETRY_AFTER_SECONDS),
            );
            insert_watermark_tx_id_header(&mut response, watermark_tx_id);
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, StatusCode};
    use serde_json::Value;

    #[test]
    fn header_i64_trims_and_validates_integer_header() {
        let mut headers = HeaderMap::new();
        assert!(match header_i64(&headers, X_MIN_TX_ID_HEADER) {
            Ok(value) => value.is_none(),
            Err(_) => false,
        });
        headers.insert(
            HeaderName::from_static("x-min-tx-id"),
            HeaderValue::from_static(" 42 "),
        );
        match header_i64(&headers, X_MIN_TX_ID_HEADER) {
            Ok(Some(parsed)) => assert_eq!(parsed, 42),
            Ok(None) => panic!("header should be present"),
            Err(_) => panic!("header should parse"),
        }
        headers.insert(
            HeaderName::from_static("x-min-tx-id"),
            HeaderValue::from_static("not-a-number"),
        );
        match header_i64(&headers, X_MIN_TX_ID_HEADER) {
            Err(error) => {
                assert_eq!(error.message(), "X-Min-Tx-Id must be an integer");
            }
            Ok(_) => panic!("non-integer header should be rejected"),
        }
    }

    #[test]
    fn xtdb_placement_error_mapping_preserves_http_envelopes() {
        let not_configured = map_xtdb_placement_error(XtdbPlacementError::RouterNotConfigured);
        assert_eq!(not_configured.status(), 503);
        assert_eq!(not_configured.code(), "UNAVAILABLE");
        assert_eq!(
            not_configured.message(),
            "authentication service unavailable"
        );
        assert_eq!(
            not_configured.reason(),
            Some("XTDB tenant router is not configured on this server")
        );

        let not_found = map_xtdb_placement_error(XtdbPlacementError::OrganizationNotFound);
        assert_eq!(not_found.status(), 404);
        assert_eq!(not_found.code(), "NOT_FOUND");
        assert_eq!(not_found.message(), "organization not found");

        assert_eq!(
            map_xtdb_placement_error(XtdbPlacementError::Lookup(sqlx::Error::RowNotFound)),
            map_db_error(sqlx::Error::RowNotFound)
        );

        let register = map_xtdb_placement_error(XtdbPlacementError::Register(
            XtdbError::Validation("bad placement".to_string()),
        ));
        assert_eq!(register.status(), 422);
        assert_eq!(register.code(), "VALIDATION_FAILED");
        assert_eq!(register.message(), "bad placement");

        let retry = map_xtdb_placement_error(XtdbPlacementError::Retry(XtdbError::Config(
            "retry failed".to_string(),
        )));
        assert_eq!(retry.status(), 503);
        assert_eq!(retry.code(), "UNAVAILABLE");
        assert_eq!(
            retry.reason(),
            Some("XTDB configuration error: retry failed")
        );

        let client = map_xtdb_placement_error(XtdbPlacementError::Client(XtdbError::Config(
            "client failed".to_string(),
        )));
        assert_eq!(client.status(), 503);
        assert_eq!(
            client.reason(),
            Some("XTDB configuration error: client failed")
        );
    }

    #[test]
    fn watermark_header_inserts_decimal_value() {
        let mut response = StatusCode::OK.into_response();
        insert_watermark_tx_id_header(&mut response, 123);
        let Some(value) = response.headers().get("x-watermark-tx-id") else {
            panic!("watermark header should be inserted");
        };
        match value.to_str() {
            Ok(rendered) => assert_eq!(rendered, "123"),
            Err(_) => panic!("watermark header should be valid ASCII"),
        }
    }
    #[test]
    fn parse_json_rejects_duplicate_keys_and_trailing_content() {
        let duplicate =
            Bytes::from_static(br#"{"policy":{"sandbox_policy":{"version":1,"version":1}}}"#);
        let error = match parse_json::<Value>(&duplicate) {
            Ok(_) => panic!("duplicate keys must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert!(
            error.message().contains("duplicate JSON key"),
            "unexpected duplicate-key error: {}",
            error.message()
        );
        let trailing = Bytes::from_static(br#"{"a":1} trailing"#);
        let error = match parse_json::<Value>(&trailing) {
            Ok(_) => panic!("trailing content must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
    }
}
