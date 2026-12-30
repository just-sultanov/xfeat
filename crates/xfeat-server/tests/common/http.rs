#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Arc;

use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::Value;
use xfeat_pg::PgPools;
use xfeat_xtdb::{
    LocalClusterSettings, XtdbClusterConfig, XtdbClusterConnection, XtdbClusterRow,
    XtdbTenantRouter,
};

use super::{PUBLIC_ORIGIN, SESSION_COOKIE, TestResult, test_error};

pub(crate) fn http_client() -> TestResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .map_err(|error| test_error(error.to_string()))
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: reqwest::header::HeaderMap,
    pub(crate) body: Value,
}

impl Reply {
    pub(crate) fn text_field(&self, path: &[&str]) -> Option<String> {
        let mut value = &self.body;
        for key in path {
            value = value.get(*key)?;
        }
        value.as_str().map(str::to_string)
    }

    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    pub(crate) fn cookie_value(&self, name: &str) -> Option<String> {
        for value in self.headers.get_all(reqwest::header::SET_COOKIE) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            if let Some(rest) = text.strip_prefix(&format!("{name}=")) {
                let value = rest.split(';').next().unwrap_or_default();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
        None
    }

    pub(crate) fn raw_set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
            .map(str::to_string)
    }

    pub(crate) fn error_code(&self) -> Option<String> {
        self.text_field(&["error", "code"])
    }
}

pub(crate) async fn into_reply(response: reqwest::Response) -> TestResult<Reply> {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await?;
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Reply {
        status,
        headers,
        body,
    })
}

pub(crate) async fn send_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &HashMap<&str, String>,
    body: Option<&Value>,
) -> TestResult<Reply> {
    let mut request = client.request(method, url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    into_reply(request.send().await?).await
}

pub(crate) async fn send_get(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::GET, url, headers, None).await
}

pub(crate) async fn send_post_json(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: &Value,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::POST, url, headers, Some(body)).await
}

pub(crate) async fn send_patch_json(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: &Value,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::PATCH, url, headers, Some(body)).await
}

pub(crate) async fn send_delete(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<&str, String>,
    body: Option<&Value>,
) -> TestResult<Reply> {
    send_request(client, reqwest::Method::DELETE, url, headers, body).await
}

pub(crate) fn cookie_header(name: &str, value: &str) -> String {
    format!("{name}={value}")
}

pub(crate) fn auth_headers(cookie: &str, csrf: &str) -> HashMap<&'static str, String> {
    let mut headers = HashMap::new();
    headers.insert("cookie", cookie_header(SESSION_COOKIE, cookie));
    headers.insert("x-csrf-token", csrf.to_string());
    headers.insert("origin", PUBLIC_ORIGIN.to_string());
    headers
}

pub(crate) struct ApiSession {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

pub(crate) fn session_headers(session: &ApiSession) -> HashMap<String, String> {
    HashMap::from([
        (
            "cookie".to_string(),
            format!("{SESSION_COOKIE}={}", session.cookie),
        ),
        ("x-csrf-token".to_string(), session.csrf.clone()),
        ("origin".to_string(), PUBLIC_ORIGIN.to_string()),
    ])
}

pub(crate) async fn rest_json_with_headers(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&Value>,
) -> TestResult<(StatusCode, reqwest::header::HeaderMap, Value)> {
    let mut request = client.request(method, url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await?;
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok((status, headers, value))
}

pub(crate) async fn rest_json(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&Value>,
) -> TestResult<(StatusCode, Value)> {
    let (status, _, value) = rest_json_with_headers(client, method, url, headers, body).await?;
    Ok((status, value))
}

pub(crate) async fn build_router(
    service_pools: &PgPools,
    port: u16,
    cluster_id: &str,
    pgwire_dsn_secret_name: &str,
) -> TestResult<Arc<XtdbTenantRouter>> {
    let row: (String, String, String, Option<i32>, bool) = sqlx::query_as(
        "SELECT id, isolation_mode, log_backend, max_databases, is_active \
         FROM xtdb_clusters WHERE id = $1",
    )
    .bind(cluster_id)
    .fetch_one(service_pools.admin())
    .await?;
    let cluster_row = XtdbClusterRow {
        id: row.0,
        isolation_mode: row.1,
        log_backend: row.2,
        pgwire_dsn_secret_name: pgwire_dsn_secret_name.to_string(),
        max_databases: row.3.and_then(|value| usize::try_from(value).ok()),
        is_active: row.4,
    };
    let config = XtdbClusterConfig::from_cluster_row(
        &cluster_row,
        XtdbClusterConnection::new("127.0.0.1", port, "xtdb"),
        None,
        Some(LocalClusterSettings {
            root_path: "/var/lib/xtdb".to_string(),
        }),
    )
    .map_err(|error| test_error(error.to_string()))?;
    let router =
        XtdbTenantRouter::new(vec![config]).map_err(|error| test_error(error.to_string()))?;
    Ok(Arc::new(router))
}
