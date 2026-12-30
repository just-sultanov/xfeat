//! Neutral internal HTTP response envelope builder shared by the IAM, domain
//! and auth routers.
//!
//! Per-caller header and `204 No Content` differences are explicit in every
//! [`JsonResponseEnvelope`]; the builder never adds headers implicitly.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use xfeat_proto::{IDEMPOTENCY_REPLAYED_HEADER, X_TX_ID_HEADER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoContentBehavior {
    /// `204 No Content` responses have an empty body and no `Content-Type`.
    EmptyBody,
    /// `204 No Content` responses still serialize the JSON body.
    JsonBody,
}

pub(crate) struct JsonResponseEnvelope {
    pub(crate) status: u16,
    pub(crate) body: Value,
    pub(crate) replayed: bool,
    pub(crate) cache_control_no_store: bool,
    pub(crate) tx_id: Option<i64>,
    pub(crate) no_content: NoContentBehavior,
}

pub(crate) fn build_json_response(envelope: JsonResponseEnvelope) -> Response {
    let JsonResponseEnvelope {
        status,
        body,
        replayed,
        cache_control_no_store,
        tx_id,
        no_content,
    } = envelope;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response =
        if no_content == NoContentBehavior::EmptyBody && status == StatusCode::NO_CONTENT {
            StatusCode::NO_CONTENT.into_response()
        } else {
            (status, Json(body)).into_response()
        };
    if replayed {
        response.headers_mut().insert(
            IDEMPOTENCY_REPLAYED_HEADER,
            HeaderValue::from_static("true"),
        );
    }
    if let Some(tx_id) = tx_id
        && let Ok(value) = HeaderValue::from_str(&tx_id.to_string())
    {
        response.headers_mut().insert(X_TX_ID_HEADER, value);
    }
    if cache_control_no_store {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body_bytes(response: Response) -> Vec<u8> {
        match axum::body::to_bytes(response.into_body(), usize::MAX).await {
            Ok(body) => body.to_vec(),
            Err(error) => panic!("response body should be readable: {error}"),
        }
    }

    #[tokio::test]
    async fn empty_body_204_suppresses_json_and_content_type() {
        let response = build_json_response(JsonResponseEnvelope {
            status: 204,
            body: serde_json::json!({"ignored": true}),
            replayed: false,
            cache_control_no_store: false,
            tx_id: None,
            no_content: NoContentBehavior::EmptyBody,
        });
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(response.headers().get(header::CONTENT_TYPE).is_none());
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(body_bytes(response).await, Vec::<u8>::new());
    }

    #[tokio::test]
    async fn json_body_204_serializes_body_and_content_type() {
        let response = build_json_response(JsonResponseEnvelope {
            status: 204,
            body: serde_json::json!({"ok": true}),
            replayed: true,
            cache_control_no_store: true,
            tx_id: None,
            no_content: NoContentBehavior::JsonBody,
        });
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(HeaderValue::as_bytes),
            Some(b"application/json".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(IDEMPOTENCY_REPLAYED_HEADER)
                .map(HeaderValue::as_bytes),
            Some(b"true".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        assert_eq!(body_bytes(response).await, br#"{"ok":true}"#.to_vec());
    }

    #[tokio::test]
    async fn default_json_response_has_no_optional_headers() {
        let response = build_json_response(JsonResponseEnvelope {
            status: 201,
            body: serde_json::json!({"ok": true}),
            replayed: false,
            cache_control_no_store: false,
            tx_id: None,
            no_content: NoContentBehavior::EmptyBody,
        });
        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(
            response
                .headers()
                .get(IDEMPOTENCY_REPLAYED_HEADER)
                .is_none()
        );
        assert!(response.headers().get(X_TX_ID_HEADER).is_none());
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(body_bytes(response).await, br#"{"ok":true}"#.to_vec());
    }

    #[tokio::test]
    async fn replay_marker_tx_id_and_cache_control_are_emitted_when_requested() {
        let response = build_json_response(JsonResponseEnvelope {
            status: 200,
            body: serde_json::json!({"ok": true}),
            replayed: true,
            cache_control_no_store: true,
            tx_id: Some(42),
            no_content: NoContentBehavior::EmptyBody,
        });
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(IDEMPOTENCY_REPLAYED_HEADER)
                .map(HeaderValue::as_bytes),
            Some(b"true".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(X_TX_ID_HEADER)
                .map(HeaderValue::as_bytes),
            Some(b"42".as_slice())
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
    }

    #[test]
    fn invalid_status_falls_back_to_internal_server_error() {
        for status in [0, 99, 1000, u16::MAX] {
            let response = build_json_response(JsonResponseEnvelope {
                status,
                body: serde_json::json!(null),
                replayed: false,
                cache_control_no_store: false,
                tx_id: None,
                no_content: NoContentBehavior::EmptyBody,
            });
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    #[test]
    fn headers_are_inserted_once_without_duplicates() {
        let response = build_json_response(JsonResponseEnvelope {
            status: 200,
            body: serde_json::json!(null),
            replayed: true,
            cache_control_no_store: true,
            tx_id: Some(7),
            no_content: NoContentBehavior::EmptyBody,
        });
        assert_eq!(
            response
                .headers()
                .get_all(IDEMPOTENCY_REPLAYED_HEADER)
                .iter()
                .count(),
            1
        );
        assert_eq!(response.headers().get_all(X_TX_ID_HEADER).iter().count(), 1);
        assert_eq!(
            response
                .headers()
                .get_all(header::CACHE_CONTROL)
                .iter()
                .count(),
            1
        );
    }
}
