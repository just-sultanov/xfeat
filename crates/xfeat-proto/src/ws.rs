//! WebSocket `/v1/ws` binary CBOR message contracts.
//!
//! The JSON Schemas committed under `schemas/websocket/` are generated from
//! these types and checked by the unit test in this module.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use xfeat_core::{A2uiTrustLevel, AgentRuntimeKind, ApprovalId, ProjectId, RunId};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Subscribe {
        #[schemars(with = "String")]
        run_id: RunId,
    },
    Unsubscribe {
        #[schemars(with = "String")]
        run_id: RunId,
    },
    PtyIn {
        #[serde(with = "serde_bytes")]
        #[schemars(with = "String")]
        bytes: Vec<u8>,
    },
    PtyResize {
        cols: u16,
        rows: u16,
    },
    A2uiAction {
        #[schemars(with = "String")]
        surface_id: Uuid,
        #[schemars(with = "String")]
        action_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<String>")]
        approval_id: Option<ApprovalId>,
        payload: Value,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    RunEvent {
        #[schemars(with = "String")]
        run_id: RunId,
        event_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    Notification {
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<String>")]
        approval_id: Option<ApprovalId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<String>")]
        run_id: Option<RunId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<String>")]
        project_id: Option<ProjectId>,
    },
    PtyOut {
        seq: u64,
        ts_ms: u64,
        #[serde(with = "serde_bytes")]
        #[schemars(with = "String")]
        bytes: Vec<u8>,
    },
    PtyGap,
    A2uiSurface {
        #[schemars(with = "String")]
        surface_id: Uuid,
        #[schemars(with = "String")]
        trust_level: A2uiTrustLevel,
        jsonl: String,
    },
}

/// Optional metadata used by live transports when they render `run_event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunEventMetadata {
    #[schemars(with = "String")]
    pub run_id: RunId,
    #[schemars(with = "String")]
    pub agent_runtime_kind: AgentRuntimeKind,
    pub event_batch_id: String,
}

fn cbor_encode<T: Serialize>(message: &T) -> Result<Vec<u8>, xfeat_core::AppError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(message, &mut bytes).map_err(|error| {
        xfeat_core::AppError::internal(format!("CBOR encoding failed: {error}"))
    })?;
    Ok(bytes)
}

fn cbor_decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, xfeat_core::AppError> {
    ciborium::from_reader(bytes)
        .map_err(|_| xfeat_core::AppError::validation("invalid CBOR contract message"))
}

pub fn encode_client_message(message: &ClientMessage) -> Result<Vec<u8>, xfeat_core::AppError> {
    cbor_encode(message)
}

pub fn decode_client_message(bytes: &[u8]) -> Result<ClientMessage, xfeat_core::AppError> {
    cbor_decode(bytes)
}

pub fn encode_server_message(message: &ServerMessage) -> Result<Vec<u8>, xfeat_core::AppError> {
    cbor_encode(message)
}

pub fn decode_server_message(bytes: &[u8]) -> Result<ServerMessage, xfeat_core::AppError> {
    cbor_decode(bytes)
}

pub fn client_message_schema() -> Result<Value, xfeat_core::AppError> {
    schema_to_value(schemars::schema_for!(ClientMessage))
}

pub fn server_message_schema() -> Result<Value, xfeat_core::AppError> {
    schema_to_value(schemars::schema_for!(ServerMessage))
}

fn schema_to_value<T: Serialize>(schema: T) -> Result<Value, xfeat_core::AppError> {
    serde_json::to_value(schema).map_err(|error| {
        xfeat_core::AppError::internal(format!("schema generation failed: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_SCHEMA: &str = include_str!("../../../schemas/websocket/client.json");
    const SERVER_SCHEMA: &str = include_str!("../../../schemas/websocket/server.json");

    #[test]
    fn client_messages_roundtrip_as_cbor() {
        let messages = vec![
            ClientMessage::Subscribe {
                run_id: RunId::generate(),
            },
            ClientMessage::Unsubscribe {
                run_id: RunId::generate(),
            },
            ClientMessage::PtyIn {
                bytes: vec![0x1b, 0x5b, 0x41],
            },
            ClientMessage::PtyResize {
                cols: 120,
                rows: 40,
            },
            ClientMessage::A2uiAction {
                surface_id: Uuid::from_u128(1),
                action_id: Uuid::from_u128(2),
                approval_id: Some(ApprovalId::generate()),
                payload: serde_json::json!({"decision": "approve"}),
            },
        ];
        for message in messages {
            let encoded = encode_client_message(&message);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let decoded = decode_client_message(&encoded);
                assert!(decoded.is_ok());
                if let Ok(decoded) = decoded {
                    assert_eq!(decoded, message);
                }
            }
        }
    }

    #[test]
    fn server_messages_roundtrip_as_cbor() {
        let messages = vec![
            ServerMessage::RunEvent {
                run_id: RunId::generate(),
                event_type: "run.leased".to_string(),
                payload: Some(serde_json::json!({"fencing_token": 1})),
            },
            ServerMessage::Notification {
                kind: "approval_requested".to_string(),
                approval_id: Some(ApprovalId::generate()),
                run_id: Some(RunId::generate()),
                project_id: Some(ProjectId::generate()),
            },
            ServerMessage::PtyOut {
                seq: 7,
                ts_ms: 1_800_000_000_000,
                bytes: vec![b'a', b'b'],
            },
            ServerMessage::PtyGap,
            ServerMessage::A2uiSurface {
                surface_id: Uuid::from_u128(3),
                trust_level: A2uiTrustLevel::ServerTrusted,
                jsonl: "{\"op\":\"create\"}\n".to_string(),
            },
        ];
        for message in messages {
            let encoded = encode_server_message(&message);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let decoded = decode_server_message(&encoded);
                assert!(decoded.is_ok());
                if let Ok(decoded) = decoded {
                    assert_eq!(decoded, message);
                }
            }
        }
    }

    #[test]
    fn committed_schemas_match_generated_contracts() {
        let client_schema = client_message_schema();
        assert!(client_schema.is_ok());
        if let Ok(generated) = client_schema {
            let committed: Result<Value, _> = serde_json::from_str(CLIENT_SCHEMA);
            assert!(committed.is_ok());
            if let Ok(committed) = committed {
                assert_eq!(committed, generated);
            }
        }
        let server_schema = server_message_schema();
        assert!(server_schema.is_ok());
        if let Ok(generated) = server_schema {
            let committed: Result<Value, _> = serde_json::from_str(SERVER_SCHEMA);
            assert!(committed.is_ok());
            if let Ok(committed) = committed {
                assert_eq!(committed, generated);
            }
        }
    }
}
