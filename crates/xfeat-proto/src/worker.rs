//! Protobuf `WorkerService` contract registry.
//!
//! The wire schema lives in the repository-level `proto/` tree and is
//! validated with the pinned `protoc` version. Tonic code generation is wired
//! by the server/worker implementation tasks (`XF-22`, `XF-51`).

pub const WORKER_SERVICE_PROTO: &str =
    include_str!("../../../proto/xfeat/worker/v1/worker_service.proto");

/// Generated `xfeat.worker.v1` messages, client and server bindings.
pub mod v1 {
    tonic::include_proto!("xfeat.worker.v1");

    /// Encoded `FileDescriptorSet` for the WorkerService contract.
    pub const FILE_DESCRIPTOR_SET: &[u8] =
        tonic::include_file_descriptor_set!("worker_service_descriptor");
}

pub const WORKER_SERVICE_RPCS: [&str; 16] = [
    "EnrollNode",
    "RenewNodeCert",
    "HeartbeatNode",
    "ClaimRun",
    "PrepareRunContext",
    "RegisterWorkspaceBaseBundle",
    "ExtendLease",
    "PauseRunForHuman",
    "ReportRunTransition",
    "ReserveBudget",
    "ExtendBudgetReservation",
    "CommitUsage",
    "FetchRunSecrets",
    "GetArtifactUploadUrl",
    "UploadArtifactChunk",
    "StreamRunIO",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_declares_every_worker_service_rpc() {
        assert!(WORKER_SERVICE_PROTO.contains("service WorkerService"));
        for rpc in WORKER_SERVICE_RPCS {
            assert!(
                WORKER_SERVICE_PROTO.contains(&format!("rpc {rpc}(")),
                "missing rpc {rpc}"
            );
        }
        assert!(WORKER_SERVICE_PROTO.contains(
            "rpc StreamRunIO(stream StreamRunIoRequest) returns (stream StreamRunIoResponse);"
        ));
    }

    #[test]
    fn generated_contract_exposes_worker_service_descriptor() {
        assert!(!v1::FILE_DESCRIPTOR_SET.is_empty());
        assert!(
            v1::FILE_DESCRIPTOR_SET
                .windows(b"WorkerService".len())
                .any(|window| window == b"WorkerService")
        );
    }

    #[test]
    fn proto_declares_additive_secret_proxy_binding_and_policy_contracts() {
        use prost::Message as _;
        use prost_types::field_descriptor_proto::{Label, Type};
        use prost_types::{DescriptorProto, EnumDescriptorProto, FileDescriptorSet};

        let Ok(descriptor) = FileDescriptorSet::decode(v1::FILE_DESCRIPTOR_SET) else {
            panic!("worker descriptor set must decode");
        };
        let Some(file) = descriptor
            .file
            .iter()
            .find(|file| file.package.as_deref() == Some("xfeat.worker.v1"))
        else {
            panic!("worker proto package missing");
        };
        let message = |name: &str| -> &DescriptorProto {
            file.message_type
                .iter()
                .find(|message| message.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing message {name}"))
        };
        let enum_type = |name: &str| -> &EnumDescriptorProto {
            file.enum_type
                .iter()
                .find(|enum_type| enum_type.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing enum {name}"))
        };
        let field = |message_name: &str, field_name: &str| {
            message(message_name)
                .field
                .iter()
                .find(|field| field.name.as_deref() == Some(field_name))
                .unwrap_or_else(|| panic!("missing field {message_name}.{field_name}"))
        };

        let mode = enum_type("SecretProxyBindingMode");
        let mode_values: Vec<(String, i32)> = mode
            .value
            .iter()
            .map(|value| (value.name.clone().unwrap_or_default(), value.number()))
            .collect();
        assert_eq!(
            mode_values,
            vec![
                ("SECRET_PROXY_BINDING_MODE_UNSPECIFIED".to_string(), 0),
                ("SECRET_PROXY_BINDING_MODE_BASE_URL_REWRITE".to_string(), 1),
                ("SECRET_PROXY_BINDING_MODE_EPHEMERAL_CA_MITM".to_string(), 2),
            ]
        );

        let run_secret = message("RunSecret");
        let expected_legacy = [
            (1, "secret_id", Type::String, Label::Optional),
            (2, "delivery_mode", Type::Enum, Label::Optional),
            (3, "secret_value", Type::Bytes, Label::Optional),
            (4, "allowed_hosts", Type::String, Label::Repeated),
            (5, "local_upstream_env", Type::String, Label::Optional),
            (6, "upstream_url", Type::String, Label::Optional),
            (7, "inject_header", Type::String, Label::Optional),
            (8, "expires_at", Type::Message, Label::Optional),
            (9, "key_version", Type::Uint32, Label::Optional),
        ];
        for (number, name, field_type, label) in expected_legacy {
            let entry = field("RunSecret", name);
            assert_eq!(entry.number(), number, "RunSecret.{name} field number");
            assert_eq!(entry.r#type(), field_type, "RunSecret.{name} type");
            assert_eq!(entry.label(), label, "RunSecret.{name} label");
        }
        let bindings = field("RunSecret", "secret_proxy_bindings");
        assert_eq!(bindings.number(), 10);
        assert_eq!(bindings.label(), Label::Repeated);
        assert_eq!(bindings.r#type(), Type::Message);
        assert_eq!(
            bindings.type_name.as_deref(),
            Some(".xfeat.worker.v1.RunSecretBinding")
        );

        let run_binding_fields = [
            (1, "binding_id", Type::String),
            (2, "mode", Type::Enum),
            (3, "local_upstream_env", Type::String),
            (4, "upstream_url", Type::String),
            (5, "inject_header", Type::String),
        ];
        for (number, name, field_type) in run_binding_fields {
            let entry = field("RunSecretBinding", name);
            assert_eq!(entry.number(), number, "RunSecretBinding.{name} number");
            assert_eq!(entry.r#type(), field_type, "RunSecretBinding.{name} type");
        }

        let allowlist_fields = [
            (1, "hostname", Type::String),
            (2, "pinned_ip_cidr", Type::String),
            (3, "port", Type::Uint32),
        ];
        for (number, name, field_type) in allowlist_fields {
            let entry = field("InternalEgressAllowlistEntry", name);
            assert_eq!(
                entry.number(),
                number,
                "InternalEgressAllowlistEntry.{name} number"
            );
            assert_eq!(
                entry.r#type(),
                field_type,
                "InternalEgressAllowlistEntry.{name} type"
            );
        }

        let snapshot_fields = [(1, "denylist_cidrs"), (2, "allowlist_cidrs")];
        for (number, name) in snapshot_fields {
            let entry = field("PlatformEgressPolicySnapshot", name);
            assert_eq!(
                entry.number(),
                number,
                "PlatformEgressPolicySnapshot.{name} number"
            );
            assert_eq!(entry.r#type(), Type::String);
            assert_eq!(entry.label(), Label::Repeated);
        }

        let response_fields = [
            (1, "secrets", Type::Message, Label::Repeated),
            (2, "platform_egress_policy", Type::Message, Label::Optional),
            (
                3,
                "internal_egress_allowlist",
                Type::Message,
                Label::Repeated,
            ),
        ];
        for (number, name, field_type, label) in response_fields {
            let entry = field("FetchRunSecretsResponse", name);
            assert_eq!(
                entry.number(),
                number,
                "FetchRunSecretsResponse.{name} number"
            );
            assert_eq!(
                entry.r#type(),
                field_type,
                "FetchRunSecretsResponse.{name} type"
            );
            assert_eq!(entry.label(), label, "FetchRunSecretsResponse.{name} label");
        }

        let service = file
            .service
            .iter()
            .find(|service| service.name.as_deref() == Some("WorkerService"))
            .unwrap_or_else(|| panic!("WorkerService service missing"));
        assert_eq!(service.method.len(), WORKER_SERVICE_RPCS.len());
        assert!(run_secret.field.iter().all(|field| field.number() != 0));
    }
}
