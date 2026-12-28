//! Protobuf `WorkerService` contract registry.
//!
//! The wire schema lives in the repository-level `proto/` tree and is
//! validated with the pinned `protoc` version. Tonic code generation is wired
//! by the server/worker implementation tasks (`XF-22`, `XF-51`).

pub const WORKER_SERVICE_PROTO: &str =
    include_str!("../../../proto/xfeat/worker/v1/worker_service.proto");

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
}
