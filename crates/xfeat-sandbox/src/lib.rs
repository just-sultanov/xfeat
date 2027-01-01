#![forbid(unsafe_code)]

//! Sandbox driver contracts for the Block 0 sandbox spikes.
//!
//! XF-5 selects Kata Containers (`kata`, `microvm`) on Linux with KVM and
//! gVisor (`gvisor`, `userspace_kernel`) on Linux without KVM. XF-13 selects
//! the macOS driver: `libkrun` through `krunkit`, which starts a microVM with
//! a boot disk and a single guest-to-host `vsock` proxy socket and never
//! attaches `virtio-net`.

use std::path::{Path, PathBuf};
use std::process::Command;

mod factory;
mod gvisor;
mod kata;
mod launch;

pub use factory::{
    PlatformSandboxDriver, PolicyAwareSandboxDriver, SandboxDriverConfig, create_linux_driver,
    create_linux_driver_for_policy,
};
pub use gvisor::{GVISOR_HOST_GATEWAY_MOUNT_PATH, GvisorDriver};
pub use kata::{KATA_CONTAINERD_RUNTIME, KataDriver};
pub use launch::{
    DEFAULT_WORKSPACE_PATH, HostSourceKind, MAX_CAPTURED_OUTPUT_BYTES, ProcessSandboxRunner,
    ResolvedSandboxPolicy, SandboxCleanupCommand, SandboxCleanupPlan, SandboxError, SandboxFile,
    SandboxHostMount, SandboxLaunchPlan, SandboxLaunchRequest, SandboxProcess, SandboxRunResult,
    SandboxRunner, execute_sandbox_plan, parse_sandbox_policy_json, policy_canonical_bytes,
    policy_canonical_sha256_hex, resolve_policy_layers, validate_ca_env_forwarding,
};
pub use xfeat_core::{
    CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, DEFAULT_LAUNCH_CPU_CORES, DEFAULT_LAUNCH_MEMORY_MB,
    DEFAULT_LAUNCH_PIDS_LIMIT, DEFAULT_LAUNCH_TIMEOUT_SEC, IsolationTier, SandboxPolicy,
    SandboxRuntime, canonical_policy_bytes, canonical_policy_sha256_hex,
};

const DEFAULT_CPUS: u8 = 1;
const DEFAULT_MEMORY_MEBIBYTES: u32 = 512;
const DEFAULT_KRUNKIT_BINARY: &str = "krunkit";
const DEFAULT_KRUN_LOG_LEVEL: &str = "2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeProfile {
    Kata,
    Gvisor,
    Libkrun,
}

impl RuntimeProfile {
    const fn runtime(self) -> &'static str {
        match self {
            Self::Kata => "kata",
            Self::Gvisor => "gvisor",
            Self::Libkrun => "libkrun",
        }
    }

    const fn isolation_tier(self) -> &'static str {
        match self {
            Self::Kata | Self::Libkrun => "microvm",
            Self::Gvisor => "userspace_kernel",
        }
    }
}

/// Runtime identifier matching `runs.selected_sandbox_runtime` for Linux with KVM.
pub const KATA_RUNTIME: &str = RuntimeProfile::Kata.runtime();
/// Isolation tier provided by Kata Containers microVMs.
pub const KATA_ISOLATION_TIER: &str = RuntimeProfile::Kata.isolation_tier();
/// Runtime identifier matching `runs.selected_sandbox_runtime` for Linux without KVM.
pub const GVISOR_RUNTIME: &str = RuntimeProfile::Gvisor.runtime();
/// Isolation tier provided by the gVisor user-space kernel.
pub const GVISOR_ISOLATION_TIER: &str = RuntimeProfile::Gvisor.isolation_tier();
/// runsc flag required to allow a sandbox to use its bind-mounted host Unix gateway.
pub const GVISOR_HOST_UDS_OPEN_FLAG: &str = "--host-uds=open";
/// Runtime identifier matching `runs.selected_sandbox_runtime` for macOS.
pub const MACOS_MICROVM_RUNTIME: &str = RuntimeProfile::Libkrun.runtime();
/// Isolation tier provided by the macOS microVM driver.
pub const MACOS_MICROVM_ISOLATION_TIER: &str = RuntimeProfile::Libkrun.isolation_tier();
/// Default guest port connected to the per-VM host Unix proxy socket.
pub const DEFAULT_VSOCK_PORT: u32 = 5000;
/// Cold-start budget from the XF-13 definition of done.
pub const COLD_START_BUDGET_MS: u64 = 3_000;

/// Declarative parameters for one isolated worker sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStartSpec {
    /// Virtual CPUs assigned to the guest.
    pub cpus: u8,
    /// Guest memory size in MiB.
    pub memory_mebibytes: u32,
    /// Path to the raw boot disk image attached to the guest.
    pub boot_disk: PathBuf,
    /// Host Unix socket backing the guest vsock proxy connection.
    pub vsock_socket: PathBuf,
    /// Path where the guest serial console log is written.
    pub serial_log: PathBuf,
    /// Guest vsock port connected to the host proxy socket.
    pub vsock_port: u32,
}

impl SandboxStartSpec {
    /// Creates a spec with default CPU count, memory size, and vsock port.
    pub fn new(
        boot_disk: impl Into<PathBuf>,
        vsock_socket: impl Into<PathBuf>,
        serial_log: impl Into<PathBuf>,
    ) -> Self {
        Self {
            cpus: DEFAULT_CPUS,
            memory_mebibytes: DEFAULT_MEMORY_MEBIBYTES,
            boot_disk: boot_disk.into(),
            vsock_socket: vsock_socket.into(),
            serial_log: serial_log.into(),
            vsock_port: DEFAULT_VSOCK_PORT,
        }
    }
}

/// Host-side vsock listener binding for one sandbox.
///
/// ADR-0012 requires one listener per `(run_id, binding_id)` bound to
/// `(run_id, binding_id, fencing_token, peer identity)`. This type provides the
/// CID-only helper and the full accept-time authorization check
/// (`authorize_accept`) that a host accept loop must call on every `accept()`.
/// XF-24 validates these helpers and contracts; the physical host listener /
/// worker accept loop wiring lives in `XF-30` and remains `[REQUIRES VERIFICATION]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostVsockBinding {
    /// Identifier of the run that owns this binding.
    pub run_id: String,
    /// Identifier of the binding within the run.
    pub binding_id: String,
    /// Fencing token preventing stale peers from reusing the binding.
    pub fencing_token: String,
    /// Identity expected of the peer connecting to the listener.
    pub peer_identity: String,
    /// Expected guest context ID checked on every accepted connection.
    pub guest_cid: u32,
}

/// Outcome of a host-side vsock accept authorization check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockAcceptRejection {
    /// The peer context ID does not match this sandbox's guest CID.
    PeerCid,
    /// The peer presented a stale or unknown fencing token.
    FencingToken,
    /// The peer identity does not match the expected binding peer.
    PeerIdentity,
}

impl HostVsockBinding {
    /// Creates a binding from its identity, fencing, and guest CID fields.
    pub fn new(
        run_id: impl Into<String>,
        binding_id: impl Into<String>,
        fencing_token: impl Into<String>,
        peer_identity: impl Into<String>,
        guest_cid: u32,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            binding_id: binding_id.into(),
            fencing_token: fencing_token.into(),
            peer_identity: peer_identity.into(),
            guest_cid,
        }
    }

    /// Listener key: one host listener exists per `(run_id, binding_id)`.
    pub fn listener_key(&self) -> (&str, &str) {
        (&self.run_id, &self.binding_id)
    }

    /// Peer CID check performed on every accepted vsock connection.
    pub fn allows_peer_cid(&self, peer_cid: u32) -> bool {
        peer_cid == self.guest_cid
    }

    /// Full accept-time check: peer CID, fencing token and peer identity must
    /// all match. Every accepted connection must pass this check; this helper is
    /// unit-tested in XF-24 and must be called by the XF-30 host accept loop.
    pub fn authorize_accept(
        &self,
        peer_cid: u32,
        fencing_token: &str,
        peer_identity: &str,
    ) -> Result<(), VsockAcceptRejection> {
        if peer_cid != self.guest_cid {
            return Err(VsockAcceptRejection::PeerCid);
        }
        if fencing_token != self.fencing_token {
            return Err(VsockAcceptRejection::FencingToken);
        }
        if peer_identity != self.peer_identity {
            return Err(VsockAcceptRejection::PeerIdentity);
        }
        Ok(())
    }
}

/// Driver contract shared by platform sandbox implementations.
pub trait SandboxDriver {
    /// Returns the runtime identifier selected for this sandbox driver.
    fn runtime(&self) -> &'static str;
    /// Returns the isolation tier provided by this sandbox driver.
    fn isolation_tier(&self) -> &'static str;
    /// Builds the host command that starts a sandbox with `spec`.
    fn start_command(&self, spec: &SandboxStartSpec) -> Command;
}

/// macOS `SandboxDriver` backed by `krunkit` and `libkrun` on Hypervisor.framework.
#[derive(Debug, Clone)]
pub struct MacosKrunkitDriver {
    binary: PathBuf,
}

impl Default for MacosKrunkitDriver {
    fn default() -> Self {
        Self::new(DEFAULT_KRUNKIT_BINARY)
    }
}

impl MacosKrunkitDriver {
    /// Runtime identifier reported by this driver.
    pub const RUNTIME: &'static str = MACOS_MICROVM_RUNTIME;
    /// Isolation tier reported by this driver.
    pub const ISOLATION_TIER: &'static str = MACOS_MICROVM_ISOLATION_TIER;

    /// Creates a driver that invokes `binary` as the `krunkit` executable.
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Returns the path of the `krunkit` executable used to start guests.
    pub fn binary(&self) -> &Path {
        &self.binary
    }
}

fn virtio_block_device(boot_disk: &Path) -> String {
    format!("virtio-blk,path={},format=raw", boot_disk.display())
}

fn virtio_serial_device(serial_log: &Path) -> String {
    format!("virtio-serial,logFilePath={}", serial_log.display())
}

fn virtio_vsock_device(port: u32, socket: &Path) -> String {
    format!("virtio-vsock,port={port},socketURL={}", socket.display())
}

impl SandboxDriver for MacosKrunkitDriver {
    fn runtime(&self) -> &'static str {
        Self::RUNTIME
    }

    fn isolation_tier(&self) -> &'static str {
        Self::ISOLATION_TIER
    }

    fn start_command(&self, spec: &SandboxStartSpec) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .arg("--cpus")
            .arg(spec.cpus.to_string())
            .arg("--memory")
            .arg(spec.memory_mebibytes.to_string())
            .arg("--krun-log-level")
            .arg(DEFAULT_KRUN_LOG_LEVEL);
        let device_args = [
            virtio_block_device(&spec.boot_disk),
            virtio_serial_device(&spec.serial_log),
            virtio_vsock_device(spec.vsock_port, &spec.vsock_socket),
        ];
        for device_arg in device_args {
            command.arg("--device").arg(device_arg);
        }
        command
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COLD_START_BUDGET_MS, DEFAULT_VSOCK_PORT, GVISOR_HOST_UDS_OPEN_FLAG, GVISOR_ISOLATION_TIER,
        GVISOR_RUNTIME, HostVsockBinding, KATA_ISOLATION_TIER, KATA_RUNTIME,
        MACOS_MICROVM_ISOLATION_TIER, MACOS_MICROVM_RUNTIME, MacosKrunkitDriver, SandboxDriver,
        SandboxStartSpec,
    };

    #[test]
    fn linux_runtime_matrix_matches_adr_0009() {
        assert_eq!((KATA_RUNTIME, KATA_ISOLATION_TIER), ("kata", "microvm"));
        assert_eq!(
            (GVISOR_RUNTIME, GVISOR_ISOLATION_TIER),
            ("gvisor", "userspace_kernel")
        );
        assert_eq!(GVISOR_HOST_UDS_OPEN_FLAG, "--host-uds=open");
    }

    #[test]
    fn vsock_binding_keys_listener_and_checks_peer_cid() {
        let binding_a = HostVsockBinding::new("run-a", "binding-1", "fence-1", "peer-a", 101);
        let binding_b = HostVsockBinding::new("run-a", "binding-2", "fence-1", "peer-a", 102);
        let binding_other_run =
            HostVsockBinding::new("run-b", "binding-1", "fence-1", "peer-b", 201);
        assert_eq!(binding_a.listener_key(), ("run-a", "binding-1"));
        assert_ne!(binding_a.listener_key(), binding_b.listener_key());
        assert_ne!(binding_a.listener_key(), binding_other_run.listener_key());
        assert!(binding_a.allows_peer_cid(101));
        assert!(!binding_a.allows_peer_cid(102));
        assert!(!binding_other_run.allows_peer_cid(101));
    }

    #[test]
    fn macos_driver_selects_libkrun_microvm_runtime() {
        let driver = MacosKrunkitDriver::default();
        assert_eq!(driver.runtime(), MACOS_MICROVM_RUNTIME);
        assert_eq!(driver.isolation_tier(), MACOS_MICROVM_ISOLATION_TIER);
        assert_eq!(driver.runtime(), "libkrun");
        assert_eq!(driver.isolation_tier(), "microvm");
        assert_eq!(driver.binary(), std::path::Path::new("krunkit"));
        assert_eq!(COLD_START_BUDGET_MS, 3_000);
    }

    #[test]
    fn start_command_has_vsock_and_no_network_device() {
        let driver = MacosKrunkitDriver::new("/opt/homebrew/bin/krunkit");
        let spec = SandboxStartSpec::new(
            "/var/cache/xfeat/run-a/disk.raw",
            "/var/cache/xfeat/run-a/vsock.sock",
            "/var/cache/xfeat/run-a/serial.log",
        );
        let command = driver.start_command(&spec);
        assert_eq!(command.get_program(), "/opt/homebrew/bin/krunkit");
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "--cpus",
                "1",
                "--memory",
                "512",
                "--krun-log-level",
                "2",
                "--device",
                "virtio-blk,path=/var/cache/xfeat/run-a/disk.raw,format=raw",
                "--device",
                "virtio-serial,logFilePath=/var/cache/xfeat/run-a/serial.log",
                "--device",
                "virtio-vsock,port=5000,socketURL=/var/cache/xfeat/run-a/vsock.sock",
            ]
        );
        assert!(!args.iter().any(|arg| arg.contains("virtio-net")));
        assert_eq!(spec.vsock_port, DEFAULT_VSOCK_PORT);
    }
}

#[cfg(test)]
mod xf24_tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::OnceLock;
    use std::time::Duration;

    use serde_json::Value;

    use super::{
        CA_BUNDLE_ENV_VARS, CA_BUNDLE_MOUNT_PATH, DEFAULT_LAUNCH_CPU_CORES,
        DEFAULT_LAUNCH_MEMORY_MB, DEFAULT_LAUNCH_PIDS_LIMIT, DEFAULT_LAUNCH_TIMEOUT_SEC,
        GVISOR_HOST_GATEWAY_MOUNT_PATH, GvisorDriver, HostSourceKind, HostVsockBinding,
        IsolationTier, KATA_CONTAINERD_RUNTIME, KataDriver, PlatformSandboxDriver,
        PolicyAwareSandboxDriver, ProcessSandboxRunner, SandboxCleanupCommand, SandboxCleanupPlan,
        SandboxDriverConfig, SandboxError, SandboxHostMount, SandboxLaunchPlan,
        SandboxLaunchRequest, SandboxProcess, SandboxRunResult, SandboxRunner,
        VsockAcceptRejection, create_linux_driver, create_linux_driver_for_policy,
        execute_sandbox_plan, parse_sandbox_policy_json, policy_canonical_bytes,
        policy_canonical_sha256_hex, resolve_policy_layers, validate_ca_env_forwarding,
    };
    use xfeat_core::{SandboxPolicy, SandboxRuntime, canonical_policy_sha256_hex};

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, label: &str) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("{label}: {error:?}"),
        }
    }

    fn sandbox_error(result: Result<SandboxLaunchPlan, SandboxError>, label: &str) -> SandboxError {
        match result {
            Ok(plan) => panic!("{label}: expected error, got plan for {}", plan.runtime),
            Err(error) => error,
        }
    }

    fn policy_json(required_tier: &str, with_ca: bool, with_mounts: bool) -> String {
        let isolation = if required_tier.is_empty() {
            String::new()
        } else {
            format!(r#""isolation":{{"required_isolation_tier":"{required_tier}"}},"#)
        };
        let read_only_mounts = if with_mounts {
            r#","read_only_mounts":["/run/xfeat/ca-bundle.pem"]"#
        } else {
            ""
        };
        let bindings = if with_ca {
            r#","secret_proxy_bindings":[{"mode":"ephemeral_ca_mitm","local_upstream_env":"HTTPS_PROXY","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"x-api-key"}]"#
        } else {
            ""
        };
        format!(
            r#"{{{isolation}"filesystem":{{"rootfs_read_only":true,"workspace_mount":{{"path":"/workspace","mode":"rw","ephemeral":true}}{read_only_mounts}}},"network":{{"default":"deny","egress_allowlist":["api.anthropic.com:443"]{bindings}}},"resources":{{"cpu_cores":1,"memory_mb":128,"disk_mb":1024,"max_snapshot_mb":256,"pids_limit":64,"timeout_sec":5,"human_wait_timeout_sec":3600}}}}"#
        )
    }

    fn ca_policy(required_tier: &str) -> SandboxPolicy {
        ok(
            parse_sandbox_policy_json(&policy_json(required_tier, true, true)),
            "CA policy should parse",
        )
    }

    fn base_policy() -> SandboxPolicy {
        ok(
            parse_sandbox_policy_json(&policy_json("", false, false)),
            "base policy should parse",
        )
    }

    fn test_root() -> &'static PathBuf {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        ROOT.get_or_init(|| {
            let root =
                std::env::temp_dir().join(format!("xfeat-xf24-tests-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            if let Err(error) = fs::create_dir_all(root.join("rootfs")) {
                panic!("cannot create test rootfs: {error}");
            }
            if let Err(error) = fs::write(root.join("ca-bundle.pem"), b"XF24-CA-BUNDLE\n") {
                panic!("cannot create test CA file: {error}");
            }
            root
        })
    }

    fn request(run_id: &str) -> SandboxLaunchRequest {
        let root = test_root();
        SandboxLaunchRequest {
            run_id: run_id.to_string(),
            fencing_token: "42".to_string(),
            rootfs: root.join("rootfs"),
            work_directory: root.join(format!("work-{run_id}")),
            command: vec!["/xf5-probe".to_string(), "tcp4:5432".to_string()],
            uid: 1000,
            gid: 1000,
            ca_bundle_source: Some(root.join("ca-bundle.pem")),
            read_only_mount_sources: BTreeMap::new(),
            host_gateway_directory: None,
        }
    }

    #[test]
    fn core_and_sandbox_canonical_hash_are_identical() {
        let policy = ca_policy("userspace_kernel");
        assert_eq!(
            ok(policy_canonical_bytes(&policy), "sandbox canonical bytes"),
            ok(
                xfeat_core::canonical_policy_bytes(&policy),
                "core canonical bytes"
            )
        );
        assert_eq!(
            ok(
                policy_canonical_sha256_hex(&policy),
                "sandbox canonical hash"
            ),
            ok(canonical_policy_sha256_hex(&policy), "core canonical hash")
        );
        assert_eq!(
            ok(policy_canonical_sha256_hex(&policy), "sandbox hash").len(),
            64
        );
    }

    #[test]
    fn factory_validates_full_effective_policy() {
        let config = SandboxDriverConfig::default();
        let binding = match serde_json::from_value(serde_json::json!({
            "mode": "ephemeral_ca_mitm",
            "local_upstream_env": "HTTPS_PROXY",
            "secret_id": "0193f1a0-7000-7000-8000-000000000002",
            "upstream_url": "https://api.anthropic.com:443",
            "inject_header": "x-api-key"
        })) {
            Ok(binding) => binding,
            Err(error) => panic!("binding fixture: {error}"),
        };
        let invalid_effective_policy = SandboxPolicy {
            filesystem: Some(xfeat_core::FilesystemPolicy {
                rootfs_read_only: Some(true),
                ..xfeat_core::FilesystemPolicy::default()
            }),
            network: Some(xfeat_core::NetworkPolicy {
                default: Some(xfeat_core::NetworkDefault::Deny),
                egress_allowlist: None,
                secret_proxy_bindings: Some(vec![binding]),
            }),
            ..SandboxPolicy::default()
        };
        let rejected = create_linux_driver_for_policy("gvisor", &invalid_effective_policy, &config);
        assert!(rejected.is_err());
        if let Err(error) = rejected {
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
    }

    #[test]
    fn sandbox_policy_parser_and_layer_validation_are_explicit() {
        let duplicate = parse_sandbox_policy_json(
            r#"{"network":{"egress_allowlist":["a.example:443"],"egress_allowlist":["b.example:443"]}}"#,
        );
        assert!(duplicate.is_err());
        if let Err(error) = duplicate {
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
        let unknown_tier =
            parse_sandbox_policy_json(r#"{"isolation":{"required_isolation_tier":"host_direct"}}"#);
        assert!(unknown_tier.is_err());
        let invalid_layer = resolve_policy_layers(&[
            base_policy(),
            ok(
                parse_sandbox_policy_json(r#"{"isolation":{}}"#),
                "valid layer",
            ),
        ]);
        assert!(invalid_layer.is_ok());

        let bad_layer = SandboxPolicy {
            version: 2,
            ..SandboxPolicy::default()
        };
        let rejected = resolve_policy_layers(&[base_policy(), bad_layer]);
        assert!(rejected.is_err());
        if let Err(error) = rejected {
            assert_eq!(error.code(), "UNSUPPORTED_SANDBOX_POLICY_VERSION");
        }

        let missing_ca_mount =
            parse_sandbox_policy_json(&policy_json("userspace_kernel", true, false));
        assert!(missing_ca_mount.is_err());
        if let Err(error) = missing_ca_mount {
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
    }

    #[test]
    fn factory_maps_supported_runtimes_and_rejects_unknown_or_forbidden_inputs() {
        let config = SandboxDriverConfig::default();
        let kata = ok(create_linux_driver("kata", None, &config), "kata selection");
        assert_eq!(kata.runtime(), "kata");
        assert_eq!(kata.isolation_tier(), "microvm");
        assert_eq!(kata.runtime_kind(), SandboxRuntime::Kata);
        assert_eq!(kata.isolation_tier_kind(), IsolationTier::Microvm);
        assert!(matches!(kata, PlatformSandboxDriver::Kata(_)));

        let gvisor = ok(
            create_linux_driver("gvisor", Some("userspace_kernel"), &config),
            "gvisor selection",
        );
        assert_eq!(gvisor.runtime(), "gvisor");
        assert_eq!(gvisor.isolation_tier(), "userspace_kernel");
        assert_eq!(gvisor.runtime_kind(), SandboxRuntime::Gvisor);
        assert_eq!(gvisor.isolation_tier_kind(), IsolationTier::UserspaceKernel);
        assert!(matches!(gvisor, PlatformSandboxDriver::Gvisor(_)));

        assert!(
            ok(
                create_linux_driver("kata", Some("userspace_kernel"), &config),
                "kata also satisfies userspace_kernel"
            )
            .runtime()
                == "kata"
        );

        for (runtime, expected_code) in [
            ("libkrun", "UNSUPPORTED_SANDBOX_RUNTIME"),
            ("docker_sandbox", "UNSUPPORTED_SANDBOX_RUNTIME"),
            ("podman_microvm", "UNSUPPORTED_SANDBOX_RUNTIME"),
            ("windows_whp", "UNSUPPORTED_SANDBOX_RUNTIME"),
            ("runc", "UNKNOWN_SANDBOX_RUNTIME"),
            ("host_direct", "UNKNOWN_SANDBOX_RUNTIME"),
            ("KATA", "UNKNOWN_SANDBOX_RUNTIME"),
            ("", "UNKNOWN_SANDBOX_RUNTIME"),
        ] {
            let error = match create_linux_driver(runtime, None, &config) {
                Ok(_) => panic!("runtime {runtime:?} must be rejected"),
                Err(error) => error,
            };
            assert_eq!(error.code(), expected_code, "runtime {runtime:?}");
        }

        for tier in ["host_direct", "runc", "KATA", "MicroVM", "", "bogus"] {
            let error = match create_linux_driver("kata", Some(tier), &config) {
                Ok(_) => panic!("tier {tier:?} must be rejected"),
                Err(error) => error,
            };
            assert_eq!(error.code(), "UNKNOWN_ISOLATION_TIER", "tier {tier:?}");
        }

        let incompatible = create_linux_driver("gvisor", Some("microvm"), &config);
        assert!(incompatible.is_err());
        if let Err(error) = incompatible {
            assert_eq!(error.code(), "SANDBOX_DRIVER_TIER_INCOMPATIBLE");
        }
        let incompatible_policy =
            create_linux_driver_for_policy("gvisor", &ca_policy("microvm"), &config);
        assert!(incompatible_policy.is_err());
        if let Err(error) = incompatible_policy {
            assert_eq!(error.code(), "SANDBOX_DRIVER_TIER_INCOMPATIBLE");
        }
        let forbidden = create_linux_driver_for_policy("runc", &base_policy(), &config);
        assert!(forbidden.is_err());
        if let Err(error) = forbidden {
            assert_eq!(error.code(), "UNKNOWN_SANDBOX_RUNTIME");
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialized_ca_bundle_is_accepted_as_private_launch_source() {
        use std::os::unix::fs::PermissionsExt;

        let authority = match xfeat_secrets::RunCaAuthority::generate() {
            Ok(authority) => authority,
            Err(error) => panic!("run CA generation failed: {error}"),
        };
        let ca_directory = test_root().join("materialized-ca");
        let _ = fs::remove_dir_all(&ca_directory);
        let bundle =
            match xfeat_secrets::materialize_ca_bundle(&ca_directory, authority.ca_bundle_pem()) {
                Ok(bundle) => bundle,
                Err(error) => panic!("CA materialization failed: {error}"),
            };
        assert_eq!(bundle.path(), ca_directory.join("ca-bundle.pem"));
        let directory_metadata = match fs::symlink_metadata(&ca_directory) {
            Ok(metadata) => metadata,
            Err(error) => panic!("CA directory metadata failed: {error}"),
        };
        assert_eq!(directory_metadata.permissions().mode() & 0o777, 0o700);
        let file_metadata = match fs::symlink_metadata(bundle.path()) {
            Ok(metadata) => metadata,
            Err(error) => panic!("CA file metadata failed: {error}"),
        };
        assert_eq!(file_metadata.permissions().mode() & 0o777, 0o600);
        let content = match fs::read_to_string(bundle.path()) {
            Ok(content) => content,
            Err(error) => panic!("CA bundle read failed: {error}"),
        };
        assert!(content.contains("-----BEGIN CERTIFICATE-----"));

        let policy = ca_policy("microvm");
        let mut launch_request = request("materialized-ca");
        launch_request.ca_bundle_source = Some(bundle.path().to_path_buf());
        let kata_plan = ok(
            KataDriver::new("/run/xfeat/containerd.sock", "xf24-ns")
                .with_ctr_binary("/usr/bin/ctr")
                .plan_launch(&policy, &launch_request),
            "Kata plan with materialized CA",
        );
        let expected_ca = bundle.path().to_string_lossy().into_owned();
        assert!(kata_plan.arguments.iter().any(|argument| {
            argument
                == &format!(
                    "type=bind,src={expected_ca},dst={CA_BUNDLE_MOUNT_PATH},options=rbind:ro"
                )
        }));
        let gvisor_policy = ca_policy("userspace_kernel");
        let gvisor_plan = ok(
            GvisorDriver::new("/work/gvisor/runsc").plan_launch(&gvisor_policy, &launch_request),
            "gVisor plan with materialized CA",
        );
        let config: Value = ok(
            serde_json::from_str(&gvisor_plan.files[0].content),
            "gVisor OCI config with materialized CA",
        );
        assert!(config["mounts"].as_array().is_some_and(|mounts| {
            mounts.iter().any(|mount| {
                mount["destination"] == CA_BUNDLE_MOUNT_PATH
                    && mount["source"] == expected_ca.as_str()
                    && mount["options"]
                        .as_array()
                        .is_some_and(|options| options.iter().any(|option| option == "ro"))
            })
        }));
        let bundle_path = bundle.path().to_path_buf();
        if let Err(error) = bundle.cleanup() {
            panic!("CA bundle cleanup failed: {error}");
        }
        assert!(!bundle_path.exists());
        assert!(!ca_directory.exists());
    }

    #[test]
    fn kata_plan_enforces_policy_runtime_limits_ca_and_cleanup() {
        let policy = ca_policy("microvm");
        let driver = KataDriver::new("/run/xfeat/containerd.sock", "xf24-ns")
            .with_ctr_binary("/usr/bin/ctr");
        let launch_request = request("run-kata-1");
        let policy_hash = ok(policy_canonical_sha256_hex(&policy), "policy hash");
        let expected_name = format!("xfeat-sandbox-run-kata-1-42-{}", &policy_hash[..8]);
        let expected_rootfs = launch_request.rootfs.to_string_lossy().into_owned();
        let expected_ca = launch_request
            .ca_bundle_source
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let plan = ok(driver.plan_launch(&policy, &launch_request), "kata plan");
        assert_eq!(plan.runtime, "kata");
        assert_eq!(plan.isolation_tier, "microvm");
        assert_eq!(plan.program, PathBuf::from("/usr/bin/ctr"));
        assert_eq!(plan.container_name, expected_name);
        assert_eq!(plan.cleanup.container_name, plan.container_name);
        assert!(plan.cleanup.matches_labels(&plan.labels));
        let neighbor = BTreeMap::from([
            ("xfeat.managed_by".to_string(), "xfeat".to_string()),
            ("xfeat.run_id".to_string(), "neighbor".to_string()),
        ]);
        assert!(!plan.cleanup.matches_labels(&neighbor));
        assert_eq!(
            plan.labels.get("xfeat.policy_sha256"),
            Some(&ok(policy_canonical_sha256_hex(&policy), "policy hash"))
        );
        assert_eq!(plan.cpu_cores, 1);
        assert_eq!(plan.memory_mb, 128);
        assert_eq!(plan.pids_limit, 64);
        assert_eq!(plan.timeout_sec, 5);
        assert_eq!(plan.workspace_path, "/workspace");
        assert_eq!(plan.network_default, "deny");
        assert!(plan.read_only_rootfs);
        assert_eq!(
            plan.read_only_mounts,
            vec![CA_BUNDLE_MOUNT_PATH.to_string()]
        );
        assert!(plan.requires_ca_bundle);
        for variable in CA_BUNDLE_ENV_VARS {
            assert_eq!(
                plan.environment.get(variable).map(String::as_str),
                Some(CA_BUNDLE_MOUNT_PATH)
            );
            assert!(plan.arguments.windows(2).any(|pair| pair[0] == "--env"
                && pair[1] == format!("{variable}={CA_BUNDLE_MOUNT_PATH}")));
        }
        for expected in [
            "-a",
            "/run/xfeat/containerd.sock",
            "-n",
            "xf24-ns",
            "run",
            "--rm",
            "--runtime",
            KATA_CONTAINERD_RUNTIME,
            "--rootfs",
            &expected_rootfs,
            "--read-only",
            "--memory-limit",
            "134217728",
            "--cpus",
            "1",
            "--pids-limit",
            "64",
        ] {
            assert!(
                plan.arguments.iter().any(|argument| argument == expected),
                "missing {expected} in {:?}",
                plan.arguments
            );
        }
        assert!(plan.arguments.iter().any(|argument| {
            argument == "type=tmpfs,src=tmpfs,dst=/workspace,options=rw:nosuid:nodev:size=64m"
        }));
        assert!(plan.arguments.iter().any(|argument| {
            argument
                == &format!(
                    "type=bind,src={expected_ca},dst=/run/xfeat/ca-bundle.pem,options=rbind:ro"
                )
        }));
        for forbidden in [
            "--net-host",
            "--privileged",
            "--network=host",
            "runc",
            "host_direct",
        ] {
            assert!(!plan.arguments.iter().any(|argument| argument == forbidden));
        }
        assert_eq!(plan.cleanup.commands.len(), 3);
        assert_eq!(
            plan.cleanup.commands[0].arguments[4..],
            ["task", "kill", "-f", expected_name.as_str()]
        );
        assert_eq!(
            plan.cleanup.commands[1].arguments[4..],
            ["task", "delete", "-f", expected_name.as_str()]
        );
        assert_eq!(
            plan.cleanup.commands[2].arguments[4..],
            ["container", "delete", "-f", expected_name.as_str()]
        );
        assert_eq!(
            plan.cleanup.remove_paths,
            vec![launch_request.work_directory.clone()]
        );

        let second = ok(driver.plan_launch(&policy, &launch_request), "second plan");
        assert_eq!(
            plan, second,
            "launch and cleanup plans must be deterministic"
        );
    }

    #[test]
    fn gvisor_plan_enforces_policy_runtime_limits_ca_config_and_cleanup() {
        let policy = ca_policy("userspace_kernel");
        let driver = GvisorDriver::new("/work/gvisor/runsc");
        let launch_request = request("run-gvisor-1");
        let policy_hash = ok(policy_canonical_sha256_hex(&policy), "policy hash");
        let expected_name = format!("xfeat-sandbox-run-gvisor-1-42-{}", &policy_hash[..8]);
        let expected_rootfs = launch_request.rootfs.to_string_lossy().into_owned();
        let expected_ca = launch_request
            .ca_bundle_source
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let expected_work = launch_request.work_directory.to_string_lossy().into_owned();
        let plan = ok(driver.plan_launch(&policy, &launch_request), "gvisor plan");
        assert_eq!(plan.runtime, "gvisor");
        assert_eq!(plan.isolation_tier, "userspace_kernel");
        assert_eq!(plan.program, PathBuf::from("/work/gvisor/runsc"));
        assert_eq!(plan.container_name, expected_name);
        assert!(
            plan.arguments
                .iter()
                .any(|argument| argument == "--network=none")
        );
        assert!(
            !plan
                .arguments
                .iter()
                .any(|argument| argument == "--ignore-cgroups")
        );
        assert!(
            !plan
                .arguments
                .iter()
                .any(|argument| argument == "--host-uds=open")
        );
        assert!(
            plan.arguments.windows(2).any(|pair| {
                pair[0] == "-bundle" && pair[1] == format!("{expected_work}/bundle")
            })
        );
        assert_eq!(plan.directories.len(), 2);
        assert_eq!(plan.files.len(), 1);
        assert_eq!(
            plan.files[0].path,
            PathBuf::from(&expected_work).join("bundle/config.json")
        );
        let config: Value = ok(
            serde_json::from_str(&plan.files[0].content),
            "gvisor OCI config JSON",
        );
        assert_eq!(config["root"]["readonly"], true);
        assert_eq!(config["root"]["path"], expected_rootfs.as_str());
        assert_eq!(config["linux"]["resources"]["memory"]["limit"], 134217728);
        assert_eq!(config["linux"]["resources"]["cpu"]["quota"], 100000);
        assert_eq!(config["linux"]["resources"]["cpu"]["period"], 100000);
        assert_eq!(config["linux"]["resources"]["pids"]["limit"], 64);
        let mounts = match config["mounts"].as_array() {
            Some(mounts) => mounts,
            None => panic!("mounts must be an array"),
        };
        assert!(mounts.iter().any(|mount| {
            mount["destination"] == "/workspace"
                && mount["type"] == "tmpfs"
                && mount["options"]
                    .as_array()
                    .is_some_and(|options| options.iter().any(|option| option == "rw"))
        }));
        assert!(mounts.iter().any(|mount| {
            mount["destination"] == CA_BUNDLE_MOUNT_PATH
                && mount["type"] == "bind"
                && mount["source"] == expected_ca.as_str()
                && mount["options"]
                    .as_array()
                    .is_some_and(|options| options.iter().any(|option| option == "ro"))
        }));
        let env = match config["process"]["env"].as_array() {
            Some(env) => env,
            None => panic!("process env must be an array"),
        };
        for variable in CA_BUNDLE_ENV_VARS {
            let expected = format!("{variable}={CA_BUNDLE_MOUNT_PATH}");
            assert!(
                env.iter()
                    .any(|entry| entry.as_str() == Some(expected.as_str()))
            );
        }
        assert_eq!(config["annotations"]["xfeat.run_id"], "run-gvisor-1");
        assert_eq!(config["annotations"]["xfeat.fencing_token"], "42");
        assert_eq!(plan.cleanup.commands.len(), 2);
        assert_eq!(plan.cleanup.commands[0].arguments[1], "kill");
        assert_eq!(plan.cleanup.commands[1].arguments[1], "delete");
        assert_eq!(
            plan.cleanup.remove_paths,
            vec![launch_request.work_directory.clone()]
        );
        assert_eq!(
            plan.cleanup.ownership_file,
            Some(PathBuf::from(&expected_work).join("bundle/config.json"))
        );
        assert!(plan.cleanup.ownership_check.is_none());
        assert!(plan.cleanup.absence_check.is_some());

        let mut host_gateway_request = request("run-gvisor-gw");
        let gateway_directory = host_gateway_request.work_directory.join("host");
        if let Err(error) = fs::create_dir_all(&gateway_directory) {
            panic!("cannot create gateway directory: {error}");
        }
        host_gateway_request.host_gateway_directory = Some(gateway_directory.clone());
        let gateway_plan = ok(
            driver.plan_launch(&policy, &host_gateway_request),
            "gvisor gateway plan",
        );
        assert!(
            gateway_plan
                .arguments
                .iter()
                .any(|argument| argument == "--host-uds=open")
        );
        let gateway_config: Value = ok(
            serde_json::from_str(&gateway_plan.files[0].content),
            "gateway OCI config",
        );
        assert!(
            gateway_config["mounts"]
                .as_array()
                .is_some_and(|mounts| mounts.iter().any(|mount| {
                    mount["destination"] == GVISOR_HOST_GATEWAY_MOUNT_PATH
                        && mount["source"] == gateway_directory.to_string_lossy().as_ref()
                        && mount["options"]
                            .as_array()
                            .is_some_and(|options| options.iter().any(|option| option == "ro"))
                }))
        );
    }

    #[test]
    fn plans_use_documented_safe_defaults_without_silent_unbounded_limits() {
        let policy = SandboxPolicy::default();
        let kata_plan = ok(
            KataDriver::new("/run/containerd.sock", "xfeat")
                .plan_launch(&policy, &request("default-kata")),
            "default kata plan",
        );
        let gvisor_plan = ok(
            GvisorDriver::new("runsc").plan_launch(&policy, &request("default-gvisor")),
            "default gvisor plan",
        );
        for plan in [&kata_plan, &gvisor_plan] {
            assert_eq!(plan.cpu_cores, DEFAULT_LAUNCH_CPU_CORES);
            assert_eq!(plan.memory_mb, DEFAULT_LAUNCH_MEMORY_MB);
            assert_eq!(plan.pids_limit, DEFAULT_LAUNCH_PIDS_LIMIT);
            assert_eq!(plan.timeout_sec, DEFAULT_LAUNCH_TIMEOUT_SEC);
            assert_eq!(plan.workspace_path, "/workspace");
            assert_eq!(plan.network_default, "deny");
            assert!(plan.read_only_rootfs);
            assert!(!plan.requires_ca_bundle);
            assert!(plan.environment.is_empty());
            assert_eq!(plan.read_only_mounts, Vec::<String>::new());
        }
        assert!(
            kata_plan
                .arguments
                .windows(2)
                .any(|pair| pair[0] == "--memory-limit" && pair[1] == "536870912")
        );
        assert!(
            gvisor_plan
                .arguments
                .iter()
                .any(|argument| argument == "--network=none")
        );
        let config: Value = ok(
            serde_json::from_str(&gvisor_plan.files[0].content),
            "default config",
        );
        assert_eq!(config["root"]["readonly"], true);
        assert_eq!(config["linux"]["resources"]["pids"]["limit"], 64);
        assert_eq!(config["linux"]["resources"]["memory"]["limit"], 536870912);
    }

    #[test]
    fn plan_launch_rejects_invalid_policy_tier_ca_and_mount_requests() {
        let driver = GvisorDriver::new("runsc");
        let invalid_version = SandboxPolicy {
            version: 2,
            ..SandboxPolicy::default()
        };
        let error = sandbox_error(
            driver.plan_launch(&invalid_version, &request("bad-version")),
            "version",
        );
        assert_eq!(error.code(), "UNSUPPORTED_SANDBOX_POLICY_VERSION");

        let invalid_upstream = SandboxPolicy::from_json_str(
            r#"{"network":{"secret_proxy_bindings":[{"mode":"base_url_rewrite","local_upstream_env":"API_URL","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"http://api.example.com/path","inject_header":"x-api-key"}]}}"#,
        );
        assert!(invalid_upstream.is_err());

        let mut ca_missing_source = request("ca-missing-source");
        ca_missing_source.ca_bundle_source = None;
        let error = sandbox_error(
            driver.plan_launch(&ca_policy("userspace_kernel"), &ca_missing_source),
            "missing CA source",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let mut mount_missing_source = request("mount-missing-source");
        mount_missing_source.ca_bundle_source = None;
        let ca_mount_policy = ok(
            parse_sandbox_policy_json(&policy_json("", false, true)),
            "CA mount policy",
        );
        let error = sandbox_error(
            driver.plan_launch(&ca_mount_policy, &mount_missing_source),
            "missing CA source for declared mount",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let policy_with_extra_mount = ok(
            parse_sandbox_policy_json(
                r#"{"filesystem":{"rootfs_read_only":true,"read_only_mounts":["/data"]}}"#,
            ),
            "policy with extra mount",
        );
        let error = sandbox_error(
            driver.plan_launch(&policy_with_extra_mount, &request("extra-mount")),
            "missing arbitrary mount source",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let error = sandbox_error(
            driver.plan_launch(&ca_policy("microvm"), &request("tier-mismatch")),
            "gvisor with microvm tier",
        );
        assert_eq!(error.code(), "SANDBOX_DRIVER_TIER_INCOMPATIBLE");

        let invalid_run_id = request("bad/run");
        let error = sandbox_error(
            driver.plan_launch(&base_policy(), &invalid_run_id),
            "bad run id",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let mut missing_command = request("empty-command");
        missing_command.command.clear();
        let error = sandbox_error(
            driver.plan_launch(&base_policy(), &missing_command),
            "empty command",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let rootfs_false = SandboxPolicy {
            filesystem: Some(xfeat_core::FilesystemPolicy {
                rootfs_read_only: Some(false),
                ..xfeat_core::FilesystemPolicy::default()
            }),
            ..SandboxPolicy::default()
        };
        let error = sandbox_error(
            driver.plan_launch(&rootfs_false, &request("rootfs-false")),
            "rootfs false",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
    }

    #[test]
    fn plan_validation_rejects_missing_ca_env_and_prohibited_flags() {
        let policy = ca_policy("userspace_kernel");
        let plan = ok(
            GvisorDriver::new("runsc").plan_launch(&policy, &request("ca-env")),
            "plan",
        );
        for variable in CA_BUNDLE_ENV_VARS {
            let mut environment = plan.environment.clone();
            environment.remove(variable);
            let error = match validate_ca_env_forwarding(&environment) {
                Ok(()) => panic!("missing {variable} must be rejected"),
                Err(error) => error,
            };
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
        let mut missing = plan.clone();
        missing.environment.remove("SSL_CERT_FILE");
        assert!(missing.validate().is_err());

        let mut no_mount = plan.clone();
        no_mount.read_only_mounts.clear();
        assert!(no_mount.validate().is_err());

        let mut writable = plan.clone();
        writable.read_only_rootfs = false;
        assert!(writable.validate().is_err());

        let name_index = match plan
            .arguments
            .iter()
            .position(|argument| argument == &plan.container_name)
        {
            Some(index) => index,
            None => panic!("plan must contain container name"),
        };
        for bad_argument in [
            "--privileged",
            "--privileged=true",
            "--net-host",
            "--network=host",
            "--network=host=true",
            "--ignore-cgroups",
            "--ignore-cgroups=true",
            "runc",
            "host_direct",
        ] {
            let mut bad = plan.clone();
            bad.arguments.insert(name_index, bad_argument.to_string());
            assert!(
                bad.validate().is_err(),
                "driver argument {bad_argument:?} must be rejected"
            );
        }
        let mut writable_config = plan.clone();
        writable_config.files[0].content = writable_config.files[0]
            .content
            .replace("\"readonly\": true", "\"readonly\": false");
        assert!(writable_config.validate().is_err());
        let mut limit_mismatch = plan.clone();
        limit_mismatch.files[0].content = limit_mismatch.files[0]
            .content
            .replace("\"limit\": 134217728", "\"limit\": 999");
        assert!(limit_mismatch.validate().is_err());
        let mut bad_remove = plan.clone();
        bad_remove.cleanup.remove_paths = vec![PathBuf::from("/")];
        assert!(bad_remove.validate().is_err());
        let mut bad_cleanup_name = plan.clone();
        bad_cleanup_name.cleanup.container_name = "other".to_string();
        assert!(bad_cleanup_name.validate().is_err());
        let mut bad_cleanup_label = plan.clone();
        if let Some(value) = bad_cleanup_label.cleanup.labels.get_mut("xfeat.run_id") {
            *value = "neighbor".to_string();
        }
        assert!(bad_cleanup_label.validate().is_err());
        for runtime in ["host_direct", "runc", "kata"] {
            let mut bad_runtime = plan.clone();
            bad_runtime.runtime = runtime.to_string();
            assert!(bad_runtime.validate().is_err(), "runtime {runtime:?}");
        }
    }

    #[test]
    fn kata_plan_validation_rejects_mutated_driver_arguments() {
        let policy = ca_policy("microvm");
        let driver = KataDriver::new("/run/xfeat/containerd.sock", "xf24-ns");
        let plan = ok(
            driver.plan_launch(&policy, &request("kata-mutation")),
            "kata plan",
        );
        let name_index = match plan
            .arguments
            .iter()
            .position(|argument| argument == &plan.container_name)
        {
            Some(index) => index,
            None => panic!("kata plan must contain container name"),
        };
        for bad_argument in [
            "--privileged=true",
            "--network=host=true",
            "--ignore-cgroups=true",
            "runc",
        ] {
            let mut bad = plan.clone();
            bad.arguments.insert(name_index, bad_argument.to_string());
            assert!(bad.validate().is_err(), "{bad_argument} must be rejected");
        }
        let mut bad_memory = plan.clone();
        let memory_index = match bad_memory
            .arguments
            .iter()
            .position(|argument| argument == "--memory-limit")
        {
            Some(index) => index,
            None => panic!("memory flag must exist"),
        };
        bad_memory.arguments[memory_index + 1] = "1".to_string();
        assert!(bad_memory.validate().is_err());
        let mut missing_read_only = plan.clone();
        missing_read_only
            .arguments
            .retain(|argument| argument != "--read-only");
        assert!(missing_read_only.validate().is_err());
    }

    #[test]
    fn guest_command_tokens_are_not_treated_as_driver_flags() {
        let policy = base_policy();
        let kata_driver = KataDriver::new("/run/containerd.sock", "xfeat");
        let mut kata_request = request("guest-tokens-kata");
        kata_request.command = vec![
            "/xf5-probe".to_string(),
            "runc".to_string(),
            "--privileged".to_string(),
        ];
        let kata_plan = ok(
            kata_driver.plan_launch(&policy, &kata_request),
            "kata guest token plan",
        );
        assert!(kata_plan.validate().is_ok());
        let tail = &kata_plan.arguments[kata_plan.arguments.len() - 2..];
        assert_eq!(tail, ["runc", "--privileged"]);

        let gvisor_driver = GvisorDriver::new("runsc");
        let mut gvisor_request = request("guest-tokens-gvisor");
        gvisor_request.command = vec![
            "/xf5-probe".to_string(),
            "runc".to_string(),
            "--privileged".to_string(),
        ];
        let gvisor_plan = ok(
            gvisor_driver.plan_launch(&policy, &gvisor_request),
            "gvisor guest token plan",
        );
        assert!(gvisor_plan.validate().is_ok());
        let config: Value = ok(
            serde_json::from_str(&gvisor_plan.files[0].content),
            "gvisor config",
        );
        assert_eq!(config["process"]["args"][1], "runc");
        assert_eq!(config["process"]["args"][2], "--privileged");
    }

    #[test]
    fn host_paths_and_sources_reject_unsafe_or_conflicting_paths() {
        let driver = GvisorDriver::new("runsc");
        let policy = base_policy();
        for (field, bad) in [
            ("root", PathBuf::from("/")),
            ("relative", PathBuf::from("work/run")),
            ("dotdot", PathBuf::from("/var/cache/xfeat/../escape")),
            ("dot", PathBuf::from("/var/cache/./xfeat")),
            ("comma", PathBuf::from("/var/cache/xfeat,evil")),
        ] {
            let mut bad_request = request(&format!("bad-path-{field}"));
            bad_request.work_directory = bad;
            let error = sandbox_error(driver.plan_launch(&policy, &bad_request), field);
            assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST", "{field}");
        }
        let mut missing_rootfs = request("missing-rootfs");
        missing_rootfs.rootfs = test_root().join("missing-rootfs");
        let error = sandbox_error(
            driver.plan_launch(&policy, &missing_rootfs),
            "missing rootfs",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let mut overlap = request("overlap");
        overlap.work_directory = overlap.rootfs.join("work");
        let error = sandbox_error(driver.plan_launch(&policy, &overlap), "overlap");
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        #[cfg(unix)]
        {
            let symlink_path = test_root().join("ca-symlink.pem");
            let _ = fs::remove_file(&symlink_path);
            if let Err(error) =
                std::os::unix::fs::symlink(test_root().join("ca-bundle.pem"), &symlink_path)
            {
                panic!("cannot create symlink fixture: {error}");
            }
            let mut symlink_request = request("symlink-ca");
            symlink_request.ca_bundle_source = Some(symlink_path);
            let error = sandbox_error(driver.plan_launch(&policy, &symlink_request), "symlink CA");
            assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");
        }

        let mut directory_ca = request("directory-ca");
        directory_ca.ca_bundle_source = Some(test_root().join("rootfs"));
        let error = sandbox_error(
            driver.plan_launch(&ca_policy("userspace_kernel"), &directory_ca),
            "directory CA",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");

        let mut gateway_outside = request("gateway-outside");
        let outside = test_root().join("gateway-outside-dir");
        if let Err(error) = fs::create_dir_all(&outside) {
            panic!("cannot create gateway dir: {error}");
        }
        gateway_outside.host_gateway_directory = Some(outside);
        let error = sandbox_error(
            driver.plan_launch(&policy, &gateway_outside),
            "gateway outside work directory",
        );
        assert_eq!(error.code(), "INVALID_SANDBOX_LAUNCH_REQUEST");
    }

    #[test]
    fn cleanup_runner_verifies_labels_failures_and_absence() {
        let root = test_root().join("cleanup-cases");
        if let Err(error) = fs::create_dir_all(&root) {
            panic!("cannot create cleanup root: {error}");
        }
        let labels = BTreeMap::from([
            ("xfeat.managed_by".to_string(), "xfeat".to_string()),
            ("xfeat.run_id".to_string(), "run".to_string()),
        ]);
        let make_cleanup = |name: &str,
                            ownership_script: &str,
                            absence_script: &str,
                            command_script: &str,
                            work: &Path| {
            let ownership_file = work.join("config.json");
            let _ = fs::create_dir_all(work);
            if let Err(error) = fs::write(
                &ownership_file,
                serde_json::to_string(&serde_json::json!({
                    "annotations": labels
                }))
                .unwrap_or_default(),
            ) {
                panic!("cannot write ownership file: {error}");
            }
            SandboxCleanupPlan {
                container_name: name.to_string(),
                labels: labels.clone(),
                ownership_check: Some(SandboxCleanupCommand {
                    program: PathBuf::from("/bin/sh"),
                    arguments: vec!["-c".to_string(), ownership_script.to_string()],
                }),
                ownership_file: Some(ownership_file),
                commands: vec![SandboxCleanupCommand {
                    program: PathBuf::from("/bin/sh"),
                    arguments: vec!["-c".to_string(), command_script.to_string()],
                }],
                absence_check: Some(SandboxCleanupCommand {
                    program: PathBuf::from("/bin/sh"),
                    arguments: vec!["-c".to_string(), absence_script.to_string()],
                }),
                remove_paths: vec![work.to_path_buf()],
            }
        };
        let runner = ProcessSandboxRunner::new();

        let mismatch_work = root.join("mismatch");
        let mismatch = make_cleanup(
            "xfeat-sandbox-mismatch",
            "echo wrong-labels",
            "echo xfeat-sandbox-mismatch",
            "exit 0",
            &mismatch_work,
        );
        let error = match runner.cleanup(&mismatch) {
            Ok(()) => panic!("ownership mismatch must fail closed"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_CLEANUP_FAILED");
        assert!(
            mismatch_work.exists(),
            "work dir must remain on ownership mismatch"
        );

        let failure_work = root.join("failure");
        let failure = make_cleanup(
            "xfeat-sandbox-failure",
            "echo xfeat.run_id=run xfeat.managed_by=xfeat xfeat-sandbox-failure",
            "echo xfeat-sandbox-failure",
            "exit 1",
            &failure_work,
        );
        let error = match runner.cleanup(&failure) {
            Ok(()) => panic!("failed cleanup with resource present must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_CLEANUP_FAILED");
        assert!(failure_work.exists());

        let missing_work = root.join("missing-binary");
        let missing = SandboxCleanupPlan {
            container_name: "xfeat-sandbox-missing".to_string(),
            labels: labels.clone(),
            ownership_check: Some(SandboxCleanupCommand {
                program: PathBuf::from("/nonexistent/xfeat-cleanup-check"),
                arguments: vec![],
            }),
            ownership_file: None,
            commands: vec![SandboxCleanupCommand {
                program: PathBuf::from("/nonexistent/xfeat-cleanup"),
                arguments: vec!["xfeat-sandbox-missing".to_string()],
            }],
            absence_check: Some(SandboxCleanupCommand {
                program: PathBuf::from("/bin/sh"),
                arguments: vec!["-c".to_string(), "echo xfeat-sandbox-missing".to_string()],
            }),
            remove_paths: vec![missing_work.clone()],
        };
        let error = match runner.cleanup(&missing) {
            Ok(()) => panic!("missing cleanup binary must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_CLEANUP_FAILED");

        let absent_work = root.join("absent");
        if let Err(error) = fs::create_dir_all(&absent_work) {
            panic!("cannot create absent dir: {error}");
        }
        let absent = make_cleanup(
            "xfeat-sandbox-absent",
            "echo wrong-labels",
            "echo xfeat-sandbox-neighbor",
            "exit 1",
            &absent_work,
        );
        ok(runner.cleanup(&absent), "already-absent cleanup");
        ok(runner.cleanup(&absent), "idempotent absent cleanup");
        assert!(!absent_work.exists());
    }

    #[test]
    fn vsock_binding_authorizes_every_accept_and_rejects_neighbors() {
        let binding = HostVsockBinding::new("run-a", "binding-1", "fence-1", "peer-a", 101);
        assert_eq!(binding.authorize_accept(101, "fence-1", "peer-a"), Ok(()));
        assert_eq!(
            binding.authorize_accept(102, "fence-1", "peer-a"),
            Err(VsockAcceptRejection::PeerCid)
        );
        assert_eq!(
            binding.authorize_accept(101, "stale", "peer-a"),
            Err(VsockAcceptRejection::FencingToken)
        );
        assert_eq!(
            binding.authorize_accept(101, "fence-1", "peer-b"),
            Err(VsockAcceptRejection::PeerIdentity)
        );
        let neighbor = HostVsockBinding::new("run-b", "binding-1", "fence-1", "peer-b", 101);
        assert_ne!(binding.listener_key(), neighbor.listener_key());
        assert_eq!(
            neighbor.authorize_accept(101, "fence-1", "peer-a"),
            Err(VsockAcceptRejection::PeerIdentity)
        );
    }

    #[derive(Debug, Clone, Copy)]
    enum FakeWaitMode {
        Exit(i32),
        Timeout,
        ProcessError,
    }

    struct FakeProcess {
        events: Rc<RefCell<Vec<String>>>,
        wait_mode: FakeWaitMode,
    }

    impl SandboxProcess for FakeProcess {
        fn wait(&mut self, _timeout: Duration) -> Result<SandboxRunResult, SandboxError> {
            self.events.borrow_mut().push("wait".to_string());
            match self.wait_mode {
                FakeWaitMode::Exit(code) => Ok(SandboxRunResult {
                    exit_code: Some(code),
                    stdout: "guest-output".to_string(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                }),
                FakeWaitMode::Timeout => Err(SandboxError::Timeout { seconds: 5 }),
                FakeWaitMode::ProcessError => Err(SandboxError::Process {
                    exit_code: Some(1),
                    stderr: "boom".to_string(),
                }),
            }
        }

        fn terminate(&mut self) -> Result<(), SandboxError> {
            self.events.borrow_mut().push("terminate".to_string());
            Ok(())
        }
    }

    struct FakeRunner {
        events: Rc<RefCell<Vec<String>>>,
        spawn_error: bool,
        wait_mode: FakeWaitMode,
        cleanup_error: bool,
        plans: RefCell<Vec<SandboxLaunchPlan>>,
        cleanups: RefCell<Vec<SandboxCleanupPlan>>,
    }

    impl FakeRunner {
        fn new(wait_mode: FakeWaitMode) -> Self {
            Self {
                events: Rc::new(RefCell::new(Vec::new())),
                spawn_error: false,
                wait_mode,
                cleanup_error: false,
                plans: RefCell::new(Vec::new()),
                cleanups: RefCell::new(Vec::new()),
            }
        }

        fn event_names(&self) -> Vec<String> {
            self.events.borrow().clone()
        }
    }

    impl SandboxRunner for FakeRunner {
        fn spawn(&self, plan: &SandboxLaunchPlan) -> Result<Box<dyn SandboxProcess>, SandboxError> {
            self.events.borrow_mut().push("spawn".to_string());
            self.plans.borrow_mut().push(plan.clone());
            if self.spawn_error {
                return Err(SandboxError::Spawn("fake spawn failure".to_string()));
            }
            Ok(Box::new(FakeProcess {
                events: Rc::clone(&self.events),
                wait_mode: self.wait_mode,
            }))
        }

        fn cleanup(&self, cleanup: &SandboxCleanupPlan) -> Result<(), SandboxError> {
            self.events.borrow_mut().push("cleanup".to_string());
            self.cleanups.borrow_mut().push(cleanup.clone());
            if self.cleanup_error {
                return Err(SandboxError::Cleanup("fake cleanup failure".to_string()));
            }
            Ok(())
        }
    }

    #[test]
    fn execute_plan_runs_cleanup_on_success_failure_timeout_and_spawn_error() {
        let plan = ok(
            KataDriver::new("/run/containerd.sock", "xfeat")
                .plan_launch(&base_policy(), &request("fake-run")),
            "fake plan",
        );

        let runner = FakeRunner::new(FakeWaitMode::Exit(0));
        let result = ok(execute_sandbox_plan(&plan, &runner), "successful execution");
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.stdout, "guest-output");
        assert_eq!(runner.event_names(), ["spawn", "wait", "cleanup"]);
        assert_eq!(
            runner.plans.borrow().as_slice(),
            std::slice::from_ref(&plan)
        );
        assert_eq!(
            runner.cleanups.borrow().as_slice(),
            std::slice::from_ref(&plan.cleanup)
        );
        ok(runner.cleanup(&plan.cleanup), "repeated cleanup");
        assert_eq!(runner.cleanups.borrow().len(), 2);

        let timeout_runner = FakeRunner::new(FakeWaitMode::Timeout);
        let error = match execute_sandbox_plan(&plan, &timeout_runner) {
            Ok(_) => panic!("timeout must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_TIMEOUT");
        assert_eq!(
            timeout_runner.event_names(),
            ["spawn", "wait", "terminate", "cleanup"]
        );

        let process_error_runner = FakeRunner::new(FakeWaitMode::ProcessError);
        let error = match execute_sandbox_plan(&plan, &process_error_runner) {
            Ok(_) => panic!("process failure must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_PROCESS_FAILED");
        assert_eq!(
            process_error_runner.event_names(),
            ["spawn", "wait", "terminate", "cleanup"]
        );

        let nonzero_runner = FakeRunner::new(FakeWaitMode::Exit(1));
        let error = match execute_sandbox_plan(&plan, &nonzero_runner) {
            Ok(_) => panic!("non-zero exit must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_PROCESS_FAILED");
        assert_eq!(nonzero_runner.event_names(), ["spawn", "wait", "cleanup"]);

        let mut spawn_failure_runner = FakeRunner::new(FakeWaitMode::Exit(0));
        spawn_failure_runner.spawn_error = true;
        let error = match execute_sandbox_plan(&plan, &spawn_failure_runner) {
            Ok(_) => panic!("spawn failure must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_SPAWN_FAILED");
        assert_eq!(spawn_failure_runner.event_names(), ["spawn", "cleanup"]);

        let mut cleanup_failure_runner = FakeRunner::new(FakeWaitMode::Exit(0));
        cleanup_failure_runner.cleanup_error = true;
        let error = match execute_sandbox_plan(&plan, &cleanup_failure_runner) {
            Ok(_) => panic!("cleanup failure must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_CLEANUP_FAILED");
    }

    #[test]
    fn process_runner_returns_explicit_spawn_error_for_missing_binary() {
        let work = test_root().join("missing-binary");
        let driver = KataDriver::new("/run/xfeat/containerd.sock", "xfeat")
            .with_ctr_binary(work.join("missing-ctr"));
        let mut launch_request = request("missing-binary");
        launch_request.work_directory = work.join("work");
        let plan = ok(
            driver.plan_launch(&base_policy(), &launch_request),
            "missing binary plan",
        );
        let error = match execute_sandbox_plan(&plan, &ProcessSandboxRunner::new()) {
            Ok(_) => panic!("missing binary must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "SANDBOX_SPAWN_FAILED");
        assert!(!launch_request.work_directory.exists());
    }
    fn mutate_gvisor_config(
        plan: &SandboxLaunchPlan,
        mutate: impl FnOnce(&mut Value),
    ) -> SandboxLaunchPlan {
        let mut bad = plan.clone();
        let mut config: Value = match serde_json::from_str(&bad.files[0].content) {
            Ok(config) => config,
            Err(error) => panic!("gvisor config fixture: {error}"),
        };
        mutate(&mut config);
        bad.files[0].content = match serde_json::to_string_pretty(&config) {
            Ok(content) => content,
            Err(error) => panic!("gvisor config serialize: {error}"),
        };
        bad
    }

    #[test]
    fn gvisor_plan_validation_rejects_namespace_capability_mapping_and_mount_mutations() {
        let policy = ca_policy("userspace_kernel");
        let driver = GvisorDriver::new("runsc");
        let plan = ok(
            driver.plan_launch(&policy, &request("gvisor-mutations")),
            "gvisor plan",
        );
        let with_path = mutate_gvisor_config(&plan, |config| {
            if let Some(namespaces) = config["linux"]["namespaces"].as_array_mut() {
                for namespace in namespaces {
                    if namespace["type"] == "network" {
                        namespace["path"] = Value::String("/proc/1/ns/net".to_string());
                    }
                }
            }
        });
        assert!(
            with_path.validate().is_err(),
            "host namespace path must fail"
        );

        let missing_network = mutate_gvisor_config(&plan, |config| {
            if let Some(namespaces) = config["linux"]["namespaces"].as_array_mut() {
                namespaces.retain(|namespace| namespace["type"] != "network");
            }
        });
        assert!(
            missing_network.validate().is_err(),
            "missing network namespace must fail"
        );

        let extra_namespace = mutate_gvisor_config(&plan, |config| {
            if let Some(namespaces) = config["linux"]["namespaces"].as_array_mut() {
                namespaces.push(serde_json::json!({"type": "cgroup"}));
            }
        });
        assert!(
            extra_namespace.validate().is_err(),
            "extra namespace must fail"
        );

        let extra_capability = mutate_gvisor_config(&plan, |config| {
            if let Some(capabilities) = config["process"]["capabilities"]["bounding"].as_array_mut()
            {
                capabilities.push(Value::String("CAP_SYS_ADMIN".to_string()));
            }
        });
        assert!(
            extra_capability.validate().is_err(),
            "extra capability must fail"
        );

        let missing_capability = mutate_gvisor_config(&plan, |config| {
            if let Some(capabilities) =
                config["process"]["capabilities"]["effective"].as_array_mut()
            {
                capabilities.pop();
            }
        });
        assert!(
            missing_capability.validate().is_err(),
            "missing capability must fail"
        );
        let ambient_capability = mutate_gvisor_config(&plan, |config| {
            config["process"]["capabilities"]["ambient"] = serde_json::json!(["CAP_SYS_ADMIN"]);
        });
        assert!(
            ambient_capability.validate().is_err(),
            "ambient capability must fail"
        );
        let conflicting_workspace_options = mutate_gvisor_config(&plan, |config| {
            if let Some(mounts) = config["mounts"].as_array_mut()
                && let Some(workspace) = mounts
                    .iter_mut()
                    .find(|mount| mount["destination"] == "/workspace")
                && let Some(options) = workspace["options"].as_array_mut()
            {
                options.push(Value::String("ro".to_string()));
            }
        });
        assert!(
            conflicting_workspace_options.validate().is_err(),
            "conflicting workspace rw/ro options must fail"
        );

        let bad_uid = mutate_gvisor_config(&plan, |config| {
            config["process"]["user"]["uid"] = Value::from(1000);
        });
        assert!(
            bad_uid.validate().is_err(),
            "non-root process user must fail"
        );

        let bad_uid_mapping = mutate_gvisor_config(&plan, |config| {
            config["linux"]["uidMappings"][0]["hostID"] = Value::from(1234);
        });
        assert!(
            bad_uid_mapping.validate().is_err(),
            "wrong uid mapping must fail"
        );

        let bad_gid_mapping = mutate_gvisor_config(&plan, |config| {
            config["linux"]["gidMappings"][0]["size"] = Value::from(2);
        });
        assert!(
            bad_gid_mapping.validate().is_err(),
            "wrong gid mapping must fail"
        );

        let duplicate_bind = mutate_gvisor_config(&plan, |config| {
            if let Some(mounts) = config["mounts"].as_array_mut()
                && let Some(ca_mount) = mounts
                    .iter()
                    .find(|mount| mount["destination"] == CA_BUNDLE_MOUNT_PATH)
                    .cloned()
            {
                mounts.push(ca_mount);
            }
        });
        assert!(
            duplicate_bind.validate().is_err(),
            "duplicate bind mount must fail"
        );

        let missing_bind = mutate_gvisor_config(&plan, |config| {
            if let Some(mounts) = config["mounts"].as_array_mut() {
                mounts.retain(|mount| mount["destination"] != CA_BUNDLE_MOUNT_PATH);
            }
        });
        assert!(
            missing_bind.validate().is_err(),
            "missing bind mount must fail"
        );

        let wrong_ca_env = mutate_gvisor_config(&plan, |config| {
            if let Some(environment) = config["process"]["env"].as_array_mut() {
                for entry in environment.iter_mut() {
                    if entry
                        .as_str()
                        .is_some_and(|value| value.starts_with("SSL_CERT_FILE="))
                    {
                        *entry = Value::String("SSL_CERT_FILE=/tmp/evil.pem".to_string());
                    }
                }
            }
        });
        assert!(
            wrong_ca_env.validate().is_err(),
            "wrong CA env path must fail"
        );

        let duplicate_ca_env = mutate_gvisor_config(&plan, |config| {
            if let Some(environment) = config["process"]["env"].as_array_mut() {
                environment.push(Value::String(format!(
                    "SSL_CERT_FILE={CA_BUNDLE_MOUNT_PATH}"
                )));
            }
        });
        assert!(
            duplicate_ca_env.validate().is_err(),
            "duplicate CA env entry must fail"
        );

        let no_ca_policy = base_policy();
        let no_ca_plan = ok(
            driver.plan_launch(&no_ca_policy, &request("gvisor-no-ca-env")),
            "no-CA gvisor plan",
        );
        let unexpected_ca_env = mutate_gvisor_config(&no_ca_plan, |config| {
            if let Some(environment) = config["process"]["env"].as_array_mut() {
                environment.push(Value::String("SSL_CERT_FILE=/tmp/evil.pem".to_string()));
            }
        });
        assert!(
            unexpected_ca_env.validate().is_err(),
            "unexpected CA env entry must fail even without ephemeral_ca_mitm"
        );

        let reserved_mount = mutate_gvisor_config(&plan, |config| {
            if let Some(mounts) = config["mounts"].as_array_mut() {
                mounts.push(serde_json::json!({
                    "destination": "/proc",
                    "type": "bind",
                    "source": "/tmp",
                    "options": ["rbind", "ro"]
                }));
            }
        });
        assert!(
            reserved_mount.validate().is_err(),
            "duplicate /proc destination must fail"
        );

        let mut reserved_policy_mount = plan.clone();
        reserved_policy_mount.host_mounts.push(SandboxHostMount {
            destination: "/etc".to_string(),
            source: test_root().join("ca-bundle.pem"),
            kind: HostSourceKind::RegularFile,
        });
        reserved_policy_mount
            .read_only_mounts
            .push("/etc".to_string());
        assert!(
            reserved_policy_mount.validate().is_err(),
            "reserved plan read-only mount must fail"
        );
        let mut ancestor_policy_mount = plan.clone();
        ancestor_policy_mount.host_mounts.push(SandboxHostMount {
            destination: "/run".to_string(),
            source: test_root().join("rootfs"),
            kind: HostSourceKind::Directory,
        });
        ancestor_policy_mount
            .read_only_mounts
            .push("/run".to_string());
        assert!(
            ancestor_policy_mount.validate().is_err(),
            "ancestor read-only mount shadowing CA must fail"
        );
        let mut duplicate_policy_mount = plan.clone();
        duplicate_policy_mount.host_mounts.push(SandboxHostMount {
            destination: CA_BUNDLE_MOUNT_PATH.to_string(),
            source: test_root().join("ca-bundle.pem"),
            kind: HostSourceKind::RegularFile,
        });
        duplicate_policy_mount
            .read_only_mounts
            .push(CA_BUNDLE_MOUNT_PATH.to_string());
        assert!(
            duplicate_policy_mount.validate().is_err(),
            "duplicate plan read-only mount must fail"
        );
    }

    #[test]
    fn plan_validation_rejects_root_tier_and_cleanup_shape_mutations() {
        let gvisor_policy = ca_policy("userspace_kernel");
        let gvisor_driver = GvisorDriver::new("runsc");
        let gvisor_plan = ok(
            gvisor_driver.plan_launch(&gvisor_policy, &request("gvisor-root-mutation")),
            "gvisor plan",
        );
        let root_index = match gvisor_plan
            .arguments
            .iter()
            .position(|argument| argument.as_str().starts_with("--root="))
        {
            Some(index) => index,
            None => panic!("gvisor root flag must exist"),
        };
        let mut bad_root = gvisor_plan.clone();
        bad_root.arguments[root_index] = "--root=/tmp/other-state".to_string();
        assert!(bad_root.validate().is_err(), "wrong gvisor root must fail");
        let mut missing_root = gvisor_plan.clone();
        missing_root.arguments.remove(root_index);
        assert!(
            missing_root.validate().is_err(),
            "missing gvisor root must fail"
        );

        let mut wrong_tier = gvisor_plan.clone();
        wrong_tier.isolation_tier = "microvm".to_string();
        if let Some(label) = wrong_tier.labels.get_mut("xfeat.isolation_tier") {
            *label = "microvm".to_string();
        }
        wrong_tier.cleanup.labels = wrong_tier.labels.clone();
        assert!(wrong_tier.validate().is_err(), "gvisor+microvm must fail");

        let mut bad_gvisor_cleanup = gvisor_plan.clone();
        bad_gvisor_cleanup.cleanup.commands[0].arguments[1] = "delete".to_string();
        bad_gvisor_cleanup.cleanup.commands[0]
            .arguments
            .push("-f".to_string());
        assert!(
            bad_gvisor_cleanup.validate().is_err(),
            "wrong gvisor cleanup shape must fail"
        );

        let mut bad_gvisor_cleanup_target = gvisor_plan.clone();
        bad_gvisor_cleanup_target.cleanup.commands[0].arguments[2] = "neighbor".to_string();
        assert!(
            bad_gvisor_cleanup_target.validate().is_err(),
            "wrong gvisor cleanup target must fail"
        );

        let kata_policy = ca_policy("microvm");
        let kata_driver = KataDriver::new("/run/xfeat/containerd.sock", "xf24-ns");
        let kata_plan = ok(
            kata_driver.plan_launch(&kata_policy, &request("kata-target-mutation")),
            "kata plan",
        );
        let socket_index = match kata_plan.arguments.iter().position(|arg| arg == "-a") {
            Some(index) => index,
            None => panic!("kata -a flag must exist"),
        };
        let namespace_index = match kata_plan.arguments.iter().position(|arg| arg == "-n") {
            Some(index) => index,
            None => panic!("kata -n flag must exist"),
        };
        let mut wrong_socket_cleanup = kata_plan.clone();
        if let Some(check) = wrong_socket_cleanup.cleanup.ownership_check.as_mut() {
            check.arguments[socket_index + 1] = "/run/other/containerd.sock".to_string();
        }
        assert!(
            wrong_socket_cleanup.validate().is_err(),
            "cleanup socket mismatch must fail"
        );
        let mut wrong_namespace_cleanup = kata_plan.clone();
        if let Some(check) = wrong_namespace_cleanup.cleanup.absence_check.as_mut() {
            check.arguments[namespace_index + 1] = "other-ns".to_string();
        }
        assert!(
            wrong_namespace_cleanup.validate().is_err(),
            "cleanup namespace mismatch must fail"
        );
        let mut wrong_kata_cleanup_shape = kata_plan.clone();
        wrong_kata_cleanup_shape.cleanup.commands.remove(2);
        assert!(
            wrong_kata_cleanup_shape.validate().is_err(),
            "missing kata cleanup command must fail"
        );
        let mut wrong_kata_cleanup_flag = kata_plan.clone();
        wrong_kata_cleanup_flag.cleanup.commands[0].arguments[7] = "task".to_string();
        assert!(
            wrong_kata_cleanup_flag.validate().is_err(),
            "wrong kata cleanup flag must fail"
        );
        let mut wrong_kata_tier = kata_plan.clone();
        wrong_kata_tier.isolation_tier = "userspace_kernel".to_string();
        if let Some(label) = wrong_kata_tier.labels.get_mut("xfeat.isolation_tier") {
            *label = "userspace_kernel".to_string();
        }
        wrong_kata_tier.cleanup.labels = wrong_kata_tier.labels.clone();
        assert!(
            wrong_kata_tier.validate().is_err(),
            "kata+userspace_kernel must fail"
        );

        let mut conflicting_workspace = kata_plan.clone();
        if let Some(mount) = conflicting_workspace
            .arguments
            .iter_mut()
            .find(|argument| argument.starts_with("type=tmpfs,src=tmpfs,dst=/workspace,"))
        {
            *mount = mount.replace("options=rw:", "options=rw:ro:");
        }
        assert!(
            conflicting_workspace.validate().is_err(),
            "conflicting Kata workspace rw/ro options must fail"
        );

        let mut writable_cgroup = kata_plan.clone();
        let cgroup_index = match writable_cgroup.arguments.iter().position(|argument| {
            argument.starts_with("type=cgroup,") && argument.contains("dst=/sys/fs/cgroup")
        }) {
            Some(index) => index,
            None => panic!("cgroup mount must exist"),
        };
        writable_cgroup.arguments[cgroup_index] =
            "type=cgroup,src=cgroup,dst=/sys/fs/cgroup".to_string();
        assert!(
            writable_cgroup.validate().is_err(),
            "writable cgroup mount must fail"
        );
    }
    #[test]
    fn resolve_policy_layers_validates_effective_policy_after_merge_in_both_orders() {
        let parse_layer = |json: &str| {
            let value = match xfeat_core::parse_strict_json_value(json) {
                Ok(value) => value,
                Err(error) => panic!("layer JSON: {}", error.message()),
            };
            match SandboxPolicy::from_json_value_structure(value) {
                Ok(policy) => policy,
                Err(error) => panic!("layer structure: {}", error.message()),
            }
        };
        let binding = parse_layer(
            r#"{"network":{"secret_proxy_bindings":[{"mode":"ephemeral_ca_mitm","local_upstream_env":"HTTPS_PROXY","secret_id":"0193f1a0-7000-7000-8000-000000000002","upstream_url":"https://api.anthropic.com:443","inject_header":"x-api-key"}]}}"#,
        );
        let ca = parse_layer(
            r#"{"filesystem":{"rootfs_read_only":true,"read_only_mounts":["/run/xfeat/ca-bundle.pem"]}}"#,
        );
        assert!(resolve_policy_layers(&[binding.clone(), ca.clone()]).is_ok());
        assert!(resolve_policy_layers(&[ca, binding.clone()]).is_ok());
        let invalid = resolve_policy_layers(&[binding]);
        assert!(invalid.is_err());
        if let Err(error) = invalid {
            assert_eq!(error.code(), "INVALID_SANDBOX_POLICY");
        }
    }
}
