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
/// `(run_id, binding_id, fencing_token, peer identity)`. On Linux/Kata the
/// listener also checks `sockaddr_vm.svm_cid == guest_cid` on every `accept()`.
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
