#![forbid(unsafe_code)]

//! Sandbox driver contracts and the XF-13 macOS microVM spike driver.
//!
//! The selected macOS driver is `libkrun` through `krunkit`. The driver starts
//! a microVM with a boot disk and a single guest-to-host `vsock` proxy socket;
//! it never attaches `virtio-net`, so the guest has no network path to host or
//! non-global addresses.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Runtime identifier matching `runs.selected_sandbox_runtime` for macOS.
pub const MACOS_MICROVM_RUNTIME: &str = "libkrun";
/// Isolation tier provided by the macOS microVM driver.
pub const MACOS_MICROVM_ISOLATION_TIER: &str = "microvm";
/// Default guest port connected to the per-VM host Unix proxy socket.
pub const DEFAULT_VSOCK_PORT: u32 = 5000;
/// Cold-start budget from the XF-13 definition of done.
pub const COLD_START_BUDGET_MS: u64 = 3_000;

/// Declarative parameters for one isolated worker sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStartSpec {
    pub cpus: u8,
    pub memory_mebibytes: u32,
    pub boot_disk: PathBuf,
    pub vsock_socket: PathBuf,
    pub serial_log: PathBuf,
    pub vsock_port: u32,
}

impl SandboxStartSpec {
    pub fn new(
        boot_disk: impl Into<PathBuf>,
        vsock_socket: impl Into<PathBuf>,
        serial_log: impl Into<PathBuf>,
    ) -> Self {
        Self {
            cpus: 1,
            memory_mebibytes: 512,
            boot_disk: boot_disk.into(),
            vsock_socket: vsock_socket.into(),
            serial_log: serial_log.into(),
            vsock_port: DEFAULT_VSOCK_PORT,
        }
    }
}

/// Driver contract shared by platform sandbox implementations.
pub trait SandboxDriver {
    fn runtime(&self) -> &'static str;
    fn isolation_tier(&self) -> &'static str;
    fn start_command(&self, spec: &SandboxStartSpec) -> Command;
}

/// macOS `SandboxDriver` backed by `krunkit` and `libkrun` on Hypervisor.framework.
#[derive(Debug, Clone)]
pub struct MacosKrunkitDriver {
    binary: PathBuf,
}

impl Default for MacosKrunkitDriver {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("krunkit"),
        }
    }
}

impl MacosKrunkitDriver {
    pub const RUNTIME: &'static str = MACOS_MICROVM_RUNTIME;
    pub const ISOLATION_TIER: &'static str = MACOS_MICROVM_ISOLATION_TIER;

    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    pub fn binary(&self) -> &Path {
        &self.binary
    }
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
            .arg("2")
            .arg("--device")
            .arg(format!(
                "virtio-blk,path={},format=raw",
                spec.boot_disk.display()
            ))
            .arg("--device")
            .arg(format!(
                "virtio-serial,logFilePath={}",
                spec.serial_log.display()
            ))
            .arg("--device")
            .arg(format!(
                "virtio-vsock,port={},socketURL={}",
                spec.vsock_port,
                spec.vsock_socket.display()
            ));
        command
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COLD_START_BUDGET_MS, DEFAULT_VSOCK_PORT, MACOS_MICROVM_ISOLATION_TIER,
        MACOS_MICROVM_RUNTIME, MacosKrunkitDriver, SandboxDriver, SandboxStartSpec,
    };

    #[test]
    fn macos_driver_selects_libkrun_microvm_runtime() {
        let driver = MacosKrunkitDriver::default();
        assert_eq!(driver.runtime(), MACOS_MICROVM_RUNTIME);
        assert_eq!(driver.isolation_tier(), MACOS_MICROVM_ISOLATION_TIER);
        assert_eq!(driver.runtime(), "libkrun");
        assert_eq!(driver.isolation_tier(), "microvm");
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
        assert!(
            args.contains(
                &"virtio-blk,path=/var/cache/xfeat/run-a/disk.raw,format=raw".to_string()
            )
        );
        assert!(args.contains(
            &"virtio-vsock,port=5000,socketURL=/var/cache/xfeat/run-a/vsock.sock".to_string()
        ));
        assert!(
            args.contains(
                &"virtio-serial,logFilePath=/var/cache/xfeat/run-a/serial.log".to_string()
            )
        );
        assert!(!args.iter().any(|arg| arg.contains("virtio-net")));
        assert_eq!(spec.vsock_port, DEFAULT_VSOCK_PORT);
    }
}
