//! Policy-aware sandbox driver selection and validation.

use std::path::PathBuf;

use xfeat_core::{IsolationTier, SandboxPolicy, SandboxRuntime};

use crate::gvisor::GvisorDriver;
use crate::kata::KataDriver;
use crate::launch::{SandboxError, SandboxLaunchPlan, SandboxLaunchRequest};

/// Policy-aware, fallible driver contract for Linux sandbox runtimes.
pub trait PolicyAwareSandboxDriver {
    /// Runtime identifier (`kata` or `gvisor`).
    fn runtime(&self) -> &'static str;
    /// Isolation tier identifier (`microvm` or `userspace_kernel`).
    fn isolation_tier(&self) -> &'static str;
    /// Typed runtime enum.
    fn runtime_kind(&self) -> SandboxRuntime;
    /// Typed isolation tier.
    fn isolation_tier_kind(&self) -> IsolationTier;
    /// Builds a validated launch plan; invalid policy or configuration never
    /// yields a runnable plan.
    fn plan_launch(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError>;
}

/// Concrete configuration for Linux drivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDriverConfig {
    pub ctr_binary: PathBuf,
    pub containerd_socket: PathBuf,
    pub containerd_namespace: String,
    pub runsc_binary: PathBuf,
}

impl Default for SandboxDriverConfig {
    fn default() -> Self {
        Self {
            ctr_binary: PathBuf::from("ctr"),
            containerd_socket: PathBuf::from("/run/containerd/containerd.sock"),
            containerd_namespace: "xfeat".to_string(),
            runsc_binary: PathBuf::from("runsc"),
        }
    }
}

/// Selected Linux policy-aware driver.
#[derive(Debug, Clone)]
pub enum PlatformSandboxDriver {
    Kata(KataDriver),
    Gvisor(GvisorDriver),
}

impl PlatformSandboxDriver {
    /// Runtime identifier.
    pub fn runtime(&self) -> &'static str {
        match self {
            Self::Kata(driver) => driver.runtime(),
            Self::Gvisor(driver) => driver.runtime(),
        }
    }

    /// Isolation tier identifier.
    pub fn isolation_tier(&self) -> &'static str {
        match self {
            Self::Kata(driver) => driver.isolation_tier(),
            Self::Gvisor(driver) => driver.isolation_tier(),
        }
    }

    /// Typed runtime enum.
    pub fn runtime_kind(&self) -> SandboxRuntime {
        match self {
            Self::Kata(driver) => driver.runtime_kind(),
            Self::Gvisor(driver) => driver.runtime_kind(),
        }
    }

    /// Typed isolation tier.
    pub fn isolation_tier_kind(&self) -> IsolationTier {
        match self {
            Self::Kata(driver) => driver.isolation_tier_kind(),
            Self::Gvisor(driver) => driver.isolation_tier_kind(),
        }
    }

    /// Builds a validated launch plan.
    pub fn plan_launch(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        match self {
            Self::Kata(driver) => driver.plan_launch(policy, request),
            Self::Gvisor(driver) => driver.plan_launch(policy, request),
        }
    }
}

impl PolicyAwareSandboxDriver for PlatformSandboxDriver {
    fn runtime(&self) -> &'static str {
        Self::runtime(self)
    }

    fn isolation_tier(&self) -> &'static str {
        Self::isolation_tier(self)
    }

    fn runtime_kind(&self) -> SandboxRuntime {
        Self::runtime_kind(self)
    }

    fn isolation_tier_kind(&self) -> IsolationTier {
        Self::isolation_tier_kind(self)
    }

    fn plan_launch(
        &self,
        policy: &SandboxPolicy,
        request: &SandboxLaunchRequest,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        Self::plan_launch(self, policy, request)
    }
}

fn ensure_required_tier(
    runtime: &str,
    driver_tier: IsolationTier,
    required_tier: Option<IsolationTier>,
) -> Result<(), SandboxError> {
    if let Some(required) = required_tier
        && driver_tier.rank() < required.rank()
    {
        return Err(SandboxError::IncompatibleIsolationTier {
            runtime: runtime.to_string(),
            driver_tier: driver_tier.as_str().to_string(),
            required_tier: required.as_str().to_string(),
        });
    }
    Ok(())
}

/// Provides a driver for `runtime` if it satisfies `required_tier`.
pub fn create_linux_driver(
    runtime: &str,
    required_tier: Option<&str>,
    config: &SandboxDriverConfig,
) -> Result<PlatformSandboxDriver, SandboxError> {
    let runtime_kind = SandboxRuntime::parse(runtime)
        .map_err(|_| SandboxError::UnknownRuntime(runtime.to_string()))?;
    let required_tier = match required_tier {
        Some(value) => Some(
            IsolationTier::parse(value)
                .map_err(|_| SandboxError::UnknownTier(value.to_string()))?,
        ),
        None => None,
    };
    let driver = match runtime_kind {
        SandboxRuntime::Kata => PlatformSandboxDriver::Kata(
            KataDriver::new(
                config.containerd_socket.clone(),
                config.containerd_namespace.clone(),
            )
            .with_ctr_binary(config.ctr_binary.clone()),
        ),
        SandboxRuntime::Gvisor => {
            PlatformSandboxDriver::Gvisor(GvisorDriver::new(config.runsc_binary.clone()))
        }
        SandboxRuntime::Libkrun
        | SandboxRuntime::DockerSandbox
        | SandboxRuntime::PodmanMicrovm
        | SandboxRuntime::WindowsWhp => {
            return Err(SandboxError::UnsupportedRuntime(runtime.to_string()));
        }
    };
    ensure_required_tier(
        driver.runtime(),
        driver.isolation_tier_kind(),
        required_tier,
    )?;
    Ok(driver)
}

/// Selects a driver for `runtime` satisfying the policy's required tier.
pub fn create_linux_driver_for_policy(
    runtime: &str,
    policy: &SandboxPolicy,
    config: &SandboxDriverConfig,
) -> Result<PlatformSandboxDriver, SandboxError> {
    policy.validate()?;
    let required_tier = policy
        .isolation
        .as_ref()
        .and_then(|isolation| isolation.required_isolation_tier);
    let driver = match runtime {
        "kata" => PlatformSandboxDriver::Kata(
            KataDriver::new(
                config.containerd_socket.clone(),
                config.containerd_namespace.clone(),
            )
            .with_ctr_binary(config.ctr_binary.clone()),
        ),
        "gvisor" => PlatformSandboxDriver::Gvisor(GvisorDriver::new(config.runsc_binary.clone())),
        other => {
            let runtime_kind = SandboxRuntime::parse(other)
                .map_err(|_| SandboxError::UnknownRuntime(other.to_string()))?;
            return Err(SandboxError::UnsupportedRuntime(
                runtime_kind.as_str().to_string(),
            ));
        }
    };
    ensure_required_tier(
        driver.runtime(),
        driver.isolation_tier_kind(),
        required_tier,
    )?;
    Ok(driver)
}
