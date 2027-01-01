//! Per-binding egress listener manager and lifecycle.
//!
//! ADR-0012 requires exactly one listener per `(run_id, binding_id)`, bound to
//! its fencing token and transport peer identity. `ListenerManager` owns the
//! accept loop thread for each active binding, rejects duplicate keys, supports
//! fencing rotation through `sync_run`, and cleans up socket artifacts on stop.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::EgressError;
use crate::dns::{DestinationPolicy, IpResolver};
use crate::hooks::EgressRequestHooks;
use crate::mitm::{CaBundleFile, EphemeralCaMitm, RunCaAuthority, materialize_ca_bundle};
use crate::proxy::{ListenerBinding, ProxyConfigFingerprint, SecretlessProxy, SocketDialer};
use crate::tls::TlsClient;
use crate::transport::{
    ProxyStream, TransportError, TransportKind, TransportListener, bind_transport,
};

const MAX_CONCURRENT_CONNECTIONS: usize = 8;
const CONNECTION_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Listener key: exactly one listener exists per `(run_id, binding_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListenerKey {
    pub run_id: String,
    pub binding_id: String,
}

impl ListenerKey {
    pub fn new(run_id: impl Into<String>, binding_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            binding_id: binding_id.into(),
        }
    }

    pub fn from_binding(binding: &ListenerBinding) -> Self {
        Self {
            run_id: binding.run_id.clone(),
            binding_id: binding.binding_id.clone(),
        }
    }
}

impl fmt::Display for ListenerKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.run_id, self.binding_id)
    }
}

/// Frontend dispatched for an accepted connection.
#[derive(Clone)]
pub enum ProxyFrontend {
    BaseUrlRewrite(Arc<SecretlessProxy>),
    EphemeralCaMitm(Arc<EphemeralCaMitm>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrontendFingerprint {
    kind: &'static str,
    proxy: ProxyConfigFingerprint,
    ca_bundle_pem: Option<String>,
}

impl ProxyFrontend {
    pub fn binding(&self) -> &ListenerBinding {
        match self {
            Self::BaseUrlRewrite(proxy) => proxy.binding(),
            Self::EphemeralCaMitm(mitm) => mitm.binding(),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::BaseUrlRewrite(_) => "base_url_rewrite",
            Self::EphemeralCaMitm(_) => "ephemeral_ca_mitm",
        }
    }

    fn fingerprint(&self) -> FrontendFingerprint {
        match self {
            Self::BaseUrlRewrite(proxy) => FrontendFingerprint {
                kind: "base_url_rewrite",
                proxy: proxy.config_fingerprint(),
                ca_bundle_pem: None,
            },
            Self::EphemeralCaMitm(mitm) => FrontendFingerprint {
                kind: "ephemeral_ca_mitm",
                proxy: mitm.proxy_config_fingerprint(),
                ca_bundle_pem: Some(mitm.ca_bundle_pem().to_string()),
            },
        }
    }
}

/// Complete plan for starting one binding listener. Transport binding is lazy:
/// `ListenerManager::sync_run` stops old listeners before binding replacements.
pub struct RunBindingPlan {
    pub binding: ListenerBinding,
    pub frontend: ProxyFrontend,
    pub transport: TransportKind,
}

impl fmt::Debug for RunBindingPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunBindingPlan")
            .field("key", &ListenerKey::from_binding(&self.binding))
            .field("frontend", &self.frontend.kind())
            .field("endpoint", &transport_endpoint(&self.transport))
            .finish()
    }
}

fn transport_endpoint(transport: &TransportKind) -> String {
    match transport {
        TransportKind::UnixGateway {
            directory,
            socket_name,
        } => directory.join(socket_name).display().to_string(),
        TransportKind::Vsock { port } => format!("vsock:{port}"),
    }
}

/// Stable, secret-free listener manager errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerError {
    DuplicateKey(ListenerKey),
    InvalidBinding(&'static str),
    Transport(TransportError),
    Egress(EgressError),
    ThreadSpawnFailed,
    DuplicateEndpoint(String),
    ConcurrentStop,
    Poisoned,
}

impl fmt::Display for ListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateKey(key) => write!(formatter, "duplicate listener key: {key}"),
            Self::InvalidBinding(reason) => write!(formatter, "invalid listener binding: {reason}"),
            Self::Transport(error) => write!(formatter, "{error}"),
            Self::Egress(error) => write!(formatter, "{error}"),
            Self::ThreadSpawnFailed => formatter.write_str("listener thread spawn failed"),
            Self::DuplicateEndpoint(endpoint) => {
                write!(formatter, "duplicate active listener endpoint: {endpoint}")
            }
            Self::ConcurrentStop => {
                formatter.write_str("listener manager operation superseded by concurrent stop")
            }
            Self::Poisoned => formatter.write_str("listener manager lock poisoned"),
        }
    }
}

impl std::error::Error for ListenerError {}

impl From<TransportError> for ListenerError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<EgressError> for ListenerError {
    fn from(error: EgressError) -> Self {
        Self::Egress(error)
    }
}

struct ConnectionLimiter {
    active: Mutex<usize>,
    condvar: Condvar,
    max: usize,
}

impl ConnectionLimiter {
    fn new(max: usize) -> Self {
        Self {
            active: Mutex::new(0),
            condvar: Condvar::new(),
            max,
        }
    }

    fn acquire(&self, stop: &AtomicBool) -> bool {
        let Ok(mut active) = self.active.lock() else {
            return false;
        };
        loop {
            if stop.load(Ordering::SeqCst) {
                return false;
            }
            if *active < self.max {
                *active += 1;
                return true;
            }
            let Ok((guard, _)) = self.condvar.wait_timeout(active, CONNECTION_POLL_INTERVAL) else {
                return false;
            };
            active = guard;
        }
    }

    fn release(&self) {
        if let Ok(mut active) = self.active.lock() {
            *active = active.saturating_sub(1);
        }
        self.condvar.notify_all();
    }

    fn notify_all(&self) {
        self.condvar.notify_all();
    }
}

struct ConnectionState {
    threads: Vec<JoinHandle<()>>,
    handles: Vec<(u64, Box<dyn ProxyStream>)>,
}

struct ListenerEntry {
    binding: ListenerBinding,
    fingerprint: FrontendFingerprint,
    transport: Option<TransportKind>,
    listener: Arc<dyn TransportListener>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    connections: Arc<Mutex<ConnectionState>>,
    limiter: Arc<ConnectionLimiter>,
}

impl ListenerEntry {
    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.listener.shutdown();
        self.limiter.notify_all();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let handles = match self.connections.lock() {
            Ok(mut state) => std::mem::take(&mut state.handles),
            Err(_) => Vec::new(),
        };
        for (_, handle) in handles {
            let _ = handle.shutdown_both();
        }
        let threads = match self.connections.lock() {
            Ok(mut state) => std::mem::take(&mut state.threads),
            Err(_) => Vec::new(),
        };
        for handle in threads {
            let _ = handle.join();
        }
        self.listener.cleanup();
    }
}

/// Manages one accept loop per `(run_id, binding_id)` binding.
#[derive(Default)]
pub struct ListenerManager {
    entries: Mutex<HashMap<ListenerKey, ListenerEntry>>,
    operations: Mutex<()>,
    stop_generation: AtomicU64,
}

impl ListenerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts one binding listener. Duplicate `(run_id, binding_id)` keys are
    /// rejected and leave the existing listener active. All manager mutations
    /// are serialized; a binding start that overlaps a completed stop returns
    /// [`ListenerError::ConcurrentStop`] fail-closed.
    pub fn start_binding(
        &self,
        binding: ListenerBinding,
        frontend: ProxyFrontend,
        listener: Box<dyn TransportListener>,
    ) -> Result<(), ListenerError> {
        let generation_before = self.stop_generation.load(Ordering::SeqCst);
        let guard = self
            .operations
            .lock()
            .map_err(|_| ListenerError::Poisoned)?;
        if self.stop_generation.load(Ordering::SeqCst) != generation_before {
            drop(guard);
            listener.cleanup();
            return Err(ListenerError::ConcurrentStop);
        }
        binding
            .validate_binding()
            .map_err(|_| ListenerError::InvalidBinding("binding validation failed"))?;
        if !frontend.binding().same_plan(&binding) {
            drop(guard);
            listener.cleanup();
            return Err(ListenerError::InvalidBinding(
                "frontend binding does not match listener binding",
            ));
        }
        let result = self.start_binding_internal(binding, frontend, None, listener);
        drop(guard);
        result
    }

    fn start_binding_internal(
        &self,
        binding: ListenerBinding,
        frontend: ProxyFrontend,
        transport: Option<TransportKind>,
        listener: Box<dyn TransportListener>,
    ) -> Result<(), ListenerError> {
        let key = ListenerKey::from_binding(&binding);
        let fingerprint = frontend.fingerprint();
        let mut entries = self.entries.lock().map_err(|_| ListenerError::Poisoned)?;
        if entries.contains_key(&key) {
            listener.cleanup();
            return Err(ListenerError::DuplicateKey(key));
        }
        let endpoint = listener.endpoint();
        if entries
            .values()
            .any(|entry| entry.listener.endpoint() == endpoint)
        {
            listener.cleanup();
            return Err(ListenerError::DuplicateEndpoint(endpoint));
        }
        let listener: Arc<dyn TransportListener> = Arc::from(listener);
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(Mutex::new(ConnectionState {
            threads: Vec::new(),
            handles: Vec::new(),
        }));
        let limiter = Arc::new(ConnectionLimiter::new(MAX_CONCURRENT_CONNECTIONS));

        let accept_binding = binding.clone();
        let accept_frontend = frontend.clone();
        let accept_listener = listener.clone();
        let accept_stop = stop.clone();
        let accept_connections = connections.clone();
        let accept_limiter = limiter.clone();
        let accept_thread = thread::Builder::new()
            .name(format!("xfeat-egress-{}", key))
            .spawn(move || {
                accept_loop(
                    accept_binding,
                    accept_frontend,
                    accept_listener,
                    accept_stop,
                    accept_connections,
                    accept_limiter,
                );
            })
            .map_err(|_| ListenerError::ThreadSpawnFailed)?;

        entries.insert(
            key,
            ListenerEntry {
                binding,
                fingerprint,
                transport,
                listener,
                stop,
                accept_thread: Some(accept_thread),
                connections,
                limiter,
            },
        );
        Ok(())
    }

    /// Starts every plan of a run, stopping removed or changed bindings before
    /// binding and starting their replacements (fencing rotation). Unchanged
    /// plans keep their live endpoint only when binding, transport and complete
    /// frontend configuration (policy, hooks, resolver, dialer, TLS roots and
    /// MITM CA) match.
    pub fn sync_run(&self, run_id: &str, plans: Vec<RunBindingPlan>) -> Result<(), ListenerError> {
        let generation_before = self.stop_generation.load(Ordering::SeqCst);
        let guard = self
            .operations
            .lock()
            .map_err(|_| ListenerError::Poisoned)?;
        if self.stop_generation.load(Ordering::SeqCst) != generation_before {
            drop(guard);
            return Err(ListenerError::ConcurrentStop);
        }
        let result = self.sync_run_locked(run_id, plans);
        drop(guard);
        result
    }

    fn sync_run_locked(
        &self,
        run_id: &str,
        plans: Vec<RunBindingPlan>,
    ) -> Result<(), ListenerError> {
        let mut planned_keys = HashMap::new();
        let mut planned_endpoints = HashMap::new();
        for (index, plan) in plans.iter().enumerate() {
            let key = ListenerKey::from_binding(&plan.binding);
            if key.run_id != run_id {
                return Err(ListenerError::InvalidBinding(
                    "binding run_id does not match sync_run run_id",
                ));
            }
            if planned_keys.insert(key.clone(), index).is_some() {
                return Err(ListenerError::DuplicateKey(key));
            }
            plan.binding
                .validate_binding()
                .map_err(|_| ListenerError::InvalidBinding("binding validation failed"))?;
            if !plan.frontend.binding().same_plan(&plan.binding) {
                return Err(ListenerError::InvalidBinding(
                    "frontend binding does not match listener binding",
                ));
            }
            let endpoint = transport_endpoint(&plan.transport);
            if let Some(existing_key) = planned_endpoints.insert(endpoint.clone(), key.clone())
                && existing_key != key
            {
                return Err(ListenerError::DuplicateEndpoint(endpoint));
            }
        }
        let fingerprints: Vec<FrontendFingerprint> = plans
            .iter()
            .map(|plan| plan.frontend.fingerprint())
            .collect();

        let (to_stop, unchanged) = {
            let entries = self.entries.lock().map_err(|_| ListenerError::Poisoned)?;
            let mut to_stop = Vec::new();
            let mut unchanged = std::collections::HashSet::new();
            for (key, entry) in entries.iter().filter(|(key, _)| key.run_id == run_id) {
                let matches_unchanged = planned_keys.get(key).is_some_and(|index| {
                    let plan = &plans[*index];
                    let fingerprint = &fingerprints[*index];
                    entry.binding.same_plan(&plan.binding)
                        && entry.fingerprint == *fingerprint
                        && entry.transport.as_ref() == Some(&plan.transport)
                        && entry.listener.endpoint() == transport_endpoint(&plan.transport)
                });
                if matches_unchanged {
                    unchanged.insert(key.clone());
                } else {
                    to_stop.push(key.clone());
                }
            }
            to_stop.sort();
            let stopping: std::collections::HashSet<&ListenerKey> = to_stop.iter().collect();
            for (index, plan) in plans.iter().enumerate() {
                let key = ListenerKey::from_binding(&plan.binding);
                if unchanged.contains(&key) {
                    continue;
                }
                let endpoint = transport_endpoint(&plan.transport);
                if let Some((active_key, _)) = entries.iter().find(|(active_key, entry)| {
                    !stopping.contains(active_key)
                        && entry.listener.endpoint() == endpoint
                        && **active_key != key
                }) {
                    let _ = index;
                    let _ = active_key;
                    return Err(ListenerError::DuplicateEndpoint(endpoint));
                }
            }
            (to_stop, unchanged)
        };
        for key in to_stop {
            self.stop_binding_locked(&key)?;
        }
        let mut remaining: Vec<RunBindingPlan> = plans
            .into_iter()
            .filter(|plan| !unchanged.contains(&ListenerKey::from_binding(&plan.binding)))
            .collect();
        remaining.sort_by(|left, right| {
            ListenerKey::from_binding(&left.binding).cmp(&ListenerKey::from_binding(&right.binding))
        });
        for plan in remaining {
            let listener = bind_transport(&plan.transport)?;
            self.start_binding_internal(
                plan.binding,
                plan.frontend,
                Some(plan.transport),
                listener,
            )?;
        }
        Ok(())
    }

    fn stop_binding_locked(&self, key: &ListenerKey) -> Result<(), ListenerError> {
        let entry = {
            let mut entries = self.entries.lock().map_err(|_| ListenerError::Poisoned)?;
            entries.remove(key)
        };
        if let Some(entry) = entry {
            entry.stop();
        }
        Ok(())
    }

    fn stop_run_locked(&self, run_id: &str) -> Result<(), ListenerError> {
        let removed: Vec<ListenerEntry> = {
            let mut entries = self.entries.lock().map_err(|_| ListenerError::Poisoned)?;
            let keys: Vec<ListenerKey> = entries
                .keys()
                .filter(|key| key.run_id == run_id)
                .cloned()
                .collect();
            let mut removed = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = entries.remove(&key) {
                    removed.push(entry);
                }
            }
            removed
        };
        for entry in removed {
            entry.stop();
        }
        Ok(())
    }

    fn shutdown_locked(&self) -> Result<(), ListenerError> {
        let removed: Vec<ListenerEntry> = {
            let mut entries = self.entries.lock().map_err(|_| ListenerError::Poisoned)?;
            entries.drain().map(|(_, entry)| entry).collect()
        };
        for entry in removed {
            entry.stop();
        }
        Ok(())
    }

    fn run_stop_operation(
        &self,
        operation: impl FnOnce(&Self) -> Result<(), ListenerError>,
    ) -> Result<(), ListenerError> {
        self.stop_generation.fetch_add(1, Ordering::SeqCst);
        let result = match self.operations.lock() {
            Ok(guard) => {
                let result = operation(self);
                drop(guard);
                result
            }
            Err(_) => Err(ListenerError::Poisoned),
        };
        self.stop_generation.fetch_add(1, Ordering::SeqCst);
        result
    }

    /// Stops one binding listener and cleans up its transport artifacts.
    pub fn stop_binding(&self, key: &ListenerKey) -> Result<(), ListenerError> {
        self.run_stop_operation(|manager| manager.stop_binding_locked(key))
    }

    /// Stops every binding of `run_id`.
    pub fn stop_run(&self, run_id: &str) -> Result<(), ListenerError> {
        self.run_stop_operation(|manager| manager.stop_run_locked(run_id))
    }

    /// Stops every active binding listener.
    pub fn shutdown(&self) -> Result<(), ListenerError> {
        self.run_stop_operation(Self::shutdown_locked)
    }

    /// Currently active listener keys in deterministic order.
    pub fn active_keys(&self) -> Vec<ListenerKey> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut keys: Vec<ListenerKey> = entries.keys().cloned().collect();
        keys.sort();
        keys
    }

    /// Returns the endpoint string of an active binding, if any.
    pub fn binding_endpoint(&self, key: &ListenerKey) -> Option<String> {
        let Ok(entries) = self.entries.lock() else {
            return None;
        };
        entries.get(key).map(|entry| entry.listener.endpoint())
    }
}

impl Drop for ListenerManager {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Frontend mode requested for a run binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretProxyMode {
    BaseUrlRewrite,
    EphemeralCaMitm,
}

/// One binding to build for a run runtime.
pub struct RunBindingConfig {
    pub binding: ListenerBinding,
    pub mode: SecretProxyMode,
    pub transport: TransportKind,
}

impl fmt::Debug for RunBindingConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunBindingConfig")
            .field("key", &ListenerKey::from_binding(&self.binding))
            .field("mode", &self.mode)
            .field("transport", &self.transport)
            .finish()
    }
}

/// Shared inputs for preparing a run's listener runtime.
pub struct RunProxyConfig {
    pub run_id: String,
    pub bindings: Vec<RunBindingConfig>,
    /// Private directory outside the sandbox work directory/rootfs where the
    /// shared `ca-bundle.pem` is materialized. Required when any binding uses
    /// [`SecretProxyMode::EphemeralCaMitm`].
    pub ca_bundle_directory: Option<PathBuf>,
    pub destination_policy: DestinationPolicy,
    pub resolver: Arc<dyn IpResolver>,
    pub tls: TlsClient,
    pub dialer: Arc<dyn SocketDialer>,
    pub hooks: Arc<dyn EgressRequestHooks>,
}

impl fmt::Debug for RunProxyConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunProxyConfig")
            .field("run_id", &self.run_id)
            .field("bindings", &self.bindings)
            .field("ca_bundle_directory", &self.ca_bundle_directory)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeState {
    Prepared,
    Started,
    Stopped,
}

/// Owns the per-run CA authority, materialized CA bundle, proxies and
/// per-binding listeners for one run.
///
/// `prepare_run` validates/builds the frontends and materializes the CA
/// bundle without binding transports; `start` registers the listeners and
/// lazily binds their transports through `ListenerManager::sync_run`; `stop`
/// removes all listeners and materialized CA artifacts and reports cleanup
/// errors. `start` may run once; `stop` is idempotent. `Drop` performs a
/// best-effort stop because it cannot return errors.
pub struct RunProxyRuntime {
    run_id: String,
    manager: ListenerManager,
    ca_authority: Option<RunCaAuthority>,
    ca_bundle: Option<CaBundleFile>,
    prepared: Vec<RunBindingPlan>,
    state: RuntimeState,
}

impl RunProxyRuntime {
    /// Validates/builds every binding frontend and materializes the run CA
    /// bundle; transports are lazily bound later by [`Self::start`].
    pub fn prepare_run(config: RunProxyConfig) -> Result<Self, ListenerError> {
        let RunProxyConfig {
            run_id,
            bindings,
            ca_bundle_directory,
            destination_policy,
            resolver,
            tls,
            dialer,
            hooks,
        } = config;
        let mut seen_keys = std::collections::HashSet::new();
        let mut seen_unix = std::collections::HashSet::new();
        let mut seen_vsock = std::collections::HashSet::new();
        let mut needs_ca = false;
        for spec in &bindings {
            let key = ListenerKey::from_binding(&spec.binding);
            if key.run_id != run_id {
                return Err(ListenerError::InvalidBinding(
                    "binding run_id does not match runtime run_id",
                ));
            }
            if !seen_keys.insert(key) {
                return Err(ListenerError::DuplicateKey(ListenerKey::from_binding(
                    &spec.binding,
                )));
            }
            spec.binding
                .validate_binding()
                .map_err(|_| ListenerError::InvalidBinding("binding validation failed"))?;
            match &spec.transport {
                TransportKind::UnixGateway {
                    directory,
                    socket_name,
                } => {
                    if !seen_unix.insert((directory.clone(), socket_name.clone())) {
                        return Err(ListenerError::InvalidBinding(
                            "duplicate unix gateway transport endpoint",
                        ));
                    }
                }
                TransportKind::Vsock { port } => {
                    if !seen_vsock.insert(*port) {
                        return Err(ListenerError::InvalidBinding(
                            "duplicate vsock transport port",
                        ));
                    }
                }
            }
            if spec.mode == SecretProxyMode::EphemeralCaMitm {
                needs_ca = true;
            }
        }
        if needs_ca && ca_bundle_directory.is_none() {
            return Err(ListenerError::InvalidBinding(
                "ephemeral_ca_mitm requires a CA bundle directory",
            ));
        }

        let ca_authority = if needs_ca {
            Some(RunCaAuthority::generate()?)
        } else {
            None
        };
        let ca_bundle = match (&ca_authority, &ca_bundle_directory) {
            (Some(authority), Some(directory)) => {
                Some(materialize_ca_bundle(directory, authority.ca_bundle_pem())?)
            }
            _ => None,
        };

        let mut prepared = Vec::with_capacity(bindings.len());
        for spec in bindings {
            prepared.push(build_binding_plan(
                spec,
                ca_authority.as_ref(),
                &destination_policy,
                &resolver,
                &tls,
                &dialer,
                &hooks,
            )?);
        }

        Ok(Self {
            run_id,
            manager: ListenerManager::new(),
            ca_authority,
            ca_bundle,
            prepared,
            state: RuntimeState::Prepared,
        })
    }

    /// Starts every prepared binding listener, lazily binding its transport.
    pub fn start(&mut self) -> Result<(), ListenerError> {
        match self.state {
            RuntimeState::Prepared => {}
            RuntimeState::Started => {
                return Err(ListenerError::InvalidBinding(
                    "run runtime is already started",
                ));
            }
            RuntimeState::Stopped => {
                return Err(ListenerError::InvalidBinding(
                    "run runtime is already stopped",
                ));
            }
        }
        let plans = std::mem::take(&mut self.prepared);
        if let Err(error) = self.manager.sync_run(&self.run_id, plans) {
            let cleanup = self.stop();
            return Err(match cleanup {
                Ok(()) => error,
                Err(cleanup_error) => ListenerError::Egress(EgressError::Io(format!(
                    "listener start failed: {error}; cleanup failed: {cleanup_error}"
                ))),
            });
        }
        self.state = RuntimeState::Started;
        Ok(())
    }

    /// Stops all run listeners, removes sockets and explicitly cleans up the
    /// materialized CA bundle, propagating cleanup errors.
    pub fn stop(&mut self) -> Result<(), ListenerError> {
        if self.state == RuntimeState::Stopped {
            return Ok(());
        }
        let listener_result = self.manager.stop_run(&self.run_id);
        let cleanup_result = match self.ca_bundle.take() {
            Some(bundle) => bundle.cleanup().map_err(ListenerError::Egress),
            None => Ok(()),
        };
        self.prepared.clear();
        self.ca_authority = None;
        self.state = RuntimeState::Stopped;
        match (listener_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(listener_error), Err(cleanup_error)) => {
                Err(ListenerError::Egress(EgressError::Io(format!(
                    "listener stop failed: {listener_error}; CA bundle cleanup failed: {cleanup_error}"
                ))))
            }
        }
    }

    /// Run identifier owned by this runtime.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Materialized `ca-bundle.pem` path while the run is active.
    pub fn ca_bundle_path(&self) -> Option<&Path> {
        self.ca_bundle.as_ref().map(CaBundleFile::path)
    }

    /// PEM bundle shared by every MITM binding of the run.
    pub fn ca_bundle_pem(&self) -> Option<&str> {
        self.ca_authority
            .as_ref()
            .map(RunCaAuthority::ca_bundle_pem)
    }

    /// Currently active listener keys for this run.
    pub fn active_keys(&self) -> Vec<ListenerKey> {
        self.manager.active_keys()
    }

    /// Endpoint of an active binding, if any.
    pub fn binding_endpoint(&self, key: &ListenerKey) -> Option<String> {
        self.manager.binding_endpoint(key)
    }
}

impl Drop for RunProxyRuntime {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn build_binding_plan(
    spec: RunBindingConfig,
    authority: Option<&RunCaAuthority>,
    destination_policy: &DestinationPolicy,
    resolver: &Arc<dyn IpResolver>,
    tls: &TlsClient,
    dialer: &Arc<dyn SocketDialer>,
    hooks: &Arc<dyn EgressRequestHooks>,
) -> Result<RunBindingPlan, ListenerError> {
    let proxy = SecretlessProxy::new(
        spec.binding.clone(),
        resolver.clone(),
        tls.clone(),
        dialer.clone(),
    )?
    .with_destination_policy(destination_policy.clone())
    .with_hooks(hooks.clone());
    let proxy = Arc::new(proxy);
    let frontend = match spec.mode {
        SecretProxyMode::BaseUrlRewrite => ProxyFrontend::BaseUrlRewrite(proxy),
        SecretProxyMode::EphemeralCaMitm => {
            let Some(authority) = authority else {
                return Err(ListenerError::InvalidBinding("missing run CA authority"));
            };
            ProxyFrontend::EphemeralCaMitm(Arc::new(EphemeralCaMitm::with_authority(
                authority, proxy,
            )?))
        }
    };
    Ok(RunBindingPlan {
        binding: spec.binding,
        frontend,
        transport: spec.transport,
    })
}

fn reap_finished_connection_threads(connections: &Mutex<ConnectionState>) {
    let mut finished = Vec::new();
    if let Ok(mut state) = connections.lock() {
        let mut active = Vec::with_capacity(state.threads.len());
        for handle in state.threads.drain(..) {
            if handle.is_finished() {
                finished.push(handle);
            } else {
                active.push(handle);
            }
        }
        state.threads = active;
    }
    for handle in finished {
        let _ = handle.join();
    }
}

fn accept_loop(
    binding: ListenerBinding,
    frontend: ProxyFrontend,
    listener: Arc<dyn TransportListener>,
    stop: Arc<AtomicBool>,
    connections: Arc<Mutex<ConnectionState>>,
    limiter: Arc<ConnectionLimiter>,
) {
    let next_id = AtomicU64::new(1);
    while !stop.load(Ordering::SeqCst) {
        reap_finished_connection_threads(&connections);
        if !limiter.acquire(&stop) {
            break;
        }
        let connection = match listener.accept_authorized(&binding) {
            Ok(connection) => connection,
            Err(TransportError::Shutdown) => {
                limiter.release();
                break;
            }
            Err(_) => {
                limiter.release();
                thread::sleep(CONNECTION_POLL_INTERVAL);
                continue;
            }
        };
        if binding.allows(&connection.peer).is_err() {
            limiter.release();
            continue;
        }
        let id = next_id.fetch_add(1, Ordering::SeqCst);
        if let Ok(clone) = connection.stream.try_clone_stream()
            && let Ok(mut state) = connections.lock()
        {
            state.handles.push((id, clone));
        }
        let thread_frontend = frontend.clone();
        let thread_limiter = limiter.clone();
        let thread_connections = connections.clone();
        let peer = connection.peer;
        let mut stream = connection.stream;
        let spawn = thread::Builder::new()
            .name("xfeat-egress-connection".to_string())
            .spawn(move || {
                match &thread_frontend {
                    ProxyFrontend::BaseUrlRewrite(proxy) => {
                        let _ = proxy.handle_accepted_stream(stream.as_mut(), &peer);
                    }
                    ProxyFrontend::EphemeralCaMitm(mitm) => {
                        let _ = mitm.handle_boxed_connection(stream, &peer);
                    }
                }
                if let Ok(mut state) = thread_connections.lock() {
                    state.handles.retain(|(existing, _)| *existing != id);
                }
                thread_limiter.release();
            });
        match spawn {
            Ok(handle) => {
                if let Ok(mut state) = connections.lock() {
                    state.threads.push(handle);
                }
            }
            Err(_) => {
                limiter.release();
                if let Ok(mut state) = connections.lock() {
                    state.handles.retain(|(existing, _)| *existing != id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use super::{ConnectionState, reap_finished_connection_threads};

    #[test]
    fn finished_connection_threads_are_reaped() {
        let connections = Mutex::new(ConnectionState {
            threads: Vec::new(),
            handles: Vec::new(),
        });
        if let Ok(mut state) = connections.lock() {
            for _ in 0..16 {
                state.threads.push(thread::spawn(|| {}));
            }
        } else {
            panic!("connection state lock poisoned");
        }
        let (sender, receiver) = mpsc::channel();
        let mut remaining = 16usize;
        for _ in 0..200 {
            reap_finished_connection_threads(&connections);
            remaining = match connections.lock() {
                Ok(state) => state.threads.len(),
                Err(_) => panic!("connection state lock poisoned"),
            };
            if remaining == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let _ = sender.send(remaining);
        assert_eq!(receiver.recv().unwrap_or(16), 0);
    }
}
