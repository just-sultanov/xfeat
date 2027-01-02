#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::error::Error;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xfeat_secrets::{
    BotSigningKey, ChangeSetState, CommitIdentity, NoopGitAuditHook, PeerIdentity, SigningBinding,
    SigningPolicy, SshSigningProxy, TransportPeer,
};
use xfeat_system_tests::lab_container_log_capture_allowed;
use xfeat_test_support::git_fixture::{BranchResolver, FixtureRepositoryMetadata};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
const TASK_ID: &str = "0190a000-0000-7000-8000-000000000003";
const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
const FIXTURE_BASE_OID: &str = "1111111111111111111111111111111111111111";
const UNIX_SOCKET_PATH_MAX_BYTES: usize = 107;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn fixture_metadata() -> FixtureRepositoryMetadata {
    FixtureRepositoryMetadata {
        task_id: TASK_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt: 0,
        repository_id: REPOSITORY_ID.to_string(),
        slug: "repository".to_string(),
        branch_repository_token: "repository".to_string(),
        base_oid: FIXTURE_BASE_OID.to_string(),
        upstream_url: "https://fixture.invalid/upstream.git".to_string(),
    }
}

fn expected_refname() -> Result<String, TestError> {
    Ok(BranchResolver::new()
        .resolve(&fixture_metadata())?
        .expected_refname)
}

fn ensure_unix_socket_path_fits(path: &Path) -> TestResult {
    let length = path.as_os_str().as_encoded_bytes().len();
    if length > UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(test_error(format!(
            "Unix socket path is too long for sockaddr_un ({length} > {UNIX_SOCKET_PATH_MAX_BYTES} bytes): {}",
            path.display()
        )));
    }
    Ok(())
}

fn work_relative_path(work: &Path, path: &Path) -> Result<PathBuf, TestError> {
    let relative = path.strip_prefix(work).map_err(|_| {
        test_error(format!(
            "socket path {} is not under work directory {}",
            path.display(),
            work.display()
        ))
    })?;
    ensure_unix_socket_path_fits(relative)?;
    Ok(relative.to_path_buf())
}

struct WorkDirectory {
    path: PathBuf,
}

impl WorkDirectory {
    fn create(parent: &Path, prefix: &str, suffix: u128) -> Result<Self, TestError> {
        let path = parent.join(format!("{prefix}-{suffix}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorkDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn output_text(output: &Output) -> String {
    format!(
        "status={}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn require_contains(haystack: &str, needle: &str, label: &str) -> TestResult {
    if !haystack.contains(needle) {
        return Err(test_error(format!(
            "{label} is missing {needle:?}:\n{haystack}"
        )));
    }
    Ok(())
}

struct ProxyOutcomes {
    results: mpsc::Receiver<Vec<Result<usize, String>>>,
    stop: Arc<AtomicBool>,
}

impl ProxyOutcomes {
    fn collect(self, expected: usize) -> Result<Vec<Result<usize, String>>, TestError> {
        let mut results = self
            .results
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| test_error("evaluated signing proxy connections timed out"))?;
        self.stop.store(true, Ordering::Relaxed);
        if results.len() < expected {
            results.truncate(expected);
        }
        if results.len() != expected {
            return Err(test_error(format!(
                "expected {expected} signing proxy connections, got {}",
                results.len()
            )));
        }
        Ok(results)
    }
}

fn start_signing_server(
    socket_path: &Path,
    peer_identity: PeerIdentity,
) -> Result<ProxyOutcomes, TestError> {
    ensure_unix_socket_path_fits(socket_path)?;
    let listener = UnixListener::bind(socket_path)?;
    listener.set_nonblocking(true)?;
    let trusted = CommitIdentity::new("XFeat Bot", "bot@xfeat.invalid")?;
    let key = BotSigningKey::from_seed("bot@xfeat", [7_u8; 32])?;
    let expected_refname = expected_refname()?;
    let policy = SigningPolicy {
        organization_id: ORGANIZATION_ID.to_string(),
        repository_id: REPOSITORY_ID.to_string(),
        run_id: RUN_ID.to_string(),
        attempt: 0,
        expected_refname: expected_refname.clone(),
        expected_parents: Vec::new(),
        trusted_author_identity: trusted.clone(),
        trusted_committer_identity: trusted,
        change_set_id: CHANGE_SET_ID.to_string(),
        change_set_state: ChangeSetState::Open,
    };
    let binding = SigningBinding {
        run_id: RUN_ID.to_string(),
        expected_refname,
        fencing_token: 7,
        peer_identity: peer_identity.clone(),
        policy,
    };
    let proxy =
        Arc::new(SshSigningProxy::new(binding, key)?.with_audit_hook(Arc::new(NoopGitAuditHook)));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let peer = TransportPeer {
            identity: peer_identity,
            fencing_token: "7".to_string(),
        };
        let mut results = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(90);
        while !stop_thread.load(Ordering::Relaxed) && results.len() < 2 && Instant::now() < deadline
        {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let result = proxy
                        .handle_stream(&mut stream, &peer)
                        .map(|signed| signed.binary.len())
                        .map_err(|error| error.to_string());
                    results.push(result);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        let _ = sender.send(results);
    });
    Ok(ProxyOutcomes {
        results: receiver,
        stop,
    })
}

fn current_uid_gid() -> Result<(u32, u32), TestError> {
    let uid = Command::new("id").arg("-u").output()?;
    let gid = Command::new("id").arg("-g").output()?;
    if !uid.status.success() || !gid.status.success() {
        return Err(test_error("id -u / id -g failed"));
    }
    let uid = String::from_utf8_lossy(&uid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|err| test_error(format!("invalid uid: {err}")))?;
    let gid = String::from_utf8_lossy(&gid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|err| test_error(format!("invalid gid: {err}")))?;
    Ok((uid, gid))
}

fn unique_suffix() -> Result<u128, TestError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
}

fn dynamic_vsock_port(suffix: u128) -> Result<u32, TestError> {
    let offset = u32::try_from(suffix % 30_000)
        .map_err(|err| test_error(format!("invalid vsock port offset: {err}")))?;
    Ok(20_000 + offset)
}

fn gvisor_config(
    rootfs: &Path,
    host_directory: &Path,
    uid: u32,
    gid: u32,
    hostname: &str,
) -> Result<String, TestError> {
    let rootfs = rootfs
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 rootfs"))?;
    let host_directory = host_directory
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 host directory"))?;
    let expected_refname = expected_refname()?;
    Ok(format!(
        r#"{{
  "ociVersion": "1.0.0",
  "process": {{
    "user": {{ "uid": 0, "gid": 0 }},
    "args": ["/xf7-sandbox-test"],
    "env": [
      "PATH=/usr/bin:/bin",
      "TERM=xterm",
      "HOME=/tmp",
      "TMPDIR=/tmp",
      "XFEAT_TARGET_REFERENCE={expected_refname}",
      "XFEAT_SSH_PROXY_SOCKET=/run/xf7-host/ssh.sock"
    ],
    "cwd": "/workspace",
    "capabilities": {{
      "bounding": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
      "effective": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
      "inheritable": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
      "permitted": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"]
    }},
    "rlimits": [{{ "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 }}],
    "terminal": false
  }},
  "root": {{ "path": "{rootfs}", "readonly": true }},
  "hostname": "{hostname}",
  "mounts": [
    {{ "destination": "/proc", "type": "proc", "source": "proc" }},
    {{ "destination": "/workspace", "type": "tmpfs", "source": "tmpfs", "options": ["rw", "nosuid", "nodev", "size=128m"] }},
    {{ "destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["rw", "nosuid", "nodev", "size=32m"] }},
    {{ "destination": "/run/xf7-host", "type": "bind", "source": "{host_directory}", "options": ["rbind", "ro"] }}
  ],
  "linux": {{
    "namespaces": [
      {{ "type": "user" }},
      {{ "type": "pid" }},
      {{ "type": "ipc" }},
      {{ "type": "uts" }},
      {{ "type": "mount" }},
      {{ "type": "network" }}
    ],
    "uidMappings": [{{ "containerID": 0, "hostID": {uid}, "size": 1 }}],
    "gidMappings": [{{ "containerID": 0, "hostID": {gid}, "size": 1 }}],
    "resources": {{
      "memory": {{ "limit": 536870912 }},
      "cpu": {{ "quota": 100000, "period": 100000 }},
      "pids": {{ "limit": 256 }}
    }}
  }}
}}"#
    ))
}

fn work_root() -> Result<PathBuf, TestError> {
    Ok(std::env::current_dir()?)
}

#[test]
fn gvisor_sandbox_runs_git_signing_and_cargo_tests() -> TestResult {
    let work = work_root()?;
    let runsc_path = work.join("gvisor").join("runsc");
    if !runsc_path.is_file() {
        return Err(test_error(format!(
            "runsc binary does not exist: {}; run mise run test:system:git-sandbox",
            runsc_path.display()
        )));
    }
    let rootfs_path = work.join("rootfs");
    if !rootfs_path.is_dir() {
        return Err(test_error(format!(
            "gVisor rootfs does not exist: {}; run mise run test:system:git-sandbox",
            rootfs_path.display()
        )));
    }
    let rootfs = fs::canonicalize(rootfs_path)?;
    let suffix = unique_suffix()?;
    let root_directory = WorkDirectory::create(&work, "gvisor", suffix)?;
    let root = root_directory.path();
    let host_directory = root.join("host");
    fs::create_dir_all(&host_directory)?;
    let (uid, gid) = current_uid_gid()?;

    let signing_socket = work_relative_path(&work, &host_directory.join("ssh.sock"))?;
    let server = start_signing_server(
        &signing_socket,
        PeerIdentity::IsolatedGatewayToken(format!("git-sandbox-gvisor-{suffix}")),
    )?;

    let bundle = root.join("bundle");
    fs::create_dir_all(&bundle)?;
    fs::write(
        bundle.join("config.json"),
        gvisor_config(
            &rootfs,
            &host_directory,
            uid,
            gid,
            &format!("git-sandbox-runsc-{suffix}"),
        )?,
    )?;
    let state = bundle.join("state");
    fs::create_dir_all(&state)?;
    let container_id = format!("git-sandbox-gvisor-{suffix}");

    let output = Command::new(&runsc_path)
        .arg(format!("--root={}", state.display()))
        .arg("--ignore-cgroups")
        .arg("--network=none")
        .arg("--host-uds=open")
        .arg("run")
        .arg("-bundle")
        .arg(&bundle)
        .arg(&container_id)
        .output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "runsc failed: {}",
            output_text(&output)
        )));
    }
    let report = String::from_utf8_lossy(&output.stdout).into_owned();
    println!("xf7: gvisor_sandbox_report\n{report}");
    require_contains(
        &report,
        "xf7: sandbox git_version=git version",
        "gvisor report",
    )?;
    require_contains(&report, "gpgsig=true", "gvisor report")?;
    require_contains(
        &report,
        "xf7: sandbox tag_signing_blocked=true",
        "gvisor report",
    )?;
    require_contains(
        &report,
        "xf7: gateway accepted signed fast-forward push",
        "gvisor report",
    )?;
    require_contains(&report, "test result: ok. 16 passed", "gvisor report")?;
    require_contains(
        &report,
        "xf7: sandbox cargo_tests_passed=true",
        "gvisor report",
    )?;

    let outcomes = server.collect(2)?;
    match outcomes.as_slice() {
        [Ok(bytes), Err(error)] if *bytes > 0 && error.contains("only Git commit objects") => {}
        other => {
            return Err(test_error(format!(
                "unexpected gVisor signing outcomes: {other:?}"
            )));
        }
    }
    println!(
        "xf7: gvisor_signing_outcomes={:?}",
        outcomes.iter().map(|r| r.is_ok()).collect::<Vec<_>>()
    );
    Ok(())
}

fn require_lab_container() -> TestResult {
    let docker_marker = Path::new("/.dockerenv").exists();
    let container_marker = Path::new("/run/.containerenv").exists();
    if lab_container_log_capture_allowed(docker_marker, container_marker) {
        Ok(())
    } else {
        Err(test_error(
            "Kata test requires the disposable privileged lab container started by mise run test:system:git-sandbox (missing /.dockerenv and /run/.containerenv); refusing to touch /dev/log",
        ))
    }
}

struct KataLab {
    containerd: Option<Child>,
    stop: Arc<AtomicBool>,
    syslog: Option<thread::JoinHandle<()>>,
    work: PathBuf,
    log_installed: bool,
}

impl KataLab {
    fn start(work: &Path) -> Result<Self, TestError> {
        require_lab_container()?;
        let mut lab = Self {
            containerd: None,
            stop: Arc::new(AtomicBool::new(false)),
            syslog: None,
            work: work.to_path_buf(),
            log_installed: false,
        };
        fs::create_dir_all(&lab.work)?;
        match fs::remove_file("/dev/log") {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(Box::new(err)),
        }
        let log = UnixDatagram::bind("/dev/log")?;
        lab.log_installed = true;
        log.set_nonblocking(true)?;
        let stop_thread = Arc::clone(&lab.stop);
        let syslog_path = lab.work.join("syslog.txt");
        lab.syslog = Some(thread::spawn(move || {
            let mut file = File::create(&syslog_path).ok();
            let mut buffer = [0_u8; 16_384];
            while !stop_thread.load(Ordering::Relaxed) {
                match log.recv(&mut buffer) {
                    Ok(n) => {
                        if let Some(file) = file.as_mut() {
                            let _ = file.write_all(&buffer[..n]);
                            let _ = file.write_all(b"\n");
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        }));
        let socket = lab.work.join("containerd.sock");
        let root = lab.work.join("containerd-root");
        let state = lab.work.join("containerd-state");
        let log_path = lab.work.join("containerd.log");
        let log_file = File::create(&log_path)?;
        let log_err = log_file.try_clone()?;
        let child = Command::new("containerd")
            .arg("--address")
            .arg(&socket)
            .arg("--root")
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--log-level")
            .arg("error")
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()?;
        lab.containerd = Some(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if socket.exists() {
                return Ok(lab);
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(test_error(format!(
            "containerd socket did not appear: {}",
            socket.display()
        )))
    }

    fn socket(&self) -> PathBuf {
        self.work.join("containerd.sock")
    }
}

impl Drop for KataLab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(mut child) = self.containerd.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.syslog.take() {
            let _ = handle.join();
        }
        if self.log_installed {
            let _ = fs::remove_file("/dev/log");
            self.log_installed = false;
        }
        let _ = fs::remove_dir_all(&self.work);
    }
}

#[test]
fn unix_socket_path_guard_enforces_sun_path_limit() -> TestResult {
    let work =
        Path::new("/home/runner/work/xfeat/xfeat/target/system-tests/git-sandbox-0123456789abcdef");
    let absolute = work
        .join("gvisor-1234567890123456789")
        .join("host")
        .join("ssh.sock");
    if absolute.as_os_str().as_encoded_bytes().len() <= UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(test_error(
            "fixture absolute socket path must exceed sockaddr_un limit",
        ));
    }
    let relative = work_relative_path(work, &absolute)?;
    if relative != Path::new("gvisor-1234567890123456789/host/ssh.sock") {
        return Err(test_error(format!(
            "unexpected relative socket path: {}",
            relative.display()
        )));
    }
    ensure_unix_socket_path_fits(Path::new(&"a".repeat(UNIX_SOCKET_PATH_MAX_BYTES)))?;
    let over_limit = "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES + 1);
    if ensure_unix_socket_path_fits(Path::new(&over_limit)).is_ok() {
        return Err(test_error(
            "overlong Unix socket path must be rejected by sockaddr_un guard",
        ));
    }
    Ok(())
}

fn read_pid_cmdline(pid: &str) -> Option<Vec<String>> {
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    if args.is_empty() { None } else { Some(args) }
}

fn qemu_guest_cid_for(container_id: &str) -> Option<u32> {
    let expected_name = format!("sandbox-{container_id}");
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if !name.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Some(args) = read_pid_cmdline(&name) else {
            continue;
        };
        if !args.iter().any(|arg| arg == &expected_name) {
            continue;
        }
        for arg in &args {
            let Some(position) = arg.find("guest-cid=") else {
                continue;
            };
            let rest = &arg[position + "guest-cid=".len()..];
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            if let Ok(cid) = digits.parse::<u32>() {
                return Some(cid);
            }
        }
    }
    None
}

fn wait_for_guest_cid(container_id: &str, timeout: Duration) -> Result<u32, TestError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(cid) = qemu_guest_cid_for(container_id) {
            return Ok(cid);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(test_error(format!(
        "did not observe QEMU process guest-cid for {container_id}"
    )))
}

#[test]
fn kata_sandbox_runs_git_signing_over_vsock_and_cargo_tests() -> TestResult {
    require_lab_container()?;
    let work = work_root()?;
    let rootfs_path = work.join("rootfs");
    if !rootfs_path.is_dir() {
        return Err(test_error(format!(
            "Kata rootfs does not exist: {}; run mise run test:system:git-sandbox",
            rootfs_path.display()
        )));
    }
    let bridge_path = work.join("bin").join("xf7-vsock-bridge");
    if !bridge_path.is_file() {
        return Err(test_error(format!(
            "vsock bridge does not exist: {}; run mise run test:system:git-sandbox",
            bridge_path.display()
        )));
    }
    let rootfs = fs::canonicalize(&rootfs_path)?
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 rootfs"))?
        .to_owned();
    let bridge = fs::canonicalize(&bridge_path)?
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 vsock bridge path"))?
        .to_owned();
    let suffix = unique_suffix()?;
    let lab = KataLab::start(&work.join(format!("kata-{suffix}")))?;
    let socket_path = work_relative_path(&work, &lab.work.join("ssh.sock"))?;

    let container_id = format!("git-sandbox-kata-{suffix}");
    let namespace = format!("git-sandbox-{suffix}");
    let port = dynamic_vsock_port(suffix)?;
    let expected_refname = expected_refname()?;
    let mut command = Command::new("timeout");
    command
        .arg("120s")
        .arg("ctr")
        .arg("-a")
        .arg(lab.socket())
        .arg("-n")
        .arg(&namespace)
        .args([
            "run",
            "--rm",
            "--runtime",
            "io.containerd.kata.v2",
            "--rootfs",
            &rootfs,
            "--read-only",
            "--memory-limit",
            "536870912",
            "--cpus",
            "1.0",
            "--mount",
            "type=tmpfs,src=tmpfs,dst=/workspace,options=rw:nosuid:nodev:size=128m",
            "--mount",
            "type=tmpfs,src=tmpfs,dst=/tmp,options=rw:nosuid:nodev:size=32m",
            "--env",
            "PATH=/usr/bin:/bin",
            "--env",
            &format!("XFEAT_TARGET_REFERENCE={expected_refname}"),
            "--env",
            &format!("XFEAT_SSH_PROXY_VSOCK_PORT={port}"),
            "--env",
            "XFEAT_SSH_PROXY_VSOCK_CLIENT=/xf7-vsock-client",
            &container_id,
            "/xf7-sandbox-test",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn()?;
    let cid = wait_for_guest_cid(&container_id, Duration::from_secs(20))?;
    println!("xf7: kata_sandbox cid={cid} port={port}");
    let server = start_signing_server(&socket_path, PeerIdentity::VsockGuestCid(cid))?;

    let bridge_child = Command::new("timeout")
        .arg("120s")
        .arg(&bridge)
        .arg(port.to_string())
        .arg(cid.to_string())
        .arg(&socket_path)
        .arg("2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let container_output = child.wait_with_output()?;
    let bridge_output = bridge_child.wait_with_output()?;
    let container_log = output_text(&container_output);
    let bridge_log = output_text(&bridge_output);
    println!("xf7: kata_sandbox_report\n{container_log}");
    println!("xf7: kata_vsock_bridge_report\n{bridge_log}");
    if !container_output.status.success() {
        return Err(test_error(format!(
            "Kata sandbox test failed: {container_log}"
        )));
    }
    if !bridge_output.status.success() {
        return Err(test_error(format!("vsock bridge failed: {bridge_log}")));
    }
    let report = String::from_utf8_lossy(&container_output.stdout).into_owned();
    require_contains(
        &report,
        "xf7: sandbox git_version=git version",
        "Kata report",
    )?;
    require_contains(&report, "gpgsig=true", "Kata report")?;
    require_contains(
        &report,
        "xf7: sandbox tag_signing_blocked=true",
        "Kata report",
    )?;
    require_contains(
        &report,
        "xf7: gateway accepted signed fast-forward push",
        "Kata report",
    )?;
    require_contains(&report, "test result: ok. 16 passed", "Kata report")?;
    require_contains(
        &report,
        "xf7: sandbox cargo_tests_passed=true",
        "Kata report",
    )?;
    let bridge_text = String::from_utf8_lossy(&bridge_output.stdout).into_owned();
    require_contains(
        &bridge_text,
        &format!("peer_cid={cid} expected_cid={cid} -> ALLOWED"),
        "vsock bridge report",
    )?;
    require_contains(&bridge_text, "accepts=2 failures=0", "vsock bridge report")?;

    let outcomes = server.collect(2)?;
    match outcomes.as_slice() {
        [Ok(bytes), Err(error)] if *bytes > 0 && error.contains("only Git commit objects") => {}
        other => {
            return Err(test_error(format!(
                "unexpected Kata signing outcomes: {other:?}"
            )));
        }
    }
    println!(
        "xf7: kata_signing_outcomes={:?}",
        outcomes.iter().map(|r| r.is_ok()).collect::<Vec<_>>()
    );
    Ok(())
}
