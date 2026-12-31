#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::error::Error;
use std::fs::{self, File};
use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xfeat_sandbox::GVISOR_HOST_UDS_OPEN_FLAG;
use xfeat_system_tests::lab_container_log_capture_allowed;

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn work_root() -> Result<PathBuf, TestError> {
    Ok(std::env::current_dir()?)
}

fn unique_suffix() -> Result<u128, TestError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
}

fn dynamic_vsock_ports(suffix: u128) -> Result<(u32, u32), TestError> {
    let offset = u32::try_from(suffix % 30_000)
        .map_err(|err| test_error(format!("invalid vsock port offset: {err}")))?;
    let first = 20_000 + offset;
    let second = first + 1;
    Ok((first, second))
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

fn require_absent(haystack: &str, needle: &str, label: &str) -> TestResult {
    if haystack.contains(needle) {
        return Err(test_error(format!(
            "{label} unexpectedly contains {needle:?}:\n{haystack}"
        )));
    }
    Ok(())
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

struct TcpHostListeners {
    listeners: Vec<TcpListener>,
    ports: Vec<u16>,
}

impl TcpHostListeners {
    fn bind_loopback(count: usize) -> Result<Self, TestError> {
        let mut listeners = Vec::with_capacity(count);
        let mut ports = Vec::with_capacity(count);
        for _ in 0..count {
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            listener.set_nonblocking(true)?;
            ports.push(listener.local_addr()?.port());
            listeners.push(listener);
        }
        Ok(Self { listeners, ports })
    }

    fn probe_args(&self) -> Vec<String> {
        self.ports
            .iter()
            .map(|port| format!("tcp4:{port}"))
            .collect()
    }

    fn assert_blocked_in_report(&self, report: &str, label: &str) -> TestResult {
        for port in &self.ports {
            require_contains(report, &format!("tcp4 127.0.0.1:{port} -> BLOCKED:"), label)?;
        }
        Ok(())
    }

    fn assert_no_accepts(&self) -> TestResult {
        for listener in &self.listeners {
            match listener.accept() {
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Ok(_) => {
                    return Err(test_error(
                        "guest connected to a host TCP listener despite default-deny network",
                    ));
                }
                Err(err) => return Err(Box::new(err)),
            }
        }
        Ok(())
    }
}

fn validate_isolation_report(
    report: &str,
    label: &str,
    kernel_prefix: &str,
    expected_vsock: &str,
) -> TestResult {
    require_contains(report, kernel_prefix, label)?;
    require_contains(report, "rootfs_write: BLOCKED:Read-only file system", label)?;
    require_contains(report, "workspace_write: OK:workspace-ok", label)?;
    require_contains(report, expected_vsock, label)?;
    for target in [
        "tcp4 127.0.0.1:17413 -> BLOCKED:",
        "tcp4 127.0.0.1:5432 -> BLOCKED:",
        "tcp4 127.0.0.1:5433 -> BLOCKED:",
        "tcp4 169.254.169.254:80 -> BLOCKED:",
        "tcp4 100.64.0.1:80 -> BLOCKED:",
        "tcp6 ::1:17413 -> BLOCKED:",
        "tcp6 ::ffff:127.0.0.1:17413 -> BLOCKED:",
        "tcp6 fd00:ec2::254:80 -> BLOCKED:",
    ] {
        require_contains(report, target, label)?;
    }
    Ok(())
}

fn gvisor_config(
    rootfs: &Path,
    host_directory: &Path,
    uid: u32,
    gid: u32,
    probe_args: &[String],
) -> Result<String, TestError> {
    let rootfs = rootfs
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 rootfs"))?;
    let host_directory = host_directory
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 host directory"))?;
    let mut args = String::from("\"/xf5-probe\"");
    for arg in probe_args {
        args.push_str(&format!(", \"{arg}\""));
    }
    Ok(format!(
        r#"{{
  "ociVersion": "1.0.0",
  "process": {{
    "user": {{ "uid": 0, "gid": 0 }},
    "args": [{args}],
    "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm"],
    "cwd": "/",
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
  "hostname": "runsc",
  "mounts": [
    {{ "destination": "/proc", "type": "proc", "source": "proc" }},
    {{ "destination": "/dev", "type": "tmpfs", "source": "tmpfs" }},
    {{ "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] }},
    {{ "destination": "/workspace", "type": "tmpfs", "source": "tmpfs", "options": ["rw", "nosuid", "nodev", "size=16m"] }},
    {{ "destination": "/run/xf5-host", "type": "bind", "source": "{host_directory}", "options": ["rbind", "ro"] }}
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
      "memory": {{ "limit": 134217728 }},
      "cpu": {{ "quota": 50000, "period": 100000 }},
      "pids": {{ "limit": 64 }}
    }}
  }}
}}"#
    ))
}

fn create_host_gateway(host_directory: &Path) -> Result<UnixListener, TestError> {
    fs::create_dir_all(host_directory)?;
    let socket = host_directory.join("host.sock");
    match fs::remove_file(&socket) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(Box::new(err)),
    }
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn accept_nonblocking(listener: &UnixListener) -> Result<usize, TestError> {
    let mut accepted = 0;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                accepted += 1;
                let _ = stream.write_all(b"OK\n");
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(accepted),
            Err(err) => return Err(Box::new(err)),
        }
    }
}

struct GvisorRunner<'a> {
    runsc: &'a Path,
    rootfs: &'a Path,
    uid: u32,
    gid: u32,
}

impl GvisorRunner<'_> {
    fn run(
        &self,
        bundle: &Path,
        host_directory: &Path,
        probe_args: &[String],
        open_host_uds: bool,
        container_id: &str,
    ) -> Result<Output, TestError> {
        fs::create_dir_all(bundle)?;
        let config = gvisor_config(self.rootfs, host_directory, self.uid, self.gid, probe_args)?;
        fs::write(bundle.join("config.json"), config)?;
        let state = bundle.join("state");
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&state)?;
        let mut command = Command::new(self.runsc);
        command
            .arg(format!("--root={}", state.display()))
            .arg("--ignore-cgroups")
            .arg("--network=none");
        if open_host_uds {
            command.arg(GVISOR_HOST_UDS_OPEN_FLAG);
        }
        command
            .arg("run")
            .arg("-bundle")
            .arg(bundle)
            .arg(container_id);
        let output = command.output()?;
        if !output.status.success() {
            return Err(test_error(format!(
                "runsc failed for {container_id}: {}",
                output_text(&output)
            )));
        }
        Ok(output)
    }
}

#[test]
fn gvisor_blocks_network_and_uses_per_sandbox_host_unix_gateway() -> TestResult {
    let work = work_root()?;
    let runsc = work.join("gvisor").join("runsc");
    if !runsc.is_file() {
        return Err(test_error(format!(
            "runsc binary does not exist: {}; run mise run test:system:sandbox-linux",
            runsc.display()
        )));
    }
    let rootfs_path = work.join("rootfs");
    if !rootfs_path.is_dir() {
        return Err(test_error(format!(
            "gVisor rootfs does not exist: {}; run mise run test:system:sandbox-linux",
            rootfs_path.display()
        )));
    }
    let rootfs = fs::canonicalize(rootfs_path)?;
    let (uid, gid) = current_uid_gid()?;
    let suffix = unique_suffix()?;
    let root_directory = WorkDirectory::create(&work, "gvisor", suffix)?;
    let root = root_directory.path();
    let tcp_listeners = TcpHostListeners::bind_loopback(3)?;
    let mut probe_args = vec!["unix:/run/xf5-host/host.sock".to_owned()];
    probe_args.extend(tcp_listeners.probe_args());

    let version = Command::new(&runsc).arg("--version").output()?;
    println!("xf5: {}", String::from_utf8_lossy(&version.stdout).trim());

    let negative_host_directory = root.join("host-negative");
    let negative_listener = create_host_gateway(&negative_host_directory)?;
    let runner = GvisorRunner {
        runsc: &runsc,
        rootfs: &rootfs,
        uid,
        gid,
    };
    let negative_output = runner.run(
        &root.join("bundle-negative"),
        &negative_host_directory,
        &probe_args,
        false,
        &format!("xf5-gvisor-negative-{suffix}"),
    )?;
    let negative_report = String::from_utf8_lossy(&negative_output.stdout).into_owned();
    println!("xf5: gvisor_default_report\n{negative_report}");
    validate_isolation_report(
        &negative_report,
        "gvisor default report",
        "uname.release=4.19.0-gvisor",
        "vsock socket(AF_VSOCK): FAILED:Address family not supported by protocol",
    )?;
    require_contains(
        &negative_report,
        "meminfo: MemTotal:         131072 kB",
        "gvisor default report",
    )?;
    require_contains(
        &negative_report,
        "unix /run/xf5-host/host.sock -> BLOCKED:Connection refused",
        "gvisor default report",
    )?;
    require_absent(&negative_report, "-> CONNECTED", "gvisor default report")?;
    tcp_listeners.assert_blocked_in_report(&negative_report, "gvisor default report")?;
    let negative_accepts = accept_nonblocking(&negative_listener)?;
    if negative_accepts != 0 {
        return Err(test_error(format!(
            "default host-uds=none listener accepted {negative_accepts} connection(s)"
        )));
    }
    tcp_listeners.assert_no_accepts()?;
    println!("xf5: gvisor_default host_uds=none listener_accepts=0 unix=BLOCKED");

    let host_directories = [root.join("host-a"), root.join("host-b")];
    let listeners = [
        create_host_gateway(&host_directories[0])?,
        create_host_gateway(&host_directories[1])?,
    ];
    let mut children: Vec<Child> = Vec::new();
    for (index, host_directory) in host_directories.iter().enumerate() {
        let bundle = root.join(format!("bundle-{index}"));
        fs::create_dir_all(&bundle)?;
        let config = gvisor_config(&rootfs, host_directory, uid, gid, &probe_args)?;
        fs::write(bundle.join("config.json"), config)?;
        let state = bundle.join("state");
        fs::create_dir_all(&state)?;
        let mut command = Command::new(&runsc);
        command
            .arg(format!("--root={}", state.display()))
            .arg("--ignore-cgroups")
            .arg("--network=none")
            .arg(GVISOR_HOST_UDS_OPEN_FLAG)
            .arg("run")
            .arg("-bundle")
            .arg(&bundle)
            .arg(format!("xf5-gvisor-open-{suffix}-{index}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        children.push(command.spawn()?);
    }
    let mut reports = Vec::new();
    for child in children {
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(test_error(format!(
                "runsc --host-uds=open failed: {}",
                output_text(&output)
            )));
        }
        reports.push(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    for (index, report) in reports.iter().enumerate() {
        println!("xf5: gvisor_open_{index}_report\n{report}");
        require_contains(
            report,
            "unix /run/xf5-host/host.sock -> CONNECTED",
            "gvisor host-uds=open report",
        )?;
        require_contains(
            report,
            "rootfs_write: BLOCKED:Read-only file system",
            "gvisor host-uds=open report",
        )?;
        require_contains(
            report,
            "workspace_write: OK:workspace-ok",
            "gvisor host-uds=open report",
        )?;
        require_absent(
            report,
            "tcp4 127.0.0.1:17413 -> CONNECTED",
            "gvisor host-uds=open report",
        )?;
        require_absent(
            report,
            "tcp4 169.254.169.254:80 -> CONNECTED",
            "gvisor host-uds=open report",
        )?;
        tcp_listeners.assert_blocked_in_report(report, "gvisor host-uds=open report")?;
    }
    tcp_listeners.assert_no_accepts()?;
    let accepts_a = accept_nonblocking(&listeners[0])?;
    let accepts_b = accept_nonblocking(&listeners[1])?;
    if accepts_a != 1 || accepts_b != 1 {
        return Err(test_error(format!(
            "per-sandbox Unix gateways expected one accept each, got ({accepts_a}, {accepts_b})"
        )));
    }
    println!(
        "xf5: gvisor_open host_uds=open per_sandbox_accepts=({accepts_a}, {accepts_b}) unix=CONNECTED"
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
            "Kata test requires the disposable privileged lab container started by mise run test:system:sandbox-linux (missing /.dockerenv and /run/.containerenv); refusing to touch /dev/log",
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

fn ctr_base_command(lab: &KataLab, namespace: &str, args: &[String]) -> Command {
    let mut command = Command::new("timeout");
    command.arg("90s").arg("ctr");
    command.arg("-a").arg(lab.socket());
    command.arg("-n").arg(namespace);
    command.args(args.iter().map(String::as_str));
    command
}

fn kata_run_args(rootfs: &str, container_id: &str, command_args: &[String]) -> Vec<String> {
    let mut result: Vec<String> = [
        "run",
        "--rm",
        "--runtime",
        "io.containerd.kata.v2",
        "--rootfs",
        rootfs,
        "--read-only",
        "--memory-limit",
        "134217728",
        "--cpus",
        "0.5",
        "--mount",
        "type=tmpfs,src=tmpfs,dst=/workspace,options=rw:nosuid:nodev:size=16m",
        "--mount",
        "type=cgroup,src=cgroup,dst=/sys/fs/cgroup",
        container_id,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    result.extend(command_args.iter().cloned());
    result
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

fn wait_for_two_guest_cids(
    id_a: &str,
    id_b: &str,
    timeout: Duration,
) -> Result<(u32, u32), TestError> {
    let deadline = Instant::now() + timeout;
    let mut cid_a = None;
    let mut cid_b = None;
    while Instant::now() < deadline {
        if cid_a.is_none() {
            cid_a = qemu_guest_cid_for(id_a);
        }
        if cid_b.is_none() {
            cid_b = qemu_guest_cid_for(id_b);
        }
        if let (Some(first), Some(second)) = (cid_a, cid_b) {
            return Ok((first, second));
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(test_error(format!(
        "did not observe both parallel QEMU processes: cid_a={cid_a:?} cid_b={cid_b:?}"
    )))
}

fn spawn_vsock_listener(helper: &str, port: u32, expected_cid: u32) -> Result<Child, TestError> {
    let child = Command::new(helper)
        .arg("listen")
        .arg(port.to_string())
        .arg(expected_cid.to_string())
        .arg("2")
        .arg("25000")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(child)
}

fn validate_kata_report(report: &str) -> TestResult {
    validate_isolation_report(
        report,
        "kata isolation report",
        "uname.release=6.18.62",
        "vsock socket(AF_VSOCK): OK",
    )?;
    require_contains(
        report,
        "cgroup /sys/fs/cgroup/memory.max: 134217728",
        "kata isolation report",
    )?;
    require_contains(
        report,
        "cgroup /sys/fs/cgroup/cpu.max: 50000 100000",
        "kata isolation report",
    )?;
    Ok(())
}

#[test]
fn kata_microvm_isolated_and_parallel_vsock_listeners_reject_neighbors() -> TestResult {
    require_lab_container()?;
    let work = work_root()?;
    let rootfs_path = work.join("rootfs");
    if !rootfs_path.is_dir() {
        return Err(test_error(format!(
            "Kata rootfs does not exist: {}; run mise run test:system:sandbox-linux",
            rootfs_path.display()
        )));
    }
    let vsock_host_path = work.join("bin").join("xf5-vsock-host");
    if !vsock_host_path.is_file() {
        return Err(test_error(format!(
            "vsock host helper does not exist: {}; run mise run test:system:sandbox-linux",
            vsock_host_path.display()
        )));
    }
    let rootfs = fs::canonicalize(&rootfs_path)?
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 rootfs"))?
        .to_owned();
    let vsock_host = fs::canonicalize(&vsock_host_path)?
        .to_str()
        .ok_or_else(|| test_error("non-UTF-8 vsock host helper path"))?
        .to_owned();
    let suffix = unique_suffix()?;
    let (port_a, port_b) = dynamic_vsock_ports(suffix)?;
    let lab = KataLab::start(&work.join(format!("kata-{suffix}")))?;
    let namespace = format!("xf5-sandbox-{suffix}");
    let version_args = ["version".to_owned()];
    let ctr_version = ctr_base_command(&lab, &namespace, &version_args).output()?;
    println!("xf5: ctr_version\n{}", output_text(&ctr_version));

    let tcp_listeners = TcpHostListeners::bind_loopback(3)?;
    let tcp_args = tcp_listeners.probe_args();

    let isolation_id = format!("xf5-kata-isolation-{suffix}");
    let mut isolation_command = vec!["/xf5-probe".to_owned()];
    isolation_command.extend(tcp_args.iter().cloned());
    let args = kata_run_args(&rootfs, &isolation_id, &isolation_command);
    let mut command = ctr_base_command(&lab, &namespace, &args);
    let output = command.output()?;
    if !output.status.success() {
        return Err(test_error(format!(
            "Kata isolation run failed: {}",
            output_text(&output)
        )));
    }
    let report = String::from_utf8_lossy(&output.stdout).into_owned();
    println!("xf5: kata_isolation_report\n{report}");
    validate_kata_report(&report)?;
    tcp_listeners.assert_blocked_in_report(&report, "kata isolation report")?;
    require_contains(
        &report,
        "cgroup /sys/fs/cgroup/pids.max: max",
        "kata isolation report (Kata 4.5 did not apply the OCI pids limit in this lab)",
    )?;
    tcp_listeners.assert_no_accepts()?;
    println!("xf5: kata_host_tcp_listeners_accepts=0");

    let id_a = format!("xf5-kata-vm-a-{suffix}");
    let id_b = format!("xf5-kata-vm-b-{suffix}");
    let mut command_a_args = vec![
        "/xf5-probe".to_owned(),
        "vsock-client".to_owned(),
        port_a.to_string(),
        port_b.to_string(),
        "token-a".to_owned(),
    ];
    command_a_args.extend(tcp_args.iter().cloned());
    let mut command_b_args = vec![
        "/xf5-probe".to_owned(),
        "vsock-client".to_owned(),
        port_b.to_string(),
        port_a.to_string(),
        "token-b".to_owned(),
    ];
    command_b_args.extend(tcp_args.iter().cloned());
    let args_a = kata_run_args(&rootfs, &id_a, &command_a_args);
    let args_b = kata_run_args(&rootfs, &id_b, &command_b_args);
    let mut command_a = ctr_base_command(&lab, &namespace, &args_a);
    let mut command_b = ctr_base_command(&lab, &namespace, &args_b);
    command_a.stdout(Stdio::piped()).stderr(Stdio::piped());
    command_b.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child_a = command_a.spawn()?;
    let child_b = command_b.spawn()?;

    let (cid_a, cid_b) = wait_for_two_guest_cids(&id_a, &id_b, Duration::from_secs(20))?;
    if cid_a == cid_b {
        return Err(test_error(format!(
            "parallel microVMs reported the same guest CID {cid_a}"
        )));
    }
    println!(
        "xf5: kata_parallel_vms id_a={id_a} cid_a={cid_a} id_b={id_b} cid_b={cid_b} parallel=true"
    );

    let listener_a = spawn_vsock_listener(&vsock_host, port_a, cid_a)?;
    let listener_b = spawn_vsock_listener(&vsock_host, port_b, cid_b)?;
    let listener_a_output = listener_a.wait_with_output()?;
    let listener_b_output = listener_b.wait_with_output()?;
    let listener_a_log = output_text(&listener_a_output);
    let listener_b_log = output_text(&listener_b_output);
    println!("xf5: vsock_listener_a\n{listener_a_log}");
    println!("xf5: vsock_listener_b\n{listener_b_log}");
    if !listener_a_output.status.success() || !listener_b_output.status.success() {
        return Err(test_error(format!(
            "vsock listener failed: a={listener_a_log} b={listener_b_log}"
        )));
    }

    let output_a = child_a.wait_with_output()?;
    let output_b = child_b.wait_with_output()?;
    if !output_a.status.success() || !output_b.status.success() {
        return Err(test_error(format!(
            "parallel Kata run failed: a={} b={}",
            output_text(&output_a),
            output_text(&output_b)
        )));
    }
    let report_a = String::from_utf8_lossy(&output_a.stdout).into_owned();
    let report_b = String::from_utf8_lossy(&output_b.stdout).into_owned();
    println!("xf5: kata_vm_a_report\n{report_a}");
    println!("xf5: kata_vm_b_report\n{report_b}");

    require_contains(
        &listener_a_log,
        &format!("peer_cid={cid_a} expected_cid={cid_a} token=token-a -> ALLOWED"),
        "listener A",
    )?;
    require_contains(
        &listener_a_log,
        &format!("peer_cid={cid_b} expected_cid={cid_a} token=token-b -> REJECTED"),
        "listener A",
    )?;
    require_absent(&listener_a_log, "token=token-b -> ALLOWED", "listener A")?;
    require_contains(
        &listener_b_log,
        &format!("peer_cid={cid_b} expected_cid={cid_b} token=token-b -> ALLOWED"),
        "listener B",
    )?;
    require_contains(
        &listener_b_log,
        &format!("peer_cid={cid_a} expected_cid={cid_b} token=token-a -> REJECTED"),
        "listener B",
    )?;
    require_absent(&listener_b_log, "token=token-a -> ALLOWED", "listener B")?;

    require_contains(
        &report_a,
        &format!("vsock own port={port_a} -> ALLOWED token=token-a"),
        "vm A report",
    )?;
    require_contains(
        &report_a,
        &format!("vsock cross port={port_b} -> REJECTED token=token-a"),
        "vm A report",
    )?;
    require_absent(&report_a, "token-b", "vm A report")?;
    require_contains(
        &report_b,
        &format!("vsock own port={port_b} -> ALLOWED token=token-b"),
        "vm B report",
    )?;
    require_contains(
        &report_b,
        &format!("vsock cross port={port_a} -> REJECTED token=token-b"),
        "vm B report",
    )?;
    require_absent(&report_b, "token-a", "vm B report")?;
    validate_isolation_report(
        &report_a,
        "vm A isolation report",
        "uname.release=6.18.62",
        "vsock socket(AF_VSOCK): OK",
    )?;
    validate_isolation_report(
        &report_b,
        "vm B isolation report",
        "uname.release=6.18.62",
        "vsock socket(AF_VSOCK): OK",
    )?;
    tcp_listeners.assert_blocked_in_report(&report_a, "vm A isolation report")?;
    tcp_listeners.assert_blocked_in_report(&report_b, "vm B isolation report")?;
    tcp_listeners.assert_no_accepts()?;
    println!(
        "xf5: kata_vsock_cross_rejected cid_a={cid_a} cid_b={cid_b} tokens=(token-a, token-b)"
    );
    Ok(())
}
