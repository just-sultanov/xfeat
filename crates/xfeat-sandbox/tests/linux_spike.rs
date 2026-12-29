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

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn env_required(name: &str) -> Result<String, TestError> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn work_root() -> Result<PathBuf, TestError> {
    let root = std::env::var("XFEAT_XF5_WORK_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("target/xf5-spike"));
    fs::create_dir_all(&root)?;
    if root.is_relative() {
        Ok(std::env::current_dir()?.join(&root))
    } else {
        Ok(root)
    }
}

fn unique_suffix() -> Result<u128, TestError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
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
    probe_args: &[&str],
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
        probe_args: &[&str],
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
#[ignore = "requires runsc and the XF-5 rootfs built by mise run sandbox:linux-spike"]
fn gvisor_blocks_network_and_uses_per_sandbox_host_unix_gateway() -> TestResult {
    let runsc = PathBuf::from(env_required("XFEAT_XF5_GVISOR_BIN")?);
    if !runsc.is_file() {
        return Err(test_error(format!(
            "runsc binary does not exist: {}",
            runsc.display()
        )));
    }
    let rootfs = fs::canonicalize(env_required("XFEAT_XF5_ROOTFS")?)?;
    let root = work_root()?.join(format!("gvisor-{}", unique_suffix()?));
    fs::create_dir_all(&root)?;
    let (uid, gid) = current_uid_gid()?;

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
        &["unix:/run/xf5-host/host.sock"],
        false,
        "xf5-gvisor-negative",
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
    let negative_accepts = accept_nonblocking(&negative_listener)?;
    if negative_accepts != 0 {
        return Err(test_error(format!(
            "default host-uds=none listener accepted {negative_accepts} connection(s)"
        )));
    }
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
        let config = gvisor_config(
            &rootfs,
            host_directory,
            uid,
            gid,
            &["unix:/run/xf5-host/host.sock"],
        )?;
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
            .arg(format!("xf5-gvisor-open-{index}"))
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
    }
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

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

struct KataLab {
    containerd: Option<Child>,
    stop: Arc<AtomicBool>,
    syslog: Option<thread::JoinHandle<()>>,
    work: PathBuf,
}

impl KataLab {
    fn start(work: &Path) -> Result<Self, TestError> {
        fs::create_dir_all(work)?;
        match fs::remove_file("/dev/log") {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(Box::new(err)),
        }
        let log = UnixDatagram::bind("/dev/log")?;
        log.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let syslog_path = work.join("syslog.txt");
        let syslog_thread = thread::spawn(move || {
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
        });

        let socket = work.join("containerd.sock");
        let root = work.join("containerd-root");
        let state = work.join("containerd-state");
        let log_path = work.join("containerd.log");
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
        let lab = Self {
            containerd: Some(child),
            stop,
            syslog: Some(syslog_thread),
            work: work.to_path_buf(),
        };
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
        let _ = fs::remove_file("/dev/log");
    }
}

fn ctr_base_command(lab: &KataLab, args: &[&str]) -> Command {
    let mut command = Command::new("timeout");
    command.arg("90s").arg("ctr");
    command.arg("-a").arg(lab.socket());
    command.arg("-n").arg("xf5");
    command.args(args);
    command
}

fn kata_run_args<'a>(
    rootfs: &'a str,
    container_id: &'a str,
    command_args: &'a [&'a str],
) -> Vec<&'a str> {
    let mut result: Vec<&str> = vec![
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
    ];
    result.extend_from_slice(command_args);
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
#[ignore = "requires the privileged Kata lab started by mise run sandbox:linux-spike"]
fn kata_microvm_isolated_and_parallel_vsock_listeners_reject_neighbors() -> TestResult {
    let rootfs = env_required("XFEAT_XF5_KATA_ROOTFS")?;
    let vsock_host = env_required("XFEAT_XF5_VSOCK_HOST")?;
    if !Path::new(&rootfs).is_dir() {
        return Err(test_error(format!("Kata rootfs does not exist: {rootfs}")));
    }
    if !Path::new(&vsock_host).is_file() {
        return Err(test_error(format!(
            "vsock host helper does not exist: {vsock_host}"
        )));
    }
    let suffix = unique_suffix()?;
    let lab = KataLab::start(&std::env::temp_dir().join(format!("xf5-kata-{suffix}")))?;
    let ctr_version = ctr_base_command(&lab, &["version"]).output()?;
    println!("xf5: ctr_version\n{}", output_text(&ctr_version));

    let tcp_listeners = [
        TcpListener::bind(("127.0.0.1", 17_413))?,
        TcpListener::bind(("127.0.0.1", 5_432))?,
        TcpListener::bind(("127.0.0.1", 5_433))?,
    ];
    for listener in &tcp_listeners {
        listener.set_nonblocking(true)?;
    }

    let isolation_id = "xf5-kata-isolation";
    let args = kata_run_args(&rootfs, isolation_id, &["/xf5-probe"]);
    let mut command = ctr_base_command(&lab, &args);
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
    require_contains(
        &report,
        "cgroup /sys/fs/cgroup/pids.max: max",
        "kata isolation report (Kata 4.5 did not apply the OCI pids limit in this lab)",
    )?;
    for listener in &tcp_listeners {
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
    println!("xf5: kata_host_tcp_listeners_accepts=0");

    let id_a = "xf5-kata-vm-a";
    let id_b = "xf5-kata-vm-b";
    let args_a = kata_run_args(
        &rootfs,
        id_a,
        &["/xf5-probe", "vsock-client", "5001", "5002", "token-a"],
    );
    let args_b = kata_run_args(
        &rootfs,
        id_b,
        &["/xf5-probe", "vsock-client", "5002", "5001", "token-b"],
    );
    let mut command_a = ctr_base_command(&lab, &args_a);
    let mut command_b = ctr_base_command(&lab, &args_b);
    command_a.stdout(Stdio::piped()).stderr(Stdio::piped());
    command_b.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child_a = command_a.spawn()?;
    let child_b = command_b.spawn()?;

    let (cid_a, cid_b) = wait_for_two_guest_cids(id_a, id_b, Duration::from_secs(20))?;
    if cid_a == cid_b {
        return Err(test_error(format!(
            "parallel microVMs reported the same guest CID {cid_a}"
        )));
    }
    println!(
        "xf5: kata_parallel_vms id_a={id_a} cid_a={cid_a} id_b={id_b} cid_b={cid_b} parallel=true"
    );

    let listener_a = spawn_vsock_listener(&vsock_host, 5001, cid_a)?;
    let listener_b = spawn_vsock_listener(&vsock_host, 5002, cid_b)?;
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
        "vsock own port=5001 -> ALLOWED token=token-a",
        "vm A report",
    )?;
    require_contains(
        &report_a,
        "vsock cross port=5002 -> REJECTED token=token-a",
        "vm A report",
    )?;
    require_absent(&report_a, "token-b", "vm A report")?;
    require_contains(
        &report_b,
        "vsock own port=5002 -> ALLOWED token=token-b",
        "vm B report",
    )?;
    require_contains(
        &report_b,
        "vsock cross port=5001 -> REJECTED token=token-b",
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
    println!(
        "xf5: kata_vsock_cross_rejected cid_a={cid_a} cid_b={cid_b} tokens=(token-a, token-b)"
    );
    Ok(())
}
