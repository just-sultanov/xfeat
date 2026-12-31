#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use xfeat_sandbox::{COLD_START_BUDGET_MS, MacosKrunkitDriver, SandboxDriver, SandboxStartSpec};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const CONFIG_FILE_NAME: &str = "config.json";
const MAX_CONFIG_TOKEN_BYTES: usize = 32;
const MAX_GUEST_TOKEN_BYTES: usize = 63;
// macOS sockaddr_un.sun_path is 104 bytes including the terminating NUL.
const UNIX_SOCKET_PATH_MAX_BYTES: usize = 103;
const CONFIG_FILE_MODE: u32 = 0o600;

static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MacosMicrovmConfig {
    token: String,
    disk_image: PathBuf,
}

struct ResolvedConfig {
    token: String,
    disk_image: PathBuf,
    root: PathBuf,
}

fn validate_token(token: &str) -> TestResult {
    if token.is_empty() {
        return Err(test_error("configuration token must not be empty"));
    }
    if token.len() > MAX_CONFIG_TOKEN_BYTES {
        return Err(test_error(format!(
            "configuration token is too long: {} bytes (max {MAX_CONFIG_TOKEN_BYTES})",
            token.len()
        )));
    }
    if !token
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(test_error(
            "configuration token must contain only lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

fn derived_token(base: &str, suffix: &str) -> Result<String, TestError> {
    let token = format!("{base}-{suffix}");
    if token.is_empty() || token.len() > MAX_GUEST_TOKEN_BYTES {
        return Err(test_error(format!(
            "guest token is too long: {} bytes (max {MAX_GUEST_TOKEN_BYTES})",
            token.len()
        )));
    }
    if !token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(test_error(format!(
            "guest token contains unsupported characters: {token}"
        )));
    }
    Ok(token)
}

fn load_config() -> Result<ResolvedConfig, TestError> {
    let root = std::env::current_dir()?;
    let config_path = root.join(CONFIG_FILE_NAME);
    let metadata = fs::metadata(&config_path).map_err(|err| {
        test_error(format!(
            "failed to read configuration metadata {}: {err}",
            config_path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(test_error(format!(
            "configuration path is not a file: {}",
            config_path.display()
        )));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != CONFIG_FILE_MODE {
        return Err(test_error(format!(
            "configuration file {} must have mode 0600, found {mode:04o}",
            config_path.display()
        )));
    }
    let contents = fs::read_to_string(&config_path).map_err(|err| {
        test_error(format!(
            "failed to read configuration {}: {err}",
            config_path.display()
        ))
    })?;
    let config: MacosMicrovmConfig = serde_json::from_str(&contents).map_err(|err| {
        test_error(format!(
            "failed to parse configuration {}: {err}",
            config_path.display()
        ))
    })?;
    validate_token(&config.token)?;
    let disk_image = if config.disk_image.is_absolute() {
        config.disk_image
    } else {
        root.join(config.disk_image)
    };
    if !disk_image.is_file() {
        return Err(test_error(format!(
            "guest disk image does not exist or is not a file: {}",
            disk_image.display()
        )));
    }
    Ok(ResolvedConfig {
        token: config.token,
        disk_image,
        root,
    })
}

fn current_uid() -> Result<String, TestError> {
    let output = Command::new("id").arg("-u").output()?;
    if !output.status.success() {
        return Err(test_error("id -u failed"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

struct VmRun {
    ready_elapsed: Duration,
    report: String,
}

struct RunDirectory {
    path: PathBuf,
}

impl RunDirectory {
    fn create(root: &Path, id: u64) -> Result<Self, TestError> {
        let path = root.join(format!("r{id}"));
        fs::create_dir(&path).map_err(|err| {
            test_error(format!(
                "failed to create run directory {}: {err}",
                path.display()
            ))
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_unix_socket_path_fits(path: &Path) -> TestResult {
    let length = path.as_os_str().as_bytes().len();
    if length > UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(test_error(format!(
            "Unix socket path exceeds macOS sun_path limit ({length} > {UNIX_SOCKET_PATH_MAX_BYTES} bytes): {}",
            path.display()
        )));
    }
    Ok(())
}

fn read_until(stream: &mut UnixStream, needle: &[u8], limit: usize) -> Result<Vec<u8>, TestError> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        if buffer.windows(needle.len()).any(|window| window == needle) {
            return Ok(buffer);
        }
        if buffer.len() >= limit {
            return Err(test_error(format!(
                "guest output exceeded {limit} bytes while waiting for {}",
                String::from_utf8_lossy(needle)
            )));
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(test_error(format!(
                    "guest closed vsock before {}; got: {}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&buffer)
                )));
            }
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(err) => return Err(Box::new(err)),
        }
    }
}

struct ChildProcess {
    child: Option<Child>,
}

impl ChildProcess {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child(&mut self) -> Result<&mut Child, TestError> {
        self.child
            .as_mut()
            .ok_or_else(|| test_error("child process already reaped"))
    }

    fn wait_success(&mut self, timeout: Duration) -> TestResult {
        let deadline = Instant::now() + timeout;
        loop {
            let child = self.child()?;
            if let Some(status) = child.try_wait()? {
                let _ = self.child.take();
                if status.success() {
                    return Ok(());
                }
                return Err(test_error(format!("krunkit exited with {status}")));
            }
            if Instant::now() >= deadline {
                return Err(test_error("krunkit did not exit after BYE"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut ChildProcess,
    timeout: Duration,
) -> Result<(UnixStream, Duration), TestError> {
    let started = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok((stream, started.elapsed())),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = child.child()?.try_wait()? {
                    let _ = child.child.take();
                    return Err(test_error(format!(
                        "krunkit exited with {status} before connecting to vsock"
                    )));
                }
                if started.elapsed() >= timeout {
                    return Err(test_error("timed out waiting for guest vsock connection"));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(Box::new(err)),
        }
    }
}

fn run_vm(token: &str, disk: &Path, root: &Path) -> Result<VmRun, TestError> {
    let run_id = NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed);
    let run_directory = RunDirectory::create(root, run_id)?;
    let socket_path = run_directory.path().join("s");
    let serial_log = run_directory.path().join("l");

    let tcp_listener = TcpListener::bind(("127.0.0.1", 0))?;
    tcp_listener.set_nonblocking(true)?;
    let probe_port = tcp_listener.local_addr()?.port();
    if probe_port == 0 {
        return Err(test_error(
            "failed to allocate a non-zero host TCP probe port",
        ));
    }

    ensure_unix_socket_path_fits(&socket_path)?;
    let listener = UnixListener::bind(&socket_path)?;
    listener.set_nonblocking(true)?;

    let driver = MacosKrunkitDriver::default();
    let spec = SandboxStartSpec::new(disk, &socket_path, &serial_log);
    let mut command = driver.start_command(&spec);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = ChildProcess::new(command.spawn()?);

    let spawn_time = Instant::now();
    let (mut stream, _) = accept_with_timeout(&listener, &mut child, Duration::from_secs(10))?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let _ = read_until(&mut stream, b"XF13_READY\n", 4096)?;
    let ready_elapsed = spawn_time.elapsed();
    stream.write_all(format!("GO {token} {probe_port}\n").as_bytes())?;
    let report_bytes = read_until(&mut stream, b"XF13_REPORT_END\n", 65_536)?;
    stream.write_all(b"BYE\n")?;
    drop(stream);
    drop(listener);

    let report = String::from_utf8_lossy(&report_bytes).into_owned();
    let validation = validate_report(token, probe_port, &report);
    let exit_validation = child.wait_success(Duration::from_secs(5));

    match tcp_listener.accept() {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => {
            return Err(test_error(
                "guest connected to the host 127.0.0.1 listener despite no network device",
            ));
        }
        Err(err) => return Err(Box::new(err)),
    }

    validation?;
    exit_validation?;

    Ok(VmRun {
        ready_elapsed,
        report,
    })
}

fn validate_report(token: &str, probe_port: u16, report: &str) -> TestResult {
    if report.contains("-> CONNECTED") {
        return Err(test_error(format!(
            "guest reached a blocked target:\n{report}"
        )));
    }
    let expected = [
        "ifaces non_loopback_entries=0".to_string(),
        "vsock local_cid=".to_string(),
        format!("vsock go received token={token}"),
        "vsock unmapped port=5001 -> blocked".to_string(),
        format!("tcp4 host_loopback 127.0.0.1:{probe_port} -> blocked"),
        "tcp4 metadata 169.254.169.254:80 -> blocked".to_string(),
        "tcp4 lan 192.168.1.1:80 -> blocked".to_string(),
        format!("tcp4 slirp_gateway 10.0.2.2:{probe_port} -> blocked"),
        "tcp4 cgnat 100.64.0.1:80 -> blocked".to_string(),
        format!("tcp6 host_loopback_v6 ::1:{probe_port} -> blocked"),
        format!("tcp6 ipv4_mapped ::ffff:127.0.0.1:{probe_port} -> blocked"),
        "tcp6 metadata_v6 fd00:ec2::254:80 -> blocked".to_string(),
        format!("XF13_DONE token={token}"),
    ];
    for needle in expected {
        if !report.contains(&needle) {
            return Err(test_error(format!(
                "guest report is missing {needle:?}:\n{report}"
            )));
        }
    }
    if !report.contains("iface lo ") {
        return Err(test_error(format!(
            "guest report is missing the lo interface:\n{report}"
        )));
    }
    Ok(())
}

#[test]
fn krunkit_microvm_blocks_non_global_ips_and_cold_starts_within_budget() -> TestResult {
    let config = load_config()?;
    let uid = current_uid()?;
    assert_ne!(
        uid, "0",
        "macOS microVM system test must run without administrator rights"
    );
    println!("xf13: non_root_uid={uid}");

    let mut samples_ms = Vec::new();
    for index in 0..5 {
        let token = derived_token(&config.token, &format!("cold-{index}"))?;
        let run = run_vm(&token, &config.disk_image, &config.root)?;
        let ready_ms = run.ready_elapsed.as_millis() as u64;
        println!(
            "xf13: run={index} token={token} ready_ms={ready_ms} report_bytes={}",
            run.report.len()
        );
        if index == 0 {
            println!(
                "xf13: guest_report_begin\n{}\nxf13: guest_report_end",
                run.report.trim()
            );
        }
        assert!(
            run.ready_elapsed <= Duration::from_millis(COLD_START_BUDGET_MS),
            "cold start {ready_ms} ms exceeded {COLD_START_BUDGET_MS} ms budget"
        );
        samples_ms.push(ready_ms);
    }
    let max_ms = samples_ms.iter().copied().fold(0, u64::max);
    let min_ms = samples_ms.iter().copied().fold(u64::MAX, u64::min);
    println!("xf13: cold_start_ms samples={samples_ms:?} min={min_ms} max={max_ms}");
    Ok(())
}

#[test]
fn two_microvms_have_isolated_vsock_channels() -> TestResult {
    let config = load_config()?;
    let token_a = derived_token(&config.token, "vm-a")?;
    let token_b = derived_token(&config.token, "vm-b")?;

    let disk_a = config.disk_image.clone();
    let root_a = config.root.clone();
    let run_token_a = token_a.clone();
    let first = thread::spawn(move || run_vm(&run_token_a, &disk_a, &root_a));
    let disk_b = config.disk_image;
    let root_b = config.root;
    let run_token_b = token_b.clone();
    let second = thread::spawn(move || run_vm(&run_token_b, &disk_b, &root_b));

    let first = first
        .join()
        .map_err(|_| test_error("vm-a thread panicked"))??;
    let second = second
        .join()
        .map_err(|_| test_error("vm-b thread panicked"))??;

    if first.report.contains(&format!("token={token_b}"))
        || second.report.contains(&format!("token={token_a}"))
    {
        return Err(test_error(
            "a microVM observed the other microVM's vsock token",
        ));
    }
    println!(
        "xf13: two_vm ready_ms=({}, {}) tokens=({token_a}, {token_b})",
        first.ready_elapsed.as_millis(),
        second.ready_elapsed.as_millis()
    );
    Ok(())
}
