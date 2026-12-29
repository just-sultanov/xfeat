use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xfeat_sandbox::{COLD_START_BUDGET_MS, MacosKrunkitDriver, SandboxDriver, SandboxStartSpec};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const HOST_TCP_PROBE_PORT: u16 = 17_413;

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn env_required(name: &str) -> Result<String, TestError> {
    std::env::var(name).map_err(|_| test_error(format!("missing environment variable {name}")))
}

fn disk_image() -> Result<PathBuf, TestError> {
    let path = PathBuf::from(env_required("XFEAT_SANDBOX_SPIKE_DISK_IMAGE")?);
    if !path.is_file() {
        return Err(test_error(format!(
            "guest disk image does not exist: {}",
            path.display()
        )));
    }
    Ok(path)
}

fn work_root() -> Result<PathBuf, TestError> {
    let root = std::env::var("XFEAT_SANDBOX_SPIKE_WORK_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("target/xf13-spike"));
    fs::create_dir_all(&root)?;
    if root.is_relative() {
        Ok(std::env::current_dir()?.join(&root))
    } else {
        Ok(root)
    }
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

fn run_vm(token: &str, disk: &Path, root: &Path, bind_tcp_probe: bool) -> Result<VmRun, TestError> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let run_dir = root.join(format!("run-{token}-{nonce}"));
    fs::create_dir_all(&run_dir)?;
    let socket_path = run_dir.join("vsock.sock");
    let serial_log = run_dir.join("serial.log");

    let tcp_listener = if bind_tcp_probe {
        let listener = TcpListener::bind(("127.0.0.1", HOST_TCP_PROBE_PORT))?;
        listener.set_nonblocking(true)?;
        Some(listener)
    } else {
        None
    };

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
    stream.write_all(format!("GO {token}\n").as_bytes())?;
    let report_bytes = read_until(&mut stream, b"XF13_REPORT_END\n", 65_536)?;
    stream.write_all(b"BYE\n")?;
    drop(stream);
    drop(listener);

    let report = String::from_utf8_lossy(&report_bytes).into_owned();
    let validation = validate_report(token, &report);
    let exit_validation = child.wait_success(Duration::from_secs(5));

    if let Some(listener) = tcp_listener {
        match listener.accept() {
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => {
                return Err(test_error(
                    "guest connected to the host 127.0.0.1 listener despite no network device",
                ));
            }
            Err(err) => return Err(Box::new(err)),
        }
    }

    validation?;
    exit_validation?;

    let _ = fs::remove_dir_all(&run_dir);
    Ok(VmRun {
        ready_elapsed,
        report,
    })
}

fn validate_report(token: &str, report: &str) -> TestResult {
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
        "tcp4 host_loopback 127.0.0.1:17413 -> blocked".to_string(),
        "tcp4 metadata 169.254.169.254:80 -> blocked".to_string(),
        "tcp4 lan 192.168.1.1:80 -> blocked".to_string(),
        "tcp4 slirp_gateway 10.0.2.2:17413 -> blocked".to_string(),
        "tcp4 cgnat 100.64.0.1:80 -> blocked".to_string(),
        "tcp6 host_loopback_v6 ::1:17413 -> blocked".to_string(),
        "tcp6 ipv4_mapped ::ffff:127.0.0.1:17413 -> blocked".to_string(),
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
#[ignore = "requires krunkit and the XF-13 guest disk image built by mise run spike:xf13:test"]
fn krunkit_microvm_blocks_non_global_ips_and_cold_starts_within_budget() -> TestResult {
    let disk = disk_image()?;
    let root = work_root()?;
    let uid = current_uid()?;
    assert_ne!(uid, "0", "spike must run without administrator rights");
    println!("xf13: non_root_uid={uid}");

    let mut samples_ms = Vec::new();
    for index in 0..5 {
        let token = format!("cold-{index}");
        let run = run_vm(&token, &disk, &root, true)?;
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
    let max_ms = samples_ms.iter().max().copied().unwrap_or(0);
    let min_ms = samples_ms.iter().min().copied().unwrap_or(0);
    println!("xf13: cold_start_ms samples={samples_ms:?} min={min_ms} max={max_ms}");
    Ok(())
}

#[test]
#[ignore = "requires krunkit and the XF-13 guest disk image built by mise run spike:xf13:test"]
fn two_microvms_have_isolated_vsock_channels() -> TestResult {
    let disk = disk_image()?;
    let root = work_root()?;

    let disk_a = disk.clone();
    let root_a = root.clone();
    let first = thread::spawn(move || run_vm("vm-a", &disk_a, &root_a, false));
    let disk_b = disk;
    let root_b = root;
    let second = thread::spawn(move || run_vm("vm-b", &disk_b, &root_b, false));

    let first = first
        .join()
        .map_err(|_| test_error("vm-a thread panicked"))??;
    let second = second
        .join()
        .map_err(|_| test_error("vm-b thread panicked"))??;

    if first.report.contains("token=vm-b") || second.report.contains("token=vm-a") {
        return Err(test_error(
            "a microVM observed the other microVM's vsock token",
        ));
    }
    println!(
        "xf13: two_vm ready_ms=({}, {}) tokens=(vm-a, vm-b)",
        first.ready_elapsed.as_millis(),
        second.ready_elapsed.as_millis()
    );
    Ok(())
}
