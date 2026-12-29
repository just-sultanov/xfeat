//! Real gVisor guest sandbox driver for the XF-8 pause/resume spike.
//!
//! The guest runs a single init process (`xf8-session`) that models an agent
//! session in `/workspace/rw` and serialized transcript/ACP state in
//! `/workspace/session`. Host commands and snapshot frames travel over the
//! per-sandbox host Unix socket (`--host-uds=open`, host directory bind-mounted
//! read-only as `/run/xf8-host`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::OwnedReadHalf;
use tokio::net::unix::OwnedWriteHalf;
use tokio::process::{Child, Command as TokioCommand};

use xfeat_runtime::SessionSnapshot;

use crate::pause::{ResumeReport, SandboxError, SandboxSession};

const IO_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestRole {
    Agent,
    Restore,
}

pub struct GvisorStartSpec {
    pub runsc: PathBuf,
    pub rootfs: PathBuf,
    pub work_root: PathBuf,
    pub container_id: String,
    pub role: GuestRole,
    pub node_id: String,
    pub session_id: String,
    pub initial_turns: u32,
    pub uid: u32,
    pub gid: u32,
}

pub struct GvisorGuestSandbox {
    role: GuestRole,
    ready_line: String,
    child: Option<Child>,
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    log_dir: PathBuf,
}

pub fn current_uid_gid() -> Result<(u32, u32), SandboxError> {
    let uid = Command::new("id").arg("-u").output()?;
    let gid = Command::new("id").arg("-g").output()?;
    if !uid.status.success() || !gid.status.success() {
        return Err(SandboxError::Process("id -u / id -g failed".to_string()));
    }
    let uid = String::from_utf8_lossy(&uid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid uid: {error}")))?;
    let gid = String::from_utf8_lossy(&gid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid gid: {error}")))?;
    Ok((uid, gid))
}

impl GvisorGuestSandbox {
    /// Starts a gVisor OCI container whose init connects back to the
    /// per-sandbox host Unix socket and emits `READY ...`.
    pub async fn start(spec: &GvisorStartSpec) -> Result<Self, SandboxError> {
        let GvisorStartSpec {
            runsc,
            rootfs,
            work_root,
            container_id,
            role,
            node_id,
            session_id,
            initial_turns,
            uid,
            gid,
        } = spec;
        fs::create_dir_all(work_root)?;
        let sandbox_dir = work_root.join(format!("s-{container_id}"));
        let _ = fs::remove_dir_all(&sandbox_dir);
        let bundle = sandbox_dir.join("bundle");
        let state = sandbox_dir.join("state");
        let host_directory = sandbox_dir.join("host");
        let log_dir = sandbox_dir.join("logs");
        fs::create_dir_all(&bundle)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&host_directory)?;
        fs::create_dir_all(&log_dir)?;

        let rootfs = fs::canonicalize(rootfs)?;
        let host_directory = fs::canonicalize(&host_directory)?;
        let socket_path = host_directory.join("host.sock");
        let listener = UnixListener::bind(&socket_path)?;

        let args = match role {
            GuestRole::Agent => vec![
                "/xf8-session".to_string(),
                "agent".to_string(),
                "/run/xf8-host/host.sock".to_string(),
                node_id.to_string(),
                session_id.to_string(),
                initial_turns.to_string(),
            ],
            GuestRole::Restore => vec![
                "/xf8-session".to_string(),
                "restore".to_string(),
                "/run/xf8-host/host.sock".to_string(),
                node_id.to_string(),
                session_id.to_string(),
                initial_turns.to_string(),
            ],
        };
        let config = json!({
            "ociVersion": "1.0.0",
            "process": {
                "user": { "uid": 0, "gid": 0 },
                "args": args,
                "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm"],
                "cwd": "/",
                "capabilities": {
                    "bounding": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "effective": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "inheritable": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
                    "permitted": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"]
                },
                "rlimits": [{ "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 }],
                "terminal": false
            },
            "root": { "path": rootfs.to_string_lossy(), "readonly": true },
            "hostname": "xf8",
            "mounts": [
                { "destination": "/proc", "type": "proc", "source": "proc" },
                { "destination": "/dev", "type": "tmpfs", "source": "tmpfs" },
                { "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] },
                { "destination": "/workspace", "type": "tmpfs", "source": "tmpfs", "options": ["rw", "nosuid", "nodev", "size=64m"] },
                { "destination": "/run/xf8-host", "type": "bind", "source": host_directory.to_string_lossy(), "options": ["rbind", "ro"] }
            ],
            "linux": {
                "namespaces": [
                    { "type": "user" },
                    { "type": "pid" },
                    { "type": "ipc" },
                    { "type": "uts" },
                    { "type": "mount" },
                    { "type": "network" }
                ],
                "uidMappings": [{ "containerID": 0, "hostID": uid, "size": 1 }],
                "gidMappings": [{ "containerID": 0, "hostID": gid, "size": 1 }],
                "resources": {
                    "memory": { "limit": 268435456 },
                    "cpu": { "quota": 50000, "period": 100000 },
                    "pids": { "limit": 64 }
                }
            }
        });
        let config_text = serde_json::to_string_pretty(&config).map_err(|error| {
            SandboxError::Protocol(format!("cannot serialize OCI config: {error}"))
        })?;
        fs::write(bundle.join("config.json"), config_text)?;

        let stdout = File::create(log_dir.join("runsc.stdout"))?;
        let stderr = File::create(log_dir.join("runsc.stderr"))?;
        let child = TokioCommand::new(runsc)
            .arg(format!("--root={}", state.display()))
            .arg("--ignore-cgroups")
            .arg("--network=none")
            .arg("--host-uds=open")
            .arg("run")
            .arg("-bundle")
            .arg(&bundle)
            .arg(container_id)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|error| SandboxError::Process(format!("spawning runsc failed: {error}")))?;

        let (stream, _) = tokio::time::timeout(IO_TIMEOUT, listener.accept())
            .await
            .map_err(|_| {
                SandboxError::Protocol(format!(
                    "timed out waiting for guest at {}",
                    socket_path.display()
                ))
            })?
            .map_err(|error| SandboxError::Protocol(format!("accept failed: {error}")))?;
        let (read_half, write_half) = stream.into_split();
        let mut sandbox = Self {
            role: *role,
            ready_line: String::new(),
            child: Some(child),
            reader: BufReader::new(read_half),
            writer: write_half,
            log_dir,
        };
        let ready = sandbox.read_line().await?;
        if !ready.starts_with("READY ") {
            return Err(SandboxError::Protocol(format!(
                "unexpected guest handshake: {ready}"
            )));
        }
        let expected_role = match role {
            GuestRole::Agent => "role=agent",
            GuestRole::Restore => "role=restore",
        };
        if !ready.contains(expected_role) {
            return Err(SandboxError::Protocol(format!(
                "unexpected guest role in handshake: {ready}"
            )));
        }
        sandbox.ready_line = ready;
        Ok(sandbox)
    }

    pub fn ready_line(&self) -> &str {
        &self.ready_line
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    async fn send_command(&mut self, command: &str) -> Result<(), SandboxError> {
        self.writer.write_all(command.as_bytes()).await?;
        self.writer.write_all(b"\n").await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn read_line(&mut self) -> Result<String, SandboxError> {
        let mut line = String::new();
        let read = tokio::time::timeout(IO_TIMEOUT, self.reader.read_line(&mut line))
            .await
            .map_err(|_| SandboxError::Protocol("timed out reading guest line".to_string()))??;
        if read == 0 {
            return Err(SandboxError::Protocol(format!(
                "guest closed the socket; logs in {}",
                self.log_dir.display()
            )));
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }

    async fn read_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError> {
        let mut snapshot = SessionSnapshot::default();
        loop {
            let header = self.read_line().await?;
            if header == "END" {
                return Ok(snapshot);
            }
            let mut parts = header.split_whitespace();
            if parts.next() != Some("FILE") {
                return Err(SandboxError::Protocol(format!(
                    "unexpected snapshot frame: {header}"
                )));
            }
            let path = parts
                .next()
                .ok_or_else(|| SandboxError::Protocol("FILE frame lacks path".to_string()))?;
            let size_text = parts
                .next()
                .ok_or_else(|| SandboxError::Protocol("FILE frame lacks size".to_string()))?;
            let size = size_text
                .parse::<usize>()
                .map_err(|error| SandboxError::Protocol(format!("invalid frame size: {error}")))?;
            if size > MAX_FRAME_BYTES {
                return Err(SandboxError::Protocol(format!(
                    "snapshot frame too large: {size}"
                )));
            }
            let mut bytes = vec![0_u8; size];
            tokio::time::timeout(IO_TIMEOUT, self.reader.read_exact(&mut bytes))
                .await
                .map_err(|_| {
                    SandboxError::Protocol("timed out reading snapshot bytes".to_string())
                })??;
            if let Some(relative) = path.strip_prefix("rw/") {
                snapshot.workspace_files.insert(relative.to_string(), bytes);
            } else if let Some(relative) = path.strip_prefix("session/") {
                snapshot.session_files.insert(relative.to_string(), bytes);
            } else {
                return Err(SandboxError::Protocol(format!(
                    "snapshot frame has unsafe path {path}"
                )));
            }
        }
    }

    async fn write_snapshot_frame(&mut self, path: &str, bytes: &[u8]) -> Result<(), SandboxError> {
        let header = format!("FILE {path} {}\n", bytes.len());
        self.writer.write_all(header.as_bytes()).await?;
        self.writer.write_all(bytes).await?;
        Ok(())
    }

    pub async fn quiesce_and_export_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError> {
        if self.role != GuestRole::Agent {
            return Err(SandboxError::Unsupported(
                "only an agent sandbox can be quiesced".to_string(),
            ));
        }
        self.send_command("QUIESCE").await?;
        let reply = self.read_line().await?;
        if !reply.starts_with("QUIESCED ") {
            return Err(SandboxError::Protocol(format!(
                "unexpected QUIESCE reply: {reply}"
            )));
        }
        self.send_command("EXPORT").await?;
        self.read_snapshot().await
    }
}

impl SandboxSession for GvisorGuestSandbox {
    async fn quiesce_and_export(&mut self) -> Result<SessionSnapshot, SandboxError> {
        self.quiesce_and_export_snapshot().await
    }

    async fn restore_and_resume(
        &mut self,
        snapshot: &SessionSnapshot,
        target_node: &str,
    ) -> Result<ResumeReport, SandboxError> {
        if self.role != GuestRole::Restore {
            return Err(SandboxError::Unsupported(
                "only a restore sandbox can be resumed".to_string(),
            ));
        }
        self.send_command(&format!("RESTORE_BEGIN {target_node}"))
            .await?;
        for (relative, bytes) in &snapshot.workspace_files {
            let path = format!("rw/{relative}");
            self.write_snapshot_frame(&path, bytes).await?;
        }
        for (relative, bytes) in &snapshot.session_files {
            let path = format!("session/{relative}");
            self.write_snapshot_frame(&path, bytes).await?;
        }
        self.writer.write_all(b"RESTORE_END\n").await?;
        self.writer.flush().await?;
        let restored = self.read_line().await?;
        if !restored.starts_with("RESTORED ") {
            return Err(SandboxError::Protocol(format!(
                "unexpected RESTORE reply: {restored}"
            )));
        }
        self.send_command(&format!("RESUME {target_node}")).await?;
        let resumed = self.read_line().await?;
        if !resumed.starts_with("RESUMED ") {
            return Err(SandboxError::Protocol(format!(
                "unexpected RESUME reply: {resumed}"
            )));
        }
        parse_resume_report(&resumed)
    }

    async fn export_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError> {
        self.send_command("EXPORT").await?;
        self.read_snapshot().await
    }

    async fn stop(&mut self) -> Result<(), SandboxError> {
        self.send_command("STOP").await?;
        let reply = self.read_line().await?;
        if !reply.starts_with("STOPPED") {
            return Err(SandboxError::Protocol(format!(
                "unexpected STOP reply: {reply}"
            )));
        }
        if let Some(mut child) = self.child.take() {
            match tokio::time::timeout(IO_TIMEOUT, child.wait()).await {
                Ok(Ok(status)) => {
                    if !status.success() {
                        return Err(SandboxError::Process(format!(
                            "guest init exited with {status}; logs in {}",
                            self.log_dir.display()
                        )));
                    }
                }
                Ok(Err(error)) => {
                    return Err(SandboxError::Process(format!(
                        "waiting for runsc failed: {error}"
                    )));
                }
                Err(_) => {
                    let _ = child.start_kill();
                    return Err(SandboxError::Process(
                        "timed out waiting for runsc exit".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Drop for GvisorGuestSandbox {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

fn parse_resume_report(line: &str) -> Result<ResumeReport, SandboxError> {
    let mut fields = BTreeMap::new();
    for token in line.split_whitespace().skip(1) {
        if let Some((key, value)) = token.split_once('=') {
            fields.insert(key.to_string(), value.to_string());
        }
    }
    let session_id = fields
        .get("session_id")
        .ok_or_else(|| SandboxError::Protocol(format!("RESUMED lacks session_id: {line}")))?
        .to_string();
    let node = fields
        .get("node")
        .ok_or_else(|| SandboxError::Protocol(format!("RESUMED lacks node: {line}")))?
        .to_string();
    let turns_before = fields
        .get("turns_before")
        .ok_or_else(|| SandboxError::Protocol(format!("RESUMED lacks turns_before: {line}")))?
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid turns_before: {error}")))?;
    let turns_after = fields
        .get("turns_after")
        .ok_or_else(|| SandboxError::Protocol(format!("RESUMED lacks turns_after: {line}")))?
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid turns_after: {error}")))?;
    Ok(ResumeReport {
        session_id,
        turns_before,
        turns_after,
        node,
    })
}
