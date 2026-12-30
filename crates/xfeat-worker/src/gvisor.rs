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

impl GuestRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Restore => "restore",
        }
    }
}

pub struct GvisorStartSpec {
    pub runsc: PathBuf,
    pub rootfs: PathBuf,
    pub work_root: PathBuf,
    pub container_id: String,
    pub role: GuestRole,
    pub node_label: String,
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
    let uid = read_id_command_flag("-u", "uid")?;
    let gid = read_id_command_flag("-g", "gid")?;
    Ok((uid, gid))
}

fn read_id_command_flag(flag: &str, field: &str) -> Result<u32, SandboxError> {
    let output = Command::new("id").arg(flag).output()?;
    if !output.status.success() {
        return Err(SandboxError::Process("id -u / id -g failed".to_string()));
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid {field}: {error}")))
}

struct SandboxDirs {
    bundle: PathBuf,
    state: PathBuf,
    host_directory: PathBuf,
    log_dir: PathBuf,
}

fn prepare_sandbox_dirs(work_root: &Path, container_id: &str) -> Result<SandboxDirs, SandboxError> {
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
    Ok(SandboxDirs {
        bundle,
        state,
        host_directory,
        log_dir,
    })
}

fn oci_config(
    rootfs: &Path,
    host_directory: &Path,
    uid: u32,
    gid: u32,
    args: &[String],
) -> Result<String, SandboxError> {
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
    serde_json::to_string_pretty(&config)
        .map_err(|error| SandboxError::Protocol(format!("cannot serialize OCI config: {error}")))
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
            node_label,
            session_id,
            initial_turns,
            uid,
            gid,
        } = spec;
        let SandboxDirs {
            bundle,
            state,
            host_directory,
            log_dir,
        } = prepare_sandbox_dirs(work_root, container_id)?;

        let rootfs = fs::canonicalize(rootfs)?;
        let host_directory = fs::canonicalize(&host_directory)?;
        let socket_path = host_directory.join("host.sock");
        let listener = UnixListener::bind(&socket_path)?;

        let args = vec![
            "/xf8-session".to_string(),
            role.as_str().to_string(),
            "/run/xf8-host/host.sock".to_string(),
            node_label.to_string(),
            session_id.to_string(),
            initial_turns.to_string(),
        ];
        let config_text = oci_config(&rootfs, &host_directory, *uid, *gid, &args)?;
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
        sandbox.expect_ready_line(*role).await?;
        Ok(sandbox)
    }

    async fn expect_ready_line(&mut self, role: GuestRole) -> Result<(), SandboxError> {
        let ready = self.read_line().await?;
        if !ready.starts_with("READY ") {
            return Err(SandboxError::Protocol(format!(
                "unexpected guest handshake: {ready}"
            )));
        }
        let expected_role = format!("role={}", role.as_str());
        if !ready.contains(expected_role.as_str()) {
            return Err(SandboxError::Protocol(format!(
                "unexpected guest role in handshake: {ready}"
            )));
        }
        self.ready_line = ready;
        Ok(())
    }

    async fn expect_reply(&mut self, prefix: &str, label: &str) -> Result<String, SandboxError> {
        let line = self.read_line().await?;
        if !line.starts_with(prefix) {
            return Err(SandboxError::Protocol(format!(
                "unexpected {label} reply: {line}"
            )));
        }
        Ok(line)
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
        self.expect_reply("QUIESCED ", "QUIESCE").await?;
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
        self.expect_reply("RESTORED ", "RESTORE").await?;
        self.send_command(&format!("RESUME {target_node}")).await?;
        let resumed = self.expect_reply("RESUMED ", "RESUME").await?;
        parse_resume_report(&resumed)
    }

    async fn export_snapshot(&mut self) -> Result<SessionSnapshot, SandboxError> {
        self.send_command("EXPORT").await?;
        self.read_snapshot().await
    }

    async fn stop(&mut self) -> Result<(), SandboxError> {
        self.send_command("STOP").await?;
        self.expect_reply("STOPPED", "STOP").await?;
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

fn required_field<'a>(
    fields: &'a BTreeMap<String, String>,
    key: &str,
    line: &str,
) -> Result<&'a str, SandboxError> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| SandboxError::Protocol(format!("RESUMED lacks {key}: {line}")))
}

fn parse_u32_field(
    fields: &BTreeMap<String, String>,
    key: &str,
    line: &str,
) -> Result<u32, SandboxError> {
    required_field(fields, key, line)?
        .parse::<u32>()
        .map_err(|error| SandboxError::Protocol(format!("invalid {key}: {error}")))
}

fn parse_resume_report(line: &str) -> Result<ResumeReport, SandboxError> {
    let mut fields = BTreeMap::new();
    for token in line.split_whitespace().skip(1) {
        if let Some((key, value)) = token.split_once('=') {
            fields.insert(key.to_string(), value.to_string());
        }
    }
    let session_id = required_field(&fields, "session_id", line)?.to_string();
    let node = required_field(&fields, "node", line)?.to_string();
    let turns_before = parse_u32_field(&fields, "turns_before", line)?;
    let turns_after = parse_u32_field(&fields, "turns_after", line)?;
    Ok(ResumeReport {
        session_id,
        turns_before,
        turns_after,
        node,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_role_labels_match_protocol() {
        assert_eq!(GuestRole::Agent.as_str(), "agent");
        assert_eq!(GuestRole::Restore.as_str(), "restore");
    }

    #[test]
    fn oci_config_renders_expected_fields_as_pretty_json() {
        let args = vec![
            "/xf8-session".to_string(),
            GuestRole::Agent.as_str().to_string(),
            "/run/xf8-host/host.sock".to_string(),
            "node-1".to_string(),
            "session-1".to_string(),
            "0".to_string(),
        ];
        let config = match oci_config(
            Path::new("/var/lib/xfeat/rootfs"),
            Path::new("/tmp/xfeat/host"),
            1000,
            1001,
            &args,
        ) {
            Ok(config) => config,
            Err(error) => panic!("oci_config failed: {error}"),
        };
        let parsed: serde_json::Value = match serde_json::from_str(&config) {
            Ok(parsed) => parsed,
            Err(error) => panic!("oci_config did not produce valid JSON: {error}"),
        };
        let expected = json!({
            "ociVersion": "1.0.0",
            "process": {
                "user": { "uid": 0, "gid": 0 },
                "args": args,
                "env": [
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "TERM=xterm"
                ],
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
            "root": { "path": "/var/lib/xfeat/rootfs", "readonly": true },
            "hostname": "xf8",
            "mounts": [
                { "destination": "/proc", "type": "proc", "source": "proc" },
                { "destination": "/dev", "type": "tmpfs", "source": "tmpfs" },
                {
                    "destination": "/sys",
                    "type": "sysfs",
                    "source": "sysfs",
                    "options": ["nosuid", "noexec", "nodev", "ro"]
                },
                {
                    "destination": "/workspace",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["rw", "nosuid", "nodev", "size=64m"]
                },
                {
                    "destination": "/run/xf8-host",
                    "type": "bind",
                    "source": "/tmp/xfeat/host",
                    "options": ["rbind", "ro"]
                }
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
                "uidMappings": [{ "containerID": 0, "hostID": 1000, "size": 1 }],
                "gidMappings": [{ "containerID": 0, "hostID": 1001, "size": 1 }],
                "resources": {
                    "memory": { "limit": 268435456 },
                    "cpu": { "quota": 50000, "period": 100000 },
                    "pids": { "limit": 64 }
                }
            }
        });
        assert_eq!(parsed, expected);

        assert!(config.starts_with("{\n  \""));
        assert!(config.ends_with("\n}"));
        assert!(config.contains("\n  \"ociVersion\": \"1.0.0\","));
        assert!(config.contains("\n    \"args\": [\n      \"/xf8-session\",\n"));
        assert!(config.contains("\n      \"bounding\": [\n        \"CAP_AUDIT_WRITE\",\n"));
        assert!(config.contains("\n  \"hostname\": \"xf8\","));
        assert!(!config.contains("\"ociVersion\":\"1.0.0\""));
    }

    #[test]
    fn parse_resume_report_extracts_fields_and_last_duplicate_wins() {
        let report = match parse_resume_report(
            "RESUMED session_id=old node=n1 turns_before=2 turns_after=3 session_id=s1",
        ) {
            Ok(report) => report,
            Err(error) => panic!("parse_resume_report failed: {error}"),
        };
        assert_eq!(
            report,
            ResumeReport {
                session_id: "s1".to_string(),
                turns_before: 2,
                turns_after: 3,
                node: "n1".to_string(),
            }
        );
    }

    #[test]
    fn parse_resume_report_reports_missing_fields() {
        let line = "RESUMED node=n1 turns_before=2 turns_after=3";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected missing session_id error");
        };
        assert_eq!(message, format!("RESUMED lacks session_id: {line}"));

        let line = "RESUMED session_id=s1 turns_before=2 turns_after=3";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected missing node error");
        };
        assert_eq!(message, format!("RESUMED lacks node: {line}"));

        let line = "RESUMED session_id=s1 node=n1 turns_after=3";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected missing turns_before error");
        };
        assert_eq!(message, format!("RESUMED lacks turns_before: {line}"));

        let line = "RESUMED session_id=s1 node=n1 turns_before=2";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected missing turns_after error");
        };
        assert_eq!(message, format!("RESUMED lacks turns_after: {line}"));
    }

    #[test]
    fn parse_resume_report_reports_invalid_u32_fields() {
        let Err(before_error) = "two".parse::<u32>() else {
            panic!("expected invalid turns_before parse");
        };
        let line = "RESUMED session_id=s1 node=n1 turns_before=two turns_after=3";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected invalid turns_before error");
        };
        assert_eq!(message, format!("invalid turns_before: {before_error}"));

        let Err(after_error) = "-1".parse::<u32>() else {
            panic!("expected invalid turns_after parse");
        };
        let line = "RESUMED session_id=s1 node=n1 turns_before=2 turns_after=-1";
        let Err(SandboxError::Protocol(message)) = parse_resume_report(line) else {
            panic!("expected invalid turns_after error");
        };
        assert_eq!(message, format!("invalid turns_after: {after_error}"));
    }
}
