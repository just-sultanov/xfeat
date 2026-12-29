//! Guest-side `gpg.ssh.program` stub for the `XF-7` signing-only SSH proxy spike.
//!
//! Git invokes this program as `-Y sign -n git -f <key> <buffer-file>`. The
//! stub carries no private key: it forwards the buffer (raw commit object) to
//! the host-side signing proxy over the configured transport (`vsock` or the
//! gVisor host Unix gateway) and writes the returned `SSHSIG` armor to
//! `<buffer-file>.sig`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use xfeat_secrets::{
    SIGN_ERROR_MAGIC, armor_sshsig, decode_signature_response, encode_signing_request,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("xf7-gpg-ssh-stub: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let (namespace, buffer_path) = parse_args(&args)?;
    if namespace != "git" {
        return Err("only the SSHSIG namespace `git` is allowed".into());
    }
    let target_reference = env::var("XFEAT_TARGET_REFERENCE")
        .map_err(|_| "XFEAT_TARGET_REFERENCE is required for the signing request")?;
    let raw_commit = fs::read(&buffer_path)?;
    let request = encode_signing_request(&xfeat_secrets::SigningRequest {
        target_reference,
        raw_commit,
    });

    let response = if let Ok(socket_path) = env::var("XFEAT_SSH_PROXY_SOCKET") {
        let mut stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
        stream.write_all(&request)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        response
    } else if let Ok(port) = env::var("XFEAT_SSH_PROXY_VSOCK_PORT") {
        let helper = env::var("XFEAT_SSH_PROXY_VSOCK_CLIENT")
            .unwrap_or_else(|_| "/xf7-vsock-client".to_string());
        transport_via_vsock_helper(&helper, &port, &request)?
    } else {
        return Err("no SSH proxy transport configured".into());
    };

    if response.starts_with(SIGN_ERROR_MAGIC) {
        let message = String::from_utf8_lossy(&response[SIGN_ERROR_MAGIC.len()..]).into_owned();
        return Err(format!("host signing proxy rejected request: {message}").into());
    }
    let binary = decode_signature_response(&response)?;
    let armor = armor_sshsig(&binary);

    let mut signature_path = PathBuf::from(&buffer_path);
    let mut file_name = signature_path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    file_name.push(".sig");
    signature_path.set_file_name(file_name);
    fs::write(signature_path, armor)?;
    Ok(())
}

fn parse_args(args: &[OsString]) -> Result<(String, PathBuf), Box<dyn std::error::Error>> {
    let mut namespace = None;
    let mut buffer_path = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy();
        if arg == "-Y" {
            if args.get(index + 1).and_then(|value| value.to_str()) != Some("sign") {
                return Err("only `-Y sign` is supported".into());
            }
            index += 2;
        } else if arg == "-n" {
            let Some(value) = args.get(index + 1) else {
                return Err("missing namespace argument".into());
            };
            namespace = Some(value.to_string_lossy().into_owned());
            index += 2;
        } else if arg == "-f" {
            if args.get(index + 1).is_none() {
                return Err("missing key identifier argument".into());
            }
            // The key identifier is opaque on the guest; no private key is present.
            index += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unsupported signing argument: {arg}").into());
        } else {
            buffer_path = Some(PathBuf::from(&args[index]));
            index += 1;
        }
    }
    let namespace = namespace.ok_or("missing `-n` namespace")?;
    let buffer_path = buffer_path.ok_or("missing signing buffer path")?;
    Ok((namespace, buffer_path))
}

fn transport_via_vsock_helper(
    helper: &str,
    port: &str,
    request: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut child = Command::new(helper)
        .arg(port)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or("failed to open vsock helper stdin")?;
        stdin.write_all(request)?;
        stdin.flush()?;
    }
    let mut output = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_end(&mut output)?;
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("vsock helper exited with {status}").into());
    }
    Ok(output)
}
