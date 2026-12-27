use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_STARTUP_PACKET_LENGTH: usize = 10_000;
const SSL_REQUEST_CODE: u32 = 80_877_103;
const GSSENC_REQUEST_CODE: u32 = 80_877_104;
const PROTOCOL_VERSION_3: u32 = 196_608;
const DATABASE_NOT_FOUND_SQLSTATE: &str = "3D000";
const PROTOCOL_VIOLATION_SQLSTATE: &str = "08P01";

/// Per-user database allowlist for the optional shared-cluster pgwire router.
///
/// XTDB 2.2.1 authenticates users and records role membership, but has no
/// object privileges and no way to revoke `ATTACH DATABASE`. The router adds
/// the connection-level database allowlist described in ADR-0002.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatabaseAllowlist {
    allowed_databases: BTreeMap<String, BTreeSet<String>>,
}

impl DatabaseAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&mut self, user: &str, database: &str) {
        self.allowed_databases
            .entry(user.to_string())
            .or_default()
            .insert(database.to_string());
    }

    pub fn is_allowed(&self, user: &str, database: &str) -> bool {
        self.allowed_databases
            .get(user)
            .is_some_and(|databases| databases.contains(database))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgwireRouter {
    upstream: SocketAddr,
    allowlist: DatabaseAllowlist,
}

impl PgwireRouter {
    pub fn new(upstream: SocketAddr, allowlist: DatabaseAllowlist) -> Self {
        Self {
            upstream,
            allowlist,
        }
    }

    /// Accepts client connections until the listener fails or the serving task
    /// is aborted.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (client, _peer) = listener.accept().await?;
            let upstream = self.upstream;
            let allowlist = self.allowlist.clone();
            tokio::spawn(async move {
                if let Err(error) = handle_connection(client, upstream, allowlist).await {
                    eprintln!("xfeat-xtdb pgwire router connection error: {error}");
                }
            });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupPacket {
    raw: Vec<u8>,
    user: String,
    database: String,
}

async fn handle_connection(
    mut client: TcpStream,
    upstream: SocketAddr,
    allowlist: DatabaseAllowlist,
) -> io::Result<()> {
    let startup = match read_startup(&mut client).await {
        Ok(startup) => startup,
        Err(error) => {
            let _ = write_error_response(
                &mut client,
                PROTOCOL_VIOLATION_SQLSTATE,
                "invalid pgwire startup packet",
            )
            .await;
            return Err(error);
        }
    };

    if !allowlist.is_allowed(&startup.user, &startup.database) {
        let message = format!(
            "database \"{}\" is not allowed for user \"{}\"",
            startup.database, startup.user
        );
        write_error_response(&mut client, DATABASE_NOT_FOUND_SQLSTATE, &message).await?;
        return Ok(());
    }

    let mut upstream_stream = TcpStream::connect(upstream).await?;
    upstream_stream.write_all(&startup.raw).await?;
    upstream_stream.flush().await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await?;
    Ok(())
}

async fn read_startup(stream: &mut TcpStream) -> io::Result<StartupPacket> {
    loop {
        let mut length_bytes = [0_u8; 4];
        stream.read_exact(&mut length_bytes).await?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if !(8..=MAX_STARTUP_PACKET_LENGTH).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid startup packet length",
            ));
        }

        let mut body = vec![0_u8; length - 4];
        stream.read_exact(&mut body).await?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);

        if code == SSL_REQUEST_CODE || code == GSSENC_REQUEST_CODE {
            stream.write_all(b"N").await?;
            stream.flush().await?;
            continue;
        }

        if code != PROTOCOL_VERSION_3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported pgwire startup protocol version",
            ));
        }

        let parameters = parse_startup_parameters(&body[4..])?;
        let user = parameters.get("user").cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "startup packet has no user")
        })?;
        let database = parameters
            .get("database")
            .cloned()
            .unwrap_or_else(|| user.clone());

        let mut raw = Vec::with_capacity(length);
        raw.extend_from_slice(&length_bytes);
        raw.extend_from_slice(&body);

        return Ok(StartupPacket {
            raw,
            user,
            database,
        });
    }
}

fn parse_startup_parameters(body: &[u8]) -> io::Result<BTreeMap<String, String>> {
    let mut parameters = BTreeMap::new();
    let mut index = 0;

    while index < body.len() {
        if body[index] == 0 {
            break;
        }
        let key_end = find_nul(body, index)?;
        let key = String::from_utf8_lossy(&body[index..key_end]).into_owned();
        index = key_end + 1;
        let value_end = find_nul(body, index)?;
        let value = String::from_utf8_lossy(&body[index..value_end]).into_owned();
        index = value_end + 1;
        parameters.insert(key, value);
    }

    Ok(parameters)
}

fn find_nul(bytes: &[u8], start: usize) -> io::Result<usize> {
    bytes
        .get(start..)
        .and_then(|rest| rest.iter().position(|byte| *byte == 0))
        .map(|offset| start + offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unterminated startup parameter"))
}

async fn write_error_response(
    stream: &mut TcpStream,
    sqlstate: &str,
    message: &str,
) -> io::Result<()> {
    let mut payload = Vec::new();
    for (field, value) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', sqlstate),
        (b'M', message),
    ] {
        payload.push(field);
        payload.extend_from_slice(value.as_bytes());
        payload.push(0);
    }
    payload.push(0);

    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(b'E');
    frame.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_matches_exact_user_and_database() {
        let mut allowlist = DatabaseAllowlist::new();
        allowlist.allow("alice", "organization_a");
        assert!(allowlist.is_allowed("alice", "organization_a"));
        assert!(!allowlist.is_allowed("alice", "organization_b"));
        assert!(!allowlist.is_allowed("bob", "organization_a"));
    }

    #[test]
    fn parses_startup_parameters() {
        let mut body = Vec::new();
        for (key, value) in [("user", "alice"), ("database", "organization_a")] {
            body.extend_from_slice(key.as_bytes());
            body.push(0);
            body.extend_from_slice(value.as_bytes());
            body.push(0);
        }
        body.push(0);
        let parameters = parse_startup_parameters(&body);
        assert!(parameters.is_ok());
        if let Ok(parameters) = parameters {
            assert_eq!(parameters.get("user").map(String::as_str), Some("alice"));
            assert_eq!(
                parameters.get("database").map(String::as_str),
                Some("organization_a")
            );
        }
    }

    #[test]
    fn rejects_unterminated_startup_parameters() {
        assert!(parse_startup_parameters(b"user\0alice").is_err());
    }
}
