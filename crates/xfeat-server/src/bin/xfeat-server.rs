//! `xfeat-server` administrative CLI for built-in local authentication.
//!
//! Commands:
//! - `xfeat-server init-owner` — issues a one-time 256-bit bootstrap token
//!   into `local_bootstrap_tokens` and prints the raw token to stdout.
//! - `xfeat-server reset-password <login>` — replaces the Argon2id password
//!   hash, deletes all BFF sessions and revokes all device tokens.

use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use xfeat_server::auth::local::{issue_local_bootstrap_token, reset_local_user_password_with_pool};
use xfeat_server::auth::password::PasswordHasher;

const DEFAULT_BOOTSTRAP_TTL_SECONDS: u64 = 20 * 60;

#[derive(Debug)]
struct CliError {
    message: String,
}

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for CliError {}

fn app_database_url() -> Result<String, Box<dyn Error>> {
    std::env::var("XFEAT_DATABASE_APP_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .map_err(|_| {
            Box::<dyn Error>::from(std::io::Error::other(
                "XFEAT_DATABASE_APP_URL (or DATABASE_URL) is required",
            ))
        })
}

fn usage() -> String {
    "usage: xfeat-server <init-owner [--ttl-seconds N] | reset-password <login> [--password <password>]>"
        .to_string()
}

async fn connect_single(url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new().max_connections(1).connect(url).await
}

async fn initialize_owner(ttl_seconds: u64) -> Result<(), Box<dyn Error>> {
    if !(15 * 60..=30 * 60).contains(&ttl_seconds) {
        return Err(Box::from(std::io::Error::other(
            "bootstrap token TTL must be between 900 and 1800 seconds",
        )));
    }
    let url = app_database_url()?;
    let pool = connect_single(&url).await?;
    let issued = issue_local_bootstrap_token(&pool, Duration::from_secs(ttl_seconds)).await?;
    pool.close().await;
    println!("{}", issued.token);
    Ok(())
}

async fn reset_password(login: &str, password: Option<String>) -> Result<(), Box<dyn Error>> {
    if login.trim().is_empty() {
        return Err(Box::from(std::io::Error::other("login must not be empty")));
    }
    let password = match password {
        Some(password) => password,
        None => match std::env::var("XFEAT_RESET_PASSWORD") {
            Ok(password) => password,
            Err(_) => {
                let mut buffer = String::new();
                io::stdin().read_to_string(&mut buffer)?;
                buffer.trim_end_matches(['\r', '\n']).to_string()
            }
        },
    };
    if password.is_empty() {
        return Err(Box::from(std::io::Error::other(
            "new password must be provided via --password, XFEAT_RESET_PASSWORD or stdin",
        )));
    }
    let url = app_database_url()?;
    let pool = connect_single(&url).await?;
    let hasher = PasswordHasher::new(1)?;
    let password_hash = hasher.hash_password(password).await?;
    let user_id = reset_local_user_password_with_pool(&pool, login, &password_hash).await?;
    pool.close().await;
    println!("password reset for local user {user_id}");
    Ok(())
}

fn parse_args() -> Result<Command, CliError> {
    parse_arguments(std::env::args().skip(1))
}

fn next_option_value(
    arguments: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, CliError> {
    arguments
        .next()
        .ok_or_else(|| CliError::new(format!("{option} requires a value")))
}

fn parse_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Command, CliError> {
    let Some(command) = arguments.next() else {
        return Err(CliError::new(usage()));
    };
    match command.as_str() {
        "init-owner" => {
            let mut ttl = DEFAULT_BOOTSTRAP_TTL_SECONDS;
            while let Some(arg) = arguments.next() {
                match arg.as_str() {
                    "--ttl-seconds" => {
                        let value = next_option_value(&mut arguments, "--ttl-seconds")?;
                        ttl = value
                            .parse::<u64>()
                            .map_err(|_| CliError::new("--ttl-seconds must be an integer"))?;
                    }
                    other => {
                        return Err(CliError::new(format!(
                            "unexpected argument {other}; {}",
                            usage()
                        )));
                    }
                }
            }
            Ok(Command::InitOwner(ttl))
        }
        "reset-password" => {
            let login = arguments
                .next()
                .ok_or_else(|| CliError::new("reset-password requires <login>"))?;
            let mut password = None;
            while let Some(arg) = arguments.next() {
                match arg.as_str() {
                    "--password" => {
                        password = Some(next_option_value(&mut arguments, "--password")?);
                    }
                    other => {
                        return Err(CliError::new(format!(
                            "unexpected argument {other}; {}",
                            usage()
                        )));
                    }
                }
            }
            Ok(Command::ResetPassword { login, password })
        }
        other => Err(CliError::new(format!(
            "unknown command {other}; {}",
            usage()
        ))),
    }
}

enum Command {
    InitOwner(u64),
    ResetPassword {
        login: String,
        password: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let result = match parse_args() {
        Ok(Command::InitOwner(ttl)) => initialize_owner(ttl).await,
        Ok(Command::ResetPassword { login, password }) => reset_password(&login, password).await,
        Err(error) => Err(Box::new(error) as Box<dyn Error>),
    };
    if let Err(error) = result {
        eprintln!("xfeat-server: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Command, CliError> {
        parse_arguments(arguments.iter().map(|value| (*value).to_string()))
    }

    #[test]
    fn parse_arguments_defaults_init_owner_ttl() {
        let Ok(Command::InitOwner(ttl)) = parse(&["init-owner"]) else {
            panic!("init-owner without flags must parse");
        };
        assert_eq!(ttl, 1200);
    }

    #[test]
    fn parse_arguments_accepts_explicit_init_owner_ttl() {
        let Ok(Command::InitOwner(ttl)) = parse(&["init-owner", "--ttl-seconds", "1800"]) else {
            panic!("init-owner with explicit ttl must parse");
        };
        assert_eq!(ttl, 1800);
    }

    #[test]
    fn parse_arguments_rejects_missing_option_values() {
        let Err(error) = parse(&["init-owner", "--ttl-seconds"]) else {
            panic!("missing --ttl-seconds value must fail");
        };
        assert_eq!(error.to_string(), "--ttl-seconds requires a value");

        let Err(error) = parse(&["reset-password", "alice", "--password"]) else {
            panic!("missing --password value must fail");
        };
        assert_eq!(error.to_string(), "--password requires a value");
    }

    #[test]
    fn parse_arguments_rejects_non_integer_ttl() {
        let Err(error) = parse(&["init-owner", "--ttl-seconds", "soon"]) else {
            panic!("non-integer ttl must fail");
        };
        assert_eq!(error.to_string(), "--ttl-seconds must be an integer");
    }

    #[test]
    fn parse_arguments_rejects_unexpected_arguments() {
        let Err(error) = parse(&["init-owner", "--bogus"]) else {
            panic!("unexpected init-owner argument must fail");
        };
        assert_eq!(
            error.to_string(),
            format!("unexpected argument --bogus; {}", usage())
        );

        let Err(error) = parse(&["reset-password", "alice", "--bogus"]) else {
            panic!("unexpected reset-password argument must fail");
        };
        assert_eq!(
            error.to_string(),
            format!("unexpected argument --bogus; {}", usage())
        );
    }

    #[test]
    fn parse_arguments_rejects_unknown_commands() {
        let Err(error) = parse(&["bogus"]) else {
            panic!("unknown command must fail");
        };
        assert_eq!(
            error.to_string(),
            format!("unknown command bogus; {}", usage())
        );
    }

    #[test]
    fn parse_arguments_rejects_missing_login() {
        let Err(error) = parse(&["reset-password"]) else {
            panic!("missing login must fail");
        };
        assert_eq!(error.to_string(), "reset-password requires <login>");
    }

    #[test]
    fn parse_arguments_reads_password_option() {
        let Ok(Command::ResetPassword { login, password }) =
            parse(&["reset-password", "alice", "--password", "secret"])
        else {
            panic!("reset-password with --password must parse");
        };
        assert_eq!(login, "alice");
        assert_eq!(password.as_deref(), Some("secret"));
    }

    #[test]
    fn parse_arguments_uses_usage_when_no_command_is_given() {
        let Err(error) = parse(&[]) else {
            panic!("missing command must fail");
        };
        assert_eq!(error.to_string(), usage());
    }

    #[tokio::test]
    async fn initialize_owner_rejects_ttl_outside_bounds_before_database_lookup() {
        let Err(error) = initialize_owner(899).await else {
            panic!("ttl below 900 must fail");
        };
        assert_eq!(
            error.to_string(),
            "bootstrap token TTL must be between 900 and 1800 seconds"
        );

        let Err(error) = initialize_owner(1801).await else {
            panic!("ttl above 1800 must fail");
        };
        assert_eq!(
            error.to_string(),
            "bootstrap token TTL must be between 900 and 1800 seconds"
        );
    }

    #[tokio::test]
    async fn reset_password_rejects_empty_login_before_connecting() {
        let Err(error) = reset_password("   ", Some("secret".to_string())).await else {
            panic!("blank login must fail");
        };
        assert_eq!(error.to_string(), "login must not be empty");
    }

    #[tokio::test]
    async fn reset_password_rejects_empty_password_before_connecting() {
        let Err(error) = reset_password("alice", Some(String::new())).await else {
            panic!("empty password must fail");
        };
        assert_eq!(
            error.to_string(),
            "new password must be provided via --password, XFEAT_RESET_PASSWORD or stdin"
        );
    }
}
