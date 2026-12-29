//! `xfeat-server` administrative CLI for built-in local authentication.
//!
//! Commands:
//! - `xfeat-server init-owner` — issues a one-time 256-bit bootstrap token
//!   into `local_bootstrap_tokens` and prints the raw token to stdout.
//! - `xfeat-server reset-password <login>` — replaces the Argon2id password
//!   hash, deletes all BFF sessions and revokes all device tokens.

use std::error::Error;
use std::io::{self, Read};
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use xfeat_server::auth::local::{issue_local_bootstrap_token, reset_local_user_password_with_pool};
use xfeat_server::auth::password::PasswordHasher;

const DEFAULT_BOOTSTRAP_TTL_SECONDS: u64 = 20 * 60;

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

async fn initialize_owner(ttl_seconds: u64) -> Result<(), Box<dyn Error>> {
    if !(15 * 60..=30 * 60).contains(&ttl_seconds) {
        return Err(Box::from(std::io::Error::other(
            "bootstrap token TTL must be between 900 and 1800 seconds",
        )));
    }
    let url = app_database_url()?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await?;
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
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await?;
    let hasher = PasswordHasher::new(1)?;
    let password_hash = hasher.hash_password(password).await?;
    let user_id = reset_local_user_password_with_pool(&pool, login, &password_hash).await?;
    pool.close().await;
    println!("password reset for local user {user_id}");
    Ok(())
}

fn parse_args() -> Result<Command, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(Box::from(std::io::Error::other(usage())));
    };
    match command.as_str() {
        "init-owner" => {
            let mut ttl = DEFAULT_BOOTSTRAP_TTL_SECONDS;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--ttl-seconds" => {
                        let value = args.next().ok_or_else(|| {
                            Box::<dyn Error>::from(std::io::Error::other(
                                "--ttl-seconds requires a value",
                            ))
                        })?;
                        ttl = value.parse::<u64>().map_err(|_| {
                            Box::<dyn Error>::from(std::io::Error::other(
                                "--ttl-seconds must be an integer",
                            ))
                        })?;
                    }
                    other => {
                        return Err(Box::from(std::io::Error::other(format!(
                            "unexpected argument {other}; {}",
                            usage()
                        ))));
                    }
                }
            }
            Ok(Command::InitOwner(ttl))
        }
        "reset-password" => {
            let login = args.next().ok_or_else(|| {
                Box::<dyn Error>::from(std::io::Error::other("reset-password requires <login>"))
            })?;
            let mut password = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--password" => {
                        password = Some(args.next().ok_or_else(|| {
                            Box::<dyn Error>::from(std::io::Error::other(
                                "--password requires a value",
                            ))
                        })?);
                    }
                    other => {
                        return Err(Box::from(std::io::Error::other(format!(
                            "unexpected argument {other}; {}",
                            usage()
                        ))));
                    }
                }
            }
            Ok(Command::ResetPassword { login, password })
        }
        other => Err(Box::from(std::io::Error::other(format!(
            "unknown command {other}; {}",
            usage()
        )))),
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
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        eprintln!("xfeat-server: {error}");
        std::process::exit(1);
    }
}
