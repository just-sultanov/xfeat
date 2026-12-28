//! Real `pre-receive` hook entry point for the `XF-7` host-side Git gateway prototype.

use xfeat_git::gateway::{resolve_config_path, run_pre_receive_hook_from_env};

fn main() {
    if let Err(error) = run() {
        eprintln!("xf7-git-gateway-hook: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), xfeat_git::GitError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = resolve_config_path(&args);
    run_pre_receive_hook_from_env(&config_path)?;
    Ok(())
}
