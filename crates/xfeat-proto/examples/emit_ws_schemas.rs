use std::fs;
use std::path::Path;

use xfeat_proto::ws::{client_message_schema, server_message_schema};

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/websocket");
    fs::create_dir_all(&root).map_err(|error| format!("create schemas dir: {error}"))?;

    let client = client_message_schema().map_err(|error| error.to_string())?;
    write_schema(&root.join("client.json"), &client)?;

    let server = server_message_schema().map_err(|error| error.to_string())?;
    write_schema(&root.join("server.json"), &server)
}

fn write_schema(path: &Path, schema: &serde_json::Value) -> Result<(), String> {
    let mut rendered =
        serde_json::to_string_pretty(schema).map_err(|error| format!("render schema: {error}"))?;
    rendered.push('\n');
    fs::write(path, rendered).map_err(|error| format!("write {}: {error}", path.display()))
}
