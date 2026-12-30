use std::env;
use std::error::Error;
use std::path::{Path, PathBuf};

fn protoc_include_dir() -> Option<PathBuf> {
    let protoc = env::var_os("PROTOC").map(PathBuf::from).or_else(|| {
        env::var_os("PATH").and_then(|paths| {
            env::split_paths(&paths)
                .map(|dir| {
                    dir.join(if cfg!(windows) {
                        "protoc.exe"
                    } else {
                        "protoc"
                    })
                })
                .find(|candidate| candidate.is_file())
        })
    })?;
    let prefix = protoc.parent()?.parent()?;
    let include = prefix.join("include");
    include.is_dir().then_some(include)
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-env-changed=PROTOC");
    println!("cargo::rerun-if-env-changed=PATH");
    println!("cargo::rerun-if-changed=../../proto");
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let mut includes = vec!["../../proto".to_string()];
    if let Some(include) = protoc_include_dir() {
        includes.push(include.to_string_lossy().into_owned());
    }
    if Path::new("/usr/include/google/protobuf/timestamp.proto").is_file() {
        includes.push("/usr/include".to_string());
    }
    let protos = ["../../proto/xfeat/worker/v1/worker_service.proto".to_string()];
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .build_transport(true)
        .file_descriptor_set_path(out_dir.join("worker_service_descriptor.bin"))
        .compile_protos(&protos, &includes)?;
    Ok(())
}
