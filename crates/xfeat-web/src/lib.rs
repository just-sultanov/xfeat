#![forbid(unsafe_code)]

//! Browser entrypoint for the XF-10 GPUI Web WASM spike.

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

#[cfg(target_family = "wasm")]
fn benchmark_requested() -> bool {
    web_sys::window()
        .and_then(|window| window.location().search().ok())
        .is_some_and(|search| search.contains("benchmark=1"))
}

// Keep one TLS variable so wasm-ld emits the TLS exports consumed by the
// wasm-bindgen threading transform for the shared-memory build.
#[cfg(target_family = "wasm")]
thread_local! {
    static XFEAT_WASM_THREAD_MARKER: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// Runs the shared `xfeat-ui` application when the wasm module starts.
#[cfg(target_family = "wasm")]
#[wasm_bindgen(start)]
pub fn start() {
    let _ = XFEAT_WASM_THREAD_MARKER.with(std::cell::Cell::get);
    xfeat_ui::run(xfeat_ui::RunOptions {
        benchmark: benchmark_requested(),
        exit_after_benchmark: false,
    });
}

/// JSON snapshot of the shared spike screen for the browser integration probe.
#[cfg(target_family = "wasm")]
#[wasm_bindgen]
pub fn xfeat_snapshot() -> String {
    xfeat_ui::current_snapshot_json()
}

/// Native builds compile this crate as an empty library; only wasm is linked as
/// the browser client.
pub fn native_build_marker() -> &'static str {
    let _ = xfeat_ui::ROW_COUNT;
    "xfeat-web"
}
