#![forbid(unsafe_code)]

//! Shared thin-client UI crate.
//!
//! `gpui` and `gpui_platform` are pinned to `0.3.0` and confined to the private
//! `adapter` module. The public API exposes only the spike entrypoint, its
//! options and a JSON snapshot, so `xfeat-desktop` and `xfeat-web` do not depend
//! on the pre-1.0 GPUI API directly.

mod adapter;
pub mod model;

#[cfg(feature = "visual-test")]
pub use adapter::screen::render_desktop_screenshot;
pub use adapter::screen::{RunOptions, current_snapshot_json, run};
pub use model::{BENCHMARK_MIN_FPS, FocusSlot, ROW_COUNT, SpikeSnapshot, snapshot, snapshot_json};

#[cfg(test)]
mod tests;
