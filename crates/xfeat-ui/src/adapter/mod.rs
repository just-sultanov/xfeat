//! GPUI 0.3.0 adapter layer.
//!
//! Every direct `gpui` and `gpui_platform` import in the workspace lives under
//! this module. Upgrading GPUI is expected to touch this adapter and the spike
//! screen, not `xfeat-desktop` or `xfeat-web`.

pub(crate) mod screen;
mod text_input;
