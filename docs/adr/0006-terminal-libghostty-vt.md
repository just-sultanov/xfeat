# ADR-0006: Terminal emulation on `libghostty-vt 1.0`

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

The terminal contour needs accurate VT emulation and reflow on both Desktop and Web (WASM) without `xterm.js`, plus a recorded, verifiable PTY stream. `libghostty-vt 1.0` (MIT) offers a stable C ABI on Desktop and a WASM module under 1 MB, behind the UI-agnostic `TerminalEmulator` trait. `alacritty_terminal` (pure Rust) was considered but is inferior in VT/reflow completeness and lacks the stable C ABI; it remains Plan B3 if the Zig/WASM build fails in the starting spike. Building Zig/C FFI in CI and linking the WASM module with GPUI Web are the main delivery risks.

## Decision

`portable-pty` + UI-agnostic `xfeat-ui-term` (`libghostty-vt 1.0` C FFI / WASM) + GPUI `TerminalView` in `xfeat-ui` + asciicast v2 (zstd) with storage of `(s3_key, sha256, size_bytes)`.

## Consequences

- PTY recordings are stored as asciicast v2 (zstd) in SeaweedFS S3 and referenced by the tuple `(pty_recording_s3_key, pty_recording_sha256, pty_recording_size_bytes)` in `runs`, registered in `s3_blob_references`.
- The terminal core stays UI-agnostic and reusable under Plan B1.
- CI must build Zig/C FFI artifacts and WASM; the build and GPUI Web integration are validated in the starting spike, with `alacritty_terminal` as fallback (Plan B3).
- Live terminal streaming uses CBOR frames through `PtyHub` with a 256 KB ring buffer and `pty_gap` backpressure.

## References

- Spec §0 "Key architectural decisions" summary table (Terminal and PTY)
- Spec §6.5 (terminal contour and A2UI), §10.1 (Cargo workspace: `xfeat-ui-term`), §11.2 (Plan B3), §12 (risks: FFI/WASM build complexity), §13 (alternatives: `alacritty_terminal`)
- Related ADRs: ADR-0005, ADR-0013
