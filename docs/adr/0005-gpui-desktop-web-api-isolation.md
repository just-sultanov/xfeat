# ADR-0005: GPUI for Desktop and Web with isolation of the pre-1.0 API

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

The client UI should share one Rust codebase with native rendering across Desktop and Web (WASM), using GPUI `0.3.0` (`zed-industries/gpui`, Apache-2.0), A2UI (`0.9.1` production) and sanitized Markdown. GPUI is pre-1.0 and may introduce breaking API changes; Web builds also depend on browser capabilities such as COOP/COEP (`SharedArrayBuffer`), nightly Rust and IME/accessibility support. The contractual performance minimum is ≥ 30 FPS on a defined test list; 120 FPS is not a universal guarantee. Plan B1 provides a fallback if early GPUI spikes fail.

## Decision

A single Rust workspace + `PlatformBridge` + an adapter layer for `gpui 0.3.0` + a strict `Cargo.lock` and an early spike.

## Consequences

- Breaking pre-1.0 GPUI API changes are isolated behind the adapter layer in `xfeat-ui`, with controlled upgrade plans and a strict `Cargo.lock`.
- Pre-1.0 UI risks and browser requirements (COOP/COEP, nightly Rust for `xfeat-web` WASM, IME/a11y) remain a medium-likelihood/high-impact risk mitigated by the early spike and Plan B1.
- UI-agnostic logic is kept out of GPUI: `xfeat-ui-state`, `xfeat-ui-a2ui` and `xfeat-ui-term` are reusable without GPU and without GPUI dependencies.

## References

- Spec §0 "Key architectural decisions" summary table (Client UI and LLM responses)
- Spec §10.1 (Cargo workspace structure: `xfeat-ui`, `xfeat-ui-state`, `xfeat-ui-a2ui`, `xfeat-ui-term`, `xfeat-desktop`, `xfeat-web`), §11.2 (rollback plan), §12 (risks: breaking pre-1.0 GPUI changes)
- Spec §13 (alternatives)
- Related ADRs: ADR-0006, ADR-0011, ADR-0013
