# Spike and clearance evidence

Evidence for `XF-<N>` spikes, start gates, and clearance checks lives in `docs/spikes/XF-<N>.md`, one English file per task, committed with the code and configuration it describes. Reports contain concise excerpts and the reproducible command; raw logs, screenshots and binary dumps are **not committed** to the repository. Put transient output under `target/` (for example the web suite under `target/system-tests/web-<token>/`) and add it to the PR or issue only after redaction.

Each file contains:

- **Question and gate** — issue `#<N>`, the _Definition of Done_ items it closes, and the owning `R7-*` controls from [Review controls](../reference/review-controls.md).
- **Environment** — exact image tags and digests, toolchain versions from `rust-toolchain.toml` and `mise.toml`, date, and commit SHA.
- **Reproduction** — exact reproducible `mise` command(s) and config path; no undocumented manual steps.
- **Evidence** — key stdout/stderr excerpts or benchmark results, sufficient to reproduce the check.
- **Outcome** — `go`, `no-go`, or `restricted`; what was proven and what remains unproven; any fallback plan activated (for example Plan B2b in [the roadmap](../planning/roadmap.md)); and follow-up issues if needed.
- **Clearance records** — for checks such as `R7-BRAND-01` (XFeat trademark, domain, and crates.io namespace): check date, jurisdictions/classes, result, owner, and link or receipt reference. Never commit secrets, credentials, or payment data.

Rules:

- Durable decisions and requirements belong in `docs/adr/` and `docs/architecture/`, not only in a spike report.
- Historical spike reports may cite former task names or commands as evidence of the original run; reproduce current checks with the `mise run test:*` and `mise run test:system:*` layer commands in [Testing](../process/testing.md).
- Vendor-specific guarantees stay `[REQUIRES VERIFICATION]` until a file here (or an ADR) records the evidence that closes them.
- Link the spike report from the ADR when it changes a decision, and from the issue when the task is closed.
- Do not commit real secrets, tokens, or personal data to reports or logs. Redact local repository paths, home directories and hostnames as `<repository>`, `<home>` and `<host>` with `mise run evidence:redact -- <file>` before sharing any transient log.
- Validate `mise run fnox:check` from an isolated copy with no parent/global `fnox.toml` so local configuration cannot mask a missing project provider.
- Validate reference DDL, YAML and config examples exercised by the spike (for example `docs/reference/database/*.sql` and `ATTACH` snippets in `docs/domain-model.md`) against the exact pinned image tag and digest; when the checked format differs, update the reference files and linked docs in the same change.

Source: XFeat technical specification v1, revision 7 (2026-12-26).
