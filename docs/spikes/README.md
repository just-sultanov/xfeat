# Spike and clearance evidence

Evidence for `XF-<N>` spikes, start gates, and clearance checks lives in `docs/spikes/XF-<N>.md`, one English file per task, committed with the code and configuration it describes. Raw logs or benchmark output that is too large for the report go under `docs/spikes/evidence/XF-<N>/`.

Each file contains:

- **Question and gate** — issue `#<N>`, the _Definition of Done_ items it closes, and the owning `R7-*` controls from [Review controls](../reference/review-controls.md).
- **Environment** — exact image tags and digests, toolchain versions from `rust-toolchain.toml` and `mise.toml`, date, and commit SHA.
- **Reproduction** — exact reproducible `mise` command(s) and config path; no undocumented manual steps.
- **Evidence** — key stdout/stderr excerpts or committed logs/bench output, with links to the files in the repository.
- **Outcome** — `go`, `no-go`, or `restricted`; what was proven and what remains unproven; any fallback plan activated (for example Plan B2b in [the roadmap](../planning/roadmap.md)); and follow-up issues if needed.
- **Clearance records** — for checks such as `R7-BRAND-01` (XFeat trademark, domain, and crates.io namespace): check date, jurisdictions/classes, result, owner, and link or receipt reference. Never commit secrets, credentials, or payment data.

Rules:

- Vendor-specific guarantees stay `[REQUIRES VERIFICATION]` until a file here (or an ADR) records the evidence that closes them.
- Link the evidence file from the ADR when it changes a decision, and from the issue when the task is closed.
- Do not commit real secrets, tokens, or personal data to evidence files or logs. Redact local repository paths, home directories and hostnames in raw logs as `<repo>`, `<home>` and `<host>`; spike tasks pipe their inner output through `mise-tasks/evidence/redact`, but mise prints its own invocation header (`$ ~/...`) outside that pipeline. Every captured log under `docs/spikes/evidence/XF-<N>/` must therefore also be passed through `mise run evidence:redact -- docs/spikes/evidence/XF-<N>/<log>` (or captured as `mise run <task> 2>&1 | mise-tasks/evidence/redact`) and checked before staging: `! grep -nE '~/|/(home|Users)/' docs/spikes/evidence/XF-<N>/<log>`.
- Validate `fnox check --all` from an isolated copy with no parent/global `fnox.toml` so local configuration cannot mask a missing project provider.
- Validate reference DDL, YAML and config examples exercised by the spike (for example `docs/reference/database/*.sql` and `ATTACH` snippets in `docs/domain-model.md`) against the exact pinned image tag and digest; when the checked format differs, update the reference files and linked docs in the same change.

Source: XFeat technical specification v1, revision 7 (2026-12-26).
