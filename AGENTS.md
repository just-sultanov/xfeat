# AGENTS.md

This repository is documentation-only until block-0 task `XF-1`: no Cargo workspace, source code, `mise.toml`, `fnox.toml`, or CI exist yet. Do not invent build/test commands.

Entry points: `README.md`, `docs/README.md`, `docs/architecture/overview.md`.

## Task workflow

For any `XF-<N>` task, follow `docs/process/issue-workflow.md`: read the GitHub
issue and owning `R7-*` controls, keep the local checklist at `.plans/XF-<N>.md`,
record spike/clearance evidence in `docs/spikes/XF-<N>.md`, sync docs/ADR/
traceability/issue on requirement changes, and close only with verified evidence.

## Repository skills

Project-specific workflows are delivered as APM-managed skills in `ai/xfeat-skills/`:

- **`xfeat-repo-workflow`** — read before changing any docs/spec or future implementation. Covers authoritative sources, docs/ADR/issue/traceability synchronization, full-name naming rules, revision-7 invariants, crate boundaries, and the APM workflow.
- **`xfeat-rev7-review`** — use when reviewing spec, architecture, ADR, schema, task, or implementation changes against `R7-*` controls.
- **`apm-usage`** — use for APM commands, package authoring, and troubleshooting.

`apm.yml`, `apm.lock.yaml`, `.agents/skills/`, and `.opencode/agents/` are committed. Do not hand-edit generated skill files; edit local skills in `ai/xfeat-skills/skills/<name>/SKILL.md` or pinned dependencies in `apm.yml` and run APM.
