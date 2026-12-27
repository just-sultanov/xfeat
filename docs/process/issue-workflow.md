# Issue Workflow

Work items are tracked as GitHub Issues in [just-sultanov/xfeat](https://github.com/just-sultanov/xfeat).

## Identifiers: `XF-<N>`

- `N` is the GitHub issue number: `XF-12` is issue `#12`. There is no separate counter.
- Issue titles use the format `[XF-12] <English title>`.
- Issues and pull requests share the same numbering sequence, so `XF-<N>` is always derived from the issue number and never reassigned.
- Commit messages and pull request descriptions reference issues with `#<N>` (for example, `Closes #12`), optionally mentioning `XF-12`.
- Planning documents and the issue tracker use the same `XF-<N>` identifiers; legacy planning codes from the original specification are not used.

## Milestones and labels

- **Milestones** correspond to logical blocks: `Block 0 — Spikes and start gates` through `Block 4 — Release v1.0`.
- **Labels:**
  - `type:task`, `type:spike`, `type:gate`
  - `area:*` — affected subsystem (`xtdb`, `pg`, `server`, `worker`, `sandbox`, `secrets`, `git`, `runtime`, `ui`, `security`, `privacy`, `contracts`, `infra`, `release`)
  - `r7` — work item closes one or more revision 7 review controls (see [Review r7](../reference/review-r7.md))
- The **GitHub Project** board tracks status (`Todo`, `In Progress`, `Done`), block and gate.

## Source of truth and synchronization

- Architecture, schemas, ADRs, and normative requirements live in `docs/`.
- Detailed task descriptions, acceptance criteria, and dependency links live in GitHub Issues.
- When a requirement, version pin, DDL, RBAC rule, API contract, or retention rule changes, update the corresponding `docs/` chapter (and ADR if a decision changes) together with affected issues and their acceptance criteria.
- Dependency order between issues follows the graph recorded in [the roadmap](../planning/roadmap.md); native issue links/checklists are kept up to date when tasks are split or reordered.
