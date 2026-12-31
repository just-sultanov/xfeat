# Issue Workflow

Work items are tracked as GitHub Issues in [just-sultanov/xfeat](https://github.com/just-sultanov/xfeat).

## Identifiers: `XF-<N>`

- `N` is the GitHub issue number: `XF-12` is issue `#12`. There is no separate counter.
- Issue titles use the format `[XF-<N>] <sentence-case noun-phrase summary>`; see [Issue, commit and pull request naming](#issue-commit-and-pull-request-naming).
- Issues and pull requests share the same numbering sequence, so `XF-<N>` is always derived from the issue number and never reassigned.
- Commit messages and pull request descriptions reference issues with `#<N>` (for example, `Closes #12`), optionally mentioning `XF-12`.
- Planning documents and the issue tracker use the same `XF-<N>` identifiers; legacy planning codes from the original specification are not used.

## Issue, commit and pull request naming

Domain terms in issue titles, commit messages, and pull request titles and bodies follow [the glossary](../glossary.md) §5.1 and `_typos.toml`: use canonical full names and avoid short domain tokens, British spellings, and shorthand tokens defined in `_typos.toml`. `mise run typos:lint` scans repository files only, not GitHub metadata or commit messages, so these rules are enforced in review.

### Issue titles

- Format: `[XF-<N>] <sentence-case noun-phrase summary>`, where `N` is the issue's own GitHub number. The rule applies to all issue types: tasks, spikes, gates, clearances, and maintenance issues.
- Do not add a trailing period, emoji, or extra type prefix. Preserve proper-name casing, put code identifiers in backticks, and use canonical glossary names.

### Commit messages

- Use Conventional Commits: `<type>(<scope>): <summary>`.
- Omit the scope only for repository-wide `docs:` or `ci:` changes; component-specific documentation or CI changes may use `docs(<scope>):` or `ci(<scope>):` because `docs` and `ci` are also allowed scopes.
- Allowed types: `feat`, `fix`, `docs`, `chore`, `refactor`, `build`, `ci`, `test`, `perf`, `revert`.
- Allowed scopes: `core`, `proto`, `pg`, `xtdb`, `server`, `worker`, `ui`, `sandbox`, `secrets`, `git`, `runtime`, `store`, `infra`, `security`, `naming`, `repo`, `tooling`, `workflow`, `docs`, `process`, `ci`, `agents`, `skills`, `hooks`, `mise`, `cargo`, `readme`. Add a new scope to this list before using it.
- Use a lowercase imperative summary with no trailing period; preserve proper names and acronyms.
- An optional body explains why and wraps near 72 columns. Breaking changes use `!` in the header and a `BREAKING CHANGE:` footer.
- Do not add `[XF-<N>]`, `(#<N>)`, or `(XF-<N>)` to the header manually. Reference issues in the body or footer with `Closes #<N>` or `Refs #<N>`; a GitHub-generated `(#<PR>)` squash suffix is acceptable.
- Avoid vague subjects such as `wip`, `misc`, `updates`, `fixes`, or `address review`; split unrelated changes into separate commits.

### Pull request titles

- Use the same Conventional Commit header as commits, describing the merged result; omit the scope only for repository-wide `docs:` or `ci:` changes and follow the type, scope, and summary rules above.
- Do not add a `[XF-<N>]` prefix or a manual `(#<N>)` or `(XF-<N>)` suffix; link the task issue in the body.
- Summarize the whole change rather than the first commit.

### Pull request bodies

- Required sections, in order: **Summary**, **Evidence**, and **Merge Danger**. **Controls** is optional.
- **Summary** describes what changed and why. **Evidence** lists the exact `mise` commands run and their results, links to spike reports where applicable, and states any remaining `[REQUIRES VERIFICATION]` items.
- **Merge Danger** states the door status (`two-way door` or `one-way door`) and the blast radius (`none`, `docs`, `module`, `service`, or `data`) with a short justification.
- Link the task issue with the canonical closing keyword `Closes #<N>` (not `Closes: #<N>`). Use `Refs #<N>` for a follow-up to an already-closed issue; maintenance pull requests with no linked issue state `No linked issue.`. Do not close the issue manually before merge when the pull request is the closing change.

## Milestones and labels

- **Milestones** correspond to logical blocks: `Block 0 — Spikes and start gates` through `Block 4 — Release v1.0`.
- **Labels:**
  - `type:task`, `type:spike`, `type:gate`
  - `area:*` — affected subsystem (`xtdb`, `pg`, `server`, `worker`, `sandbox`, `secrets`, `git`, `runtime`, `ui`, `security`, `privacy`, `contracts`, `infra`, `release`)
  - `r7` — work item closes one or more revision 7 review controls (see [Review r7](../reference/review-r7.md))
- The **GitHub Project** board tracks status (`Todo`, `In Progress`, `Done`), block and gate.

## Task lifecycle

1. **Pick and read.** Take the next unblocked `XF-<N>` according to [the roadmap](../planning/roadmap.md) and the issue's `Dependencies` checklist. Read issue `#<N>` (`gh issue view <N>`) sections: _What to do_, _Definition of Done_, _Crates / files_, _Dependencies_, _Revision 7 review controls_. Open the owning `R7-*` rows in [Review controls](../reference/review-controls.md) and every `docs/` chapter or ADR they cite. On conflict, `review-r7.md` and `review-controls.md` override `docs/`, which overrides the issue text.
2. **Mark in progress.** Keep a local checklist at `.plans/XF-<N>.md` (gitignored; one step open at a time). Set the GitHub Project status to `In Progress`. If a dependency is still open, do not start the task.
3. **Work and record evidence.** Keep commits scoped and reference the issue as `#<N>` (`Closes #<N>` in the closing commit or pull request). Add new tests to the unit, integration or system layer defined in [Testing](testing.md) and [ADR-0022](../adr/0022-three-layer-test-architecture.md); permanent tests never live under a spike shell-harness task directory (the legacy `mise-tasks/spike/` harness has been removed) and are never guarded by `#[ignore]` for a shell harness. Record spike, gate and clearance evidence in `docs/spikes/XF-<N>.md` per [Spike and clearance evidence](../spikes/README.md); that report is historical evidence, not a test harness location. Raw logs, screenshots and binary dumps are not committed: keep transient output under `target/`, and run `mise run evidence:redact -- <file>` before attaching any log to a PR or issue; assert `grep -nE '~/|/(home|Users)/' <file>` finds nothing. When a spike exercises reference DDL/YAML examples (`docs/reference/database/*.sql`, `ATTACH` snippets), validate them against the exact pinned image tag and digest and sync the reference schema in the same change.
4. **Finish and open the pull request.** Verify every _Definition of Done_ item with exact commands and results; a task is never closed on prose alone. After Markdown/JSON/SQL edits (especially Markdown tables or SQL migrations), run `mise run fmt` before `mise run check`. If a requirement, version pin, DDL, RBAC rule, API contract or retention rule changed, apply the synchronization rule below in the same change. Post the evidence summary on the issue (commands, results, artifact links, remaining `[REQUIRES VERIFICATION]` items), tick the dependency checkboxes in issues that depend on it, and open a pull request whose body contains `Closes #<N>`. Do not close the issue manually before merge when the pull request is the closing change; the closing keyword closes it on merge. Use `Refs #<N>` instead when a pull request is only a follow-up to an already-closed issue.
5. **Close out after merge (mandatory).** Merging the pull request is not the end of a task. Immediately after the merge, switch to `main`, pull fast-forward, and complete the close-out checklist below. A task must not be reported as finished while its issue, Project card, dependency checkboxes, or local plan are still open.

## Post-merge close-out

Every task, spike, gate, and clearance goes through this close-out after its pull request is merged into `main`:

1. **Sync the checkout.** Switch to `main`, pull fast-forward, and delete the merged branch locally and remotely:

   ```bash
   git checkout main
   git pull --ff-only
   git branch -d <branch>
   git push origin --delete <branch>
   ```

2. **Verify the issue is closed.** Check `gh issue view <N> --json state,stateReason,projectItems`. If the pull request did not use a closing keyword, close the issue explicitly with `gh issue close <N> --reason completed` and add the evidence summary first. If the issue must stay open because work remains, say what remains in a comment and do not mark the task done.
3. **Set the GitHub Project status to `Done`.** Closing an issue does not automatically update the Project card. Set it through the [XFeat Roadmap](https://github.com/users/just-sultanov/projects/2) board or `gh project item-edit`, then verify the status. If the token lacks the `project` scope, run `gh auth refresh -s project`; never leave a closed task as `In Progress`/`Todo` just because the command failed.
4. **Post the final evidence summary.** Commands, results, artifact links, and remaining `[REQUIRES VERIFICATION]` items must be on the issue; tick dependency checkboxes in issues that depend on it.
5. **Close the local checklist.** Mark every item in `.plans/XF-<N>.md` complete, record the results and a short reflection, and leave no open step.

Close-out is complete only when all of these hold:

- [ ] the closing pull request is merged into `main`;
- [ ] the task issue is `CLOSED` with reason `COMPLETED`;
- [ ] the Project status is `Done`;
- [ ] the evidence summary is posted and dependent issue checkboxes are ticked;
- [ ] `.plans/XF-<N>.md` is fully checked with results;
- [ ] the working tree is on `main` and the merged branch is deleted.

## Clearance records

For clearance tasks such as `R7-BRAND-01`, record the check date, target jurisdictions and Nice classes, scope, result, owner, and a receipt or link in the issue and `docs/spikes/XF-<N>.md`; decisions go to the owning ADR/docs. Never commit secrets or payment data.

## Source of truth and synchronization

- Architecture, schemas, ADRs, and normative requirements live in `docs/`.
- Detailed task descriptions, acceptance criteria, and dependency links live in GitHub Issues.
- When a requirement, version pin, DDL, RBAC rule, API contract, or retention rule changes, update the corresponding `docs/` chapter (and ADR if a decision changes) together with affected issues and their acceptance criteria.
- Dependency order between issues follows the graph recorded in [the roadmap](../planning/roadmap.md); native issue links/checklists are kept up to date when tasks are split or reordered.
