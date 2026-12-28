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

## Task lifecycle

1. **Pick and read.** Take the next unblocked `XF-<N>` according to [the roadmap](../planning/roadmap.md) and the issue's `Dependencies` checklist. Read issue `#<N>` (`gh issue view <N>`) sections: _What to do_, _Definition of Done_, _Crates / files_, _Dependencies_, _Revision 7 review controls_. Open the owning `R7-*` rows in [Review controls](../reference/review-controls.md) and every `docs/` chapter or ADR they cite. On conflict, `review-r7.md` and `review-controls.md` override `docs/`, which overrides the issue text.
2. **Mark in progress.** Keep a local checklist at `.plans/XF-<N>.md` (gitignored; one step open at a time). Set the GitHub Project status to `In Progress`. If a dependency is still open, do not start the task.
3. **Work and record evidence.** Keep commits scoped and reference the issue as `#<N>` (`Closes #<N>` in the closing commit or pull request). Record spike, gate and clearance evidence in `docs/spikes/XF-<N>.md` per [Spike and clearance evidence](../spikes/README.md). Raw logs, screenshots and binary dumps are not committed: keep transient output under `target/`, and run `mise-tasks/evidence/redact` (or `mise run evidence:redact -- <file>`) before attaching any log to a PR or issue; assert `grep -nE '~/|/(home|Users)/' <file>` finds nothing. When a spike exercises reference DDL/YAML examples (`docs/reference/database/*.sql`, `ATTACH` snippets), validate them against the exact pinned image tag and digest and sync the reference schema in the same change.
4. **Finish and open the pull request.** Verify every _Definition of Done_ item with exact commands and results; a task is never closed on prose alone. After Markdown/JSON edits (especially Markdown tables), run `mise run fmt` before `mise run check`. If a requirement, version pin, DDL, RBAC rule, API contract or retention rule changed, apply the synchronization rule below in the same change. Post the evidence summary on the issue (commands, results, artifact links, remaining `[REQUIRES VERIFICATION]` items), tick the dependency checkboxes in issues that depend on it, and open a pull request whose body contains `Closes #<N>` (or `Closes: #<N>`). Do not close the issue manually before merge when the pull request is the closing change; the closing keyword closes it on merge. Use `Refs #<N>` instead when a pull request is only a follow-up to an already-closed issue.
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
