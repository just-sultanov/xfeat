---
name: xfeat-review
description: Use when reviewing XFeat specification edits, architecture changes, ADRs, tasks, schemas, or future implementation against the repository review contracts in docs/reference/review-r7.md and review-controls.md. Use it for every XFeat diff, PR, or compliance review; it checks precedence, review-control coverage, traceability, open questions, version pins, spike evidence, and security/privacy invariants.
---

# XFeat review checklist

The normative sources are `docs/reference/review-r7.md` and `docs/reference/review-controls.md`; this checklist is a quick index and they override it on conflict.

Run this checklist on the diff and its related docs; report concrete files/lines and avoid claiming implementation exists without evidence.

1. **Precedence and scope**
   - Confirm `docs/reference/review-r7.md` and `docs/reference/review-controls.md` requirements still hold; they override earlier text on conflict.
   - Check whether `docs/reference/open-questions.md` decisions are affected; do not silently resolve an open question without updating docs and issues.
   - Check whether version pins, DDL, RBAC, API contracts, or retention rules changed; if so, verify synchronized updates to docs, ADR (if decision changed), issues/acceptance criteria, roadmap, and traceability.

2. **Review-control mapping**
   - For each affected area, identify owning `R7-*` control(s): `R7-SEC-01`, `R7-DOM-01`, `R7-XTDB-01`, `R7-XTDB-02`, `R7-GDPR-01`, `R7-GDPR-02`, `R7-DR-01`, `R7-API-01`, `R7-PRIV-01`, `R7-PRIV-02`, `R7-A2UI-01`, `R7-CLAUDE-01`, `R7-BRAND-01`, `R7-LEASE-01`, `R7-RUNTIME-01`.
   - Verify closure evidence is testable (test, ADR, documented go/no-go, or spike artifact with commit/config/logs and reproducible `mise` command), not just prose.

3. **Invariants to verify explicitly**
   - At-least-once compute + single active fencing epoch + stale side-effect rejection; never "exactly-once".
   - Signed tenant context in RLS and tenant-bound `SECURITY DEFINER` functions; no trust in bare custom GUCs; threat review for new `SECURITY DEFINER`.
   - Distinct lease constants: leader 15 s, run 25 s, claim expiry 15 s; PG time; epoch/lease checks on every write path.
   - Projector `observed`/`applied`/`blocked` watermarks; barriers read `last_applied_tx_id`; poison events block advancement.
   - Machine-checkable contracts only (OpenAPI 3.1 operations, Protobuf, CBOR WebSocket schemas, MCP schemas); Markdown route catalog is incomplete alone.
   - Erasure/purge terminal gate requires completed state, WORM receipts, S3/XTDB destruction, confirmed async DETACH, and worker cache inventory/DEK destruction. `completed` is XFeat-controlled scope only; external copies are separate.
   - Pseudonymous audit data is still potentially personal data; no "0 PII" claims.
   - Secrets stay out of sandboxes/PTYs/prompts/artifacts/logs/OTel; host-side proxies and signing-only SSH boundary preserved.
   - A2UI production pin `0.9.1`; `1.0` RC isolated behind adapter. Claude subscription login uses official unmodified binary without token interception.

4. **Naming and data model**
   - Check full canonical names (`organization_id`, `projection_*`, `repository_id`, `change_sets`, `owner_team_id`, `secret_id`) and absence of forbidden abbreviations (short forms of `organization`, `repository`, `project` and `change_set`; rules live in `_typos.toml` and the canonical task `mise run typos:lint`). `typos` tokenizes words, so `projection_*` is unaffected by tokenization, not by an exclusion; machine-enforced rules include the `c`+`x` shorthand -> `ctx`, British-to-American spelling corrections (including British spellings of the canonical `-ization` nouns and `catalog`/`license`/`fulfillment`/`analog`/`artifact`; see `_typos.toml` for the exact list), and identity entries `rto`/`rpo`/`edn`. The glossary's standard technical-abbreviation allowlist is review-only and is not encoded in `_typos.toml` except those identity entries.
   - Review-only rules `typos` cannot enforce: no `_md`/`_json` field suffixes; use `reference`/`references` instead of `ref`/`refs` in identifiers (Git wire `refs/...`, `refname`, `refspec` and `oid` exempt); tokens spanning `/` (path-like strings such as `repo/src` or `org/user`) are skipped by `typos` and remain review rules.
   - Role values are domain-prefixed (`organization_*`, `project_*`, `team_lead`/`team_member`) and never bare `owner`/`admin`/`member`/`auditor`/`viewer`/`lead` in contracts or docs; local short Rust names are allowed only for `ctx`, `dir`, `env` and `arg` (`args`) — other local names are full words and public APIs and DB/JSON/Protobuf fields use full names (`context`, `directory`, `environment`, `argument`). The `c`+`x` shorthand is machine-enforced to `ctx`, not part of the review-only allowlist.
   - Check `UserId` vs `OrganizationMemberId` boundaries, UUIDv7, `agent_runtime_kind`, and `runs.status ↔ run_queue.status` mapping.

5. **Verification / honesty**
   - Confirm docs distinguish verified facts, spike-required vendor behavior, and unimplemented plans. No `[REQUIRES VERIFICATION]` item may be described as proven.
   - If relevant tests or `mise` tasks exist, run the narrowest relevant checks and report exact commands/results; if they do not exist, state that verification was manual.

6. **Delivery metadata**
   - Check issue titles follow `[XF-<N>] <sentence-case noun-phrase summary>` with the issue's own number, no trailing period/emoji or extra type prefix, and canonical glossary names; rules live in `docs/process/issue-workflow.md` (`## Issue, commit and pull request naming`).
   - Check PR titles use a Conventional Commit header describing the merged result, without a `[XF-<N>]` prefix or manual `(#<N>)`/`(XF-<N>)` suffix.
   - Check PR bodies contain Summary, Evidence, and Merge Danger in order (Controls optional) with linkage `Closes #<N>`, `Refs #<N>`, or `No linked issue.`; closing PRs must not use `Closes: #<N>` or close the issue manually before merge.
   - Check commit headers conform to the allowed types, scopes, lowercase imperative summary, and header prefix/suffix rules. Domain terms in issue/PR metadata and commit messages follow `docs/glossary.md` §5.1 and `_typos.toml` as a review-only rule because `typos` does not scan GitHub metadata or commit messages.
