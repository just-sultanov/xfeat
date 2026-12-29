# ADR-0020: Token-based naming lint via typos

- Status: Accepted
- Date: 2026-12-29
- Deciders: XFeat architecture (naming cleanup)

## Context

ADR-0017 requires full domain names without abbreviations, but the initial CI check in `mise-tasks/lint/naming` was a hand-maintained regex blocklist checked with `\b`. That check missed prefixed or suffixed identifiers (`org_a_id`, `changeset_id`, `OrgProjectionReport`, `repo_root`), was case-sensitive, duplicated rules across the linter, glossary and skills, and did not cover Russian clipped forms or non-code contexts consistently. The project was still pre-release, so existing names could be normalized in one sweep without compatibility aliases.

The repository already pins `typos` for spelling and runs it through `mise run typos:lint`, pre-commit and hk. `typos` splits identifiers into words on case and separator boundaries, compares words case-insensitively, and supports word-to-word corrections.

## Decision

Use `_typos.toml` as the single machine-readable source of naming rules for domain abbreviations. Its `[default.extend-words]` table maps short tokens for `organization`, `repository`, `project` and `change_set` to canonical full names. The existing `mise run lint:naming` task runs `typos --force-exclude .` with the same `_typos.toml` rules as `mise run typos:lint`; `typos` checks both spelling and naming. Contract naming rules that `typos` cannot safely tokenize (no `_md`/`_json` suffixes, `ref`/`refs` -> `reference`/`references`, local-only shorthand `ctx`/`dir`/`env`/`arg`) are documented in `docs/glossary.md` §5.1 as review rules. Exclusions in `_typos.toml` cover URLs/domains, lock and generated files, historical ADR/spike records, `docs/glossary.md` and the config itself. An immediate-feedback hook uses the `hk` `check` hook with `typos` GCC diagnostics, so `hk check` and `hk lsp` report violations on save without waiting for pre-commit.

The naming sweep renames existing Rust, SQL, schema, API, test, documentation and mise-task occurrences to the canonical names (`change_set_*`, `organization_*`, `repository_*`, `organization_report`, `OrganizationProjectionReport`, `xtdb-organization-*`, `XFEAT_ALLOW_SELF_SERVE_ORGANIZATION_CREATION`).

## Consequences

- Identifiers in any case form and word position are checked consistently: `changeset_id`, `OrgProjectionReport`, `org_a_id`, `ORG` and `repo_root` are reported, while `organization`, `projection`, `projector`, `report` and `change_set` pass.
- Naming rules live only in `_typos.toml`; glossary and skill text refer to that config instead of duplicating regexes.
- `typos --write-changes` provides a safe first-pass codemod for word replacements, followed by manual review for paths and external names.
- Supporting hooks (`pre-commit`, `pre-push`) remain in `hk.pkl`; `hk check` and `hk lsp` provide immediate diagnostics.
- Historical ADR and spike files are excluded from the naming check because they record decisions and verification output under the old names.

## References

- Spec §5.1 (uniform naming style: full words without abbreviations), §5.1.5 (CI naming lint), §5.1.6 (Russian-language documentation), §10.1 (`docs/glossary.md`)
- Related ADRs: ADR-0016, ADR-0017
