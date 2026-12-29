# ADR-0020: Token-based naming lint via typos

- Status: Accepted
- Date: 2026-12-29
- Deciders: XFeat architecture (naming cleanup)

## Context

ADR-0017 requires full domain names without abbreviations, but the initial CI check in `mise-tasks/lint/naming` (later removed in favor of the canonical `mise run typos:lint` task) was a hand-maintained regex blocklist checked with `\b`. That check missed prefixed or suffixed identifiers (`org_a_id`, `changeset_id`, `OrgProjectionReport`, `repo_root`), was case-sensitive, duplicated rules across the linter, glossary and skills, and did not cover Russian clipped forms or non-code contexts consistently. The project was still pre-release, so existing names could be normalized in one sweep without compatibility aliases.

The repository already pins `typos` for spelling and runs it through `mise run typos:lint`, pre-commit and hk. `typos` splits identifiers into words on case and separator boundaries, compares words case-insensitively, and supports word-to-word corrections.

## Decision

Use `_typos.toml` as the single machine-readable source of naming rules for domain abbreviations. Its `[default.extend-words]` table maps short tokens for `organization`, `repository`, `project` and `change_set` to canonical full names, maps `cx` to `ctx`, maps `organisation`/`organisations`/`sanitisation` and British spellings (`authorisation`, `pseudonymisation`, `anonymisation`, `minimisation`, `catalogue`, `licence`, `licences`, `fulfilment`, `analogue`/`analogues`, `artefact`/`artefacts`) to their canonical American forms, and records identity entries for `rto`, `rpo` and `edn`. The canonical task `mise run typos:lint` runs `typos --force-exclude .`; `typos` checks both spelling and naming there, in pre-commit and in `hk check`. `[default].extend-ignore-re` ignores URLs, SCP-style Git addresses and `.org` hostnames, while `[files].extend-exclude` excludes lock and generated files, historical ADR/spike records, `docs/glossary.md` and the config itself; because every typos invocation passes `--force-exclude`, `[files].extend-exclude` is authoritative and hk exclude lists are only file-selection prefilters.

Contract naming rules and punctuation/local-shorthand conventions that `typos` cannot safely tokenize are review rules documented in `docs/glossary.md` §5.1: no `_md`/`_json` suffixes, `ref`/`refs` -> `reference`/`references`, tokens joined by `/` (path-like strings such as `repo/src` or `org/user`, which `typos` skips), and the local Rust shorthand allowlist (`ctx`, `dir`, `env` and `arg`/`args` only; other local names and all public APIs and DB/JSON/Protobuf fields use full names such as `context`, `directory`, `environment`, `argument`). `cx` -> `ctx` is machine-enforced. The glossary's broader standard technical-abbreviation allowlist is review-only and is not encoded in `_typos.toml` except the identity entries `rto`, `rpo` and `edn`. An immediate-feedback hook uses the `hk` `check` hook with `typos` GCC diagnostics, so `hk check` and `hk lsp` report violations on save without waiting for pre-commit.

The naming sweep renames existing Rust, SQL, schema, API, test, documentation and mise-task occurrences to the canonical names (`change_set_*`, `organization_*`, `repository_*`, `organization_report`, `OrganizationProjectionReport`, `xtdb-organization-*`, `XFEAT_ALLOW_SELF_SERVE_ORGANIZATION_CREATION`).

## Consequences

- Identifiers in any case form and word position are checked consistently: `changeset_id`, `OrgProjectionReport`, `org_a_id`, `ORG` and `repo_root` are reported, while `organization`, `projection`, `projector`, `report` and `change_set` pass.
- Machine-enforced naming and spelling rules live only in `_typos.toml`; review-only rules that `typos` cannot express safely are documented in `docs/glossary.md` §5.1, while glossary and skill text refer to `_typos.toml` instead of duplicating regexes.
- Tokens joined by `/` (for example `repo/src` or `org/user`) are treated as path-like strings and skipped by `typos`; they remain a documented review rule.
- `typos --write-changes` provides a safe first-pass codemod for word replacements, followed by manual review for paths and external names.
- Supporting hooks (`pre-commit`, `pre-push`) remain in `hk.pkl`; `hk check` and `hk lsp` provide immediate diagnostics.
- Historical ADR and spike files are excluded from the naming check because they record decisions and verification output under the old names.

## References

- Spec §5.1 (uniform naming style: full words without abbreviations), §5.1.5 (CI naming lint), §5.1.6 (Russian-language documentation), §10.1 (`docs/glossary.md`)
- Related ADRs: ADR-0016, ADR-0017
