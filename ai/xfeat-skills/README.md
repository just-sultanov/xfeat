# XFeat project-local APM skills

This folder is a local APM package referenced from the root `apm.yml`. It holds local skills and XFeat-specific guidance that complement the pinned upstream skills:

- `xfeat-repository-workflow` — task start/finish protocol (where to look, what to mark, spike evidence), post-Block 0 Ready for Implementation state, authoritative sources, revision-7 invariants, full-name rules, ADR/issue/traceability sync, and APM workflow.
- `xfeat-review` — review checklist for repository review contracts, naming, traceability, and security/privacy boundaries.
- `xtdb` — general XTDB 2.x skill (SQL/XTQL, bitemporal modeling, transactions, drivers, operations, backup/restore, compaction/erasure) with general references (`sql-and-stdlib`, `xtql-and-transactions`, `operations`, `drivers`) and XFeat-specific references:
  - `references/xfeat-pinned-2.2.1.md` — pinned 2.2.1 image/digest, source precedence, verified spike facts, condensed discrepancy register pointing to `docs/reference/xtdb-upstream-deltas.md` (provenance: issue #103), why ADBC/Flight SQL is not used, `[REQUIRES VERIFICATION]` items, and 2.2.2+ traps.
  - `references/xfeat-guardrails.md` — hard do/don't rules for XFeat XTDB code, schema, configuration, and docs.
  - `references/xfeat-operations.md` — deployment topology, development config, namespaces, provisioning/purge/DR runbooks, health caveats, and production gaps.

Edit skills here, then run `mise run apm:install` from the repository root. Do not edit deployed copies under `.agents/skills/`.
