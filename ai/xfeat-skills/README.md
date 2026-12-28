# XFeat project-local APM skills

This folder is a local APM package referenced from the root `apm.yml`. It holds project-specific localization that complements the pinned upstream skills:

- `xfeat-repo-workflow` — task start/finish protocol (where to look, what to mark, spike evidence), post-Block 0 Ready for Implementation state, authoritative sources, revision-7 invariants, full-name rules, ADR/issue/traceability sync, and APM workflow.
- `xfeat-rev7-review` — review checklist for revision-7 controls, naming, traceability, and security/privacy boundaries.

Edit skills here, then run `mise run apm:install` from the repository root. Do not edit deployed copies under `.agents/skills/`.
