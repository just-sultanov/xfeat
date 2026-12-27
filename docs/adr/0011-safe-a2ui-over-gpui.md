# ADR-0011: Safe A2UI on top of GPUI

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

A2UI (`0.9.1` production, protocol `1.0` Release Candidate) lets the server render approval cards and lets agents stream informational surfaces. Because agent output is untrusted and can be influenced by prompt injection, an agent must never be able to forge an approval card, invoke privileged functions or mimic server-trusted UI. Trust must be anchored on the server, not on client-supplied fields. A2UI parsing, validation, Markdown/URL sanitization and DTOs must be reusable outside GPUI (including under Plan B1).

## Decision

A registry of `trusted_surfaces` (binding `surface_id ↔ approval_id/context_sha256` on the server; the client `trust_level` is not trusted), separation of `server_trusted` approval cards and `agent_untrusted` agent surfaces, idempotency of `approvals` decisions in a single XTDB transaction (`idempotency_records` with `organization_member_id`, no dual write with PG; `a2ui_action_dedup` in PG is only a response cache for non-domain actions) and a UI-agnostic crate `xfeat-ui-a2ui` (without GPUI dependencies).

## Consequences

- `server_trusted` surfaces (all `ApprovalCard` variants and permission-changing forms) are generated exclusively by `xfeat-server` from typed `approvals` records; `agent_untrusted` surfaces are restricted to an informational catalog and cannot call A2UI functions or render near trusted cards.
- On `a2ui_action`, the server validates `trusted_surfaces` in PostgreSQL (existence, expiry, `approval_id`, `run_id`, `context_sha256`), checks RBAC on `target_project_id` and self-approval rules with `FOR SHARE` locks, then performs `ASSERT NOT EXISTS` in `idempotency_records`, the approval status/expiry/context assertions, and the decision write plus `domain_events`/`audit_events` in one XTDB transaction.
- Markdown and URL sanitization use a strict allowlist: only `https://` is permitted; external links require confirmation after punycode decoding; external images are not loaded automatically.
- `xfeat-ui-a2ui` stays free of GPUI dependencies so it can be reused in Plan B1; protocol `1.0` stays behind an adapter in the crate until GA.
- All surfaces and `a2ui_action` records are written to `domain_events` and `audit_events` in XTDB.

## References

- Spec §0 "Key architectural decisions" summary table (Client UI and LLM responses)
- Spec §3.3.1 (trusted cards `trusted_surfaces` ↔ `approvals`), §6.5 (terminal contour and safe interactive UI A2UI), §8.1 (idempotency without dual write)
- Spec §10.1 (`xfeat-ui-a2ui`), §11.2 (Plan B1)
- Related ADRs: ADR-0005, ADR-0010
