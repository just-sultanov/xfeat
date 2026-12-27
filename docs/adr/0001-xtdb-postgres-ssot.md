# ADR-0001: XTDB and PostgreSQL as the two system-of-truth stores

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

The domain and its history need native bitemporality (`valid_time` + `system_time`) and GDPR `ERASE`, while IAM, node registry, secrets, queues/leases and derived search projections need strict row-level security, transactional claiming and ANN/FTS search that XTDB 2.2.1 does not provide. The system-of-truth model is therefore split across stores by data class. Implicit dual writes between them are forbidden.

Alternatives considered:

- XTDB 2.x only, without PostgreSQL: rejected because there is no native RLS, `SKIP LOCKED` or HNSW ANN, and secrets cannot be stored in an immutable log. Revisit if native RLS/ANN appears in XTDB and secrets are fully moved to OpenBao.
- PostgreSQL 19 only (bitemporal schema without XTDB): rejected because `FOR PORTION OF VALID_TIME` / `AS OF` would have to be implemented manually over `tstzrange` and exclusion constraints, and there is no built-in Arrow/S3 history archive. Revisit if the `XF-3/XF-4` semantics spike fails (Plan B2b) or the `XF-2` transport fails (Plan B2a).

## Decision

XTDB 2.2.1 is the single SSoT of the bitemporal domain; PostgreSQL 19 is the single SSoT of IAM, nodes, secrets, queues/leases and derived projections (`XTDB → PG` by whole transactions `xt.txs`: step 1 without the `committed` filter for a continuous prefix, step 2 - only `committed = true` `domain_events`, no dual write).

## Consequences

- The platform must operate and keep consistent two DBMSs, including the `XTDB → PG` projection pipeline (Projector and Reconciler).
- Failover leadership coordination is required so that only one Control Plane replica drives projection and background loops.
- Every domain mutation is written in one atomic XTDB transaction (entity + `domain_events` + `audit_events` + `idempotency_records` when an `Idempotency-Key` is present); PostgreSQL projections are updated asynchronously by the Projector.
- Read-your-own-writes relies on `sync_watermarks.last_applied_tx_id` (`X-Min-Tx-Id`), not on the observed watermark.

## References

- Spec §0 "Key architectural decisions" summary table (Domain and history (SSoT); Operational DB, queue and search)
- Spec §3.3 (data ownership matrix), §3.3.1 (ownership and transition protocols), §4.2 (bitemporal semantics and `XTDB → PG` synchronization)
- Spec §13 (alternatives and revision conditions: storage)
- Related ADRs: ADR-0002, ADR-0003, ADR-0004
