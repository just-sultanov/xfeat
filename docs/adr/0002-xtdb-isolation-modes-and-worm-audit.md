# ADR-0002: Two XTDB isolation modes per organization plus WORM audit

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

XTDB 2.2 authorization is limited to the superuser and role membership: there are no object privileges and no `REVOKE ATTACH DATABASE`. A single shared cluster therefore cannot enforce per-tenant object-level isolation by itself, while strict compliance may require physical isolation. Organizations can form a hierarchy (`parent_organization_id`), and child organizations may use either mode. Application-level `audit_events` are not protected from `UPDATE`/`DELETE` in XTDB 2.2.1, so legal immutability needs a separate append-only WORM contour. `DETACH DATABASE` in XTDB 2.2 is asynchronous and requires confirmed teardown.

## Decision

Since in XTDB 2.2 authorization is limited to the superuser and role membership (no object privileges and no `REVOKE ATTACH DATABASE`), the platform supports two modes via `xtdb_clusters` and `organizations.xtdb_isolation_mode`: (1) `shared_cluster` (`database-per-organization` as application-level isolation with an `XtdbClient` validator and an optional external pgwire router with a database allowlist) and (2) `dedicated_cluster` (a physically dedicated XTDB cluster). Immutability of `audit_events` is guaranteed by a hash chain and periodic export to WORM/Object Lock S3.

## Consequences

- `shared_cluster` without the pgwire router provides only application-level isolation: a bug or SQL injection that bypasses the static `XtdbClient` validator is a residual risk. Stronger deployments can enable the optional external pgwire router/proxy with per-organization credentials and a database allowlist.
- Real physical isolation is available only through `dedicated_cluster` (`cluster-per-organization`).
- Loss of one database log in a shared cluster requires `XTDB_SKIP_DBS` handling; direct pgwire access by tenants is forbidden.
- `audit_events` in XTDB is an operational append-only journal; legal immutability and integrity are provided by the background `WormAuditExporter` (hash chain `prev_hash → event_hash`, Ed25519-signed segments) writing to `xfeat-audit-worm` with Object Lock. If SeaweedFS 4.59 lacked Compliance Object Lock, a dedicated S3 WORM contour would be used (Plan B4); Compliance Object Lock on SeaweedFS 4.59 is confirmed (`XF-9`), so this condition is not triggered and Plan B4 is not activated (`XF-14`).
- Organization purge must observe asynchronous DETACH and confirmed resource teardown; `storage_detached_at` is not set on SQL return.

## References

- Spec §0 "Key architectural decisions" summary table (Domain and history (SSoT))
- Spec §4.2 (organization provisioning and purge saga), §8.2 (organization isolation boundary matrix), §8.4 (audit immutability)
- Spec §12 (risks: XTDB 2.2.1 object privileges and single-database log failure), §13 (storage alternatives)
- Spec §15.1 items 5-7 (organization purge barrier, XTDB object storage in deletion, asynchronous DETACH)
- Related ADRs: ADR-0001, ADR-0007, ADR-0008
- Local upstream-delta register: [XTDB 2.2.1 upstream documentation delta register](../reference/xtdb-upstream-deltas.md) (rows D3, D5)
