# ADR-0004: Versioned, partitioned memory search projection

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Agent memory (`memory_entries`) is owned by XTDB and must remain searchable across its history with temporal filters and high recall, while PostgreSQL 19 + `pgvector` 1.0 serves hybrid FTS + ANN search. The operational DB decision requires per-organization partitioning of the memory projection and strict tenant isolation under `FORCE RLS`. Qdrant was considered as an alternative vector store but rejected in v1.0 as an extra stateful cluster with duplicated ACL and temporal filters; it remains a revision option behind the `MemoryIndex` trait if an organization exceeds 5-10 million vectors or p95 search exceeds 150 ms.

## Decision

`projection_memory_entries` stores all versions (`PRIMARY KEY (organization_id, id, system_from, valid_from)`, `system_to`) and is partitioned by `organization_id` (LIST up to 200 organizations without a default partition via a `SECURITY DEFINER` function, a separate HNSW index per organization with short names `idx_pme_<hex32>_*` ≤ 49 B and `extensions.vector`), guaranteeing completeness of historical search and high recall@30.

## Consequences

- Historical search remains complete because old versions are never overwritten; `Projector` closes prior open rows and inserts all current valid-time intervals from the transaction snapshot.
- Organizations are limited to 200 LIST partitions with no default partition; partition provisioning is performed through a `SECURITY DEFINER` function.
- Each organization gets its own HNSW index with generated names bounded to 49 bytes, requiring `extensions.vector` and careful index lifecycle management.
- Embedding computation is asynchronous (`Embedder`): a newly created memory entry is immediately visible via FTS and direct GET, but appears in HNSW only after the batch completes.

## References

- Spec §0 "Key architectural decisions" summary table (Operational DB, queue and search)
- Spec §3.3 (data ownership matrix: memory), §4.1 (storage decisions and revision conditions), §4.2 (`Projector` two-step versioned update for `memory_entries`), §7 (agent memory and Context Manifest)
- Spec §13 (alternatives: Qdrant)
- Related ADRs: ADR-0001
