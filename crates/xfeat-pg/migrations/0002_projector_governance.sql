-- XF-18: projector health state, idempotent dead-letter quarantine and
-- leader-epoch fencing privileges.

ALTER TABLE organizations ADD COLUMN projection_status TEXT NOT NULL DEFAULT 'healthy' CHECK (
    projection_status IN ('healthy', 'degraded')
);
-- A poisoned Projector event transitions the organization to `degraded`;
-- a successful Reconciler replay/audited repair returns it to `healthy`.
-- `provisioning_status` keeps its provisioning/purge lifecycle semantics.

GRANT SELECT (projection_status) ON organizations TO xfeat_projector;
GRANT UPDATE (projection_status) ON organizations TO xfeat_projector;

-- One quarantine row per source transaction and event keeps DLQ writes
-- idempotent across retries and repeated projector passes.
CREATE UNIQUE INDEX unique_projector_dead_letter_event ON projector_dead_letter (
    organization_id,
    source_tx_id,
    event_id
);

-- `xfeat_app` keeps SELECT-only access to leader_leases. PostgreSQL requires
-- UPDATE privilege on at least one column for `SELECT ... FOR SHARE`; allowing
-- only the non-authoritative `updated_at` column enables the epoch-fencing
-- read lock without granting control over holder_id, epoch or lease expiry.
GRANT UPDATE (updated_at) ON leader_leases TO xfeat_app;
