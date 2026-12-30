-- Deployment registration of an XTDB cluster row.
--
-- Run as xfeat_owner after migrations. The deployment script supplies the
-- profile's actual log_backend ('kafka' for team, 'local' for single-node)
-- and pgwire_dsn_secret_name; never rely on a default cluster.
--
-- Required psql variables:
--   cluster_id              e.g. team-primary
--   isolation_mode          shared_cluster | dedicated_cluster
--   log_backend             kafka | local
--   pgwire_dsn_secret_name  reference to the XTDB connection secret/config
--   max_databases           integer (e.g. 100) or empty string for NULL
--
-- Example:
--   psql -v cluster_id=team-primary -v isolation_mode=shared_cluster \
--        -v log_backend=kafka -v pgwire_dsn_secret_name=xtdb-team-primary-dsn \
--        -v max_databases=100 -f seed-xtdb-cluster.sql

\set ON_ERROR_STOP on

\if :{?cluster_id}
\else
\echo 'seed-xtdb-cluster.sql requires -v cluster_id=...'
\quit 3
\endif
\if :{?isolation_mode}
\else
\echo 'seed-xtdb-cluster.sql requires -v isolation_mode=...'
\quit 3
\endif
\if :{?log_backend}
\else
\echo 'seed-xtdb-cluster.sql requires -v log_backend=...'
\quit 3
\endif
\if :{?pgwire_dsn_secret_name}
\else
\echo 'seed-xtdb-cluster.sql requires -v pgwire_dsn_secret_name=...'
\quit 3
\endif
\if :{?max_databases}
\else
\echo 'seed-xtdb-cluster.sql requires -v max_databases=...'
\quit 3
\endif

INSERT INTO xtdb_clusters (
    id,
    isolation_mode,
    log_backend,
    pgwire_dsn_secret_name,
    max_databases,
    is_active
)
VALUES (
    :'cluster_id',
    :'isolation_mode',
    :'log_backend',
    :'pgwire_dsn_secret_name',
    NULLIF(:'max_databases', '')::INT,
    true
)
ON CONFLICT (id) DO UPDATE
SET
    isolation_mode = EXCLUDED.isolation_mode,
    log_backend = EXCLUDED.log_backend,
    pgwire_dsn_secret_name = EXCLUDED.pgwire_dsn_secret_name,
    max_databases = EXCLUDED.max_databases,
    is_active = EXCLUDED.is_active;
