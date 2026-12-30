# XTDB SQL and standard library

A concise SQL reference for XTDB 2.x. Exact availability depends on the deployed version: items marked `v2.2+`, `v2.2.1`, or `v2.2.2+` are gates, and the upstream main documentation snapshot at commit [`115c2c2d76b6bda3200ae979e1be377e5be6c432`](https://github.com/xtdb/xtdb/tree/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs) already contains v2.2.2 material (it contains no v2.3.0 material). Verify version-gated syntax on the deployed image before relying on it. For XFeat, see `references/xfeat-pinned-2.2.1.md` and `docs/reference/xtdb-upstream-deltas.md`.

## Contents

- [Schema and DDL](#schema-and-ddl)
- [DML](#dml)
- [Temporal clauses in queries and DML](#temporal-clauses-in-queries-and-dml)
- [Transactions and basis tokens](#transactions-and-basis-tokens)
- [Queries, CTEs, joins, and XTQL in SQL](#queries-ctes-joins-and-xtql-in-sql)
- [Types and casts](#types-and-casts)
- [Selected standard library](#selected-standard-library)
- [Gotchas](#gotchas)
- [Upstream links](#upstream-links)

## Schema and DDL

- Tables are created implicitly by `INSERT`; column types are inferred and widen monotonically as a union of all written values.
- `CREATE [OR ALTER] TABLE <table> [(col, ...)]` (v2.2+): declares a table and column names without types. It does not fail if the table exists and adds declared columns to an existing table. `_id` is required in practice for every row.
- Table names may be `table` or `schema.table`; the default schema is `public`. Table and column names may be double-quoted or backtick-quoted. The `_` prefix is reserved for built-in columns and system tables.
- Column types shown by `information_schema.columns` include PostgreSQL-compatible `data_type` and XTDB `xt_type` (for example `:i64`, `[:? :utf8]`, `#{:i64 :utf8}`, `[:struct {...}]`, `[:list :i64]`). A union has no PostgreSQL equivalent and often falls back to `data_type = json`.
- There are no foreign keys, no uniqueness constraint beyond `_id`, no views, and no secondary indexes to declare; referential and uniqueness invariants are enforced in transactions with `ASSERT`.

## DML

### `INSERT`

```sql
INSERT INTO <table> [(col, ...)] VALUES (val, ...), ...;
INSERT INTO <table> [(col, ...)] RECORDS {_id: ..., ...}, ...;
INSERT INTO <table> [(col, ...)] <select query>;
```

- Every inserted document must include `_id`. `_id` types: `UUID`, `VARCHAR`, `SMALLINT`/`INTEGER`/`BIGINT`, Clojure keyword, and `URI` (v2.2.2+). Other types fail with `Invalid ID type`. `'42'` and `42` are different IDs; integers match across widths.
- Default valid time is `now` to end-of-time; set it explicitly with `_valid_from` and/or `_valid_to` columns.
- Inserting an existing `_id` behaves as an upsert for the given valid-time range, overwriting the existing document there; history remains in system time.

### `UPDATE`

```sql
UPDATE <table>
  [FOR [PORTION OF] VALID_TIME FROM <ts> [TO <ts>] | FOR ALL VALID_TIME | FOR VALID_TIME ALL]
  SET col = expr, ...
  [WHERE <predicate>];
```

- Without a valid-time clause, the update applies from now to end-of-time (XTDB deviation from SQL:2011, which applies to all valid time).
- `_id` cannot be updated; delete or erase and re-insert instead.
- Valid-time columns (`_valid_from`, `_valid_to`) cannot be assigned in `SET`; use a temporal clause or insert columns.

### `PATCH`

```sql
PATCH INTO <table>
  [FOR [PORTION OF] VALID_TIME FROM <ts> [TO <ts>]]
  RECORDS {_id: ..., ...}, ...;
```

- Upserts by patching existing documents and inserting missing ones.
- Merge granularity is per key: a present key overrides; an absent key or a key with `NULL` preserves the stored value. A patch cannot clear a field with `NULL`.
- Without a range, the patch applies from now to end-of-time. `_id` is required in each patch record to identify the target and cannot be changed; `_valid_from` and `_valid_to` cannot appear in patch records.

### `DELETE`

```sql
DELETE FROM <table>
  [FOR [PORTION OF] VALID_TIME FROM <ts> [TO <ts>] | FOR ALL VALID_TIME | FOR VALID_TIME ALL]
  [WHERE <predicate>];
```

- Without a clause, deletion closes valid time from now to end-of-time.
- `DELETE` is a soft delete on the valid-time axis: prior versions remain in history and as-of queries. Use `ERASE` to remove history.

### `ERASE`

```sql
ERASE FROM <table> [WHERE <predicate>];
```

- Removes matching documents for all valid time and all system time, including prior as-of snapshots, for erasure and privacy use cases.
- Logical absence is immediate after commit. Superseded object-store files can still contain bytes until garbage collection (`garbageCollector.blocksToKeep`/`garbageLifetime`); on 2.2.1 there is no per-erasure compaction-complete API.

### `ASSERT`

```sql
ASSERT <predicate> [, '<message>'];
```

- Inside a write transaction, rolls the transaction back when the predicate is false. Use for idempotency keys (`ASSERT NOT EXISTS (...)`), optimistic CAS (`ASSERT EXISTS (...)`), uniqueness, and fencing.
- Default failure message is `Assert failed`; a supplied message replaces it. Failed transactions appear in `xt.txs` with `committed = false` and `error` populated. XFeat observed on 2.2.1 pgwire SQLSTATE `EP0004` with detail JSON containing `"code":"xtdb/assert-failed"` and the assertion message.

### `COPY`

```sql
COPY <table> FROM STDIN
  WITH ([FORMAT [=] 'transit-json' | 'transit-msgpack']);
```

- `WITH` is mandatory; the `FORMAT` option inside it is optional. All records in one `COPY` are inserted atomically in one transaction. Only `transit-json` and `transit-msgpack` formats are accepted.
- Batch roughly 1,000–10,000 documents at a time for Kafka-backed logs. `psql` supports `\copy`; the JVM `PGConnection.getCopyAPI()`/`CopyManager` path works, and Clojure `:put-docs` uses `COPY`.

## Temporal clauses in queries and DML

- Query grammar: `FOR <VALID_TIME|SYSTEM_TIME> <AS OF ts | [ONLY] FROM ts TO ts | BETWEEN ts AND ts | ALL>`, or `FOR ALL <VALID_TIME|SYSTEM_TIME>`.
- `ONLY` is valid only for `VALID_TIME` (v2.2+): `FOR VALID_TIME ONLY FROM a TO b` returns rows whose valid period overlaps the window and clamps the projected `_valid_from`/`_valid_to` bounds to the window. Plain `FROM ... TO ...` returns stored bounds. `FOR SYSTEM_TIME ONLY` is invalid.
- Defaults: system time is the latest processed transaction known to the queried node; valid time is now (the node clock, or `CLOCK_TIME` when overridden).
- Precedence: explicit `FROM` clause over query `SETTING` over transaction `BEGIN` options over defaults.
- DML temporal forms include `FOR PORTION OF VALID_TIME FROM a TO b` on `UPDATE` and `DELETE`, and insert columns `_valid_from`/`_valid_to` for backfills and corrections. `TO NULL` on `DELETE ... FOR PORTION OF VALID_TIME` removes valid time from that point onward (from-time to open end).
- Per-query `SETTING` options are comma-separated and prefix the query: `SETTING DEFAULT VALID_TIME AS OF <ts>`, `SETTING DEFAULT SYSTEM_TIME AS OF <ts>`, and their `FROM ... TO ...`, `BETWEEN ... AND ...`, or `ALL` forms. The quickstart also shows `TO AS OF`; prefer `AS OF` and verify on the target version. `SETTING SNAPSHOT_TOKEN = '...'` and `SETTING CLOCK_TIME = <ts>` pin the basis.
- Period predicates and functions operate on closed-open `PERIOD(from, to)` values: `OVERLAPS`, `CONTAINS`, `PRECEDES`, `SUCCEEDS`, `LAGS`, `LEADS`, `EQUALS`, with `STRICTLY`/`IMMEDIATELY` variants, plus `LOWER`, `UPPER`, `LOWER_INF`, `UPPER_INF`, and intersection `p1 * p2`. `VALID_TIME CONTAINS TIMESTAMP '...'` tests interval membership.
- Avoid relying on system-time columns without querying them explicitly: `_system_from`, `_system_to`, `_valid_from`, `_valid_to` are hidden unless projected. Aliases go after the temporal clause: `FROM t FOR VALID_TIME AS OF ... AS alias`.

## Transactions and basis tokens

### `BEGIN`, `COMMIT`, `ROLLBACK`

- `BEGIN`/`START TRANSACTION` optionally takes `READ ONLY` or `READ WRITE` and `WITH (...)` options. If the mode is omitted, it is inferred from the first statement.
- Read-only options: `SNAPSHOT_TOKEN`, `CLOCK_TIME`, `AWAIT_TOKEN`, `TIMEZONE`.
- Read-write options: `SYSTEM_TIME`, `ASYNC`, `METADATA` (v2.1+), `TIMEZONE`.
- A transaction may not mix query statements and DML statements. `READ WRITE` is a misnomer for this non-interactive model: a `SELECT` inside it errors. Use `ASSERT` for invariants and separate read-only transactions for reads.
- `COMMIT [SYNC|ASYNC]` (v2.2+): `SYNC` waits for indexing and is the default; `ASYNC` returns after the transaction is submitted to the log and can be set per transaction or overridden per commit.
- `ROLLBACK` or `COMMIT` of a read-only transaction has no effect; readers do not block writers or each other.
- `BEGIN`/`COMMIT`/`ROLLBACK` are accepted only over the PostgreSQL wire protocol. ADBC/Flight SQL reject them and use their own transaction API or `SET TRANSACTION`.

### `SET TRANSACTION` (v2.2+)

- Read-only modes: `READ ONLY`, `SNAPSHOT_TOKEN = val|DEFAULT`, `CLOCK_TIME = val|DEFAULT`, `AWAIT_TOKEN = val|DEFAULT`, `TIMEZONE = val|DEFAULT`, `ISOLATION LEVEL <level>`.
- Read-write modes: `READ WRITE`, `SYSTEM_TIME = <ts>|DEFAULT`, `ASYNC = <bool>|DEFAULT`, `METADATA = <value>|DEFAULT`, `TIMEZONE = <tz>|DEFAULT`, `ISOLATION LEVEL <level>`.
- Accepted only before the transaction's first query or first write. Outside a transaction it is rejected under auto-commit or opens a transaction otherwise. Access-mode options require the matching access mode in the same statement, except `TIMEZONE` and `ISOLATION LEVEL`. Later `SET TRANSACTION` statements change only named options; `= DEFAULT` clears one; changing access mode clears the other mode's options and keeps the timezone. `ISOLATION LEVEL` is accepted but has no effect because transactions are always serializable.
- `SYSTEM_TIME` backfills the transaction system time; it must be strictly later than the latest completed transaction's system time. A non-advancing value aborts the transaction (recorded in `xt.txs`), consuming a system time 1 µs past the latest completed transaction.
- `METADATA` attaches arbitrary user metadata to `xt.txs.user_metadata`.

### Basis, tokens, and timing

- A basis is a snapshot (upper bound on visible transactions) plus a clock time (for `CURRENT_TIMESTAMP` and default valid-time resolution). Setting both `SNAPSHOT_TOKEN` and `CLOCK_TIME` gives repeatable queries.
- `SNAPSHOT_TOKEN` is exact and repeatable; obtain it with `SHOW SNAPSHOT_TOKEN`. `SNAPSHOT_TIME` is only an approximation and is not repeatable: if the node catches up between queries, results can change. `SHOW AWAIT_TOKEN` returns an opaque lower-bound token for cross-connection visibility; pass it with `BEGIN READ ONLY WITH (AWAIT_TOKEN = '...')` or `SET AWAIT_TOKEN = '...'`. It is not a numeric transaction ID.
- In v2.2, a transaction's basis is fixed at its first query, not at `BEGIN`; writes committed between `BEGIN` and the first query are visible. `CURRENT_TIMESTAMP` uses the clock at first query. To pin at `BEGIN`, use `BEGIN READ ONLY WITH (SNAPSHOT_TOKEN = ..., CLOCK_TIME = ...)` or query immediately.
- `CLOCK_TIME` overrides `CURRENT_TIMESTAMP` and related functions and the default valid-time clock.
- `xt.txs` records transactions with `_id`, `committed`, `error`, `system_time`, and `user_metadata`; there is no `_system_from` column. `_id` starts at `0` and is not gapless. On 2.2+ `SET TRANSACTION` is the basis API; `SHOW`/`SET` tokens also work over pgwire.

## Queries, CTEs, joins, and XTQL in SQL

- `SELECT` is optional (defaults to `SELECT *`), `FROM` is optional (defaults to a one-row zero-column relation, enabling `SELECT 1 + 2`), `GROUP BY` is inferred from non-aggregate column references, `SELECT` may follow `GROUP BY`, and comma-separated predicates are conjuncts. A `FROM`-first query can have multiple stages evaluated in order (giving SQL an XTQL-like pipeline shape).
- `WITH` CTEs are optimization fences: the outer query is not optimized into or across them. `MATERIALIZED` eagerly materializes a CTE for reuse and spills to disk past an internal threshold under `java.io.tmpdir` on 2.2.1+. `WITH RECURSIVE` is not supported.
- Query terms include `SELECT`, `FROM`-first multi-stage queries, `VALUES (...)`, `XTQL '<query>'` or `XTQL ($$ <query> $$, ? ...)`, parenthesized queries, and set operations `UNION`, `INTERSECT`, `EXCEPT` with optional `ALL`/`DISTINCT`.
- `SELECT *` supports `EXCLUDE col|(col, ...)` and `RENAME col AS col|(...)`; qualified stars are accepted.
- `FROM` relations include tables, CTEs, parenthesized relations, joins, `VALUES`, `XTQL`, subqueries, `LATERAL (query)`, `UNNEST(value) [WITH ORDINALITY]`, and table functions `[WITH ORDINALITY]`. A column list such as `AS t(c1, c2)` supplies names for the relation's positional output columns; numeric positional projection lists are not supported.
- Joins: `INNER JOIN`, `LEFT [OUTER] JOIN`, `RIGHT [OUTER] JOIN`, `CROSS JOIN`, `NATURAL [joinType] JOIN`, with `ON` or `USING (cols)`. Changelog references `FULL OUTER` joins; the grammar listing in the docs omits it, so verify before using. In 2.2.2 outer joins stop matching rows on `NULL` join keys; on 2.2.1 an outer/correlated join can pair `NULL` keys. Use `IS NOT DISTINCT FROM` when you want null-safe matching.
- `UNNEST` columns are named by a column list `AS t(x)`; the 2.2.2 docs allow naming from the table alias, while earlier versions generate `_column_N` when no column list is given. The same alias-naming change applies to table functions and series.
- Expressions: column references, unary/binary arithmetic, function calls, `CAST`, simple and searched `CASE`, `COALESCE`, `NULLIF`, array literals `[...]`/`ARRAY[...]`, `ARRAY(query)`, nested subqueries `NEST_ONE(query)` (one-to-one object) and `NEST_MANY(query)` (one-to-many array) in the select list, parameters `?` and `$n`, records `{field: value}` or `RECORD(...)`/`OBJECT(...)`, and literals.
- Window functions are limited to `ROW_NUMBER()`, `LEAD(value [, offset])`, and `LAG(value [, offset])` with `OVER ([PARTITION BY ...] [ORDER BY ...])`. `LEAD`/`LAG` accept only column references, have no default-value argument, and do not support `IGNORE NULLS`.
- Predicates: comparisons with optional `ANY`/`ALL (query)`, `IS [NOT] TRUE|FALSE|NULL`, `[NOT] EXISTS (query)`, `[NOT] IN (values|query)`, `[NOT] LIKE pattern [ESCAPE c]`, `[NOT] LIKE_REGEX 'regex' [FLAG 'flags']`, PostgreSQL regex operators `~`, `~*`, `!~`, `!~*`, `[NOT] BETWEEN [ASYMMETRIC|SYMMETRIC] a AND b`, and `IS [NOT] DISTINCT FROM`. Row comparisons `(a, b) = (x, y)` or `ROW(...)` are v2.2.2+.
- `XTQL` in SQL: `XTQL $$ <xtql query> $$` works as a top-level query or subquery; `XTQL ($$ <query> $$, ?, ?)` supplies parameters. Some JDBC drivers need trailing `?` parameters to know the argument count. XTQL can query the same tables and temporal clauses as SQL; see `xtql-and-transactions.md`.

## Types and casts

### Numbers and decimal

- Integer/floating types: `SMALLINT`/`INT2` (16-bit), `INT`/`INTEGER`/`INT4` (32-bit), `BIGINT`/`INT8` (64-bit), `FLOAT`/`REAL`/`FLOAT4`, `DOUBLE`/`DOUBLE PRECISION`/`FLOAT8`. PostgreSQL spellings such as `INT2`, `INT4`, `INT8`, `FLOAT4`, `FLOAT8`, `BOOL`, `BPCHAR`, and `NAME` are accepted as cast targets in v2.2+. Cast targets may be qualified with `pg_catalog` only in v2.2.2+.
- `NUMERIC`/`DECIMAL`: prefer explicit precision 32 or 64; other precisions are stored at 128/256 bits. Arithmetic precision is 32 when both operands are 32 or less and 64 otherwise if it fits; scale is `max(s1, s2)` for addition/subtraction, `s1 + s2` for multiplication, and `max(6, s1 + s2 + 1)` for division. `CAST(x AS DECIMAL(p, s))`, `CAST(x AS DECIMAL(p))` (scale 0), and `CAST(x AS DECIMAL)` (default `DECIMAL(64, 9)` when the input is not already decimal; casting an existing decimal to bare `DECIMAL` preserves its precision/scale). Near the 32-precision boundary an operation needing 64 raises an exception; use an explicit cast.

### Temporal types

- `DATE '2007-06-29'`; `TIMESTAMP [WITHOUT TIMEZONE] '2020-01-01 00:00:00'` (date-only becomes midnight; ISO-8601 forms with `T` and optional seconds); `TIMESTAMP WITH TIMEZONE '2020-01-01 18:00:00+00:00'` (forms include `...T18:00:00Z`, offsets, zone suffixes, date-only `'2020-01-01Z'`); `TIME [WITHOUT TIMEZONE] '22:15:04.1237'`.
- `DURATION` (fixed amount; days are 24 hours, months/years unsupported; `DURATION 'PT1H3M5.533S'`) and `INTERVAL` (either year-month or day-time, not both; `INTERVAL '1 3' YEAR TO MONTH`, `INTERVAL 'P1Y3M'`, `INTERVAL '163 12:00:00' DAY TO SECOND`).
- `PERIOD(from, to)` is a closed-open pair; `PERIOD(DATE '1998-01-05', DATE '1998-01-12')`.
- Casting `DATE` to `TIMESTAMP` uses start of day; casting to `TIMESTAMP WITH TIME ZONE` uses the system default time zone. Fractional precision can be set with `CAST(value AS TYPE(<precision>))`. Casting temporal values to/from `VARCHAR` uses ISO-8601. Comparisons between a temporal value and a string literal parse the string as the temporal type in v2.2+.
- `INTERVAL` casts require the same interval type; an unqualified cast is a no-op; qualifiers normalize or truncate (for example 25 hours as `DAY TO HOUR` is one day one hour, as `DAY` is one day). `VARCHAR` to interval parses ISO-8601 (day-time by default); `INTERVAL` to `VARCHAR` emits ISO-8601. `INTERVAL` to `DURATION` requires a day-time interval; `DURATION` to `INTERVAL` yields a day-time interval, normalized/truncated when a qualifier contains `DAY`. Arrays of `TIMESTAMP WITH TIME ZONE` and `INTERVAL` cannot be cast to.

### Other scalars and collections

- `BOOLEAN`/`BOOL` with three-valued logic; `VARBINARY` literal `X('41af8e01')`; `VARCHAR`/`TEXT`/`CHAR`/`BPCHAR`/`NAME` (alias `CHAR` added in v2.2+; `BPCHAR`/`NAME` are the same type with no blank padding or length limit, v2.2+); any value casts to `TEXT` in v2.2+. String literals: `'...'`, `E'...'` C escapes, dollar-quoted `$$...$$` and tagged `$tag$...$tag$`.
- `OID`: unsigned 32-bit PostgreSQL object identifier, used by `pg_catalog` columns in v2.2.2+; casts to/from `INT`, compares as `INT` with the same bits. `::regtype`/`::regnamespace` (v2.2.2+) render OID to a type/schema name; the reverse cast is unsupported. Over pgwire a mixed OID/int column has type `oid`; Clojure `xt/q` returns `xtdb.types.Oid`.
- `URI 'https://xtdb.com'`; `UUID '97a392d5-5e3f-406f-9651-a828ee79b156'`.
- `ARRAY`: `ARRAY[1, 2, 3]` or `[1, 2, 3]`. Elementwise cast syntax `<type> ARRAY` or `<type>[]` (v2.2+): `CAST([1, 2] AS VARCHAR ARRAY)` gives `['1', '2']`. Pin parameter types as `$1::BIGINT[]`; PostgreSQL array literals like `'{1,2,NULL}'::INT8[]` parse (v2.2+); cardinality like `INT[3]` is accepted and ignored.
- `OBJECT`/`RECORD`: `OBJECT(name: 'Lucy', age: 38)`, `RECORD(...)`, or `{name: 'Lucy', age: 38}`. Nested struct access uses `(table.col).field[index].field` with 1-based array indexes. JSON-style access operators `->`, `->>`, `#>`, `#>>` work on structs with literal field names or literal path arrays and return `NULL` on missing paths.

## Selected standard library

### Precedence and control expressions

- Operator precedence follows PostgreSQL from v2.2 (`.`, `[]`, `::`; `->`/`->>`/`#>`/`#>>`; unary; `* / %`; `+ -`; bitwise; `|| & | # << >>`; comparisons, `BETWEEN`, `IN`, `LIKE`, regex, period predicates; `= <> != < > <= >=`; `IS`; `NOT`; `AND`; `OR`). Two PostgreSQL-compatible exceptions: JSON access operators bind tighter than arithmetic, and regex operators bind at predicate level alongside `LIKE`. `OPERATOR(pg_catalog.op)` qualified operator syntax is v2.2.2+.
- Strings compare and order bytewise as PostgreSQL `C` collation. `COLLATE` is unsupported on v2.2.1. In the pinned main snapshot, `COLLATE "C"` and `COLLATE "POSIX"` are accepted no-ops; `COLLATE default` is explicitly marked v2.2.2+. Other collations are unsupported.
- `CASE` has simple and searched forms; `COALESCE(...)` returns the first non-null; `NULLIF(a, b)` returns null when equal; `GREATEST`/`LEAST` pick extremes.

### Aggregates

- Nulls are filtered before aggregation except for `COUNT(*)` (counts rows) and `ARRAY_AGG` (keeps nulls). An aggregate without grouping returns exactly one row; an empty input returns one row of null (except `COUNT` = 0 and `COUNT(*)` = 0). `FILTER (WHERE condition)` on any aggregate is v2.2+ and excludes false/null rows; its condition can use any input column but not another aggregate. An empty filtered group gives `COUNT` = 0 and null for other aggregates.
- Numeric: `AVG`, `COUNT`, `COUNT(*)`, `MAX`, `MIN`, `STDDEV_POP`, `STDDEV_SAMP`, `SUM`, `VAR_POP`, `VAR_SAMP`, with `[ALL]` or `DISTINCT` where documented.
- Boolean: `BOOL_AND(xs)`/`EVERY(xs)`, `BOOL_OR(xs)`.
- Composite: `ARRAY_AGG(xs)` and `ARRAY_AGG(xs ORDER BY ys [ASC|DESC] [NULLS FIRST|LAST])` (v2.2+).
- Strings: `STRING_AGG(xs, delimiter [ORDER BY ...])` (v2.2.2+) joins non-null values cast to text, returns `NULL` if none, rejects `DISTINCT`, and evaluates a column delimiter once per group (so it must be a grouping column). Its name is reserved in 2.2.2+, so quote identifiers named `string_agg`.
- Ordered-set (v2.2+): `PERCENTILE_CONT(fraction) WITHIN GROUP (ORDER BY col)` (interpolating, numeric column) and `PERCENTILE_DISC(fraction) WITHIN GROUP (ORDER BY col)` (first sorted value reaching the fraction, any orderable type). Fraction must be within `[0, 1]`. `NULLS FIRST`/`LAST` is accepted but has no effect because nulls are excluded. On 2.2.1 percentiles spill to disk past an internal threshold under `java.io.tmpdir`.

### Numeric and predicates

- Functions: `ABS`, `CEIL`/`CEILING`, `EXP`, `FLOOR`, `LN`, `LOG(x, y)` (log of `x` to base `y`), `LOG10`, `MOD`, `POWER`, `SQRT`, trig (`ACOS`, `ASIN`, `ATAN`, `COS`, `COSH`, `SIN`, `SINH`, `TAN`, `TANH` in radians).
- `ROUND(x)` / `ROUND(x, s)` rounds `HALF_UP` (away from zero); negative `s` rounds left of the decimal. For `DECIMAL`, `s` must be a literal constant and returns that scale; use `ROUND(val::DOUBLE, scale_column)` for a non-constant scale. Null input yields null; integer arguments yield integer results including integer division; overflow and division by zero are runtime exceptions.
- Predicates use three-valued logic and return null on null input unless noted. Comparators: `< <= > >= = <> !=`. `IS [NOT] TRUE|FALSE|NULL`; `IS [NOT] DISTINCT FROM` is null-safe.

### Strings and regex

- Positions are 1-based; null input yields null unless noted.
- `CHARACTER_LENGTH(s)`/`CHAR_LENGTH(s)`, `OCTET_LENGTH(s)`, `CONCAT(v1, ...)` (ignores nulls, returns empty string for all-null), `||` (null-propagating concatenation).
- `FORMAT(format_str, ...)` is PostgreSQL-compatible: `%[position][flags][width]type`; `%s` string, `%I` SQL identifier (errors on null), `%L` SQL literal (unquoted `NULL` for null), `%%` literal percent; flags include `-` and width `*`.
- `LIKE` (`_` one char, `%` zero or more) with `ESCAPE`; `ILIKE` is v2.2+; PostgreSQL spellings `~~`, `!~~`, `~~*`, `!~~*` are v2.2.2+ and `OPERATOR(pg_catalog...)` syntax can qualify them.
- `LIKE_REGEX pattern [FLAG flags]` and `REGEXP_REPLACE(s, pattern, replacement [, flags])` use Java `java.util.regex.Pattern` syntax; flags include `s` (dot matches line terminators), `i` (case-insensitive), `m` (multi-line). `~`, `~*`, `!~`, `!~*` are regex predicates.
- `REPLACE`, `LOWER`, `UPPER`, `REVERSE`, `OVERLAY(str PLACING replacement FROM start [FOR length])`, `POSITION(search IN str [USING CHARACTERS|OCTETS])`, `TRIM([BOTH|LEADING|TRAILING] [char] FROM str)` (single char, default space), `SUBSTRING(str FROM start [FOR length])`.
- `PARSE_IDENT(qualified_name)` and `QUOTE_IDENT(name)` are v2.2+; `STRING_TO_ARRAY(str, delimiter)` is v2.2+ (null delimiter splits into characters, empty delimiter returns one element); `ARRAY_TO_STRING(array, delimiter)` is v2.2.2+ (skips null elements, null array or delimiter returns null, no third argument).

### Table functions and series

- `RANGE(start, end [, stride])` (v2.2+): integers with default stride 1 or temporal types with an interval stride; start inclusive, end exclusive; timezone-aware (day intervals respect DST).
- `GENERATE_SERIES(start, end [, stride])`: integer or temporal; from v2.2 the end is inclusive (previously exclusive). Set `XTDB_GENERATE_SERIES_END_EXCLUSIVE=true` to restore the old behavior; `RANGE` is unaffected.
- Any scalar function call used in `FROM` wraps its result as a single-row table (v2.2+); aggregate functions are rejected. `WITH ORDINALITY` appends a 1-based row number on any table function. Name output columns with a column list `AS t(n)`; alias-only naming is defined in 2.2.2, earlier versions use generated names.

### Temporal functions and periods

- Current time: `CURRENT_TIMESTAMP`/`NOW()` (timestamp with timezone), `CURRENT_DATE` and `CURRENT_TIME` (UTC date/time without timezone), `LOCAL_TIMESTAMP`/`LOCAL_DATE`/`LOCAL_TIME` (in the query timezone), plus `LOCALDATE`/`LOCALTIMESTAMP`/`LOCALTIME` aliases and optional fractional precision. The query wall clock is fixed at query start; override with `SETTING CLOCK_TIME TO <timestamp>`. Connection timezone is set with `SET TIME ZONE TO '...'`; `BEGIN ... WITH (TIMEZONE = ...)` and `SET TRANSACTION ... TIMEZONE` can also apply it. `SETTING CLOCK_TIME` fixes the clock, not the timezone.
- Arithmetic: date-time ± duration/interval gives date-time; `date - date` gives integer days; duration/interval addition, subtraction, and multiplication by numbers are supported; interval division by a number is supported; `ABS` works on durations/intervals. Date-times cast to comparable resolutions before arithmetic; mixing local and timezone-aware values converts local values using the query timezone; overflow is a runtime exception.
- Periods: `PERIOD(start, end)` closed-open. Predicates are null-propagating. `p1 CONTAINS p2` is `p1.start <= p2.start && p1.end >= p2.end`, `STRICTLY` uses strict inequalities. `EQUALS` compares both bounds. `p1 LAGS p2` is `p1.start >= p2.start && p1.end > p2.end`; `STRICTLY LAGS` requires `start >` and `end >`; `IMMEDIATELY LAGS` requires `start =` and `end >`. `p1 LEADS p2` is `start <` and `end <=`; strict uses both `<`; immediate uses `start <` and `end =`. `OVERLAPS` is `p1.start < p2.end && p1.end > p2.start`; `STRICTLY OVERLAPS` means `p1.start > p2.start && p1.end < p2.end` (p1 inside p2). `PRECEDES` is `p1.end <= p2.start`, strict `<`, immediate `=`; `SUCCEEDS` is `p1.start >= p2.end`, strict `>`, immediate `=`. `LOWER`/`UPPER` return bounds or null when infinite; `LOWER_INF`/`UPPER_INF` test infinitude; `p1 * p2` is intersection or null when disjoint (touching periods do not intersect).
- Other temporal helpers: `AGE(t1, t2)` (interval first minus second), `DATE_TRUNC(unit, ts [, timezone])` with units `MILLENNIUM`, `CENTURY`, `DECADE`, `YEAR`, `QUARTER`, `MONTH`, `WEEK`, `DAY`, `HOUR`, `MINUTE`, `SECOND`, `MILLISECOND`, `MICROSECOND` (the three-argument form converts to the named timezone), `DATE_BIN(stride, ts [, origin])` (origin defaults to `1970-01-01`), `EXTRACT(field FROM value)` with `YEAR`, `MONTH`, `DAY`, `HOUR`, `MINUTE`, `SECOND` and `TIMEZONE_HOUR`/`TIMEZONE_MINUTE` for tz-aware values, and `RANGE_BINS(stride, period [, origin])` returning structs `{_from, _to, _weight}` whose weight is the overlap proportion.

### Other functions and PostgreSQL compatibility

- `CARDINALITY(list)`, `ARRAY_LENGTH(array, dimension)` and `ARRAY_LOWER(array, dimension)` (v2.2+, dimension must be 1; lower bound is 1), `LENGTH(expr)` (characters, bytes, elements, set size, or struct field count depending on type), `TRIM_ARRAY(array, n)`.
- Struct JSON-style operators: `obj->field` preserves type (`NULL` when absent), `obj->>field` returns text, `obj#>path` walks a literal path array, `obj#>>path` returns text.
- PostgreSQL compatibility: `current_database()` (v2.2+, parentheses required), `current_setting(name)` (v2.2+, supports only `'search_path'`, `'server_version_num'`, `'xtdb.version'`), `version()` (v2.2+ includes XTDB version, e.g. `PostgreSQL 16 (XTDB 2.2.0)`), `xt.version()` (e.g. `XTDB @ 2.2.0 [commit]`). v2.2.2 adds `OID`/`regtype`/`regnamespace`, `pg_get_constraintdef`, `pg_get_statisticsobjdef_columns`, `pg_partition_ancestors`, `pg_relation_is_publishable`, and empty `pg_constraint`/`pg_statistic_ext`/`pg_policy`/`pg_inherits`/`pg_publication*` catalogs.
- URI functions: constructors `URI '...'`, `CAST('...' AS URI)`; extraction `URI_SCHEME`, `URI_USER_INFO`, `URI_HOST`, `URI_PORT`, `URI_PATH` (empty string when absent), `URI_QUERY`, `URI_FRAGMENT` (null when absent). URI normal form (RFC 3986/3987 syntax normalization) and equality over normal form arrive in 2.2.2; on 2.2.1 URIs are stored and compared as written.

## Gotchas

- `INSERT` upserts rather than failing on duplicate `_id`; `UPDATE`/`DELETE`/`PATCH` default to now through end-of-time; `_id` cannot be changed; valid-time columns are not assignable in `SET` or patch records.
- `PATCH` cannot clear a field with `NULL`; use `UPDATE` or a full record replacement.
- No `WITH RECURSIVE`, no foreign keys, no uniqueness beyond `_id`, no views, no custom indexes.
- `SNAPSHOT_TIME` is not repeatable; `SNAPSHOT_TOKEN` plus `CLOCK_TIME` is. Basis fixes at first query in 2.2.
- `BEGIN`/`COMMIT`/`ROLLBACK` are pgwire-only; ADBC/Flight SQL reject them. `SET TRANSACTION` is rejected after the first query or write and under auto-commit.
- `STRING_AGG` is available only in 2.2.2+ and is reserved there; quote identifiers named `string_agg` if you need the name as an identifier.
- `GENERATE_SERIES` is inclusive at the end in 2.2+; `RANGE` is exclusive. `current_database` requires parentheses in 2.2+.
- Outer joins can match `NULL` keys on 2.2.1; 2.2.2 demotes `NULL`-key matching. Use `IS NOT DISTINCT FROM` to pair nulls intentionally.
- `TEXT`/`DECIMAL`/temporal casts follow the rules above; casting a non-decimal to bare `DECIMAL` yields `(64, 9)`, while casting an existing decimal to bare `DECIMAL` is a no-op. Arrays of timezone-aware timestamps or intervals cannot be cast to.
- Functions over union columns compile per combination; an unsupported combination fails at compile time even if no row matches.
- `CAST(... AS JSON)` is a parse error in 2.2.1; there is no JSON type. Keep JSON text in `VARCHAR` and parse in the client; `information_schema.columns.data_type` can report `json` as a fallback for union columns whose real type is in `xt_type`.
- `ERASE` is logical across time, not immediate physical deletion; superseded object-store files remain until GC.

## Upstream links

- [SQL transactions](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/sql/txs.md)
- [SQL queries](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/sql/queries.md)
- [SQL schema](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/sql/schema.md)
- [Data types](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/data-types.md)
- [Standard library overview](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/stdlib.md) and the files under `reference/main/stdlib/` in the same snapshot
