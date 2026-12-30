# XTQL and XTQL transactions

XTQL is XTDB's composable query language, built from Datalog-style unification and relational operators. SQL and XTQL interoperate. The upstream documentation snapshot at commit [`115c2c2d76b6bda3200ae979e1be377e5be6c432`](https://github.com/xtdb/xtdb/tree/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs) includes 2.2.2 changelog entries; verify version-gated behavior on the deployed image.

## Contents

- [Where XTQL runs](#where-xtql-runs)
- [Pipeline grammar and sources](#pipeline-grammar-and-sources)
- [Temporal filters and joins](#temporal-filters-and-joins)
- [Tail operators](#tail-operators)
- [Expressions, subqueries, and arguments](#expressions-subqueries-and-arguments)
- [Query options](#query-options)
- [XTQL standard library differences](#xtql-standard-library-differences)
- [XTQL transaction operations](#xtql-transaction-operations)
- [SQL and Clojure naming](#sql-and-clojure-naming)
- [Clojure API and SQL transactions](#clojure-api-and-sql-transactions)
- [Gotchas](#gotchas)
- [Upstream links](#upstream-links)

## Where XTQL runs

- **Embedded in SQL** through any SQL driver: `XTQL $$ <query> $$` as a top-level query or subquery (`SELECT ... FROM (XTQL $$ ... $$) u`), and `XTQL ($$ <query with fn parameters> $$, ?, ?)` for positional parameters. This works over pgwire and ADBC.
- **Clojure API**: submit quoted EDN XTQL queries and EDN transaction operations directly to an in-process or remote node. The native EDN transaction API is documented only for Clojure; other languages use SQL, including embedded XTQL and SQL DML.

## Pipeline grammar and sources

A query is either a pipeline or `(fn [param ...] pipeline)`. A pipeline is a source followed by zero or more tail operators:

```clojure
(-> (from :users [username first-name])
    (where (> age 18))
    (order-by last-name)
    (return username first-name))
```

`(-> ...)` is the pipeline symbol in the data language, not Clojure's threading macro. A single source without tails is a valid query.

### `from`

```clojure
(from :users [binding ...]) ; bare vector is allowed
(from :users {:bind [binding ...]
              :for-valid-time (at #inst "2024-01-01")
              :for-system-time :all-time})
```

- Binding specs list returned columns. A symbol returns that column; `{:column alias}` renames; `{:column "literal"}` or `{:column param}` constrains by equality; `*` (Clojure) or `projectAllCols` (JSON) returns every column.
- `*` cannot be used inside `unify`: it implicitly unifies with every explicitly projected column.

### `rel`

`(rel rows [bindings ...])` turns an inline value (literal array of maps, parameter, or a nested relation column) into rows. Bindings constrain and project fields. Use `unnest` for arrays of scalar values and `rel` for arrays of maps.

### `unify`

`(unify clause ...)` combines sources with logic-variable unification. Clauses are `from`, `join`, `left-join`, `rel`, `unnest`, `where`, and `with`. Every binding output is a logic variable; reusing a variable in another clause adds an equality constraint (a join condition). The result exposes one column per bound variable. Inside `unify`, `with` and `unnest` use symbols as logic variables; in pipeline tails they use keywords as output column names.

## Temporal filters and joins

- Temporal filter values on `:for-valid-time` and `:for-system-time`:
  - `(at ts)`: row interval contains `ts` (`from <= ts < to`).
  - `(from ts)`: row is visible at or after `ts` (`to > ts`).
  - `(to ts)`: row is visible before `ts` (`from < ts`).
  - `(in t1 t2)`: row overlaps `[t1, t2)` (`to > t1 && from < t2`).
  - `:all-time`: all versions.
- Timestamps are Java time types (`java.util.Date`, `java.time.Instant`, `java.time.ZonedDateTime`). By default, valid time is `at now`; system time is the latest processed transaction known to the node. Each `from` in a query can override either axis independently so the same table can be queried at two points in time.
- `join` and `left-join` take a subquery and binding specs. Bindings act as join constraints and select subquery columns. `join` drops non-matching rows; `left-join` retains outer rows with null subquery columns. In 2.2.2 `left-join` no longer matches a logic variable bound to `nil` on both sides; on 2.2.1 it can. Do not rely on cross-version nil-matching behavior.

## Tail operators

- `aggregate`: `(aggregate grouping-var ... {:col expr ...})` groups by symbol variables and computes standard-library aggregates such as `row-count`, `sum`, `avg`.
- `limit` / `offset`: take non-negative integers. Without a preceding `order-by`, selected rows are undefined.
- `order-by`: `(order-by col ...)` or `(order-by {:val expr :dir :asc|:desc :nulls :first|:last} ...)`. Multiple specs prioritize left to right. A bare column defaults to ascending in v2.2.1 and the pinned snapshot; use `{:val col :dir :desc}` for descending. The upstream prose saying descending is incorrect.
- `return`: projects only the named variables or computed columns.
- `where`: filters rows; all predicates must hold; three-valued logic (false or null filters out) and short-circuit evaluation apply.
- `with`: adds computed columns in a pipeline; introduces logic variables inside `unify`.
- `without`: removes columns from the ongoing query.
- `unnest`: `(unnest {:col expr})` flattens an array into rows, duplicating other columns. Rows whose value is not an array or is an empty array are dropped.

## Expressions, subqueries, and arguments

- Expressions cover literals (numbers, strings, booleans, nil, maps, sets, vectors), Java temporal values, parameters, variables, field access, function calls, subqueries, and `pull` forms.
- Field access uses interop dot syntax: `(. params my$ns$min_age)`. Pass a map parameter such as `{:my.ns/min-age 18}` and access its keyword using the SQL-style munged symbol `my$ns$min_age`.
- Subqueries: `(q subquery)` must return one row and one column or raises a runtime exception; `(exists subquery)` returns a boolean; `(pull subquery)` requires a single row and nests its columns as a map; `(pull* subquery)` accepts multiple rows and nests an array of maps.
- A subquery sees only its own parameters, never outer-scope variables. Pass outer values explicitly. Argument forms in the docs include `[query arg ...]` and `{:args [...]}` map forms; both appear in examples, so match the examples for the target version.
- Anonymous function shorthand works: `(fn [username] ...)` or `#(from :users [{:username %} ...])`. If outer and inner variable names match, the argument vector may be omitted; otherwise pass it explicitly.

## Query options

Options are supplied through the Clojure API map (or mapped to transport options by other clients):

- `await-token`: require the node to have indexed at least that far. Clojure clients default to waiting for the latest transaction submitted through that client; when writes and reads use different clients or a non-sticky load balancer, pass the token returned by the write so read-after-write holds.
- `snapshot-token`: exact set of visible transactions; waits per `tx-timeout` if not yet indexed. Together with `current-time` and `default-tz` it forms a repeatable basis.
- `current-time`: overrides the wall clock for time functions and the default valid-time clock.
- `default-tz`: overrides the connection/node default time zone used by timezone-aware functions. The node's configured default is UTC unless changed; specify `default-tz` when reproducibility matters.
- `explain?`: return the query plan instead of results when `true`.
- `key-fn`: result key style; `:kebab-case-keyword` is the documented value (kebab-case, dot-namespaced keywords such as `:foo.bar/baz-quux`).
- `tx-timeout`: how long to wait for `await-token` indexing before timing out (default unlimited).

## XTQL standard library differences

XTQL exposes the same standard library as SQL in s-expression form, with these notable differences:

- Predicates: `<>`/`!=` map to `(not= ...)`, `IS TRUE`/`IS FALSE`/`IS NULL` map to `true?`, `false?`, `nil?`. Variadic forms follow Clojure evaluation rules.
- Strings: `like`, `like-regex` (accepts Clojure regex literals such as `#".foo."`), `overlay`, `trim`, `trim-leading`, `trim-trailing`.
- Temporal: kebab-case names such as `contains?`, `strictly-contains?`, `date-trunc`, `extract`, `current-timestamp`; literals include `#xt/period "P18Y"`, `#xt/zone`, `#xt/instant`.
- Control structures (XTQL-only): `if` (predicate must return a boolean; use `(boolean x)` to coerce false/null/absent to false), `case`, `cond` (no `:else` required for the default branch), `let` (only one symbol/binding pair allowed), `if-some`, `coalesce`, `null-if`. Aggregates include `row-count`, `sum`, and the standard aggregate functions.

## XTQL transaction operations

XTQL transactions are vectors of EDN operations submitted to the log and processed asynchronously like SQL transactions. They are accepted through the Clojure API (`xt/submit-tx`, `xt/execute-tx`); each document carries `:xt/id`.

- **`put-docs`**: `[:put-docs {:into :my-table :valid-from #inst "..." :valid-to #inst "..."} {:xt/id :foo} ...]`. `:into` is required; `:valid-from`/`:valid-to` are optional; shorthand allows `[:put-docs :my-table {:xt/id :foo}]` when no options are needed. Upserts by `:xt/id` over the valid-time range.
- **`patch-docs`**: supports `:into` or the table shorthand and merges per key. A present key overrides; an absent or null key preserves the stored value. Unlike `put-docs`, it rejects `:valid-from` and `:valid-to`; use SQL `PATCH ... FOR ... VALID_TIME` for a temporal patch.
- **`delete-docs`**: `[:delete-docs {:from :my-table :valid-from ... :valid-to ...} :foo ...]` or shorthand `[:delete-docs :my-table :foo]`. Note the options key is `:from`, not `:into`. Same default valid-time behavior as put.
- **`erase-docs`**: `[:erase-docs :my-table :foo ...]`; no options map; irreversibly removes documents across all valid and system time.
- Transaction options include `{:system-time #inst "..." :default-tz #xt/zone "America/Los_Angeles"}`. SQL transaction operations in the Clojure API use `[:sql "<sql>"]` (with optional argument vectors) mixed in the same operation vector.

## SQL and Clojure naming

Mixed SQL/XTQL systems need this mapping:

- Clojure documents use `:xt/id`, `:xt/valid-from`, `:xt/valid-to` (and system-time equivalents) where SQL uses `_id`, `_valid_from`, `_valid_to`.
- Hyphens in Clojure keywords become underscores in SQL identifiers; namespace segments in keywords are encoded with `$`: `:foo.bar/baz-quux` becomes `foo$bar$baz_quux`. The mapping reverses when SQL documents are queried from XTQL.
- Clojure result maps use kebab-case keywords by default; SQL-style code can request the key function or work with the mapped names.

## Clojure API and SQL transactions

- Minimum JDK for the Clojure API is 21. Dependencies: `com.xtdb/xtdb-api` (public API, remote and in-process), `com.xtdb/xtdb-core` (in-process node), and optionally `next.jdbc`/`xtdb.next.jdbc` for JDBC.
- Starting an in-process node: `(with-open [node (xtn/start-node)] ...)`. In-process requires JVM flags for Arrow/Netty: `--add-opens=java.base/java.nio=ALL-UNNAMED`, `--enable-native-access=ALL-UNNAMED`, `-Dio.netty.tryReflectionSetAccessible=true`, `-Dio.netty.noUnsafe=false` on JDK 25+, and `--sun-misc-unsafe-memory-access=allow` on JDK 24+ (not recognized on JDK 21/22; Docker images set it from 2.2.1).
- Queries: `(xt/q node query opts?)` returns a vector of maps; `xt/q&` returns a `CompletableFuture`. Options include `:args`, `:snapshot-token`, `:current-time`, and `:tx-timeout`. SQL queries use a string with `?` parameters.
- SQL transactions: `(xt/submit-tx node tx-ops opts?)` returns a map with `:tx-id` after submission; `(xt/execute-tx node tx-ops opts?)` waits for indexing and throws on error or assertion failure. Example: `[[:sql "INSERT INTO users (_id, name) VALUES (?, ?)" ["jms" "James"] ["jdt" "Jeremy"]]]`; `execute-tx` returns a `TransactionKey` with `:tx-id` and `:system-time`, not `:committed?`. Options include `:default-tz`.
- JDBC uses `jdbc:xtdb://localhost/xtdb` (or with `:5432`) with `next.jdbc`. The `xtdb.next.jdbc/builder-fn` option maps result keys and nested values into `:xt/id`/`:first-name` style instead of `_id`/`first_name`.

## Gotchas

- `*`/`projectAllCols` is invalid inside `unify` because it implicitly unifies all projected columns.
- `limit`/`offset` without `order-by` selects undefined rows.
- `where` filters out false and null (three-valued logic) and short-circuits later predicates.
- `left-join` nil-matching changed in 2.2.2; avoid relying on matching nil-bound variables across versions.
- `unnest` drops non-array values and empty arrays.
- `q` and `pull` require a single row and column (or single row for `pull`) and raise runtime exceptions otherwise.
- Subqueries cannot see outer variables; pass parameters explicitly.
- `let` permits only one binding pair. `case`/`cond` defaults are optional; no `:else` marker is needed in `cond`.
- `delete-docs` uses `:from`; `put-docs` and `patch-docs` use `:into`. `patch-docs` null/absent preserves the stored value; `erase-docs` is irreversible across time.
- XTQL transaction operations are EDN/Clojure-only in the docs; there is no documented HTTP wire form for those vectors. Other languages use SQL or embedded XTQL queries.
- `order-by` bare columns default to ascending; the upstream prose claiming descending is incorrect.

## Upstream links

- [XTQL queries](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/xtql/queries.md)
- [XTQL standard library](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/xtql/stdlib.md)
- [XTQL transactions](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/reference/main/xtql/txs.md)
- [Introducing XTQL](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/xtql/tutorials/introducing-xtql.mdx)
- [Clojure guide](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/drivers/clojure.md)
- [Clojure SQL cookbook](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/guides/clojure-sql-cookbook.md)
