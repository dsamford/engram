# Changelog

Dates are UTC.

## 0.3.2 — 2026-12-31

**Not fully tested yet, and not benchmarked.** The published figures are of an earlier build. The full benchmark comes with
0.3.3.

New Cypher, text to vectors, several databases, and fixes. The [release notes](docs/book/src/release-notes-0-3-2.md) say who should update and what behaves
differently.

### Security

- A statement can no longer pass its memory limit, or end the process, in the cases found.
- **Texts sent to an embedding service.** In 0.3.0 and 0.3.1, where a `WHERE` held a call of `ai.text.embed()` beside other conditions, the text of a
  row that another condition had already dropped could be sent to the service. No text is sent for
  a row that a condition written before the call has already decided, so write the cheap conditions first. Servers with no
  embedding service set up are not concerned.
- A session allowed only to read can no longer add a relationship type's name to the database.
- A connection closed with `Server::close_connection` runs nothing more.

### Added

- Label expressions, and `WHERE` inside a pattern.
- Quantified relationships, such as `-[:KNOWS]->{1,3}` and `-[:KNOWS]->+`.
- Repeated parts of a pattern, such as `((a)-->(b)){1,3}`, and the path selectors `SHORTEST k`, `ALL SHORTEST`,
  `SHORTEST k GROUPS` and `ANY`.
- `sum` and `avg` over durations.
- `CASE x WHEN` with comparisons and several tests, `||`, `IS TYPED`, `FINISH`, and `OFFSET` for `SKIP`.
- `UNION` inside `EXISTS { }`, and `UNION ALL` inside `COUNT { }`.
- `CALL name` without parentheses and `YIELD *`, where the call is the whole statement.
- `round` with places and a mode, `bTrim`, `trim(BOTH … FROM …)`, `isNaN`, `char_length`, `toStringList`, `toBooleanList`,
  `sinh`, `cosh`, `tanh`, `coth`, and other names for existing functions.
- `[audit] export_unsent_max_mb`.
- A start that has to build indexes reads each label once for all of them, and says every ten seconds how far it is.
- After an upgrade, indexes read from an older version's files are built again in the background, one at a time. They
  serve as before until then. `engram_indexes_to_build_again` says how many are left.
- The first page of an `ORDER BY` with a `LIMIT` is read from a declared index over the sorted properties, instead of
  sorting every node. `--no-index-order-page` turns it off.

Cypher:

- `COLLECT { }`, and `UNION` inside `COUNT { }`.
- `CALL (x) { } IN TRANSACTIONS` with `ON ERROR` and `REPORT STATUS`.
- `LOAD CSV`, from a folder the configuration names, for roles that are granted `IMPORT`.
- Points: `point()`, `point.distance()` and `point.withinBBox()`, stored in properties too.
- Labels, relationship types and property keys chosen at run time: `SET n:$(label)`.
- `OPTIONAL CALL`, for subqueries and procedures.
- `normalize()` and `IS NORMALIZED`, by Unicode 17.0.
- 40 more APOC functions, 45 in all, and five APOC procedures that write.

- A label or type taken from a row in `MATCH`: `MATCH (n:$(row.kind))`.
- `linenumber()` and `file()` with `LOAD CSV`.
- `CYPHER 5`, `CYPHER 25`, and planner and runtime options before a statement.
- GQL's `INSERT`, `LET` and `FILTER`.
- `REPEATABLE ELEMENTS`, and the path modes `WALK`, `TRAIL` and `ACYCLIC`.
- `shortestPath()` and `allShortestPaths()` wherever an expression may stand.
- Variables named `order`, `asc`, `desc`, `end`, `starts`, `ends` or `contains`, without backticks.
- `split()` with a list of separators.
- Numbers written with underscores, `1_000_000`, and the least integer, `-9223372036854775808`, as a literal.

Schema and administration:

- Property type constraints: `REQUIRE p.age IS :: INTEGER`.
- `CREATE POINT INDEX`, used to find nodes by distance, by bounding box and by point.
- Indexes over a relationship property are used to find relationships by value, range and prefix.
- An index over several properties serves numbers, times, booleans, durations, points and lists as well as strings, and
  equality on its first two properties or more.
- `SHOW FUNCTIONS`, `SHOW PROCEDURES`, `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS`.
- `db.awaitIndex`.
- `db.schema.visualization()`, `db.schema.nodeTypeProperties()` and `db.schema.relTypeProperties()`.

- Several databases in one namespace: `CREATE`, `SHOW`, `ALTER`, `STOP`, `START` and `DROP DATABASE`, and `USE`. Grants and property
  encryption can name a database. `[limits]` bounds how many there are.
- A scheduled backup that finds no room, or waits too long for a compaction, is tried again within the hour, and metrics say
  why. A compaction leaves a backup its room where both share a volume.

Search:

- A query language for full-text searches: `AND`, `OR` and `NOT`, phrases, beginnings of words (`stor*`), boosts
  and named properties. `?`, `/` and a `*` before or inside a word are refused.
- Full-text analyzers, set by the index or by one query: `standard`, `english`, `simple`, `stop`, `whitespace` and `keyword`,
  beside the default.
- Full-text indexes over relationships, and `SEARCH` over relationships by full-text and vector indexes.
- `exact` and `efSearch` in the options of `engram.vector.search`.
- A built-in embedder for occasional use, called `builtin` by `ai.text.embed`. It is off until `--embed-builtin` names a
  model's folder.

Graph algorithms:

- ArticleRank, eigenvector centrality, A*, node similarity and k nearest neighbours.
- `samplingSize` and `samplingSeed` for betweenness.
- `write` for the two similarity algorithms: one relationship for each pair.
- `keep: true` with `mutate`: the result is still there after a restart.

Embedding Engram in a program, in Rust and in C:

- `ai.text.embed` with an embedding service, the built-in model, or a function of your own.
- Every graph algorithm, without a server.
- A time limit for one statement, transaction or algorithm, and a way to stop it from another thread. A stopped statement has
  the error code 2014.
- Backup while the database runs, verification and restore, also of a database that is encrypted at rest.
- Typed vector searches with a filter, and over relationships.
- In C: what a statement changed, bookmarks at the start of a transaction, and all metrics as one text.

Keys and limits:

- The server says when a copy of the keystore no longer holds every key: in the log, and as
  `engram_keys_newer_than_verified_copy`. `--verify-keystore-backup -` reads the copy from standard input.
- `[limits] snapshot_pin_max_secs`: how long a snapshot may be pinned, a day unless set.

### Fixed

- **Results to compute again.** In 0.3.0 and 0.3.1, a `CALL { } IN TRANSACTIONS` whose body called a graph algorithm and also wrote was answered,
  from its second batch on, from the graph as the first batch found it. No error was given. Each batch now sees the graph as
  it is. If you wrote results with such a statement, compute them again. To find them, search your statements
  for `IN TRANSACTIONS` beside `engram.algo`. A body that only reads was not affected.
  The same holds for one statement that calls an algorithm, writes, and calls it again, but only on a server started with
  `--bulk-ingest`, in 0.2.0 to 0.3.1.
- Audit records wait for every export target, up to a bound, and are sent again after a restart.
- `rand()` and `randomUUID()` are drawn for each row that asks.
- `round()` of a number exactly half way goes up: `round(-1.5)` is `-1.0`.
- Dividing a duration divides each of its parts exactly: `duration('P49M') / 49` is one month.
- Arithmetic on dates, times and durations is refused past their range, where it gave a wrong value.
- Two overlapping transactions that look for the same missing node or relationship by a property's exact value no longer both
  create it. The second is refused with an error that drivers retry.
- A parameter whose name Engram uses itself is no longer overwritten.
- Memory a statement freed goes back to the system while memory is short, whether or not another statement comes. It could
  stand against the memory ceiling until the next one.
- A new connection is served while long reads, or one long write, hold every worker. It was answered up to its `LOGON` and
  nothing after.
- A backup may lie beside its store and its log in one folder, the log file in that folder itself.
- `CALL (i) { MATCH (n) RETURN count(n) + i AS x }` answers `i` where the `MATCH` finds nothing. It failed.
- `ai.text.embed()` can be called on a property of a matched node: `MATCH (n) RETURN ai.text.embed(n.text, …)`.

- `betweenness` over an `UNDIRECTED` projection built from rows counts each pair of nodes once.
- An algorithm's `stats` over a projection built from rows counts the projection's relationships.
- Several unnamed constraints on one property, and several unnamed indexes on one relationship type, stand side by side.


### Performance

Not measured on this version yet. Each is on by default, and its switch turns it off.

- A page of an `ORDER BY` with a `LIMIT` behind a pattern is gathered a part at a time, or read from an index.
  `--no-ordered-page-behind`
- A condition after `MATCH … WITH … MATCH` is tested as soon as what it reads is known. `--no-stage-conditions-early`
- `IN` with a long list looks values up in the sorted list. `--no-column-in-lookup`
- Nodes that no cached column covers are tested in batches. `--no-judged-by-batches`
- Distinct and joined rows are found by sorting, where there are many. `--no-sorted-keys`, `--no-sorted-distinct-ids`
- A list that is only read by `IN` is made first. `--no-list-prelude`
- A hop to few nodes starts at those nodes. `--no-few-far-ends`
- `RETURN DISTINCT n.k AS k ORDER BY k` behind a hop is answered from columns. `--no-distinct-by-alias`
- Reads and commits get less in each other's way. `--no-wait-by-price`, `--no-column-work-outside-lock`

### Changed

- A name that `CALL (x) { }` lists, and every name around `EXISTS`, `COUNT` or `COLLECT`, can be read anywhere in the body, also
  after a `WITH` that leaves it out.
- `MERGE` on several properties looks nodes up by the most selective one.
- A paged store with `--compact-after` segments or more is merged also while it is only read. The first start after a large load
  therefore writes the store once more, in the background.
- `--prop-column-restamp` is on by default: a commit no longer retires the cached columns it didn't touch.
  `--no-prop-column-restamp` turns it off.
- `--prop-column-budget-mb` counts the whole of what cached property columns use. If you set it, raise it: the release notes
  say by how much.
- The default of `--prop-column-budget-mb` is a sixteenth of the memory the server may use, at most 1 GiB.
- The default of `--paged-cache-mb` is a quarter of the memory the server may use, at most 4,096 MiB.
- `engram-server restore` refuses a backup in the clear when keys are given, unless `--accept-unproved` is given too.
  `verify-backup` says `NOT PROVED` of one and exits with status 4, or 0 with the same flag.
- `engram-server verify-backup` exits with status 5 when a key could not be had, so that what is under it was not checked.
  A script that takes only 0 for a good backup now stops at 4 and at 5, which both were 0.
- `CALL { } IN TRANSACTIONS` inside another subquery or in a `UNION` is refused.
- The characters U+0000 and U+0001 are refused in the names of variables, aliases and parameters.
- `engram_audit_export_dropped_total` counts only lines the next start sends again.
  The three metrics `engram_store_precision_skipped_…` are gone.

- In the library, a statement stopped by the operator, by `TERMINATE TRANSACTIONS` or from another thread has the error code
  2014 (`statement_stopped`). It was 1003 (`session_closed`), and the session goes on.
- In C, the row of `engram_backup` and `engram_verify_backup` has three more columns at its end, `sealed`, `authenticated`
  and `keys_unasked`, and the row of `engram_restore` two, `authenticated` and `keys_unasked`.

Refused now:

- A `YIELD`, an `UNWIND … AS` or a column of a `CALL { }` that takes a name already in use. So is a name made inside
  `EXISTS { }`, `COUNT { }` or `COLLECT { }` that is in use around it.
- A date or time that does not exist, such as `date('2026-02-30')`.
- `length()`, `nodes()` and `relationships()` of a list. For the relationships `r` of a repeated relationship, write `size(r)`.
- A full-text query of more than 1,024 different words, under Neo4j's names. `engram.fulltext.search` takes any length.
- A vector search with a vector embedded in another space than the index declares.
- `mutate` in a transaction that has written.
- `EXPLAIN` and `PROFILE` of more than 512 operators one over another.
- A column that mixes an aggregate with a variable or property no other column returns, such as `RETURN n.a + count(*)`, in
  a statement and in the rows of a `CALL { }`, `COLLECT { }`, `COUNT { }` or `EXISTS { }`. 0.3.1 took the value of the
  first row it met. Return `n.a` too, or work it out first: `WITH n.a AS a, count(*) AS c RETURN a + c`.
- A statement whose types cannot fit, such as `toUpper(1)` or `x IN $ids` with one value instead of a list. It is refused
  before anything of it runs, as Neo4j does. `type_check = "off"` under `[diagnostics]` switches the check off.

Answers and behaviour:

- **Full-text queries under Neo4j's names read a query language.** `?`, `*`, `/`, `-` and `:` have a meaning in it. Escape
  what people type, call `engram.fulltext.search`, or start the server with `--fulltext-plain-words`.
- **A missing required property is refused when the transaction commits**, so a later write may still give it. In
  `BEGIN … COMMIT` the `COMMIT` fails, not the `RUN`.
- **Errors carry Neo4j's code for their cause.** The release notes list the old and new codes.
- `SHOW INDEXES` and `SHOW CONSTRAINTS` have all of Neo4j's columns, in its order, and `options` needs a `YIELD`. Read columns
  by name. A trigram index is listed as `TEXT`.
- Constraints and relationship indexes made without a name are named by kind, label or type, and properties.
- A refused write names its constraint only to a session that is shown it.
- A kind of statement stopped for memory three times in a minute is refused for ten seconds, with an error that drivers retry.
  It was a minute, with one they do not.
- `split(text, '')` gives the characters, and `toBoolean()` takes whole numbers.
- `point.distance()` and `point.withinBBox()` of a value that is no point are null.
- `STARTS WITH`, `ENDS WITH` and `CONTAINS` beside a date, a time or a duration are null.
- An algorithm whose weight property is encrypted while it runs is refused, and the refusal names the property.
- In a regular expression, a count after another quantifier counts nothing: `a{2}{2}` matches `aa`.
- `degree`, `pageRank` and `relationshipCount` count a self-loop twice where the orientation is `UNDIRECTED`, as a
  projection built from rows already did. Other algorithms answer as before.
- Dropping a graph, or destroying its keys, ends the statements and transactions on it.
- Exports now lie in a folder for each graph. Use the path the answer gives, not one you put together.
- A deny on `ai.text.embedBatch` holds for `ai.text.embed` as well.
- The server follows no redirect from an embedding service, an identity provider or OpenBao. An embedding service whose
  vectors differ in length within one call is refused.

## 0.3.1 — 2026-12-25

The Linux download starts on any x86-64 processor. The one of 0.3.0 needs a processor with AVX2 (about 2013 and later)
and ends with an illegal instruction on others. Nothing else changed: if 0.3.0 starts for you, you need not update.

## 0.3.0 — 2026-12-24

The first full public release. The [release notes](docs/book/src/release-notes.md) say what is in it, what changed after
the benchmark was run, and what is missing.

- **Tenants and security**: realms, shared namespaces, logins, roles and grants, TLS, encryption at rest and of single
  properties, an audit trail, and rate limits.
- **Queries and search**: openCypher over Bolt, with vector, full-text, sparse and hybrid search, and graph algorithms.
- **Operations**: online backup and restore, metrics, `EXPLAIN` and `PROFILE`, a change feed and point-in-time reads.
- **Embedding**: a Rust crate and a C ABI.

A server started without a configuration refuses every login. See
[Getting started](docs/book/src/intro/getting-started.md).

## 0.2.1 — 2026-09-28

A preview. Built on its declared minimum Rust version.

## 0.2.0 — 2026-09-28

A preview.
