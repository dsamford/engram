# Release notes: 0.3.2

Released on 31 December 2026.

0.3.2 adds the Cypher that 0.3.0 lacked, more search and graph algorithms, and much to the library. It also fixes faults found
since, some of them in security. Some statements and error codes [behave differently](#what-behaves-differently). **Update if you
do any of these:**

- let people you don't fully trust send statements to the server
- export the audit trail
- use `rand()` or `randomUUID()` in a condition, a `MERGE` or a `LIMIT`
- write in batches with a statement that also calls a graph algorithm: some results have to be
  [computed again](#wrong-answers)
- call `ai.text.embed()` in a `WHERE`
- create nodes, or `MERGE` relationships, from more than one connection at a time without a uniqueness constraint, or with
  one on a property that holds vectors or NaN

> **Two things to know first.**
>
> - **The newest parts have seen little use,** [several databases](./using/databases.md) above all. The full test run passed on
>   31 December 2026: 11,649 tests, none failed.
> - **0.3.2 has not been fully benchmarked.** The [published figures](./measurements/three-engines-sf3-sf10.md) are of a build of
>   30 December. Two defaults have changed since. The queries
>   [tried again](./measurements/three-engines-sf3-sf10.md#tried-again-after-two-defaults-changed) are about 5 to 35 times faster, and
>   nobody has measured the others.
>   **Right after a large load, writing is slower.** While the store is being merged, three write profiles at SF3 ran 32 to 43% slower
>   with 8 clients and 12 to 30% slower with 64. Once it was merged, 0.3.2 wrote
>   [about as fast](./measurements/three-engines-sf3-sf10.md#writing-beside-the-merge-after-a-load) as with the settings of 0.3.0's figures. Let
>   the merge end before you let writers in.
>   The full benchmark comes with 0.3.3.
>
> Try it on a copy of your data before you rely on it, and read the [known issues](#known-issues) first.

## Text to vectors, in your own program

In 0.3.1 a program that embeds Engram could name no embedder at all, so `ai.text.embed` was always refused. Now it takes this
dependency and one call:

```toml
[dependencies]
engram = { git = "https://github.com/dsamford/engram", tag = "v0.3.2" }
```

```rust,ignore
let service = "name=docs,url=http://127.0.0.1:8000/v1,space=bge-m3@1,model=BAAI/bge-m3";
let db = Database::open(Options::durable("./notes").embed_provider(service)?)?;
db.session()?.run("MATCH (n:Note) SET n.meaning = ai.text.embed(n.text, 'docs')", ())?;
```

A service, a [built-in model](./using/operations-built-in-embedder.md) or a function of your own can stand behind the name, and
nothing is downloaded by itself. [Turn text into vectors](./using/text-to-vectors.md) says which to use, and has a whole program.
A service with an `https` address needs `ca=` as well.

## New in Cypher

| you can write | read |
|---|---|
| Label expressions: `(n:Person\|City)`, `(n:!Draft)`, `-[r:!KNOWS]->` | [Patterns](./using/cypher-support-patterns.md#label-expressions) |
| A condition inside a pattern: `(p:Person WHERE p.born < 1800)` | [Patterns](./using/cypher-support-patterns.md#a-condition-inside-a-pattern) |
| `CASE x WHEN > 3 THEN …`, and several tests in one `WHEN` | [CASE](./using/cypher-support-functions.md#case) |
| `\|\|` to join strings or lists | [Operators](./using/cypher-support-functions.md#operators) |
| `FINISH`, and `OFFSET` for `SKIP` | [Clauses](./using/cypher-support-clauses.md#finish) |
| `UNION` in `EXISTS { }`, `UNION ALL` in `COUNT { }` | [Subquery expressions](./using/cypher-support-patterns.md#subquery-expressions) |
| `CALL db.labels` and `CALL db.labels() YIELD *` as a whole statement | [Procedures](./using/cypher-support-clauses.md#procedures) |
| `round` with places and a mode, `bTrim`, `trim(BOTH 'x' FROM s)`, `isNaN`, `char_length`, `toStringList`, `toBooleanList`, the hyperbolic functions, and the names `upper`, `lower`, `ceiling`, `ln` and more | [Functions](./using/cypher-support-functions.md) |
| `IS TYPED` for `IS ::` | [Type predicates](./using/cypher-support-types.md#type-predicates) |
| The length after a relationship: `-[:KNOWS]->{1,3}`, `-[:KNOWS]->+`, also with a `WHERE` or `!` inside its brackets | [Patterns](./using/cypher-support-patterns.md#a-length-after-the-relationship) |
| Repeated parts of a pattern: `((a)-[:KNOWS]->(b)){1,3}` | [Repeated parts](./using/cypher-support-paths.md#repeat-a-part-of-a-pattern) |
| `SHORTEST k`, `ALL SHORTEST`, `SHORTEST k GROUPS` and `ANY` | [Path selectors](./using/cypher-support-paths.md#ask-for-the-shortest-paths) |
| Points: `point()`, `point.distance()`, `point.withinBBox()`, stored in a property too | [Points](./using/cypher-support-types.md#points) |
| `sum` and `avg` over durations | [Aggregates](./using/cypher-support-functions.md#aggregates) |
| `COLLECT { }`, and `UNION` in `COUNT { }` | [Subquery expressions](./using/cypher-support-patterns.md#subquery-expressions) |
| `OPTIONAL CALL` | [Clauses](./using/cypher-support-clauses.md#optional-call) |
| `CALL (x) { } IN TRANSACTIONS`, `ON ERROR CONTINUE`, `RETRY`, `REPORT STATUS` | [Batches](./using/cypher-support-clauses.md#call---in-transactions) |
| Labels, types and property names from data: `(n:$(row.kind))`, `SET n[row.key] = 1` | [Names chosen at run time](./using/cypher-support-clauses.md#names-chosen-at-run-time) |
| `LOAD CSV` | [Loading data](./using/bulk-loading.md#load-csv) |
| `INSERT`, `LET` and `FILTER` | [Clauses](./using/cypher-support-clauses.md#let-and-filter) |
| `REPEATABLE ELEMENTS`, and the path modes `WALK`, `TRAIL` and `ACYCLIC` | [Path modes](./using/cypher-support-paths.md#let-a-path-repeat-itself-or-forbid-it) |
| `shortestPath()` and `allShortestPaths()` in any expression | [Shortest paths](./using/cypher-support-patterns.md#shortest-paths) |
| 45 APOC functions, where there were five, and five procedures that write | [APOC](./using/cypher-support-functions.md#apoc) |
| `normalize()` and `IS NORMALIZED` | [Strings](./using/cypher-support-functions.md#strings) |
| `CYPHER 5` or `CYPHER 25` before a statement, variables named `order` or `end`, and `1_000_000` | [Clauses](./using/cypher-support-clauses.md#cypher-and-its-options) |

What is still missing is a short table: [Gaps and differences](./using/cypher-support-gaps.md#what-is-missing).

## New in schema and administration

- **[Several databases](./using/databases.md) in one namespace:** `CREATE DATABASE harbor`, then name it in the driver or with `USE`.
- **A scheduled backup that cannot run is [tried again](./using/backup-restore.md#on-a-schedule)** within the hour, and leaves a reason to
  look up.
- **[Property types](./using/schema-constraints.md#property-types):** `REQUIRE p.born IS :: INTEGER`.
- **[Point indexes](./using/schema-indexes.md#point-indexes)** find nodes near a place or in a box.
- **A required property may be given by a later clause**, because it is checked at the commit.
- **[`SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS`](./using/administration-tenants.md#running-transactions):** see what runs,
  and stop it.
- **`SHOW FUNCTIONS`, `SHOW PROCEDURES` and [`db.schema.*`](./reference/procedures-operations.md#dbschema)** say what the server
  has and how the graph is shaped. `SHOW INDEXES YIELD createStatement` [copies a schema](./using/schema-statements.md#copy-a-schema).
- **The server says when your copy of the keys is out of date.** See
  [Back up the keys](./using/encryption-keys.md#back-up-the-keys-and-verify-the-backup).

## New in search

- **[A query language](./using/cypher-support-search.md#full-text-queries)** for full-text searches: `AND`, `OR`, `NOT`, phrases,
  `stor*` and boosts.
- **[Seven analyzers](./using/schema-search-indexes.md#analyzers)**, among them `english`, which finds `runs` for `running`.
- **[Full-text indexes over relationships](./using/schema-search-indexes.md#full-text-over-relationships)**, and `SEARCH` over
  relationships.
- **`exact` and `efSearch`** in [`engram.vector.search`](./reference/procedures-search.md#engramvectorsearch).
- **[A built-in embedder](./using/operations-built-in-embedder.md)** for occasional use, off until you name a model's folder.

## New graph algorithms

- [Node similarity](./reference/procedures-algorithms.md#engramalgonodesimilarity) and
  [k nearest neighbours](./reference/procedures-algorithms.md#engramalgoknn), which can also write their pairs as relationships
- ArticleRank, eigenvector centrality and [A\*](./reference/procedures-algorithms.md#engramalgoastarstream)
- [betweenness from a sample](./reference/procedures-algorithms.md#betweenness-from-a-sample), for graphs too large for the exact
  form
- [`keep: true`](./reference/procedures-algorithms.md#keep-a-result-over-a-restart), which keeps a result over a restart

## New for programs that embed Engram

In Rust and in C:

- [a time limit](./embedding/rust-api.md#limit-or-stop-a-statement) for a statement or a transaction, and a way to stop one from
  another thread
- [`ai.text.embed`](./embedding/rust-api.md#turning-text-into-vectors) with a function of yours, an embedding service or the
  built-in embedder
- every graph algorithm, without a server
- [backup of a running database](./embedding/rust-api.md#back-up-a-running-database), and restore, encrypted databases included
- in C: what a statement changed, transactions after given bookmarks, and all metrics as one text

## Security

**Some statements could stop the server.** A person who may send statements could write one that takes far more memory than the
statement memory limit allows, or one that ends the process. We know of no way to read or change data with them.
If authentication is off, that is anyone who can reach the port. Update if people you don't fully trust can send
statements. Until you have, let only trusted people connect.

**`ai.text.embed()` in a `WHERE` could send texts it did not need.** The text of a row that another condition had already
dropped could go to your embedding service. Now a text is sent only for a row that the conditions written before the call have
not decided. Servers with no embedding service set up are not concerned.

**A connection the server closes runs nothing more.** One last statement could still run after
`Server::close_connection` returned, a write included. This concerns Rust programs that embed Engram and close a connection
themselves. Account locks and revoked access never depended on it.

**A session allowed only to read could store new names.** A query that named a relationship type nobody had used could add
that name to the database's list of types. It changed no data. Now only a statement that writes adds a name.

## Audit export

**Records are no longer lost on the way to an export while the chain can keep them.** Three cases lost some:

- a syslog collector that was away while the server restarted, or slower than the trail
- any target out for longer than the records are kept
- an export file, when the machine lost power

Engram now keeps a record until every target has been sent it, and goes on from there after a restart.

- **There is a bound on what waits:** 1/64 of the memory the server may use, from 64 MiB to 1 GiB, and never more than a
  quarter of the free disk space. Set it with `export_unsent_max_mb` under `[audit]`. The log warns from three quarters of
  it.
- **At the bound the oldest records go**, except under a legal hold. An `export_lost` record on the chain names them and the
  target. Watch `engram_audit_export_lost_total`.
- **A collector can be sent a line twice** after a lost connection or a restart. Tell by its `seq`.

## Wrong answers

**Some results have to be computed again.** They come from a `CALL { } IN TRANSACTIONS` whose body called a graph algorithm
and also wrote. From the second batch on, the algorithm was answered from the graph as the first batch found it, and no error
was given. Each batch now sees the graph as it is.

To find such statements, search yours for `IN TRANSACTIONS` beside `engram.algo`. If their results were stored, run them again.
A body that only reads was not affected. The same holds for one statement that calls an algorithm, writes and calls it again,
but only on a server started with `--bulk-ingest`.

**Betweenness came back doubled** over an `UNDIRECTED` projection built from rows. The order of the nodes was right. Scores you
stored stay as they were until you run it again.

**`rand()` and `randomUUID()` are drawn once for each row that asks.** One draw could stand for every row, and a drawn value
could be drawn again when it was used:

```cypher
MATCH (n:Person) WHERE rand() < 0.5 RETURN count(n)
```

This could count nobody, or a quarter of them. It now counts about half. `MERGE (n:L {k: toInteger(rand() * 5)})` could
create a `k` that was already there, and no longer does. `ORDER BY rand() LIMIT 10` was right before and is unchanged.

**`round()` sends a number half way between two whole ones up**, as Neo4j's manual describes. `round(-1.5)` is `-1.0`, where
it was `-2.0`.

**Arithmetic with durations could give a wrong value.** The first case can happen with everyday values, the others only with
very large ones:

| | 0.3.1 | 0.3.2 |
|---|---|---|
| `duration('P49M') / 49`, and some other divisors, such as 98, 103 and 107 | 30 days and ten and a half hours | one month |
| `localtime('12:00') + duration({seconds: 10000000000})` | `06:12:06` | `05:46:40` |
| `duration({years: 1537228672809129302})`, or a date moved past the year 999,999,999 | a wrong value | refused as an overflow |

Results you have already stored stay as they are.

**A parameter could be overwritten** if its name was one Engram uses itself, such as `$__agg0`. The answer was then wrong.

**Two overlapping transactions could create the same thing twice.** Each looked for the same value, found none and created
it, and both succeeded. This could happen with a `MATCH` with a `WHERE` followed by a `CREATE`, and rarely with `MERGE`, for
nodes and for relationships, where no uniqueness constraint covered the value. Now the second transaction is refused with an
error that drivers retry. Single statements and managed transactions are run again by themselves.

**A uniqueness constraint did not always prevent it.** Two overlapping transactions could each `CREATE` the same value where
a node held a vector or NaN in the property as the constraint was declared. The same went for vectors themselves. On nodes
they no longer can. For relationships, see [Known issues](#known-issues).

**Duplicates made before the update stay.** Find them by grouping on the property and counting. Merge or delete them, then
declare the property unique.

**A failed statement could leave part of its writes behind** if it held `CALL { } IN TRANSACTIONS` inside another subquery or
in an arm of a `UNION`. Both are now refused before anything runs, as in Neo4j.

## Speed

**Two defaults made Engram slow, and both have changed:**

- A paged store that was loaded and then only read kept all the pieces its load left, and every read asked each of them. Now it is
  [merged in the background](#updating).
- Cached columns were read again after every commit, so queries beside a writer were slow. Now
  [they stay](./architecture/derived-structures-property-columns.md#merging-commits-into-a-column). `--no-prop-column-restamp` goes
  back. In our test a writer beside one reader committed 3% less often with it, which is within the noise of the test, while the
  reader's query took 50 ms instead of 710.

**A `MERGE` on several properties looks nodes up by the most selective one**, whatever order you write them in. So does a
`MATCH` in a statement that writes. It used the first property written:

```cypher
UNWIND $rows AS row
MERGE (x:Item {tenant: $tenant, id: row.id})
```

If every `Item` has the same `tenant`, this read the whole label for each row. It now looks up `id`, without an index of
yours. `EXPLAIN` lists the properties, and `PROFILE` says which one was taken.

**The first page of a sort is read from an index.** `ORDER BY` with a `LIMIT` reads the page from the beginning or end of
a declared index, instead of sorting every node. See [Sorting](./using/schema-indexes.md#sorting).

**Queries of several steps do less work.** Conditions are tested as soon as what they read is known. A hop to few nodes starts at
those nodes. A long list behind `IN` is looked up, not compared item by item. Nodes no cached column covers are tested in
batches. [How queries avoid work](./architecture/query-path-less-work.md) shows each with an example, and the switch that turns it off.

**Indexes serve more.** An index finds dates, times, booleans, durations, points and lists. One over several properties
serves its first two or more, and one over a relationship property is used in a pattern of one hop. See
[Indexes](./using/schema-indexes.md#more-than-one-property).

## What behaves differently

### Statements that are refused now

| statement | do this |
|---|---|
| a name made inside `EXISTS { }`, `COUNT { }` or `COLLECT { }` that is in use around it | rename the inner one |
| a `YIELD`, an `UNWIND … AS` or a column of a `CALL { }` that takes a name already in use | rename it with `AS` |
| a date or time that does not exist, such as `date('2026-02-30')`, month 13 or hour 24 | check dates that people type. To pass the end of a month, add a duration |
| a full-text query with `?`, `/`, or a `*` before or inside a word. `-word` and `name:word` now [mean something](./using/cypher-support-search.md#full-text-queries) | escape what people type, call `engram.fulltext.search`, or start the server with `--fulltext-plain-words` |
| a full-text query of more than 1,024 different words | call `engram.fulltext.search` |
| a vector search with a vector of another space than the index declares | embed the query with the index's model |
| `length()`, `nodes()` and `relationships()` of a list | for the relationships `r` of `-[r*]->`, write `size(r)` |
| `mutate` of an algorithm in a transaction that has written | run it before the first write, or after the commit |
| `EXPLAIN` or `PROFILE` of more than 512 operators | run the statement without it |
| an address of OpenBao, an identity provider or an embedding service that holds a password, or that redirects | give the credential by its own setting, and name the address that answers |
| `restore` of an unencrypted backup when it has keys | add [`--accept-unproved`](./using/backup-restore.md#keys-and-an-unencrypted-backup) |
| a statement whose types cannot fit, such as `x IN $ids` with one value in place of a list. `type_check = "off"` under `[diagnostics]` [switches this off](./using/cypher-support-gaps.md#the-type-check-before-a-statement-runs) | send a list |
| `RETURN n.a + count(*)`, where no other column returns `n.a` | return `n.a` too. For a longer expression work it out first: `WITH n.a AS a, count(*) AS c RETURN a + '-' + toString(c)` |

**In `BEGIN … COMMIT`, a missing required property fails the `COMMIT`**, not the statement. Check the commit's result too.

### Error codes that changed

If your program looks at codes, check these. Drivers retry the same errors as before, and one more: a kind of statement stopped
for memory three times in a minute is now refused for ten seconds, with an error they retry.

| what went wrong | 0.3.1 | 0.3.2 |
|---|---|---|
| a division by zero, an integer too large | `Statement.ArgumentError` | `Statement.ArithmeticError` |
| a wrong type that the text or a parameter shows, such as `toUpper(1)` | `Statement.ArgumentError` | `Statement.SyntaxError`, before anything runs |
| a wrong type found as the statement runs, such as `toUpper(n.age)` where `n.age` is a number | `Statement.ArgumentError` | `Statement.TypeError` |
| a value no property can hold | `Statement.ExecutionFailed` | `Statement.TypeError` |
| a node or relationship that was deleted | `Statement.ArgumentError` or `ExecutionFailed` | `Statement.EntityNotFound` |
| an unknown function | `Statement.SemanticError` or `ArgumentError` | `Statement.SyntaxError` |
| an unknown procedure | `Statement.NotSupported` | `Procedure.ProcedureNotFound` |
| a regular expression that cannot be read | `Statement.ArgumentError` | `Statement.SemanticError` |
| an APOC function that fails | `Statement.ArgumentError` | `Procedure.ProcedureCallFailed` |
| `DELETE` of a node that has relationships | `Statement.ExecutionFailed` | `Schema.ConstraintValidationFailed` |
| `DROP` of an index or constraint that is not there | `Statement.ExecutionFailed` | `Neo.DatabaseError.Schema.IndexDropFailed` or `ConstraintDropFailed` |

Each begins with `Neo.ClientError.` unless written out. In the library, `ErrorCode` and `ENGRAM_ERR_*` change with them. No
number has a new meaning. A stopped statement has a code of its own there, 2014.

### Scripts and programs to check

- **`verify-backup` has two new exit statuses, 4 and 5**, for backups it could not fully vouch for. Both were 0. See
  [the statuses](./using/backup-restore.md#keys-and-an-unencrypted-backup).
- **Read the columns of `SHOW INDEXES` and `SHOW CONSTRAINTS` by name.** There are more, in Neo4j's order, and `options` needs a
  `YIELD`. A trigram index is listed as `TEXT`.
- **Constraints and relationship indexes made without a name** get another name than before. Name yours if a script drops them.
- **Exports now lie in a folder for each graph.** Use the path the answer gives, not one you put together.
- **A program that lets statements through by looking for `CREATE`, `MERGE` or `SET`** does not see the five APOC procedures
  that write. Use a read-only role or a read-only transaction.
- A deny on `ai.text.embedBatch` holds for `ai.text.embed` as well.
- A role made with CREATE ROLE begins with no grants and no bindings, whatever was stored under its name.
- Dropping a graph, or destroying its keys, ends the statements and transactions on it.
- In Rust, end a `ServerConfig` you build field by field with `..Default::default()`.

### Answers and limits that changed

| | 0.3.1 | 0.3.2 |
|---|---|---|
| a paged store that has many segments, as after a large load, and is only read | stayed as it was, and every read asked each segment | is merged in the background after the start. This writes the store once more and needs its size free on the volume. If there is no room, nothing is merged and the log says so |
| cached property columns beside a writer | every commit retired them all, unless `--prop-column-restamp` was given | a commit retires none it didn't touch. `--no-prop-column-restamp` goes back |
| `--prop-column-budget-mb` | counted about half of what the cache used | counts all of it. [Raise yours](#updating) |
| `round()` of a negative number exactly half way | away from zero: `round(-0.5)` is `-1.0` | up: `round(-0.5)` is `0.0` |
| `split('abc', '')` | an empty string at each end | `['a', 'b', 'c']` |
| `toBoolean(1)` | an error | true. 0 is false |
| `point.distance()` of a value that is no point | an error | null |
| `a{2}{2}` in a regular expression | matches `aaaa` | matches `aa`, as in Java |
| `STARTS WITH`, `ENDS WITH` and `CONTAINS` beside a date, a time or a duration | an error | null |
| `degree`, `pageRank` and `relationshipCount` of a graph with self-loops, `UNDIRECTED` | count a self-loop once | twice, as a projection built from rows did |
| an algorithm over many nodes and few relationships, just under the memory limit | ran | can be refused: a node counts 24 bytes more. Raise [the limit](./reference/tuning.md#an-algorithm-is-refused-for-its-size) |
| a snapshot pin | any length | a day at most, unless `snapshot_pin_max_secs` says otherwise |
| a variable or an alias with the character U+0000 or U+0001 in its name | accepted | a syntax error. Labels, types and property names may still hold them |
| a statement that builds very large values | could take more memory than its limit | refused with the usual memory error |
| the memory a statement is counted for | without the values it copies into maps and lists | with them, so a large statement can reach its limit sooner |
| a statement that uses `rand()` in a condition, a map or a `WITH` | could use Engram's fastest paths | may take longer |
| `CALL { } IN TRANSACTIONS` inside another subquery or in a `UNION` | ran | a syntax error |
| a statement that finds nodes by `WHERE … =` and writes, while another adds one that fits | could succeed | is refused with an error that drivers retry. With `ORDER BY … LIMIT` right after the `MATCH`, a range index on the condition and a full page, only for one that would come before the page's end. See [Taking the next job from a queue](./using/transactions-retries.md#taking-the-next-job-from-a-queue) |
| a commit whose lookup found nothing, while another created that very node | could succeed | is refused with an error that drivers retry |
| audit records an export target has not been sent | go when their retention ends | stay longer, up to the bound |
| `engram_audit_export_dropped_total` | lines nobody sent again | lines still waiting at a stop, which the next start sends |
| `seq` after an audit chain is quarantined beside a syslog target | goes on | can jump by up to 200,000. A `numbers_skipped` record says why |

New metrics, among others: `engram_memory_relationship_property_bytes`, `engram_audit_export_lost_total`, `engram_audit_export_unsent_bytes`,
`engram_audit_export_unsent_max_bytes`, `engram_store_precision_tested_before_the_latch_total`,
`engram_store_precision_refused_after_rounds_total`, `engram_store_commits_that_walked_total` and
`engram_store_records_walked_by_commits_total`. Gone: `engram_store_precision_skipped_over_the_cap_total`,
`engram_store_precision_skipped_no_window_total` and `engram_store_precision_skipped_predicates_total`.

## Updating

**Make a backup first**, of the data and of its keys. Then replace the program and restart it.

0.3.2 opens the files of 0.3.0 and 0.3.1. 0.3.1 opens them again after 0.3.2 has written: going back was tried on small test databases,
in the clear and encrypted at rest. In 0.3.1 you reach the home database only.

**The first start of a database that was loaded and only read merges it once.** The server writes the store again, in the background,
and needs its size free on the volume. For 30 million nodes that took 20 minutes on a fast disk, and wrote 42 GB. The log says
`paged-compacted in …` when it is done. If a large graph you loaded into 0.3.1 has been slow to read, this may be why.

**Plan a few minutes for a large database.** With tens of millions of relationships an update took 4 to 10 minutes, and single queries
were slow for a minute or two after it.

**A role that was granted `IMPORT` keeps 0.3.1 from starting.** Revoke the grant before you go back.

**0.3.1 does not start with a configuration file that has a key it doesn't know**, such as `[load_csv]` or
`databases_per_namespace`, nor with `type_check = "refuse"`. Take those out before you go back.

0.3.1 shows the new `export_lost` and `numbers_skipped` audit records as unknown and leaves them out of
its exports. The chain still verifies. If the audit trail has an export, 0.3.2 may write such records, and 0.3.1 may then
refuse to start after an unfinished erasure.

**If you store points, 0.3.1 does not read them as points.** It reads a stored point as the list of its coordinates; written
back there, it stays a list. Points it did not write are points again in 0.3.2. A list of points is a list of lists there: its node can be read, deleted and changed in its
other properties, but that value can't be written again. If a store with points has been written by an older version, drop
and create the uniqueness constraints over points again.

[Verify the download](./using/security.md#verifying-a-release) before you run it.

**If you set `--prop-column-budget-mb` yourself, raise it when you update.** This is the memory for cached property columns.
Engram counted a cached value at 40 bytes, and it takes 80, so the cache used up to twice its budget. It now counts in full.
With the same figure the cache keeps about half as many numbers and times, and between half and nearly all of your texts:
the longer they are, the more stay.

To keep what you have now, read two metrics on the **old** version, some hours after a start:

```text
new figure = old figure + (engram_memory_property_column_bytes - engram_memory_property_column_value_bytes) / 1048576
```

This takes no more memory than before; only the count is new. If you would rather have the memory, leave your figure and
watch `engram_property_columns_let_go_for_room_total`. If it climbs, columns no longer fit, and queries read their labels
again.

**If you never set it,** the default is now a sixteenth of the memory the server may use, at most 1 GiB, where it was 512 MiB.
From 16 GiB of memory up, as many numbers fit as before, and more text. With less than 16 GiB, fewer fit. The default of
`--paged-cache-mb` goes by the memory too: a quarter of it, at most the 4,096 MiB it always was. Set either to keep the old
figure.

## Known issues

These are the ones to know before you update. [Known limits](./known-limits.md) has every one we know of, with a way round where there is one.

- **A query that filters on a property and also asks whether that property is null can return no rows**, although rows match: `MATCH (n:L) WHERE n.k = 5 RETURN n.q,
  n.k IS NOT NULL`. It happens on labels with many nodes of which few match, in earlier versions as well. Put `WITH n` before the `RETURN`. [More](./known-limits.md#answers-that-can-surprise-you)
- **Some lookups that find nothing are not protected** against another transaction that creates the same thing: those by a
  condition other than `=` or a list of values, such as a range, `CONTAINS`, or an `OR` over two properties, and, in a
  statement that only reads, those by a value taken from another row. These are examples. The full list is in
  [What can still go wrong](./using/transactions-isolation.md#what-can-still-go-wrong). Outside `--bulk-ingest`, a
  uniqueness constraint protects however the transaction looks, but for the two gaps on relationships below.
- **With `--bulk-ingest`, writes are not protected against each other**, not even by a uniqueness constraint. Use it only
  while nothing else writes.
- **A uniqueness constraint on a relationship property has two gaps.** Two overlapping transactions can still store one vector
  twice. And if the constraint was declared before 0.3.2 while a relationship held a vector or NaN in the property, they can
  store any value twice until the constraint is brought up to date.
- **A constraint declared like that, on nodes or on relationships, is brought up to date when the server starts**, but only in
  the default database, and only if no duplicates stand. If duplicates stand, remove them first, then restart the server. In
  any other database, drop it and declare it again. On nodes it protects meanwhile, but each write reads every node of the
  label.
- **Some Cypher is still missing.** See [Gaps and differences](./using/cypher-support-gaps.md).

All limits: [Known limits](./known-limits.md).
