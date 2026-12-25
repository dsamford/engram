# Known limits

This page lists what Engram does not do, refuses, or does with a cost you should know about. Read it before you
rely on Engram, and search it when something is refused.

Each row gives the limit, then its consequence or a workaround. The [Roadmap](./roadmap.md) says which limits are
planned to go.

## The ones to check first

| limit | what it means for you |
|---|---|
| One process, with no clustering, replication or failover | Availability is "restart it". See [Availability](#availability-and-operations) |
| No outside security test | Do not expose a server to a network you do not control. See [Security posture](./using/security.md) |
| Memory is only partly divided between tenants | One tenant's load can still affect another's. See [Tenancy](#tenants-sharing-a-server) |
| **Wrong answers:** `rand()` in a condition, a `MERGE` or a `LIMIT` | It can keep no rows, or the wrong share of them. See [Sampling with `rand()`](#sampling-with-rand) |
| Not a Neo4j drop-in | Some Cypher is refused and the driver matrix is open. See [Cypher](#cypher) |
| The default server is in memory | A restart loses everything unless you pass `--data-dir` or `--paged-dir`. See [Durability](#durability-per-mode) |
| A default install keeps its unlock key on the data's disk | A stolen disk is readable. Configure [`[keys]`](reference/configuration-keys.md#keys) |

## The detail pages

| page | what it answers |
|---|---|
| [Limits: access, tenancy and audit](./known-limits-access.md) | How logins, tenant shares and the audit trail behave at their edges |
| [Limits: encryption and keys](./known-limits-encryption.md) | What a shred, a restore, a moved directory or a Windows host does to keys |
| [Limits: engine and library](./known-limits-engine.md) | Exports, replicas, statement size, transaction views, embedding and scale in detail |

## Security

### Access

| limit | consequence or workaround |
|---|---|
| A session that sees only some labels or types cannot use `shortestPath`, `MERGE`, `DETACH DELETE`, `SEARCH`, `CREATE CONSTRAINT`, or most procedures | Refused by name. A session denied any property cannot use `SEARCH` either. Server-wide procedures, `engram.snapshot.run` and the exports are allowed. [Detail](./known-limits-access.md#sessions-that-see-part-of-a-graph) |
| Such a session's statements read more slowly | Every pattern is checked against what the session may see |
| `DENY READ` on a property applies to every label | You cannot hide `salary` on one label only |
| A refused write can reveal that a hidden value, name or relationship exists | Uniqueness constraints, index names and `DELETE` answer truthfully. [Detail](./known-limits-access.md#what-a-refusal-reveals) |
| Only grants the server enforces can be made | `TRAVERSE`, `GRANT EXECUTE`, and some grants below the graph are refused. [Detail](./known-limits-access.md#grants-that-cannot-be-made) |
| A delete checks the entity, not its neighbours | A role denied `WRITE` on a label can still delete a relationship to such a node, if it may write the type |
| Local accounts are declared only in the configuration file | No statement creates a user. Roles, grants and bindings have [statements](./using/administration.md) |
| Dual control compares subjects | One person holding two identities with different subjects counts as two people |
| Rate limits apply to authenticated identities | With authentication off there are none. [Detail](./known-limits-access.md#limits-on-logins) |

### Logins and connections

| limit | consequence or workaround |
|---|---|
| A stranger can lock out a local account from an address it has not logged on from | It stays usable at its 16 most recent addresses. Prefer certificates or single sign-on |
| Clients behind one address share its allowance of connections not yet logged on (8) and of waiting logins | A neighbour can hold them. Give tenants separate addresses, or raise `unauthenticated_per_source` |
| Each forged token naming a known subject costs a signature check | Bounded by the source's share of the authentication queue |
| One thread answers refused connections, two seconds each | Under a flood, some clients are closed without being told why |

See [Limits on logins](./known-limits-access.md#limits-on-logins).

### Tenants sharing a server

| limit | consequence or workaround |
|---|---|
| Tenants divide the row, adjacency and property-column budgets, and an estimate of statement memory; other memory is uncharged | A tenant can hold memory another needs. [Detail](./known-limits-access.md#memory) |
| A tenant is held to its share of the engine workers even when others are idle | A lone busy tenant on a server of many leaves workers idle. [Detail](./known-limits-access.md#engine-workers) |
| Past a few tenants, maintenance passes take turns | Index refreshes for one tenant can wait for another's. [Detail](./known-limits-access.md#maintenance-threads) |
| At thousands of tenants on a small host, each tenant's statement cache holds a few statements | More statements are parsed again. No setting changes it. [Detail](./known-limits-access.md#statement-cache) |

### The audit trail

| limit | consequence or workaround |
|---|---|
| **A syslog export can miss records**, at any retention | It happens when the collector is away across a restart of the server, or slower than the trail. They are not sent again, but the server's own chain keeps them. Export to a file as well: [what to do](./reference/configuration-audit.md#a-syslog-collector-can-miss-records). A fix is in work |
| A kill, a crash or a power loss publishes no beacon | Records cut from the chain's end since the last beacon go unnoticed. [Detail](./known-limits-access.md#beacons) |
| While the trail is stalled, about 640 source addresses can fill the share of clients not yet logged on | Other logins are refused until the trail drains |
| With many tenants each keeping records waiting, later records of a tenant are refused under `fail_closed` | Each served tenant's first record has a place of its own |
| Each tenant may name 10,000 identities (`subjects_per_tenant`), and the table as a whole is not bounded | Size memory and disk for it. [Detail](./known-limits-access.md#the-subject-table) |
| `ERASE SUBJECT` reaches the audit trail only | Lines already exported, and the policy, keep the name |
| A legal hold blocks erasing some identities the held realm may never have recorded | Release the hold first |
| Failed-login names can be lost in a crash, or pushed out by a flood from many addresses | Their pseudonyms then resolve to no one. The trail records a loss to a flood |
| An older build reads a newer audit chain only in part, or refuses it | Do not roll back a server whose chain you need |

See [The audit trail's limits](./known-limits-access.md#the-audit-trail).

### Encryption and keys

| limit | consequence or workaround |
|---|---|
| Encryption at rest hides values, never the graph's shape | A copy shows which ids exist and connect |
| Root on the running server reads everything | A [confidential virtual machine](using/security-deployment.md#the-running-server-and-its-host) hides it from the host only |
| A default install keeps the unlock key beside the data | `profile = "production"` refuses to run this way |
| A `--data-dir` switched to encryption keeps its older records in the clear in its log | Serve it paged, or rebuild it into a fresh directory |
| Column encryption is per property, across all labels | `email` is encrypted everywhere or nowhere |
| An encrypted column answers equality only | Ranges, prefixes, `ORDER BY`, `MIN` and `MAX` are refused to every session |
| A value computed from an encrypted property can be stored only in that property | No grant allows a copy elsewhere |
| Column keys share the tenant keys' custodian | They protect against logins without `DECRYPT`, not against the key holder |
| `ALTER PROPERTY … DECRYPT FORCE` rewrites values one by one | A concurrent read may see a value as absent |
| A shred does not reach backups of the keys taken before it | Destroy old key backups too |
| Changing the unlock does not reach an older keystore and key table copied together | Destroy such copies |
| A purge ends a `--data-dir` directory's history before it | Earlier `--as-of` points are refused. Older backups keep theirs |
| A restored or copied keys directory is caught only in part | With the built-in keystore a whole-disk rollback is not caught |
| A memory snapshot of a running server may be resumed only once | Resumed twice, both copies reuse nonces. Use disk snapshots. [Detail](./known-limits-encryption.md#restored-moved-and-copied-directories) |
| Booting a copy of a data directory in its original's place can destroy a column key the original needs | Never start both. Start the moved original before any copy |
| On Windows, some renames and permissions rest on weaker guarantees | [Detail](./known-limits-encryption.md#windows) |

See [Limits: encryption and keys](./known-limits-encryption.md).

### Shared namespaces

| limit | consequence or workaround |
|---|---|
| Nothing is traversed across namespaces | A node read from a [shared namespace](./using/shared-namespaces.md) can be returned and inspected, but not matched from or written. Join by value |
| `id()` of a node from another namespace is refused | Use `elementId()`, which names the namespace |

## Availability and operations

| limit | consequence or workaround |
|---|---|
| No clustering or failover | One process |
| No replication in service | A verifying replica exists as [a library primitive](./known-limits-engine.md#the-replica-primitive), with nothing around it |
| Point-in-time restore of a paged store cannot go below its newest sealed commit | A `--data-dir` log restores to any commit since its last purge. See [Backup and restore](using/backup-restore.md#backup-and-restore) |
| `BACKUP STORE` and scheduled backups need a paged store and authentication | Back up a `--data-dir` with `engram-server backup`. Without authentication, stop a paged server and copy its directories |
| Every paged backup is a full copy | There is no incremental backup |
| A backup of a plaintext directory carries no MAC | Its manifest cannot be authenticated |
| Offline `export` and `import` refuse a paged directory | Use `engram.export.file` or the other [export procedures](./reference/procedures.md) on the running server |
| An export to the client is not streamed | It is held to the row budget. A file export works in chunks. [Detail](./known-limits-engine.md#exports) |
| A crash during `engram.export.file` can leave a file with no audit record | Check the export directory after a crash |
| A small server under heavy load can refuse statements for some seconds | The error is one that drivers retry. Give the server more memory, or send it less at once. See [Statements are refused for memory](./reference/tuning-memory.md#statements-are-refused-for-memory) |
| No schema migration tooling | Constraints do [build on existing data](using/schema-constraints.md#creating-one-on-a-graph-that-has-data) |
| Performance settings are flags and environment variables, and security settings are in the configuration file | The file does not hold performance settings. A library sets both by name |

## Durability, per mode

| mode | flag | what a crash loses |
|---|---|---|
| In memory | *(default)* | **everything**, which the server says at startup |
| WAL-durable | `--data-dir DIR` | nothing acknowledged |
| Paged | `--paged-dir DIR` | nothing acknowledged |
| Bulk ingest | `--bulk-ingest` | **everything since the load began**. Load again |

The table is about a crash. Damage to the files is different, and a start does not report these two cases:

| damage | what a start does |
|---|---|
| A damaged record inside `engram.wal` | **Removes that record and every later one**, acknowledged writes included, and serves the rest. If you suspect the storage, [check the log before you start](using/durability.md#check-a-log-before-you-start) |
| A missing `seg-*.seg` file in a paged directory | **Serves without its rows.** Keep the files of a paged directory together. See [A missing segment file](using/durability.md#a-missing-segment-file) |

`--data-dir` and `--paged-dir` cannot be combined. `--bulk-ingest` is refused with `--data-dir` and accepted with
`--paged-dir`, where a crash loses everything written since the last spill. See
[Durability and recovery](./using/durability.md).

A data directory's lock is as good as the filesystem's file locks. Do not share a directory between machines, and
do not use NFS mounted `nolock`. On a filesystem with no file locks, an open after a crash is refused until you
remove `LOCK`.

## Cypher

Engram passes 3,769 of 3,773 evaluated openCypher TCK scenarios. In three of the four failures the TCK expects a
bare pattern used as a value to be refused, and Engram accepts it. The fourth differs on a time-zone database entry.

### Not supported

| limit | consequence or workaround |
|---|---|
| No quantified path patterns or `SHORTEST k` | Use `-[:T*1..3]->`, `shortestPath` and `allShortestPaths` |
| No `point()` values or spatial indexes | Store coordinates as numbers |
| No `LOAD CSV` | Send rows as a parameter with `UNWIND`, or [import a dataset](./using/datasets.md) |
| No property type constraints (`IS :: STRING`) | Uniqueness, existence and key constraints are supported |
| No `SHOW PROCEDURES`, `SHOW FUNCTIONS`, `SHOW DATABASES` or `db.schema.*` | See [Cypher procedures](./reference/procedures.md) |
| No `CREATE USER` or `CREATE DATABASE` | See [Administration](./using/administration.md) for roles and namespaces |
| Five APOC functions, and no APOC procedures | `apoc.convert.toJson`, `fromJsonMap` and `fromJsonList`, and `apoc.coll.min` and `toSet` |
| No relationship form of `SEARCH` | Call `db.index.vector.queryRelationships` |
| Regular expressions have no backreferences, lookaround, atomic groups, possessive quantifiers or `\Q…\E` | Refused by name. A pattern compiling past 1 MiB is refused too. See [Regular expressions](./reference/regex.md) |
| `(?i)` uses simple case folding | `ß` does not match `ss` |
| Extended regex mode is refused only as `(?x)` | `(?ix)` is accepted, and ignores the spaces in a pattern. See [Regular expressions](./reference/regex.md#what-is-refused) |

### Sampling with `rand()`

**A condition that uses `rand()` can give a wrong answer, with no error.** On 86,481 nodes this should count about
half of them, and has counted 0:

```cypher
MATCH (c:Person) WITH c WHERE rand() < 0.5 RETURN count(c);
```

A condition that names no variable is taken for a constant. It can be asked once for all rows, or twice for one row.
Threads that work side by side also start `rand()` from the same seed. The cause was found by reading the code, and by
the code it reaches these forms too:

| form | what can go wrong |
|---|---|
| A drawn value to look nodes up by: `WHERE n.k = toInteger(rand() * 5)`, `IN`, ranges, `STARTS WITH`, `id()`, a map in the pattern | One value is looked up and another is tested |
| `MERGE (n:L {k: toInteger(rand() * 5)})` | It can create a `k` that exists |
| `SKIP` or `LIMIT` by `rand()`, under `ORDER BY` | A page can come short |
| Grouping by a drawn value | The same group can be printed twice |
| `rand()` over the relationships of a path, in `EXISTS`, or in a pattern comprehension | One draw can stand for several rows |
| `rand()` on the first of two `MATCH` clauses | It is drawn for a pair of rows |

`randomUUID()` is affected only where a drawn value is looked up.

In the same test the condition was right in the `WHERE` of the `MATCH`, together with a condition on the node:

```cypher
MATCH (c:Person) WHERE c.name IS NOT NULL AND rand() < 0.5 RETURN count(c);
```

By the code, these are not affected: `rand()` in `RETURN`, `SET`, `CREATE`, `CASE`, `ORDER BY rand()`, and in list
functions over plain lists. To be safe, draw in the client and send the value as a parameter.

### Indexes and search

| limit | consequence or workaround |
|---|---|
| Full-text search has one analyzer, which splits on non-alphanumerics and lowercases | No stemming, stop words, synonyms, phrases, proximity, field boosts or fuzzy matching |
| An index keeps the scoring it was created with | An index with no recorded scoring uses term frequency. Drop and create it to change. BM25's `k1` (1.2) and `b` (0.75) are fixed |
| Without an index, `MERGE` or `MATCH` on a map of several properties looks nodes up by the first one only | `MERGE (x:L {a: $a, id: row.id})` reads the whole label for each row when every node has the same `a`. Write the most selective property first, or declare an index on it |
| A trigram index covers one label and one string property of nodes | One non-string value under the property disables it. See [Trigram index](./reference/trigram-index.md) |
| Trigram and sparse indexes are not persisted | They are built again at each start, or by the first query that needs them |
| A vector index is persisted only beside a paged store | Otherwise it is built at each start |
| Only a cosine vector index is searched approximately | Euclidean and `dot` indexes are scanned exactly. See [Schema](using/schema-search-indexes.md#vector-indexes) |

### Statements and transactions

| limit | consequence or workaround |
|---|---|
| A statement estimated to need more than 3 MiB of stack is refused | For example, more than 57 `MATCH` clauses. [Table](./known-limits-engine.md#statement-size) |
| `ORDER BY` over values of several types uses another order of types than Neo4j | Values of one type sort as in Neo4j. [The order](using/cypher-support-types.md#order) |
| `round()` sends a negative number exactly half way away from zero | `round(-1.5)` is `-2.0`, where Neo4j gives `-1.0`. For Neo4j's answer write `floor(x + 0.5)` |
| Durations have no order | `<` between two is null, and `ORDER BY` leaves them as ties. Sort by a number that fits your data, such as `d.days` |
| A value built at run time may nest 128 deep | Refused by `MAX_VALUE_DEPTH` |
| When one side of an `AND` or `OR` decides it, the other side is still evaluated unless it contains a subquery | An error about its value is ignored, so `true OR 1/0 = 1` is true. Any other error still ends the statement. See [A condition can guard its neighbour](using/cypher-support-types.md#a-condition-can-guard-its-neighbour) |
| A managed transaction that keeps losing to other writers of the same records can give up | It ends with a `TransientError` when the driver's retry time is over. Send the write as one statement, or use a [shorter retry loop](./using/transactions-retries.md#a-retry-loop) |
| Not every condition a transaction reads is protected against new matching rows | Two transactions that each check that a row is absent, then create it, can both commit for some forms. Use a uniqueness constraint. [The forms](./using/transactions-isolation.md#conditions-that-are-recorded) |
| A transaction beside a busy writer builds some of what it reads | Large reads cost more there. A graph keeps at most 16 past views. [Detail](./known-limits-engine.md#transactions-beside-a-busy-writer) |

### Graph algorithms

| limit | consequence or workaround |
|---|---|
| A `mutate` result is not persisted and never refreshed | `stale` reports it. Use `write` to keep values, or run it again |
| `stats` over a projection built from rows reports the `relationshipCount` of the whole stored graph | Use the count that [`engram.algo.project`](reference/procedures-algorithms.md#engramalgoproject) yields |
| `betweenness` over an `'UNDIRECTED'` projection built from rows is not halved | Divide the scores by 2 to compare them with a stored undirected graph's |
| Every run recomputes | No incremental maintenance, and the planner does not use results |
| No sampled betweenness, eigenvector centrality, ArticleRank, A\* or similarity algorithms | See [Graph algorithms](./architecture/graph-algorithms.md) for what exists |

## Embedding

| limit | consequence or workaround |
|---|---|
| No call cancels a running statement | It ends by itself, at its row budget, or at the statement timeout (30 minutes by default). A close cancels it after a grace period |
| No streaming and no prepared statements | A result is whole before its first row. Parses are cached by text |
| The C ABI carries no update counters | The Rust `Summary::counters` has them |
| No language bindings above the C ABI | Write one over `engram.h` |
| `engram` and `engram-capi` are not on crates.io | Use a path or git dependency |
| A program cannot open a session as a principal by assertion | Log on with credentials |
| Client certificates do not authenticate an in-process session | They belong to a TLS handshake |
| `Database::authenticate` is throttled by account only | A program relaying users should call `Database::authenticate_from` |
| No memory ceiling for the process | Only the row budget bounds a statement. [Detail](./known-limits-engine.md#memory-in-an-embedded-database) |
| Databases in one process share counters, the log sink and the parallel CPU budget | They do not divide memory. Set `budget_memory_mb` on each |
| The library sets no allocator | Install one yourself in a static musl build |
| Two threads are not joined by a close | The OpenBao token renewal and a syslog audit exporter. [Detail](./known-limits-engine.md#threads-a-close-does-not-join) |
| A panic in a statement is printed on standard error by the panic hook | The session ends and the database goes on |
| The library's `backup` and `restore` take no keys | Restore an encrypted backup with the server's `restore --config` |
| A keyed offline export leaves out encrypted columns | Export them through a session holding `DECRYPT` |

## Scale

| limit | consequence or workaround |
|---|---|
| Results are built whole before they are paged | The driver's fetch size does not bound server memory. `--row-budget` does. See [Result paging](./using/result-paging.md) |
| The row budget defaults to a quarter of the process's memory at 96 bytes a row | A query past it is refused. `--row-budget 0` removes the bound |
| Parallel workers are a process-wide budget | A second concurrent analytical statement may run on one thread. Set `ENGRAM_PARALLEL_SLOTS` |
| The fastest operators apply only to some query shapes | Others take a slower, correct path. [Conditions](./known-limits-engine.md#fast-operators) |
| On a paged server, `MERGE` of a relationship between two known nodes slows down as segments collect, until its type has an adjacency table | Such lookups do not ask for the table. Walk the type once after a start. [How](./architecture/derived-structures-catalogue.md#lookups-of-one-pair-do-not-ask-for-a-table) |
| Performance is measured at SF3 and SF10 only | [Known slow cases](./known-limits-engine.md#measured-weak-spots) |

## What is built but not reachable

`engram-objstore` (object storage), `engram-blob` (large media) and `engram-exec` (bitmap operators) are compiled,
tested and simulated. Nothing on the serving path calls them, over Bolt or in-process. They are not features. See
[Seams not yet on the serving path](./architecture/seams.md).

## In the source

| what | where |
|---|---|
| What a restricted session is refused | [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs), `hold_schema`, `hold_procedure` |
| The statement stack budget | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs), `MAX_STATEMENT_STACK_BYTES` |
| Backups of a paged store | [`crates/engram-server/src/paged_backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/paged_backup.rs), `backup_paged` |
| Documented Cypher gaps, run as a program | [`crates/engram-graph/examples/documented_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/documented_gaps.rs) |
| Paged mode survives a kill | [`crates/engram-server/tests/durability.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/durability.rs), `acknowledged_writes_survive_kill_9_in_paged_mode` |
