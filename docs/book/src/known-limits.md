# Known limits

This page lists the known issues: what Engram does not do, refuses, gets wrong, or does with a cost you should know about. Read it before you
rely on Engram, and search it when something is refused.

Each row gives the limit, then its consequence or a workaround. The [Roadmap](./roadmap.md) says which limits are
planned to go.

## The ones to check first

| limit | what it means for you |
|---|---|
| One process, with no clustering, replication or failover | Availability is "restart it". See [Availability](#availability-and-operations) |
| No outside security test | Do not expose a server to a network you do not control. See [Security posture](./using/security.md) |
| Memory is only partly divided between tenants | One tenant's load can still affect another's. See [Tenancy](#tenants-sharing-a-server) |
| Not a Neo4j drop-in | Some Cypher is refused and the driver matrix is open. See [Cypher](#cypher) |
| The default server is in memory | A restart loses everything unless you pass `--data-dir` or `--paged-dir`. See [Durability](#durability-per-mode) |
| A default install keeps its unlock key on the data's disk | A stolen disk is readable. Configure [`[keys]`](reference/configuration-keys.md#keys) |

## Answers that can surprise you

| what can happen | what to do |
|---|---|
| **A query that filters on a property and also asks whether that property is null can return no rows.** `MATCH (n:L) WHERE n.k = 5 RETURN n.q, n.k IS NOT NULL` finds nothing, although rows match. So do `IS NULL`, `MATCH (n:L {k: 5})`, a `CASE` on it, and `ORDER BY n.k IS NOT NULL`. It happens with `=`, `IN`, and, with an index, `<`, `>` and `STARTS WITH`, on labels with many nodes of which few match, so a small test doesn't show it. In every version up to 0.3.2; the fix comes with 0.3.3. Writes aren't affected | Put `WITH n` before the `RETURN`: `MATCH (n:L) WHERE n.k = 5 WITH n RETURN n.q, n.k IS NOT NULL`. Or return the property itself as well |
| **A row with nulls for a node that was just deleted.** A statement that only reads can find a node and read its properties a moment later. If another transaction deletes the node in between, the row can hold null for what was not read yet | Return a property that every node has, and skip rows where it is null. Or read in a transaction opened for reading, which sees one moment |
| **One row can show two commits.** A read sent on its own has no snapshot. A commit that lands meanwhile can be seen by later rows and not by earlier ones, and two parts of one row can come from before and after it | For one moment throughout, open a transaction for reading. See [Isolation](./using/transactions-isolation.md) |
| **A null can hide an error.** In `WHERE a AND b`, where `a` is null and `b` would fail, a row can be left out where an error would be right. No row is ever added by this | If the error matters, test for it by itself, or guard the value: `coalesce(n.x, 0) > 1 AND …`. See [Conditions](using/cypher-support-types.md#a-condition-can-guard-its-neighbour) |
| **NaN in `DISTINCT` and in grouping.** Two nodes with NaN are two groups. One node's NaN that stands in several rows can count as one group or as several, depending on how the statement is run | Leave NaN out: `WHERE NOT isNaN(n.x)` |
| **`ORDER BY` over several kinds of values** uses another order of kinds than Neo4j | Sort by the kind first, with a `CASE` of your own. Values of one kind sort as in Neo4j. [The order](using/cypher-support-types.md#order) |
| **Full-text search can be slow.** In some kinds of question it took hundreds of times as long as Neo4j, in one run | Ask for few words, and measure your own questions first. See [Full-text queries](using/cypher-support-search.md#full-text-queries) |
| **`shortestPath()` with a `WHERE` on the path can find nothing.** It and `allShortestPaths()` find the shortest path first and test the `WHERE` afterwards. If that path fails, you get no row and no error, though a longer one would pass | Put a condition on the relationships into the pattern, `[:R*..16 {open: true}]`. `SHORTEST 1` with the `WHERE` inside the pattern also works. Find both ends first, or it [can be very slow](using/cypher-support-paths.md#what-makes-a-search-slow). See [Shortest paths](using/cypher-support-patterns.md#shortest-paths) |
| **A plain read can end in a conflict beside many deletes.** The server runs it again up to eight times. Then it fails with `Neo.TransientError.Transaction.Outdated` | Run it again. The drivers' managed reads do that, and `session.run` does not |
| A sparse search, and the vector part of a hybrid search, don't see what their own transaction has written. A sparse search may return fewer than `k` just after deletes | Commit first. For vectors alone, `engram.vector.search` takes `ownWrites: true` |
| `exact: true` in a vector search compares in 32 bits first. Where vectors lie very close together, some near the end of the list may change places or be left out | Ask for a larger `k` |
| After a statement that ended in a panic while it committed, an index can miss a node | If the log shows a panic, restart the server |
| A write can be refused as outdated though nothing it read has changed, when a node is committed beside it at that moment | Use managed transactions: the driver runs it again |
| With `--bulk-ingest`, a statement that ends with an error of its own isn't told that what it wrote before stands | Use this mode only for loads you can repeat |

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
| An account needs something on the home database to log on, even if it only works in another one | Grant it a label nobody uses: `GRANT READ ON GRAPH 7/1 NODES Nothing TO clerks`. See [Several databases](./using/databases.md#who-may-do-what) |
| A session that sees only some labels or types cannot use `shortestPath`, `MERGE`, `DETACH DELETE`, `SEARCH`, `CREATE CONSTRAINT`, or most procedures | Refused by name. A session denied any property cannot use `SEARCH` either. Server-wide procedures, `engram.snapshot.run` and the exports are allowed. [Detail](./known-limits-access.md#sessions-that-see-part-of-a-graph) |
| Such a session's statements read more slowly | Every pattern is checked against what the session may see |
| `DENY READ` on a property applies to every label | You cannot hide `salary` on one label only |
| A refused write can reveal that a hidden value, name or relationship exists | Uniqueness constraints, index names and `DELETE` answer truthfully. [Detail](./known-limits-access.md#what-a-refusal-reveals) |
| Only grants the server enforces can be made | `TRAVERSE`, `GRANT EXECUTE`, and some grants below the graph are refused. [Detail](./known-limits-access.md#grants-that-cannot-be-made) |
| A delete checks the entity, not its neighbours | A role denied `WRITE` on a label can still delete a relationship to such a node, if it may write the type |
| Local accounts are declared only in the configuration file | No statement creates a user. Roles, grants and bindings have [statements](./using/administration.md) |
| Dual control compares subjects | One person holding two identities with different subjects counts as two people |
| Rate limits apply to authenticated identities | With authentication off there are none. [Detail](./known-limits-access.md#limits-on-logins) |
| An administrator's session without a graph uses the default graph's statement cache and memory | Keep the default graph free of a tenant |
| A refused commit can tell a reader with limited rights that something hidden from them has changed, never what | A graph of its own for people you don't trust |
| After `DROP`, `DESTROY KEYS` or `ENCRYPT`, answers that were already on their way to a client are still delivered | Stop clients before you destroy keys or encrypt |
| Whoever holds `DECRYPT` can have that property's text sent to an embedding provider. For an `AUDIT READS` property the record is written after the text has left | Give `DECRYPT` sparingly, deny `EXECUTE` on `ai.text.embedBatch` where it isn't wanted, and keep the provider's own log |
| The log carries a digest of texts sent to an embedding provider | Treat the log as if it held short texts |
| The answer to a tenant administrator's `DROP` can show that a backup of the server is running, not of what | None needed in most installations |
| How long an algorithm takes can give a rough sign of how much other tenants use algorithms | A server of its own for a tenant to whom that matters |
| Under gVisor, `LOAD CSV` doesn't notice a folder swapped for a link | Don't set `[load_csv] dir` under gVisor |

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
| An export target that is out for very long loses the oldest records | They wait for it past their retention up to a bound, 64 MiB to 1 GiB by default. An `export_lost` record then names what went. [Detail](./reference/configuration-audit.md#what-waits-for-an-export) |
| A kill, a crash or a power loss publishes no beacon | Records cut from the chain's end since the last beacon go unnoticed. [Detail](./known-limits-access.md#beacons) |
| While the trail is stalled, about 640 source addresses can fill the share of clients not yet logged on | Other logins are refused until the trail drains |
| With many tenants each keeping records waiting, later records of a tenant are refused under `fail_closed` | Each served tenant's first record has a place of its own |
| Each tenant may name 10,000 identities (`subjects_per_tenant`), and the table as a whole is not bounded | Size memory and disk for it. [Detail](./known-limits-access.md#the-subject-table) |
| `ERASE SUBJECT` reaches the audit trail only | Lines already exported, and the policy, keep the name |
| A legal hold blocks erasing some identities the held realm may never have recorded | Release the hold first |
| Failed-login names can be lost in a crash, or pushed out by a flood from many addresses | Their pseudonyms then resolve to no one. The trail records a loss to a flood |
| An older build reads a newer audit chain only in part, or refuses it | Do not roll back a server whose chain you need |
| The audit export passes over a record that doesn't open, without saying so | Look for gaps in the `seq` numbers of what you collected |
| If a statement ends in a panic, the audit trail can miss what it had read or exported | Look at the log for panics when you check the trail |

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
| `restore --paged-dir` of an encrypted backup does not look for the keys itself | Name them in a file under `[keys]`, and give `--config`. See [Restore a paged backup](./using/backup-restore.md#restore-a-paged-backup) |
| Every paged backup is a full copy | There is no incremental backup |
| A backup of a plaintext directory carries no MAC | Its manifest cannot be authenticated |
| Offline `export` and `import` refuse a paged directory | Use `engram.export.file` or the other [export procedures](./reference/procedures.md) on the running server |
| An export to the client is not streamed | It is held to the row budget. A file export works in chunks. [Detail](./known-limits-engine.md#exports) |
| A crash during `engram.export.file` can leave a file with no audit record | Check the export directory after a crash |
| A small server under heavy load can refuse statements for some seconds | The error is one that drivers retry. Give the server more memory, or send it less at once. See [Statements are refused for memory](./reference/tuning-memory.md#statements-are-refused-for-memory) |
| No schema migration tooling | Constraints do [build on existing data](using/schema-constraints.md#creating-one-on-a-graph-that-has-data) |
| Performance settings are flags and environment variables, and security settings are in the configuration file | The file does not hold performance settings. A library sets both by name |

### Backup and restore

| limit | consequence or workaround |
|---|---|
| `verify-backup` and a restore don't ask whether the keys hold every generation of the encrypted properties' keys. Values without theirs read as absent | Copy the keys after each rotation of a property's key. After a trial restore look at `generations_lost` in `SHOW ENCRYPTED PROPERTIES`, and read an encrypted property |
| **After a restore with keys older than the backup, removing an encrypted property isn't refused.** Values the keys can't open read as absent. The restore itself doesn't say so. `SET n.p = null`, `REMOVE n.p` and `SET n += {p: null}` then delete them for good. Writing a new value is refused | The way back is the backup, restored again with newer keys: keep it, and write nothing before. `generations_lost` in `SHOW ENCRYPTED PROPERTIES` tells whether it concerns you. See [Reopen the column keys](using/encryption-restore.md#reopen-the-column-keys) |
| **Scheduled backups are deleted by number, not by whether they open.** `--backup-keep N` keeps the newest N. After a restore with keys that are too old, the last good backup falls out after N more | Copy a good backup outside the schedule's folder, and restore one now and then to see that it opens |
| A backup isn't read back after it was written | Run `verify-backup` on each one |
| A scheduled deletion that is interrupted can leave an old backup folder that looks complete | Run `verify-backup` before you restore from a folder |
| A restore that crashes at its last step leaves a finished folder `TARGET.restoring`, which the next restore refuses | Move or delete that folder, as the refusal says. Nothing is lost |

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

Engram passes 3,772 of 3,776 evaluated openCypher TCK scenarios. In three of the four failures the TCK expects a
bare pattern used as a value to be refused, and Engram accepts it. The fourth differs on a time-zone database entry.

### Not supported

| limit | consequence or workaround |
|---|---|
| **`SHORTEST` and `ALL SHORTEST` can be very slow when the last node is described inside the pattern**, as in `(b:Person {id: $b})`. The search does not know its end, and goes on after it has found it. Between two people that took hundreds to many thousands of times as long as Neo4j in a first run, and `SHORTEST 5` ran out of memory. An upper bound does not help `SHORTEST 1` and `ALL SHORTEST`. When such a search runs out of memory, other statements can be refused for about a second too | **Find the last node first, in a `MATCH` of its own**: `MATCH (a:Person {id: $a}) MATCH (b:Person {id: $b}) MATCH p = SHORTEST 1 (a)-[:KNOWS]-+(b) RETURN p`. The search then stops when it gets there: in our test 10 to 100 times sooner. On a large graph `SHORTEST 5` can still be slow, and so can a pair with no path between them. [More](using/cypher-support-paths.md#what-makes-a-search-slow) |
| No point index over relationships | [Point indexes](using/schema-indexes.md#point-indexes) are over nodes |
| No `CREATE USER` | See [Administration](./using/administration.md) for roles and namespaces |
| 45 APOC functions and five APOC procedures | [The list](./using/cypher-support-functions.md#apoc) |
| Regular expressions have no backreferences, lookaround, atomic groups, possessive quantifiers or `\Q…\E` | Refused by name. A pattern compiling past 1 MiB is refused too. See [Regular expressions](./reference/regex.md) |
| `(?i)` uses simple case folding | `ß` does not match `ss` |
| Extended regex mode is refused only as `(?x)` | `(?ix)` is accepted, and ignores the spaces in a pattern. See [Regular expressions](./reference/regex.md#what-is-refused) |

### Indexes and search

| limit | consequence or workaround |
|---|---|
| Full-text search has [seven analyzers](using/schema-search-indexes.md#analyzers), and stems English only | No other languages, synonyms, proximity or fuzzy matching |
| **Full-text search over millions of texts beside steady writes can take minutes.** When more than 4,096 texts of an index have changed since the last search, the next search rebuilds the index first. With steady writes that can be every search | Search often enough that fewer change in between, load in batches while nobody searches, or keep the texts that change in an index of their own |
| **Declaring a uniqueness constraint on tens of millions of nodes can take longer than 15 minutes** right after a load. On 30 million it did not end in 880 s, and took 321 s once the store was merged | Let the [merge](release-notes-0-3-2.md#updating) end first. Raise the statement's [time limit](./reference/configuration-limits.md#what-one-statement-may-take-in-limits) for it, and declare it before the load where you can |
| An index keeps the scoring it was created with | An index with no recorded scoring uses term frequency. Drop and create it to change. BM25's `k1` (1.2) and `b` (0.75) are fixed |
| A range index finds booleans, durations, points and lists by `=` and `IN` alone | They have no order. A range over one reads the whole label. [Detail](using/schema-indexes.md#range-indexes) |
| An index on a relationship property serves patterns of one hop | A longer pattern reads the relationships from the nodes it starts at. [Detail](using/schema-indexes.md#on-relationships) |
| `ORDER BY` uses an index's order only for a first page | Without a `LIMIT`, past 4,096 rows, or in a transaction that may write, every matching row is read and sorted. [Detail](using/schema-indexes.md#sorting) |
| A trigram index covers one label and one string property of nodes | One non-string value under the property disables it. See [Trigram index](./reference/trigram-index.md) |
| **A trigram (text) index helps only a search whose text stands in the statement, and is built again after each new node of its label.** `CONTAINS`, `STARTS WITH`, `ENDS WITH` and `=~` with a parameter do not use it. On 200,000 nodes a build took 3 s, and the same search without the index 0.1 s | Declare one only for labels that rarely gain nodes. For text that users type, pass a parameter or use a full-text index. Never put users' text into the statement itself. See [Trigram index](./reference/trigram-index.md) |
| Full-text, trigram and sparse indexes are not persisted | They are built again at each start, or by the first query that needs them |
| A vector index is persisted only beside a paged store | Otherwise it is built at each start |
| Only a cosine vector index is searched approximately | Euclidean and `dot` indexes are scanned exactly. See [Schema](using/schema-search-indexes.md#vector-indexes) |

### Statements and transactions

| limit | consequence or workaround |
|---|---|
| **A write that changes nothing does not hold a node.** Two transactions that each only `SET n.v = n.v` both commit. In Neo4j that form is used to take a lock | To protect a node you check and do not otherwise change, write a value that really changes, such as `SET n.guard = randomUUID()`. A statement that checks a version and raises it is safe as it is |
| **A name of the outer part of a `CALL { }` body is lost behind `WITH … WHERE`.** `CALL { WITH 1 AS a, 7 AS i WITH a WHERE i > 5 RETURN a }` is refused with `variable i is not in scope`. The same lines outside a `CALL` work | Carry the name along: `WITH a, i WHERE i > 5` |
| **An aggregate added to an expression over a grouped value is refused**, as in `RETURN n.y AS y, n.y + 1 + count(*)`, with `AmbiguousAggregationExpression` | Count first, then calculate: `WITH n.y AS y, count(*) AS c RETURN y, y + 1 + c` |
| `by` cannot be a variable's name unless it stands in backticks | Write `` `by` ``, or choose another name |
| A statement estimated to need more than 3 MiB of stack is refused | For example, more than 57 `MATCH` clauses. [Table](./known-limits-engine.md#statement-size) |
| A bare node or relationship in a map projection, as in `a{.name, b}`, can be refused with `variable is not in scope`. In a few forms the node comes back without its properties, and without an error | Write `b: b`, as in `a{.name, b: b}`. A bare name that holds a plain value works |
| Batches of `CALL { } IN n CONCURRENT TRANSACTIONS` run one after another | The statement is accepted, and is no faster |
| A longer text with an aggregate in it, such as `RETURN n.city + '-' + toString(count(*))`, is refused | Work it out first: `WITH n.city AS a, count(*) AS c RETURN a + '-' + toString(c)` |
| Durations have no order | `<` between two is null, and `ORDER BY` leaves them as ties. Sort by a number that fits your data, such as `d.days` |
| A value built at run time may nest 128 deep | Refused by `MAX_VALUE_DEPTH` |
| When one side of an `AND` or `OR` decides it, the other side is still evaluated unless it contains a subquery | An error about its value is ignored, so `true OR 1/0 = 1` is true. Any other error still ends the statement. See [A condition can guard its neighbour](using/cypher-support-types.md#a-condition-can-guard-its-neighbour) |
| A managed transaction that keeps losing to other writers of the same records can give up | It ends with a `TransientError` when the driver's retry time is over. Send the write as one statement, or use a [shorter retry loop](./using/transactions-retries.md#a-retry-loop) |
| Not every condition a transaction reads is protected against new matching rows | Two transactions that each check that a row is absent, then create it, can both commit for some forms. Use a uniqueness constraint. [The forms](./using/transactions-isolation.md#conditions-that-are-recorded) |
| A uniqueness constraint on a relationship property can let one vector in twice | When two overlapping transactions store it. Constraints from before 0.3.2 can let in more. [Known issues](./release-notes-0-3-2.md#known-issues) |
| A transaction beside a busy writer builds some of what it reads | Large reads cost more there. A graph keeps at most 16 past views. [Detail](./known-limits-engine.md#transactions-beside-a-busy-writer) |

### Graph algorithms

| limit | consequence or workaround |
|---|---|
| A `mutate` result is never refreshed, and is lost at a restart unless you [keep](reference/procedures-algorithms.md#keep-a-result-over-a-restart) it | `stale` reports it. Run it again |
| No `filtered` forms of the similarity algorithms, and no weighted betweenness | A weight given to `betweenness` changes nothing |
| Every run recomputes | No incremental maintenance, and the planner does not use results |

## Databases

A namespace can hold [several databases](./using/databases.md).

| limit | consequence or workaround |
|---|---|
| No aliases | A database has one name |
| No query across databases | A statement reads one database. `USE` of another in a subquery or a part of a `UNION` is refused, and so are `graph.byName()` and `graph.byElementId()`. There are no composite databases |
| One home for everybody | It is `neo4j`. It cannot be renamed, stopped, dropped or closed to writes |
| Rights are written differently from Neo4j's | `ON GRAPH 7/1 DATABASE harbor`, not `ON GRAPH harbor`. Making databases comes with `tenant_admin`, not as a right of its own |
| `OPTIONS`, `TOPOLOGY` and `DUMP DATA` are refused | — |
| No backup of one database | A backup and a restore take the whole store |
| A change feed says nothing of databases made, dropped, stopped or changed | Run those statements on the follower yourself |

## Embedding

| limit | consequence or workaround |
|---|---|
| **An embedding service's rate limit is shared.** One tenant's use of a provider counts against every tenant that uses it | Name a provider of its own for a tenant that embeds much |
| No transaction on a second database in the library or C | Run single statements with `USE`, or use a server and a driver |
| No streaming and no prepared statements | A result is whole before its first row. Parses are cached by text |
| An embedding function of your own cannot be ended from outside | The statement stops waiting for it. A close waits until it returns |
| No language bindings above the C ABI | Write one over `engram.h` |
| `engram` and `engram-capi` are not on crates.io | Use a path or git dependency |
| A program cannot open a session as a principal by assertion | Log on with credentials |
| Client certificates do not authenticate an in-process session | They belong to a TLS handshake |
| `Database::authenticate` is throttled by account only | A program relaying users should call `Database::authenticate_from` |
| No memory ceiling for the process, and none for what one statement holds | The row budget bounds its rows, a [time limit](./embedding/rust-api.md#limit-or-stop-a-statement) its length. [Detail](./known-limits-engine.md#memory-in-an-embedded-database) |
| Databases in one process share counters, the log sink and the parallel CPU budget | They do not divide memory. Set `budget_memory_mb` on each |
| The library sets no allocator | Install one yourself in a static musl build |
| Two threads are not joined by a close | The OpenBao token renewal and a syslog audit exporter. [Detail](./known-limits-engine.md#threads-a-close-does-not-join) |
| A panic in a statement is printed on standard error by the panic hook | The session ends and the database goes on |
| A keyed offline export leaves out encrypted columns | Export them through a session holding `DECRYPT` |

## Scale

| limit | consequence or workaround |
|---|---|
| **A large load leaves the store in many pieces, and some queries are slow until they are merged.** Two statements that did not end in 880 s took about 100 s and 321 s on a merged store | After a large load, restart the server and wait for `paged-compacted` in its log before you measure or let users in. The merge runs in the background. For 30 million nodes it took about 20 minutes and wrote 42 GB, and it needs the store's size free. See [Updating](release-notes-0-3-2.md#updating) |
| **Writing beside the merge after a large load is slower**, by 32 to 43% with 8 clients in our test, and 12 to 30% with 64 | Let the merge end before you let writers in: `paged-compacted` in the log. It took 6 minutes to write 12.5 GB, and 20 for 42 GB. [Figures](measurements/three-engines-sf3-sf10.md#writing-beside-the-merge-after-a-load) |
| **A long load with `--bulk-ingest` can fill the memory.** What is loaded is written to disk only after five minutes, or once the load stands still. Until then memory grows, and then statements are refused | Add `--no-group-commit --background-write-mb-per-sec 0` for the load: it is then written as it goes. Send a refused batch again. Give the server memory for the load. See [Bulk-ingest mode](using/bulk-loading-bulk-ingest.md) |
| **One very large commit can hold up readers.** One of 40,000 nodes with 20 cached properties took about a second to publish, and readers of those properties waited for it | Write in smaller batches. See [Tuning](reference/tuning.md) |
| **Many heavy queries at once over one large label, beside steady writes, can take many times as long as one alone** | Run fewer of them at once |
| Results are built whole before they are paged | The driver's fetch size does not bound server memory. `--row-budget` does. See [Result paging](./using/result-paging.md) |
| The row budget defaults to a quarter of the process's memory at 96 bytes a row | A query past it is refused. `--row-budget 0` removes the bound |
| Parallel workers are a process-wide budget | A second concurrent analytical statement may run on one thread. Set `ENGRAM_PARALLEL_SLOTS` |
| The fastest operators apply only to some query shapes | Others take a slower, correct path. [Conditions](./known-limits-engine.md#fast-operators) |
| On a paged server, `MERGE` of a relationship between two known nodes slows down as segments collect, until its type has an adjacency table | Such lookups do not ask for the table. Walk the type once after a start. [How](./architecture/derived-structures-catalogue.md#lookups-of-one-pair-do-not-ask-for-a-table) |
| Performance is measured at SF3 and SF10 only | [Known slow cases](./known-limits-engine.md#measured-weak-spots) |

### Memory

| limit | consequence or workaround |
|---|---|
| **Values that a query lines up from cached columns aren't counted against its memory limit** | Give the columns room with a larger `--prop-column-budget-mb`, and run fewer heavy statements at once |
| **Some helper tables that a graph builds for its queries aren't released when memory runs short.** They are counted in the memory report | A restart frees them. Leave the server room beyond its limits |
| A result kept by `mutate` without `keep` stays in memory until it is dropped. Its bound is for each graph, not for the server | Drop results you no longer need with `engram.algo.result.drop`, or use `keep: true`, which can be released |
| On a server with 2 GiB, the tables of relationships alone may ask for more than fits beside the rest | Give it more memory, or run fewer heavy queries at once |
| What several workers make side by side for one clause is counted in coarse parts, so a little of it goes uncounted until the clause ends | Nothing to do on a server with room beyond its limits |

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
