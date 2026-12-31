# Release notes: 0.3

Released on 24 December 2026.

> **There is a newer release.** [0.3.2](./release-notes-0-3-2.md) fixes security faults and wrong answers, and adds Cypher.

> **0.3.1, 25 December 2026, changes one thing:** the Linux download starts on any x86-64 processor. The download of
> 0.3.0 needs one with AVX2, about 2013 and later, and ends at its start with an illegal instruction on others, and in a
> virtual machine that hides AVX2. If 0.3.0 starts for you, you need not update. The rest of this page holds for both.

Engram 0.3.0 is the first public release. This page says what is in it, how to start, what changed after the benchmark was
run, and what is missing.

## In short

Engram is a property-graph database written in Rust. It speaks openCypher over Bolt, so Neo4j's drivers connect to it.

- **Secure by default.** Clients log on, traffic between machines is encrypted, and so are the data files.
- **Many tenants on one server**, each with its own graphs, keys, roles and limits.
- **Search inside the query language**: vectors, full text, sparse vectors and hybrid ranking.
- **Built to be operated**: online backup, metrics, `EXPLAIN`, a change feed and reads of the past.
- **Embeddable** through a Rust crate and a C ABI.

[Getting started](./intro/getting-started.md) takes you from the binary to your first query.

## What is in it

### Tenants and security

| feature | read |
|---|---|
| Realms: each tenant's graphs, keys, roles and limits are its own | [Tenants](./using/administration-tenants.md) |
| Shared graphs: common data kept once, which tenants read by grant and join to their own graph in one statement | [Shared namespaces](./using/shared-namespaces.md) |
| Local accounts, client certificates and single sign-on | [Authentication and grants](./reference/configuration-auth.md) |
| Roles and grants, down to labels and properties | [Access control](./using/security-access.md) |
| TLS, with certificates that reload without a restart | [TLS settings](./reference/configuration-tls.md) |
| Encryption of the data files, and of chosen properties under keys of their own | [Encryption](./using/encryption.md) |
| An audit trail that shows if it was changed | [Audit](./using/security-audit.md) |
| Rate limits, and a share of the server for each tenant | [Limits](./reference/configuration-limits.md) |
| `profile = "production"`, which refuses unsafe settings by name | [Profiles](./reference/configuration-profiles.md) |

### Queries and search

- **openCypher**, with [what is supported](./using/cypher-support.md) and [what differs](./using/cypher-support-gaps.md)
  listed.
- **Search**: vector, full-text, sparse and hybrid, through the [`SEARCH` clause](./using/cypher-support-search.md) and
  procedures.
- **[Graph algorithms](./architecture/graph-algorithms.md)** as procedures, such as PageRank, Louvain and shortest paths.
- **`EXPLAIN` and `PROFILE`** show how a statement runs. See [Reading a plan](./architecture/planner-explain.md).

### Running a server

- **[Backup and restore](./using/backup-restore.md)**, online for a paged store, by statement or on a schedule.
- **[Prometheus metrics](./reference/observability.md)**, a health check, and response times for each kind of statement.
- **A [change feed](./reference/procedures-change-feed.md)** and [reads of the past](./reference/procedures-snapshots.md).
- **[Datasets](./using/datasets.md)**: import and export, with Parquet and Arrow files.

### In your own program

[The `engram` crate and the C ABI](./embedding/overview.md) open a database in your process. The same program can also
serve it over Bolt.

## Changed after the benchmark

> **The published figures do not include these changes.** Engram's side of
> [the comparison](./measurements/three-engines-sf3-sf10.md) was measured on a build made shortly before this release.
> Everything in this section was changed after that build and is in 0.3.0.

### Corrected answers

**The most important one is a name that holds null, used again in a pattern.** This is common after an `OPTIONAL MATCH`
that found nothing:

```cypher
MATCH (q:Queue {id: $id})
OPTIONAL MATCH (q)-[:HOLDS]->(y:Job {id: $job})
WITH y
MATCH (p)-[r:NEEDS]->(y)
DELETE r
```

When `y` is null, the last `MATCH` finds nothing, so nothing is deleted. Before the correction, the null could be read as "any
node", and a statement that writes could then change or delete more than it named: here, every `NEEDS` relationship. The
same is corrected for:

- a list of relationships that is null or empty, as in `MATCH (x)-[rs*]->(z)`;
- an end of `shortestPath` that is null;
- a name that `WITH` gave to a missing value, as in `WITH a.nick AS y MATCH (y:User)`.

These statements are corrected too. They could give wrong rows, or were refused where the table says so:

| shape | example |
|---|---|
| A node or value carried by `WITH … LIMIT 1` and used at the end of a hop | `MATCH (c:U {id: $i}) WITH c LIMIT 1 MATCH (a:U)-[:G]->(c)` |
| A variable-length walk followed by a hop of its own type, or a hop back to its start | `(a)-[:F*1..3]-(b)-[:F]-(c)` |
| A page over a count: it could have fewer rows than the `LIMIT` | `MATCH (a:U) MATCH (a)-[:F]->(b) WITH a, count(b) AS n ORDER BY a.id LIMIT 10` |
| A relationship from an earlier clause, used past the middle of a longer path between two known nodes | `MATCH (a)-[:F]->()-[:F]->()-[r]->(b)`, with `a`, `r` and `b` known |
| A walk of `*0..` over a type the graph does not hold | `(a:C)-[:NONE*0..]->(b)` |
| An existence test in a `WHERE`, when the path is walked from its other end | `MATCH (a:C)-[:R]->(c:C {k: $k}) WHERE (a)-[:S]->(:D {k: 1})` |
| `labels()`, `keys()` or `properties()` of the end of a hop, as a grouping key, in a `collect` or in a condition | `RETURN labels(b), count(*)` |
| `collect(b)` beside `count(DISTINCT b)` | `RETURN collect(b), count(DISTINCT b)` |
| A count with no grouping key where nothing matched: one row, 0 | `MATCH (a) WITH a MATCH (a)-[:R]->(b) WITH count(b) AS n RETURN n` |
| `ORDER BY` on a column that has the name of a node | `RETURN b.k AS b ORDER BY b` |
| A label on the end of a hop, where that end comes from a list | `MATCH (a)-[:F]->(b:V) WHERE b IN l` |
| A hop from a node to itself, counted | `MATCH (x:U)-[:F]->(x:V) RETURN count(x)` |
| `shortestPath` with an unnamed end or a named relationship | `shortestPath((a:L {k: 1})-[:C*]->(:L))` |
| `shortestPath` with one name for both ends. One name is one node, so two different maps find no path | `shortestPath((x:L {k: 1})-[:C*]->(x:L {k: 2}))` |
| `shortestPath` between two nodes that its own maps find, with an end read later. This was refused | `MATCH p = shortestPath((a:L {k: 1})-[:C*]->(b:L {k: 2})) RETURN b.k` |
| `COUNT { }`, `EXISTS { }` or a pattern on the far end of a hop, where an index finds the start. This was refused | `MATCH (x:A)-[:R]->(y) WHERE x.k = $k AND COUNT { (y)<--() } > 2 RETURN y.p, count(*)` |
| `elementId()` after a hop, on a graph with imported ids | `WHERE elementId(b) = $x` |

### Different speed

These can make a statement faster or slower than the benchmarked build. None of them has a published figure.

- **Three plans that needed the names of LDBC's schema are off.** They served the benchmark queries IC2, IC3 and IC11, so
  the comparison gives no figures for those three, nor for IS2, which read an index they built. A graph with LDBC's
  names now gets the same plans as any other.
- **Some statements take the general plan**, which can be slower. This is so for a first `MATCH … WITH` that hands on
  a node, a list or a path, as LDBC's IC12 does. IC12 has no
  published figure for that reason.
- **A path starts from the end you name** in more cases: an end named by `elementId()` or `id()`, and a named or
  variable-length path under a `LIMIT`.
- **A lookup under several labels**, such as `WHERE d.id = $id AND (d:Book OR d:Article)`, uses the index or uniqueness
  constraint of each label.
- **A large batch of `MERGE` costs in proportion to its rows.** A row does not read the rows before it again.

### Different behaviour

- **A statement that meets another session's delete runs again**, or tells the driver to retry. See
  [Retries](./using/transactions-retries.md#when-another-transaction-deletes-what-you-matched).
- **A paged server saves its range indexes while it is busy**, once an hour, and again as it stops. More starts can then
  load them and need not build them.
- **The log line of a slow statement says what it waited for**, such as an index being built.
- **Two switches for large graphs are new, and off by default**: `--index-build-thread` and `--gathers-in-turn`. See the
  [command line](./reference/cli.md).

## What is missing

- **Clustering, replication and failover.** Engram is one process.
- **An outside security test.** Do not expose a server to a network you do not control.
- **Full separation of tenants' memory.** One tenant's load can still affect another's.
- **Some of Neo4j's Cypher**: quantified path patterns, `point()`, `LOAD CSV`, property type constraints, and most of
  APOC. The Python driver must be version 6 or later.
- **Steady service on a small server under heavy load.** It can refuse statements for some seconds. The error is one that
  drivers retry.
- **Incremental backup.** Every backup of a paged store is a full copy.
- **Accounts created by a statement.** They are declared in the configuration file.
- **In the library**: streaming results, a call that cancels a statement, prebuilt packages, and bindings for languages
  other than Rust and C.

[Known limits](./known-limits.md) is the full list, and the [Roadmap](./roadmap.md) says what is planned.
