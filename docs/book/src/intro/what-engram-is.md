# What Engram is

Engram is a **property-graph database**. It stores nodes and relationships, each with labels or a type and with
properties, and answers questions about how they connect. Read this page to decide whether it suits you.

You talk to it in **openCypher**, over the **Bolt** protocol with the drivers you would use for Neo4j. A program can
also [open the same engine as a library](../embedding/overview.md), from Rust or through a C ABI.

It is **one process**. A single `engram-server`, or the one program that embeds the engine, owns the data directory and
serves every session. There is no cluster.

## Is it for you?

| Engram fits when you want | look elsewhere when you need |
|---|---|
| multi-hop queries over connected data | clustering, replication or automatic failover |
| a graph database with no JVM and no cluster to run | every Neo4j feature, plugin or APOC procedure |
| a graph larger than memory, from one process | a system an outside party has security-tested |
| many clients updating the same records | the best available speed on heavy analytical joins |
| the same engine as a server and inside a program | official support |
| vector, full-text and graph queries in one statement | point indexes over relationships |

## What it is good at

- **Graph traversal.** Multi-hop patterns, variable-length paths and aggregations over neighbourhoods are what the
  engine is built and measured on. Against Neo4j 5.26 Community and PostgreSQL 17, it was the fastest of the three on
  all nine LSQB pattern-counting queries at SF3, typically 53 and 7 times faster. PostgreSQL stays ahead on a set of heavy
  analytical joins, and both stay ahead on FinBench's transfer-path queries.
- **Contended writes.** When 64 clients write to one record at SF3, Engram completes 6,372 updates a second. On plain inserts
  PostgreSQL and Neo4j are ahead.
- **Standard Cypher.** 3,772 of 3,776 evaluated openCypher TCK scenarios pass. See
  [Cypher support](../using/cypher-support.md).
- **Graphs larger than memory.** [Paged mode](../architecture/paged-mode.md) reads sealed files block by block through
  a bounded cache, so memory follows what you use and not what you store.
- **Search beside the graph.** [Vector, full-text and sparse indexes](../using/schema.md) live in the engine, so there
  is no second system to keep in step.
- **Many tenants in one database.** Each tenant is a *realm* with its own graphs, keys and roles. Tenants can also read
  [shared graphs](../using/shared-namespaces.md), such as a product catalogue, and join them to their own data in one
  statement. The join is by value: a relationship never leads from one graph to another.
- **Graph algorithms.** PageRank, components, shortest paths, communities and centrality run as `engram.algo.*`
  procedures over the stored graph. A run past its size or work ceiling is refused. See
  [Graph algorithms](../architecture/graph-algorithms.md).
- **Reproducible testing.** The engine's logic reads no clock and starts no thread. The simulator supplies both, so one
  seed replays one run exactly.

[Three engines at SF1, SF3 and SF10](../measurements/three-engines-sf3-sf10.md) has the tables behind the figures above, and
says what they do not cover. They are from a build two days older than 0.3.2.

## What it is not

- **Not distributed.** There is no clustering, replication or failover. If the process stops, the database is down until
  it restarts.
- **Not tested by an outside party.** Clients authenticate, TLS protects the wire, statements are authorized down to
  labels and properties, and data is encrypted at rest. No external penetration test has been run. See
  [Security posture](../using/security.md).
- **Not a drop-in for Neo4j.** The protocol and language are shared, but some Cypher is refused and not every driver has
  been tried. See [Known limits](../known-limits.md#cypher).

The [Roadmap](../roadmap.md) says which of these are planned.

## If you know another system

| if you know | the useful difference |
|---|---|
| **Neo4j** | the same protocol and query language, in one process with no JVM and no cluster, over a different storage engine |
| **SQLite** | also one process and one data directory, and also linkable into your program. Engram has a graph model, and a network protocol when you want one |
| **RocksDB and other LSM stores** | Engram's storage works the same way: writes go to memory and a log, then to sealed immutable segments that are compacted. The graph model sits on top |
| **An in-memory graph library** | Engram is transactional and survives a restart |

[How Engram is different](./how-its-different.md) compares the designs in depth.

## Three ideas behind the design

You can use Engram without these. They explain most of its design, and
[The three decisions](../architecture/three-decisions.md) covers them.

1. **Time, randomness and scheduling are passed in.** The engine's logic does not reach for them, so a simulator can
   control them.
2. **The engine never starts a thread.** The server runs the engine on its worker threads, and gives each statement a
   pool to split work over. The simulator runs the same code with no pool.
3. **Every subsystem declares its failure points and counters.** A test that never reaches a declared state fails.

## Next

[Getting started](./getting-started.md): build it, run it and connect.
