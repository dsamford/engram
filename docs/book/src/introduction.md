# Engram

Engram is a property-graph database written in Rust. You query it in openCypher, over the Bolt protocol with standard
Neo4j drivers, or from inside your own program through a Rust crate or a C ABI.

It runs as one process that owns one data directory. A graph can be larger than memory. Clients authenticate, and data
files are encrypted, by default.

> **Before you rely on it.** No outside security test has been run, there is no replication or failover,
> and one tenant's memory is only partly kept apart from another's. Do not expose a server to a network you do not control. Read [Known limits](./known-limits.md) before you
> rely on it.

## Five minutes to a first result

1. [What Engram is](./intro/what-engram-is.md): whether it suits you.
2. [Getting started](./intro/getting-started.md): build it, run it, log in, and write something that survives a restart.
3. [Your first graph](./intro/first-graph.md): a small graph and the questions a graph database is for.

## What it does

| area | what you get | start at |
|---|---|---|
| Query language | openCypher, with 3,772 of 3,776 evaluated TCK scenarios passing | [Cypher support](./using/cypher-support.md) |
| Protocol | Bolt 5.0 to 5.8 and 6.0 | [Connecting](./using/connecting.md) |
| Transactions | explicit and autocommit, multi-writer, validated at commit | [Transactions and isolation](./using/transactions.md) |
| Durability | with a data directory, every acknowledged write is synced to disk first. Without one, everything is in memory | [Durability and recovery](./using/durability.md) |
| Graphs larger than memory | sealed segments read block by block through a bounded cache | [Paged mode](./architecture/paged-mode.md) |
| Backup | online backups of a paged store, and point-in-time restore of a log | [Backup and restore](using/backup-restore.md#backup-and-restore) |
| Indexes and constraints | range, full-text, trigram, vector and sparse indexes; uniqueness, existence and key constraints | [Schema](./using/schema.md) |
| Search | vector, full-text, sparse, filtered and hybrid search in the engine | [Procedures](./reference/procedures.md) |
| Graph algorithms | PageRank, components, shortest paths, communities, centrality | [Graph algorithms](./architecture/graph-algorithms.md) |
| Change feed and past reads | query what changed, or read the graph as it was | [Procedures](reference/procedures-change-feed.md) |
| Security | accounts, certificates, single sign-on, roles, TLS, rate limits, an audit trail | [Security posture](./using/security.md) |
| Encryption | at rest by default, and by column under separate keys | [Encryption](./using/encryption.md) |
| Several tenants | separate realms and namespaces, with separate keys | [Administration](./using/administration.md) |
| Bulk data | Parquet and Arrow import and export, and a bulk-load mode | [Datasets](./using/datasets.md), [Loading data](./using/bulk-loading.md) |
| Text to vectors | from an embedding service, a built-in model or your own function | [Turn text into vectors](./using/text-to-vectors.md) |
| Embedding | the same engine in your process, from Rust or C | [Embedding Engram](./embedding/overview.md) |

## How it fits together

The diagram shows a statement's path from a client to disk. An embedded program enters at the session, and everything
after that is the same code.

```mermaid
flowchart TD
    D["Bolt driver"] --> L["Bolt listener"]
    P["Your Rust or C program"] --> S
    L --> S["Session: login, grants, limits"]
    S --> C["Cypher parser and planner"]
    C --> G["Graph engine"]
    G --> X["Derived structures: indexes, adjacency"]
    G --> M["Versioned store"]
    X -. "built from" .-> M
    M --> W["Write-ahead log"]
    M --> F["Sealed segments"]
    S --> A["Audit trail"]
```

[Architecture overview](./architecture/overview.md) takes this further.

## Where to read next

| you are | read, in order |
|---|---|
| **An application developer** | [Getting started](./intro/getting-started.md), [Connecting](./using/connecting.md), [Cypher support](./using/cypher-support.md), [Schema](./using/schema.md), [Transactions](./using/transactions.md) |
| **An operator** | [Durability](./using/durability.md), [Operations](./using/operations.md), [the configuration file](./reference/configuration.md), [Observability](./reference/observability.md), [Tuning](./reference/tuning.md) |
| **A security reviewer** | [Security posture](./using/security.md), [Encryption](./using/encryption.md), [Administration](./using/administration.md), [Limits: access, tenancy and audit](./known-limits-access.md) |
| **An embedder** | [Embedding Engram](./embedding/overview.md), then [the Rust library](./embedding/rust.md) or [the C API](./embedding/c-api.md) |
| **A contributor** | [Architecture overview](./architecture/overview.md), [The three decisions](./architecture/three-decisions.md), [Building](./development/building.md), [Contributing](./development/contributing.md) |
| **An AI agent** | [Using this book as an agent](./intro/for-agents.md), then [the source map](./architecture/source-map.md) |

The [Glossary](./reference/glossary.md) defines the terms this book uses. The generated Rust API documentation is at
[`/api`](../api/engram_graph/index.html).

## The project in numbers

|  |  |
|---|---|
| **Measured standing** | <!-- publish:headline:BEGIN -->every query it was given was answered, but BI 17 at SF10<!-- publish:headline:END -->: fastest of the three engines on all nine pattern-counting queries at SF3. PostgreSQL stays ahead on a set of heavy analytical joins, and both others on FinBench's transfer-path queries. Measured on a build two days older than 0.3.2. See [Three engines](./measurements/three-engines-sf3-sf10.md) |
| **openCypher conformance** | 3,772 of 3,776 evaluated TCK scenarios (99.9%). CI fails if the number drops |
| **`unsafe` code** | only in the C ABI crate and in six platform files, checked by `cargo xtask unsafe-fence`. See [Memory safety](using/security-hardening.md#memory-safety) |
| **Third-party crates** | 231 in `Cargo.lock`, development dependencies included, all permissively licensed |
| **Reproducibility** | one seed gives one identical trace in two processes, checked by a gate |

[Three engines at SF1, SF3 and SF10](./measurements/three-engines-sf3-sf10.md) has the tables, the machine, the method and
what the figures do not cover. These are not official LDBC results.

If a page here promises something the code does not do, the page is wrong. Please report it.
