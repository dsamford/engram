# Roadmap

This page says what is planned, what is not started, and what was considered and set aside. Read it with
[Known limits](./known-limits.md), which says what is missing today.

These are directions and not dated promises.

| status | meaning |
|---|---|
| **next** | designed, and the next work in its area |
| **planned** | a design exists and nothing is built |
| **partly built** | some of it works today, as the row says |
| **not started** | nothing is built, and the design may change |

## Security

| item | status |
|---|---|
| Column keys the client holds, so the server never sees the key or the plaintext | **next** in column encryption. It is the only form that root on the running server could not read. A [customer-held key](reference/configuration-keys.md#keystenant--customer-held-keys) is different: the server still unwraps it |
| Memory divided between tenants | **partly built**. Budgets and an estimate of statement memory are divided. Caches and connection buffers are not. See [Memory](./known-limits-access.md#memory) |
| Signed releases with a bill of materials | **written, never run**. The release workflow signs every asset, and no release has been built by it |
| Fuzzing | **first layer built**: 26 targets over the pre-login surface, the parser, the configuration file and the on-disk decoders |
| An external penetration test | **not started**. The security work is not finished until its findings are dealt with |

## Availability and durability

| item | status |
|---|---|
| Incremental backup of a paged store | **not started**. Each backup is a full copy |
| Offline export and import of a paged store | **not started**. Export from the running server instead |
| Replication: a second node, with log shipping end to end | **not started**. The part that verifies a log as it consumes it exists as a [library type](./known-limits-engine.md#the-replica-primitive) |
| Clustering, failover, leader election | **not started** |
| A change feed pushed to consumers, delivered at least once | **not started**. The feed is [queried](reference/procedures-change-feed.md) |

## Execution engine

| item | status |
|---|---|
| Fast operators for a `MATCH` whose paths share a relationship type | **next**. The multi-path chain, semijoin and count fold decline these today. The design carries the set of used relationships across a clause's paths |
| Widening what the breadth-first path operators accept | **planned**. Other shapes enumerate paths |
| Lower interpretation cost for each row of a short statement | open. It is what Engram's losses to other engines have in common |
| Factorized intermediates for projection | **planned**. Counting already works this way |
| A cache of plans | **planned**. Parsed statements are cached today. A plan also depends on data and parameters, and the engine has no separate form for one |
| Join-count statistics | **planned**. Distinct counts, common values and histograms are [built](architecture/planner.md#property-sketches); join counts are sampled |
| Batch execution of a hop against a batched adjacency reader | an untested idea, and the largest |

### Set aside

| technique | why |
|---|---|
| Worst-case-optimal joins | They win on cyclic patterns and lose on acyclic ones, which are most common here |
| Full just-in-time compilation | Deferred for this workload |
| A learned cost model as the main optimizer | Deferred for this workload |
| Execution across machines | Out of scope. One node comes first |

### Tried and not kept

These aimed at the count fold's memory access. They are listed so nobody repeats them.

| approach | why it is not in the engine |
|---|---|
| Remembering an adjacency lookup's last match | It helps one query shape and slows others |
| Sorting the fold's bindings | It makes one table's reads sequential and every other column's reads random |
| Reading ahead to warm the cache | The safe form does the whole lookup, which repeats the work it was to save |
| Prefetch instructions | They need `unsafe`, which `engram-graph` forbids |

Start from batch execution instead.

## Query language and search

| item | status |
|---|---|
| `db.schema.*` procedures | **not started** |
| Full-text analyzers: stemming, stop words, phrases | **not started** |
| Faster top-k for full-text search (block-max WAND) | **not started**. Sparse search has it |
| `SEARCH` over relationships, and filtered relationship vector search | **not started**. `db.index.vector.queryRelationships` works |
| Vector indexes persisted outside a paged store | **not started**. They are built at each start |
| Traversal and vector search across namespaces | **not started** |
| Embedding text as it is written (an index with its own embedder) | **not started**. `ai.text.embed` works in a statement |
| Sampled betweenness, eigenvector centrality, ArticleRank, A\*, similarity algorithms | **not started** |

A sparse index is not persisted by design. Building it costs the same column read that checking a stored one would.

## Protocol and operations

| item | status |
|---|---|
| A complete driver compatibility matrix | open. See [Connecting](using/connecting-drivers.md#what-has-been-tested) |
| Versioned, ordered schema migrations | **not started** |
| Performance settings in the configuration file | **not started**. They are flags and environment variables |
| A flag for every setting | open. Some [`ServerConfig` fields](./reference/server-config.md#fields-with-no-cli-flag) have none, and some cannot be reached from the server program |
| `tracing` integration, or metrics that are pushed | **not started**. Prometheus metrics are served |

## The library and the C ABI

| item | status |
|---|---|
| Publishing the crates | waits on a package name |
| A call that cancels a statement | **not started** |
| Streaming results and prepared statements | **not started** |
| Update counters in the C ABI | **not started**. The Rust library has them |
| Opening a session as a principal without credentials | **not started** |
| Language bindings above the C ABI | **not started** |
| A memory ceiling for an embedded database | **not started** |

## What is already built

These were roadmap items and work today. Each page describes one, and the test shows it working.

| area | page | a test |
|---|---|---|
| Accounts, certificates, single sign-on | [Security posture](./using/security.md) | [`single_sign_on.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/single_sign_on.rs) |
| Grants by label, type and property | [Administration](using/administration-grants.md#the-statements) | [`authorization_below_the_statement_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authorization_below_the_statement_over_the_wire.rs) |
| TLS and mutual TLS | [Configuration](reference/configuration-tls.md#tls) | [`bolt_over_tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/bolt_over_tls.rs) |
| Audit trail, legal holds, erasure | [Administration](using/administration-legal-holds.md#erasure) | [`the_audit_trail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_audit_trail.rs) |
| Rate limits | [Configuration](reference/configuration-limits.md#limits) | [`a_limited_client_is_refused_never_parked.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_limited_client_is_refused_never_parked.rs) |
| Encryption at rest and by column | [Encryption](./using/encryption.md) | [`column_encryption_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/column_encryption_over_the_wire.rs) |
| Shared namespaces | [Shared namespaces](./using/shared-namespaces.md) | [`a_cross_namespace_read_is_authorized_per_source.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_cross_namespace_read_is_authorized_per_source.rs) |
| Backup and point-in-time restore of a log | [Backup and restore](using/backup-restore.md#backup-and-restore) | [`a_backup_restores_faithfully_and_to_a_point_in_time.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_backup_restores_faithfully_and_to_a_point_in_time.rs) |
| Online backup of a paged store | [Backup and restore](using/backup-restore.md#runbook-a-paged-server) | [`a_paged_store_is_backed_up_online_and_restored_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_paged_store_is_backed_up_online_and_restored_whole.rs) |
| Commit validation, phantoms included | [Transactions](./using/transactions.md) | [`precision_locking_churn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/precision_locking_churn.rs) |
| Parallel execution with serial answers | [Concurrency](./architecture/concurrency.md) | [`parallel_fold_is_byte_identical.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_fold_is_byte_identical.rs) |
| Parquet and Arrow | [Datasets](./using/datasets.md) | [`a_dataset_round_trips_through_parquet_and_arrow.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_dataset_round_trips_through_parquet_and_arrow.rs) |
| Embedding providers | [Operations](using/operations-embedding-providers.md#embedding-providers) | [`an_embedding_provider_speaks_the_openai_shape_with_capability_tokens.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_embedding_provider_speaks_the_openai_shape_with_capability_tokens.rs) |
| The library, and serving from it | [Embedding](./embedding/overview.md) | [`a_database_is_served_over_bolt_and_stops_being_served.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_database_is_served_over_bolt_and_stops_being_served.rs) |

Vector, sparse, filtered and hybrid search, BM25 scoring, regular expressions, graph algorithms, the change feed and
point-in-time reads are built too. [Procedures](./reference/procedures.md) and [Schema](./using/schema.md) describe
them.
