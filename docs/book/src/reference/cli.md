# Server CLI

`engram-server` starts a Bolt server. It also carries the operator's offline
tools: backups, keystore ceremonies, audit checks and dataset files.

```text
engram-server [ADDR] [OPTIONS]
engram-server COMMAND …
```

`ADDR` is the listen address, `127.0.0.1:7687` by default. It must be the first
argument.

```sh
# In memory, on loopback. A restart loses everything.
engram-server

# Durable, with a configuration file and a metrics endpoint.
engram-server 0.0.0.0:7687 --data-dir /var/lib/engram/data \
    --config /etc/engram/engram.toml --metrics-addr 127.0.0.1:9464

# Bigger than memory: segments on disk behind an 8 GiB block cache.
engram-server --paged-dir /var/lib/engram/paged --paged-cache-mb 8192
```

This page names every flag. `--help` prints the same list. The detail pages say how
the flags work together:

| page | answers |
|---|---|
| [Storage flags](./cli-storage.md) | which storage mode to choose, where the log goes, how background writes are paced, scheduled backups |
| [Resource flags](./cli-resources.md) | workers, logins, connections, the row budget and the memory ceiling |
| [Commands](./cli-commands.md) | each command, with examples and exit statuses |
| [Startup, refusals and exit statuses](./cli-startup.md) | what a boot refuses and when, what it prints |

> **Most of the flags are not settings.** Engram has a switch for each mechanism, so
> that a change can be measured against its own control. Those are the
> [measurement levers](#measurement-levers). To run a server you need the tables above
> them.

## Security

Security settings are read from the [configuration file](./configuration.md), never
from a flag.

| flag | type | default | effect |
|---|---|---|---|
| `--config FILE` | path | none: the [secure defaults](./configuration.md#what-you-get-without-a-file) | the configuration file. Every command that opens keys takes it too |
| `--hash-password` | switch | | Read a password from standard input, print its argon2id verifier for an [`[[auth.local]]`](./configuration-auth.md#authlocal--local-accounts) account, and exit |
| `--verify-keystore-backup FILE` | path | | Prove that a backed-up keystore recovers every live key, and exit. See [Verify a keystore backup](./cli-commands.md#verify-a-keystore-backup) |

## Storage modes

See [Storage flags](./cli-storage.md).

| flag | type | default | effect |
|---|---|---|---|
| `-d`, `--data-dir DIR` | path | none: in memory | durable, with the data resident in memory. Every acknowledged write is synced first, and a restart replays `DIR/engram.wal` |
| `--paged-dir DIR` | path | none | durable, and bigger than memory: segments are files read block by block, behind the same write-ahead log. Excludes `--data-dir` |
| `--paged-cache-mb N` | MiB | a quarter of the memory, at most `4096` | the block cache's budget with `--paged-dir`. See [Sizing the block cache](tuning-memory.md#sizing-the-block-cache) |
| `--wal-dir DIR` | path | beside the segments | paged only: keep the write-ahead log in `DIR`, best on a device of its own |
| `--accept-lost-log` | switch | off | paged only, for one start: take the segments without their log. **Writes in the log after the last checkpoint are lost.** See [When the log does not match](./cli-storage.md#when-the-log-does-not-match) |
| `--seal-wide-records-in-chunks` | switch | off | paged, encrypted at rest: seal a record wider than 16 KiB in 8 KiB chunks, so a read of a few properties opens only the chunks that hold them. **A build from before this flag cannot read such a record** |
| `--bulk-ingest` | switch | off | load mode: writes skip the commit log, so a crash is recovered by loading again. Refused with `--data-dir`. See [Bulk loading](./cli-storage.md#bulk-loading) |

## Operator knobs

### Listeners and the process

| flag | type | default | effect |
|---|---|---|---|
| `--max-connections N` | count, at least 1 | `512` | connections served at once. See [Connections](./cli-resources.md#connections) |
| `--read-timeout-secs N` | seconds, `0` = never | `300` | close a connection that has sent nothing for N seconds, with no statement of its running and nothing it sent waiting. `0` is a [weakened default](./configuration-profiles.md#weakened-defaults) |
| `--max-message-mb N` | MiB, 1 to 1,024 | `64` | the largest Bolt message a client that has logged on may send. A larger one closes its connection. Raise it to write a node whose properties together are larger. Before `LOGON` the limit is 64 KiB whatever this says |
| `--metrics-addr ADDR` | `host:port` | off | serve Prometheus metrics at `/metrics`, `ok` at `/healthz` and each statement shape's response times as JSON at `/statement-shapes`. `/healthz` answers 503 with the reason once the write-ahead log has refused a write or the database is poisoned. No authentication: refused off loopback unless [`allow_plaintext`](./configuration-tls.md#transport) is set. See [Observability](./observability.md) |
| `--service` | switch | off | Windows only: run as a service, started by the service control manager. See [Running as a Windows service](./cli-startup.md#running-as-a-windows-service) |
| `--embed-provider SPEC` | `name=…,url=…,space=…,model=…[,…]`, repeatable | none | an embedding provider that `ai.text.embed` calls by `name`. See [Embedding providers](#embedding-providers) |
| `--embed-builtin DIR` | a folder | off | answer `ai.text.embed(text, 'builtin')` in this process, with the model in `DIR`. A file that is missing or not the known one refuses the start. See [The built-in embedder](../using/operations-built-in-embedder.md) |
| `--embed-builtin-own DIR` | a folder | off | the same with [a model of your own](../using/operations-built-in-embedder.md#a-model-of-your-own). Not beside `--embed-builtin` |
| `--embed-builtin-length N` | count | the model's | with `--embed-builtin-own`: cut each vector to its first `N` numbers, where the model allows it |

### Workers, logins and memory

See [Resource flags](./cli-resources.md).

| flag | type | default | effect |
|---|---|---|---|
| `--workers N` | count, at least 1 | one per CPU available to the process | engine workers: how many statements run at once. Overrides `ENGRAM_SERVER_WORKERS` |
| `--standby-workers N` | count, `0` = none | as many as `--workers` | extra workers called when a statement has run 3 ms while a session waits and no worker is idle |
| `--query-parallelism N` | count | `ENGRAM_QUERY_PARALLELISM`, else every CPU available | threads one statement may use. Below 2, statements run on one thread |
| `--auth-threads N` | count | `2` | threads that verify `LOGON` credentials. `0` verifies on the engine workers, a weakened default for measurement only, refused under `"production"` |
| `--auth-queue N` | count | `64` | `LOGON`s that may wait for an authentication thread. One more is refused at once. `0` lets none wait |
| `--resident-graphs N` | count | `1024` | graphs held open that no session is using |
| `--row-budget N` | rows, `0` = unlimited | derived from the memory ceiling | rows one query may materialise before it is refused |
| `--memory-max-mb N` | MiB, `0` = no ceiling | the memory the process may use | the memory ceiling for the whole process |
| `--statement-cache N` | statements, `0` = off | `1024` | parsed statements cached for each tenant's namespace. See [The statement cache](./cli-resources.md#the-statement-cache) |

### Sealing, compaction and background writes

See [Pacing background writes](./cli-storage.md#pacing-background-writes).

| flag | type | default | effect |
|---|---|---|---|
| `--seal-after N` | versions, at least 1 | `65536` | seal the write tail into an immutable segment at N versions. Reads of a non-empty tail take the latch writers hold |
| `--compact-after N` | segments, at least 2 | `8` | compact the sealed segments once there are N. A read walks every segment, so this bounds a point read. A paged store is held to it also while nothing is written |
| `--compact-every S` | seconds, at least 1 | off | paged only: the longest time between compactions while there is more than one segment |
| `--compact-fold-percent P` | percent | `25` | paged only: while the segments since the last full compaction hold less than P% of its bytes, merge them alone. Past it, fold everything into a new base. A history purge and tombstone density fold whatever the share. `0` folds every time |
| `--background-write-mb-per-sec N` | MB/s, `0` = unpaced | `64` | paged only: the rate segments and sidecars are written at |
| `--background-sync-mb N` | MiB, `0` = at the end of each file | `32` | paged only: how often a bulk background write is synced |
| `--range-sidecar-every-secs N` | seconds, `0` = only at rest | `3600` | paged only: write each declared range index's file again once it is N seconds old, even while its graph is written to. The next start can then load it after a kill. See [Sidecars](../architecture/paged-mode-sidecars.md#writing-range-index-files) |
| `--maintenance-tick-secs N` | seconds, at least 1 | `5` | the maintenance thread's tick |

### Scheduled backups

Paged only, with authentication on. See
[Scheduled backups](./cli-storage.md#scheduled-backups).

| flag | type | default | effect |
|---|---|---|---|
| `--backup-dir DIR` | absolute path | no schedule | back the store up into `DIR/engram-<UTC moment>`, as `BACKUP STORE` does |
| `--backup-every SECS` | seconds, at least 60 | `86400` | the time from one round to the next |
| `--backup-keep N` | count, at least 1 | `2` | complete backups kept, newest first |
| `--backup-reserve-mb N` | MiB, `0` = none | the larger of 5% of the volume and 20 GiB | what `DIR`'s volume keeps free after a round's copy |

### Transactions and the change feed

| flag | type | default | effect |
|---|---|---|---|
| `--no-precision-locking` | switch | validation is on | stop validating each transaction's node patterns, and the relationships it walked, against what committed since its snapshot. On, a commit over a phantom aborts with a retryable error, for the [conditions that are recorded](../using/transactions-isolation.md#conditions-that-are-recorded). Off, isolation is read committed with read-set validation. `--precision-locking` names the default |
| `--autocommit-retries N` | re-runs | `4096` | how many times an autocommit statement that lost a race is run again before it is answered `Neo.TransientError.Transaction.Outdated`, which drivers retry |
| `--id-reservation N` | ids | `256` | ids a session reserves with each durable counter write. `0` and `1` write once for each entity. Ids stay dense within a run, and a restart leaves the unused tail as a gap |
| `--cdc-retain N` | log entries | `0` | commit-log entries kept in memory when the log is released, so a change-feed consumer (`db.cdc.query`) can resume from up to N back. About 150 bytes an entry. `0` releases everything already durable |
| `--keep-full-log` | switch | off | keep the whole in-memory commit log, about 150 B per version and growing. Needed by a [change-feed](procedures-change-feed.md) or replication consumer that reads further back than `--cdc-retain`. Under `--paged-dir` a restart keeps the history from the last spill on. A history purge (a shred's, a dropped namespace's) drops what was kept before it |
| `--expand-truncation` | switch | off | honour LDBC FinBench's `truncationLimit` parameter: follow only that many edges out of each node on a variable-length hop, ranked by `truncationProperty` (default `timestamp`), most recent first unless `truncationOrder` names an ascending order. **It changes answers.** Without it those parameters do nothing |

### Derived-structure thresholds

Change these only with a measurement in hand. See
[Derived structures](../architecture/derived-structures.md).

| flag | type | default | effect |
|---|---|---|---|
| `--refresh-after-writes N` | commit stamps, `0` = on the tick only | `8192` | how often the maintenance pass refreshes derived structures. A Bolt write statement is about three stamps |
| `--refresh-pass-rows N` | rows, `0` = unbounded | `250000` | rows one refresh pass may re-read, over every graph. Each tenant is sure of an equal share, divided among its graphs by what each wants, and what one tenant leaves goes to the passes that start after it. A pass rebuilds at most one structure for each tenant |
| `--adj-overlay-fold N` | rows, `0` = every repair | `4096` | overlay rows a repaired adjacency table may carry before it is folded. While there is an overlay, every hop pays a map lookup |
| `--degree-table-after N` | probes, `0` = at once | `1024` | adjacency probes tolerated in one epoch before a degree table may be built. Every relationship write restarts the count, so under a write stream it may never be reached |
| `--members-bitmap-after N` | probes, `0` = never | `4096` | probes before label membership is answered from a presence bitmap |
| `--range-fold-at N` | entries, `0` = the built-in 4096 | `4096` | overlay entries past which a range index is folded into a new base. A reader folds only past 16 times N. A larger N gives fewer folds at the same cost each, paid for by range reads over a larger overlay |
| `--index-build-thread` | switch | off | a thread builds an undeclared index of more than 50,000 records, so the build goes on if the statement that asked for it is stopped. See [Seeks](../architecture/indexes-seeks.md#properties-you-did-not-declare) |
| `--gathers-in-turn` | switch | off | a label's columns are read once and the statements that want them wait, instead of each reading the label for itself. See [Property columns](../architecture/derived-structures-property-columns.md#reading-a-label-in-turn) |
| `--term-cache-max N` | indexes, `0` = every one the graph declares | `0` | full-text term indexes each graph holds at once. At the number, the one asked for longest ago is let go of and rebuilt at its next query |

### Diagnostics

| flag | type | default | effect |
|---|---|---|---|
| `--statement-growth-report MODE` | `gated`, `exact`, `off` | `gated` | whether a statement that grows the process's memory by 32 MiB or more is named in the log, by its shape. `gated` asks only a statement that ran a millisecond or more, from a sample at most 100 ms old, so growth in the 100 ms before it can be counted as its own. `exact` reads the memory before and after every statement, at two reads each |
| `-h`, `--help` | switch | | Print the usage text and exit |
| `-V`, `--version` | switch | | Print the version and exit |

### Embedding providers

`--embed-provider` takes comma-separated `key=value` pairs. A spec that cannot be used
refuses the boot. See [Operations](../using/operations-embedding-providers.md#embedding-providers).

| pair | required | default | meaning |
|---|---|---|---|
| `name` | yes | | the name `ai.text.embed` calls it by |
| `url` | yes | | `https`, or `http` to loopback |
| `space`, `model` | yes | | the embedding space, and the provider's model |
| `ca` | with `https` | | the PEM file `url` is verified against |
| `key`, `secret` or `bearer` | at most one, and none only on loopback | | a file: a 32-byte capability key in hex, a service secret a key is derived from, or a static bearer token |
| `label` | with `secret` | | the label the key is derived under |
| `timeout-ms` | | `10000` | the longest a request may take |
| `batch` | | `64` | texts in one request |
| `inflight` | | `8` | requests out at once |
| `rate` | | `500` | texts a second |

## Command options

These belong to the [commands](./cli-commands.md), not to the server.

| option | taken by | effect |
|---|---|---|
| `--config FILE` | every command | the configuration whose keys and audit trail are used |
| `--data-dir DIR` | every command | the data directory acted on, or the one whose generated keystore holds the keys |
| `--paged-dir NEWDIR`, `--wal-dir DIR` | `restore` | restore a paged backup into `NEWDIR`, its log in `DIR` |
| `--wal-dir LOG` | `keystore` | the separate log directory whose filesystem unlock material must not share |
| `--out FILE` | `backup`, `export`, `open-export` | the file to write |
| `--from FILE` | `restore` | the backup to restore |
| `--accept-unproved` | `verify-backup`, `restore` | take an unencrypted backup though keys are given |
| `--figures` | `verify-backup` | print a line for each paged backup from its manifest, and verify nothing. Takes no `--config`, `--data-dir` or `--accept-unproved` |
| `--as-of TS` | `restore`, `export` | only what was committed at or before the commit timestamp `TS`, never half a transaction |
| `--label L` | `export`, `import` | the label written or loaded |
| `--props a,b` | `export` | the properties written. Every property by default |
| `--format F` | `export` | `parquet` (the default) or `arrow` |
| `--in FILE` | `import` | the Parquet or Arrow file to load |
| `--plaintext` | `import` | accept that a directory holding no data is written in the clear |
| `--beacons FILE` | `audit` | the chain's beacon file |
| `--keystore`, `--split`, `--share-dir`, `--unlock`, `--to`, `--target-config` | `keystore` | see [Keystore commands](./cli-commands.md#keystore-commands) |

## Measurement levers

**These are not production settings.** Each switches one mechanism so that the
difference can be measured against its own control, in the same window on the same
host. Several make the server slower. Unless a row says otherwise the mechanism is on
by default, the flag turns it off, and the answers are the same either way.

### Tenancy and audit levers

Each of these is a [weakened default](./configuration-profiles.md#weakened-defaults),
and is refused under `profile = "production"`.

| flag | effect |
|---|---|
| `--no-realm-worker-share` | engine workers take sessions by arrival alone, so one tenant's sessions can hold every worker |
| `--realm-worker-reserve N` | off by default. Replaces the uniform share of the workers: a free worker is kept for each tenant with nothing running, up to N. Refused under any profile at `0`, or beside `--no-realm-worker-share`. See [`realm_worker_reserve`](./server-config.md#realm_worker_reserve) |
| `--no-audit-aggregation` | the audit trail records every repeated refusal on its own and charges none to its session's share, so a flood of failed logins can fill the trail's queue |

### Commits and storage levers

| flag | effect when given |
|---|---|
| `--no-group-commit` | sync once for each write instead of once for each batch. Slower under concurrent writers |
| `--no-tail-copyout` | a span read holds every tail latch while it merges a window, which excludes every writer, instead of copying the rows out one shard at a time |
| `--no-guard-exemption` | two relationship writes that touch one node abort each other |
| `--no-constraint-epoch-cache` | probe the schema-epoch key on every constrained write. Until the first constraint exists the probe descends every sealed segment |
| `--no-background-compaction` | paged only: compact on the thread that spills, so nothing spills until it returns. A full compaction of a large store takes minutes |
| `--no-block-returns` | the block cache keeps no sampled record of blocks it let go of and read again. What it caches is the same |

### Refresh and repair levers

| flag | effect when given |
|---|---|
| `--no-derived-refresh` | the maintenance thread refreshes nothing, and the next reader that needs a structure brings it up to date. The `range-fold` and `adjacency-build` threads do not run either |
| `--no-split-maintenance` | the refresh runs at the tail of the storage thread's loop, so it cannot start until a spill or a compaction returns |
| `--no-bounded-derived-repair` | the refresh hands out its row budget first come, first served and takes one repair whole, instead of sharing the budget and stopping each repair at its share |
| `--no-cheap-repair-pricing` | the refresh prices a repair by walking its whole change set under the writers' lock, instead of reading the logs' lengths |
| `--no-adjacency-takes-unneeded-membership-half` | adjacency repairs take half of a graph's rows even when membership needs none of the other half |
| `--no-unmetered-members-catch-up` | a membership catch-up is charged to the pass's row budget and deferred when it does not fit. A label deferred until its log overflows is rebuilt whole |
| `--no-catch-up-allowance` | with graphs of more than one realm held, a realm's pass takes every catch-up its logs cover, instead of at most 262,144 entries |
| `--no-lazy-stale-serve` | a single-node reader repairs the whole change set, instead of asking whether its own node changed |
| `--no-adj-change-filter` | answer that question under the change log's lock, instead of with one atomic load |
| `--no-single-node-stale-walk` | a reader whose node changed repairs the table, instead of reading its own node from the store. Worth trying on a high-degree corpus: the default pays the node's degree, this pays the change set |
| `--single-flight-repair` | off by default. Readers queue so that a stale table is repaired once between them. It removes duplicated work, makes readers wait on one lock, and measured slower |
| `--amortised-reader-repair` | off by default. A single-node reader repairs a stale table up to the change log's capacity (262,144 rows), instead of declining past 8,192 and reading its own node |
| `--no-deferred-reader-fold`, `--no-deferred-range-fold`, `--no-deferred-members-fold` | a reader that catches up an adjacency table, a range index or a label's membership folds it on the query thread, one pass over the whole structure, instead of leaving the fold to a background thread |
| `--no-range-fold-thread` | the maintenance pass takes a range-index fold one step each time it runs, instead of the `range-fold` thread taking the steps in a row |
| `--no-adjacency-build-thread` | a reader builds an adjacency table on its query thread while others wait, instead of asking the `adjacency-build` thread and reading the store meanwhile. At SF10 a rebuild is a walk of minutes |

### Index and search levers

| flag | effect when given |
|---|---|
| `--no-property-seek` | an anchored `MATCH` scans its label instead of seeking a range index |
| `--no-label-scoped-indexes` | a property index covers the whole partition instead of its label |
| `--no-undeclared-map-seek` | a writing statement whose start has several keys, none declared (`MERGE (t:Tally {owner: $o, day: $d})`), walks the label instead of seeking the key that names the fewest nodes |
| `--no-ordered-range-seek` | a numeric range on a declared key is judged row by row over the label |
| `--no-range-bound-window` | a key bounded twice (`>= $from AND < $to`) has each bound probed alone, instead of the one window they leave |
| `--no-exists-semi-seek` | a correlated `EXISTS` runs the general matcher for each row, instead of one planned seek |
| `--no-sought-rows-from-columns` | each id a seek finds is read as a record, instead of from cached columns that are current |
| `--no-trigram-indexes` | `=~`, `CONTAINS`, `STARTS WITH` and `ENDS WITH` scan their label instead of seeking a trigram index |
| `--no-relationship-indexes` | makes no index over relationship properties. A pattern that says a value of one reads every relationship of its type |
| `--composites-of-strings-alone` | off unless given. An index over several properties holds only nodes whose values are all strings, and is used by all of its properties together. Takes less memory |
| `--no-ordered-page-behind` | a page of an `ORDER BY` with a `LIMIT`, sorted by a property of the pattern's last node, takes every row first, instead of gathering part of the rows at a time or walking an index, whichever costs less |
| `--no-bm25` | a BM25 full-text index is answered by a scan. The scores are identical |
| `--no-bm25-by-default` | a new full-text index is stamped for term-frequency scoring. **Its scores differ.** Existing indexes keep the scoring recorded when they were created |
| `--fulltext-plain-words` | off unless given. A full-text query under Neo4j's procedure names and `SEARCH` is read as plain words, not in the query language. For clients that pass on what people type |

### Planning and matching levers

| flag | effect when given |
|---|---|
| `--no-planner-statistics` | price inline property maps as point lookups, instead of by per-property sketches (see `engram.stats.property`). `--planner-statistics` names the default |
| `--no-hop-from-relationships` | a hop whose start has no label and no seek walks labels, or every node, instead of the relationships of its types where those are fewest |
| `--no-bound-end-seek` | in a transaction that can write, a hop with one end bound walks every relationship of that node, even where a seek on the other end names fewer nodes. By default the hop reads only the pairs between the two, once the bound node has more than 256 relationships on that side |
| `--no-rel-seed-table-ask` | a read of every relationship of named types reads the store's whole out side, unless a table of the types happens to be held |
| `--no-hop-membership-contains` | a hop's label filter materialises the whole label for each snapshot, then searches it |
| `--no-hop-count-memo` | every labelled cardinality estimate walks the smaller label again |
| `--no-rel-predicate-pushdown` | an `all(x IN …)` predicate over a variable-length path filters finished paths, instead of refusing an edge as it is walked |
| `--path-estimate` | off by default. Choose which end of a path of three or more hops, both ends bound, to start from by an estimate of the whole path. It helps some shapes and costs others |
| `--no-few-far-ends` | a hop to a small label, or to nodes its `WHERE` names by a key, walks every relationship, instead of starting at those nodes |
| `--no-list-prelude` | a list that the first clause collects, and the rest reads only with `IN`, is made while the whole runs, instead of first |
| `--no-order-peak-search` | the count-only reorder keeps its greedy order, which scores only the next step |
| `--no-prefix-streaming` | a read-only statement with a procedure `CALL` in the middle runs every clause on the materialising loop |

### Reading and projecting levers

| flag | effect when given |
|---|---|
| `--no-writer-column-filter` | a writing statement reads every member of a label it walks, instead of testing members from the label's columns first |
| `--no-writer-clause-scan` | a writing clause that joins a label to its rows by an equality tests the label once a row, instead of reading it once |
| `--no-seed-filter-by-conjunct` | a start is filtered from columns by every conjunct of its `WHERE` or by none, instead of by those the column evaluator takes. One statement is answered with the filter by conjunct and refused without it: see [Three-valued logic](../using/cypher-support-types.md#null) |
| `--no-stage-conditions-early` | the conditions of a later stage (`MATCH … WITH … MATCH … WHERE …`) are tested after its last hop, instead of as soon as what they read is bound |
| `--no-column-in-lookup` | a column tested with `IN` against a constant list that is not all strings is compared with each item, instead of looked up in the sorted list |
| `--no-judged-by-batches` | nodes of a walk that no cached column covers are tested one at a time, instead of a batch at a time |
| `--no-staged-conjuncts` | every conjunct is evaluated over every member, instead of only over those the earlier ones left |
| `--no-bind-at-the-breaker` | a stage binds everything its start is read for at every candidate, instead of leaving what only later stages read until rows reach them |
| `--no-windowed-expansion` | a fixed hop expands an adjacency of more than 4,096 entries all at once, instead of a window at a time |
| `--no-subquery-end-gather` | a subquery hop over a label past the whole-label ceiling reads one record for each end node, instead of gathering the nodes it reaches |
| `--whole-label-read-max N` | the label size past which a whole-label column read is declined. Default 262144. `0` keeps the default |
| `--match-start-chunk N` | start candidates a writing statement's matcher carries at once. Default 4096. `0` carries every candidate and tests the `WHERE` afterwards, which can hold every candidate row in memory |
| `--wide-column-mb N` | how large a property's column may be before a page of at most 1,024 rows reads the property for its own rows only. Default 64 MiB, judged from the mean of 16 sampled members. `0` counts every column wide |
| `--no-index-order-page` | the first page of an `ORDER BY` with a `LIMIT` sorts every node, instead of being read from an index. [When it applies](../using/schema-indexes.md#sorting) |
| `--index-order-page` | the default, and need not be given |
| `--no-agg-topk` | `ORDER BY` with `LIMIT` over groups projects every group, then truncates |
| `--no-distinct-by-alias` | a `DISTINCT` over a hop, ordered by the names of its items, is answered row by row, instead of from columns |
| `--no-sorted-distinct-ids` | the distinct ids of a group of rows go through a tree and are not charged to the statement, instead of being sorted in one list and charged |
| `--no-sorted-keys` | distinct and joined rows are found by a tree of keys, instead of by sorting where many of them differ by one or two nodes |
| `--no-const-projection-fold` | `MATCH … RETURN <constants>` enumerates the pattern, instead of using the match count |

### Property-column cache levers

| flag | effect |
|---|---|
| `--prop-column-budget-mb N` | the cache's budget. Default: a sixteenth of the memory the server may use, at most 1,024. `0` turns the cache off |
| `--prop-column-round-members N` | a read that finds a commit publishing waits again once for every N of the column's members, at most four times, before it walks the label. Default 65536. A round whose wait runs out costs milliseconds and a narrow label's walk about 1.6 µs a member. `0` waits once |
| `--no-wait-by-price` | a statement that meets a commit being published walks its label at once, instead of waiting for the commit at most as long as the walk would take |
| `--no-column-work-outside-lock` | a column is lined up with its label's nodes, or freed, under the cache's lock, so every short read and commit of the graph waits |
| `--no-prop-column-epoch-currency` | any commit retires every cached column, instead of only one that moved the column's own label or property |
| `--no-prop-column-restamp` | every commit retires every cached column, so that beside a writer each query reads its labels again, instead of keeping the columns a commit did not touch. `--prop-column-restamp` names the default. Giving both is refused. See [what the tests cover](../architecture/derived-structures-property-columns.md#what-the-tests-cover) |
| `--no-prop-column-fold` | a commit that touched a column retires it, instead of noting the nodes to read again. No effect with `--no-prop-column-restamp`. Past [half of the label changed](../architecture/derived-structures-property-columns.md#when-a-column-is-still-retired), or an eighth where the values must be read, the column is retired either way |
| `--walk-note-age-ms N` | how long the server remembers that a column walk gave up at its statement's memory share. Default 600000, ten minutes. `0` keeps no note |

### Count and parallelism levers

| flag | effect |
|---|---|
| `--no-count-fold` | a `count(*)` over a chain expands every hop, instead of folding its tail into a weight |
| `--no-count-fold-memo` | a variable's level is computed again at every visit |
| `--no-fold-child-order` | a variable's folded children run in pattern order, not the most selective first |
| `--no-count-only-reorder` | a `count(*)` pattern's hops run in the order written |
| `--no-fold-hoisted-close` | a fold's closing hop probes the adjacency table each time, instead of a sorted copy of the bound node's row |
| `--fold-hoist-after N` | probes before that row is copied. Default 8. `0` copies at the first |
| `--no-fold-symmetry-breaking` | enumerate every order of interchangeable variables, instead of one order times the factorial of their number |
| `--no-directed-bound-probe` | a directed closing hop reads the enumerated node's row, a different one each time, instead of the bound node's |
| `--no-adj-snap-memo` | every adjacency probe rebuilds its table key and looks it up again |
| `--no-parallel-group-fold` | fold every columnar group-by on one thread. By default `count`, `count(DISTINCT …)`, `collect`, `min` and `max` fold across the query pool, and a float `sum` or `avg` does not. `--parallel-group-fold` names the default |
| `--no-algo-parallel` | a graph algorithm runs on one thread. The scores are bit-identical. No effect below a query parallelism of 2, or on fewer than 65,536 vertices |

### A measurement build

Some mechanisms have no lever. The cancellation checkpoints sit in every loop, so their
cost is measured against a second binary, compiled without them
(`--features engram-graph/no-cancel-checkpoints`). **Nothing can stop a statement on such
a server**: not its timeout, a `RESET` or its client going away. The server therefore
refuses to start, naming the switch.

| flag | effect |
|---|---|
| `--measurement-build` | serve such a build anyway. A weakened default, refused under `"production"`. A release's build holds no such switch, and the flag changes nothing in it |

## Not reachable from the CLI

Some [`ServerConfig`](./server-config.md#fields-with-no-cli-flag) fields have no flag,
among them the write timeout and the tombstone thresholds. A
program that opens the database through the library sets them
[by name](./server-config.md#settings-by-name).

## In the source

| What | Where |
|---|---|
| The flags, their defaults and `--help` | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs): `USAGE`, `SERVE_FLAGS` |
| The rules every command line is held to | [`crates/engram-server/src/command_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/command_line.rs): `arguments_taken` |
| What each server setting means | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig` |
| Tests | [`crates/engram-server/tests/the_binary_refuses_an_argument_it_does_not_take.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_binary_refuses_an_argument_it_does_not_take.rs) |
