# Tuning guide

Start from the symptom. Each section says how to confirm the cause, what to change, and what the change costs. The
[CLI reference](./cli.md) lists every flag, and [Counters and observability](./observability.md) every metric.

| Symptom | First metric to look at | Section |
|---|---|---|
| The first query after a restart is slow | The `warmed in` line | [First query](#my-first-query-after-a-restart-is-slow) |
| Writes stall now and then | `engram_flusher_slow_syncs_total`, `engram_range_folds_by_reader_total` | [Stalls](#writes-stall-periodically) |
| Every session pauses at once | `engram_flusher_slow_syncs_total` | [Pauses](#every-session-pausing-at-once) |
| Write throughput is low | `engram_log_fsyncs_total` | [Slow writes](#writes-are-slower-than-they-should-be) |
| Reads are slow | `engram_seed_scan_rows_total`, `engram_adj_fell_to_walk_total` | [Slow reads](#reads-are-slower-than-they-should-be) |
| Short queries wait behind long ones | `queue` in `engram_statement_phase_micros_total` | [Waiting for a worker](#short-queries-wait-behind-long-ones) |
| Many conflicts and retries | `engram_bolt_won_at_total` | [Conflicts](#conflicts-are-high) |
| The graph is larger than memory | `engram_memory_adjacency_bytes`, `engram_store_paged_block_misses_total` | [Paged mode](#my-graph-is-bigger-than-ram) |
| Queries are refused, or memory grows | `engram_memory_admission`, `engram_memory_unattributed_bytes` | [Refused queries and memory](./tuning-memory.md) |
| Connections drop after five minutes | `engram_server_connections_closed_idle_total` | [Idle connections](#connections-drop-after-five-minutes) |
| CPU is idle, or fully used, under load | `engram_cgroup_cpu_throttled_periods_total` | [Parallelism](#parallelism) |

## Before you change anything

1. Change one thing for each measurement.
2. Use a flag where there is one. Most mechanisms have a `--no-*` flag, so you can compare the same binary with and
   without it. Comparing two builds measures everything that differs between them.
3. Write down what you expect before you run.
4. Compare on the same host, at the same time, from the same data.

The metrics and the [periodic log lines](./observability-logs.md) are the instruments.

## "My first query after a restart is slow"

**Confirm.** Find this line in the start's log:

```text
[engram-server] warmed in <ms> ms: <n> nodes, <n> out-edges, <n> in-edges, <n> adjacency table(s) holding <MB> MB in <MB> MB allocated, <n> more adopted from disk holding <MB> MB; …
```

**Cause.** The server builds its [derived structures](../architecture/derived-structures.md) before it accepts
connections: this is the *warm*. Full-text indexes and property columns follow once it accepts them, and a query that
needs a full-text index sooner waits for it. If the warm is off, or left something out, the first query that needs a structure
builds it.

| What the line says | What to do |
|---|---|
| There is no such line | The warm is off. No server flag does that. In an embedding, set `warm_caches` in [`ServerConfig`](./server-config.md) |
| `left to readers past the build line=` above 0 | Memory was at or past 80% of the ceiling as the server warmed. It kept what it loaded from disk, built no adjacency table, and left memberships and the trigram, full-text, vector and sparse indexes to their first readers. Raise the ceiling, or lower `--paged-cache-mb` |
| The warm itself is long | Read its last part, the time by phase |

The phases, in milliseconds:

```text
by phase: memberships <n> in <ms> ms, counts in <ms> ms, range <n> adopted (<n> over an older set, caught up) and <n> built in <ms> ms, composite <n> in <ms> ms, trigram <n> in <ms> ms, fulltext <n> in <ms> ms, vector <n> in <ms> ms, sparse <n> in <ms> ms, adjacency out <n> kept, <n> repaired, <n> retracted and <n> rebuilt in <ms> ms (walked: <why>), adjacency in <n> kept, <n> repaired, <n> retracted and <n> rebuilt in <ms> ms (walked: <why>), property columns <n> of <n> in <ms> ms
```

A paged server saves its structures beside the segments and loads them at the next start. `adopted`, `kept` and
`repaired` are the cheap outcomes, and `built` and `rebuilt` the expensive ones.

- `over an older set` means the file was saved for an earlier set of segments and then caught up.
- `retracted` means a table for one relationship type could not be repaired. Reads of that type use the table of all
  types until a background thread builds it again. The same is true of a type the file did not hold.
- A direction is walked, which reads every relationship, only when its table of all types is missing or cannot be
  repaired. `(walked: …)` says why: `no untyped table`, or `the untyped table's repair refused` with a reason: its
  change log was too short, too many nodes changed, or a repair would have cost more.
- `not walked past the build line` means memory was short, and `walk stopped` that a stop interrupted it.

**Change.** On a paged server, call `engram.checkpoint` before a planned stop, so the saved structures are current:
see [Checkpointing](../using/operations-maintenance.md#checkpointing). An embedding reads the same phases from `Graph::warm_timed`.

## "Writes stall periodically"

**Confirm.** `engram_range_folds_by_reader_total`, `engram_members_folds_by_reader_total` or
`engram_adj_repair_beat_the_walk_total` rising says that readers are paying for upkeep.
`engram_server_maintenance_refresh_runs_total` standing still says that a refresh pass has not come back.

**Cause.** Adjacency tables, memberships and indexes catch up from change logs. After a burst of writes, whoever reads
first would pay for all of it. A background refresh does that work instead. It is on by default, and it costs the
writers some throughput while they write.

| Flag | Default | Effect |
|---|---|---|
| `--refresh-after-writes N` | 8192 | Commit stamps between refreshes. A Bolt write statement takes about three |
| `--maintenance-tick-secs N` | 5 | The longest time between refreshes |
| `--refresh-pass-rows N` | 250000 | Rows one pass may re-read, over every graph. The rest waits for the next pass |

**Change.**

- Readers pay for folds: refresh more often, with a lower `--refresh-after-writes`. Each pass takes less, and writers pay
  a little more.
- Passes are too heavy: lower `--refresh-pass-rows`. Structures stay behind for longer.
- Nothing reads until the load is over: `--no-derived-refresh` moves the whole cost to the first reader, where it is
  cheaper for that load.

How a pass shares its rows is on [Derived structures](../architecture/derived-structures.md). The flags that switch
parts of it off are for comparison only.

### Every session pausing at once

**Confirm.** `engram_flusher_slow_syncs_total` rises, and the log says `a group-commit sync holding`.

**Cause.** Every commit's reply waits for one thread's sync of the write-ahead log. On a disk the log shares, that sync
waits behind whatever else is queued: a spilled segment, a compaction's output, a saved structure. A sync that is slow
with nothing like that being written is the storage itself, or another process on the same disk.

| Flag | Default | Effect |
|---|---|---|
| `--wal-dir DIR` | Beside the segments | Puts the log on a disk of its own. No bulk write is then ahead of its sync |
| `--background-write-mb-per-sec N` | 64 | The rate a spill, a compaction and a saved structure are written at. Lower leaves the log more of the disk, and makes a compaction take longer |
| `--background-sync-mb N` | 32 | MiB in each synced piece of a compaction or a saved structure. A spilled segment is synced once, at its end |

**Change.** Give the log its own disk first. Lower the rate next.

Do not lower the piece size to improve latency on a busy server. Each piece's sync is a device flush that the log's sync
queues behind. With 2 MiB pieces the longest sync during a compaction is shorter. But under a write load, on a
network-attached volume, the server loses 37 to 56% of its throughput while the compaction runs, and its median and
95th-percentile latencies rise. Larger pieces do the reverse.

A graph's structures are saved only while that graph is idle, and the save stops at its first write. One resting graph's
save can still run while other tenants write, at the background rate. A compaction saves them when it ends, at the same
rate. See [Paged mode](../architecture/paged-mode.md).

## "My graph is bigger than RAM"

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --paged-cache-mb 8192
```

[Paged mode](../using/durability.md#paged) keeps segments on disk and reads blocks through a cache, so memory must hold
the part of the graph you use. It is as durable as `--data-dir`.

**Confirm** that the cache is the limit:

| What you see | Meaning |
|---|---|
| `cache` at its budget, `engram_store_paged_block_misses_total` rising | A larger cache helps |
| `engram_store_paged_blocks_missed_distinct_last_hour` far below the misses | The same blocks are read again and again. A larger cache helps |
| `adjacency` is the largest term | The cache is not the problem |
| `cache target` below the budget | Memory pressure is holding the cache down. See [Sizing the block cache](./tuning-memory.md#sizing-the-block-cache) |

Compaction has two settings:

| Flag | Default | Effect |
|---|---|---|
| `--compact-every S` | Off | Compacts at least this often. It counts from the last compaction of either kind, across restarts |
| `--compact-fold-percent P` | 25 | How large the young segments may grow, as a share of the base, before a compaction rewrites the base. Lower rewrites more. Higher leaves reads more segments to look in |

No compaction starts during the warm. Each one's log line says what asked for it and which kind it is.

## "Conflicts are high"

**Confirm.** Read the attempt fields of the [counters line](./observability-logs.md#counters):

```text
won@1=… won@2=… won@3-4=… won@5-8=… won@9+=… max_attempts=…
txn_conflicts=… autocommit_reruns=… escalations=… escalated_losses=…
```

A healthy server has nearly everything in `won@1`.

| What you see | Cause | Change |
|---|---|---|
| Weight in `won@3-4` or later | Statements contend on the same keys | Write to the shared node less often, or batch. Escalation, on by default, already queues them |
| `escalations` high | Contenders wait in a queue instead of racing | Nothing: this is the remedy working |
| `engram_bolt_conflict_class_total{class="0"}` high | Relationship writes to one busy node | Keep the guard exemption on |
| Conflicts you cannot place | A statement reads widely and then writes. Reads are validated too | Narrow its `MATCH` |
| `engram_label_wide_restrictions_past_the_cap_total` rising | A transaction reads by more values of one label than it can hold one by one or in compact form | Split it |

`ENGRAM_CONFLICT_ESCALATION=0` and `--no-guard-exemption` exist for comparison only.

## "Writes are slower than they should be"

**After a large load,** let the merge that follows it end before you let writers in: `paged-compacted` in the log says so. Beside it,
writing was up to 43% slower [in our test](../measurements/three-engines-sf3-sf10.md#writing-beside-the-merge-after-a-load).

**Under steady heavy writing** a large store may keep merging. The log on a disk of its own (`--wal-dir`) should help. We have not
measured it.

**Confirm.** Subtract `engram_audit_batches_total` from `engram_log_fsyncs_total`, because the first series counts the
audit chain's syncs, and compare the rest with the write rate. About one sync a write, with many clients writing, means
that syncs are not shared.

**Cause and change.**

- [Group commit](../using/durability.md#group-commit) is off: remove `--no-group-commit`. With it, writers added do not
  add throughput.
- The disk syncs faster than a statement runs. Then nothing queues behind a sync, and a worker's clients each pay for
  one. More `--workers` lets more statements share it.
- One client writes at a time. One sync a write is then the floor. Send several writes in one transaction.

| Flag | Default | When to change it |
|---|---|---|
| `--id-reservation N` | 256 | Raise it for heavy creation. New ids then take a global lock once in N |
| `--workers N` | One for each CPU available | Raise it when `queue` time is high, lower it to leave CPU to parallel queries |
| `--seal-after N` | 65536 | Lower it if reads slow down while you write: see below |

To load a large graph, use [bulk ingest](../using/bulk-loading.md).

## "Reads are slower than they should be"

Work down this list.

1. **Is an index used?** Trace the statement with [`trace_plan`](./observability-tracing.md#per-statement-tracing), or
   watch `engram_seed_scan_rows_total`. A `MATCH` seeks a range index when its label has at least 512 nodes and the
   predicate selects at most 2,048 of them, and fewer than a sixteenth. Otherwise it scans, which is cheaper. `--no-property-seek`
   forces the scan, so you can compare.
2. **Is the index there?** `engram_seeks_scanned_for_a_let_go_index_total` rising means memory pressure took it. See
   [Refused queries and memory](./tuning-memory.md).
3. **Are adjacency tables serving?** Compare `engram_adj_stale_served_unmoved_total` with
   `engram_adj_stale_declined_to_walk_total`. If reads mostly walk, refresh more often
   with a lower `--refresh-after-writes`, or give the server more memory.
4. **Is the write tail large?** Rows not yet sealed are read under a lock that writers hold.
   `engram_store_span_rows_under_latches_total` shows it. The tail is sealed at the start and then every `--seal-after`
   versions. A lower value makes more segments and more compaction.
5. **Are there many segments?** A point read looks through segments from the newest. `engram_store_segments` should stay
   near `--compact-after` (default 8). A paged store with that many or more is merged in the background, also when it is only
   read. After a large load, reads are faster once the log says `paged-compacted`.
6. **Does it run in parallel?** See [Parallelism](#parallelism).

## "An algorithm is refused for its size"

An algorithm is priced before it starts, and refused if it would need more than a limit. The error gives the size
needed, the limit, and the variable that moves it:

| Limit | Default | Variable |
|---|---|---|
| Memory for one run | 2 GiB | `ENGRAM_ALGO_BYTE_CEILING`, in bytes |
| Edges | 200,000,000 | `ENGRAM_ALGO_EDGE_CEILING` |
| Nodes | 20,000,000 | `ENGRAM_ALGO_NODE_CEILING` |

**How much a run needs.** Count each relationship once if the run follows one direction, and twice if it is
undirected.

| | Bytes |
|---|---|
| each edge | 8 |
| each edge, with `relationshipWeightProperty` | 24 |
| each node | 40, and 8 to 60 more by algorithm: closeness 16, communities and components 20 to 24, PageRank 32, betweenness 60 |

What that comes to, reckoned and not measured, with 64 bytes a node:

| Undirected relationships, 10 million nodes | Without weights | With weights |
|---|---|---|
| 20 million | 1.0 GB | 1.6 GB |
| 50 million | 1.4 GB | 3.0 GB: refused at the default |
| 100 million | 2.2 GB: refused at the default | 5.4 GB: refused at the default |
| 200 million | 3.8 GB: refused, and by its edges too | 10.2 GB: refused, and by its edges too |

Above 100 million undirected relationships, raise the limit of edges as well.

**Change.**

1. Run the algorithm once. If it is refused, the error names the size it needs. Take the largest of the runs you want,
   and add a quarter for growth.
2. Keep it to **a sixteenth of the server's memory**. Projections kept between runs take at most another
   sixteenth, for all graphs together, and are let go when memory is short.
3. Set the variable and restart. The start's log names each limit raised above its default.

If a run needs more than that, narrow it with `nodeLabels` and `relationshipTypes`, or leave the weights out where
they do not matter. Or give the server more memory.

A run also counts as memory of its statement. On a busy server it can be [refused past its
share](./tuning-memory.md#a-statement-is-refused-past-its-share) under the limit. Run large algorithms one at a time.

## "Analytical queries read the same properties again"

A query that filters or sums a property over a whole label keeps what it read as a [property
column](../architecture/derived-structures-property-columns.md). `--prop-column-budget-mb` bounds them all together:
by default a sixteenth of the memory, at most 1,024. The start's line `kept for speed at most:` gives your figure.

**When to raise it.** Read these twice, some minutes of your usual load apart:

| What rises | Meaning |
|---|---|
| `engram_property_columns_let_go_for_room_total`, beside `engram_property_columns_kept_total` | Columns push each other out. Raise the budget |
| `engram_property_columns_not_kept_total{reason="over_budget"}` | One column is larger than the whole budget. Raise it |
| Neither | The budget is enough. More changes nothing |

**How much.** A column takes 80 bytes for each node that has the property, and the text of strings besides. A copy in
the label's order, made where a query needs one, takes as much again for each node of the label. So for each property
your queries read over a whole label, take 160 bytes a node:

| Nodes of the label | One property | Ten properties |
|---|---|---|
| 1 million | 0.16 GB | 1.6 GB |
| 10 million | 1.6 GB | 16 GB |

Add up the labels and properties you read again and again, not all you have. Raise the budget to that figure, but at
first to no more than **a sixteenth of the server's memory**: the same figure again is allowed for properties of
relationships, so the two may take an eighth. Go further only if the sum in [Sizing the block
cache](./tuning-memory.md#sizing-the-block-cache) still holds, and count twice the budget in it.

**Confirm.** After a few minutes the first counter stands still, and `property columns` on the memory line stays below
the budget.

**Beside large writes.** One commit that changes tens of thousands of nodes of a label with many cached columns takes longer to
publish, up to about a second in our measurement, and readers of those columns wait for it. Smaller batches avoid that.

## "Short queries wait behind long ones"

**Confirm.** The `queue` phase grows in `engram_statement_phase_micros_total`, or the log says `a turn waited`.

**Cause.** `--workers` statements run at once. Three mechanisms already limit the wait:

| Mechanism | What it does |
|---|---|
| Standby workers | When a statement has held a worker for 3 ms and a session waits, a standby worker is called. `--standby-workers N` sets how many: as many as `--workers` by default, `0` for none. None is called while memory is short |
| The lane | Two workers serve short turns that read nothing, such as logins, `BEGIN`, `COMMIT` and writes. An embedding sets `lane_workers` |
| A tenant's share | With R tenants served, each runs on at most max(1, ⌊(N − 1)/(R − 1)⌋) of N workers at once, and on N − 1 with two tenants. One tenant cannot take every worker |

**Change.** Raise `--workers` while CPU is free. If it is not, shorten the long statements, or lower
`--query-parallelism` so that each takes fewer CPUs. If the log line says `held at a share`, one tenant's own load is the
cause.

If `behind` grows instead of `queue`, the client is sending statements behind its own. Use more connections.

## "Connections drop after five minutes"

**Confirm.** `engram_server_connections_closed_idle_total` rises.

**Cause.** `--read-timeout-secs` (default 300) closes a connection that has sent nothing for that long and has nothing
running or waiting. A client waiting for a long query is not idle: the statement timeout bounds that instead.

**Change.** Raise it, or keep connections alive from the driver's pool. `0` turns it off. **It also protects against
clients that open connections and send nothing**, so prefer a longer time to none.

## Parallelism

Queries run in parallel by default, as wide as the CPUs available to the process, a container's quota included. A width
below 2 turns it off.

```sh
engram-server 127.0.0.1:7687 --data-dir ./data --query-parallelism 6
```

The parallel parts are expansion, the count fold, group-by and the graph algorithms: see
[Environment variables](./environment.md) for the full list. Results are identical to serial execution. Inside an
explicit transaction queries run serially, and only graph algorithms run in parallel.

**`--workers` is a different setting.** Workers are how many statements run at once. Parallelism is how many threads one
statement may use.

**Confirm.** Read `engram_thread_runqueue_wait_micros_total` and the throttling ratio
(`engram_cgroup_cpu_throttled_periods_total` over `engram_cgroup_cpu_periods_total`).

| What you see | Change |
|---|---|
| Throttling, or a growing run-queue wait | Lower the width, or raise the CPU quota |
| An analytical query is slow and CPU is idle | Check the quota the container has: the default width follows it |
| One query is slower than with width 1 | Some are: a statement whose cost is one serial fold can lose. Compare against `--query-parallelism 1`, and report it |

### Many clients share one budget

All statements draw from one budget of parallel slots, equal to the width by default. A statement that finds it empty
runs serially at once and does not wait. So one analytical query gets the whole width, and a second beside it runs
serially. Without the budget, clients times width threads would compete for the same CPUs, and every statement would slow
down.

`ENGRAM_PARALLEL_SLOTS` sets the budget. Raise it only if CPU is idle with several clients. Then expect both higher
throughput and lower tail latency: if only one improves, you have moved the contention. With a single client it changes
nothing.

With several tenants' graphs open, each holds at most `realm_parallel_percent` of the width: see
[The configuration file](./configuration.md).

`ENGRAM_NO_PARALLEL_FOLD=1` turns off only the parallel count fold, for comparison.

## Isolation

**Precision locking** is on by default. It prevents phantoms for the [conditions that are recorded](../using/transactions-isolation.md#conditions-that-are-recorded): at commit it tests the node patterns a transaction read,
and the relationships its hops walked, against rows committed since the transaction began. A commit that would have seen
different rows is refused, and retried.

**The cost** is more conflicts when many writers read the same rows: measured, 10% fewer operations a second at 32
clients writing one hot node, and within 1% on the read families.

`--no-precision-locking` turns it off. **Phantoms are then possible for every condition.** Use it only if your application tolerates them.
See [Transactions and isolation](../using/transactions.md).

## Flags that are not settings

Most `--no-*` flags switch off one mechanism so that it can be measured against its own control. Several are slower than
the default. The [CLI reference](./cli.md) lists them apart. If you reach for one to fix a problem, check this page
first.

## In the source

| What | Where |
|---|---|
| Defaults | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig` |
| Workers, shares, the lane and standby workers | The same file: `Dispatch`, `call_standby` |
| Seek thresholds | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `PROPERTY_SEEK_MIN_LABEL`, `PROPERTY_SEEK_SELECTIVITY` |
| Pacing of bulk writes | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `PACE_SLICE` |
| Precision locking | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs) |
| Tests | [`crates/engram-server/tests/a_turn_that_waited_names_what_the_workers_ran.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_turn_that_waited_names_what_the_workers_ran.rs) |

## Next

- [Refused queries and memory](./tuning-memory.md)
- [Server CLI](./cli.md)
- [Compiled-in constants](./constants.md): thresholds you cannot set
- [How Engram is measured](../measurements/index.md)
