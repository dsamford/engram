# Indexes and memory

Indexes and other structures live in memory, under limits. This page explains when an index build is declined,
what the server lets go of when memory runs short, and how you can tell. Read it when a query that used an
index starts to scan, or when you plan memory for a server with many indexes. It is a detail page of
[Indexes](./indexes.md).

**Nothing on this page changes an answer.** A declined build or a dropped index makes a query scan. The result
is the same, only slower.

## The lines

All of them are percentages of the memory ceiling, `--memory-max-mb`.

| Line | What happens |
|---|---|
| 70% | a safe level. After five seconds here, dropped declared indexes are built again |
| 75% | the target the reclaim works down to |
| 80% | index builds must stay under it. The reclaim starts. Statements that were being refused are admitted again |
| 90% | new statements are refused |
| 95%, and rising | builds stop, and so does background building |
| 97% | not even small builds start. A statement can be stopped for memory without waiting for the last stop to take effect |
| 98%, and rising | every running statement that can be stopped is |

With no ceiling (`--memory-max-mb 0`), only a graph's share limits a build.

The diagram shows how a build is judged:

```mermaid
flowchart LR
    A["build wanted"] --> B{"fits under 80% and in the graph's share?"}
    B -->|yes| C["reserve, build, publish"]
    B -->|no| D{"would dropping undeclared indexes make room?"}
    D -->|yes| E["drop them"] --> C
    D -->|no| F["declined: the query scans"]
```

## Building an index

A build **reserves** its estimated peak before it reads anything, about twice the finished index. All builds
in the process draw on one budget, so several cannot start at once and together pass the limit.

### How the size is estimated

| Build | Estimate |
|---|---|
| Range index of one label | the label's members, times the cost of a row. The cost comes from the keys of 16 members: 96 bytes a row for numbers, about 132 for ids of 36 characters, about 300 for strings of 200 bytes |
| Range index over the partition | the graph's nodes at 136 bytes a row to decide whether to start. Then 64 MiB at a time as it runs |
| Composite | its components' entries, 24 bytes each, plus the joined entries |
| Label membership | 8 bytes a member. Never declined, because its readers have no other way |

These are estimates. A label whose values vary widely in length can cost more than was reserved.

### The two limits

**1. The 80% line.** The sum of these must stay under it: the memory in use, indexes published since it was
last measured, the room the [block cache](./paged-mode-cache.md) may still fill, builds under way, and this
build. Counting the cache's room means that a server settles under the line even when the cache is full.
Declared indexes that do not fit beside a full cache are declined.

**2. The graph's share.** The index memory is divided between tenants, and a tenant's part between its graphs.
Declared and undeclared indexes, builds under way and the change feed's index of the log all count. On a
server that keeps tenants apart, the division counts at least every tenant the configuration serves. A tenant
that opens first cannot take the room of those that come later.

When a tenant's share shrinks, its undeclared indexes past it are dropped, and then its change feed's index.
Declared indexes stay, and the share limits only the next build.

A point-in-time view gets a sixteenth of its graph's share for as long as it lives, and what it builds counts
against the graph.

### Making room

A build that does not fit first drops **undeclared** indexes of the same graph, the least recently used first.
It adds up what that would free and drops nothing unless it is enough. It never drops a declared index,
another graph's index, or one that a running statement holds.

A stale index that can no longer catch up is dropped before its own rebuild reserves, so it can be rebuilt in
the room it leaves.

### Exceptions

| Build | Rule |
|---|---|
| A **small** build: a 4,096th of the ceiling or less, and at least 1 MiB | allowed up to 97%, while the small builds under way reserve no more than 64 times that size together. It reads no more than the scan it replaces |
| A declared index that the reclaim dropped, when a query seeks it | judged against 90% |
| A composite computed again while the old one still serves | judged against 90%, at its whole size |
| Restoring dropped indexes in the background | held to 75% or 80%, small ones included |

A build that is declined only for memory, within its graph's share, may take room from the block cache when a
query wants it. Without the index, that query would read far more blocks. The log then has a line that begins
`[engram-graph] built` and ends in `again`, the first ten times and every thousandth after.

### When a build is declined

The query scans, and the slot stays empty for a later query that finds room. A build over the partition is not
tried again until something changes: a reservation is returned, an index is dropped, or memory moves by 64
MiB.

```text
[engram-graph] did not build the range index over (:Order).id (decline #1): its 1098 MB would pass the
memory ceiling's low-water mark of 19660 MB by 431 MB (18993 MB held at the last sample, 0 MB reserved by
builds in flight); the statement answers from a scan instead
```

The first decline of each declared index is logged, once for each limit. For undeclared ones, the first ten
and every thousandth are. `engram_derived_builds_declined_total` counts all.

The share is logged when it is first given out and when it changes:

```text
[engram-server] derived-index share: 19660 MB a realm, the 19660 MB the range and composite indexes may hold
divided by 1 realm(s) (1 held, 1 tenant realm(s) served); a realm's share is divided among its open graphs,
and a build past its graph's share is declined, its seeks answered by a scan
```

**Builds under way** are on the [memory line](../reference/observability-logs.md#memory) as
`building <n> MB in <n> build(s)`, with the largest one named. The metrics are
`engram_derived_builds_in_flight` and `engram_derived_build_bytes_reserved`.

Names in these lines are escaped, so a label that contains a line break cannot fake a log line.

### Stopping a build

A build looks every 1,024 records whether its statement was stopped, by a timeout, a reset, a lost client or
the reclaim. A statement that waits for another's build stops waiting in the same way. A stopped build
publishes nothing.

## How many indexes are kept

A **declared** index is never dropped because there are many. **Undeclared** ones are limited to 256 range and
64 composite indexes for a graph. Past that the least recently used is dropped for each new one:

```text
[engram-graph] let go of the range index over (:Order).note in realm 1 namespace 1 (#1): more than the 256
undeclared range indexes the cache keeps; a declared index is let go of only under memory pressure, and last
```

`engram_derived_slots_let_go_total` counts these.

## Under memory pressure

At 80% of the ceiling the **memory reclaim** starts giving memory back, at most once a second, until the
process is at 75%. It first refuses statements that hold more than their share of the statement memory,
largest first. Then it lets go of what the engine keeps only for speed, in this order:

| | Let go of |
|---|---|
| 0 | adjacency tables and memberships that no statement has used since they were built |
| 1 | the block cache, down to its floor |
| 2 | cached lookups of imported element ids, and copies of range index sidecars that no query has used. The files stay |
| 3 | undeclared range and composite indexes, and the change feed's index |
| 4 | property columns |
| 5 | relationship populations, single-node adjacency, adjacency tables |
| 6 | label memberships. The membership of all nodes stays |
| 7 | declared indexes, after statements |

Within a step, large structures that have not been used for long go first. Tenants that hold the most give the
most. Something a running statement holds is left alone.

**Declared indexes come after statements.** Unused ones go only when what statements, held results and open
transactions hold could not cover the excess, or when statements were stopped past 90% and memory still does
not fall.

### What is protected

| Rule | Detail |
|---|---|
| Nothing small | a structure under 1 MiB is never dropped |
| Nothing in use | a structure that a statement used in the last 30 seconds is *hot*. Hot ones of 64 MiB or more go only when a statement was stopped and memory still does not fall, when statements are refused and nothing else is left, or past 95%. A hot declared index goes only past 95% and rising |
| Nothing used regularly | a structure read every 5 seconds to 5 minutes is *warm* until one and a half times its usual gap has passed. Warm ones go after all others. Declared indexes are never warm |
| No table that is soon wanted again | a warm adjacency table that is read again within five times the time it takes to rebuild goes after the other warm ones |
| No hot membership | its next reader would only read it again |

Only statements make a structure hot. The warm, background work and persisting do not.

### When letting go does not help

Sometimes the process does not shrink when memory is freed. The reclaim compares each step's effect with what
it let go of. When the middle one of the last three is under half, it **pauses**. It still trims the cache and
unused structures. Past 85% it tries one step further every ten seconds, at most 256 MiB, and goes on when
that works.

### Recovery

- The **block cache** grows back slowly: see [The block cache](./paged-mode-cache.md#under-memory-pressure).
- **Declared indexes** are rebuilt smallest first, after five seconds at 70% or less, held under 80%. Between
  70% and 75% they are rebuilt too, held under 75%, when memory is steady and no step was taken for 30
  seconds.
- A query that seeks a dropped declared index rebuilds it sooner.

While memory is at 80% or more, no adjacency table is built. An undeclared index that is not small is not
built within five seconds of a reclaim step, unless a query asks for one that was dropped.

### What to look for

```text
[engram-graph] let go of the range index over (:Order).id (812 MB) in realm 1 namespace 1 under memory
pressure: a declared index; its seeks scan until it is rebuilt
```

```text
[engram-graph] 412 seek(s) of the partition-wide range index over .userId answered by a scan since its last
line: the memory reclaim let go of the index and its rebuild was declined; the last by the statement of
digest 3876207ad90499c2 on conn 444
```

| Counter | Counts |
|---|---|
| `engram_declared_indexes_let_go_under_pressure_total`, `engram_declared_indexes_restored_total` | declared indexes dropped, and built again |
| `engram_seeks_scanned_for_a_label_range_index_total`, `engram_seeks_scanned_for_a_partition_range_index_total`, `engram_seeks_scanned_for_a_composite_index_total` | seeks that had to scan, by kind of index |
| `engram_seeks_scanned_for_a_let_go_index_total` | those of them whose index had been dropped |
| `engram_builds_given_room_by_the_block_cache_total`, `engram_bytes_taken_from_the_block_cache_for_builds_total` | builds that took room from the cache |

If declared indexes are dropped again and again, the server has too little memory for its schema and its load.
Raise the ceiling, or drop indexes that nothing uses.

A dropped structure stays in the
[derived sidecar](./paged-mode-derived-sidecar.md#tables-that-memory-pressure-let-go-of), so the next start
still gets it.

## In the source

| What | Where |
|---|---|
| Reservations, limits, small builds | [`crates/engram-graph/src/build_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/build_budget.rs) (`SMALL_BUILD_CEILING_SHARE`, `BUILD_STEP_BYTES`) |
| What a graph gives back | [`crates/engram-graph/src/reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/reclaim.rs) (`RECLAIM_HOT_EPOCHS`, `HELD_WITHIN_REBUILDS`) |
| When, and how much | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs) |
| Shares of tenants | [`crates/engram-server/src/resident.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/resident.rs) |
| Tests | [`crates/engram-graph/tests/a_running_statements_index_builds_share_one_budget_under_the_memory_ceiling.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_running_statements_index_builds_share_one_budget_under_the_memory_ceiling.rs), [`crates/engram-graph/tests/reclaim_lets_go_of_speed_never_of_answers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reclaim_lets_go_of_speed_never_of_answers.rs), [`crates/engram-graph/tests/reclaim_keeps_what_hot_statements_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reclaim_keeps_what_hot_statements_seek.rs), [`crates/engram-server/tests/past_the_reclaim_line_statements_go_before_the_structures.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/past_the_reclaim_line_statements_go_before_the_structures.rs) |
