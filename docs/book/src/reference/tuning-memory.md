# Refused queries and memory

Engram limits its own memory so that the operating system does not have to stop it. When memory is short it first gives
up its caches, then refuses statements, and at the last stops them. Read this page when a query is refused, when memory
grows, or to size a server.

| Client message begins | Limit | Section |
|---|---|---|
| `row budget exceeded` | One statement's intermediate rows | [Row budget](#the-row-budget-refuses-a-query) |
| `memory ceiling reached` | The process's memory | [Ceiling](#statements-are-refused-for-memory) |
| `the statement held <n> MB of working memory` | A statement's share of the statement pool | [Share](#a-statement-is-refused-past-its-share) |
| `stopped to relieve the server's memory`, `the transaction was rolled back` | The process's memory, at the last | [Stops](#a-statement-or-transaction-is-stopped) |
| `the statement's kind was stopped three times in a minute` | Repeated stops | [Stops](#a-statement-or-transaction-is-stopped) |

## The memory model

The **ceiling** is `--memory-max-mb`. By default it is what the platform lets the process use: a container's limit, a
Windows job's, or the machine's memory. `0` means no ceiling and no protection: the operating system's out-of-memory
killer is then the only limit. The start's `memory ceiling:` line gives the figure and its source.

Ten times a second the server reads the memory the platform holds against it: the resident set on Linux, the private
commit on Windows, the physical footprint on macOS. What it does depends on the share of the ceiling in use:

```mermaid
flowchart TD
    A["Up to 75%: normal. Caches grow back slowly"] --> B["80%: reclaim starts, down to 75%"]
    B --> C["90%: new statements refused until 80%"]
    C --> D["90%, nothing left to give up: largest holder stopped"]
    D --> E["95% and rising: builds stop, hot structures go"]
    E --> F["97%: any holder stopped"]
    F --> G["98% and rising: every statement stopped"]
```

Memory divides into parts with different rules:

| Part | Limit | Under pressure |
|---|---|---|
| Block cache (paged mode) | `--paged-cache-mb` (a quarter of the memory, at most 4,096) | Shrinks to its floor: a quarter of its budget, or 64 MiB if that is more |
| Derived structures: indexes, adjacency tables, memberships, property columns | Builds stay under 80% of the ceiling. Property columns also under `--prop-column-budget-mb` (a sixteenth of the memory, at most 1 GiB) | Let go of, least useful first, and rebuilt later |
| Statements, held results, open transactions | The **statement pool**: what is left under 90% of the ceiling, and never less than a tenth of it | Refused past their share, then stopped |
| Everything else | None | Shows as `unattributed` |

Every answer stays the same under pressure. An index that was let go of is replaced by a scan, so queries are slower, not
wrong.

An embedded database has no ceiling and none of these limits, except the row budget.

## Statements are refused for memory

<!-- quoted from the source -->
```text
memory ceiling reached: the server admits no new statement until memory comes
back; retry after 1000 ms. The server is still serving — this is a limit, not a
crash
```

**What it means.** The process reached 90% of its ceiling. This statement did not run. The code is
`Neo.TransientError.General.MemoryPoolOutOfMemoryError`, so a driver retries it. New statements are admitted again at
80%.

**Confirm.** `engram_memory_admission` is 2 (refusing) or 1 (narrowed). The log says `memory ceiling reached at` and
gives the figures, which a client is not told.

**Change.** Read the memory line at that moment and find the largest term:

| Largest term | Change | Cost |
|---|---|---|
| `cache` | Lower `--paged-cache-mb` | More reads from disk |
| `statements` | Fix the statements the log names, or lower concurrency | — |
| `results` | Have clients read or close their results. Lower `unpulled_results_mb` | Large results are refused sooner |
| `transactions` | Commit in smaller batches | — |
| Indexes and tables | Raise the ceiling, or drop indexes nothing uses | — |
| `unattributed` | See [below](#unattributed-stays-high-on-linux-transparent-huge-pages) | — |

**Refusing does not last for ever.** If memory falls by less than 1% of the ceiling over three seconds of refusals, and
is not rising by more than 0.5%, admission *narrows*: each tenant runs one statement at a time, and a second is refused
with the same message. Every statement is refused again if memory is past 90% and has risen by 2% of the ceiling above its lowest since.
At 80% everything is admitted.

## A statement is refused past its share

<!-- quoted from the source -->
```text
the statement held <n> MB of working memory while the server's statements
together held all it allows them; retry
```

**What it means.** The statement pool was full, and this statement held the most past its share. Nothing it wrote took
effect. The code is the same transient error.

**How shares work.** The pool is divided equally among the tenants with a running statement, and each tenant's part
among its statements. A share is never less than 64 MiB. A statement may hold more while the pool has room. Once the
pool is full, the statement furthest past its share is refused, one at a time. A statement within its share is never
refused by this rule.

**Confirm.** `engram_memory_statement_bound_refusals_total` counts these, and its `_by_reason_total` series says why:
`pool_full` when the pool was full, `reclaim_line` when the process was at 80%, or `other` when something else gave the
same error, such as an allocation that failed. The log line
`statement memory bound refused a statement` gives the pool, the share and the statement's digest. The first five are
written, then at most one line a minute, which names up to four statements.

**Change.**

1. Reduce what the statement holds: aggregate, add `LIMIT` with `ORDER BY`, collect less, split it.
2. Lower the number of heavy statements at once.
3. Raise the ceiling, or lower `--paged-cache-mb`.

**What is counted.** A meter estimates the rows a clause passes on, groups and collected lists, sort buffers, both sides
of a hash join, a walk's frames, column reads, algorithm projections, search candidates, lists an expression builds,
`UNWIND` lists, `UNION` and `CALL {}` rows, `EXISTS` memos, buffered writes and exported rows. An index that a statement
builds counts as `building` instead.

The meter moves in steps. Rows are sized at each doubling, every 4,096 rows and every MiB, so a scan is refused within
about 1 MiB of its share. A list an expression builds is sized every 4,096 values, so it is refused within about 256 KiB
of the share.

A growing list copies itself into a buffer of twice the size, and the allocator returns the old one a little later. The
statement stays charged for an old buffer of 256 KiB or more for about a second, and a growth that would pass its share is
refused before it is made. A list whose length is known first, such as `range()` or a comprehension without a filter, is
built in one buffer. An aggregate with `DISTINCT` is charged only for the different values it keeps.

`engram_memory_statement_largest_step_bytes` shows the largest step of the meter. Keep it well under a tenth of the
ceiling, the room between 90% and 100%.

A statement that publishes its writes as it runs (`--bulk-ingest`, outside a transaction) can be refused only before its
first write takes effect. A schema statement is counted and never refused.

## A statement or transaction is stopped

<!-- quoted from the source -->
```text
stopped to relieve the server's memory: it held <n> MB; nothing it computed is
answered; retry
```

<!-- quoted from the source -->
```text
the transaction was rolled back to relieve the server's memory while it waited
for its next statement: it held <n> MB; nothing it wrote took effect; retry
```

**What it means.** Memory was past 90%, the engine had nothing left to give up, and memory was not falling. The server
stopped the largest holder of the tenant that held the most. A holder is one of:

| Holder | What the client sees |
|---|---|
| A running statement | The first message, at its next check |
| A result waiting to be read | The first message, at its next `PULL` |
| An open transaction between statements | The second message, at its next request |

**Limits on stopping.** At 90%, a holder is stopped only if it holds 64 MiB or 1% of the ceiling, whichever is more, and
the next stop waits a second for its memory to go. At 97% any holder is stopped, with no wait. At 98% and rising, every
running statement, held result and idle transaction is.

**Nothing is stopped once its writes took effect.** A schema statement is never stopped, and neither is one that
publishes as it runs. If a transaction wrote and one of its unread results was dropped, its `COMMIT` commits nothing and
returns the same transient error.

**Repeated stops.** The same kind of statement (the text without its values) from the same identity, stopped three times in a
minute, is refused for ten seconds. The code is `Neo.TransientError.General.MemoryPoolOutOfMemoryError` with `retry_after_ms`,
so a driver tries again:

<!-- quoted from the source -->
```text
the statement's kind was stopped three times in a minute to relieve the server's memory, and the
server refuses it for 10 s; nothing was run; retry after 10000 ms
```

**Confirm.** `engram_memory_stops_total` rises. The log names each stop: `memory: stopped the statement on conn`,
`memory: dropped the result held for conn` or `memory: rolled back the transaction open on conn`.

**Change.** Fix the statements it names. If they are reasonable, the ceiling is too small for the load.

## The row budget refuses a query

<!-- quoted from the source -->
```text
row budget exceeded: the statement materialised more intermediate rows than its
share of the <budget>-row budget allows; it would exhaust memory rather than
stream
```

**What it means.** One statement built too many intermediate rows. This limit works between two memory readings, and in
an embedded database too, where it counts the rows and nothing bounds the memory they take.

**How the share works.** The default budget is a quarter of the memory available, at 96 bytes a row, between 1,000,000
and 4,000,000,000 rows. `--row-budget` replaces it, and `0` removes it. The budget is divided among the tenants with
open graphs, then among the tenant's own running statements. A share is never less than 1,000,000 rows, or the tenant's
whole part if that is smaller. So a statement that passes alone can be refused beside others of its tenant, or once more
tenants' graphs are open. Another tenant's statements do not shrink it.

**Confirm.** `engram_server_row_budget_refusals_total` rises. The client is told only the configured budget. The log
line `row budget refused a statement` gives the share, the tenant's part and the statements in flight. It is written for
the first five refusals and every thousandth after.

**Change.** Add `LIMIT`, or aggregate: `count(*)` is answered without building the rows it counts. Raise `--row-budget`
only for a statement you know. See [Result paging](../using/result-paging.md).

## How the memory reclaim works

At or above 80% of the ceiling, at most once a second, the reclaim frees enough to return to 75%. It takes these steps in
order, and stops when it has enough:

1. **Statements past the pool.** While statements hold more than the whole pool, refuse the one furthest past its share.
2. **Statements past their share**, as far as is needed. A statement within its share is never refused.

   Steps 1 and 2 refuse only when the statements past their share hold *all* the memory that must go. Otherwise the
   caches would have to give way anyway, and a statement would lose its answer for little. The log then says
   `past the reclaim line: the <n> statement(s) past their share`, and the step moves on.
3. **What costs only a re-read.** Adjacency tables and memberships built at the start or by a compaction that no
   statement has read, once past a grace period of five times their build time and at least thirty seconds. Then the
   parsed statements, the block cache down to its floor, the imported-identity cache, and index copies loaded from disk that nothing uses.
4. **Statements past their share** again, for what is still needed.
5. **Structures**: undeclared indexes, then kept projections of graph algorithms, property columns, adjacency tables and memberships. In each group the largest
   and longest unused go first.
6. **Structures read periodically**, in the same order. Then adjacency tables that are read more often than they could
   be rebuilt.
7. **Declared indexes** that no statement has sought in thirty seconds, only when statements could not cover the need.

Rules that hold throughout:

- A structure under 1 MiB is never let go of.
- One a statement sought in the last thirty seconds is kept until memory is past 95% and rising, a stop has not helped,
  or statements are refused for a full pool with nothing else left to give up. Then only those of 64 MiB or more go.
- "Read periodically" means idle for under one and a half times the longer of its last two gaps, each between five
  seconds and five minutes. A declared index has no such protection.
- Each step takes from the tenants that hold most.

**If it does not help, it pauses.** When the median of the last three steps freed less than half of what they let go of,
the reclaim pauses, and tries one more step every ten seconds while memory is past 85%. That usually points at
`unattributed` memory.

### What the log shows

```text
[engram-server] t=<unix ms> memory reclaim step #<n> at <MiB> MiB of <MiB> MiB: let go of <n> MB for the <n> MB past
the reclaim target — block cache <n> MB (target now <n> of <n> MB, <n> MB of it held by readers), imported identities
<n> MB, undeclared indexes <n> MB, property columns
<n> MB, adjacency tables <n> MB, label memberships <n> MB, declared indexes <n> MB
[engram-server] t=<unix ms> memory reclaim step #<n>: over the 3 s after it, the process's memory went from <MiB> to
<MiB> MiB (lowest <MiB> MiB), against <n> MB the step let go of that nothing else held; statements grew <n> MB
and builds <n> MB meanwhile, a fall of <n>‰
[engram-server] t=<unix ms> memory reclaim step #<n>: the <n> MB it let go of that nothing else held showed <s> s
after it (<n> wakes): the process's memory went from <MiB> to <MiB> MiB, statements grew <n> MB and builds <n> MB
meanwhile
```

The first line says what a step let go of. The second says how far memory fell in three seconds. The third says when the
fall showed, or `had not shown` after a minute. Blocks that readers still hold leave memory only when those readers end,
so their share shows late. The second line ends `no fall taken:` with a reason when another step or a build makes the
figure meaningless. Each step also names the three largest running statements.

Memory let go of but not yet returned counts as pending, for a minute at most, so the next step does not ask for it
again.

### Index builds under pressure

- An index build reserves its estimated peak before it starts. One that would pass 80% of the ceiling, or its graph's
  share of index memory, does not start, and the statement scans instead. The log says `did not build`.
- A small build, up to a 4,096th of the ceiling and at least 1 MiB, may go up to 97%.
- A query that seeks a declared index the reclaim took rebuilds it, up to 90%, and may take room from the block cache for
  it. Until then its seeks scan, and the log says so once a minute for each index.
- No adjacency table is built past 80%. While the reclaim works, no undeclared index beyond a small build is built,
  unless a statement seeks one the reclaim took.
- Past 95% and rising, every build in flight stops and publishes nothing. Background rebuilds wait until 90%.

See [Under memory pressure](../architecture/indexes-memory.md#under-memory-pressure).

### How memory comes back

Once memory has stayed at or under 75% for five seconds with statements admitted, the block cache's target rises by a
sixty-fourth of its budget each second. It does not rise:

- within thirty seconds of a reclaim step;
- while memory other than the cache is rising;
- while statements, results and transactions hold a tenth of the ceiling;
- past the last cut, until the memory that forced it has fallen;
- into room kept for indexes and tables that statements still want;
- into a reserve for the largest recent rise of other memory within ten seconds
  (`engram_memory_restore_reserve_mb`).

Declared indexes are rebuilt smallest first: at once under 70%, and between 70% and 75% only when memory is not rising and
no step was taken for thirty seconds.

## Memory grows without bound

**Confirm.** Read the [memory line](./observability-logs.md#memory) over some hours and find the term that grows:

<!-- quoted from the source -->
```text
memory: cache <n>/<budget> MB, adjacency <n> MB in <n> table(s) (<n> MB allocated), memberships <n> MB in <n>
label(s), range indexes <n> MB in <n> index(es), property columns <n> MB in <n> column(s), building <n> MB in <n>
build(s) (measured <n> MB), statements <n> MB in <n> (largest <n> MB), results <n> MB, transactions <n> MB in <n>;
rss <n> MB (anon <n> MB, file <n> MB, shmem <n> MB), unattributed <n> MB
```

| Term | What bounds it | Change |
|---|---|---|
| `cache` | `--paged-cache-mb`. It is meant to fill | Lower the flag |
| `adjacency` | Grows with the relationship types and directions queried | Raise `--degree-table-after`, so that fewer tables are built and more reads walk the store |
| `range indexes` | Every declared index once used, and at most 256 undeclared ones with 64 composites. Each graph within its share of 80% of the ceiling | Drop unused indexes |
| `property columns` | `--prop-column-budget-mb`, and as much again for relationship properties kept between statements: at most twice the figure. By default that is an eighth of the memory, and 2 GiB at most | Lower the flag, which lowers both. `engram_memory_relationship_property_bytes` is the second part. It goes at the next commit to its graph, and before the columns when memory runs short |
| `building` | 80% of the ceiling | — |
| `statements`, `results`, `transactions` | The statement pool. Results also `unpulled_results_mb`, and transactions their timeouts | Fix the client |
| `vector indexes`, `text indexes` | Kept while the index is declared | Drop the index |
| `degree tables` | 64 tables | Raise `--degree-table-after` |
| `adjacency snapshots` | 65,536 nodes, and an adjacency table's number of entries together | — |
| `relationship populations` | 32 sets, under the same limit | — |
| `change logs` | A cap for each log | — |
| `log entries` | With `--keep-full-log` the whole commit log stays in memory, about 150 B per version. Only a change-feed consumer needs it | Remove the flag, or use `--cdc-retain` |
| `resident segments` | Written to disk by the next spill. If they stay, look for `spill FAILED` | Fix the disk |
| `file` (Linux) | Mapped files, which the kernel can drop | — |
| `unattributed` | Nothing | See the next section, then report it |

A single query that inflates memory names itself: see
[Statements that grow memory](./observability-tracing.md#statements-that-grow-memory).

### `unattributed` stays high on Linux: transparent huge pages

**Cause.** The server allocates through mimalloc, which asks Linux for transparent huge pages where the kernel's setting
is `madvise` or `always`. When mimalloc gives small pages back, the kernel's `khugepaged` can join the range into a huge
page again and fault them back in. That memory stays resident, belongs to no term, and makes reclaim steps free less
than they let go of.

**Change.** Set `MIMALLOC_ALLOW_THP=0` in the server's environment. The project's server image sets it. Set it yourself
wherever you run the binary another way.

**Confirm** on the running process:

```sh
grep THP_enabled /proc/<pid>/status            # 0: no huge pages for this process
grep AnonHugePages /proc/<pid>/smaps_rollup    # 0 kB
cat /sys/kernel/mm/transparent_hugepage/enabled
```

**What it saves.** One server with a 24 GiB ceiling and about 8 million nodes ran with the kernel's setting at `madvise`.
After its load and a checkpoint, 11.6 GiB of its 19.2 GiB of anonymous memory were huge pages. The resident set stood at
20.2 GB, the 80% line, with 8,862 MB unattributed. The block cache had been cut to its floor, and the warm stopped at 542
of its 803 range indexes. Started again with `MIMALLOC_ALLOW_THP=0`, `AnonHugePages` read 0 kB and `unattributed`
2,729 MB at the warm's end. The block cache was full at its 8 GiB budget, and every declared index was built.

## Sizing the block cache

The cache fills to `--paged-cache-mb` and stays there, so size it last, against everything else:

```text
structures + reads' working memory + --paged-cache-mb  ≤  80% of --memory-max-mb
```

1. Start with a small cache and let the warm finish.
2. **Structures**: add `adjacency`, `range indexes`, `memberships` and `property columns` from the memory line. After a
   start that loaded saved structures, include what that loading holds until it is replaced.
3. **Working memory**: run your busiest load, and take the highest `statements` plus `unattributed`. Use the peak, not
   the mean. The line's `besides the cache at most <n> MB` gives the two parts together.
4. Give the rest to the cache.

**An example.** On one server under full load, structures held about 11.75 GB (adjacency 4.3, range indexes 4.5,
memberships 0.25, and 2.7 left over from loading saved structures). Working memory swung between 3.5 and 6.8 GB. An 8 GiB
cache under a 24 GiB ceiling needs up to 26.5 GB against a line of 19.7 GB, and each peak set off a reclaim step. A 4 GiB
cache under a 28 GiB ceiling needs up to 22.5 GB against 22.9 GB.

**The sign of a cache that is too large** is a steady rate of `engram_memory_reclaim_steps_total`, with
`engram_memory_cache_target_mb` below the budget.

The capacity table for the whole server is on [Operations](../using/operations.md#sizing).

## In the source

| What | Where |
|---|---|
| The governor, the reclaim and the stops | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs): `Reclaimer`, `GovernorState`, `Descent`, `Storms` |
| The ceiling and the row budget's default | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `resolve_memory_max`, `resolve_row_budget` |
| The percentages | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `MEMORY_HIGH_WATER_PCT`, `MEMORY_LOW_WATER_PCT`, `MEMORY_RECLAIM_TARGET_PCT`, `MEMORY_RESTORE_PCT` |
| Statement meters and shares | [`crates/engram-graph/src/stmt_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/stmt_memory.rs): `STATEMENT_POOL`, `STATEMENT_SHARE_FLOOR` |
| Which structures go | [`crates/engram-graph/src/reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/reclaim.rs) |
| Index builds | [`crates/engram-graph/src/build_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/build_budget.rs) |
| Tests | [`past_the_reclaim_line_statements_go_before_the_structures.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/past_the_reclaim_line_statements_go_before_the_structures.rs), [`a_statement_past_its_memory_bound_is_refused_by_name.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_statement_past_its_memory_bound_is_refused_by_name.rs), [`reclaim_lets_go_of_speed_never_of_answers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reclaim_lets_go_of_speed_never_of_answers.rs) |

## Next

- [Tuning guide](./tuning.md)
- [Counters and observability](./observability.md)
- [Operations](../using/operations.md)
