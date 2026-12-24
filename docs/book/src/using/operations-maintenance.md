# Background work

The server compacts, spills and refreshes its data in the background, so that queries do not have to. This page says
what runs, which settings matter, and how to checkpoint before a planned stop. The defaults suit most servers.

```mermaid
flowchart TD
    W["Committed writes"] --> T["Write tail"]
    T -->|"seal: --seal-after"| S["Segment in memory"]
    S -->|"spill (paged)"| D["Segment on disk"]
    D -->|"compact: --compact-after"| B["Fewer, larger segments"]
    W --> L["Change logs"]
    L -->|"refresh"| X["Indexes, adjacency tables, memberships"]
```

## The two threads

**The storage thread** looks after the files:

- It **compacts** when the segments reach `--compact-after` (default 8), or when a fifth of a store's versions are
  deletions and it holds at least 4,096. In paged mode the merge runs on a thread of its own.
- It **spills** sealed segments to disk in paged mode, and shortens the log behind them.
- It **releases** log entries from memory, except what `--cdc-retain` or `--keep-full-log` keeps for a change-feed
  consumer.
- It **seals** a small tail that has stood still, on a paged store.

**The refresh thread** keeps indexes and tables current, so that the first reader after a burst of writes does not pay
for it. It is separate, so a long compaction does not hold it up.

Both wake every `--maintenance-tick-secs` (default 5). A refresh is also asked for after `--refresh-after-writes` commit
stamps (default 8192, roughly 2,700 Bolt write statements).

## How a refresh is bounded

A pass re-reads at most `--refresh-pass-rows` rows (default 250,000), however large the backlog. What is left waits for
the next pass.

With several tenants:

- **Rows are shared equally.** What a tenant's graphs do not need goes to its other graphs. What a finished tenant leaves
  goes to tenants that start after it.
- **Cheapest first.** Tenants that need little go before one with a backlog.
- **One rebuild a pass.** A tenant's pass rebuilds at most one structure. A vector index's build or fold counts as that
  one.
- **Catch-ups are bounded too.** While more than one tenant's graphs are held (the server's shared namespaces count as
  one), a tenant's memberships and vector indexes read at most 262,144 change-log entries a pass between them.

So one tenant's backlog delays the others by a bounded amount. Passes run on a small pool: a quarter of the CPUs, two
threads at least and four at most, one thread for each tenant at a time. Index folds and adjacency builds that readers
ask for run on pools of their own, in the same way.

## Is it keeping up?

| Metric | What it tells you |
|---|---|
| `engram_server_maintenance_refresh_runs_total` | Counts finished passes, whether or not they found work. If it stops, a pass has not come back |
| `engram_range_folds_by_reader_total`, `engram_members_folds_by_reader_total` | Rising: readers pay for upkeep |
| `engram_store_segments` | Far above `--compact-after`: compaction is behind, or declined for want of room |

See [Writes stall periodically](../reference/tuning.md#writes-stall-periodically) for what to change. Three flags exist
for comparison: `--no-derived-refresh` makes the next reader pay, `--no-split-maintenance` puts the refresh back on the
storage thread, and `--no-background-compaction` runs compactions on it.

## Saved structures

A paged server saves its adjacency tables, memberships and indexes beside the segments, so the next start loads them
instead of building them. It saves a graph's structures while that graph is idle, and after a compaction.

Each save holds its largest structure in memory. While memory is under half the ceiling, or there is none, several
tenants' structures are saved at once, all within the one background write rate. Above half they are saved one tenant
after another.

## Checkpointing

Paged mode only. Call it before a planned stop, for example from a container's pre-stop hook:

```cypher
CALL engram.checkpoint() YIELD spilled, segments, resident, tail
RETURN spilled, segments, resident, tail
```

| Column | Meaning |
|---|---|
| `spilled` | Segments this call wrote |
| `segments` | Sealed segments in all |
| `resident` | Segments still in memory only |
| `tail` | Versions not yet sealed. Above 0 if a write arrived meanwhile |

**It is not needed for safety.** Acknowledged writes are in the log already. It makes the next start faster:

1. It seals the tail and writes every resident segment to disk.
2. It shortens the log, so the next start replays little or nothing.
3. It brings the indexes and tables current and saves them, vector indexes included.

**When memory is over half the ceiling**, step 3 does less, because rebuilding holds the old and the new structure at
once. The call then only repairs from change logs. It saves what is current, each structure within half of the memory
left below the ceiling, and leaves out the vector indexes. The log says `derived refresh and warm SKIPPED`, and the next
start builds the rest.

With authentication on, the call needs the `server_admin` role, because it acts on every tenant's data. Outside paged
mode it is refused.

## In the source

| What | Where |
|---|---|
| Both threads, the pools, the checkpoint | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `derived_drain_has_headroom`, `stop_write_room`, `CATCH_UP_ENTRIES_PER_REALM_PER_PASS` |
| Paged compaction | [`crates/engram-store/src/compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/compact_paged.rs) |
| Refresh of the derived structures | [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs) |
| Tests | [`a_checkpoint_over_half_the_memory_ceiling_persists_the_derived_bases.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_checkpoint_over_half_the_memory_ceiling_persists_the_derived_bases.rs), [`a_slow_realms_maintenance_pass_does_not_hold_another_realms_pass.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_slow_realms_maintenance_pass_does_not_hold_another_realms_pass.rs) |

## Next

- [Operations](./operations.md)
- [Derived structures](../architecture/derived-structures.md)
- [Tuning guide](../reference/tuning.md)
