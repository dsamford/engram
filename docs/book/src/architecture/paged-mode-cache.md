# The block cache

The block cache holds the blocks of segment files that queries have read. Its size is the main memory setting
of a paged server. This page says what stays in it, how it reacts to memory pressure, and how to size it. It
is a detail page of [paged mode](./paged-mode.md).

## The setting

`--paged-cache-mb` sets the budget: by default a quarter of the memory, at most 4,096 MiB. One cache serves every segment of a store, including
those spilled later, so the budget holds for the life of the process.

## How to size it

Look at the [memory line](./paged-mode.md#reading-the-memory-line).

| You see | Do this |
|---|---|
| `cache` well under its budget after a day of normal use | the data you use fits. More cache does nothing |
| `cache` at its budget, and reads are slow with many block misses | raise it, if the machine has the memory |
| `adjacency` or `range indexes` much larger than `cache` | more cache will not help |
| `cache target` below the budget | the server is short of memory. Raise `--memory-max-mb` or give other parts less |

## What stays and what goes

The cache is split into 8 shards. A block's shard comes from its segment and its offset. Each shard has two
queues and a list of recently dropped keys. The method is known as S3-FIFO.

The diagram shows how a block moves between the queues:

```mermaid
flowchart TD
    M["block read from the file by a point read"] --> G{"key remembered as recently dropped?"}
    G -->|yes| MAIN["main queue"]
    G -->|no| P["probation queue"]
    P -->|read again before it leaves| MAIN
    P -->|not read again| D["dropped, key remembered"]
    MAIN -->|not read since its last turn| X["dropped"]
    MAIN -->|read since| MAIN
```

- **A new block enters probation.** When the shard is full and probation holds more than a tenth of the
  shard's share, blocks leave probation first.
- **A block that is read again moves to the main queue.** So does one that is read again soon after it was
  dropped. The shard remembers as many dropped keys as it holds blocks, and at least 64.
- **Reads in a row count once.** A walk that reads a block's records one by one does not make the block look
  popular.
- **Nothing is dropped while there is room.**

**A large scan does not push out the blocks your queries use.** A scan puts a block in the cache only when
there is free room, does not mark blocks it reads as used, and evicts nothing. When the cache is full it reads
straight from the file.

Dropping a block is only a matter of forgetting it. Segments never change, so there is nothing to write back.

## What a cached block looks like

A block is kept as it lies in the file, in one allocation, with the offsets of its entries and of each entry's
newest version. Keys are searched and values are read in place. A value encrypted at rest is still encrypted
in the cache, and is opened when a query reads it.

- A read of the current version goes straight to it, however many older versions the key has.
- A point read copies out the one value it returns. Nothing keeps pointing into the block, so a dropped block
  is freed when the last read that holds it ends.

When compaction replaces a segment, that segment's blocks leave the cache as soon as nothing uses the segment.

## Under memory pressure

The cache is held to a **target**, which is normally its budget.

| | |
|---|---|
| Lowered when | the process reaches 80% of the memory ceiling (`--memory-max-mb`). The cache is the first thing the [memory reclaim](./indexes-memory.md#under-memory-pressure) shrinks. Blocks over the new target are dropped at once |
| Never below | a quarter of the budget, or 64 MiB if that is more. Never more than the budget |
| Raised when | memory has stayed at or under 75% of the ceiling for five seconds |
| Raised by | a 64th of the budget each second, and the cache refills as reads need blocks |

The target is not raised:

- within 30 seconds of a reclaim step;
- while memory other than the cache rose over the last second;
- while statements, and results held for clients, use a tenth of the ceiling or more;
- into room that structures need which were dropped and are wanted again;
- past what the last cut took, further than the memory that caused the cut has fallen since.

It also stops short of the 75% line by a safety margin. The margin covers the largest ten-second rise in other
memory over the last ten minutes, less the gap between the 75% and 80% lines. A rise like that can then happen
again without triggering another cut.

The memory line then says `cache target <n> of <budget> MB (floor <n>)`.

## In the source

| What | Where |
|---|---|
| The cache | [`crates/engram-store/src/paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/paged.rs) (`BlockCache`, `GHOST_MIN`, `TARGET_FLOOR_MIN`) |
| A block in memory | [`crates/engram-store/src/sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs) (`FlatBlock`) |
| Lowering and raising the target | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs) |
| Tests | [`crates/engram-graph/tests/a_point_lookups_blocks_stay_cached_past_a_label_walk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_point_lookups_blocks_stay_cached_past_a_label_walk.rs), [`crates/engram-store/tests/a_read_of_a_sealed_key_steps_over_its_newest_version_alone.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_read_of_a_sealed_key_steps_over_its_newest_version_alone.rs) |
