# Tail, segments and compaction

New versions land in a writable tail in memory. The store moves the tail into immutable segments, and merges
segments so that reads stay short and dead versions go. Read this page to understand when that happens, what
it costs a reader or a writer, and which latches are involved. It is one of the detail pages of
[the storage engine](./storage-engine.md).

## The tail

The tail is the only part of the store that changes in place. It is 64 maps, called shards (`TAIL_SHARDS`),
each behind its own read-write latch. A key's shard comes from a hash of its prefix and the first 9 bytes of
its body.

That choice keeps related rows together. One node's outgoing relationships of all types share those 9 bytes,
so walking them touches one shard. Records of different nodes spread across shards, so writers to different
nodes rarely meet.

| Operation | Latches it takes |
|---|---|
| Write one version | one shard's write latch, for one map insert |
| Read one key | one shard's read latch |
| Read a wide range | every shard's read latch, one shard at a time |
| Read when the tail is empty | none |

Every read of a non-empty tail takes a latch that writers also take. That is why the store seals the tail
during recovery: without it a restarted server would answer every read from behind those latches.

## Sealing

Sealing moves the **entire** tail into one new segment.

1. Take the log latch. No new timestamp can be allocated.
2. Wait until every timestamp already allocated is in the tail.
3. Take every shard's write latch.
4. Drain the shards and build the segment.
5. Take the swap latch, number the segment, and publish the new list of segments.
6. Release everything.

The diagram shows why a reader never misses a version during a seal:

```mermaid
sequenceDiagram
    participant W as slow writer
    participant S as seal
    participant T as tail shards
    participant L as list of segments
    participant R as reader
    S->>S: take the log latch
    W->>T: insert its version
    S->>T: take every shard latch
    R->>T: wait for a shard
    S->>L: publish the new segment
    S->>T: empty and release
    R->>T: nothing here
    R->>L: found in the new segment
```

**Step 2 is what makes reads correct.** Suppose a writer took timestamp 100 before the seal and inserted it
after. The new tail would hold version 100 of a key whose version 105 is already in a segment. A reader stops
at the first place that has a visible version, so it would answer 100 and never look at 105. Compaction would
later retire the newer version. Waiting for in-flight writers keeps the tail strictly newer than every
segment.

**Step 3 is what makes them continuous.** While the shard latches are held, no version enters or leaves the
tail. A reader that was waiting finds either the tail as it was or the segment the versions moved to.

**How long everyone waits.** Writers and readers of the tail wait while step 4 runs. In a paged store, the shards' maps
move into the segment as they are, so this time does not grow with the tail. A store in memory merges the shards into
one map first, and waits longer for a larger tail. `engram_store_seal_writers_held_max_microseconds` is the longest hold.

There is no partial seal. A partial one could split a version chain between the tail and a segment.

The latch order is fixed everywhere: **log latch, then shard latches, then swap latch**. No path takes them in
another order, so they cannot deadlock.

### What triggers a seal

| Trigger | Condition |
|---|---|
| Size | the tail holds `--seal-after` versions, 65,536 by default |
| Recovery | always, for a store that replays its whole log; before serving, for a paged store |
| `CALL engram.checkpoint()` | always |
| A still tail, paged mode | the tail did not change between two maintenance ticks, and it holds 4,096 versions or more or the store has fewer than 4 segments |
| An old tail, paged mode | the tail has held versions for 60 ticks, which is five minutes at the default tick |

The size check runs after the sync that made the writes durable. Under
[group commit](./write-path-commit.md#group-commit) it runs on the flusher thread, after the batch's replies
have been released. A sealed segment therefore holds only durable versions, and no reply waits for a seal.

The last two triggers cover writes that are too few to reach the size. A small still tail is left to the age
rule, because sealing one per burst would raise the segment count and cause compactions.
`engram_server_maintenance_small_tails_left_total` counts those left.

## Segments

A segment never changes after it is published. Readers reach the list of segments through an atomic pointer
swap, so reading a segment takes no latch.

| Form | Where it lives | Notes |
|---|---|---|
| Resident | memory | version chains, plus [column blocks](./storage-engine-records.md#column-blocks) for groups of similar records |
| Paged | a `seg-*.seg` file | read a block at a time: see [Paged mode](./paged-mode.md) |

Each segment records its greatest commit timestamp. Segments are sealed in timestamp order, so a search for
commits after some snapshot can stop at the first segment whose greatest timestamp is at or below it.

## Compaction in memory

A point read may ask every segment, so the number of segments bounds what a read costs. Compaction merges
them.

`Store::compact` is **size-tiered** with a ratio of 2. Walking back from the newest segment, it collects a
**young run** until the next older segment is more than twice the size of everything collected. That segment
and everything older is the **base**, which is left alone. The base is merged only once the young run has
grown to half its size, so the cost of rewriting is spread over many compactions.

### What it keeps and drops

For each key, against the [watermark](./storage-engine-mvcc.md#snapshots-and-pins):

| Version | Outcome |
|---|---|
| Above the watermark | kept |
| The newest at or below the watermark, a value | kept |
| The newest at or below the watermark, a tombstone | dropped, unless a base segment still holds the key |
| Any older version | dropped |
| Any version of a shredded realm or a dropped namespace | dropped |

A tombstone has to stay while the untouched base holds the key. If it went, the older value under it would
come back.

### Why it does not block readers or writers

The merge runs with no latch held. Its inputs cannot change, new writes land in the tail, and a segment sealed
meanwhile is carried over when the result is published. The swap latch is taken twice, briefly: once to read
the watermark, the segment number and the list of segments together, and once to publish the result. One
compaction runs at a time.

The number is taken with the inputs, under the same latch a seal takes its own under. If a seal could land
between the two, its segment would be numbered below the merged one. A reopen orders segments by number, so
the older merged data would then shadow the newer seal.

### What triggers a compaction

| Trigger | Default |
|---|---|
| Segment count | `--compact-after`, 8 (never less than 2) |
| Tombstones | more than 0.2 of the versions, once there are at least 4,096 versions |
| Elapsed time | `--compact-every`, paged mode only, off by default |
| A history purge | when one is asked for: see [History purges](./commit-log-retention.md#history-purges) |

A paged store compacts differently: it streams its output to a file, and it can merge the young segments alone
or fold everything into a new base. See [Spilling and compaction](./paged-mode-spill-compaction.md).

## State and latches

| State | How it is protected |
|---|---|
| The list of segments | an atomic pointer: readers take no latch |
| The commit log and timestamp allocation | one latch, so log order is commit order |
| The tail | 64 shards, each with a read-write latch |
| The visible clock | an atomic, moved in timestamp order |
| Publishing a new list of segments | the swap latch, which keeps seals and compactions apart |
| Pins, entity locks, group commit, the running compaction, the running spill | a mutex each |

Splitting the state this way changes no answer. A range read is sorted across shards, so one thread sees
exactly what a single map would return.

## In the source

| What | Where |
|---|---|
| Shards and how a key picks one | [`crates/engram-store/src/tail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/tail.rs) (`ShardedTail`, `SHARD_BODY_BYTES`) |
| Seal, compaction, retention | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::seal`, `Store::compact`, `Store::retain_chain`) |
| When the server seals and compacts | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) (`SealPolicy`, `quiescent_tail_seals`, `TAIL_SEAL_AGE_TICKS`) |
| Tests | [`crates/engram-store/tests/a_paged_stores_seal_moves_its_tail_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_paged_stores_seal_moves_its_tail_whole.rs), [`crates/engram-store/tests/seal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/seal.rs), [`crates/engram-store/tests/compaction.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/compaction.rs), [`crates/engram-store/tests/tombstone_accounting.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/tombstone_accounting.rs), [`crates/engram-server/tests/a_paged_tail_under_a_trickle_of_writes_is_sealed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_paged_tail_under_a_trickle_of_writes_is_sealed.rs) |
