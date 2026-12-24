# The storage engine

`engram-store` is the layer that keeps Engram's data. It is a versioned key-value store: every write adds a
new version of a row, and a reader sees the rows as they stood at one moment. Read this page first if you want
to know where a write goes, what a read sees, or how data reaches disk.

There is no graph in this layer. Nodes, relationships and labels are rows, and
[the graph model](./overview.md) is built on top of them.

## The short version

- A write appends to the **commit log**, then becomes visible in the **tail**, a writable map in memory.
- When the tail is large enough it is **sealed**: moved whole into a new **segment**, which never changes
  again.
- Segments accumulate, so **compaction** merges them and drops versions that no reader can reach.
- In paged mode, segments live in files and are read a block at a time.

The diagram shows the parts and how data moves between them.

```mermaid
flowchart TB
    W["writer"] -->|1. append| L["commit log"]
    W -->|2. publish| T["tail: 64 shards"]
    T -->|seal| S["sealed segments, newest last"]
    S -->|compaction| S
    S -.->|spill, paged mode| D[("seg-*.seg files")]
    D -.->|block cache| S
    R["reader at a snapshot"] -->|first| T
    R -->|then, newest first| S
```

## Rows, keys and versions

A row has a **logical key**: realm, namespace, KIND, partition, then a body that depends on the KIND.
[Key encoding](./key-encoding.md) has the byte layout.

Under each logical key the store keeps a **version chain**. A version is a commit timestamp and either a value
or a **tombstone**, which records a deletion. A deletion is a write like any other, so a reader at an earlier
timestamp still sees the old value.

A commit timestamp is a counter the store increments once per commit, under the log latch. It is not a clock
reading, so the order of versions does not depend on wall time.

## What a read sees

A read has a timestamp, and it returns the newest version of each key at or below that timestamp. It looks in
this order and stops at the first segment or tail that holds such a version:

1. the tail, if it holds anything;
2. the sealed segments, newest first.

Stopping early is correct because of one invariant: every version in the tail is newer than every sealed
segment's version of the same key, and each segment is newer than the ones before it.
[Sealing](./storage-engine-segments.md#sealing) explains how that is enforced.

A transaction's writes all carry one commit timestamp, and the visible clock passes that timestamp only when
every one of them is in the tail. A read at a timestamp therefore sees all of a commit's rows or none. See
[Versions and visibility](./storage-engine-mvcc.md).

## The two storage modes

| | `--data-dir`, or in memory | `--paged-dir` |
|---|---|---|
| Segments | in memory | in files, read block by block through a bounded cache |
| Log | the whole history, replayed at every start | the records since the last checkpoint |
| Suits | a graph that fits in memory | a graph larger than memory |
| Durability of an acknowledged write | the same | the same |

A store with neither option keeps everything in memory and loses it at exit.

## The invariants

These are the statements everything above this layer relies on.

| Invariant | Why it holds | Enforced in |
|---|---|---|
| A write is in the log before a reader can see it | the append happens under the log latch, the push into the tail after it | `Store::put_noting`, `Transaction::commit_reporting_noting` |
| Timestamps in the log never decrease | they are allocated under the latch that orders appends | `Store::allocate`, `CommitSlot` |
| A read at the visible clock misses no version at or below it | the clock moves only past stamps whose versions are in the tail | `Store::now_ts`, the visibility ring |
| The tail is newer than every segment, and segment *n*+1 newer than segment *n*, for any key | a seal closes allocation and waits for in-flight writers before it drains | `Store::seal` |
| Compaction never removes a version a live reader can ask for | it retires only below the oldest pinned timestamp | `Store::pin_snapshot`, `Store::retain_chain` |
| A protected KIND never holds a plaintext value | the write is refused by a range check on the KIND byte | `Store::check_kind` |

## The detail pages

| Page | Answers |
|---|---|
| [Versions and visibility](./storage-engine-mvcc.md) | What is a snapshot? When does a commit become visible? What holds old versions back? |
| [Tail, segments and compaction](./storage-engine-segments.md) | When is the tail sealed? What does compaction drop? Which latches are taken, in which order? |
| [Records, columns and sealed values](./storage-engine-records.md) | How is a property record encoded? What are column blocks? How are values encrypted on disk? |
| [The write path](./write-path.md) | What happens between a statement and its acknowledgement? |
| [The commit log](./commit-log.md) | What is in the log, and how does recovery use it? |
| [Paged mode](./paged-mode.md) | How are segments kept in files? |

## In the source

| What | Where |
|---|---|
| The store: puts, gets, seals, compaction, transactions | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store`, `Transaction`) |
| The sharded tail | [`crates/engram-store/src/tail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/tail.rs) (`ShardedTail`) |
| Segments in memory and on disk | [`crates/engram-store/src/segment.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/segment.rs) (`Segment`, `SealedSegment`) |
| The record format | [`crates/engram-store/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/record.rs) (`Record`) |
| Tests to start with | [`crates/engram-store/tests/seal_compact.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/seal_compact.rs), [`crates/engram-store/tests/visibility_race.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/visibility_race.rs), [`crates/engram-store/tests/recovery.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/recovery.rs) |
| Deterministic simulation of the whole store | [`crates/engram-sim/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/src/lib.rs) |
