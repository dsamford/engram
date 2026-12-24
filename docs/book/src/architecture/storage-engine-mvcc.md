# Versions and visibility

The store keeps several versions of a row at once, so a reader never waits for a writer to finish and never
sees half of a commit. This page explains timestamps, snapshots, what keeps old versions alive, and how the
store decides a commit is visible. It is one of the detail pages of [the storage engine](./storage-engine.md).

## Two clocks

The store has two counters, and the difference between them is the whole visibility rule.

| Counter | Meaning |
|---|---|
| Allocation clock (`next_ts`) | the next commit timestamp to hand out |
| Visible clock (`visible_ts`) | the highest timestamp such that it, and every timestamp below it, is in the tail |

A writer takes a timestamp under the log latch, so log order is commit order. It releases the latch before it
inserts its version into the tail. Two writers can therefore reach the tail in the opposite order from their
timestamps. If readers used the allocation clock, a reader at 101 could miss the write stamped 100 and never
know it.

Readers use the visible clock, which `Store::now_ts` returns without a latch.

Two writers reach the tail in the wrong order, and the visible clock waits for the slower one:

```mermaid
sequenceDiagram
    participant A as writer A
    participant B as writer B
    participant K as visible clock
    participant R as reader
    A->>A: allocate 100
    B->>B: allocate 101
    B->>K: 101 is in the tail
    Note over K: stays at 99, 100 is missing
    R->>K: now?
    K-->>R: 99
    A->>K: 100 is in the tail
    Note over K: moves to 101
```

### How the visible clock advances

Each allocated timestamp owns one slot of a ring of 4,096 slots (`VISIBILITY_RING`). A writer stores its
timestamp in its slot once its versions are in the tail, then moves the clock over every consecutive filled
slot with a compare-and-swap. A writer whose slot is still in use by a timestamp 4,096 lower waits for the
clock to pass that one.

Two rules keep the clock moving:

- **Every allocated timestamp is published on every path out of its writer.** The slot guard publishes when it
  is dropped, so an error return or a panic cannot hold the clock back.
- **A waiting writer drives the clock itself.** It does not rely on another writer to advance past the gap it
  is waiting on.

A successful write returns only when the visible clock has passed its timestamp. A caller that has its answer
can therefore read its own write from any thread.

## Reading at a timestamp

A read at timestamp *t* returns, for each key, the newest version whose timestamp is at or below *t*. A
tombstone at that place means the key is absent. The timestamp is clamped to the visible clock, so no caller
can read a commit that is still being published.

| Read | Timestamp |
|---|---|
| A plain read (`Store::get`) | the visible clock when the read starts |
| A transaction's read of a row | its snapshot, plus its own buffered writes |
| A point-in-time view (`Store::as_of`) | the view's timestamp, fixed |

The graph layer reads some structures at the newest committed state rather than at a snapshot.
[Transactions and isolation](../using/transactions.md) says what a statement can observe as a result.

## Snapshots and pins

Compaction removes old versions, so something has to tell it which ones are still needed. That is a **pin**: a
count held against a timestamp. The **watermark** is the lowest pinned timestamp, or the visible clock when
nothing is pinned. Compaction keeps every version above the watermark, and the newest version at or below it.

These hold a pin for as long as they live:

- a transaction, at its snapshot;
- a point-in-time view, at its timestamp;
- a walk of a key span or a column read, at the moment it started.

A long-running transaction therefore keeps old versions on disk and in memory until it ends.

**Why a pin is safe.** `Store::pin_snapshot` reads the clock and records the pin under one mutex. Compaction
reads the watermark under the same mutex. If the clock were read first, a commit and a compaction could land
between the read and the pin, and the compaction could retire the version the reader is about to ask for.

### The change feed also holds the watermark

A change feed reports what a row held before a change, and reads it from the store when the log no longer has
it. Once the log in memory has been released below some record, compaction also keeps every version that a
record still in the log superseded. A tenant whose history is being purged is the exception: its versions are
retired against the watermark itself.

## Reading the past

`Store::as_of(ts)` gives a read-only view of the store at `ts`. A write through it is refused
(`StoreError::ReadOnlySnapshot`). The view is refused (`StoreError::SnapshotUnavailable`) when:

- `ts` is after the visible clock;
- `ts` is below the highest watermark a compaction has retired versions under;
- a history purge has been asked for and `ts` is below the point its callers committed at.

Below that line a version the view needs may be gone, and the answer would be wrong rather than old. A paged
store re-establishes the line at each start, from its segment files: see
[What an open learns from the files](./paged-mode-spill-compaction.md#what-an-open-learns-from-the-files).

## Entity locks and compare-and-swap

Conflicts between transactions are found at commit, without locks: see
[The write path](./write-path-commit.md). The store also offers a lock per key for callers that need to order
themselves.

- `Store::lock` returns a future that resolves when the caller holds the key's lock. Waiters are served first
  in, first out. A new contender cannot take a free lock while others are queued.
- A cancelled waiter leaves the queue and wakes the next one.
- The lock is released when its guard is dropped, on every path.

`Store::cas` is a compare-and-swap built on that lock. It takes the lock, reads the **current** committed
value, compares, and writes. The read happens under the lock, so no other user of the lock can commit between
the comparison and the write. On a mismatch it returns `StoreError::CasMismatch` with the value it found.

A statement that keeps losing the same write conflict queues on these locks too: see
[Losing a conflict](./write-path-commit.md#losing-a-conflict).

## In the source

| What | Where |
|---|---|
| Clocks, the ring, the slot guard | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Visibility`, `CommitSlot`, `Store::now_ts`) |
| Pins and the watermark | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`SnapshotPin`, `Store::gc_watermark`, `Retirement`) |
| Point-in-time views | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::as_of`, `Store::view_floor`) |
| Locks and compare-and-swap | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`LockFuture`, `LockGuard`, `Store::cas`) |
| Tests | [`crates/engram-store/tests/visibility_race.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/visibility_race.rs), [`crates/engram-store/tests/cas.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/cas.rs), [`crates/engram-store/tests/a_view_below_an_earlier_processs_compaction_is_refused_after_a_restart.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_view_below_an_earlier_processs_compaction_is_refused_after_a_restart.rs) |
