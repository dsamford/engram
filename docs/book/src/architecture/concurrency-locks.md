# Locks and conflicts

This page lists the locks that matter, the order they are taken in, and what happens when two writes meet. Read it
before you add a lock or change the commit path.

## In short

- Readers of sealed data take no lock. Readers of recent data take a shard's latch for a moment.
- Commits go through one latch, the log latch. It is held for as short a time as possible.
- A transaction is checked when it commits, not when it reads. If the check fails, it is refused and may run again.
- A key that many writers want gets a first-come, first-served queue.

## How state is held

| State | Held by | Notes |
|---|---|---|
| Sealed segments | An atomic pointer to an immutable list | Readers load it. A change swaps in a new list. |
| The commit log and recent commits | The log latch, one per store | Timestamps are allocated under it, so log order is commit order |
| The tail | 64 shards, each with its own latch | Writers of different keys rarely meet |
| The visible clock | An atomic number, moved forward in timestamp order | A reader's snapshot never skips a commit still being published |
| Snapshot pins | A small lock | They keep old versions from being retired |
| Entity locks | A small lock over a table of queues | Used after a conflict |
| Compaction, spilling | A lock each | One at a time |
| A node's or relationship's record during a change | 1,024 latches, by id | Half for nodes, half for relationships |
| Derived structures | One slot each, with an atomic pointer and a guard for the builder | Readers of a current structure take no lock |

## The order

Take locks in this order, and never the other way round:

```mermaid
flowchart LR
    A["Node latch"] --> B["Relationship latch"]
    B --> C["Log latch"]
    C --> D["Shard latches"]
    D --> E["Segment swap lock"]
```

- **Node before relationship.** Deleting a node with its relationships holds the node's latch while it deletes them.
  Nothing holds a relationship's latch and then wants a node's. When several of one kind are needed, they are taken in
  ascending order.
- **Log, then shards, then swap.** Sealing takes all three.
- **The property-column cache's lock comes last.** Nothing else is taken under it.
- **Entity locks are taken from nothing.** A statement lets go of all it holds before it takes a larger set, in key
  order. So no two statements can wait for each other.
- **No key is fetched over a network under a store latch.** A statement's keys are resolved before it touches the store.
  See [The key ring](./seams-key-ring.md).

## What a commit does

1. Outside any latch, build each record and its hash.
2. Take the log latch. Wait for writes already given a timestamp to reach their shards.
3. Check that nothing the transaction wrote has changed since its snapshot, and nothing it read has changed since it
   read it.
4. Check its *predicates*: a new row that a `MATCH` would have returned is a conflict too.
5. Allocate one timestamp, append to the log, let the latch go.
6. Put the versions in their shards and move the visible clock forward.

A transaction that wrote nothing is not checked and never fails.

The check in step 3 usually reads a window of recent commits kept beside the log. A transaction older than the window is
checked key by key. Some checks have a limit, so one commit cannot hold every writer up: past one millisecond, or a
fixed number of reads, the commit is refused as a conflict. [The write path](./write-path.md) has the rest.

## Conflict escalation

When a single statement's commit is refused, the session runs the statement again, up to 4,096 times
(`autocommit_retries`). Each retry waits a little longer.

On a very busy key that wastes work: every contender runs in full, and all but one lose. So after a loss on a key that
the statement itself writes, it *escalates*. It takes the entity locks of the keys it writes and then runs again. The
locks are queues. Contenders take turns and no longer race.

The locks only set the order. The check at commit still decides. After 32 losses while holding locks, the
statement lets them go, because its conflicts come from what it reads and no lock on what it writes can help.

`ENGRAM_CONFLICT_ESCALATION=0` turns escalation off. Three counters show it at work: escalations, losses while holding
locks, and the attempt at which each write succeeded. See [Counters and observability](../reference/observability.md).

An explicit transaction is not run again by the server. Its client gets a conflict error, which drivers retry.

## Derived structures and writers

A structure is stamped with the point it is correct up to. A builder must not claim a point past a write that is still
being recorded. So each writer registers in a *write fence* before it publishes and leaves it afterwards, and a build is
stamped below the oldest writer still in the fence. [Derived structures](./derived-structures.md) has the rule in
full.

## Property columns and commits

Cached property columns follow each commit under the cache's own lock. The lock is taken after everything else and held
for a short time. A column that a running statement reads is shared, not copied. If the cache drops or changes it, the
statement keeps the version it started with.
[Property columns](./derived-structures-property-columns.md) explains when a column is served, updated or dropped.

## In the source

| What | Where |
|---|---|
| The store's state and the log latch | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `StoreInner`, `LogState`, `LogGuard` |
| Commit and its checks | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `commit_reporting_noting`, `WindowEntry`, `ReadDemand`, `ChangeGuard` |
| Sealing | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `seal` |
| Shards | [`crates/engram-store/src/tail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/tail.rs): `ShardedTail` |
| Entity locks | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `Locks`, `lock_key_sync`, `LockGuard` |
| Record latches, the write fence | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `entity_latch`, `entity_latches_for`, `WriteFence` |
| Predicates of a transaction | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs) |
| Retry and escalation | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `run_untimed`, `ESCALATED_LOSS_BOUND` |
| Test: many writers on one key | [`crates/engram-server/tests/hot_key_updates.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/hot_key_updates.rs) |
| Test: transfers under contention | [`crates/engram-store/tests/txn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/txn.rs) |

## Next

- [The write path](./write-path.md)
- [Transactions and isolation](../using/transactions.md)
