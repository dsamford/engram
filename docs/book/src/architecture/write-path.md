# The write path

This page follows a write from a Cypher statement to its acknowledgement. Read it to learn when a write
becomes visible, when it is safe on disk, and what a crash at each point leaves behind. The parts it uses are
described in [the storage engine](./storage-engine.md) and [the commit log](./commit-log.md).

## The short version

1. The statement runs inside a transaction. Its writes are buffered.
2. At commit, the store checks that nothing the transaction depended on has changed. If something has, the
   statement runs again from the start.
3. All of the transaction's rows get **one** commit timestamp and are appended to the log.
4. The rows are inserted in the tail. Readers can now see them.
5. The log is synced to disk.
6. The reply is sent.

Under group commit, which is the server's default, step 5 is shared by many commits, and no reply leaves
before the sync that covers it.

The diagram shows one autocommit write under group commit:

```mermaid
sequenceDiagram
    participant C as client
    participant W as worker
    participant L as log latch
    participant T as tail
    participant F as flusher
    C->>W: CREATE ...
    W->>W: run, buffer the writes
    W->>W: build and hash the log payloads
    W->>L: take
    Note over W,L: validate, take one timestamp, append
    W->>L: release
    W->>T: insert each version
    Note over T: the visible clock passes the timestamp
    W->>F: hold the reply
    F->>F: one fdatasync for everything appended
    F-->>C: SUCCESS
```

## The rows a write produces

One statement usually writes several rows. All of them share the commit timestamp.

| Change | Rows |
|---|---|
| Create a node | its record, and one membership row per label |
| Create a relationship | its record, an outgoing row under the source, an incoming row under the target, and a guard row under each end |
| Set a property | the record again, whole |
| A property under a uniqueness constraint | a marker row whose key is a digest of the value |
| Delete | a tombstone for each row above |

The outgoing and incoming rows are why a traversal in either direction is one contiguous range of keys.
[Key encoding](./key-encoding.md#the-rows-of-a-graph) lists every row family with its bytes.

A `SET` that leaves a record exactly as it was writes no row. It still counts as a property set in the
statement's summary, and its read still takes part in conflict checks.

## The guarantees

| Guarantee | Why it holds |
|---|---|
| All of a commit is visible, or none | every row carries one timestamp, and the visible clock passes it only when all of them are in the tail |
| All of a commit survives a crash, or none | each record but the last says that more follow, so recovery drops a commit that was cut short |
| No reader sees a row the log does not have | the append comes first, under the latch that allocates the timestamp |
| An acknowledged write is on disk | the reply waits for a sync that started after the append |
| A statement never commits on a stale read it depended on | commit validates what was read as well as what was written |

A statement outside an explicit transaction reads the newest committed rows as it goes, so it can see part of
a commit that lands while it runs. See
[What one statement sees](../using/transactions-isolation.md#a-statement-on-its-own).

## What a crash leaves

The code names the points where a crash matters. Tests and the simulation stop the store at them and check
what recovery does.

| Crash point | State on disk | After recovery |
|---|---|---|
| `store.before_log_append` | nothing of the write | the write is absent |
| `store.between_a_commits_records` | some records of the commit, the last marked as continued | the whole commit is dropped |
| `store.between_log_and_publish` | every record, perhaps not yet synced | present if the records reached the disk, absent if they did not. Never acknowledged, so both are correct |
| after the sync, before the reply | every record | the write is present, and the client does not know |

In the last two cases the client got no answer. A client that retries should use a statement that is safe to
repeat, such as a `MERGE` on a key.

## The detail pages

| Page | Answers |
|---|---|
| [Commit, conflicts and group commit](./write-path-commit.md) | What exactly is validated? What happens on a conflict? How are syncs shared? What does a disk failure do? |
| [How a writing statement finds its rows](./write-path-statements.md) | When does a writing `MATCH` use an index? What do `DELETE` and `MERGE` read? Why are starts bound in chunks? |

## In the source

| What | Where |
|---|---|
| Statement to transaction, and the retry loop | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) |
| Rows for nodes and relationships | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`Graph::create_rel`, `Graph::delete_node`) |
| Commit | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Transaction::commit_reporting_noting`) |
| The flusher | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) (`spawn_flusher`) |
| Tests | [`crates/engram-store/tests/recovery.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/recovery.rs), [`crates/engram-store/tests/a_commit_cut_short_by_a_crash_is_not_replayed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_commit_cut_short_by_a_crash_is_not_replayed.rs), [`crates/engram-server/tests/group_commit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/group_commit.rs) |
