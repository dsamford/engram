# Commit, conflicts and group commit

This page covers what happens between a transaction's last write and its reply: the wrapper around each
statement, the checks at commit, how a conflict is retried, how one disk sync serves many commits, and what a
disk failure does. It is a detail page of [the write path](./write-path.md).

## Every write statement is a transaction

A write takes one of three routes.

```mermaid
flowchart TD
    A["Graph writes a row"] --> B{"a transaction active on this thread?"}
    B -->|yes| C["buffer it in the transaction"]
    B -->|no| D{"bulk ingest?"}
    D -->|yes| E["tail only, no log record"]
    D -->|no| F["log, then tail"]
```

A Bolt or in-process write statement takes the first route even when the client opened no transaction. The
session wraps the statement in one, runs it, commits, and runs it again if the commit finds a conflict. This
is what makes `SET n.hits = n.hits + 1` correct when many clients run it at once: the read and the write are
checked together.

The transaction is installed on the worker's thread only while the statement runs. A guard takes it out again
on every path, a panic included, so the next statement on that thread never inherits it.

Direct library calls that change an entity, such as `Graph::set_prop` with no transaction open, run as a small
transaction of their own for the same reason.

> **Bulk ingest writes no log record.** `--bulk-ingest` trades durability for load speed: a crash loses the
> load, and you run it again. See [Bulk ingest](../using/durability.md#bulk-ingest).

## The commit, step by step

A transaction that wrote nothing commits at its snapshot. It is not validated and never conflicts.

Otherwise:

1. **Outside the latch**, build the log payload of each row, encrypt it if the store encrypts, and hash it.
   This is most of the work.
2. Take the **log latch**. No other write can now allocate a timestamp.
3. Wait until every timestamp already allocated is in the tail, so validation misses nothing.
4. **Validate** (next section). On a conflict, return without writing anything.
5. Allocate **one** timestamp, and note each written key in the commit window.
6. Append one record per row. Each record but the last is marked as continued.
7. Sync the log, or under group commit record that a sync is owed.
8. Release the latch.
9. Insert every version into the tail. When the last one is in, the visible clock can pass the timestamp.

The payload hash is computed before the latch because the log is a hash chain: each record's hash covers the
one before it, so that step is serial by nature. With the payload already reduced to a 32-byte digest, the
serial step hashes a few fixed-size fields.

## What validation checks

Validation asks what other transactions committed after this one looked. It has four parts, in this order.

| Part | Refuses the commit when |
|---|---|
| **Reads** | a row it read was committed to **after the version it read**, and that commit changed something the statement read from the row |
| **Writes** | a row it wrote was committed to after its snapshot |
| **Range reads** | a row appeared in, or was deleted from, a range it depended on, such as the relationships between two nodes that a `MERGE` found empty |
| **Predicates** | a row committed after the snapshot matches a pattern the statement searched for |

**Reads are judged by what was read.** A statement that read only `n.name` is not refused because another set
`n.hits`. Each read records the property tokens it used, the record's labels, or only that the record exists.
Each commit records what it changed. Two property tokens that are equal modulo 61 share a mark, which can
cause an unnecessary retry and never a missed conflict.

**Predicates catch phantoms**, rows that did not exist when the statement looked. This is *precision locking*,
and it is on by default. See
[Phantoms and precision locking](../using/transactions-isolation.md#conditions-that-are-recorded).

### The commit window

The store answers these questions from a **commit window**: the last 65,536 committed keys, in timestamp order
(`COMMIT_WINDOW_CAP`). A binary search finds the commits after the transaction's snapshot.

When the snapshot is older than the window, or the window is switched off:

- reads, writes and range reads are answered by looking each key up in the tail and the segments. What the
  transaction read is compared with the newest version of the row;
- the predicate check walks the namespace's node records for what changed since the snapshot. This happens
  before the latch, and is counted by `engram_store_commits_that_walked_total`.

**Under the latch, a commit tests at most 4,096 changed node records** (`PRECISION_MAX_DELTA`), because every
other writer waits. With more, it tests them before it takes the latch, in up to four rounds, each over what was
committed since the last (`PRECISION_ROUNDS_MAX`). A walk counts as one of the rounds. What it
recorded is checked, or the commit is refused: if there is still more to test after the last round, the client
gets an error it may retry.

A delete inside a depended-on range is checked with a read of the row at the time the range was read. These
reads run under the latch, so they are bounded: after about 1 millisecond, or 1,553 reads in one commit, the
commit is refused rather than checked further.

### Guard rows

Creating or deleting a relationship writes a **guard row** under each of its ends. Deleting a node deletes
that node's guard row. A relationship write and a node delete therefore always touch the same key, and
whichever commits second conflicts. Without the guard, a relationship could be left attached to a node that no
longer exists.

Two relationship writes on one node also write the same guard, and that is no real conflict. So two **puts**
of the same guard row do not conflict, as long as neither transaction read the row. `--no-guard-exemption`
turns the exemption off for comparison.

Inside a transaction, guard rows are **volatile**: they are validated and published but not logged. After a
restart no transaction is in flight, so nothing needs them.

## Losing a conflict

A conflicted autocommit statement is rolled back and run again from a new snapshot, up to
`--autocommit-retries` times (4,096 by default). After that the client gets
`Neo.TransientError.Transaction.Outdated`. A conflict in an explicit transaction is returned to the client at
once, because the server cannot replay what the client decided.

When a statement loses on a key that it writes itself, it also **queues**. It takes the entity locks of the
keys involved, in sorted order, and keeps them while it retries. Waiters are served in order, so statements
that all write one hot row stop repeating each other's work. After more than 32 losses while holding locks
(`ESCALATED_LOSS_BOUND`) it lets them go and retries without. The locks only order the losers. Validation
alone decides what commits.

[Conflict escalation](concurrency-locks.md#conflict-escalation) has more on this.

## Group commit

Syncing the log for every commit would limit the server to one commit per disk sync. Under **group commit**,
the default, one **flusher** thread syncs for everyone.

1. A worker runs the messages one session has queued, and holds every reply.
2. It then compares the log's end with the **durable sequence**, the point up to which the log is known to be
   on disk.
3. If everything appended so far is durable, and none of its earlier replies is waiting, it replies at once.
4. Otherwise it hands its replies to the flusher and goes on to its next work.
5. The flusher takes every waiting hand-off, syncs **once**, and releases the replies.

A few consequences:

- **"Everything appended so far" includes other workers' writes.** A row is visible as soon as it is in the
  tail, before its sync. A read may have seen such a row, so its reply waits for that row to be durable.
- **Replies stay in order.** While one of a worker's hand-offs is waiting, its later replies go through the
  flusher too, and each connection's writer puts replies back in the order the session produced them.
- **With one client there is one sync per write.** With more, writes that arrive during a sync share the next.
- **A write is visible before it is durable.** No reply that depends on it is sent until it is.

The sync is a data sync (`fdatasync` on Linux). The log writes zeros ahead of its end, so an append does not
change the file's size: see [Space written ahead](./commit-log-format.md#space-written-ahead).

`--no-group-commit` syncs inside each commit, while the log latch is held. It exists for comparison.

## When the disk refuses a write

The log is **fail-stop**: after one failed write or sync, it refuses every later one. What happens next is the
database's `FatalPolicy`.

| Host | Policy |
|---|---|
| The server binary | sends no more answers, stops in order as on a termination signal, releases the directory lock, and exits with status 3. A restart recovers what was durable |
| An embedded database | is poisoned: the failed batch's replies are withheld, their connections closed, and every later statement refused, reads included, until the database is closed and opened again. The host process goes on |

The database cannot go on, because rows that never reached the disk are already visible to readers.

Without group commit, the sync comes before the insert into the tail. A transaction whose sync fails gets
`StoreError::Durability`, and none of its rows became visible.

## After the commit

Once its rows are visible, the commit records what it changed in the **change logs** of the structures derived
from those rows: labels, property values, adjacency, counts. Every entry carries the commit's timestamp.
Readers bring their structures up to date from those logs. See [Derived structures](./derived-structures.md).

The writer stays registered as *in flight* from before its first row until its entries are recorded. That is
what stops a reader from stamping a structure as newer than a change it does not hold: see
[the write fence](./derived-structures-rule.md#the-write-fence).

## Ids

Node and relationship ids come from a counter row. To avoid one durable write per id, a session reserves a
range: 256 ids (`--id-reservation`), or 4,096 during bulk ingest. The counter always holds the end of the
reserved range, and the reservation is written outside any transaction. An id is therefore never handed out
twice, even when a transaction rolls back or the server crashes. A restart leaves a gap where the rest of the
range was.

## In the source

| What | Where |
|---|---|
| The retry loop and escalation | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) (`ESCALATED_LOSS_BOUND`) |
| Validation and the commit window | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Transaction::commit_reporting_noting`, `ReadDemand`, `COMMIT_WINDOW_CAP`) |
| Predicates | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs) (`PredicateGuard`) |
| Buffering, guards, ids | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`Graph::store_put`, `guard_row`, `Graph::next_id`) |
| Group commit | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::sync_pending`, `Store::durable_seq`), [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) (`spawn_flusher`, `FlushJob`) |
| Fatal policy | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs) (`FatalPolicy`), [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs) (`EXIT_LOG_REFUSED`) |
| Tests | [`crates/engram-store/tests/txn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/txn.rs), [`crates/engram-store/tests/validate_commit_window.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/validate_commit_window.rs), [`crates/engram-server/tests/group_commit_fsyncs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/group_commit_fsyncs.rs), [`crates/engram-server/tests/a_latched_wal_stops_the_server_rather_than_dropping_writes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_latched_wal_stops_the_server_rather_than_dropping_writes.rs) |
