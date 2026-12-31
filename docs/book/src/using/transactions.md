# Transactions and isolation

Several sessions can read and write at once. Readers never block writers, and
writers never block readers. When two transactions collide, one of them is refused
at commit and runs again. This page says what you can rely on, and what you must
write to rely on it.

| page | what it answers |
|---|---|
| [Conflicts and retries](./transactions-retries.md) | which transactions collide, how to retry with code to copy, taking a node as a lock, every error code |
| [Isolation in detail](./transactions-isolation.md) | exactly what a commit checks, and which anomalies can still happen |
| [Snapshots and long transactions](./transactions-snapshots.md) | what a transaction reads before its first write, what that costs beside a busy writer, reading the past |

## The short version

| | what you get |
|---|---|
| a statement on its own that can write | runs as a transaction. The server re-runs it if it loses a race, with [one exception](./transactions-retries.md#a-write-that-cannot-see-its-node) |
| a statement on its own that only reads | sees committed data, row by row. It may see part of a commit that lands while it runs |
| an explicit transaction, before its first write | every statement that only reads sees the graph as it stood when the transaction began |
| an explicit transaction, from its first write on | statements read the newest committed data, with the transaction's own writes on top, but for a [vector search](./cypher-support-search.md#in-a-transaction). The first writing statement does so too |
| `COMMIT` of a transaction that wrote | refused if another session changed what it read or wrote. Nothing is published |
| `COMMIT` of a transaction that only read | succeeds |

A commit is all or nothing. Its rows become visible at one point, and a crash never
leaves half of it. See [Durability](./durability.md).

**This is stronger than snapshot isolation, and it is not full serializability.**
Lost updates and write skew on rows you read are refused. Some cases where another
session **adds** a row that your condition would have matched are not, and they
include ordinary `WHERE` conditions. If a rule
must hold, declare a [constraint](./schema-constraints.md). See
[What can still go wrong](./transactions-isolation.md#what-can-still-go-wrong).

## A transaction from a driver

Put reads and the writes that depend on them in one managed transaction. The driver
runs it again if it loses a race:

```js
await session.executeWrite(async tx => {
  const r = await tx.run(
    'MATCH (a:Account {id: $from}) RETURN a.balance AS balance', { from: 'a-1' })
  if (r.records[0].get('balance').toNumber() < 50) throw new Error('not enough')
  await tx.run('MATCH (a:Account {id: $from}) SET a.balance = a.balance - 50', { from: 'a-1' })
  await tx.run('MATCH (a:Account {id: $to}) SET a.balance = a.balance + 50', { to: 'a-2' })
})
```

```python
def transfer(tx, source, target, amount):
    record = tx.run("MATCH (a:Account {id: $id}) RETURN a.balance AS balance",
                    id=source).single()
    if record["balance"] < amount:
        raise ValueError("not enough")
    tx.run("MATCH (a:Account {id: $id}) SET a.balance = a.balance - $n", id=source, n=amount)
    tx.run("MATCH (a:Account {id: $id}) SET a.balance = a.balance + $n", id=target, n=amount)

with driver.session() as session:
    session.execute_write(transfer, "a-1", "a-2", 50)
```

If two of these run at once on one account, one commits. The other is refused, reads
the new balance, and decides again.

A single statement that reads and writes needs no transaction around it. This never
loses an increment, however many sessions run it at once:

```cypher
MATCH (n:Counter {id: 1}) SET n.hits = n.hits + 1
```

## The life of a transaction

```mermaid
stateDiagram-v2
    [*] --> Reading: BEGIN
    Reading --> Reading: read the snapshot
    Reading --> Writing: first write
    Writing --> Writing: read newest data, buffer writes
    Reading --> Committed: COMMIT
    Writing --> Checked: COMMIT
    Checked --> Committed: nothing it read or wrote has changed
    Checked --> Refused: another session got there first
    Reading --> RolledBack: ROLLBACK, error or timeout
    Writing --> RolledBack: ROLLBACK, error or timeout
    Refused --> [*]: run it again
    Committed --> [*]
    RolledBack --> [*]
```

The diagram shows the states of an explicit transaction. Writes are buffered, so no
other session sees them before the commit.

## Rules to know

- **An error ends the transaction.** After a statement fails, the driver cannot run
  another in it. Roll back and start again.
- **A deadline can end it.** Each statement is held to the server's statement
  timeout, 30 minutes by default. A driver's transaction timeout can shorten that
  and never lengthen it. See [Timeouts](./result-paging-limits.md#timeouts).
- **Opened for reading, it cannot write.** A write in it is refused with
  `Neo.ClientError.Statement.AccessMode`.
- **It cannot mix schema changes and writes.** See
  [Schema changes in a transaction](./schema-statements.md#schema-changes-in-a-transaction).
- **It cannot hold `CALL { } IN TRANSACTIONS`**, which commits as it goes.
- **Its queries run on one thread.** Queries in an explicit transaction are not
  split across workers. Graph algorithm calls in `stream`, `stats` or (before the transaction's first write) `mutate`
  mode are, on a server with a query pool, which is the default. An algorithm's
  `write` mode is refused in an open transaction, because it commits separately.
- **Keep it short, and do no network calls in it.** The longer it is open, the more
  likely it is to lose a race, and the longer its commit can take. See
  [A transaction older than the commit window](./transactions-isolation.md#a-transaction-older-than-the-commit-window).

## With --bulk-ingest

A server in [bulk-ingest mode](./bulk-loading-bulk-ingest.md) gives none of this to
a statement on its own. Such a statement publishes its writes as it runs, and is
not checked or re-run. An explicit transaction is still checked, but not protected from
statements that run on their own beside it. Not even a uniqueness constraint protects
writes from each other here. Use the mode only while nothing else writes.

## Next

- [Durability and recovery](./durability.md): what a commit survives.
- [The write path](../architecture/write-path.md): checking, logging and publishing.
- [Tuning guide](../reference/tuning.md): when conflicts are high.

## In the source

| what | where |
|---|---|
| Commit, read set, validation | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `ReadDemand`, `ChangeGuard` |
| Transactions over the graph | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `GraphTxn`, `commit_owned`, `view_at_snapshot` |
| Autocommit, `BEGIN`, `COMMIT` | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `read_at_snapshot`, `commit_failure` |
| Tests | [`crates/engram-graph/tests/transaction.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/transaction.rs), [`crates/engram-graph/tests/concurrent_write.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/concurrent_write.rs), [`crates/engram-store/tests/txn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/txn.rs) |
