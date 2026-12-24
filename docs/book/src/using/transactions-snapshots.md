# Snapshots and long transactions

An explicit transaction that has written nothing reads the graph as it stood when
the transaction began. This page says what that covers, what it costs beside a busy
writer, and how to read an older point.

## What the snapshot covers

Every statement that only reads, until the transaction's first write, sees exactly
what was committed when the transaction began. This holds whether or not you opened
it for reading.

It does not cover:

- **Another namespace.** What `USE NAMESPACE` reads is read as it stands when the
  statement runs.
- **Statements about the graph's own records.** A statement that calls
  `engram.snapshot.pin`, `.list`, `.release` or `.run`, a `db.cdc.*` procedure, or
  `engram.algo.result.stream` or `.list`, reads the newest data throughout.
- **Anything after the first write.** From then on, statements read the newest
  committed data with your writes on top, and the commit check protects you.

## What it costs

While no other session commits to the graph, a transaction reads the graph itself,
with everything it has cached, and pays nothing extra.

Once another session commits, the transaction reads a **view** of the graph at its
snapshot, for the rest of its life. If a commit lands while a statement runs, the
statement is answered again from the view. One that writes a file
(`engram.export.file`) uses the view from the start, so that it runs once.

What the view needs is either borrowed from the graph and adjusted, or built again:

| structure | how the view gets it | cost |
|---|---|---|
| label memberships; range, trigram and full-text indexes; adjacency tables | borrowed, then nodes changed since are read again | grows with what changed |
| composite indexes | joined again from the borrowed range indexes | grows with the index |
| property columns; vector and sparse indexes | built from stored versions, once for each transaction | grows with the label |
| relationship counts, with an adjacency table to count from | the table's length | small |
| relationship counts with no such table; what `db.labels` needs and the graph does not hold | counted | grows with the graph |

So a point lookup, or a traversal, stays cheap beside a busy writer. **A transaction
that aggregates over a whole label, or runs a vector search, beside a busy writer
builds those structures for itself.** Run such a query outside a transaction if you do
not need the snapshot.

A structure is built instead of borrowed when the graph holds no copy, or when too
much changed since the transaction began. To allow borrowing, the graph keeps a record
of changes while such a transaction is open, idle or not. It keeps about an eighth of
each structure's size, counted in changes, so a node written many times uses it up
faster. `engram_view_structures_built_total` and
`engram_view_structures_seeded_total` count the two outcomes.

## At most 16 views

A graph keeps at most 16 views of its past at once:

- transactions reading their snapshot after another session has committed;
- transactions begun at a past point;
- `engram.snapshot.run` statements;
- pins, which may take at most eight.

Together they may hold no more adjacency tables and property columns than the graph
itself may: each is lent a sixteenth. Memberships and indexes a view borrowed stay in
memory for the view's life, and no budget limits those.

The statement that would need a seventeenth view is refused with
`Neo.TransientError.Transaction.MaximumTransactionLimitReached`, which drivers retry.
So are a pin, an `engram.snapshot.run` and a `BEGIN` at a past point. **Close
transactions you are not using.** An expired pin gives its place back as soon as
another view needs it.

## Read a past point

Every commit and every finished read hands the driver a
[bookmark](./result-paging-bookmarks.md). Begin a transaction with
`engram.asOf` set to one, and it reads the graph as it stood there. Drivers send it as
transaction metadata:

```js
await session.run('CREATE (:Note {text: "first"})')
const [bookmark] = session.lastBookmarks()
await session.run('MATCH (n:Note) SET n.text = "second"')

const tx = await session.beginTransaction({ metadata: { 'engram.asOf': bookmark } })
const result = await tx.run('MATCH (n:Note) RETURN n.text AS text')
console.log(result.records[0].get('text')) // first
await tx.commit()
```

- The transaction can only read.
- The bookmark must be one this server issued for this graph. A plain number is
  refused.
- It cannot call the `engram.snapshot.*` procedures.
- The point must still be held. History that a purge removed is gone. To keep a point,
  [pin it](../reference/procedures-snapshots.md).

## In the source

| what | where |
|---|---|
| Views and their limit | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `view_at_snapshot`, `SNAPSHOT_VIEWS_MAX`, `SNAPSHOT_PIN_MAX` |
| Choosing the graph or the view | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `read_at_snapshot` |
| Tests | [`crates/engram-graph/tests/a_view_of_a_transactions_snapshot_is_caught_up_from_its_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_view_of_a_transactions_snapshot_is_caught_up_from_its_graph.rs), [`crates/engram-graph/tests/a_view_of_a_transactions_snapshot_takes_its_graphs_adjacency.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_view_of_a_transactions_snapshot_takes_its_graphs_adjacency.rs) |
