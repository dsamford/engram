# Point-in-time reads

You can read the graph as it stood at an earlier commit while it keeps changing. Use this for a reproducible
evaluation set, a training snapshot or an audit. Pin a point to keep it readable, then run statements at it.

```cypher
CREATE (:Document {id: 1, text: 'first'});
CALL engram.snapshot.pin('evaluation', 86400) YIELD bookmark RETURN bookmark;
```

The pin keeps this point for a day. Later, read there with the bookmark as `$bookmark`:

```cypher
CALL engram.snapshot.run($bookmark, 'MATCH (d:Document) RETURN d.id AS id, d.text AS text')
YIELD value
RETURN value.id, value.text
```

There are two ways to read at a point: `engram.snapshot.run` for one statement, and
[a point-in-time transaction](#a-point-in-time-transaction) for several.

## The procedures

| procedure | yields | meaning |
|---|---|---|
| `engram.snapshot.pin(name, ttlSeconds)` | `name`, `bookmark` | pin the graph as it stands now |
| `engram.snapshot.run(bookmark, statement, [params])` | `value` | run a read statement at a point. Each row is a map |
| `engram.snapshot.list()` | `name`, `bookmark`, `expiresInSeconds` | the graph's live pins |
| `engram.snapshot.release(name)` | `released` | release a pin early. `released` says whether a live pin went |

When sessions authenticate, `pin`, `list` and `release` need the `server_admin` role, because a pin holds back
compaction for every tenant. They act on the session's own graph, so a session bound to no graph, such as an
administrator's, is refused them too.

### Pins

- A pin keeps every version its view can read, until it expires or is released. That costs storage.
- Pinning a name again replaces that pin.
- The longest a pin may last is a day, unless [`snapshot_pin_max_secs`](./configuration-limits.md#limits) says otherwise.
- **Encrypting a property ends the pins taken before it.** One taken while the old values are still being rewritten keeps them
  unencrypted until it ends. If that matters, pin once the rewrite is done.
- A graph holds at most 8 live pins. A ninth is refused until you release one.
- Each pin takes one of the 16 places a graph has for views of its past, which its
  [transactions](../using/transactions.md) and unpinned reads share. When every place is held, a pin or an
  unpinned read is refused with the retryable
  `Neo.TransientError.Transaction.MaximumTransactionLimitReached`. An expired pin gives its place up when it is
  needed.

### `engram.snapshot.run`

- The statement must be a literal or a parameter. It is authorized and checked as if you ran it directly: a
  label, property or procedure you may not use is refused inside it.
- It must be a read. A statement that may write is refused.
- It may not itself call `engram.snapshot.run`.
- If your rights hide some rows from you, it returns no nodes or relationships. Return their properties or
  `elementId`, and match them here.
- Run inside an open transaction, it does not see that transaction's writes and does not disturb them.

All four procedures are refused in a statement that is itself reading at a point, with
`Neo.ClientError.Statement.SemanticError`. Call them outside that transaction.

## A point is a bookmark

A point is one of these bookmarks: the one a pin returned, one from a transaction's `COMMIT` or last `PULL`, or
the `txId` of a [change](./procedures-change-feed.md#what-a-row-holds). It names a commit of your own graph, so
two pins with no commit of yours between them give the same point. A number is refused, because the store's
clock moves with every tenant's commits.

## A point-in-time transaction

Set `engram.asOf` to a bookmark when you begin a transaction. Every statement in it reads at that point, under
your usual rights, and a write is refused with `Neo.ClientError.Statement.AccessMode`. Drivers set it through
transaction metadata:

```js
const tx = session.beginTransaction({ metadata: { 'engram.asOf': bookmark } })
```

You may give it at the top of `BEGIN`'s extras instead. Named in both places, it is refused. It is also refused
on `RUN`, because it opens a transaction. In the Rust library use `TxOptions::as_of(bookmark)`.

The transaction returns no bookmark, from its statements or its `COMMIT`. Your driver keeps the one your
session's own work left.

| you see | code |
|---|---|
| `engram.asOf` is a number, or a bookmark not issued to your session | `Neo.ClientError.Transaction.InvalidBookmark` |
| the point is no longer held | `Neo.ClientError.Transaction.TransactionStartFailed` |
| every place for a view is held | `Neo.TransientError.Transaction.MaximumTransactionLimitReached` |
| the bookmark's key cannot be reached now | `Neo.TransientError.General.DatabaseUnavailable` |

`engram.snapshot.run` reports the first two as `Neo.ClientError.Statement.SemanticError`.

## What you can read, and for how long

- **A pinned point** is exact for as long as the pin lives, however much the graph changes.
- **An unpinned point** is readable until a compaction passes it. Then it is refused, never answered with
  versions missing. If your graph has not committed since that point, it is still answered, because the present
  reads the same.
- The first read of a view builds the indexes it needs, as a cold start does. A pinned view stays warm.
- **Encryption is judged now, not then.** If a property is encrypted or a column key destroyed after the pin,
  the pin withholds what the graph now withholds. This also applies to the next statement of an open
  point-in-time transaction.

### After a restart

A pin does not survive a restart. What remains readable depends on the storage mode:

- **`--data-dir`**: every point the log's history still holds.
- **`--paged-dir`**: every point at or after the newest commit that the last full compaction merged. This line
  can differ from the one before the restart. A point is refused after it if it lies between the two and a pin
  or the change feed's window had held compaction back. A point may be read after it that was refused before,
  when unsealed writes had put the line higher. It is read exactly.
- If the directory holds a segment file in an older format, or a full compaction's output from an earlier build
  that recorded only its newest version, every point before that start is refused.

## In the source

| What | Where |
|---|---|
| the procedures and their refusals | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `snapshot_procedure`, `point_refused` |
| pins, views and their limits | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `snapshot_pin`, `view_at_point`, `SNAPSHOT_PIN_MAX`, `SNAPSHOT_VIEWS_MAX` |
| `engram.asOf` | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `open_as_of`, `as_of_named` |
