# Bookmarks

A bookmark names a point in your graph's history. The server hands one over when a
result ends and when a transaction commits. Drivers keep the latest for you. You need
this page if you read past points, or compare bookmarks.

## What it names

The latest commit of your graph whose rows were visible when the statement was answered.
If the graph has not committed since the server started, it names the server's clock at
the start.

- It is taken when the statement finishes running. A commit that another session makes
  while you are still reading rows is not in it.
- The `COMMIT` of a transaction that wrote names that commit, or a later one of the
  graph.
- The `COMMIT` of a transaction that only read names the point of its last statement. A
  statement in a transaction that has written nothing names the graph's latest commit at
  the transaction's snapshot.

The bookmarks one session receives never go backwards, even if the server closes the graph
and opens it again. Only your own graph's commits move them. So two equal bookmarks say
that your graph has not committed in between, and nothing about other tenants.

| authentication | form |
|---|---|
| off | `eg:<number>`. You can compare the numbers |
| on | `eg3:…`, sealed. It opens only in the realm that issued it, and any other form is refused |

No bookmark is given by a point-in-time transaction, or by a session bound to no graph.
Your driver keeps the one it had.

## Use one

- **Read that point again.** Begin a transaction with `engram.asOf` set to it. See
  [Read a past point](./transactions-snapshots.md#read-a-past-point), and
  [point-in-time procedures](../reference/procedures-snapshots.md).
- **Match it with the change feed.** A change's `txId` is the bookmark of its commit.

A driver that sends bookmarks to a new session does not make Engram wait. There is one
server, and it always has the newest data. Waiting on a replica is not built. See the
[Roadmap](../roadmap.md).

## What a read's bookmark promises

It is at or after every commit the read could have seen, and never names a commit made
after the answer.

So a transaction begun at that bookmark reads what the read read, with one exception. A
statement outside a transaction reads row by row. If another session's commit landed while
it ran, it may have seen part of that commit, and no single point gives the same answer. To
avoid that, read inside an explicit transaction.

## In the source

| what | where |
|---|---|
| Making and opening bookmarks | [`crates/engram-bolt/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/session.rs), [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) |
| The point a graph has reached | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `visible_point` |
| Tests | [`crates/engram-server/tests/a_bookmark_across_a_rotation_of_its_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_bookmark_across_a_rotation_of_its_key.rs) |
