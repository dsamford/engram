# Result paging

How rows travel from the server to your program, and how to keep a large result
from using too much memory. Read this before you return more than a few thousand
rows.

> **A driver's fetch size does not limit the server's memory.** The server builds
> every row of a result before it sends the first. With `fetch_size=100` on a query
> that matches ten million rows, the server holds ten million rows and sends a
> hundred at a time.

| page | what it answers |
|---|---|
| [Result limits](./result-paging-limits.md) | the row budget, results waiting to be read, the memory ceiling, timeouts, expired credentials |
| [Bookmarks](./result-paging-bookmarks.md) | what a bookmark means, and what a read's bookmark promises |

"Paging" also names something unrelated: [paged storage](../architecture/paged-mode.md)
serves a graph larger than memory from files. `--paged-cache-mb` has nothing to do
with result size.

## Keep results small

**Use `LIMIT`.** It reduces what the server returns, and often what it builds:

```cypher
MATCH (p:Person)-[:KNOWS]->(f:Person)
RETURN p.name AS name, f.name AS friend
ORDER BY name, friend
LIMIT 1000
```

**Page by key, not by `SKIP`.** Remember the last key you saw and ask for what comes
after it:

```cypher
MATCH (p:Person) WHERE p.id > $after
RETURN p.id AS id, p.name AS name
ORDER BY id LIMIT 1000
```

Start with `$after` below the smallest id. This stays correct while rows are added or
removed. With `SKIP`, rows that move between requests are missed or repeated.

A page still goes through every row after its key to keep the first 1,000. So the first
pages of a large label cost the most, with an index or without one. If your keys are
numbers with few gaps, close the range, so that each page matches few rows:

```cypher
MATCH (p:Person) WHERE p.id > $after AND p.id <= $after + 1000
RETURN p.id AS id, p.name AS name
ORDER BY id
```

Add 1,000 to `$after` each time, and stop at the largest id: an empty page may be only a
gap. This form is fast with a range index. A uniqueness constraint alone
[does not serve ranges](./schema-constraints.md#a-constraint-does-not-serve-ranges).

**Count in the database.** `count(*)` does not build the rows it counts. On a server
started with `--row-budget 100`, over fifty nodes labelled `N`:

```cypher
MATCH (a:N), (b:N) RETURN a.i, b.i
```

This is refused, because it needs 2,500 rows.

```cypher
MATCH (a:N), (b:N) RETURN count(*) AS c
```

This answers 2,500.

**For an export**, use [`engram.export.file`](./datasets.md#from-a-running-server),
which holds one batch at a time.

## How the protocol pages

```mermaid
sequenceDiagram
    participant D as Driver
    participant S as Server
    D->>S: RUN statement
    S->>S: build every row
    S->>D: SUCCESS, column names
    D->>S: PULL n = 1000
    S->>D: 1000 RECORDs
    S->>D: SUCCESS, has_more
    D->>S: PULL n = 1000
    S->>D: the rest
    S->>D: SUCCESS, bookmark
```

Drivers do this for you. The diagram shows a result read in two pages.

- `PULL` carries `n`, how many records to send. `-1` means all that remain. Any other
  `n` below 1 is refused.
- `qid` names the result when a transaction has several open. `-1`, or none, means the
  latest.
- `DISCARD` skips rows without sending them. A driver uses it when you stop reading.

The `SUCCESS` after a page says where you are:

| it carries | meaning |
|---|---|
| `has_more: true` | pull again |
| `bookmark` | finished. See [Bookmarks](./result-paging-bookmarks.md) |
| neither | finished, in a point-in-time transaction or in a session bound to no graph |

## What is not supported

- **Producing rows as the client reads them.** That is what would make fetch size
  limit memory.
- **Results that outlive their connection.**
- **A default fetch size on the server.** The driver decides.

## Next

- [Tuning guide](../reference/tuning.md): when a query is refused.
- [Bolt and PackStream](../reference/bolt.md): the messages.

## In the source

| what | where |
|---|---|
| `RUN`, `PULL`, `DISCARD` | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs), [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs) |
| The budget example above, as a program | [`crates/engram-graph/examples/row_budget_and_folds.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/row_budget_and_folds.rs) |
| Tests | [`crates/engram-bolt/tests/a_client_with_a_fetch_size_pulls_again_while_the_server_has_more.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_client_with_a_fetch_size_pulls_again_while_the_server_has_more.rs), [`crates/engram-bolt/tests/a_pull_or_discard_of_no_records_is_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_pull_or_discard_of_no_records_is_refused.rs) |
