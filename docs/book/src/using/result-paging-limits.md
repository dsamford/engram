# Result limits

The bounds a statement and its result meet, and what your program sees at each.

| bound | default | when it is passed |
|---|---|---|
| rows one statement may hold (`--row-budget`) | from memory | refused, `Neo.ClientError.Statement.SemanticError` |
| values one expression may build | the row budget, at least 1,000,000 | refused, `Neo.ClientError.Statement.ArgumentError` |
| results waiting to be read (`unpulled_results_mb`) | 1 GiB for each identity | refused. Transient while other open results are the cause |
| the process's memory (`--memory-max-mb`) | what the process may use | new statements are refused as transient |
| running time (`statement_timeout_seconds`) | 30 minutes | cancelled |
| idle connection (`--read-timeout-secs`) | 300 seconds | closed |

## The row budget

It limits the rows a statement holds while it runs, including rows in the middle that
you never see. A statement that needs more is refused. The alternative is that the
operating system ends the process, and every session with it.

```text
Neo.ClientError.Statement.SemanticError
row budget exceeded: the statement materialised more intermediate rows than its share of the 100-row budget allows; it would exhaust memory rather than stream
```

Rewrite the statement: add a `LIMIT`, start from fewer nodes, aggregate earlier, or
split the work.

**The default** is a quarter of the memory the process may use, at 96 bytes for each
row, and at least 1,000,000 and at most 4,000,000,000 rows. The memory counted is:

| platform | memory the process may use |
|---|---|
| Linux | the smallest cgroup limit on its own cgroup or any above it, or the machine's `MemTotal`, whichever is lower |
| Windows | the job object's limit, else the machine's memory |
| macOS | the machine's memory |

A lower `--memory-max-mb` is used instead. The server prints the figure and where it
came from when it starts.

**It is shared.** The server divides it among the tenants whose graphs are open, and
each tenant's part among that tenant's running statements. A statement's share is
never below 1,000,000 rows, or the whole part if that is smaller. One tenant's
statements never shrink another's share. The message names the configured budget,
whatever the share was.

**Set `--row-budget N`** when two machines must refuse at the same row.
`--row-budget 0` removes the limit, on rows and on list values unless
`[limits] list_values` sets its own. The server then reports a weakened default at every
start, and in the audit trail's record of it.

### Lists and strings

One evaluation of an expression may build as many list values as the configured
budget, whatever else is running, and never fewer than 1,000,000. `[limits] list_values`
sets another number. Strings count one value for each 64 bytes.

Everything that builds a list counts: `range()`, comprehensions, list literals, joining
lists, a `reduce` that grows a list. A function that could build much more than it is
given is refused before it starts:

```text
Neo.ClientError.Statement.ArgumentError
range() of 2000000 values would build more values than one expression may under the statement's row budget
```

What counts is what is held at once. A list that is built and dropped for each row does
not add up, so short lists in a long scan cost nothing. `collect()` is limited by the
rows it reads, and not by this.

## Results waiting to be read

`unpulled_results_mb` under [`[limits]`](../reference/configuration.md) limits what one
identity's sessions have asked for and not yet read, all together. With authentication
off, all sessions share one allowance.

A result that would pass it is refused. While the identity's other open results are the
cause, the error is transient: read or close them and try again.

A result stops counting when it is read to the end, discarded, or let go of. It is let go
of at `RESET` and `LOGOFF`, when the connection closes, when the session is revoked, or
when a reloaded revocation list names the connection's certificate.

**Records you pulled still count until the server has written them to the
connection.** So a client that pulls and never reads its socket is limited too. If you
read what you pull, only a few bytes for each record go on counting, and any lists the
records share, until the result ends.

## Results and an expired credential

If a session's credential expires while you read a result, **you can finish reading
it.** The rows were built and authorized before the expiry.

- Each `PULL` must come within a minute of the one before, or of the statement's answer.
- All of it must finish within ten minutes of the expiry. An operator can shorten that
  with `[limits] expired_stream_drain_secs`, and cannot lengthen it. `0` stops results at
  the expiry itself.
- Past either limit the result is let go, and the next `PULL` is refused with
  `Neo.ClientError.Security.TokenExpired`.
- The session's next **statement** is refused with that code at once. It also lets go of
  every result not yet read.
- An open transaction is not kept. It is rolled back.

On a connection with a verified client certificate, the credential also expires when the
certificate does, even if you logged on with a password or a token.

## The memory ceiling

`--memory-max-mb` limits the whole process over time. Its default is the same memory
figure the row budget starts from.

| memory in use | effect |
|---|---|
| above 90% of the ceiling | new statements are refused with a transient error that carries `retry_after_ms`. Drivers retry |
| below 80% | they are admitted again |
| between, once memory has stopped falling for three seconds | one statement at a time for each tenant |

It refuses new statements only. The row budget is what holds one that is already
running. On a platform where the server cannot read its own memory it enforces no
ceiling, and says so at the start. Linux, Windows and macOS all work.

## Timeouts

**The statement timeout** cancels a statement with
`Neo.ClientError.Transaction.TransactionTimedOut`. Set it with
`statement_timeout_seconds` under `[limits]`. A driver's transaction timeout can shorten
it for one transaction, never lengthen it, and is reported as
`Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration`:

```js
await session.run('MATCH (p:Person) RETURN count(p) AS n', {}, { timeout: 5000 })
```

**The idle timeout** closes a connection that has been silent for
`--read-timeout-secs`. Waiting for a long query is not silence. Holding a result you do
not read is. It protects the server from clients that connect and say nothing, so turning
it off gives that up. See
[Connection problems](./connecting-problems.md#limits-and-timeouts).

## In the source

| what | where |
|---|---|
| The budget and its shares | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `row_budget_share`, `MEMORY_HIGH_WATER_PCT`, `MEMORY_LOW_WATER_PCT` |
| Its default | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ASSUMED_BYTES_PER_ROW`, `MIN_AUTO_ROW_BUDGET`, `MAX_AUTO_ROW_BUDGET` |
| Results waiting, expiry | [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs): `EXPIRED_STREAM_IDLE_MS`, `EXPIRED_STREAM_DRAIN_MS` |
| Settings | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `LimitSettings` |
| Tests | [`crates/engram-graph/tests/the_row_budget_is_a_shared_pool.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_row_budget_is_a_shared_pool.rs), [`crates/engram-server/tests/a_principals_unpulled_results_are_held_to_its_allowance.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_principals_unpulled_results_are_held_to_its_allowance.rs) |
