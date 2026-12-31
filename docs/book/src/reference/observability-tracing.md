# Statement timing and tracing

Use this page when you know which statement is slow or heavy and want to know why. It covers the server's own timings,
the slow-statement line, the memory growth report, and how to trace one statement.

| You want | Use |
|---|---|
| Which statements are slow | [`/statement-shapes`](#each-shapes-response-times), or the [slow-statement line](#slow-statements) |
| Which part of the time grew | The [phases](#where-a-statements-time-goes) |
| The server's time for one statement, in the client | [`t_first` and `t_last`](#a-statements-server-time-in-its-summary) |
| What one statement did | [The trace marker](#per-statement-tracing) |
| Which statement inflated memory | [The growth report](#statements-that-grow-memory) |

## Where a statement's time goes

Every statement is timed in phases:

```mermaid
flowchart TD
    A["Bytes arrive"] -->|queue| B["Worker takes the turn"]
    B -->|behind| C["Its handler starts"]
    C -->|parse| D["Registered"]
    D -->|execute| E["Result ready"]
    E -->|commit| F["Written to the log"]
    F -->|durable| G["Reply released"]
```

| Phase | What it covers |
|---|---|
| `queue` | The wait for an engine worker |
| `behind` | The wait behind the same session's earlier statements. A connection runs one statement at a time, so a client that pipelines sees this grow. More workers do not shorten it |
| `parse` | Parsing, authorization and registration |
| `execute` | Evaluation, and any wait inside it, such as a wait for another statement's build of an index or an adjacency table |
| `commit` | Every commit attempt, summed over re-runs |
| `durable` | The wait for the log's sync, and for the audit records the reply follows |
| `total` | From the bytes arriving to the reply released |

Statements are counted as `read` or `write`. A write is one that can write by its syntax, a schema statement, or an
explicit transaction's `COMMIT`. A statement refused before it runs is not timed, and neither is an administrative
statement.

The metrics are cumulative: `engram_statement_phase_micros_total` and `engram_statement_phase_slower_than_total`. The
difference between two scrapes is the distribution for that window.

## Slow statements

A statement whose total reaches `slow_statement_ms` under [`[diagnostics]`](configuration-limits.md#diagnostics) is named in
the log. The default is 1,000 ms, and `0` names none. One line is written a second at most:

```text
[engram-server] t=<ms> slow statement <total> ms: queue <ms> ms, behind its session <ms> ms, parse <ms> ms, execute <ms> ms, commit <ms> ms (<n> attempt(s)), durable <ms> ms; <kind> in realm <realm> namespace <namespace>; ended: <ended> (<n> more passed over since the last line); built or waited for <kind> <ms> ms, <kind> <ms> ms; blocks from disk <n>, <ms> ms: <shape> [<digest>]
```

`<ended>` says how it ended:

| Value | Meaning |
|---|---|
| `answered` | It succeeded |
| `refused past its share` | It passed its share of the [statement memory pool](./tuning-memory.md#a-statement-is-refused-past-its-share) |
| `stopped: <why>` | `timeout`, `transaction timeout`, `reset`, `client gone`, `credential expired`, `sessions revoked`, `shutdown`, `read timeout`, `certificate revoked` or `certificate expired` |
| `error <kind>` | Any other refusal, by the engine's kind: `error semantic`, `error memory pressure` and so on. An explicit transaction's `COMMIT`, timed as a statement of its own, ends `answered`, `error conflict` or `error graph` |

`built or waited for` says how much of `execute` went into structures the statement reads, whether it built them itself
or waited for another statement to. It is left out when there were none of a millisecond or more. The times do not
overlap. The kinds are `undeclared range index`, `declared range index`, `composite index`, `adjacency table`,
`membership`, `column gather`, `full-text index`, `trigram index`, `relationship population` (every relationship of a
type), `adjacency rows with no table` (rows read from the store because no current table held them), and `a commit that
published` (the wait for a commit of the graph to end before reading cached columns). With `--gathers-in-turn` there are two more: `its
turn to gather`, and `a turn to gather that never came` for a statement stopped while it waited.

`blocks from disk` says how many blocks the statement read from the paged store's files because the block cache did not
hold them, and the time those reads took. It is left out below a millisecond. This time is part of the times before it.
It is summed over all the statement's threads, so it can be more than `execute`. Many blocks in little time came from the
operating system's cache, not from the disk.

A statement slowed only by the wait for durability has no shape on its line, which then ends `its shape is not kept,
being under the threshold when its handler ended`. Statements passed over between lines are counted on the next line and
in `engram_slow_statement_lines_passed_over_total`.

### Waits for a worker

A turn that waited a second or more for a worker names what the workers were doing, once in five seconds at most:

```text
[engram-server] t=<ms> a turn waited <ms> ms for one of <n> engine workers, and <ms> ms behind its session's earlier statements; statements in flight: <n>; engine workers idle: <n> (<n> parked), sessions ready: <n>, held at a share: <n>; its realm <realm> runs <n> turn(s), a realm's share <n>; its worker took it <how>, free <ms> ms before
[engram-server] t=<ms> the turn waited behind statement <i> on conn <id>, running <s> s …
```

The running statements follow, longest first, eight at most. `<how>` says how the worker came by the turn: `picked from
the queue`, `handed to it` (it had served the session last), `offered to the lane`, or `kept on it from the turn before`.
A session with no tenant says `it counts to no realm`, and a server with no share in force `no share held`.

Compare the last figure, how long the worker had been free,
with the wait. If the worker had been free as long as the turn waited, the workers were not the cause: the tenant was at
its share, or a wake-up was missed. Otherwise every worker was busy, and the statements listed are why.

## Each shape's response times

`GET /statement-shapes` on the [metrics listener](./observability.md#turn-metrics-on) lists statements by shape, with
their `total` times since the server started. That is the time the server is answerable for, with no client or network
in it. A shape is a statement with its literals masked.

```sh
curl -s http://127.0.0.1:9464/statement-shapes
```

```json
{"sketch":{"from_us":25,"per_octave":4,"reports":"the upper edge of the percentile's bucket"},
 "shapes":[{"digest":"ec9e0932698c7321","kind":"write","shape":"CREATE (p:Person {name: ?}) RETURN p.name",
            "count":5,"total_ms":<ms>,"p50_ms":<ms>,"p95_ms":<ms>,"p99_ms":<ms>,"max_ms":<ms>,
            "buckets":[[<index>,<n>],...]},...],
 "other":{"read":{...},"write":{...}}}
```

- The 200 shapes with the most total time are listed, most first. Each thread keeps 256 shapes and sums the rest by kind
  under `other`.
- `digest` is the one the slow-statement line prints. `kind` is what the statement did, so one shape can appear as both.
- The shape text is cut to 240 characters. It can be empty for a shape first seen after 4,096 others.
- Different parameters are one shape. A list literal of another length is another shape.

**Reading a window.** Bucket `0` holds times up to 25 microseconds, and bucket `i` those up to `25 × 2^(i/4)`. Buckets
are cumulative over time, so subtract two readings to get the distribution between them. A percentile is its bucket's
upper edge, or the maximum when that is lower. It is never below the true value, and at most 19% above it.

To find a statement's digest without a server:

```sh
cq --shape 'MATCH (p:Person {name: "Ada"}) RETURN p'
```

## A statement's server time in its summary

The server also reports each statement's time to its client, in the fields Neo4j uses:

| Field | Driver name | What it covers |
|---|---|---|
| `t_first`, in `RUN`'s `SUCCESS` | `resultAvailableAfter` | From the handler starting to the result being ready |
| `t_last`, in the `SUCCESS` that ends the stream | `resultConsumedAfter` | From that answer to the last row read or discarded |

Both are whole milliseconds, rounded down. Engram runs a statement whole before it answers `RUN`, so `t_first` is the
execution and `t_last` the streaming. Neo4j splits its execution across both, so compare only their sum between the two
engines.

Neither field includes the wait for a worker, the commit of an autocommit write, or the wait for durability. For those
use `total` above. A result read in several `PULL`s has the client's round trips in its `t_last`. An embedding that
registers no clock sends `t_first` as 0 and no `t_last`.

## Per-statement tracing

| You want | Set |
|---|---|
| Every statement as it arrives | `trace_statements = true` under [`[diagnostics]`](configuration-limits.md#diagnostics) |
| Every statement's counters, largest first | `trace_counters = true` under `[diagnostics]` |
| Every statement's plan | `trace_plan = true` under `[diagnostics]` |
| **One** statement | The marker `/* engram:trace */` |

A server started without a configuration file takes the first three from `ENGRAM_TRACE_STATEMENTS`,
`ENGRAM_TRACE_COUNTERS` and `ENGRAM_TRACE_PLAN`, each set to `1`. With a file those variables are ignored, and the start
says so.

**Prefer the marker** on a busy server. It traces one statement and nothing else:

```cypher
/* engram:trace */ MATCH (p:Person)-[:KNOWS]->(f) RETURN count(f)
```

The marker needs permission, because the client chooses it and the server pays: a traced statement can cost an order of
magnitude more, and it is written to the server's log.

- With authentication on, the principal needs `TRACE` on the server, or the `server_admin` role.
- With authentication off, set `marker = true` under `[trace]` in the configuration file. The environment variable
  `ENGRAM_TRACE_MARKER` is ignored, and the start says so.

Without permission the marker is an ordinary comment. The server counts it in `engram_bolt_trace_marker_ignored_total`
and notes it once in the log.

### Counters only a trace shows

A trace lists every counter its statement recorded. Two families are not in any metric.

Graph algorithms (see [Graph algorithms](../architecture/graph-algorithms.md) for the ceilings and the result cache):

| Counter | What it tells you |
|---|---|
| `algo.refused for all-pairs work` | The projection was refused against the work ceiling |
| `algo.fixpoint iterations`, `algo.fixpoint hit the iteration cap` | Whether it converged or stopped at `maxIterations` |
| `algo.fixpoint parallel`, `algo.fixpoint below the parallel floor` | Whether it ran in parallel or was too small to |
| `algo.concurrency narrowed the executor` | A `concurrency` setting lowered the width. It can never raise it |
| `algo.result published`, `algo.result served from the cache`, `algo.result evicted for budget` | What happened to a `mutate` result |
| `algo.graph built`, `algo.runs`, and one for each algorithm such as `algo.pagerank runs` | How many projections and runs the statement made |
| `algo.weights defaulted`, `algo.sssp refused a negative weight`, `algo.lpa oscillated` | Cautions about the input |

Text indexes:

| Counter | What it tells you |
|---|---|
| `graph.trigram index built`, `graph.trigram index caught up`, `graph.trigram index still current` | Whether this statement paid for a build, a catch-up or nothing |
| `graph.trigram index rebuilt for a label change` | A label change forced a rebuild |
| `trigram.overlay folded` | A fold of the whole index ran on this statement |
| `interp.seed sought a trigram index`, `interp.trigram probe declined` | Whether the index was used, or declined for too many candidates |
| `graph.term index built`, `graph.term index incrementally maintained`, `graph.term index built by another worker`, `graph.term index cache hit` | The same for a full-text index |
| `graph.fulltext answered from the index`, `graph.fulltext fell back to a scan` | Which way a full-text query was answered |
| `store.term index built`, `store.term index caught up`, `store.term index queries` | The life of a full-text index's term store: a build, a catch-up of changed documents, a query |
| `cypher.regex evaluations` | How many rows the expression ran on, after any seek |

## Statements that grow memory

A statement that grows the process's memory by 32 MiB or more, or whose meter held that much, reports itself:

```text
[bolt] t=1757430000123 statement grew rss by 311 MB (cache +290 MB) (9448 -> 9759 MB), ended: answered on conn 513: MATCH (n:Person {name: ?}) RETURN n (digest fde233e077b51aec)
[bolt] t=1757430000124 statement grew rss by 3 MB (18000 -> 18003 MB), meter peak 4600 MB, reclaim let go of 2100 MB meanwhile, ended: refused past its share on conn 9: MATCH (b:Book) RETURN b (digest 2ab1c94e07d5f318)
```

- **Subtract the cache part first.** On a paged server a cold statement mostly fills the block cache.
- **The growth is the process's.** With several statements running, each one's growth includes what the others allocated.
- `meter peak` and `reclaim let go of` appear when they are not nothing. A reclaim during the statement hides its growth.
- `ended:` uses the words of the [slow-statement line](#slow-statements).

`--statement-growth-report` chooses how the growth is found:

| Mode | Set by | What it reads |
|---|---|---|
| Gated | The default | A statement starts from a shared reading less than 100 ms old, or takes a new one. Memory is read again only after a statement that ran 1 ms or more |
| Exact | `exact`, or `statement_growth_exact = true` in the library | Memory before and after every statement |
| Off | `off`, or `statement_growth_report = false` | Nothing |

In the gated mode up to 100 ms of earlier growth can be charged to a statement. One that ran under a millisecond is never
reported, and neither is one that found the reading stale while another session was renewing it.
`engram_bolt_growth_probes_total` counts the readings, so it shows which mode ran. On a platform where the process cannot
read its memory, nothing is reported.

The server always stamps the line, and gives the cache part under `--paged-dir`. A database opened through the library
prints neither.

## Traces for tests

The engine also has a deterministic trace that its tests and the simulation use. It is not part of a running server. See
[Deterministic simulation](../development/simulation.md) for its use.

`engram_observe::with_trace` captures an ordered trace of events and a digest of it. `cargo xtask determinism` runs one
seed in two processes, and requires equal digests. Two processes are used because runs in one share an allocator and an
address layout, which can hide a fault. A trace belongs to its thread. Threads started under `engram_observe::carry`
record into the same trace, whose digest then depends on the scheduler and is not compared.

Every subsystem declares its crash points, `sometimes!` events, counters and gates before it can fire them, so an event
that never happens can be told from one that does not exist. `cargo xtask d3` holds the code to those declarations.
Exceptions are listed in `xtask/sometimes-owed.txt` and `xtask/counters-owed.txt`. See
[The three decisions](../architecture/three-decisions.md).

## In the source

| What | Where |
|---|---|
| Phases, slow line, shapes | [`crates/engram-server/src/statement_times.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/statement_times.rs): `render_shapes_json`, `DEFAULT_SLOW_STATEMENT_MS` |
| The wait for a worker | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `WORKERS_HELD_AFTER_US` |
| The marker and the growth report | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `GROWTH_PROBE_AFTER_MICROS`, `GROWTH_BASELINE_MAX_AGE_MICROS` |
| Traces and declarations | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs): `with_trace`, `carry` |
| Tests | [`crates/engram-server/tests/a_slow_statement_is_named_by_its_phases_and_never_its_literals.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_slow_statement_is_named_by_its_phases_and_never_its_literals.rs), [`a_turn_that_waited_names_what_the_workers_ran.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_turn_that_waited_names_what_the_workers_ran.rs) |

## Next

- [Counters and observability](./observability.md)
- [Log lines](./observability-logs.md)
- [Tuning guide](./tuning.md)
