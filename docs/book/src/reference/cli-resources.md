# Resource flags

These flags decide how much of the machine the server uses, and how it shares it among
statements and tenants. The defaults come from the CPUs and memory the process may use,
so most servers set none of them. The server prints what it chose:

```text
[engram-server] engine workers: 8 (one per CPU available to the process)
[engram-server] row budget: 89478485 rows = 32768 MiB ceiling (…) / 4 / 96 B per row
```

Set `--memory-max-mb` when other processes share the machine, and leave the rest alone
until you have a measurement. The flag table is in
[Server CLI](./cli.md#workers-logins-and-memory).

## Workers and parallelism

Two numbers are easy to confuse:

| flag | decides |
|---|---|
| `--workers N` | how many statements run at once |
| `--query-parallelism N` | how many threads one statement may use |

Both default to the CPUs the process may use: its affinity mask and its container's CPU
quota (a cgroup's on Linux, a job object's CPU rate cap on Windows), rounded down to
whole CPUs and at least one.

A worker runs one statement at a time and holds it until the statement ends or is
stopped. No session is pinned to a worker: whichever is idle serves the session that has
waited longest. `--workers 1` puts every session behind every statement.

`--query-parallelism` below 2 runs each statement on one thread. The flag overrides
`ENGRAM_QUERY_PARALLELISM` and arms what that variable does
([Environment variables](./environment.md#runtime-variables)).

### How tenants share the workers

While more than one tenant is served, each tenant's sessions run on at most
max(1, ⌊(N − 1)/(R − 1)⌋) workers at once, where R is the number of tenants' realms. With
two tenants that is N − 1, so one tenant's long statements never hold every worker.

- Realms declared by `CREATE NAMESPACE` count, and a tenant's administrator counts with
  its tenant.
- While two or more tenants are served and no more than N, an administrator bound to no
  graph runs on one worker of its own allowance. With one tenant it takes any free
  worker. With more tenants than workers it takes turns as one realm more.
- With more tenants than workers, each runs one statement at a time and they take turns.

See [Concurrency](../architecture/concurrency.md).

### Standby workers

A standby worker is an extra thread, called to the queue when a statement has run 3 ms
while a session waits and no worker is idle. It takes turns as an engine worker does,
and goes off duty after a turn that leaves nothing waiting. Short statements are answered
while long ones hold the engine workers. The workers on duty are the pool the tenants'
shares divide.

There are as many as `--workers` by default. None is called while the memory governor
narrows admission or stands at its ceiling. `--standby-workers 0` has none.

## Logins

`--auth-threads` (2) verify `LOGON` credentials off the engine workers. A password's key
stretching takes 19 MiB and two argon2 passes, and an identity provider's round trip can
be slow. On threads of their own, neither holds a worker, and the memory key stretching
takes is bounded by the count.

Requests to identity providers are held to one fewer than the threads, over every
provider together, and at least one. A provider that stops answering therefore leaves a
thread for passwords and certificates. With `--auth-threads 1` one request can hold the
only thread.

`--auth-queue` (64) is how many `LOGON`s may wait for a thread. One more is refused at once
with `Neo.TransientError.Request.NoThreadsAvailable`, which drivers retry. One source
address may hold at most
[`unauthenticated_per_source`](./configuration-auth.md#auth) of the places, 8 by default,
and never more than half of them, so one address cannot fill a queue of two or more. A
program's in-process `LOGON`s are held to the queue's size alone.

These flags matter only with authentication on.

## Connections

`--max-connections` (512) bounds the connections served at once. Each costs two OS
threads.

A connection past the cap is refused by name: its `HELLO` is answered with
`Neo.TransientError.General.ConnectionLimitExceeded`, over TLS where the server serves it,
and drivers retry that. One thread answers these refusals, giving each two seconds. At
most `unauthenticated_per_source` from one address and `unauthenticated_connections` in all
may wait for it, none for more than two seconds. One past those is closed unanswered. A
connection refused by the limit on unauthenticated connections is answered the same way.

`--read-timeout-secs` (300) closes an idle connection. A client waiting on a long query is
not idle: its statement is bounded by the
[statement timeout](./configuration-limits.md#limits) instead.

## Graphs held open

`--resident-graphs` (1024) is how many graphs stay open with no session using them, one for
each namespace. Past it the least recently used is closed with its caches, and opened again
when next named. It goes on from its own commit count and bookmark. A graph in use is never
closed. The count is divided equally among the tenants served, at least one each, so one
tenant opening its namespaces never closes another's graph.

## The row budget

`--row-budget` is how many rows one query may materialise before it is refused. By default
it is derived:

> memory ceiling ÷ 4 ÷ 96 B per row, held between 1,000,000 and 4,000,000,000

The ceiling used is the memory the process may use, or `--memory-max-mb` where that is
lower. Set the flag when a run must be reproducible.

- **It is shared.** The server divides it among the tenants it holds graphs for, and each
  tenant's part among that tenant's statements in flight, each getting at least 1,000,000
  rows, or the tenant's whole part if that is smaller. A refusal names the configured budget
  and not the share.
- **It bounds lists too.** One evaluation of an expression builds no more list values than
  the configured budget, and never fewer than 1,000,000 are allowed, unless
  [`list_values`](./configuration-limits.md#limits) sets the allowance. `range()`,
  comprehensions, literals, concatenation and so `reduce` count together, and strings count
  one value for each 64 bytes. What an expression builds and drops is not held against it.
  `range()` and a string concatenation are refused before they build anything.
- `UNWIND` refuses a list that would take the statement past its share before copying it.
  `collect()` is held only by the rows it reads.

`0` bounds neither rows nor lists, unless `list_values` is set. It is a
[weakened default](./configuration-profiles.md#weakened-defaults), refused under
`"production"`.

## The memory ceiling

The row budget bounds one statement. The memory ceiling bounds the whole process over time.
Neither replaces the other.

### Where the default comes from

| platform | the ceiling | the memory compared with it |
|---|---|---|
| Linux | the smallest cgroup limit on the process's cgroup or any above it, up to the root its mount shows, or `MemTotal`, whichever is lower | the resident set |
| Windows | the memory limit of the job object the process is in directly, else the physical memory | the private commit |
| macOS | the physical memory (`hw.memsize`) | the physical footprint |
| any other | 8 GiB, and the startup line says it was assumed | the resident set, where `/proc/self/statm` exists. Where it does not, the ceiling is reported as `not enforced` |

> **Windows jobs.** Windows does not report the limit of a job that encloses the process's
> own. If one is lower, name it with `--memory-max-mb`. The startup lines of a server in a
> job say so.

A ceiling set below the default also sizes the row budget (unless `--row-budget` is given),
the adjacency tables' budget and the statement caches. The adjacency budget never goes below
64 M entries, 1.5 GiB at 24 bytes an entry, so a ceiling of 24 GiB or less leaves it at that
floor. **With 2 GiB that alone may ask for more than fits beside the rest.** Give such a server more memory, or run fewer heavy queries
at once. A ceiling above the default sizes none of them larger.

### What happens as memory rises

The process is sampled every 100 ms.

| memory, as a share of the ceiling | what the server does |
|---|---|
| 75% and under | runs normally. If a reclaim lowered the block cache's target, it is raised again by up to a sixty-fourth of its budget a second, once memory has stayed here for five seconds and no reclaim step was taken for thirty. It is never raised into the room of indexes and adjacency tables that were let go and are being sought again |
| 80% and over | frees memory down to 75%, at most once a second. **It refuses first the statements that hold more than their share of the statement pool.** Then it gives back what it holds for speed: the block cache's target, then undeclared indexes, property columns, adjacency tables, label memberships, and declared indexes last. Nothing a statement used in the last thirty seconds goes, unless memory is still short once the rest has gone. Answers stay the same, and whatever was let go is rebuilt when it is needed. The [full order](tuning-memory.md#how-the-memory-reclaim-works) |
| 90% and over | refuses new statements at once with `Neo.TransientError.General.MemoryPoolOutOfMemoryError` and a `retry_after_ms` of 1,000. They are admitted again at 80%. With nothing left to give back, the largest holder of the tenant that holds the most is stopped: a statement, an unread result or an idle transaction |
| 97% and over | any holder may be stopped, however little it holds. At 98% and rising, every one is |

- A running statement is held to its share of the memory statements may use, and refused past
  it.
- A statement is stopped only before anything it wrote took effect.
- A refused statement never waits on a worker, so the server keeps serving the others.
- **Refusing does not last for good.** If three seconds of refusals see memory fall by less
  than 1% of the ceiling, and rise by no more than 0.5%, admission narrows to one statement
  for each tenant at a time. Every statement is refused again if memory is at or past 90% and
  has risen 2% of the ceiling above the lowest it reached since.
- A declared index let go under pressure is rebuilt at its first seek, while memory is under
  90%. Any other build waits for memory under 80%.

`0` removes the ceiling and leaves the OOM killer as the only limit. That, and a ceiling that
cannot be enforced, are weakened defaults, and `"production"` refuses either. See
[Statements are refused for memory](tuning-memory.md#statements-are-refused-for-memory) and the
thresholds in [Compiled-in constants](./constants.md#memory-guards).

## The statement cache

`--statement-cache` (1024) is how many parsed statements are cached for each tenant's
namespace. A `RUN` of text a session of the same tenant has run before skips the parser.
Parsing depends on the text alone, so nothing invalidates an entry.

- Each namespace has its own least-recently-used order, within 8 MiB of statement text. A hit
  never comes from another tenant's entry, so it reveals nothing about one.
- All the workers' caches together hold at most a sixty-fourth of the memory the process may
  use (at least 32 MiB, at most 4 GiB), divided equally among the tenants served.
- A tenant whose share gives each worker 1 MiB is cached in each worker's own cache, so the
  text must have run on that worker. A smaller share is held in one cache or a few that the
  workers look in together.
- A statement is charged what parsing it built. One dearer than its tenant's whole share is
  not cached.

See [the planner](../architecture/planner.md#no-plan-cache).

## In the source

| What | Where |
|---|---|
| CPUs available | [`crates/engram-server/src/process_cpus.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_cpus.rs) |
| Row budget and memory ceiling | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `resolve_row_budget`, `resolve_memory_max`, `govern_memory` |
| Giving memory back | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs) |
| Login threads | [`crates/engram-server/src/auth_pool.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth_pool.rs) |
