# Scheduling

This page says which session a worker serves next, how tenants share the workers, and what happens when long statements
hold every worker. Read it when statements wait in a queue, or when one tenant slows another.

## In short

- Sessions with something to do wait in one queue. An idle worker takes the oldest that it may.
- A statement holds its worker until it ends. Nothing takes a worker back, except the statement timeout or a cancel.
- With several tenants, each may hold only its share of the workers.
- Logins, transaction bounds and writes have a small lane of their own, so they are answered while long reads run.
- Standby workers are called when a statement has held a worker for 3 ms and something waits.

```mermaid
flowchart TD
    A["A session has messages"] --> B{"Its last worker idle, nothing older waits, share allows?"}
    B -->|yes| C["Handed to that worker"]
    B -->|no| D["Joins the queue"]
    D --> E{"A worker is idle?"}
    E -->|yes| F["The oldest allowed session is taken"]
    E -->|no| G{"Login, bound or write?"}
    G -->|yes| H["A lane worker, if one is free"]
    G -->|no| I{"A turn has run 3 ms?"}
    I -->|yes| J["A standby worker is called"]
    I -->|no| K["It waits"]
```

## The queue

A *turn* is all the messages that have come for one session. A session is in the queue once, or is being served, never
both. So its messages are answered in order, and its protocol state needs no lock. Its turns may be served by different
workers. Replies carry a number and are sent in order.

The worker that went idle last is woken first, because its caches are warm.

**A session that is writing goes a little ahead.** If its client sent a write in the last 5 seconds, a session waiting
for a worker is taken before older sessions that only read. At most three turns in a row go this way. The next goes to
the oldest. Without this rule, a client that reads between its writes would wait behind every reader each time.

## Tenant shares

With one tenant there are no shares. With more, each tenant's realm may run on at most this many workers at once:

```text
share = max(1, floor((workers - 1) / (tenants - 1)))
```

`tenants` counts every tenant realm the server serves, busy or not. All but one of them at their share always leave a
worker for the last.

| Workers | Tenants | Share of each |
|---|---|---|
| 8 | 2 | 7 |
| 9 | 3 | 4 |
| 32 | 10 | 3 |
| 8 | 8 or more | 1 |

Idle tenants are counted because a running statement is never taken back. If only busy tenants counted, the first ones
could take every worker before the next arrived. The cost is that one busy tenant among many idle ones leaves workers
unused: with 10 tenants on 32 workers, it runs on three.

A session whose realm is at its share is passed over. It is served before any that came after it, as soon as its realm is
below its share.

`realm_worker_share = false` turns the shares off. The server reports it as weakened, and the production profile refuses
it. An embedded database with no security configuration has no tenants to keep apart, and serves by arrival alone.

### More tenants than workers

No share can then leave a worker for each. Each realm runs one turn at a time, and the realm served least recently goes
next. So a realm waits for at most one turn of each realm ahead of it. Each turn is bounded by the statement timeout.
Sessions that have not logged on yet take their turn together, as one more realm.

### Administrators

An administrator bound to no graph acts in the system realm. That realm is not counted among the tenants. It has an
allowance of one worker, and only a worker that the last tenant would not need. So a long administrative statement
never takes a tenant's last worker, and a second one waits for the first.

If every tenant is on its full share, an administrator's statement runs when one of their statements ends.

The allowance applies while there are at least two tenants and no more tenants than workers. With one tenant,
administrators use any free worker. With more tenants than workers, the system realm takes its turn like the others. The
system realm has no realm-wide statement limit and no connection share. Its identities are held to their own limits.

### Which realm a session counts for

| The session | Counts for |
|---|---|
| Logged on, bound to a graph | That graph's realm |
| Logged on, bound to no graph, with one realm | That realm |
| Logged on, bound to no graph, otherwise | The system realm |
| Not logged on yet | None. The realm named in `HELLO` proves nothing. |
| Whose login must first open its graph | The realm its credential proved, for that turn. If the graph is open already, none: a tenant on its full share can still log on. |

Connection limits, statement limits and the audit trail's shares count the session in the same realm. Reading a
[shared namespace](../using/shared-namespaces.md) does not change it.

A tenant counts from its first declaration until its last namespace is dropped or its keys are destroyed. Closing its
sessions and opening new ones moves it ahead of no realm that is already waiting.

### Reserving workers for arrivals

`realm_worker_reserve` is an alternative that is being measured, and is off by default. It keeps free workers for tenants
with nothing running, one each up to a bound. A lone busy tenant can then use all the other workers. Every turn then goes
through the queue's lock. See [Measurement levers](../reference/server-config.md#measurement-levers).

### What shares do not give

- With one tenant there is no share and no allowance: its long statements, or an administrator's, can take every worker.
- With more tenants than workers, a tenant can wait behind one turn of every other tenant.
- With as many tenants as workers, an administrator's statement may wait until some tenant is idle.
- Inside its share, a tenant's own long statements hold back its other sessions. That includes a login whose graph is
  not open yet, and a connection that has not logged on within `login_deadline_secs` is closed.
- The default lane runs one write at a time, whichever tenant sent it. One long write sends the others to the queue
  until it ends or is stopped.
- With `auth_threads = 0`, credentials are verified and graphs are opened on the workers, in turns that count for no
  realm. A burst of one tenant's first logins, while its key manager does not answer, can hold every worker. The server
  reports this setting as weakened, and the production profile refuses it.

## The lane

The lane answers work that runs no read. It is asked only when no engine worker would take the turn.

| Class | What it holds |
|---|---|
| Setup | The handshake, `HELLO`, `LOGON`, `LOGOFF`, `RESET`, `GOODBYE`, `ROUTE`; `BEGIN` and `ROLLBACK`; the `COMMIT` of a transaction that only read |
| Write | A statement that writes and calls nothing, with its `PULL`; the `COMMIT` of a transaction that wrote |
| Everything else | Waits for an engine worker: reads, schema commands, administrative statements, `CALL`, a `BEGIN` at a point in time, and the `COMMIT` of a transaction that ran one of the last three kinds of statement |

`lane_workers` is 2 by default. One is always kept for setup, so the default runs one write at a time on the lane. Other
writes wait in the queue for an engine worker or for the lane. With `1`, the lane answers no write. With `0`, there is no
lane. Each tenant has a share of the lane's workers, by the same formula.

A write whose text is over 64 KiB, or has not all arrived, also waits for an engine worker. A lane worker that becomes
free looks at the first 64 waiting sessions of each class. In-process sessions do not use the lane.

## Standby workers

`--standby-workers` threads are parked, by default as many as the engine workers. One is called when a session waits,
no worker is idle, and some turn has run for 3 ms (`standby_after_us`). It takes turns as an engine worker does, and goes
back when a turn leaves nothing waiting.

- `--standby-workers 0` turns them off. Then one long statement on each worker holds every statement behind it.
- Workers on duty, engine and standby together, are what a tenant's share divides.
- A session held back by its tenant's share calls no one. A tenant cannot widen its own pool by waiting.
- None is called while memory is short.

## In-process sessions and the hand-off

A session opened through the library costs one hand-off to an engine thread and one back, per message. That is the
price of running the same code, with the same guarantees, as a socket's session.

Parking a thread and waking it costs tens of microseconds, which is more than a small statement. So both sides *spin*
before they park:

- A worker whose turn served an in-process session looks for its next turn up to 4,000 times
  (`Control::handoff_spin`).
- The caller looks for its reply the same number of times.
- At most half the CPUs' worth of threads spin at once, and at least one may. A thread that gets no permit parks. On a
  machine with one CPU nothing spins.
- A worker that served only sockets parks at once.

The limit is a number of looks, not a time, because no clock is read there.

A caller in a loop goes back to the worker that served it last. If that worker is idle, the session is put in its own
mailbox. If the worker is just ending the session's turn, it takes the next turn at once. Either happens only when no
older session waits and the realm's share allows it. So a small statement in a loop writes nothing that other workers
share: the mailboxes and the counters that workers poll sit on separate cache lines, and process-wide counters are kept
in 256 parts and added up when read.

## In the source

| What | Where |
|---|---|
| The queue and its rules | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `Dispatch`, `DispatchState`, `share_of`, `writer_first` |
| Administrators' allowance | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ADMIN_WORKERS`, `AdminRoom` |
| The lane | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `LaneAdmitted`, `Light` |
| What may use the lane | [`crates/engram-bolt/src/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statements.rs): `LaneClass` |
| Standby workers | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `call_standby`, `stand_down_if_idle` |
| Spinning | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `spin_permit`, `handoff_spin` |
| The settings | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig`, `lane_workers`, `standby_workers`, `realm_worker_share` |
| Tests of the queue | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `dispatch`, `replies_in_order` |

## Next

- [Threads](./concurrency-threads.md)
- [Parallelism inside a statement](./concurrency-parallelism.md)
