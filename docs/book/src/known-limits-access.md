# Limits: access, tenancy and audit

This page holds the detail behind the access, tenancy and audit rows of [Known limits](./known-limits.md#security).
Read it when you run several tenants on one server, when logins are refused under load, or when you size the audit
trail. [Security posture](./using/security.md) says what is protected.

## Sessions that see part of a graph

A session whose grants cover only some labels or relationship types is **restricted**. These are refused to it, by
name:

- `shortestPath`, since the shortest path may run through nodes it cannot see;
- `MERGE`, which could duplicate a hidden node;
- `DETACH DELETE`, which would delete relationships to hidden nodes;
- the `SEARCH` clause, which is refused to a session denied any property too;
- `CREATE CONSTRAINT`, over any label or type, since building one reads every row it covers. Have a role that sees
  the whole graph declare constraints;
- procedure calls, except the ones that act on the server (such as `engram.checkpoint`), `engram.snapshot.run` and
  the exports;
- a node, relationship or path sent as a parameter.

An export leaves out what the session cannot see, as `RETURN n` does. A restricted session's statements read more
slowly than an unrestricted session's, because every pattern is checked against what it may see.

A property is denied on every label. `DENY READ … PROPERTIES salary` hides `salary` wherever it appears.

### What a refusal reveals

Some refusals tell a session that something hidden exists:

| the session does | what it learns |
|---|---|
| writes a value a uniqueness constraint refuses | something holds that value. The refusal names no node or relationship |
| writes an entity a `NOT NULL`, `NODE KEY` or property type constraint refuses | the entity lacks a required property or holds one of another type, even one it may not read. The refusal names the constraint only if `SHOW CONSTRAINTS` lists it to the session. In an explicit transaction, the moment of a refusal can tell which of the two it was: a taken value is refused at the statement, a missing property at the `COMMIT` |
| creates an index or constraint under a hidden one's name | the name is taken. `IF NOT EXISTS` declares nothing. A search, drop or listing answers the name as missing |
| deletes, without `DETACH`, a node joined by a hidden relationship | some relationship exists, and nothing more |
| commits, and is refused as outdated | something it may not see has changed, never what |

### What a plan reveals

A plan is not limited to what a restricted session may see:

| through | the session can learn |
|---|---|
| `EXPLAIN`, `PROFILE` and the text of some errors | a hidden value, one guess at a time. A statement's start values, subqueries included, are worked out before the session's scope is applied |
| the estimates and operators of a plan | how much the whole graph holds, not only the part it may read |
| the operator a plan chooses | whether an index is declared on something hidden, and whether that index has been built |

**Do not rely on grants below the graph against a user you would call hostile.** Give such users a graph of their own:
a separate namespace or realm.

These are the gaps known for this version. The list may not be complete.

### What a refused permission looks like

A refusal by authorization carries the code `Neo.ClientError.Security.Forbidden`, but its GQLSTATUS is `50N42`, a general
processing error. A client that goes by GQLSTATUS takes it for a server fault. Go by the `Neo.*` code instead.

### Grants that cannot be made

The server refuses a grant it would not enforce, in a statement and in the configuration file:

| refused | what decides instead |
|---|---|
| `TRAVERSE` | a walk is a read, so use `READ` |
| `DELETE` or `SCHEMA` on a label, relationship type or property | both are decided on the whole graph |
| `GRANT READ` or `GRANT WRITE` of one property | grant the label or type, then `DENY` the property |
| `GRANT EXECUTE` | a call is decided by what the procedure does. Only `DENY EXECUTE` narrows it |

A role denied `WRITE` on a label cannot delete that label's nodes. It may delete a relationship to one if it may
write the relationship's type, as it may create one.

**Dual control and separation of duties compare subjects.** A requester cannot approve its own request under any
issuer, but a person holding two identities with different subjects counts as two. In the same way, a session holding
a server role reads no tenant's data, and the same person logged on under another identity does.

## Limits on logins

**Lockout.** Each local account keeps the 16 addresses it has logged on from most recently. At those, a stranger who
knows the account's name can neither lock it nor delay its login. From any other address, repeated failures lock it
there, again each time the lock lifts. The addresses are kept in the data directory and survive a restart. A server
with no data directory keeps them in memory, so after a restart, until the account logs on, a stranger's failures lock
it everywhere. An IPv6 address counts by its /64, so a neighbour in the same /64, like one behind the same IPv4 NAT,
is not a stranger.

**Forged tokens.** A token claiming a subject that has logged on from the same source is never held back by the
throttle, so forgeries cannot delay the real subject there. Each forgery costs one signature check and a place in the
authentication queue. The source's share of that queue bounds it.

**Clients behind one address.** A NAT, a load balancer or a shared host is one source. A neighbour there can hold two
things:

- **Connections not yet logged on**, 8 for each source (`unauthenticated_per_source`). While they are held, every new
  connection from the address is refused until `login_deadline_secs` (10 seconds) closes them.
- **Logins waiting for an authentication thread**, as many again, and never more than half the queue. A login keeps
  its place even after its connection closes. While the share is full, other logins from the address are refused
  with `Neo.TransientError.Request.NoThreadsAvailable`, which drivers retry.

Clients at other addresses are not affected. Give each tenant's clients an address of their own, or raise
`unauthenticated_per_source`.

**Refused connections.** One thread answers the connections refused at the connection cap or at the limit on
unauthenticated ones. It gives each two seconds, in turn. A source that keeps connecting and sending nothing can keep
it busy, and another refused client may then be closed after two seconds without being told why. What one source may
have waiting is bounded by `unauthenticated_per_source`.

**Rate limits** apply to authenticated identities. With authentication off there are none. The server's own
administrators, acting on no tenant's graph, are each held to their own limits and not to one allowance together, so
each identity you declare adds an allowance.

## Tenants sharing a server

### Memory

| memory | how it is divided |
|---|---|
| Row, adjacency and property-column budgets | among the tenants holding a graph |
| Rows, groups, sorts and collected values of running statements | the server meters an estimate. Tenants with a statement running have equal parts of the pool, and a statement may borrow what others leave |
| Results built and not yet delivered | capped for each identity |
| Anything else, such as caches a statement fills and connection buffers | not charged to a tenant |

So one tenant's statements can hold memory another needs. Statements, rows, running statements and connections are
limited for each identity and each tenant.

Up to 16 tenants, the first row's budgets are divided exactly. Past that, the divisor moves in steps of about a
sixteenth, and falls only once the tenants holding a graph are three quarters of it or fewer. A tenant's share may be
up to a quarter below an equal one, and as much of each budget may go unspent after tenants leave.

### Engine workers

While more than one tenant is served, each tenant's sessions run on at most
max(1, ⌊(workers − 1) / (tenants − 1)⌋) workers at once. Long statements of every tenant but one then leave the last a
worker. The consequences:

- A running statement is never taken back, so the share counts idle tenants too. A lone busy tenant does not get the
  idle workers.
- With more tenants than workers, each runs one turn at a time. A tenant waits for at most one turn of each tenant
  ahead of it. A turn is every statement the session had already sent, each bounded by the statement timeout.
- With two or more tenants, and no more tenants than workers, administrators' statements bound to no graph share one
  worker. They never take the worker an idle tenant would find, so they may wait for a tenant's statement to end. If
  there are as many busy tenants as workers, they wait until a tenant is idle.
- With one tenant there are no shares. Enough long administrative statements can take every worker.
- With more tenants than workers, administrators take turns as one tenant more.
- While a tenant's long statements fill its share, a `LOGON` for a graph of its that is not open yet waits for one to
  end. A connection not logged on within `login_deadline_secs` is closed.
- With `--auth-threads 0`, which the server reports as weakened and `profile = "production"` refuses, a `LOGON` counts
  to no tenant. A burst of one tenant's first logins can then hold every worker while its key manager does not answer.

[Concurrency](architecture/concurrency-scheduling.md#the-queue) explains the dispatch.

### Maintenance threads

Each tenant's index refresh runs on a pool of a quarter of the CPUs, at least two and at most four threads, with one
thread for a tenant at a time. When more tenants are due than there are threads, they take turns.

- One pass is bounded by the tenant's shares, not by its backlog: its part of the rows (its own, plus what earlier
  passes left unspent, and never more than the whole budget), one rebuild, and 262,144 catch-up entries. Vector index
  builds, folds and catch-ups draw on the same allowances.
- In a paged directory, derived sidecars are written on a pool of their own while the process holds less than half its
  memory ceiling, and one after another above it. The storage thread waits for all the sidecars a tick asked for
  before it spills or compacts again.
- Range-index folds and adjacency builds each have two threads, and work on one item for a tenant at a time. Above
  half the memory ceiling they work for one tenant at a time, so one tenant's long build holds back the others'.

### Statement cache

The statement cache holds a sixty-fourth of the memory the process may use (32 MiB to 4 GiB), divided equally among
the tenants served.
At 10,000 tenants under an 8 GiB ceiling that is 13 KB each. A short statement costs 2 to 5 KB, and an LDBC
Interactive read 7 to 30 KB. A share that small is kept in one cache, which every worker serving the tenant uses under
one lock. Past its share, a tenant caches about one of its misses in four. What parsing then costs at 10,000 tenants
is not yet measured. See [the planner](./architecture/planner.md#no-plan-cache).

## The audit trail

### Beacons

A beacon is a signed mark of how far the chain has got. The trail writes one every `beacon_interval_secs` (60 by
default) or 100 records. A kill, a crash or a power loss publishes none, so:

- records cut from the end since the last beacon go unnoticed;
- so does a beacon file cut back to an earlier beacon together with the chain.

A normal stop publishes one. On Windows, Ctrl-C, Ctrl-Break and closing the console do too. A logoff or shutdown does
only if Windows sends the server its event first, which Windows promises to services and not to console programs. Run
as a service (`--service`), a service stop and a shutdown publish one, and a logoff stops nothing.

On storage that reorders writes, a power loss can leave a complete record after a torn one. The boot cannot tell this
from damage and refuses the chain. `engram-server audit quarantine` sets it aside.

### When the trail stalls

- About ten client addresses in each of the 64 address groups fill the share for clients not yet logged on, some 640
  addresses or IPv6 /48s in all. Other logins are refused until the trail drains. While it is stalled, about eight
  connections' opening and closing records are held in each group (five beside a tenant's share). The rest are
  dropped, and the trail records the loss. The IPv6 clients of one /48 are one client here, and so are a program's
  in-process sessions.
- The trail keeps one place for the first record of each tenant served, and 64 more for clients not logged on, the
  server's own realm and other realms. A tenant's later records share the queue, so with many tenants each holds few,
  and the rest are refused under `fail_closed` until a pass makes them durable. A first record is refused only when
  more shares hold records than there are places.
- Each pass takes every record held, so a pass grows with the tenants. At 10,000 tenants each keeping 64 records
  waiting, a pass takes about 13,800 records. On a disk whose every fsync took 100 ms, passes took 149 ms at the
  median, and a tenant's first record was durable 153 ms after it was offered at the median and 296 ms at the 99th
  percentile. On one whose fsync took 100 ms one time in fifty, those were 61 and 174 ms. Under `fail_closed` a reply
  waits two seconds for its records, and no record was later than that in any run.

### The subject table

The table maps each pseudonym in the trail to an identity. Each tenant's realm holds at most `subjects_per_tenant`
identities (10,000 by default). Past that, a new identity's login, or a grant to one, is refused by name until one is
erased.

- **What counts.** An identity counts against the tenant it belongs to, whichever graph its login names. One that
  belongs to no tenant is held only as the name its refused login claimed, within a separate bound.
- **Nothing bounds the whole table.** At 10,000 tenants the default allows 100 million identities. An identity was
  measured to cost 370 to 450 bytes of memory and 112 bytes on disk, and the table keeps about 24 bytes more of memory
  for each (counted, not measured). That is about 42 GB of memory and an 11 GB table.
- **A start reads all of it.** The table is kept in segments of up to 1 MiB, some 11,000 files at that size. The time
  and memory that start takes are not yet measured.
- **What a start refuses.** It cuts off a frame left part written, or zeros, at the end of the newest segment. It
  refuses by name anything else that does not open, a table from an earlier build whose identities the segments beside
  it lack or that lies beside segments this build served, an older copy of a segment put back, and segments with no
  record of the table's files beside them.
- **What it cannot tell.** A copy of the whole trail directory put back, an older record put back with older copies of
  the files it names, or the record removed with every segment and a table an earlier build wrote as one file put
  back. Erasure assumes no such older copy is restored.
- **Identities acting outside their tenant's realm** are given a pseudonym in the server's realm and still count
  against their tenant, across a restart too. An entry read from an earlier build's table names no tenant, and counts
  again once the identity next acts.
- **A crash can lose the newest identities**, since they are written after their records are answered. Their pseudonyms
  resolve to no one, and the tenant may name as many new identities as were lost.

### Failed logins

The table also keeps the addresses and claimed names of failed logins.

- Each realm's are written at most every five seconds and at a stop. A pass writes at most 32 files, and after its
  first none that would take it past 4 MiB, the realm that changed first going first. When thousands of tenants change
  at once, the last wait several passes. A crash before then loses the names, and those pseudonyms do not resolve.
- Names an erasure changed are written at once. None are written while the record of a dropped name, or of an erasure,
  is not on disk. If the disk refuses the chain's writes then, a restart loses the names since the last write.
- Before login, each of the 64 address groups holds 192 names. A client with addresses in many /64s reaches every
  group and pushes out the least recently named. The trail records each loss, so an unresolved pseudonym is not
  mistaken for an erased one.

### Erasure and legal holds

- **An erasure reaches the audit trail and nothing outside it.** Lines already exported keep the name wherever the
  export resolves subjects, which it does by default. Local accounts and role bindings keep it until you remove them.
  Session revocations keep it, and no statement removes those.
- **A legal hold blocks some unrelated erasures.** An identity that acted where it is no member, such as a server
  administrator, has a pseudonym any realm's records may carry. While any hold stands, erasing it is refused.
- **After a restart, an erasure that ran is known only by its record.** If the trail has rotated that record away,
  approving the same request again erases again, unlinking what the subject was recorded under since. Keep `privileged`
  records at least as long as `request_window_hours`. A shorter retention is reported at boot, and refused under
  `profile = "production"`. An erasure a crash cut short is finished at the next start.

### Rolling back to an older build

A chain this build has opened carries its log's file format. An older build that does not read that format refuses the
file by version before it reads a record. One that reads the format but not every kind of record still opens, verifies
and rotates the chain. It reports an unknown record as malformed when asked for it, and its export skips the record
without saying so. It refuses a chain whose first record is of a kind it does not know, such as one started by a
quarantine of a missing chain.

## In the source

| what | where |
|---|---|
| Restricted sessions | [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs), `hold_schema`, `hold_params` |
| Which grants are enforced | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs), `Unenforced` |
| Known addresses of an account | [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs), `KNOWN_SOURCES` |
| How budgets are divided | [`crates/engram-server/src/resident.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/resident.rs), `divided_for` |
| The statement memory pool | [`crates/engram-graph/src/stmt_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/stmt_memory.rs), `STATEMENT_POOL` |
| Worker shares, the maintenance pool and refused connections | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs), `share_of`, `maintenance_pool_threads`, `REFUSAL_WITHIN` |
| The audit trail's shares | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs), `SPARE_PLACES`, `PARTY_FILES_A_PASS` |
| The subject table | [`crates/engram-audit/src/subjects.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/subjects.rs), `DEFAULT_SUBJECTS_PER_TENANT`, `GROUP_LOGIN_PARTIES` |
| Tenants see nothing of each other | [`crates/engram-server/tests/a_tenant_observes_nothing_of_another_tenants_activity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_tenant_observes_nothing_of_another_tenants_activity.rs) |
