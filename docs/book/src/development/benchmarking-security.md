# Security and multi-tenant measurements

`boltfloor` measures what the Bolt path and each security mechanism cost. `tenancy` measures
what many tenants cost one server, and how far one tenant's load reaches another. Both quote a
round only when counters show that the arm it names actually ran.

## `boltfloor`: the wire's floor

```sh
boltfloor 127.0.0.1:7687 8 20
```

`boltfloor <addr> <clients> <secs>` times statements of rising cost over one path, starting
with `RETURN 1`, which touches no data. If a real statement takes little longer than that, work
inside the engine will not speed it up. The other default shapes read an SNB corpus.

| option | effect |
|---|---|
| `--shapes a,b` | only these shapes |
| `--fetch <n>` | pull `n` records at a time, as a driver does; the line then shows how many PULLs a statement took |
| the [connection options](./benchmarking-data.md#reach-a-secured-server) | TLS and accounts; `--auth` given twice makes the clients take two accounts in turn |

Every client connects and logs on before the clock starts, one at a time, because a server
holds one address to a few connections that have not logged on yet
(`unauthenticated_per_source`, 8 by default). A client that cannot log on stops the run. With a
password, each client first runs one statement and stops the run if the server turns out to
have authentication off.

### Compare one mechanism, on and off

```sh
boltfloor --ab tls --clients 1,8 --rounds 7
```

`--ab <pair>` starts two servers in its own process that differ in one mechanism, and times the
same statements on both in interleaved rounds. The arm that goes first alternates, and each
figure is a median with its range. `--ab all` runs every pair.

| pair | arm A | arm B |
|---|---|---|
| `auth` | authentication off | two tenants logging on with passwords |
| `bookmarks` | bookmarks sealed | bookmarks withheld, by a switch only the benchmark crate is built with |
| `tls` | two tenants with passwords, in plaintext | the same, over TLS |
| `remote` | keys sealed at rest, none held remotely | the second tenant's keys held by a stand-in remote key manager; the first tenant's statements are timed |
| `columns` | `firstName` plain | `firstName` encrypted, read by a tenant allowed to decrypt it |
| `results` | a 16 MiB allowance of unpulled results | `unpulled_results_mb = 0` |
| `sealed` | no keystore | every value sealed at rest. Both stores are paged, and written to segments before timing; neither arm keeps an audit trail |
| `reserve` | the uniform share of the engine workers | the reserve-based share, `realm_worker_reserve = 8` |

Every arm but the plaintext one of `tls` serves TLS under a certificate authority made for the
run, and the clients verify it.

| option | default | meaning |
|---|---|---|
| `--clients` | `1,8` | client counts |
| `--secs` | 2 | seconds a round |
| `--rounds` | 7 | rounds |
| `--people` | 1,000 | people for each tenant |
| `--tenants one\|both` | `both`; `one` for `remote` and `columns`, which refuse `both` | which tenants the clients log on as |
| `--shapes` | each pair's own | the statements |

Two pairs need care when you read them. `sealed` reads whole nodes, because a read of a few
properties is answered from columns kept in memory and opens nothing after the first time.
`reserve` with two tenants gives both arms the same share, so what differs is how a turn is
admitted.

A round that does not show its arm in the counters is left out, and the run exits non-zero.
Before timing, five pairs (`remote`, `columns`, `results`, `sealed`, `reserve`) check once that
each arm does what its configuration says.

### What an audited read costs

```sh
boltfloor <addr> --audited-reads "<statement>" --metrics <host:port> \
    --sessions 1,4,16,32 --per-session 40 --rounds 5
```

An audited read's value is sent only once its audit record is on disk, so the cost to look for
is the audit trail's syncs. The statement reads a column under `AUDIT READS`; `{}` in it takes
an id below `--space` (9,892 by default). `--metrics` is the address the server was given as
`--metrics-addr`. The defaults are those shown.

It reports, for each count of sessions, the statements a second, the trail's syncs for each
audited statement, and the records each sync carried. It counts the sync of the chain for each
batch, and the sync of the beacons file for each beacon. More sessions share a sync, and that
shows in the last figure.

- The line that says a round stayed within one sync a statement is not an independent test. One
  batch is one sync and holds at least one record, so only a beacon can take a round past one.
- It does not count the chain's sync before a beacon that the clock or a rotation publishes, the
  directory's sync when the beacons file is first made, or the subject table's writes.
- It counts the whole server's syncs, so nothing else should use the server meanwhile.
- A sample in which a statement returned no row, fewer records were made durable than statements
  answered, or the trail refused a record is refused. The run then exits 2 and prints no figures.

### Certificates for a test server

`boltfloor --mint-tls <dir>` writes an authority (`ca.pem`), a server certificate for
`localhost`, `127.0.0.1` and `::1` (`server.pem`, `server.key`), and a client certificate
(`client.pem`, `client.key`). Give the server's `[tls]` section the server's files, and the
clients `--tls <dir>/ca.pem`. For mutual TLS, name `ca.pem` as the server's `client_ca` too. A
directory that already holds one of these files is refused.

## `tenancy`: many tenants on one server

`tenancy` boots servers configured as a secured deployment is: each tenant a local account in a
realm of its own, keys in a keystore, values sealed at rest, and Bolt over TLS.

```sh
tenancy --neighbour --neighbours 4 --secs 5 --rounds 5
```

| mode | reports |
|---|---|
| `--sweep` | memory, and what the server holds for each structure, for 1 to 1,000 realms, at the default caps and at tight ones; a point that held more than a cap allows is left out |
| `--neighbour` | a quiet tenant's tail latency while another counts every two-hop path of its corpus, with the per-realm shares of the workers on, off, and alone |
| `--storm` | a quiet tenant's read tail against another's write rate, with the per-realm statement limit on and off |
| `--connections` | threads, memory and tail latency with 128, 256 and 512 sessions held, over TLS and over plaintext; one session more must be served below `max_connections` and refused, as `ConnectionLimitExceeded`, at it |
| `--keys` | realms by namespaces, each with its own key, with a key ring large enough for all and one as small as the server takes: residency, misses, evictions, memory and read tail |
| `--busy` | one busy tenant beside idle ones, under the uniform and the reserve-based share of the workers |

Points to know when you read a result:

- **A realm's share of the workers is all but one of them.** It binds only on a neighbour with
  more connections than that, so give `--neighbours` more than `--workers` minus one.
- **`--busy` probes the server before timing.** Of W workers with B tenants, the busy tenant may
  hold max(1, ⌊(W − 1)/(B − 1)⌋) under the uniform share and W − (B − 1) under the reserve. The
  run is refused unless both probes find that. It needs at least three tenants.
- **`--keys` reads whole nodes from segment files**, going round up to 256 graphs, so that reads
  need more keys than the small ring holds. Its lookup of every key is not a workload's miss
  rate.
- **Memory is one server's.** `--sweep`, `--keys` and `--connections` run each point in a process
  of its own. Each point names the figure it read in `rss_source`: `statm` on Linux,
  `private-commit` on Windows, `phys-footprint` on macOS.

A round or point whose counters do not show its arm is left out, and the run exits non-zero. For
instance, a TLS point must cost one handshake a session and a plaintext one none.

`tenancy`'s options, with their defaults, are in the comment at the head of its source.

## In the source

| What | Where |
|---|---|
| `boltfloor`'s command line | [`crates/engram-bench/src/bin/boltfloor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/boltfloor.rs) |
| the pairs, their arms and the counters that prove them | [`crates/engram-bench/src/floor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/floor.rs) |
| the audited-read measurement | [`crates/engram-bench/src/auditreads.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/auditreads.rs) |
| `tenancy`'s command line and options | [`crates/engram-bench/src/bin/tenancy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/tenancy.rs) |
| its measurements, `run_sweep`, `run_neighbour`, `run_busy` | [`crates/engram-bench/src/tenancy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/tenancy.rs) |
| the tests that tell the arms apart | [`crates/engram-bench/tests/the_tenancy_arms_are_told_apart_by_what_fired.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/the_tenancy_arms_are_told_apart_by_what_fired.rs) |
