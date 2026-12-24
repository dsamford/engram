# Tenant isolation tests

These tests put two tenants on one store and require each to get exactly the
answers it gets on a store of its own. Run them when you change anything kept per
graph, per realm or per key: a cache, an index, a dictionary, a sidecar file or the
key ring.

```sh
# the reduced matrix, part of every run of the suite
cargo test -p engram-graph --test two_tenants_on_one_store_answer_exactly_as_each_does_alone
cargo test -p engram-server --test two_tenants_over_bolt_answer_exactly_as_each_does_alone

# the full matrix, of the server here; CI runs both daily
cargo test -p engram-server --test two_tenants_over_bolt_answer_exactly_as_each_does_alone \
  -- --ignored --exact the_isolation_matrix_in_full
```

## What makes it hard to pass by accident

The two tenants are built to collide wherever one graph's structure could be
taken for another's. They have the same node ids, the same label, type and
property names (but for one of each that a tenant has alone), the same
property-token numbers for different names, and sidecar files in one directory.
The test checks after the build that the token numbers do collide.

Each tenant is then asked:

- every LSQB statement and SNB Interactive read of the benchmark catalogue, on a
  social network of its own;
- the catalogue procedures, full-text search and the graph algorithms;
- a small hand-written battery that reaches index seeks and ranges, string
  predicates and `OPTIONAL MATCH` one at a time.

The answers must match before and after a write by the other tenant, and across a
restart.

## The matrix

| axis | values |
|---|---|
| storage | plain, sealed at rest |
| execution | serial, six workers wide |
| tenants | two realms, two namespaces of one realm |
| layer | the graph layer; a whole server over Bolt |

The server layer adds TLS, local accounts bound to their graphs by grants, the
audit trail, the server's own maintenance thread, and a restart over the same
directory. There, each tenant alone must also be answered the same in every cell, so
a cell whose servers agree on a wrong answer still fails.

## Each cell proves what it is

**Sealed or plain, at the graph layer.** A sealed store seals values, keeps every
schema name of five bytes or more out of its log, and keys each tenant's dictionary
under that tenant's key. A plain store does none of these. Destroying the second
tenant's key leaves the first tenant's answers whole, and none of the second's
values opens afterwards.

**Sealed or plain, over Bolt.** The test reads the store while the server runs, and
its files after the last stop:

- Each tenant's dictionary has as many rows as on its own server. On a sealed
  server no row holds a schema name in the clear and no row is in both tenants'
  dictionaries. On a plain server every such name is there as written.
- A sealed server's data directory holds none of those names, none of the longer
  strings a tenant was answered, and none of its full-text terms. A plain
  server's directory holds all of them, which shows that the search works.
- In every cell the audit trail, the keystore and the beacons hold no such name or
  string, no role name and no account name as written.
- Opened under the audit key, the trail's records name each role, and its subject
  table holds each account that logged on.

**Wide or serial.** In a six-wide cell at least a quarter of each battery's
statements hand work to the parallel executor. Over Bolt, a serial cell must show
that none did.

## Which tests run when

| test | runs |
|---|---|
| `the_isolation_matrix_reduced` | every run of the suite, a subset of the statements in every cell |
| the hand-written battery on its own | every run of the suite, in every cell of the graph layer, and over Bolt against a server as it ships |
| `the_isolation_matrix_in_full` | daily in CI, every statement on larger networks; the step fails unless the test ran |

## In the source

| What | Where |
|---|---|
| the graph layer's matrix, `the_isolation_matrix_in_full` | [`crates/engram-graph/tests/two_tenants_on_one_store_answer_exactly_as_each_does_alone.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/two_tenants_on_one_store_answer_exactly_as_each_does_alone.rs) |
| the server's matrix, `the_isolation_matrix_in_full` | [`crates/engram-server/tests/two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs) |
| the availability tests: no tenant stalls another | [`crates/engram-server/tests/no_tenant_can_stall_or_lock_out_another.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/no_tenant_can_stall_or_lock_out_another.rs) |

## Next

- [Security posture](../using/security.md)
- [Shared namespaces](../using/shared-namespaces.md)
