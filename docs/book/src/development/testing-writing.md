# Writing a test

A test here states one property, can fail, and reaches a server the way a client
does. This page shows a test for each of the two common cases, then the rules.

## A statement test

This example writes a new file. Its name is made up for this page, and the file is not in the tree. Create
`crates/engram-graph/tests/a_two_hop_count_ignores_other_types.rs`:

```rust
use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(src).expect("the statement parses");
    run_query(g, &stmt, BTreeMap::new()).expect("the statement runs").rows
}

#[test]
fn a_two_hop_count_ignores_other_types() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "CREATE (:Person {name: 'Ada'})-[:KNOWS]->(:Person {name: 'Ben'})-[:LIKES]->(:Book)");

    let got = rows(&g, "MATCH (:Person {name: 'Ada'})-[:KNOWS]->()-[:KNOWS]->(x) RETURN count(x)");
    assert_eq!(got, vec![vec![Value::Int(0)]]);
}
```

`Store::new()` is an in-memory store. Cargo finds a new file under `tests/` by itself, so run yours with
`cargo test -p engram-graph --test a_two_hop_count_ignores_other_types`. For a finished test of the same shape, read
[`chain_count_folds_to_degrees.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/chain_count_folds_to_degrees.rs).

Use neutral names in the data, such as `Person`, `KNOWS`, `City` and `Book`. The
[hygiene gate](./gates-hygiene.md) refuses names on its foreign-names list.

## A server test

A test that talks to a server connects through `engram-test-tls`. This one would be a new file under
`crates/engram-server/tests/`:

```rust
use std::net::TcpListener;
use std::sync::Arc;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{connect, pki};

#[test]
fn a_client_reads_back_what_it_wrote() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address").to_string();
    let security = SecurityConfig::parse(&pki().unauthenticated_config()).expect("it parses");
    #[allow(clippy::disallowed_methods)] // a server needs a thread of its own
    std::thread::spawn(move || {
        let cfg = ServerConfig { security: Some(Arc::new(security)), ..ServerConfig::default() };
        let _ = engram_server::run_server_with_config(
            listener,
            || (Store::new(), Realm(1), Namespace(1)),
            cfg,
        );
    });

    let mut client = connect(addr.as_str()).expect("a verified TLS session");
    client.run("CREATE (:City {name: 'Oslo'})").expect("the write");
    assert_eq!(client.run("MATCH (c:City) RETURN c").expect("the read"), 1);
}
```

`Client::run` answers the number of rows. The listener is bound before the
thread starts, so a client that connects early waits instead of being refused.

## The rules

### A test must be able to fail

Before you trust a test, break what it guards and see it fail. If it still
passes, it checks nothing. A gate's test must do this for good: its break is an
entry in the [canary registry](./gates-canaries.md), made and run every day.

### Pair a guarantee with its negative

Where a guarantee matters, write two tests: one asserts it, and one shows the loss
with the mechanism off. In `hot_key_updates.rs`,
`concurrent_autocommit_increments_of_one_node_all_land` stands beside
`without_serialisable_autocommit_concurrent_increments_are_lost`.

### Check that the instrument worked, separately

A concurrency test must also show that the race it is about took place.
`review_fence_hammer` checks correctness (every settled table equals the store,
the change log is intact) and, apart from that, that readers took the table path
on at least half their reads and that the fence acted. On a machine with too few
cores the second check fails, `readers did not take the table path`, while every
correctness check passes. Read which of the two failed before you act.

### Skip out loud

- A test that needs an external corpus or service **skips and says so** when it
  is not configured.
- Where the live run is meant to happen, make a skip fatal. CI fails the job when
  a live test prints `SKIP`. `ENGRAM_PGWIRE_TEST_REQUIRE_LIVE=1` does the same
  for the PostgreSQL client's tests, whose server `ENGRAM_PGWIRE_TEST_ADDR` names.
- The C ABI's tests **fail** on a machine with no C compiler or Python 3, unless
  `ENGRAM_CAPI_SKIP_C=1` or `ENGRAM_CAPI_SKIP_PYTHON=1` says it has none.
- Give a live service's behaviour a stand-in that always runs as well. The single
  sign-on tests run in every suite against an in-process identity provider that
  serves discovery, keys and tokens over HTTPS. Only the live run shows that the
  real service still answers as the stand-in does.

### Pass for the right reason on every platform

A test can pass on one platform because the feature is missing there. Choose
conditions that mean the same everywhere. The directory lock's tests hold the lock
with the test's own process, the one certainly alive on every platform, and the
takeover test leaves a record naming that same process with no lock held: only
the kernel's lock, not a process id, can tell the two apart.

Mark a test for a platform's own code with `#[cfg(windows)]` or the like, and run
it in that platform's CI job.

### Keep temporary files apart

Every run on a machine shares one temporary directory. Put the process id
(`std::process::id()`) in any path you make there, or two runs will use one
directory. The hygiene gate refuses a fixed name.

### Do not load the machine

A test that keeps every CPU busy makes others late. Mark it
`#[ignore = "loads every CPU: run serially by `cargo xtask serial-tests`"]` and
list it in `SERIAL` in `xtask/src/serial_tests.rs`.

## Tests reach a server over TLS

A deployment serves Bolt over TLS, so the tests do too. Otherwise the suite would
test a transport no deployment runs.

`engram-test-tls` gives each test binary its own certificate authority:

| call | gives |
|---|---|
| `pki()` | the binary's authority, made on first use, with a server certificate for `localhost`, `127.0.0.1`, `127.0.0.2` and `::1` |
| `pki().tls_section()` | the `[tls]` section for a server's configuration |
| `pki().unauthenticated_config()` | that section with authentication off, for a test about something else |
| `pki().client_identity(...)` | a client certificate, for mutual TLS |
| `Authority::new(name)` | another authority: a foreign or an administrative one |
| `connect`, `connect_as`, `connect_with_credentials` | a Bolt client over a completed, verified session |
| `stream`, `stream_from` | a raw TLS stream; `stream_from` connects from a chosen loopback address |
| `stream_over` | a session over a socket already open, to that server only |
| `handshake` | a handshake that must fail, and why it did |
| `Authority::accept` | the server's side, for a test's own stand-in server |

Every client verifies the server's certificate chain and name. No helper accepts
an unverified certificate. Resumption is off, so each connection is a full
handshake, and a peer that does not speak TLS is refused at once.

`cargo xtask hygiene` holds every test to this. It refuses:

- a Bolt client or a raw socket opened by the test itself;
- the development profile, and the plaintext allowance;
- a listener whose function does not configure the harness's `[tls]`, or a served
  configuration with no security section;
- anything that replaces the certificate verifier.

A test of the plaintext policy itself is listed in `xtask/plaintext-tests.txt`,
one `path::fn | rule | why` line for each function. A line that names a whole file
is refused, and so is one that matches nothing. A replaced verifier cannot be
listed. If a helper makes a plaintext session, its callers are held to the rule
too.

## In the source

| What | Where |
|---|---|
| `pki`, `Authority`, `connect`, `handshake` | [`crates/engram-test-tls/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-test-tls/src/lib.rs) |
| the scan that holds tests to TLS, `tests_over_tls` | [`xtask/src/plaintext_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/plaintext_tests.rs) |
| the listed exceptions | [`xtask/plaintext-tests.txt`](https://github.com/dsamford/engram/blob/main/xtask/plaintext-tests.txt) |
| the paired tests | [`crates/engram-server/tests/hot_key_updates.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/hot_key_updates.rs) |
| the directory lock's tests | [`crates/engram-store/src/dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs) |
| the test with a separate instrument check | [`crates/engram-graph/tests/review_fence_hammer.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/review_fence_hammer.rs) |
