# Crate map and dependency rules

The workspace is 26 crates and `xtask`, the gate runner. Dependencies form a graph with no cycles. Two crates sit at
the bottom with no dependency on another: `engram-observe` and `engram-proc`. Use this page to learn what each crate
is for and which rules its position obeys. To find a file, use the [Source map](./source-map.md).

## The graph

The diagram shows the crates a database runs. An arrow means "depends on". A crate that depends on another often
depends on what that one uses as well; those edges are left out.

```mermaid
flowchart TB
    CAPI["engram-capi"] --> LIB["engram"]
    LIB --> SRV["engram-server"]
    SRV --> BOLT["engram-bolt"]
    SRV --> BAO["engram-bao"]
    SRV --> OIDC["engram-oidc"]
    SRV --> EMB["engram-embed"]
    SRV --> KS["engram-keystore"]
    BOLT --> GRAPH["engram-graph"]
    BOLT --> AUDIT["engram-audit"]
    OIDC --> AUTHZ["engram-authz"]
    BOLT --> AUTHZ
    GRAPH --> CYPHER["engram-cypher"]
    GRAPH --> STORE["engram-store"]
```

Below them sit the foundations, which almost everything uses:

```mermaid
flowchart TB
    STORE["engram-store"] --> CRYPTO["engram-crypto"]
    STORE --> LOG["engram-log"]
    KS["engram-keystore"] --> CRYPTO
    KS --> LOG
    AUTHZ["engram-authz"] --> CRYPTO
    AUDIT["engram-audit"] --> CRYPTO
    AUDIT --> LOG
    BAO["engram-bao"] --> CRYPTO
    CRYPTO --> KEY["engram-key"]
    LOG --> KEY
    KEY --> OBS["engram-observe"]
    CYPHER["engram-cypher"] --> PROC["engram-proc"]
```

## Every crate

### The database

| Crate | Responsibility | Depends on (Engram crates) |
|---|---|---|
| `engram-observe` | The assertion vocabulary (`always!`, `sometimes!`, `counted!`, crash points), traces, and the diagnostic log | none |
| `engram-proc` | The procedure catalogue as data: names, arguments, output columns, whether a call may write | none |
| `engram-key` | The key encoding, the registry of key kinds, the value tags | observe |
| `engram-log` | The commit log and write-ahead log, with its hash chain | key, observe |
| `engram-crypto` | Tenant keys, sealing, the key ring, bookmarks, column-encryption modes | key, observe |
| `engram-store` | The versioned store: tail, segments, paged files, block cache, index structures, replica | key, log, crypto, observe |
| `engram-cypher` | Lexer, parser, values, expression evaluator, regular expressions, statement cache | proc, observe |
| `engram-graph` | The graph model, planner, execution, indexes, constraints, change feed, algorithms | cypher, proc, store, log, key, crypto, observe |
| `engram-authz` | Principals, authenticators, roles and grants, session policies, rate limits, throttling | crypto, key, observe |
| `engram-audit` | The audit chain, its records, pseudonyms and export formats | log, crypto, key, observe |
| `engram-bolt` | The Bolt 5 and 6 state machine, PackStream, sessions, a small client | graph, cypher, store, authz, audit, crypto, proc, key, observe |
| `engram-keystore` | The built-in holder of root keys, and the key table's file | crypto, key, log, observe |
| `engram-bao` | The OpenBao client: Transit as key holder, certificate signing | crypto, key, observe |
| `engram-oidc` | Verifying OpenID Connect tokens | authz, key, observe |
| `engram-embed` | The built-in embedder's model: bytes in, numbers out. No file, thread, clock or network | none |
| `engram-server` | Threads, sockets, configuration, administration, TLS, metrics, backup, the server program | all of the above |
| `engram` | The library: `Database`, `Session`, `Transaction`, typed values and errors | server, bolt, graph, cypher, store, log, key, authz, crypto, observe |
| `engram-capi` | The library behind a C interface | engram, bolt, cypher, observe |

### Built, tested, not on the serving path

| Crate | Responsibility | Depends on |
|---|---|---|
| `engram-exec` | Bitmap operators over row sets | store, key, observe |
| `engram-objstore` | The object-storage interface, with fault injection | crypto, key, observe |
| `engram-blob` | Large media stored by reference | store, crypto, key, observe |

[Seams](./seams.md) explains why they exist. Only `engram-sim` depends on all three. The fuzz targets use the last two.

### Tests and tools

| Crate | Responsibility | Depends on |
|---|---|---|
| `engram-runtime` | The `Runtime` trait and the simulated executor | observe |
| `engram-sim` | The deterministic simulation: one seed, one run | the engine crates, `engram-bolt`, the three seam crates, `engram-runtime` |
| `engram-tck` | The openCypher TCK and its runner | graph, cypher, store, key |
| `engram-test-tls` | Certificates and verifying Bolt clients for tests | bolt |
| `engram-bench` | Benchmark, loader and probe programs, one file each in `src/bin/` | the library, the server, the engine crates |
| `xtask` | The gates | none |

`engram-runtime` is a test dependency of `engram-store`, `engram-graph`, `engram-exec`, `engram-objstore` and
`engram-blob`. `engram-test-tls` is a test dependency of `engram-server`, `engram-bolt`, `engram` and `engram-capi`.
They name it by path alone, so a published crate leaves it out. `engram-bench` depends on it outright.

`engram`, `engram-capi`, `engram-tck`, `engram-bench`, `engram-test-tls` and `xtask` are not published. The library's name on
crates.io is not settled, and a published name is permanent. `engram-tck` contains the openCypher TCK, which is
Apache-2.0, copyright Neo4j Sweden AB, and is redistributed under its own terms.

## The rules, and what enforces each

### 1. `engram-cypher` cannot reach data

It depends on `engram-observe` and `engram-proc`, which hold declarations and no rows. When evaluation needs the graph,
it calls the `GraphHooks` trait, which `engram-graph` implements. The parser, the values and the evaluator can
therefore be tested with no store.

*Enforced by* the dependency graph. Adding `engram-store` or `engram-graph` to its manifest breaks the rule. Adding a
crate that holds only declarations does not.

### 2. `engram-bolt` touches no socket

```rust
pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>, WireError>
```

Bytes go in and bytes come out. The server owns the socket.

*Enforced by* the protocol tests, which drive `feed` with byte arrays.

### 3. The engine starts no thread and reads no clock to decide an answer

`clippy.toml` denies the calls. `engram-server`, `engram-bao` and `engram-oidc` are the only crates on the serving path
that opt out.

*Enforced by* the lints; by a test that names every thread started outside `Control`; and, for the simulated executor,
by `cargo xtask determinism`. [The three decisions](./three-decisions.md#d1-ambient-inputs-are-given) lists the clocks
the engine is given.

### 4. Iteration order is defined

`HashMap` and `HashSet` are denied types. Use `BTreeMap`, or `IndexMap` when insertion order is what you mean.

*Enforced by* `disallowed_types = "deny"`.

### 5. A user's value never becomes part of a key

A store sorts by key, so a property value in a key would reveal its order even when values are encrypted. Only types
that implement the sealed trait `Structural` can be key components, and no property value does. The store also refuses
an unsealed write to any protected kind of key, including kinds this build does not know.

*Enforced by* the type system, and by `cargo xtask hygiene`, which compiles programs that break the rule and requires
each to fail for that reason.

### 6. Every subsystem registers

Each crate that owns state or a way to fail declares its crash points, events, counters and gates.

*Enforced by* `cargo xtask d3`.

### 7. A native dependency needs at most one C compiler call

No cmake, no bindgen, no external library, no process at build time. The mimalloc allocator is a recorded exception. It
is linked only into builds for musl.

*Enforced by* `cargo xtask c-deps`. It looks at the `links` key and at what a build script runs, because a dependency's
name says nothing: `ring` contains C and assembly and is named neither `-sys` nor `cc`.

### 8. `unsafe` lives in one directory and six files

| Place | Compiled on | What it calls |
|---|---|---|
| `crates/engram-capi/src/ffi/` | Everywhere | Reads and writes the memory a C caller passes |
| `crates/engram-keystore/src/windows.rs` | Windows | Who may read a file, owner-only files, which volume holds a path |
| `crates/engram-server/src/console.rs` | Windows | Holds a closing console until the audit trail is finished |
| `crates/engram-server/src/service.rs` | Windows | Runs the server as a Windows service |
| `crates/engram-server/src/process_memory_windows.rs` | Windows | How much memory the process holds and may use |
| `crates/engram-server/src/process_cpus_windows.rs` | Windows | How many CPUs the process may use |
| `crates/engram-server/src/process_memory_macos.rs` | macOS | How much memory the process holds, and the machine's memory |

The workspace denies `unsafe`. Every other crate forbids it. The platform files declare no foreign interface of their
own and export nothing.

*Enforced by* `cargo xtask unsafe-fence`.

## Why the layers fall where they do

Each layer can be tested without the one that would make the test slow or uncertain:

| Crate | Tested without |
|---|---|
| `engram-key`, `engram-log`, `engram-cypher` | A store |
| `engram-bolt` | A socket |
| `engram-graph` | A network |
| `engram-server` | Nothing: it is where the real world is |

## Where the size is

`engram-graph` is the largest crate. Four of its files hold most of it: `interp.rs`, `lib.rs`, `pipeline.rs` and
`batch.rs`. If a question is about the graph model, planning or execution, the answer is almost certainly in one of
them. The [Source map](./source-map.md#the-very-large-files) says what each region of those files holds.

## In the source

| What | Where |
|---|---|
| Members, versions and lints | [`Cargo.toml`](https://github.com/dsamford/engram/blob/main/Cargo.toml) |
| The sealed key-component trait | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs): `Structural` |
| Protected kinds | [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs): `Kind`, `is_protected` |
| The evaluator's way to the graph | [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs): `GraphHooks` |
| The dependency gate | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs): `gate_c_deps` |
| The `unsafe` gate | [`xtask/src/unsafe_fence.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/unsafe_fence.rs) |
| The type gates | [`xtask/src/hygiene.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/hygiene.rs) |

## Next

- [Source map](./source-map.md)
- [The three decisions](./three-decisions.md)
- [The gates](../development/gates.md)
