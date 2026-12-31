# Engram

A property-graph database written in Rust. You query it in openCypher, over the Bolt protocol with standard Neo4j
drivers, or from inside your own program through a Rust crate or a C ABI.

> **Before you rely on it.** No outside security test has been run, there is no replication or failover,
> and one tenant's memory is only partly kept apart from another's. Do not expose a server to a network you do not
> control. 0.3.2 is also [not fully tested yet, and not benchmarked](docs/book/src/release-notes-0-3-2.md).
> Read [SECURITY.md](SECURITY.md) and [Known limits](docs/book/src/known-limits.md) first.

## What it does

| area | what you get |
|---|---|
| Query language | openCypher. **3,772 of 3,776** evaluated TCK scenarios pass, and CI fails if the number drops |
| Protocol | Bolt 6.0 and 5.0 to 5.8 |
| Storage | multi-version, with a write-ahead log synced before every acknowledgement, and graphs larger than memory |
| Search | range, full-text, trigram, vector and sparse indexes, and hybrid search |
| Text to vectors | [from an embedding service, a built-in model or your own function](docs/book/src/using/text-to-vectors.md) |
| Algorithms | PageRank, components, shortest paths, communities, centrality |
| Security | accounts, client certificates, OpenID Connect, roles, TLS, rate limits, an audit trail |
| Encryption | data files encrypted by default, and chosen properties under keys of their own |
| Operations | online backup, point-in-time restore, Prometheus metrics, Parquet and Arrow files |

It runs as one process that owns one data directory.

## Quick start

You need Rust (through `rustup`) and a C compiler.

```sh
cargo build --release -p engram-server
mkdir secrets
./target/release/engram-server --hash-password > secrets/ada.phc   # type a password, press Enter
```

In Windows PowerShell, use `| Out-File -Encoding ascii secrets/ada.phc` in place of `> secrets/ada.phc`.

A server refuses every login until its configuration names an account. Save this as `engram.toml`:

```toml
[[auth.local]]
subject  = "ada"
verifier = "file:secrets/ada.phc"
realms   = [1]
roles    = ["app"]

[[auth.role]]
name = "app"

[[auth.grant]]
role     = "app"
action   = "read"
resource = "realm:1"

[[auth.grant]]
role     = "app"
action   = "write"
resource = "realm:1"
```

```sh
./target/release/engram-server 127.0.0.1:7687 --data-dir ./data --config engram.toml
```

Connect any Bolt driver to `bolt://127.0.0.1:7687` as `ada`:

```cypher
CREATE (:Person {name: 'Ada'})-[:KNOWS]->(:Person {name: 'Charles'})
```

Without `--data-dir`, everything is in memory and a restart loses it. The new `data.keys` directory holds the keys to
`data`, so back up both. [Getting started](docs/book/src/intro/getting-started.md) explains each step.

## Embedding it

```rust
use engram::{Database, Options};

let db = Database::open(Options::durable("./data"))?;
let mut session = db.session()?;
session.run("CREATE (:Person {name: $name})", [("name", "Ada")])?;
for row in session.run("MATCH (p:Person) RETURN p.name", ())? {
    println!("{}", row?.str(0).unwrap_or("?"));
}
db.close()?;
```

A session in your process runs the same code as a Bolt connection. A C program uses `engram.h`. The crates are not on
crates.io yet, so use a path or git dependency. See [Embedding](docs/book/src/embedding/overview.md).

## Documentation

The book is in [`docs/book/src`](docs/book/src/introduction.md).

| you want to | read |
|---|---|
| Decide whether it suits you | [What Engram is](docs/book/src/intro/what-engram-is.md), [Known limits](docs/book/src/known-limits.md) |
| Write queries | [Cypher support](docs/book/src/using/cypher-support.md), [Schema](docs/book/src/using/schema.md) |
| Run a server | [Operations](docs/book/src/using/operations.md), [Configuration](docs/book/src/reference/configuration.md), [CLI](docs/book/src/reference/cli.md) |
| Review its security | [Security posture](docs/book/src/using/security.md), [Encryption](docs/book/src/using/encryption.md) |
| Understand the design | [Architecture](docs/book/src/architecture/overview.md) |
| Work on the code, as a person or an agent | [Contributing](docs/book/src/development/contributing.md), [For agents](docs/book/src/intro/for-agents.md) |

## Known limits

The ones to know first:

- There is one process, with no clustering, replication or failover.
- Not every Neo4j feature exists. Some Cypher is refused, and not every driver has been tried.
- A default install keeps its unlock key on the data's disk, so a stolen disk is readable. Configure `[keys]`;
  `profile = "production"` requires it.
- An encrypted column can be searched only by equality.
- A result is built whole in memory before it is sent.
- The library cannot cancel a running statement or stream a result.

[Known limits](docs/book/src/known-limits.md) has the whole list.

## Repository layout

| path | what is there |
|---|---|
| `crates/engram-server` | the server program |
| `crates/engram`, `crates/engram-capi` | the Rust library and the C ABI |
| `crates/engram-cypher`, `crates/engram-graph` | the language, and the graph engine |
| `crates/engram-store`, `crates/engram-log`, `crates/engram-key` | storage, the log, and key encoding |
| `crates/engram-bolt`, `crates/engram-proc` | the protocol, and the procedure catalogue |
| `crates/engram-authz`, `-audit`, `-crypto`, `-keystore`, `-bao`, `-oidc` | security |
| `crates/engram-observe`, `-runtime`, `-sim`, `-tck`, `-bench`, `-test-tls` | counters, the runtime seam, simulation, conformance, benchmarks, test support |
| `crates/engram-exec`, `-objstore`, `-blob` | built and tested, and **not used by the server or library** |
| `xtask` | the gates |

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo xtask all           # every gate
```

The engine takes its time, randomness and scheduling from its host and never starts a thread, so a seed reproduces a
simulated run exactly. The gates check this and other rules. `unsafe` is confined to the C ABI and six platform files.
See [The gates](docs/book/src/development/gates.md).

## Measurements

The current comparison runs Engram beside Neo4j 5.26.31 Community and PostgreSQL 17.11 on workloads derived from the
LDBC benchmarks, each alone in the same 40-CPU container, and checks that the answers agree before it compares times.
[Measurements](docs/book/src/measurements/index.md) has the results and the method. These are not official LDBC results.

## Licence

MIT. See [LICENSE](LICENSE). [NOTICE](NOTICE) has the attributions to ship with a binary. The openCypher TCK under
`crates/engram-tck/` is Apache-2.0, copyright Neo4j Sweden AB.

Neo4j and Cypher are trademarks of Neo4j, Inc. This project is not affiliated with, endorsed by, or derived from Neo4j.
See [TRADEMARKS.md](TRADEMARKS.md).
