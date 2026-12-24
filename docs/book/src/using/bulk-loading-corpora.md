# The benchmark loaders

Programs in the `engram-bench` crate that make and load test graphs. Use them to try a
realistic graph, to compare engines, or as an example of a correct loader.

Every corpus is kept in one format: `nodes.jsonl`, `rels.jsonl` and `meta.json`. Every engine
is loaded from the same files.

| program | what it does |
|---|---|
| `snbgen` | makes a synthetic social network |
| `snbload` | loads a corpus over Bolt, into Engram or Neo4j |
| `jsonl2neo4j` | turns a corpus into files for `neo4j-admin database import` |
| `datagen2jsonl` | converts official LDBC Datagen output |
| `finbench2jsonl` | converts an LDBC FinBench snapshot |
| `ga2jsonl` | converts an LDBC Graphalytics graph, and writes its algorithm parameters to `params.json` |
| `fbgen` | makes data on FinBench's schema at any scale, as CSV files for `finbench2jsonl` |

## Make a corpus

```sh
cargo run --release -p engram-bench --bin snbgen -- ./corpus 10000 42
```

The arguments are the output directory, the number of persons, and an optional seed. Expect
roughly 50 nodes and 224 relationships per person.

The same persons and seed give the same files, **byte for byte**. No clock or system
randomness is used.

> `snbgen` and `fbgen` make this project's own synthetic data on LDBC's schemas. It is **not**
> LDBC generator output. Do not present results on it as LDBC results.

## Load it

```sh
cargo run --release -p engram-bench --bin snbload -- ./corpus 127.0.0.1:7687
```

It sends batches of 500. With no other option it logs on without credentials, so the server
must have authentication off.

| option | meaning |
|---|---|
| `--auth basic:<user>:<password-file>` | log on as an account. The password is read from the file. The corpus lands in that account's realm |
| `--tls <ca.pem>` | connect over TLS and trust this authority |
| `--tls-name <name>` | the name the server's certificate must carry. Default `localhost` |
| `--tls-client-cert`, `--tls-client-key` | present a client certificate |
| `--match-on id\|gid` | the property that relationship ends are matched by. Default `id` |
| `--neo4j` | wait for index population before loading relationships. This is automatic when the server says it is Neo4j |

**Why one loader for both engines.** Two engines loaded in different ways can differ in
property types, labels or indexes, and each difference looks like a difference in query
speed. Loading both through one program removes that.

At sizes where loading Neo4j over Bolt takes too long, use `jsonl2neo4j`. It reads the corpus
through the same code as `snbload`, so Neo4j gets the same ids and properties.

See [Benchmarking](../development/benchmarking.md) for the rest of the harness.

## In the source

| what | where |
|---|---|
| The generator and the loader | [`crates/engram-bench/src/bin/snbgen.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbgen.rs), [`crates/engram-bench/src/bin/snbload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbload.rs) |
| Converters | [`crates/engram-bench/src/bin/jsonl2neo4j.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/jsonl2neo4j.rs), [`crates/engram-bench/src/bin/datagen2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/datagen2jsonl.rs), [`crates/engram-bench/src/bin/finbench2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/finbench2jsonl.rs), [`crates/engram-bench/src/bin/ga2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/ga2jsonl.rs) |
| Connection options | [`crates/engram-bench/src/floor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/floor.rs): `TARGET_FLAGS` |
