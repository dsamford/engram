# Data and parameters

Every engine in a comparison is loaded from one corpus, by one loader, and asked with one
set of parameters. This page covers the three steps before a measurement: make a corpus,
load it, and choose parameters.

## The corpus format

Every generator and converter writes a directory of three files:

| file | holds |
|---|---|
| `nodes.jsonl` | one node a line: `{"i": id, "l": [labels], "p": {properties}}` |
| `rels.jsonl` | one relationship a line: `{"s": source, "d": target, "t": type, "p": {properties}}` |
| `meta.json` | the counts |

One format matters because two engines loaded by two paths can differ in property types,
labels or indexes, and each difference would show up as a performance difference.

## Make one

```sh
cargo run --release -p engram-bench --bin snbgen -- ./corpus 10000 42
```

`snbgen <out_dir> <persons> [seed]` writes a social network on a schema like LDBC SNB's,
with about 50 nodes and 224 relationships a person. The same persons and seed give the same
bytes.

> This is synthetic data on an SNB-like schema. It is not official LDBC Datagen output, and
> no figure taken on it is an LDBC result.

| binary | makes a corpus from |
|---|---|
| `snbgen <out_dir> <persons> [seed]` | nothing: it generates an SNB-like graph |
| `fbgen --scale <sf> --out <dir> [--seed <n>]` | nothing: it generates FinBench's CSV files on its schema; convert them with `finbench2jsonl` |
| `datagen2jsonl <datagen-dir> <out-dir>` | LDBC SNB Datagen's CSV output |
| `finbench2jsonl <finbench dir> <out dir> [--type-style verb\|file]` | FinBench's `snapshot/` directory; it never reads `incremental/` |
| `ga2jsonl <graph dir> <out dir> [--name <graph>]` | an LDBC Graphalytics graph, with its published parameters in `params.json` |

`datagen2jsonl` and `snbgen` give every kind of entity dense integer ids from 0, which the
loader and the stress workload rely on. Datagen's own ids are kept as `sourceId`.

## Load it

```sh
cargo run --release -p engram-bench --bin snbload -- ./corpus 127.0.0.1:7687
cargo run --release -p engram-bench --bin snbload -- ./corpus 127.0.0.1:7687 --neo4j
```

`snbload` loads any Bolt server. It reads the node file once and checks it all before it
sends anything, so a corpus it refuses leaves the target untouched.

| option | effect |
|---|---|
| `--neo4j` | the target is Neo4j |
| `--match-on id\|gid` | how relationships find their ends: by integer `id` (the default), or by the corpus id as a string, which a FinBench corpus needs |
| `--auth`, `--tls` and the rest | reach a [secured server](#reach-a-secured-server) |

For a graph too large to load over Bolt, `jsonl2neo4j <corpus-dir> <out-dir>` writes the
files `neo4j-admin database import` reads, from the same corpus through the same parser.
`--no-rel-props` leaves relationship properties out, and `--skip-readback` skips its check
of what it wrote. `--force` replaces an earlier conversion, and `--database <name>` names
the target of the import command it writes.

[Loading data at scale](../using/bulk-loading.md) covers loading your own data.

## Choose parameters

A parameter is part of the question. One that matches nothing gives a fast, empty,
well-formed answer. `snbparams` reads values out of the corpus a server holds, prints how
many rows each matches, and refuses one that matches none:

```sh
cargo run --release -p engram-bench --bin snbparams -- 127.0.0.1:7687 \
    --family snb-bi --pick p95 --out params.json
```

| option | values |
|---|---|
| `--family` | `snb-bi` (the default), `snb-interactive`, `finbench` |
| `--pick` | `p95` (the default), the value at the 95th percentile of cost; `max`, the most expensive |
| `--out` | the file to write |

The result is valid for that corpus, and for comparing engines on it. It is not LDBC's
curated parameter set, so do not compare a figure measured with it to a published LDBC
one. The file says so.

## Reach a secured server

`harness`, `snbload`, `snbparams`, `lsqb`, `boltfloor` and `cq` take the same options:

| option | effect |
|---|---|
| `--tls <ca.pem>` | connect over TLS, trusting that authority alone |
| `--tls-name <name>` | the name the server's certificate must carry; `localhost` by default |
| `--tls-client-cert <cert.pem>`, `--tls-client-key <key.pem>` | present a client certificate; give both |
| `--auth basic:<user>:<password-file>` | log on as that account; the password is the file's first line |
| `--user <name>`, `--password-file <path>` | the same, as two options |

Without `--tls` the connection is in the clear. Without an account the client logs on with
scheme `none`, which only a server that authenticates nobody accepts. A password is refused
before anything is sent if the server is on another host and `--tls` is absent.

## In the source

| What | Where |
|---|---|
| reading a corpus, `read_jsonl`, `load_export` | [`crates/engram-bench/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/lib.rs) |
| the generators | [`crates/engram-bench/src/bin/snbgen.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbgen.rs), [`crates/engram-bench/src/bin/fbgen.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/fbgen.rs) |
| the converters | [`crates/engram-bench/src/bin/datagen2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/datagen2jsonl.rs), [`crates/engram-bench/src/bin/finbench2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/finbench2jsonl.rs), [`crates/engram-bench/src/bin/ga2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/ga2jsonl.rs) |
| the loaders | [`crates/engram-bench/src/bin/snbload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbload.rs), [`crates/engram-bench/src/bin/jsonl2neo4j.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/jsonl2neo4j.rs) |
| the parameters | [`crates/engram-bench/src/bin/snbparams.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbparams.rs) |
| the connection options, `TARGET_FLAGS` | [`crates/engram-bench/src/floor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/floor.rs) |
