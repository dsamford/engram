# Every benchmark tool

This page lists every binary in `crates/engram-bench`. Find yours by the question it answers,
then run it with:

```sh
cargo run --release -p engram-bench --bin <name> -- <arguments>
```

Always build with `--release`. The head of each binary's source gives its full method and
options. Most tools with required arguments print their usage when run without them. In the
tables, `<x>` is required and `[x=5]` is optional with that default.

A figure one of these prints answers a question on the machine that ran it. Only `harness`,
`graphalytics` and `libfloor` produce figures for the measurement pages.

## Measure a server or the library

| binary | question it answers | arguments |
|---|---|---|
| `harness` | how fast are the query families and the stress mix, on which engine? | [The harness](./benchmarking-harness.md) |
| `graphalytics` | how fast, and how correct, are the six LDBC kernels? | [Graphalytics](./benchmarking-harness.md#graphalytics) |
| `libfloor` | what does a statement cost in process, against the same one over Bolt? | [below](#libfloor) |
| `boltfloor` | what does the protocol, or one security mechanism, cost? | [Security measurements](./benchmarking-security.md) |
| `tenancy` | what do many tenants cost, and does one reach another? | [Security measurements](./benchmarking-security.md#tenancy-many-tenants-on-one-server) |
| `vecrecall`, `encrecall` | how good is vector search, plain and encrypted? | [Vector search](./benchmarking-vectors.md) |
| `stress`, `snbconc` | how does throughput grow with clients? | [Other concurrency tools](./benchmarking-stress.md#other-concurrency-tools) |
| `lsqb` | how fast are the nine LSQB queries over Bolt? | `<addr> [--json OUT] [--queries q1,q3] [--timeout-secs 120] [--expect counts.json]`, and the connection options |
| `sealedread` | what does a sealed read cost with many readers, against the same read with no key ring? | `[--shape store\|ring] [--widths 1,6,12] [--rounds 7] [--millis 1000] [--rows 100000] [--value-bytes 96] [--arm sealed\|plain]` |
| `restartscale` | how does a store of a given shape restart after an hour of writes? | [below](#restartscale) |

## Check answers

| binary | question it answers | arguments |
|---|---|---|
| `lsqbref` | what are the nine LSQB counts, computed without any graph engine? | `<corpus dir> [--json OUT] [--expect counts.json]` |
| `qcompare` | do two Bolt servers return the same number of rows for the SNB read shapes? It does not compare contents | `<addr A> <addr B>` |
| `qcheck` | does each statement of a `statements.json` parse, plan and run, and which operator took it? It checks no answers | `<statements.json> [corpus dir]`; an empty graph without the directory |
| `compat` | how much of a file of statements parses, with failures grouped by reason? | `<corpus.jsonl>`; the report goes beside it |
| `decoded` | are the decoded rows the same as those another engine exported? | `<export.json> <report.json>` |

An independent count is the only thing that catches a battery and an engine agreeing on a wrong
answer, so use `lsqbref` when a count matters:

```sh
cargo run --release -p engram-bench --bin lsqbref -- ./corpus --expect counts.json
```

`decoded` and `compat` tell apart what they cannot compare, such as a `LIMIT` with no order or
values that name engine ids.

## Attribute a cost

When a benchmark says what moved, these say why.

| binary | question it answers | arguments |
|---|---|---|
| `balattr` | which lever accounts for a change in the `balanced` profile? | `[--clients 8] [--secs 4] [--nodes 200000] [--lever name=on\|off]... [--disjoint] [--refresh-after 8192]` |
| `checkpointcost` | what do the cancellation checkpoints cost LSQB, or SNB Interactive? | `<corpus dir> [--rounds 5] [--queries q1,q3] [--family snb-interactive --params FILE]` |
| `refusalcost` | what does refusing plaintext in a sealed store cost a cold read? Needs `--features plaintext-refusal-lever` | `<corpus dir> [--rounds N] [--cache-mb 8]` |
| `twobuilds` | what does a cost with no lever come to? It runs two builds in turn, the second with a cargo feature | [below](#twobuilds) |
| `compactcost` | what does one full paged compaction cost, alone? | [below](#compactcost) |
| `purgecost` | how long do writers wait while a data directory's log is purged of history? | `[--rows 3000000] [--superseded 0.1] [--writers 8] [--rounds 5] [--baseline-secs 2] [--dir DIR]` |
| `notingcost` | what does a commit cost at 1 to 32 writers? | `[--writers 1,2,4,8,16,32] [--samples 7] [--row-puts 2000] [--transactions 1000] [--loads 1]` |
| `advancecost` | what does a follower's advance cost as cleared rows pile up? | `[--dead 0,100000,1000000,2000000] [--merged 4] [--unmerged 0,31] [--reps 31] [--cache-mb 64] [--writer] ...` |
| `rangecatchupcost` | what do building a range index and catching one up cost, for each member and each id? | `[--members 100000] [--written 10000] [--runs 5]` |
| `rangedeletecost` | what does one point read made during a commit's validation cost? | `[--keys 4096] [--filler 200000] [--segments 16] [--runs 5]` |
| `algowidth` | from what size does splitting a graph algorithm across workers pay? | `[nodes=200000] [iters=5]` |
| `algocost` | what does each graph algorithm cost, and is the all-pairs limit well placed? | `[nodes=2000] [iters=3]` |
| `trigram` | what does a trigram index save a text filter, and what does keeping it cost? | `[rows=20000] [iters=20]` |
| `recdecode` | where does decoding whole records spend its time? | `[records=143] [iters=200]` |
| `projscan` | what does a filtered `LIMIT` projection over a cached label cost? | `[rows=21000] [iters=20]` |
| `hoplist`, `mentlist`, `newsclass`, `riskrepro` | where does one particular read shape spend its time, stage by stage? | positional sizes; `riskrepro` takes none |

`rangecatchupcost` and `rangedeletecost` measure the constants two of the engine's bounds are
derived from (`RANGE_SIDECAR_BUILD_NS_PER_MEMBER`, `RANGE_SIDECAR_REREAD_NS_PER_ID` and
`RANGE_DELETE_POINT_READ_NS`). Build those two for the server's own target, so that they run on
its allocator:

```sh
cargo build --release --target x86_64-unknown-linux-musl -p engram-bench --bin rangecatchupcost
```

`algowidth` measures what `Graph::algo_min_vertices` is set from. `notingcost` times whole commits;
the part that notes a commit's point is timed alone by `engram-graph`'s test
`what_noting_a_commits_point_costs_at_n_writers`.

`purgecost` and `notingcost` print no figure and exit 2 when a sample did not measure what it
claims, for example a purge during which no writer had to wait.

## Work with data and servers

| binary | does | arguments |
|---|---|---|
| `cq` | runs statements and prints the rows, and the plan of an `EXPLAIN` or `PROFILE` | `<addr> [--param k=v]... [--repeat N] <statement>...`, and the connection options |
| `portserve` | loads a corpus in process and serves it over Bolt, with no authentication and no TLS | `[corpus dir] [bind address]` |
| `portbench` | loads a corpus in process, runs each statement of its `statements.json` once for its rows and then for time, and reports the median with every sample | `[corpus dir] [report.json] [iterations=5] [max statements]` |
| `snbgen`, `fbgen`, `datagen2jsonl`, `finbench2jsonl`, `ga2jsonl` | make a corpus | [Make one](./benchmarking-data.md#make-one) |
| `snbload`, `jsonl2neo4j` | load a corpus, or prepare a Neo4j bulk import | [Load it](./benchmarking-data.md#load-it) |
| `snbparams` | derives query parameters from a loaded corpus | [Choose parameters](./benchmarking-data.md#choose-parameters) |

`portserve` binds `0.0.0.0:7687` unless you give an address. Give it a loopback address, because
anyone who can reach it can run any statement.

```sh
cq 127.0.0.1:7687 "RETURN 1 AS n"
cq 127.0.0.1:7687 "EXPLAIN MATCH (n:Person) RETURN count(n)"
```

## `libfloor`

```sh
libfloor [--secs 5] [--rounds 7] [--clients 1] [--people 10000] [--durable DIR]
         [--spin 4000] [--growth-report gated|exact|off] [--shapes a,b] [--set NAME=VALUE]...
```

It opens one database through the library, serves it over Bolt on loopback, and runs five
statement shapes through a Bolt client and through an in-process session, in interleaved rounds.
Each figure is a median with its range.

A round is quoted only if its arm ran. An in-process round must have taken exactly as many
results in process as it counted statements, and a Bolt round none. The growth report's setting is
checked by how often the process's memory was read. A round that fails is left out, and the run
exits non-zero. The line that begins `# hand-off:` says how replies and workers' turns were handed
over. Of its counts, only the replies found by spinning are checked, against `--spin`.

`--spin` is how many times a waiting thread looks before it parks; `0` parks at once. `--set` sets
any other setting of the database by name. The method and the figures are on
[The in-process floor](../measurements/in-process-floor.md).

## `compactcost`

```sh
cp -a ./paged ./paged-copy          # it compacts in place
compactcost ./paged-copy --cache-mb 8192
```

It runs one plain compaction with no server and no load, and reports wall time, CPU time, peak
memory, and the bytes in and out. CPU time close to wall time means the merge is limited by
computing. A peak near the size of the merged segment means the output was held in memory.

The peak is the figure the server's memory ceiling uses, and is named: `VmHWM` on Linux,
`peak-private-commit` on Windows, `peak-phys-footprint` on macOS. It prints as unknown where the
platform keeps no peak, as under gVisor. CPU time is read on Linux only.

## `twobuilds`

Some costs have no lever: a check compiled into every loop, or the size of a structure. `twobuilds`
builds one target twice, the second time with a feature, and runs the two builds' processes in turn.

```sh
twobuilds --feature no-cancel-checkpoints --runs 5 \
    -- build --release -p engram-bench --bin checkpointcost -- ./corpus --rounds 5
```

Each process names its build by what the build does, not by what it was asked to be, and a figure is
quoted only if that name is right. `--prebuilt A B` runs two executables made elsewhere, for a machine
with no toolchain.

## `restartscale`

It has three steps, for a trial of a restart at scale:

```sh
restartscale load --profile crates/engram-bench/profiles/restartscale-sample.json --dir ./store
restartscale hour --profile crates/engram-bench/profiles/restartscale-sample.json --bolt 127.0.0.1:7687
restartscale checkpoint --bolt 127.0.0.1:7687
```

1. `load` writes a store shaped by the profile (labels, relationship types, indexes, counts) into an
   empty directory.
2. Start a server on that directory with `--paged-dir`. The store is not encrypted at rest.
3. `hour` runs the profile's mix of writes, for 60 minutes unless `--minutes` says otherwise.
4. `checkpoint` asks the server for a checkpoint.
5. Stop the server, start it again, and read its `warmed in` line.

`--scale` multiplies every count, and `--seed` fixes the data. Give `hour` the same two as `load`.

## The crate's own target

`cargo run --release -p engram-bench --bin engram-bench` sweeps sizes across every layer and checks how
cost grows, not how large it is: a point read that slows down as the store grows is a design fault. A
breach is a warning, not a failure. It writes `measurements/baseline.json` under the current directory,
which must have a `measurements` directory. That file is not one of the
[regression baselines](./benchmarking-reports.md#the-checked-in-baselines).

## In the source

| What | Where |
|---|---|
| the binaries | [`crates/engram-bench/src/bin`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin) |
| the crate's own target | [`crates/engram-bench/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/main.rs) |
| the sealed-read measurement | [`crates/engram-bench/src/sealedread.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/sealedread.rs) |
| the commit measurement | [`crates/engram-bench/src/noting.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/noting.rs) |
| a sample restart profile | [`crates/engram-bench/profiles/restartscale-sample.json`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/profiles/restartscale-sample.json) |
