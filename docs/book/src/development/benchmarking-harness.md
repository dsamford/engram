# The harness

`harness` runs the query families and the stress workload against Engram, Neo4j or
PostgreSQL, and writes one result document a run. This page covers the query families, the
statements they send, and what every run must declare. Stress has
[a page of its own](./benchmarking-stress.md).

| command | does |
|---|---|
| `harness lsqb <addr>` | the nine LSQB subgraph-counting queries |
| `harness snb-bi <addr>` | LDBC SNB Business Intelligence |
| `harness snb-interactive <addr>` | LDBC SNB Interactive, IS1 to IS7 and IC1 to IC14 |
| `harness finbench <addr>` | FinBench's twelve complex reads |
| `harness stress <addr>` | [mixed reads and writes](./benchmarking-stress.md) at rising client counts |
| `harness plan` | write a [replayable stress plan](./benchmarking-stress.md#replay-a-plan) |
| `harness report` | [compare runs, or gate one](./benchmarking-reports.md) |
| `harness family`, `harness catalogue` | [print statements](#look-at-a-statement), without connecting |

`harness` with no arguments prints every option, the rigs it knows and the stress profiles.

## Run a query family

```sh
harness snb-bi 127.0.0.1:7687 --params params.json \
    --rig RIG --thread-cap 40 --cache-mb 32768 --corpus sf3 --json bi.json
```

`snb-bi`, `snb-interactive` and `finbench` take the same options:

| option | meaning |
|---|---|
| `--params FILE` | required: the values [`snbparams`](./benchmarking-data.md#choose-parameters) derived. They are bound, not spliced into the text, and converted to the declared types |
| `--rig`, `--thread-cap`, `--cache-mb` | required: see [Rig and fairness](#rig-and-fairness) |
| `--engine bolt\|pg` | PostgreSQL, with `--pg-user` and `--pg-db` |
| `--dialect` | another dialect than the engine's own |
| `--queries bi1,bi4`, `--variant 16a` | run only these |
| `--timeout-secs N` | a limit for each query; 300 by default |
| `--show-rows N` | print the first rows |
| `--json OUT` | the result document |

`harness lsqb` needs no parameters. It runs one statement at a time on a new connection,
with a limit of 120 seconds by default. It checks each count against a second statement
that asks whether the pattern exists at all, and against the expected count when the
catalogue has one for the corpus.

### What a query's status means

| status | meaning |
|---|---|
| `ok` | it returned rows |
| `empty` | it returned none; **the run fails**, because the usual cause is a parameter that matched nothing |
| `timeout` | it passed its limit. The client gives up; the server may still be computing |
| `abandoned-upstream` | not run, because an earlier query timed out |
| `<status>-contaminated` | run after a timeout, with `--continue-after-timeout` |

The run stops at the first timeout, because whatever follows would share the machine with a
query nobody is waiting for.

## The statement catalogue

Every statement is in `crates/engram-bench/catalogue/`, once for each dialect, and is
compiled into the binary. Two drivers with two copies of "the same" query can differ in the
work they ask for while the counts agree.

| file | family | holds |
|---|---|---|
| `statements.json` | `lsqb-stress` | LSQB with its expected counts, and the stress workload |
| `snb-bi.json` | `snb-bi` | SNB Business Intelligence |
| `snb-interactive.json` | `snb-interactive` | SNB Interactive |
| `finbench.json` | `finbench` | FinBench |
| `graphalytics.json` | `graphalytics` | the six kernels, as procedure calls |

The crate also compiles in one more family, `retrieval`, when its file is placed in the
crate's `private/` directory. No tree carries that file, and the crate builds without it.

| dialect | for |
|---|---|
| `cypher` | Engram and Neo4j, one text |
| `sql` | PostgreSQL |
| `cypher_engram` | Engram's own text, where one Cypher text cannot serve both, such as the weighted shortest paths of BI 15, 19 and 20 |
| `cypher_ladybug` | an embedded engine driven out of process; no figures are published from it |

Each entry has a status:

| status | meaning |
|---|---|
| `verified` | run, and its answer checked value by value against another engine's |
| `unverified` | no such check is recorded; most published figures were taken with these, with row counts compared but not values |
| `unsupported` | the dialect cannot express it, with the reason |
| `rewrite` | another text kept beside the published one, never run |

### Look at a statement

```sh
harness family --list
harness family snb-bi --list
harness family snb-interactive --query IS1 --dialect cypher
harness catalogue --dump out.json --family finbench
```

An unsupported entry exits 3. A statement with a `${name}` placeholder left unbound exits 4;
bind it with `--param name=value`, or pass `--allow-unbound` to see the template.

### Edit a statement

Each family has a digest of its file's bytes, recorded in every result document. The
reporter refuses to compare runs whose digests for a family differ. Tests pin every digest,
so any edit fails one.

- **An edit that changes only prose**: add the pair of digests and the reason to
  `EQUIVALENT_DIGESTS`.
- **An edit that changes a statement**: withdraw the figures taken with the old text
  for that family. Record the baselines again.

Golden files under `tests/golden/` pin the LSQB text and the stress workload's sequence of
operations byte for byte.

## Rig and fairness

A run must say where it was taken and what the server was given. These options have no
defaults, because a wrong stamp would compare as if it were right.

- **`--rig`** names a known rig, or describes one as
  `name:type:cores:quota|none:memory in MiB`. The corpus scale is part of it, so results at
  two scales never share a table. The harness checks it against the CPUs online, the cgroup
  quota and the memory limit. A machine that reveals none of these is recorded as
  `unobservable`.
- **`--thread-cap`** is the parallelism the server gives one query, and **`--cache-mb`** its
  cache budget. The harness asks the server where it can:

  | engine | how it is checked |
  |---|---|
  | Engram | the hint the server sends in its reply to `HELLO`, or to `LOGON` when it authenticates |
  | PostgreSQL | `shared_buffers`, and one leader plus its parallel workers |
  | Neo4j | `dbms.listConfig` |

  A figure no engine confirms is recorded as declared and not observed.

A contradiction stops the run. `--allow-rig-mismatch` and `--allow-fairness-mismatch` take
the measurement anyway: the run is marked failed, and the reporter refuses it.

## Graphalytics

```sh
graphalytics 127.0.0.1:7687 ./graphs/datagen-7_5-fb --scale S --reps 3 \
    --rig RIG --thread-cap 40 --cache-mb 32768 --json out.json
```

A binary of its own runs the six LDBC Graphalytics kernels (BFS, WCC, PageRank, SSSP, LCC
and CDLP) on a graph already loaded, and checks each against the reference output published
beside the graph.

| aspect | how |
|---|---|
| semantics | every kernel runs with `graphalytics: true`; the `engram.algo.*` defaults differ |
| time | `Tp`, the algorithm alone; loading and one warm-up that builds the projection are timed apart |
| repetitions | three; the figure is their arithmetic mean |
| rate | EVPS is (vertices + edges) / mean `Tp` |
| what is timed | the procedure's `stats` mode; the answer is checked from one `stream` run afterwards. `--tp stream` times the stream instead |
| limit | by `--scale`: S 900 s, M 1,800 s, L 3,600 s, XL 7,200 s, 2XL to 5XL 10,800 s; any other value is taken as S. A repetition past it marks the job `TIM`, and its mean is only a lower bound |
| checking | exact for BFS and CDLP; within 10⁻⁴ relative for PageRank, SSSP and LCC; the same partition for WCC |

`--kernels` runs some of them. `--name` names the graph when the directory does not.

## In the source

| What | Where |
|---|---|
| the commands, `usage`, `require_rig` | [`crates/engram-bench/src/bin/harness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/harness.rs) |
| the catalogue, `EQUIVALENT_DIGESTS` | [`crates/engram-bench/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/catalogue.rs) |
| the engines behind one interface | [`crates/engram-bench/src/backend.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/backend.rs), [`crates/engram-bench/src/pgwire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/pgwire.rs) |
| the fairness checks | [`crates/engram-bench/src/fairness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/fairness.rs) |
| Graphalytics, `ceiling_secs` | [`crates/engram-bench/src/bin/graphalytics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/graphalytics.rs) |
| the tests that pin the digests | [`crates/engram-bench/tests/the_frozen_lsqb_digest_is_pinned.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/the_frozen_lsqb_digest_is_pinned.rs), [`crates/engram-bench/tests/every_published_family_is_pinned.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/every_published_family_is_pinned.rs) |
