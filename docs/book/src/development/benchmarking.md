# Benchmarking

The crate `engram-bench` measures Engram, alone or beside Neo4j and PostgreSQL. This page
takes you to a first measurement and says which tool answers which question. The
published results, and how to read them, are under
[Measurements](../measurements/index.md).

## Your first benchmark

This runs the harness's stress workload against a server on your own machine. It needs
no data set, because the workload writes its own.

1. Build the server and the harness, optimised:

   ```sh
   cargo build --release -p engram-server
   cargo build --release -p engram-bench --bin harness
   ```

2. Write a configuration that authenticates nobody, and start a server on loopback with
   a new, empty directory:

   ```sh
   printf '[auth]\nmode = "off"\n' > bench.toml
   ./target/release/engram-server 127.0.0.1:7899 --config bench.toml \
     --paged-dir ./bench-store --paged-cache-mb 256 --workers 2 --query-parallelism 1
   ```

3. In another terminal, run one level: the `balanced` profile, 2 clients, 5 seconds.

   ```sh
   ./target/release/harness stress 127.0.0.1:7899 balanced 2 5 --writes single \
     --rig laptop:local:16:none:32768 --thread-cap 1 --cache-mb 256 \
     --keys 500 --json run.json
   ```

   `--rig` describes your machine as `name:type:cores:quota|none:memory in MiB`. Put in
   your own core count and memory. `--thread-cap` and `--cache-mb` must match what the
   server was started with. The harness checks what it can, and stops on a contradiction.

4. Compare two runs:

   ```sh
   ./target/release/harness report second.json --baseline run.json
   ```

   Exit code 0 means no regression, 4 means at least one, and 3 means the two runs are not
   comparable.

A five-second level on a machine doing other work shows that the tools run. It is not a
figure to quote. [Measuring well](./benchmarking-rules.md) says what makes one.

## From data to a verdict

The diagram shows the path of a query benchmark.

```mermaid
flowchart TD
    A["Generate or convert a corpus"] --> B["snbload: load a server"]
    B --> C["snbparams: derive parameters"]
    C --> D["harness: warm-up pass, discarded"]
    D --> E["harness: two recorded passes"]
    E --> F["harness report: table or gate"]
```

## The pages

| page | answers |
|---|---|
| [Measuring well](./benchmarking-rules.md) | the rules for a figure that means something, and how to interpret one |
| [Data and parameters](./benchmarking-data.md) | how to make, convert and load a corpus, and choose query parameters |
| [The harness](./benchmarking-harness.md) | the query families, the statement catalogue, rigs and fairness, Graphalytics |
| [Stress workloads](./benchmarking-stress.md) | profiles, replayable plans, integrity checks, and why a level is not quotable |
| [Results and the regression gate](./benchmarking-reports.md) | the result document, `harness report`, the checked-in baselines, and what a published tree can rerun |
| [Vector search measurements](./benchmarking-vectors.md) | `vecrecall` and `encrecall` |
| [Security and multi-tenant measurements](./benchmarking-security.md) | `boltfloor` and `tenancy` |
| [Every benchmark tool](./benchmarking-tools.md) | all the binaries, one row each, with how to run them |

## Which tool?

| question | tool |
|---|---|
| How fast are these queries, or is this build slower than the last? | `harness` |
| How does throughput change with more clients? | `harness stress`; `snbconc` for your own statements |
| What does the protocol cost with no engine work? | `boltfloor` |
| What does the library save over Bolt? | `libfloor` |
| How good and how fast is vector search? | `vecrecall` |
| What does TLS, authentication or encryption cost? | `boltfloor --ab` |
| How far does one tenant's load reach another? | `tenancy` |
| Do two servers give the same answers? | `qcompare` for row counts; `lsqbref` for an independent count |
| What does this one statement do? | `cq`, with `EXPLAIN` or `PROFILE` |

## Where the published figures come from

Three binaries produce every figure under Measurements: `harness` for LSQB, SNB,
FinBench and stress; `graphalytics` for the graph kernels; `libfloor` for
[the in-process floor](../measurements/in-process-floor.md). The figures on
[Vectors the application encrypts](../using/encryption-vectors.md) are `encrecall`'s.
What any other tool prints answers an engineering question on the machine it ran on.

## In the source

| What | Where |
|---|---|
| the harness's commands, `usage` | [`crates/engram-bench/src/bin/harness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/harness.rs) |
| the shared library: catalogue, backends, plans, reports | [`crates/engram-bench/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/lib.rs) |
| the smoke run in CI, job `bench-smoke` | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml) |

## Next

- [Tuning guide](../reference/tuning.md): turning a measurement into a setting.
- [Loading data at scale](../using/bulk-loading.md)
