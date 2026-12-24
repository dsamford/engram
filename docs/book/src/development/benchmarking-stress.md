# Stress workloads

`harness stress` runs a mix of reads and writes at rising client counts, then checks that
the store holds what was acknowledged. Use it for throughput under load, for contention, and
to look for lost writes.

```sh
harness stress 127.0.0.1:7687 all 1,8,32,64 60 --writes multi \
    --rig RIG --thread-cap 40 --cache-mb 32768 --json stress.json
```

The arguments are a profile (or `all`), the client counts, and the seconds each level lasts.

| option | meaning |
|---|---|
| `--writes single\|multi` | required: whether the engine was allowed more than one write transaction at a time. It is a statement about the server, recorded on every row |
| `--rig`, `--thread-cap`, `--cache-mb` | required: see [Rig and fairness](./benchmarking-harness.md#rig-and-fairness) |
| `--dataset` | `synthetic` (the default) writes its own data; `snb` uses an SNB corpus already loaded; `snb-platform` reads that corpus through application-like shapes, such as a composite-index seek, a bare `LIMIT` listing and an `IN` list |
| `--corpus` | required with a data set already loaded |
| `--keys N`, `--id-base N` | the key space; and an offset that keeps new ids clear of the corpus's |
| `--seed N` | the operation sequence |
| `--allow-short-levels` | permit a level under four seconds, for a smoke test; the level is still marked `too_short_to_judge` |

## Profiles

`all` runs these ten in this order. The order matters, because each profile inherits what
earlier ones wrote.

| profile | writes | measures |
|---|---:|---|
| `read-only` | 0% | the concurrency ceiling without writes |
| `read-heavy` | 5% | many reads, few writes |
| `balanced` | 50% | both paths contending |
| `write-heavy` | 95% | ingest under query load |
| `write-only` | 100% | insert throughput |
| `contention` | 50% | write conflicts on one node |
| `rel-create` | 100% | relationships between distinct nodes |
| `rel-hub` | 100% | every relationship on one node |
| `unique-create` | 100% | every client racing for the same unique values |
| `delete-churn` | 100% | create, then `DETACH DELETE`, in each worker |

Seven more are diagnostic controls, run only by name. Four are `balanced` with a different
write, to show which part of a write slows the reads:

| profile | its writes |
|---|---|
| `balanced-nodeonly` | nodes, with no relationship |
| `balanced-freshprops` | nodes, on property names no read seeks |
| `balanced-nolabels` | nodes without labels |
| `balanced-disjoint` | relationships of a type no read traverses |

Three run graph algorithms: `algo-read` alone, `algo-churn` while nodes are deleted, and
`algo-mixed` beside writes of relationships.

## Integrity checks

After every level, when all clients have finished, the harness checks the store:

- every acknowledged `contention` write is in the node's counter;
- no unique value was committed twice;
- no relationship lacks an end;
- for `delete-churn`, creates minus deletes equals what is left, for each worker and in
  total, with no leftover relationship or duplicate id. A level that did no work to check
  fails.

Any finding fails the run, and so does a transport error. So does a level that **degraded**
(its second half served less than half its first) or **stalled** (its 10th-percentile second
served less than a quarter of its median second).

## When a level is not quotable

Its figure is printed with the reason, and must not be compared. A *finding* says something
about the engine. An *operator error* means: fix the run and repeat it.

| cause | when | kind |
|---|---|---|
| `plan_exhausted` | a replayed plan ran out before the level ended | operator error |
| `no_operations` | nothing was acknowledged | finding |
| `all_writes_refused` | reads succeeded and every write was refused | finding |
| `stalled` | one operation took at least half the window | finding |
| `refusal_dominated` | more than half the writes were refused, except in `unique-create` and `contention`, which measure refusal | finding |
| `no_concurrency` | several clients, but never two operations in flight | finding |
| `too_short_to_judge` | fewer than four one-second buckets | operator error |
| `warmup_ramp` | the second half ran more than 1.5 times the first | operator error |

Between 1.25 and 1.5 a ramp is only a warning.

## Replay a plan

A plan fixes the operations in advance, so that several engines run the same ones:

```sh
harness plan --profile balanced --clients 8 --seconds 60 --out plan.jsonl
harness stress 127.0.0.1:7687 balanced 8 60 --plan plan.jsonl --writes multi \
    --rig RIG --thread-cap 40 --cache-mb 32768 --json stress.json
```

The plan holds a seeded stream for each client, and the result document records its SHA-256.

- `--rate` is the peak rate to plan for, in operations a second for each client. The default
  is 3,000. A plan too short for the rate and the time is refused, when written and when
  replayed. `--ops` sets the length directly.
- A sweep stops at the first level whose plan ran out, and names the `--ops` that would have
  been enough. `--continue-after-plan-exhaustion` goes on.
- A plan written for fewer clients or another key space than the run is refused.

## Other concurrency tools

- **`stress`** is a Bolt-only binary for the same ten profiles, with two more data sets:

  ```sh
  cargo run --release -p engram-bench --bin stress -- 127.0.0.1:7687 all 1,8 30 \
      --seed 424242 --json out.json
  ```

  A test holds the harness to the same operations, in order.
- **`snbconc`** runs your own statements, from a file that separates them with `;;`, at each
  client count. Use it for a query shape the profiles lack: a tool with one client cannot show
  where concurrent statements queue. The last argument is the percentage of operations that
  write, 0 by default. A write is the tool's own insert, two `BenchW` nodes and a relationship,
  and it stays in the store:

  ```sh
  cargo run --release -p engram-bench --bin snbconc -- 127.0.0.1:7687 queries.txt 1,4,8 30 20
  ```

## In the source

| What | Where |
|---|---|
| the shapes and `PROFILES` | [`crates/engram-bench/src/workload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/workload.rs) |
| plans, `ASSUMED_PEAK_OPS_PER_CLIENT_SEC` | [`crates/engram-bench/src/plan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/plan.rs) |
| the thresholds, `NotQuotable`, `TREND_WARMUP_REFUSE`, `FLOOR_STALL` | [`crates/engram-bench/src/report.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/report.rs) |
| the test that holds the two generators together | [`crates/engram-bench/tests/a_converged_plan_replays_the_stress_op_sequence.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/a_converged_plan_replays_the_stress_op_sequence.rs) |
