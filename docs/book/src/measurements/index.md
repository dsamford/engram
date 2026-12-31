# How Engram is measured

This part of the book holds Engram's published performance figures. This page gives
the current standing, says how a figure is taken and when one engine is called
faster, and says what the figures do not show.

| page | holds |
|---|---|
| [Three engines at SF1, SF3 and SF10](./three-engines-sf3-sf10.md) | every table of the comparison with Neo4j and PostgreSQL, its method and its gaps |
| [The in-process floor](./in-process-floor.md) | what a statement costs through the library, against the same statement over Bolt |
| [Benchmarking](../development/benchmarking.md) | how to run the tools yourself |

## The current standing

> Engram's figures are from a build of 30 December 2026, two days before 0.3.2. Two defaults have changed since, and the queries
> [tried again](./three-engines-sf3-sf10.md#tried-again-after-two-defaults-changed) are up to 35 times faster.
> **0.3.2 itself has not been fully benchmarked.** That comes with 0.3.3.

Engram beside Neo4j 5.26.31 Community and PostgreSQL 17.11, each alone in a 40-CPU, 140 GiB container on the same type of
server. <!-- publish:headline:BEGIN -->Engram answered every query it was given but BI 17 at SF10<!-- publish:headline:END -->.
[Three engines at SF1, SF3 and SF10](./three-engines-sf3-sf10.md) has the tables, the method and the gaps. In brief:

- **LSQB**, counting patterns: Engram is the fastest on all nine queries at SF3 and SF10. At SF3 it is typically 53 times faster than Neo4j and
  7 times faster than PostgreSQL.
- **SNB Business Intelligence**: faster than Neo4j on 18 of 22 queries at SF3 and 16 of 19 at SF10, and than PostgreSQL
  on 15 of 22 at SF3 and 12 of 21 at SF10. PostgreSQL leads the heavy joins, by far on BI 8 and BI 17.
- **SNB Interactive**: faster than Neo4j on 16 of 20 queries at SF1, 14 of 20 at SF3 and 15 of 20 at SF10, and than PostgreSQL on
  13 of 20, 12 of 20 and 15 of 20.
- **FinBench**: the mixed result. At SF1 Engram is faster than Neo4j on 8 of 12 queries and than PostgreSQL on 8 of 11. Both
  beat it on the transfer paths.
- **Serving under load**: 7,973 read requests a second at SF3 with 64 clients, against 3,408 on Neo4j and 1,450 on PostgreSQL.
  With many clients writing, both others are ahead on most profiles.
- **Not good yet**: `SHORTEST` with the last node described inside the path, and some kinds of full-text search, are very much slower than Neo4j's.

These are not official LDBC results; the comparison page says what that means.

### Query parallelism

Every Engram figure on the comparison page ran with query parallelism at 40, the
container's CPU quota. The default gives the same in that container: every CPU
available to the process, a container's quota included. `--query-parallelism 1` runs
each statement on one thread. See
[Concurrency and the worker model](../architecture/concurrency.md).

### In process

[The in-process floor](./in-process-floor.md) was measured with another instrument, on
a workstation. Do not compare its figures with the tables above.

## How a figure is taken

```mermaid
flowchart TD
    A["One corpus, loaded into each engine"] --> B["Fresh server"]
    B --> C["Warm-up pass, discarded"]
    C --> D["Recorded passes"]
    D --> E["Counts compared across engines"]
    E --> F["Verdict: slower pass against faster pass"]
```

The diagram shows the path of a query family. These rules hold for every published
figure:

1. **The conditions travel with the figure.** Each run's document records the machine,
   the engine's version, its thread cap and cache budget, and a digest of the statements
   it sent. The reporter refuses to compare two that disagree.
2. **The settings are checked against the engine.** Engram sends its parallelism and
   cache budget to the client when a session opens, PostgreSQL is asked with `SHOW`, and
   Neo4j through `dbms.listConfig`. A contradiction stops the run. What an engine does not
   answer is recorded as declared and not observed.
3. **Each engine runs alone**, on the same machine and from the same corpus.
4. **A fresh server, a discarded pass, then the recorded ones.** Graphalytics and stress
   have rules of their own. The protocol for each workload is on
   [Measuring well](../development/benchmarking-rules.md#how-many-passes).
5. **Answers come first.** Row counts are compared for every query across the engines, and
   a query whose counts differ gets no ratio. An empty answer fails the run, and so does a
   set that answered fewer queries than it names.
6. **A row count is not an answer.** Equal counts cannot show a wrong value. Where that
   matters a query is checked value by value against an independent engine. The comparison
   page [shows one such check](./three-engines-sf3-sf10.md#bi-17-checked-by-value).
7. **Writes are reconciled.** After each stress level the acknowledged writes are compared
   with what the store holds, and a lost write fails the run. A level that acknowledged
   nothing, had every write refused, or spent half its window inside one operation is
   printed as not quotable.

[Measuring well](../development/benchmarking-rules.md) gives the rules for engineering
comparisons too: one change at a time, a lever for each mechanism, a prediction before the
run, and separated ranges rather than a ratio of medians.

A server compiled with a mechanism removed for a measurement refuses to serve unless it is
told that is what it is for. See
[Cargo features](../development/building-platforms.md#cargo-features).

## How faster, slower and level are decided

<!-- publish:verdict:BEGIN -->

Every head-to-head verdict on the comparison page, and every tally quoted from
it here and elsewhere in this book, follows one rule.

1. **Answers first.** Two engines' times for a query are compared only when both
   answered it and every recorded pass that answered returned the same number of
   rows (for LSQB, the same match count). A query one engine did not answer — it
   timed out, ran out of memory, or could not run — is shown as such and is not
   scored either way. Two engines that answer the same query differently are a
   defect to find before anything is published, not a row to score.
2. **The conservative pass.** Engram's slower recorded pass is set against the
   other engine's faster one. Where an engine recorded a single pass, that pass
   is used.
3. **The level band.** If neither engine took at least 3% longer than the other,
   the pair is level. Otherwise the engine that took less time wins the row.
4. **The tallies.** "Faster on N of M" counts the rows Engram wins among the M
   rows both engines answered with the same row count; the rest of M are the
   rows it loses and the level ones. "Typically N×" is the geometric mean, over
   the same M rows, of the other engine's time divided by Engram's, taken from
   the medians the tables show; above 1× Engram is faster.
5. **Excluded rows are counted apart.** Where PostgreSQL answers from a table
   LDBC's scripts build before the timer starts, its time is shown, marked, and
   not compared: the row is outside M. A query an engine cannot run as written —
   on Neo4j Community, the queries that need the APOC or GDS procedures — is
   shown as not runnable and is likewise outside M.

<!-- publish:verdict:END -->

## What these numbers do not say

- **Few starts.** Engram's figures rest on three starts at SF3 and SF1, two at SF10, and one for LSQB at SF10.
- **SF10 is the largest size run.** SF30 and SF100 have not been.
- **Neo4j is the Community edition**, which runs each query on one thread. Its
  Enterprise parallel runtime was not measured.
- **Two machines of one type.** The engines did not all run on the same server, and whether
  the two are equally fast was not measured.
- **Not official LDBC results.** The workloads are derived from LDBC's
  benchmarks and were run with this project's harness, parameters and rules.

## Fair use and attribution

<!-- publish:fairuse:BEGIN -->

This is not an LDBC Benchmark.
This is not an implementation of an LDBC Benchmark.
These are not LDBC Benchmark Results. The workloads are derived from the Linked
Data Benchmark Council's benchmarks and were run with this project's own
harness, time limits and rules; how each family varies from LDBC's standard is
set out on the comparison page, under [Fair use and
attribution](./three-engines-sf3-sf10.md#fair-use-and-attribution).

The benchmark specifications, query texts and data generators these workloads
start from are the work of the Linked Data Benchmark Council
(<https://ldbcouncil.org>). LDBC's benchmark specifications are licensed under
the Creative Commons Attribution 4.0 International licence
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). LDBC has not
reviewed or endorsed these measurements.

<!-- publish:fairuse:END -->

## In the source

| What | Where |
|---|---|
| the harness that takes the figures | [`crates/engram-bench/src/bin/harness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/harness.rs) |
| the statements each engine is sent | [`crates/engram-bench/catalogue`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/catalogue) |
| the reporter's refusals and thresholds, `CompareRefusal`, `NotQuotable` | [`crates/engram-bench/src/report.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/report.rs) |
| the checks of thread cap and cache budget | [`crates/engram-bench/src/fairness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/fairness.rs) |
