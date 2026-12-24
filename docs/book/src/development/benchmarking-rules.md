# Measuring well

These rules decide whether a figure means anything. Each closes one way for a number to
come out wrong. Read them before you quote a result or bank an optimisation.
[How Engram is measured](../measurements/index.md) applies them to the published figures.

## The rules

1. **Change one thing at a time.** A run that moves two attributes the result to neither.
2. **Compare with a lever, not with an old binary.** Most optimisations have a `--no-*`
   flag or a setting that turns them off. Two binaries differ in everything that changed
   between them. That is why the [CLI reference](../reference/cli.md) lists so many flags
   that are not settings.
3. **Break the instrument first.** Turn the mechanism off, or plant a fault, and see that
   the measurement notices.
4. **Write the prediction down before the run**, in the script. Any number can be explained
   afterwards.
5. **Run both arms in one session**, on one machine, from fresh copies of the same data.
   Write workloads change the store. A figure from another session may count against a
   change, never for it.
6. **Repeat by the rule for the workload** ([below](#how-many-passes)), and state the
   number of runs beside the result.
7. **Rule out throttling.** Read the container's CPU throttling before and after the run,
   and report a throttled run as throttled. The harness does not do this. The server's
   metrics carry `engram_cgroup_cpu_throttled_periods_total` and
   `engram_cgroup_cpu_throttled_micros_total`.
8. **Match the engines' widths, and check both ways.** A leaked flag makes both arms the
   control as surely as a dropped one makes both the treatment. Contention slows a set of
   queries about evenly. A configuration difference does not.
9. **Judge on separation.** Call one arm faster only when its slowest run beats the other's
   fastest. If the ranges overlap, nothing was measured, whatever the ratio of medians. Fix
   this rule before the run.
10. **Check the answers.** Counts must be equal across the arms, and against a known count
    where there is one. A query that did not run must fail the set, because a missing query
    reads as a speed-up.

## How many passes

| workload | protocol |
|---|---|
| LSQB, SNB Interactive, SNB BI, FinBench | a freshly started server for each family and size; one full pass, discarded; two recorded passes, both kept |
| SNB BI at SF10 | the discarded pass and one recorded pass, because of its cost |
| Graphalytics | three repetitions a job, ranked on the arithmetic mean of processing time |
| stress | one freshly started server for each profile; each client level judged on its own |

The discarded pass matters. A query's time depends on what ran on the server before it.
Passes inside one server share its state, so they are not independent samples of a build.
Check a suspected regression across at least two fresh starts of each binary, from the same
starting data, before you call it one.

For anything else, such as an engineering comparison, state the number of runs and what
that number cannot resolve. Report percentiles, not means: a median under 100 µs moves
widely on a small sample.

## When the number surprises you

Suspect the instrument before the engine. A benchmark that measured nothing still prints a
well-formed number. Ways it happens:

- A lever was set on a graph other than the one that served, so both arms ran the same
  engine and look the same.
- A check that ran before each query was left out of the reported time.
- A copy step wrote nothing, and the next step measured an empty store.
- A thread dump was taken of a wrapper process, and shows every worker idle.
- A server started without the derived structures it keeps on disk built them inside the
  measured passes.
- A parameter matched nothing, and the empty answer came back quickly.

## Interpret a result

- **Look at the counters**, not only the time. [Counters](../reference/observability.md)
  say whether the mechanism you changed ran at all.
- **Confirm the arm.** If no counter tells the two arms apart, you may have measured one
  arm twice.
- **Report what did not move, and what got slower.** When a change helps most queries and
  slows one, the slow one is where to look next.
- **Gate before you quote.** Run
  [`harness report --baseline`](./benchmarking-reports.md#the-regression-gate). If it
  refuses the comparison, read no ratio from the two runs.

## In the source

| What | Where |
|---|---|
| the list of levers a server cannot reach, `KNOWN_UNWIRED` | [`crates/engram-server/tests/every_lever_is_reachable_from_the_server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_lever_is_reachable_from_the_server.rs) |
| the thresholds a level is judged by, `NotQuotable` | [`crates/engram-bench/src/report.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/report.rs) |
