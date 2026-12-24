# Results and the regression gate

Every harness run writes one JSON document that carries its own conditions.
`harness report` builds a comparison table from several, or gates a new run against a
recorded one. It refuses to compare runs that asked different questions.

## The result document

`--json OUT` writes it. Beside the measurements (`queries[]` for a query family, `levels[]`
for stress) it holds:

| field | says |
|---|---|
| engine, version, dialect, data set, corpus | what ran |
| `rig` | where, and whether the machine agreed |
| `fairness` | thread cap, cache budget, clients and seconds, and whether the server agreed |
| `catalogue_digest`, `catalogue_families` | which statements |
| the plan's SHA-256 | which operations, when a plan was replayed |
| `integrity`, `failures`, `pass` | what was wrong |

## Compare engines

```sh
harness report neo4j.json engram.json postgres.json
```

The reporter exits 3 and builds no table when:

- a document has no rig, or its rig or fairness was contradicted;
- the documents differ in rig, scale, or fairness;
- they differ in the digest of the family they share, unless the pair is declared equivalent;
- for stress, they differ in `--writes`.

A query whose counts differ between engines is marked `COUNTS DIFFER` and gets no ratio.

For a query family, `seconds` is each query's time limit, and may differ between engines. A
row is refused only when a limit decided it: one engine stopped at its limit on a query that
another answered after longer than that. For stress, `seconds` is the window, and must match.

## The regression gate

```sh
harness report run1.json run2.json --reproduce \
    --baseline measurements/baselines/snb-bi-sf3-cypher.json \
    --max-regression 25 --min-regression-ms 5
```

| option | meaning |
|---|---|
| `--baseline BASE.json` | gate against this document; one candidate is then enough |
| `--max-regression PCT` | how much slower is allowed; 10% by default |
| `--min-regression-ms MS` | a query must also be slower by more than this; it does not apply to throughput |
| `--reproduce` | the documents named are repetitions of one build, and a key regresses only when all of them regress it. Never mix two builds |

| exit | meaning |
|---|---|
| 0 | no regression |
| 4 | at least one, each named with both figures |
| 3 | not comparable: another rig, fairness, statement text or bound parameters, or a row a time limit decided |
| 1 | a document does not parse, or an option is not a number |

Details worth knowing:

- A key the baseline has and the candidate did not run is a regression. So is one that was
  quotable and is not now.
- A key only the candidate has is never a regression, nor is one that was already not
  quotable in the baseline.
- With `--reproduce`, the figure shown is the best repetition's.
- When the family's digest has moved since the baseline, the gate compares the text of each
  statement the baseline timed. It runs if none changed, and says so.

Exit 3 is not a pass. A script that looks only for 4 would miss it.

## The checked-in baselines

`measurements/baselines/` holds Engram's recorded SNB BI and SNB Interactive passes at SF3,
their parameter files, and a README with the rig, the server's settings, the protocol and
the command to gate with. A candidate is comparable only if it reproduces all of them:

1. Start a new server for the family.
2. Run the full query list once, and discard it.
3. Run it twice more, recording both.
4. Gate both with `--reproduce` and a 5 ms floor, because each query is timed once a pass.

A test, `the_checked_in_baselines_still_gate`, checks that every baseline still parses,
compares with itself, and gates cleanly against itself.

## What you can rerun from a published tree

**Engram's own measurements: yes.** The tree has the harness, every dialect's statements, the
generators and converters, the loader, the parameter tool and the baselines. The baselines
gate only runs on the rig they name. On other hardware, compare your own runs with each other.

**The three-engine comparison from end to end: no.** The tree does not carry the container
definitions and server settings of Neo4j and PostgreSQL, the PostgreSQL schema and load
scripts, or the scripts that assemble the comparison page. The settings are stated on
[that page](../measurements/three-engines-sf3-sf10.md) and in each document's `fairness`.
`jsonl2neo4j` and the catalogue's `sql` texts are places to start, and LDBC publishes the
PostgreSQL schema and loaders the comparison used.

Tests whose names end in `_in_the_source_tree` compare the harness with a Python executor
that is not published. In a published tree they pass without checking anything.

## In the source

| What | Where |
|---|---|
| `Comparable`, `CompareRefusal`, `regressions_in_every` | [`crates/engram-bench/src/report.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/report.rs) |
| the baselines and their protocol | [`measurements/baselines/README.md`](https://github.com/dsamford/engram/blob/main/measurements/baselines/README.md) |
| the test that keeps them usable | [`crates/engram-bench/tests/the_checked_in_baselines_still_gate.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/the_checked_in_baselines_still_gate.rs) |
| what a published tree carries, `ALLOW` | [`xtask/src/public_tree.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/public_tree.rs) |
