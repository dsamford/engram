# Conformance and documentation tests

Two sets of tests hold Engram to a text written elsewhere: the openCypher
Technology Compatibility Kit (TCK) to the language's specification, and the
documentation examples to this book.

## Run the TCK

```sh
cargo test --release -p engram-tck --test baseline -- --nocapture
```

It prints passes, failures and skips for each category, then the reasons.
**3,769 of 3,773 evaluated scenarios pass**, 99.9%.

The scenarios are vendored under `crates/engram-tck/features`, unchanged, with
their own licence. Each runs on a thread of its own, with a five-second limit,
against a fresh in-memory graph with a fixed wall clock and a budget of two million
rows.

## What counts as a pass

| outcome | meaning |
|---|---|
| **Pass** | the scenario was fully evaluated and the answer matched |
| **Fail** | it was fully evaluated and the answer did not match, or the engine panicked |
| **Skip** | the harness cannot evaluate it, or it ran past five seconds |

The pass rate is `Pass / (Pass + Fail)`. Skips are printed apart, so a scenario
that was not checked cannot raise the rate.

An error scenario passes on any error. A second test, `strict_errors`, compares
the status code Engram sends with the error type the TCK expects. It prints the
result and asserts nothing about it:

```sh
cargo test -p engram-tck --test strict_errors -- --nocapture
```

## The ratchet

`tck_baseline` asserts two constants, `MIN_PASS = 3768` and `MAX_FAIL = 4`. A
fifth failure fails CI. The pass floor is one below the current count, for the one
scenario that runs close to the time limit.

When a change makes more scenarios pass, raise `MIN_PASS` and lower `MAX_FAIL` in
the same change. Never move either the other way to make CI pass.

The four failures are:

- three scenarios that expect a bare pattern used as a value (in `RETURN`, in
  `WITH`, or on the right of a `SET`) to be refused as a syntax error, which
  Engram accepts;
- one time-zone expectation for Stockholm in 1818.

## The precision-locking arm

```sh
ENGRAM_TCK_PRECISION_LOCKING=1 \
  cargo test --release -p engram-tck --test baseline -- --nocapture
```

This runs the same scenarios and ratchet with precision locking on, which changes
which statements may commit. **Nothing runs it automatically.** Run it by hand
when you change conflict detection, because CI does not catch a regression that
appears only with it on.

## Documentation examples

Three programs in `crates/engram-graph/examples/` assert what the book says. A page
the engine has moved past then fails a build:

| example | asserts |
|---|---|
| `first_graph` | every result the tutorial prints |
| `documented_gaps` | behaviour at the edges of the language: `=~` evaluates, `UNION` inside `CALL {}` answers, a standalone `CALL` returns its procedure's columns, `YIELD ... RETURN` works, and an explicit null cannot be told from an absent property |
| `row_budget_and_folds` | 2,500 rows are refused under a 100-row budget, and `count(*)` still answers |

```sh
cargo test --workspace --examples
```

`cargo test --examples` compiles an example without running its `main`, so each has
a `#[test]` that calls its body. When you change behaviour one of them pins,
change the example and the pages its message names together.

The C ABI's four example programs are compiled against the real header, linked and
run by `the_c_examples_compile_and_run`.

The administrative statements this book shows are parsed by
`every_administrative_statement_the_book_shows_is_one_the_grammar_takes`, in
`engram-cypher`.

## In the source

| What | Where |
|---|---|
| the baseline and its ratchet, `tck_baseline` | [`crates/engram-tck/tests/baseline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/tests/baseline.rs) |
| the strict error measurement | [`crates/engram-tck/tests/strict_errors.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/tests/strict_errors.rs) |
| parsing and judging a scenario, `run_scenario`, `fresh_graph` | [`crates/engram-tck/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/src/lib.rs) |
| the examples | [`crates/engram-graph/examples/first_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/first_graph.rs), [`crates/engram-graph/examples/documented_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/documented_gaps.rs), [`crates/engram-graph/examples/row_budget_and_folds.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/row_budget_and_folds.rs) |
| the C examples' test | [`crates/engram-capi/tests/the_c_examples_compile_and_run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/the_c_examples_compile_and_run.rs) |

## Next

- [Cypher support](../using/cypher-support.md)
- [Known limits](../known-limits.md)
