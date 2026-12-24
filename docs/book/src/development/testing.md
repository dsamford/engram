# Testing

Engram has about 9,000 test functions, in about 1,400 integration test files and
in unit tests beside the code. They run on stock `cargo test`. This page says
what kinds there are, how to run one, and which kind to write.

| for | read |
|---|---|
| how to write a test, and the rules it must keep, TLS among them | [Writing a test](./testing-writing.md) |
| the openCypher TCK, its ratchet, and the documentation's examples | [Conformance and documentation tests](./testing-conformance.md) |
| what proves one tenant cannot affect another's answers | [Tenant isolation tests](./testing-isolation.md) |
| the fuzz targets, their seeds, and what to do with a crash | [Fuzzing](./testing-fuzzing.md) |
| seeded runs of the engine under a simulated clock | [Deterministic simulation](./simulation.md) |

## Run a test

```sh
cargo test -p engram-server --test hot_key_updates                  # one file
cargo test -p engram-server --test hot_key_updates -- latch         # its tests whose names contain `latch`
cargo test -p engram-graph                                          # one crate
cargo test -p engram --no-default-features                          # the library without its Bolt listener
cargo test --workspace                                              # everything
```

An integration test file is a target of its own, so `--test` takes the file's
name without `.rs`. Add `-- --nocapture` to see what a passing test prints.

The whole workspace is slow at the default optimisation level.
[Building from source](./building.md#build-and-test-the-workspace) gives the
settings CI uses.

| test | why it does not run by default | run it with |
|---|---|---|
| timings, and the full isolation matrix | long, or its verdict depends on the machine | `cargo test ... -- --ignored --exact <name>` |
| tests that load every CPU | they slow every test beside them | `cargo xtask serial-tests` |
| tests against a live service | they skip, and say so, unless an address is configured | set the test's `ENGRAM_TEST_...` variables |
| the heavy arm of `review_fence_hammer` | runs by default, but needs more cores than a small CI runner has, so CI skips it | `cargo test -p engram-graph --test review_fence_hammer` |

Run `review_fence_hammer` on a machine with cores to spare before you trust a
change to the write fence or to how derived structures are published.

## The kinds of test

```mermaid
flowchart TD
    U["Unit tests, beside the code"] --> I["Integration tests: one property a file"]
    I --> S["Simulation sweep: many seeds"]
    I --> T["openCypher TCK"]
    I --> B["Server tests: over TLS, or the real binary"]
    B --> L["Live services"]
    S --> F["Fuzzing: scheduled search"]
    I --> C["Canaries: does each gate's test fail when it should?"]
```

The diagram runs from the narrowest and fastest to the widest and slowest.

| kind | where | runs |
|---|---|---|
| unit | `#[cfg(test)] mod tests` in the source file | every push |
| integration | `crates/<crate>/tests/<sentence>.rs`, one property or behaviour a file | every push |
| conformance | `crates/engram-tck` | every push |
| simulation | `crates/engram-sim` | every push, 48 seeds |
| server, end to end | `crates/engram-server/tests`, `crates/engram/tests` | every push |
| C ABI | `crates/engram-capi/tests`, in Rust, C and Python | every push |
| documentation examples | `crates/engram-graph/examples`, `crates/engram-capi/examples/c` | every push |
| fuzzing | `fuzz/fuzz_targets` | built on every push, searched daily |
| canaries | `xtask/canaries` | daily |

Most integration tests are in the crates that hold most of the behaviour:

| crate | test files | what they hold |
|---|---|---|
| `engram-graph` | about 740 | statements, plans, indexes, writes and isolation |
| `engram-server` | about 260 | configuration, TLS, administration, limits and stops, over a connection |
| `engram-store` | about 90 | the log, segments, paging and recovery |
| `engram-bolt`, `engram-cypher` | about 45 each | the protocol and session state machine; the parser and evaluator |
| `engram`, `engram-bench` | about 43 each | the library giving the same answers as the server; the benchmark's catalogues, golden files and rules |
| `engram-capi` | 34 | the C ABI |
| `engram-log`, `engram-authz` | 14 and 11 | the log's formats; accounts, grants and limits |
| each other crate | 7 or fewer | that crate |

To recount, run `ls crates/*/tests/*.rs | wc -l`.

## Which test should I write?

| the change | the test |
|---|---|
| a pure function: a codec, a rule, a parser production | a unit test beside it |
| what a statement answers | an integration test in `engram-graph` that builds a small graph and runs the statement |
| an operator or plan that must not change answers | one that runs the statement with the lever on and off and compares, and checks a counter to show each arm ran |
| a rewrite whose failure is a silently wrong answer | one that generates many graphs or statements from a fixed seed and compares with the general path |
| two writers, or a reader and a writer | a concurrency test on one shared `Graph`, with its negative beside it |
| crash safety | a simulation scenario, or `with_crash_at` in the owning crate, then recovery |
| a setting, flag, statement or refusal a client sees | a server test over TLS or of the real binary, with a row in `xtask/surfaces.txt` |
| a decoder of bytes a peer or a disk supplies | a case in the crate's `hostile.rs`, and a [fuzz target](./testing-fuzzing.md) with seeds |
| something one tenant must not see or affect | a two-tenant test: see [Tenant isolation tests](./testing-isolation.md) |
| an export of the C ABI | a test in `engram-capi`, from C |
| a claim the book makes at the edge of the language | an assertion in the `documented_gaps` example |
| a rule about the source itself | a [gate](./gates.md), with a canary |
| speed | no test: measure it with the [benchmark harness](./benchmarking.md) |

## What is not tested

- **No property-testing framework.** There is no `proptest` or `quickcheck`.
  Where a mechanism's failure would be a silent wrong answer, the test generates
  its own input from a fixed seed: `pipeline_reorder_review` compares 8,000
  generated `count(*)` patterns and 8,000 generated `OPTIONAL` statements with
  the interpreter, and `a_symmetry_broken_count_agrees_on_random_graphs` asks one
  count three ways over 180 generated graphs.
- **No multi-node tests.** Engram is one process.
- **No performance assertion in the suite.** Timing on a shared machine is
  unreliable. There is no `criterion` and no `benches/` directory.
- **No fuzz search on a push.** It runs daily.
- **The TCK runs with precision locking off.** See
  [the second arm](./testing-conformance.md#the-precision-locking-arm).

## In the source

| What | Where |
|---|---|
| the CI jobs that run the suite | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml) |
| the tests that load every CPU, `SERIAL` | [`xtask/src/serial_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/serial_tests.rs) |
| the shared TLS harness, `pki` and `connect` | [`crates/engram-test-tls/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-test-tls/src/lib.rs) |
| a paired concurrency test to copy | [`crates/engram-server/tests/hot_key_updates.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/hot_key_updates.rs) |
| a randomised comparison to copy | [`crates/engram-graph/tests/a_symmetry_broken_count_agrees_on_random_graphs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_symmetry_broken_count_agrees_on_random_graphs.rs) |

## Next

- [The gates](./gates.md): what runs beside the tests.
- [Contributing](./contributing.md): the path of a change.
