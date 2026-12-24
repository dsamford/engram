# Deterministic simulation

The simulation runs Engram's storage, graph, crypto and protocol code under a
scheduler, clock and random source that all come from one number, the seed. The
same seed gives the same run, so a failure it finds can be repeated exactly. Read
this page when a sweep fails, or when you add an event, a counter or a crash
point.

```sh
cargo test -p engram-sim --test sweep                          # 48 seeds
ENGRAM_SWEEP_SEEDS=5000 cargo test --release -p engram-sim --test sweep
```

CI runs the default 48. The cost grows linearly with the number of seeds.

## How a seed becomes a run

The diagram shows one seed. Everything between the two ends happens inside one
trace.

```mermaid
flowchart TD
    S["seed n"] --> C["Config::derive(n)"]
    S --> R["SimRuntime: clock, scheduler, random stream"]
    C --> W["seeded writers on a store"]
    R --> W
    W --> X["scenarios: graph, keys, audit, Bolt session, ..."]
    X --> K["crash at a named point, then recover"]
    K --> I["invariant checks"]
    I --> P["report: seed, config, violations, trace"]
    P --> F["after all seeds: did every declared event fire?"]
```

1. **The configuration comes from the seed**, so a sweep explores
   configurations as well as schedules:

   | field of `Config` | values |
   |---|---|
   | writer tasks | 2 to 8 |
   | operations a writer attempts | 4 to 15 |
   | distinct keys | 1 to 6 |
   | seal cadence | 0 (never) to 7 |
   | compaction cadence | 0 (never) to 2 |
   | log crash scenario | 1 seed in 3 |
   | log tampering scenario | 1 seed in 3 |
   | a reader pinning a snapshot throughout | 1 seed in 2 |

2. **Writers race on a real store**, with contended compare-and-set, deletes,
   seals and compactions.
3. **Fixed scenarios follow**, most of them on every seed: contended edges, key
   ring and keystore failures, column encryption, the audit trail, object
   storage, authorization, rate limits, shared namespaces and an authenticating
   Bolt session.
4. **Invariants are checked**: the log's hash chain verifies, recovery rebuilds
   the state the log implies, compaction changes no answer, a tampered or gapped
   log is detected, and a commit cut short leaves nothing behind.
5. **The sweep checks coverage** once every seed has run.

`SimRuntime` is a real executor: a ready queue, a timer heap and a virtual clock
that moves only when every task is blocked. Randomness comes from the runtime
all tasks share, so the order in which they draw is part of the run.

One run at a time holds the process. A scenario raises the engine's memory ceiling,
whose flag every thread shares, so a run on another test thread waits for it.

## Reproduce a failure

A failing sweep prints each seed with its configuration and what it violated:

```text
SEED=17 config=Config { writers: 5, ops_per_writer: 9, ... }
  recovery answered differently for key 3
```

The sweep starts at seed 1 and counts up. No environment variable selects one
seed, so to work on seed 17 either:

- run the sweep up to it: `ENGRAM_SWEEP_SEEDS=17 cargo test -p engram-sim --test sweep`; or
- add a temporary test that runs it alone:

  ```rust
  #[test]
  fn seed_17() {
      let report = engram_sim::run_seed(17);
      assert!(report.violations.is_empty(), "{:?}", report.violations);
      assert!(report.trace.violations().is_empty(), "{:?}", report.trace.violations());
  }
  ```

`report.trace` holds the run's events in order and its counters. A change to the
workload changes what a seed does, so a seed number identifies a failure only
together with the revision it failed on.

## The coverage floor

The other way a sweep fails is `COVERAGE FLOOR`: an event some subsystem declares
never fired in any seed. A simulation that never reaches a state proves nothing
about it, so an event that never fires is a failure and is named in the message.

To fix one, add or extend a scenario in `run_seed` that reaches the state. For a
refusal that no path can reach because an outer check comes first, make the fault
on purpose through a hook behind a test-only feature. `engram-graph` has
`with_view_refresh_refused_for_test` and `engram-store` has
`with_keys_presented_short_for_test`, and `engram-sim` is the one crate outside them
allowed to turn those features on.

The floor covers twenty subsystems: the store, the replica, the commit log, the
executor, the key codec, the query operators, crypto, the key ring, the keystore,
authentication, rate limits, the audit trail, object storage, the blob layer, the
Cypher front end, the graph, column encryption, shared namespaces, authorization
below the statement, and the Bolt wire layer.

Five subsystems declare events the simulation cannot reach, because it does not
link their crates. A test in each crate stands in for the floor: it drives the
events under a trace and fails on one that never fired.

| subsystem | test |
|---|---|
| the OpenBao adapter | `every_openbao_event_is_declared_and_fires` |
| the single sign-on adapter | `every_oidc_event_is_declared_and_fires` |
| the server's administration | `every_administrative_event_is_declared_and_fires` |
| the server's own paths | `every_server_event_is_declared_and_fires` |
| the C ABI | `the_c_abi_registers_all_four_things`; one event, a caught panic, is left to a unit test in `src/ffi/` |

**A new crate with a `Subsystem`** must be on one of two lists in
`crates/engram-sim/tests/sweep.rs`: `SWEPT`, or `UNSWEPT` with the reason and the name of
its own test. The sweep's tests fail on a crate in neither. They read a stand-in test's
text and do not run it.

A trace belongs to one thread. For the events of a thread your code starts to count, take
`engram_observe::carry()` before you start it, run its work under that `Carry`, and let it
end before the trace does. The server's `Control` does this for its threads.

## Declare an event, a counter or a crash point

Each crate that has something to simulate implements `Subsystem`. Its `register`
declares four categories, and all four are required:

```rust
impl Subsystem for Lease {
    const NAME: &'static str = "lease";

    fn register() -> Registration {
        Registration::new()
            .crash_point("lease.between_write_and_publish")
            .sometimes("lease.refused a second holder")
            .counter("lease.renewals")
            .gate(Gate::new(
                "one holder at a time",
                Canary::new("d3-a-lease-is-given-twice"),
            ))
    }
}
```

The code then uses the same names:

```rust
crash_point("lease.between_write_and_publish");
sometimes!("lease.refused a second holder", already_held);
counted!("lease.renewals");
```

| macro or call | records | held to |
|---|---|---|
| `always!(name, cond)` | an invariant; a false condition fails the seed | nothing further |
| `sometimes!(name, cond)` | a state worth reaching; the condition may be left out | fires at least once in a sweep |
| `counted!(name)` or `counted!(name, by)` | a deterministic count | declared, and declared only if counted |
| `reachable!(name)` | a branch was taken | nothing further |
| `unreachable_hit!(name)` | a branch believed impossible; reaching it fails the seed | nothing further |
| `crash_point(name)` | a place the harness may stop the run | declared, and declared only if placed |

Follow these steps:

1. Add the name to `register`, as a string literal. A subsystem that holds
   nothing durable says `.no_crash_points("why")` in place of a crash point.
2. Use the name in the crate's shipped code, not only under `#[cfg(test)]`.
3. Add the canary to `xtask/canaries/`. See
   [Canaries](./gates-canaries.md#write-a-canary).
4. For an event, add the scenario to `run_seed` in `engram-sim`.
5. Run `cargo xtask d3` and the sweep.

[`cargo xtask d3`](./gates-subsystems.md) checks the names in both directions. An
event only a race on another thread can reach may be listed as owed in
`xtask/sometimes-owed.txt`. The sweep's own test pins that list by name, in `OWED`,
so it can only get shorter. When you pay a debt, remove the name from both.

## Crash points

`with_crash_at(point, f)` arms a point and runs `f`. The first time the code
reaches the point the run unwinds, as if the process had been killed there, and
the test then recovers and checks the result. An armed point that is never
reached returns `Ok`, which a scenario must treat as a failure.

The sweep arms thirteen points:

| crash point | between |
|---|---|
| `store.between_log_and_publish` | appending to the log and publishing the write; recovery must redo it |
| `store.between_a_commits_records` | two records of one commit; recovery must drop the whole commit |
| `graph.between_node_and_membership` | a node's record and its label membership rows |
| `adjacency.between_out_and_in` | the two directions of an edge |
| `objstore.between_seal_and_put` | sealing a segment and storing it |
| `keyring.between_wrap_and_persist` | wrapping a key and persisting it |
| `keyring.between_reserve_and_use` | reserving a key stream and using it |
| `columns.between_backfilled_rows` | two batches of an encrypted column's backfill |
| `audit.between_sealing_and_appending` | sealing an audit record and appending it |
| `authz.between_deciding_a_failure_and_publishing_it` | deciding a failed login and publishing its count |
| `limit.between_admitting_a_statement_and_counting_it` | admitting a statement and counting it as running |
| `federation.between_reading_a_source_and_returning_it` | reading another namespace's rows and returning them |
| `access.between_holding_a_statement_to_its_scope_and_running_it` | scoping a statement and running it |

The workspace declares about forty. The sweep does not arm the others; tests in
the owning crates arm those they need.

## Parallel code

The simulation runs one thread. `SerialExec` implements the
[`ScopedExec`](../architecture/concurrency.md) interface at width 1, so the
splitting, slot collection and ordered merge of a parallel operator all run,
inline and in a fixed order. Real interleavings are covered by the concurrency
tests of each crate.

## What it does not cover

- **No network, no server, no library, no C ABI.** `engram-sim` links none of
  those crates.
- **No real object storage.** A memory tier and a fault tier stand in.
- **Not a model checker.** It samples seeds; it does not enumerate
  interleavings.
- **Not the `determinism` gate.** `cargo xtask determinism` runs a small workload
  on `SimRuntime` alone, which never touches the store or the graph. A stable
  digest there says nothing about a change to either.

## In the source

| What | Where |
|---|---|
| `Config`, `run_seed`, `declared_events`, `sweep` | [`crates/engram-sim/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/src/lib.rs) |
| the sweep's test and `ENGRAM_SWEEP_SEEDS` | [`crates/engram-sim/tests/sweep.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/tests/sweep.rs) |
| `Subsystem`, `Registration`, `with_crash_at`, `coverage` and the macros | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs) |
| `SimRuntime` | [`crates/engram-runtime/src/sim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/src/sim.rs) |
| the executor, `Shard`, and the `Runtime` trait | [`crates/engram-runtime/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/src/lib.rs) |

## Next

- [The three decisions](../architecture/three-decisions.md): why the engine is
  built to be simulated.
- [Testing](./testing.md): the rest of the suite.
- [Counters and observability](../reference/observability.md)
