# The three decisions

Three early decisions shape most of the code. This page says what each one asks for, what checks it, and how far the
check reaches. Read it before you add a thread, a clock read or a new subsystem.

| | Decision | Standing | What checks it |
|---|---|---|---|
| **D1** | Time, randomness and scheduling are given to the engine's logic. The logic does not reach for them. | Preferred | `clippy.toml` denies the direct calls. `cargo xtask determinism` checks the simulated executor. The simulation sweep checks that one seed reproduces. |
| **D2** | The engine crates never start a thread. Parallelism enters through one trait. | Held | `clippy.toml` denies `std::thread::spawn`. A test reads the source for every spawn. Parallel operators are compared with their serial form. |
| **D3** | Every subsystem declares its crash points, `sometimes!` events, counters and gates. | Enforced | `cargo xtask d3`, and a simulation sweep that fails when a declared event never fires. |

**Correctness comes before determinism.** Transactions, durability, bounded resources and real timeouts take priority.
Where reproducible logic is cheap, the engine keeps it. Where it would cost correctness or a needed capability, the
engine gives it up. No engine-wide determinism gate exists, and none is planned.

[How Engram is different](../intro/how-its-different.md) is the short version of this page.

## Where the real world is allowed

Threads, clocks and I/O are allowed in three places:

| Where | What it may do | Why |
|---|---|---|
| The server, `engram-server` | Threads, sockets, the wall clock, the operator's paths | It is the adapter. It starts the database's threads and gives time to the engine. |
| Clients of outside services: `engram-bao`, `engram-oidc`, the embedding providers in `engram-server` | Network I/O, clocks, timeouts, retries, a thread where one is needed | They wait on another process. A virtual clock cannot time out a socket. |
| File I/O for durability | Read, write, `fsync`, rename, lock a directory | Durability is a contract with the file system. |

File I/O happens in several crates:

- `engram-log` writes and replays the write-ahead log.
- `engram-store` owns segment files, index sidecars and the directory lock.
- `engram-graph` writes and adopts the sidecars of derived structures.
- `engram-audit` keeps the audit chain in a log of its own.
- `engram-keystore` keeps the root keys and the key table in files.

None of this I/O is simulated. Its ordering is tested through the crash points that D3 declares: a test stops at a
named point and checks what recovery produces.

One engine report also reads the process's memory: the statement growth report, which writes a diagnostic line. The
server gives it the reader, the same one the memory governor uses. It samples after a statement that ran a millisecond
or more, or around every statement with `--statement-growth-report exact`.

## D1: ambient inputs are given

### What it asks for

The code that decides an answer reads no clock, draws no ambient randomness and starts nothing. In practice:

- an ordered map where a hash map would do;
- a vector index whose levels come from a stream seeded by the element's id;
- a parallel run that merges its parts in a fixed order.

One function is the exception: `randomUUID()` reads the operating system's random source on every call. `rand()` uses
a generator with a fixed seed.

Two mechanisms deliver this, for two situations:

| Situation | How time and randomness arrive |
|---|---|
| Simulation | The `Runtime` trait, implemented by an executor with a virtual clock (`SimRuntime`) |
| Serving | The lints forbid direct access, and the server gives the engine what it needs |

`engram-runtime` holds the trait. Only `engram-sim` depends on it. Five other crates use it in their tests alone. So
the trait is not part of the serving path. A second implementation, over Tokio, sits behind the feature `tokio-runtime`,
which is off. Nothing in the workspace turns it on.

```rust
pub trait Runtime: Clone {
    fn now(&self) -> SimInstant;
    fn rand_u64(&self) -> u64;
    fn sleep(&self, d: Duration) -> impl Future<Output = ()>;
    fn spawn(&self, fut: impl Future<Output = ()> + 'static);
    fn yield_now(&self) -> impl Future<Output = ()>;
}
```

Two details of the signatures matter:

- `rand_u64` takes `&self`. All tasks of a shard draw from one generator, so the order of draws is part of the run
  and is reproduced with it.
- `spawn` has no `Send` bound. A simulated task never leaves its thread. The store is `Send + Sync`, which is a
  separate property that D2 needs.

### Where the clock actually enters

`engram-server` calls `graph.set_wall_ms(now)` immediately before a session handles its bytes. That is how wall time
reaches the engine's logic: `timestamp()` and `datetime()` read it. Anything that needs order instead of time uses the
store's commit counter.

The engine also receives these clocks. None of them is an input to a statement's rows:

| Clock | Given by | Used for |
|---|---|---|
| The commit latch's clock (`LatchClock`) | Whoever opens the store | Bounds one part of commit validation to one millisecond under the log latch. Past it the commit is refused and the statement runs again. |
| Elapsed-time and wall-clock probes | `engram-server` | The growth report, statement timings, `PROFILE`, the expiry of results |
| Milliseconds passed to maintenance calls | `engram-server` | Pacing refreshes and sidecar writes |

Three functions in the engine crates read a clock directly, each with its reason at the site: `LatchClock::monotonic`,
which the opener calls; the algorithm phase report behind `ENGRAM_ALGO_TIMING=1`; and the pacing of the log line for
a statement refused for memory. The last two only write to the log.

A statement timeout needs no clock in the engine. The server's watchdog sets a flag, and the engine reads the flag at
its checkpoints.

### What checks it

**The lints.** `clippy.toml` denies `HashMap` and `HashSet`, whose iteration order varies, and `Instant::now`,
`SystemTime::now`, `std::thread::spawn` and `std::thread::sleep`. The workspace sets both lints to deny. This is a
first line, not proof. Code can opt out with `#[allow]`, and the lint does not see `std::thread::Builder` or
`std::thread::scope`.

`engram-server`, `engram-bao` and `engram-oidc` opt out as whole crates. So do most benchmark programs and several
hundred integration tests, which need real threads and a real clock. A search for the waiver therefore returns
hundreds of hits. Those three crates are the only ones on the path a client's bytes take.

**The determinism gate.**

```sh
cargo xtask determinism
# [PASS] determinism  seed 424242, two processes, digest <16 hex digits>
```

It runs one test of `engram-runtime` in two separate processes with the same seed and compares the digests. Two
processes are used because anything seeded once per process agrees with itself inside one.

The workload is eight tasks that sleep and draw random numbers. The gate therefore covers the executor's scheduling,
its timers and the seeded stream. **It does not touch the store, the graph, Cypher or Bolt.**

**The simulation sweep.** `cargo test -p engram-sim --test sweep` drives the real engine: the store, the log, crypto,
authorization, the audit chain, Cypher, the graph and the wire layer. It runs 48 seeds by default and ends each in
invariant checks. One of its tests runs one seed twice, in one process, and compares the digests.

So the executor's reproducibility is checked across processes, and the engine's within one process, for the sweep's
workload. That is enough for the purpose: a failing seed can be run again. See
[Deterministic simulation](../development/simulation.md).

## D2: the engine never starts a thread

### What it asks for

The engine crates start no thread. This does not mean the database is single-threaded. `--workers N` runs N engine
threads over one store, and one statement can split its work across many. The rule means that every thread is started
by the adapter, in a place where a stop can find it.

`Control::spawn_reported`, in `control.rs`, creates every thread that a stop joins. `spawn`, `spawn_sized` and
`must_spawn` all go through it. The exceptions are few, and a test names each with its reason:

| Exception | Who ends it |
|---|---|
| Helpers of a parallel step | The step's own scope joins them |
| The audit trail's thread and its syslog exporters | The audit handle |
| The memory governor and the signal watcher | The server process |
| The OpenBao token renewal | It runs for the life of the process |
| The C library's log pump | Removing the log callback |

### How parallelism enters

An operator that can split its work asks for an executor through `ScopedExec`:

```rust
pub trait ScopedExec: Send + Sync {
    fn width(&self) -> usize;
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync));
}
```

| Implementor | What runs |
|---|---|
| None installed: the default of a bare `Graph` | Operators take their serial paths |
| `SerialExec` | The parallel code, one part at a time on the calling thread. Tests use it, and so does a step too small to split. |
| `ThreadScopeExec` in the server | Real threads |

Because the engine asks for parallelism and does not own it, the splitting and merging code runs in a deterministic
test through the same path that threads use. [Parallelism inside a statement](./concurrency-parallelism.md) has the
rules and the limits.

### What checks it

A shared store with latches cannot be explored exhaustively, because the operating system chooses the interleaving.
Two kinds of test stand in for that:

- **Same result.** Each parallel operator's output is compared byte for byte with its serial output. A counter proves
  that the parallel path ran.
- **Invariants under contention.** Many real threads make random transfers between accounts. The total must be
  conserved and no account may go negative, which only a serializable execution guarantees.

There is no general checker of recorded histories.

The store and the graph must stay `Send + Sync`. A compile-time assertion in each fails the build if a new field
breaks that.

## D3: every subsystem declares what it can do

### What it asks for

A subsystem registers four kinds of thing before it runs:

| Kind | What it gives |
|---|---|
| Crash points | A named place where a test can stop the process |
| `sometimes!` events | States that a test run must reach at least once |
| Counters | Quantities a test can assert on |
| Gates and canaries | A claim, and a change to the code that must make the claim's test fail |

`register` panics if a kind is missing. A subsystem that does nothing durable may say so, with a reason, in place of
crash points (`no_crash_points`).

```sh
cargo xtask d3
```

The gate reads the source. Every `sometimes!` and `counted!` that a crate fires must be declared by a subsystem of
that crate, or be listed with a reason in `xtask/sometimes-owed.txt` or `xtask/counters-owed.txt`. The gate prints how
many files and implementations it checked.

### Why declare, and not only fire

An event that exists only by firing cannot be reported as missing. "Never fired" and "does not exist" look the same,
so an empty report reads as a clean run. With a declaration, the sweep can enforce a **coverage floor**: a declared
event that never fires in the sweep fails it. Crates the sweep does not link name a test of their own that does the
same job.

An event that never fires usually shows a gap in the test, not in the engine: a state no scenario reaches.

### Gates and canaries

A gate cannot be built without a canary: `Gate::new(name, first_canary)` is the only constructor. A canary names an
entry in `xtask/canaries/`. `cargo xtask canaries` makes that entry's change, runs the tests it names, requires them to
fail, and reverts it. So a test that has stopped testing is found.

`cargo xtask hygiene` applies the same idea to types. It compiles small programs that break a rule and requires each
build to fail for that rule's reason. It also compiles legitimate programs and requires them to build.
[The gates](../development/gates.md) describes each command.

## The pattern behind all three

1. **Make the wrong thing hard to write**: a trait, a sealed type, a denied lint.
2. **Make the check say what it covered.** A gate that read no files prints "no findings" in the same words as one
   that read them all, so gates report what they scanned and fail when it is implausibly little.
3. **Prove that the check still works**: a change that must make it fail.

## In the source

| What | Where |
|---|---|
| The denied types and calls | [`clippy.toml`](https://github.com/dsamford/engram/blob/main/clippy.toml) |
| The runtime trait and the simulated executor | [`crates/engram-runtime/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/src/lib.rs): `Runtime`, `Shard`, `SimInstant` |
| Declarations, traces, the macros | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs): `Subsystem`, `Registration`, `Gate`, `Canary` |
| The parallelism trait | [`crates/engram-graph/src/scoped_exec.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/scoped_exec.rs): `ScopedExec`, `SerialExec` |
| The server's executor | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ThreadScopeExec` |
| The one place a thread starts | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `Control::spawn_reported` |
| The commit latch's clock | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `LatchClock` |
| The gates | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs): `gate_d3`, `gate_determinism` |
| Test: every thread is accounted for | [`crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs) |
| Test: the sweep and its coverage floor | [`crates/engram-sim/tests/sweep.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/tests/sweep.rs) |
| Test: one seed, one digest | [`crates/engram-runtime/tests/determinism.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/tests/determinism.rs) |

## Next

- [Crate map and dependency rules](./crate-map.md)
- [Concurrency](./concurrency.md)
- [Testing](../development/testing.md)
