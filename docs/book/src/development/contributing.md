# Contributing

This page follows a change from the first edit to the main branch, then lists
the rules it is held to. It is written for a person or an agent working in the
source tree.

## The path of a change

The diagram shows the steps. Most changes go round the middle loop several
times.

```mermaid
flowchart TD
    A["Find the code: Architecture chapters"] --> B["Write the test that should fail"]
    B --> C["Make the change"]
    C --> D["Run the crate's tests"]
    D -->|fails| C
    D --> E["Break the mechanism: does the test fail?"]
    E -->|no| B
    E --> F["Update the book and registers"]
    F --> G["clippy, cargo xtask all, workspace tests"]
    G -->|fails| C
    G --> H["Open the pull request: CI runs"]
```

1. **Find the code.** [Crate map](../architecture/crate-map.md) says which
   crate owns what, and
   [Everything a change touches](../architecture/source-map.md#everything-a-change-touches)
   lists the files and checks of ten common changes. Each Architecture page ends with the files it describes.
2. **Write the test first**, in the crate that owns the behaviour.
   [Testing](./testing.md#which-test-should-i-write) helps you pick the kind.
3. **Make the change**, following the [coding rules](#coding-rules).
4. **Prove the test.** Disable the mechanism you added and check that the test
   fails. A test that passes either way checks nothing.
5. **Update what describes it**: the book page, the CLI reference, and any
   [register](#registers-a-change-may-need) a gate reads.
6. **Run the checks** in the next section.
7. **Open a pull request.** CI runs [these jobs](./gates-ci.md) on it.

## Before you push

```sh
cargo clippy --workspace --all-targets
cargo xtask all
cargo test --workspace
```

`cargo test --workspace` is long; [Building from source](./building.md#build-and-test-the-workspace)
gives the settings CI uses. While you work, test the crates you touched and
those that depend on them.

A checklist for the change:

- [ ] A test fails without the change and passes with it.
- [ ] A new mechanism has a lever, a counter where its frequency matters, and
      its events, counters and crash points are
      [declared](./simulation.md#declare-an-event-a-counter-or-a-crash-point).
- [ ] A new setting, statement, flag or subcommand is in the book and has a row
      in `xtask/surfaces.txt`.
- [ ] A comment at the site says why the code is as it is.
- [ ] No page or comment you made false is left behind.
- [ ] `cargo xtask all` passes.

## Coding rules

Each rule names what enforces it.

| rule | why | enforced by |
|---|---|---|
| Use `BTreeMap` and `BTreeSet`, not `HashMap` and `HashSet` | a hash map's iteration order differs in every process | `disallowed-types` in `clippy.toml` |
| Take time from the injected clock, never `Instant::now` or `SystemTime::now` | the simulation cannot see a direct clock read | `disallowed-methods` in `clippy.toml` |
| No `thread::spawn` or `thread::sleep` in an engine crate | a shard's work is scheduled by its runtime | `disallowed-methods` in `clippy.toml` |
| In `engram-server`, start a thread through its `Control` | a close joins every thread it handed out | `every_thread_is_started_through_the_control_or_is_named_here` |
| No `unsafe` outside the C ABI's `ffi` module and six platform files | memory safety is reviewed in few places | [`cargo xtask unsafe-fence`](./gates-unsafe.md) |
| Write a C ABI export by hand, as one call into the guard | a panic must not unwind into C, and the header is rendered from the text | [`unsafe-fence` and `capi-abi`](./gates-unsafe.md) |
| Document every public item | the API reference is published | the `missing_docs` lint |
| Library code reads no environment variable of its own accord | a setting comes from the caller | `the_library_reads_no_environment_unless_it_is_asked` |
| Library code does not end the process | the embedding program decides, with `OnFatal` | review |
| Write a log line through `engram_observe`'s log macros | a program's log sink must receive it | `a_database_with_a_log_sink_writes_nothing_to_its_processes_stderr` |
| Print a client's text only escaped, and a statement only by its shape | a control character could forge a log line, and a literal could leak data | [`cargo xtask hygiene`](./gates-hygiene.md) |
| Write a file only from a registered writer | an unreviewed file could hold one tenant's data in the clear | [`cargo xtask hygiene`](./gates-hygiene.md) |

A crate that measures or serves may waive a clippy rule with an `#[allow]` and a
reason. `engram-server` and `engram-bench` do, because sockets, threads and real
clocks are their work; both sit outside the simulation. The
[`determinism` gate](./gates-build.md#determinism) and the
[simulation sweep](./simulation.md) check what an `#[allow]` would hide.

Use `rustfmt`'s defaults and format what you touch. The tree as a whole is not
rustfmt-clean, so CI does not run `cargo fmt --check`. Keep a wider reformat in
a commit of its own. The commit that reformats the whole tree should also add the
check to CI.

## Conventions

**A comment says why, at the site.** Record the reason, the alternative that was
rejected, and what goes wrong without the code. "Take the lock before reading"
is not useful; "without the lock both contenders pass the guard, and the first
write is lost with no error" is. A comment the code has moved past is a bug.

**A test is named after what it proves or what breaks**, as a sentence:
`merge_lost_race_binds_the_winner`,
`without_serialisable_autocommit_concurrent_increments_are_lost`.

**Refuse rather than guess.** A bounded mechanism that reaches its bound gives
up cleanly and leaves a correct fallback: a columnar scan declines past its
budget, a recogniser declines a shape it does not know. The general path must
always be correct on its own.

**State what is missing.** A reader takes a list of features to be complete.
Put a limit in [Known limits](../known-limits.md).

**A rule needs a check.** If you add a rule, add what fails when it is broken,
then break it once to see that check fail.

## Adding a mechanism

An optimisation, a cache or a new operator usually needs all of these:

1. **A lever**: a `--no-*` flag or a setting that turns it off, so that it can
   be measured against its absence on a running server. The test
   `every_lever_is_reachable_from_the_server` holds a list of the levers the
   server does not set, and that list may only shrink.
2. **A row in the levers table** for a new `ServerConfig` field. The library and
   the C ABI set a setting by that name. The test
   `every_setting_is_a_lever_or_is_named_as_not_one` fails without it.
3. **Two tests** where the guarantee matters: one asserts it, and one shows the
   loss with the lever off.
4. **A counter**, if how often the mechanism runs is worth knowing.
5. **Declarations** for its crash points, `sometimes!` events, counters and
   gates in its crate's `Subsystem`. See
   [Deterministic simulation](./simulation.md#declare-an-event-a-counter-or-a-crash-point).
6. **A measurement**, predicted first and taken with both arms in one session.
   See [Benchmarking](./benchmarking.md).

## Adding a gate

Write it in `xtask`, which has no dependencies, so that a gate cannot fail to
build for an unrelated reason. A gate must:

- prove on every run that it still finds what it is for, on a fixture that
  breaks the rule;
- prove that it does not match everything, on a fixture that must pass;
- report what it scanned, and fail when that is implausibly little.

Then add it to `all` in `xtask/src/main.rs`, add a [canary](./gates-canaries.md)
to `xtask/canaries/`, and describe it on [The gates](./gates.md).

## Registers a change may need

| you add | update |
|---|---|
| an administrative statement, configuration key, subcommand or procedure | a row in `xtask/surfaces.txt`, naming the test that drives it |
| code that creates or renames a file | a row in `xtask/file-writers.txt`, with its class |
| a test that must speak plaintext or use the development profile | a row in `xtask/plaintext-tests.txt`, by function, with the reason |
| a `sometimes!` event, a counter or a crash point | the `register` of the crate's `Subsystem` |
| a test that loads every CPU | `SERIAL` in `xtask/src/serial_tests.rs`, and `#[ignore]` on the test |
| a fuzz target | a `[[bin]]` in `fuzz/Cargo.toml` and a line in the scheduled matrix |
| a C ABI export | `cargo xtask capi-abi --bless`, after raising the ABI version |
| a file that is neither Rust nor TOML | an allow rule in `xtask/src/public_tree.rs`, if it must be published |

## Changing a frozen format

The key encoding, the value tags and the commit log's hash rule are frozen, and
golden byte tests pin them. Changing one is a format migration with a decision
record of its own, not an edit: see
[Architecture decision records](./adr.md). Files that carry a format version,
such as the write-ahead log and segment files, change by a new version, which an
older build refuses by number.

## Writing documentation

The book is `docs/book`, and its sources are `docs/book/src`.

- Check every claim against the code, not against a design document.
- Run what you document against a live server.
- Where a page states behaviour at the edge of the language, pin it with an
  example that runs. See [Documentation examples](./testing-conformance.md#documentation-examples).
- Run `cargo xtask docs`. It finds orphan pages, dead links, unknown statements
  and quoted messages the source does not hold. See [The docs gate](./gates-docs.md).

## Reporting a security problem

Report it privately through the repository's Security tab, not in a public
issue. [Security posture](../using/security.md) gives the scope and response
times.

## In the source

| What | Where |
|---|---|
| the determinism lints | [`clippy.toml`](https://github.com/dsamford/engram/blob/main/clippy.toml) |
| the levers table, `LEVERS` and `NOT_LEVERS` | [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs) |
| thread ownership, `Control` | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs) |
| `Subsystem`, `Registration` and the event macros | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs) |
| the log macros, `log_line` and `LogSink` | [`crates/engram-observe/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/log.rs) |
| what `all` runs, `main` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |

## Next

- [Testing](./testing.md)
- [The gates](./gates.md)
