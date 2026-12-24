# The gates

A gate is a program in `xtask` that fails when a rule about the source, the
documentation or the build is broken. Gates hold what the compiler and the tests
cannot: that every subsystem declares its events, that the C header matches the
code, that this book names only statements the server takes.

```sh
cargo xtask all          # the eleven gates to run before you push
cargo xtask hygiene      # one gate, by name
```

Run gates through `cargo xtask`, which gives the builds inside a gate the tree's
own toolchain.

## Read a result

```text
[PASS] msrv         declared 1.89, 26 member manifest(s)
[FAIL] docs         69 page(s), 68 SUMMARY entr(ies), ...
       - using/schema.md links to `./index.md`, which does not exist
```

Each gate prints one line and then a line for each finding. The command exits 1
when any gate failed.

The line after `[PASS]` says how much the gate read. A gate that read nothing would
print "no findings" in the same words as one that read everything, so each fails
when it read implausibly little (`SCANNED NOTHING`). Most also test themselves on a
built-in fixture on every run. `SELF-TEST FAILED` means the gate cannot tell
good from bad: fix the gate before you trust its verdict.

## The gates `cargo xtask all` runs

It runs these eleven in this order:

| gate | protects | typical failure | fix |
|---|---|---|---|
| [`d3`](./gates-subsystems.md) | every subsystem's crash points, events, counters and gates are declared, and the declarations are true | `sometimes!` or `counted!` names something no `register` declares | declare it in the crate's `Subsystem` |
| [`c-deps`](./gates-build.md#c-deps) | no dependency needs more than one `cc` call to build | `UNRESOLVED` packages | vendor the lock file, as [described](./gates-build.md#c-deps) |
| [`msrv`](./gates-build.md#msrv) | every member inherits one minimum Rust version | a new crate declares its own | `rust-version.workspace = true` |
| [`determinism`](./gates-build.md#determinism) | one seed gives one run in two processes | `DIVERGED` | look for a `HashMap`, a clock read or a thread |
| [`hygiene`](./gates-hygiene.md) | sealed types, test hooks kept out of shipped builds, reviewed file writers, escaped logs, tests over TLS | an unlisted file writer; a raw socket in a test | classify the writer; connect through `engram-test-tls` |
| [`docs`](./gates-docs.md) | the book matches the CLI, the grammar, the configuration and the source's messages | a dead link; a capability with no row in `xtask/surfaces.txt` | fix the page, or add the row and its test |
| [`pinned-actions`](./gates-workflows.md#pinned-actions) | workflows run pinned code and leak no token | an action named by tag | pin the commit hash, with the version in a comment |
| [`fuzz-matrix`](./gates-workflows.md#fuzz-matrix) | every fuzz target is built on a push and searched daily | a target missing from the matrix | add its `[[bin]]` and matrix line |
| [`unsafe-fence`](./gates-unsafe.md#unsafe-fence) | `unsafe` stays in the C ABI and six platform files | `unsafe` elsewhere; an export that works outside its guard | move it, or make the export one guarded call |
| [`capi-abi`](./gates-unsafe.md#capi-abi) | the C header, the ABI snapshot and the error codes match the source | an export changed | raise the ABI version, then `cargo xtask capi-abi --bless` |
| [`canary-registry`](./gates-canaries.md#check-the-registry) | every canary still names one place in the source | a change moved a canary's text | update the entry's `old` text |

`determinism` and `hygiene` build code, so they take longest. The others read text,
though cargo builds `xtask` itself first.

## The commands outside `all`

| command | does | why it is apart |
|---|---|---|
| [`cargo xtask canaries`](./gates-canaries.md) | makes every canary's change in a copy of the tree and requires its test to fail | hours of rebuilding; runs daily in CI |
| [`cargo xtask serial-tests`](./gates-build.md#serial-tests) | runs the tests that load every CPU, one at a time | runs after the parallel test run in CI |
| [`cargo xtask public-tree <dir>`](./gates-publishing.md#public-tree) | assembles the tree that is published, from an allow-list | for a release |
| [`cargo xtask scrub [dir]`](./gates-publishing.md#scrub) | finds forbidden words in a tree | fails on the private source tree by design |

## How they fit together

```mermaid
flowchart LR
    P["Before a push: cargo xtask all"] --> CI["Every push: all, tests, clippy, MSRV, TCK"]
    CI --> D["Daily: canaries, fuzzing, isolation matrix"]
    CI --> R["Release: all again, then build, sign, publish"]
```

The diagram shows where each runs. [What CI runs](./gates-ci.md) lists the jobs.

## Why programs and not lints or script lines

A clippy rule can be switched off by an `#[allow]` in the file it is about. A line
in a CI script is in a file nothing compiles, and one that has stopped running looks
the same as one that passes. A gate is a workspace member, built and type-checked
with everything else. Clippy's rules stay as a first line.

## The detail pages

| page | answers |
|---|---|
| [Subsystem declarations](./gates-subsystems.md) | what `d3` reads, and how events, counters and crash points are matched |
| [Build gates](./gates-build.md) | `c-deps`, `msrv`, `determinism` and `serial-tests` |
| [The hygiene gate](./gates-hygiene.md) | each of its compile fixtures and source scans |
| [The docs gate](./gates-docs.md) | how a page is held to the source, and the surface register |
| [Workflow gates](./gates-workflows.md) | `pinned-actions` and `fuzz-matrix` |
| [Unsafe code and the C ABI](./gates-unsafe.md) | `unsafe-fence` and `capi-abi` |
| [Canaries](./gates-canaries.md) | how a canary is written, run and judged |
| [Publishing the source tree](./gates-publishing.md) | `public-tree` and `scrub` |
| [What CI runs](./gates-ci.md) | every job of the three workflows |

To add a gate, see [Contributing](./contributing.md#adding-a-gate).

## In the source

| What | Where |
|---|---|
| the commands and what `all` runs, `main` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| the result line, `GateResult` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| the toolchain a gate's builds get, `toolchain_env` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| the `cargo xtask` alias | [`.cargo/config.toml`](https://github.com/dsamford/engram/blob/main/.cargo/config.toml) |
