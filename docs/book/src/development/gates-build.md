# Build gates

These gates hold what the workspace is built from and how a build behaves:
`c-deps`, `msrv` and `determinism`, which `cargo xtask all` runs, and
`serial-tests`, which CI runs after the parallel test run.

## `c-deps`

It enforces [the one-`cc` rule](./building-dependencies.md#the-one-cc-rule) over
every third-party package in `Cargo.lock`.

It looks at what a package does, not at its name. A package is native when its
manifest has a `links` key, or when its build script uses `cc`, `cmake`, `bindgen`
or `pkg-config`. A build script that only sets `cfg` flags is accepted and counted.
Six packages are allowed, each with its reason in the source:

| package | reason |
|---|---|
| `ring`, `blake3` | one `cc` each |
| `libmimalloc-sys` | a whole C library; the recorded exception, linked only into musl builds |
| `signal-hook` | its build script compiles nothing with the features taken |
| `iana-time-zone-haiku`, `wasm-bindgen-shared` | compiled for no target Engram builds |

**`UNRESOLVED` packages.** The gate reads extracted package sources, which cargo
puts in its registry cache as it builds. A machine that has not built a package, or
never does because it is for another platform, has nothing to read. The gate then
fails instead of passing what it could not inspect. Give it the whole lock file:

```sh
cargo vendor --versioned-dirs --quiet ../engram-vendor
ENGRAM_CDEPS_SRC_DIRS=../engram-vendor cargo xtask c-deps
```

CI does the same. Keep the directory outside the tree.

**A new native package** is a finding. Prefer a pure-Rust alternative, or turn off
the feature that brings it in. Adding to the allow-list is a decision for review.

## `msrv`

Every member's manifest must say `rust-version.workspace = true`. The gate fails on
a member that declares none or one of its own.

`fuzz/` is a workspace of its own and is not checked. The gate checks the declaration only. CI's MSRV job builds the workspace on that version,
which is what makes the number true.

## `determinism`

It runs one seeded workload in two processes and compares the digests of their
traces:

```text
[PASS] determinism  seed 424242, two processes, digest 5483cf2ea8e8fc46
```

Two processes are needed because some sources of difference, such as the seed of a
hash map, are fixed for the life of one.

`DIVERGED` means the executor or the trace depends on something other than the seed:
hash iteration order, a direct clock read, the order of a floating-point sum, or a
dependency's thread.

The workload uses only `SimRuntime`, and the digests are compared with each other,
not with a fixed value. The gate says nothing about the store or the graph; the
[simulation sweep](./simulation.md) runs those.

## `serial-tests`

A test that keeps every CPU busy slows the tests beside it and can make one with a
deadline fail. Such a test is `#[ignore]`d with a reason that names this command,
and listed in `SERIAL`. The command runs each alone:

```sh
cargo test -p <package> --test <target> -- --ignored --exact <test> --test-threads=1 --nocapture
```

It requires `test result: ok. 1 passed`, because the test runner also exits 0 when
no test has that name. The hygiene gate checks that every such `#[ignore]` is
listed, that every listed test is still there, and that the workflow runs the
command.

## In the source

| What | Where |
|---|---|
| `gate_c_deps`, `classify`, `gate_msrv`, `gate_determinism` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| the determinism workload | [`crates/engram-runtime/tests/determinism.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/tests/determinism.rs) |
| `SERIAL` | [`xtask/src/serial_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/serial_tests.rs) |
