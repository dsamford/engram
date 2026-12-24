# Building from source

This page takes a fresh checkout to a running server, a passing test run and a
built copy of this book. You need it the first time you work on Engram, and
again when a toolchain or a workflow tool changes.

| for | read |
|---|---|
| the crates in the workspace, every dependency and why it is there | [Workspace and dependencies](./building-dependencies.md) |
| musl, Windows and macOS builds, and the cargo features | [Platforms and features](./building-platforms.md) |

## Prerequisites

- **Rust 1.95.0**, through `rustup`. `rust-toolchain.toml` pins it, so the
  first `cargo` command installs it, with `rustfmt` and `clippy`.
- **A C compiler.** `ring` and `blake3` each compile a little C. Nothing needs
  cmake, bindgen or a system library.
- **Python 3**, for the whole test suite only. The C ABI's tests drive the
  built library from Python, and compile C programs with the same C compiler.
- About **2 GB** of disk for the server's release build. A build of the whole
  test suite needs many times that.

## Build and run the server

```sh
cargo build --release -p engram-server
./target/release/engram-server 127.0.0.1:7687 --data-dir ./data --config engram.toml
```

Clients authenticate by default. A server started without a configuration file
refuses every login and says so at boot, so write one first: see
[The configuration file](../reference/configuration.md). `--help` lists the
flags, and [Server CLI](../reference/cli.md) explains them.

## Build and test the workspace

```sh
cargo build --workspace --all-targets
cargo test -p engram-graph --test adjacency_cost_repair   # one test file
cargo test -p engram-graph                                # one crate
cargo test --workspace                                    # everything
```

Start with one crate. `cargo test --workspace` links about 1,400 integration
test binaries, and many of them move real data, so it is slow at the default
optimisation level. Raise the level and keep the assertions, as CI does:

```sh
CARGO_PROFILE_TEST_OPT_LEVEL=2 CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true \
CARGO_PROFILE_TEST_DEBUG=line-tables-only \
  cargo test --workspace
```

Every `always!`, `debug_assert!` and overflow check still runs, because debug
assertions stay on. `line-tables-only` keeps the linker's memory use down.

Before you propose a change, run the [gates](./gates.md) too:

```sh
cargo xtask all
```

## The pinned toolchain and the minimum version

Two numbers name a Rust version, and they mean different things:

| | value | meaning |
|---|---|---|
| `channel` in `rust-toolchain.toml` | **1.95.0** | the toolchain the code is developed and tested with |
| `rust-version` in `Cargo.toml` | **1.89** | the oldest toolchain the workspace must build on (the MSRV) |

Cargo does not stop a workspace crate from using a feature newer than its own
`rust-version`. Two checks do:

- [`cargo xtask msrv`](./gates-build.md#msrv) requires every member to inherit
  the one declared value.
- CI builds the workspace on exactly that toolchain, with warnings denied. A
  warning only the older compiler gives fails the job.

## Build the documentation

```sh
cargo install mdbook --version 0.5.4 --locked
cargo install mdbook-mermaid --version 0.17.1 --locked
mdbook build docs/book                                      # the book, in docs/book/book
cargo xtask docs                                            # the book's own gate

RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps  # the API reference
```

These are the versions and flags the `docs` workflow uses. What
`cargo xtask docs` checks is on [The docs gate](./gates-docs.md).

## Tools the workflows install with `cargo install`

The workflows install four tools from crates.io. Each is pinned to one version
and built from its own lock file (`--locked`), so every run uses the same
program:

| tool | version | installed by |
|---|---|---|
| `cargo-cyclonedx` | `0.5.9` | the release job, for the SBOM |
| `cargo-fuzz` | `0.13.2` | the fuzz build on every push, and the scheduled fuzz search |
| `mdbook` | `0.5.4` | the docs workflow, to build this book |
| `mdbook-mermaid` | `0.17.1` | the docs workflow, for the book's diagrams |

Dependabot moves the pinned hashes of the GitHub actions. It does not see a
`cargo install`, so move these versions by hand, in the workflow and in this
table together. `cargo xtask pinned-actions` fails when the two disagree.

The workflows fetch two more programs, also moved by hand:

| program | version | how it is pinned |
|---|---|---|
| OpenBao, for the live key-manager tests | `2.7.1` | downloaded from its release and checked against the SHA-256 digest written in the job |
| `neo4j-driver`, the official JavaScript driver, for the live-driver test | `6.2.0` | `npm ci --ignore-scripts` from `crates/engram-server/tests/live/package-lock.json`, which names every package and its digest |

Move the driver's version in `package.json` and the lock file together.

## Common problems

| symptom | cause and remedy |
|---|---|
| a `cc` not found error | there is no C compiler for `ring` and `blake3`; install one |
| a C ABI test fails with "no C compiler was found" or "no Python 3 was found" | install it, or say the machine has none with `ENGRAM_CAPI_SKIP_C=1` or `ENGRAM_CAPI_SKIP_PYTHON=1`; the skip is printed |
| a test fails or is skipped asking for `ENGRAM_TEST_OTHER_FILESYSTEM` | it needs a directory on another filesystem than the temporary directory, such as another drive; set the variable to one. With `CI` set, some of these tests fail where they would otherwise skip |
| the linker dies with a bus error | it ran out of memory linking with full debug info; set `CARGO_PROFILE_TEST_DEBUG=line-tables-only` |
| the MSRV job fails and local builds pass | 1.89 rejects something or warns where 1.95 does not; run `rustup toolchain install 1.89`, then `cargo +1.89 build --workspace` |
| a golden byte test fails on a fresh clone | the checkout has CRLF line ends; `.gitattributes` asks for LF, so check your git configuration |
| `cargo xtask c-deps` reports packages `UNRESOLVED` | their sources are not extracted on this machine; see [`c-deps`](./gates-build.md#c-deps) |
| `cargo fmt --all` fails on Windows with "The filename or extension is too long" | the workspace has too many targets for one command line; format one crate with `cargo fmt -p <crate>` |

## In the source

| What | Where |
|---|---|
| the members, versions, dependencies and lints | [`Cargo.toml`](https://github.com/dsamford/engram/blob/main/Cargo.toml) |
| the pinned toolchain | [`rust-toolchain.toml`](https://github.com/dsamford/engram/blob/main/rust-toolchain.toml) |
| the `cargo xtask` alias | [`.cargo/config.toml`](https://github.com/dsamford/engram/blob/main/.cargo/config.toml) |
| the workflows that build, test and publish | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml), [`.github/workflows/docs.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/docs.yml), [`.github/workflows/release.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/release.yml) |
| the check that holds the tools table to the workflows, `TOOLS_PAGE` | [`xtask/src/pinned_actions.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/pinned_actions.rs) |

## Next

- [Contributing](./contributing.md): the path of a change.
- [Testing](./testing.md): which tests to run and write.
