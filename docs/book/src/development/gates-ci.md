# What CI runs

Three GitHub workflows check, document and release Engram. This page lists their jobs, so
that you can find the one that failed and run the same thing locally.

| workflow | runs on |
|---|---|
| `ci.yml` | a push to `main`, a pull request, once a day, and on demand |
| `docs.yml` | a push to `main`, a pull request, and on demand |
| `release.yml` | a tag that starts with `v`, and on demand; see [Releasing](./releasing.md) |

## On every push and pull request

| job | runs |
|---|---|
| build and test | `cargo test --workspace` without `four_writers_txn_batches_maintenance`, then `cargo xtask serial-tests`, the examples, `cargo test -p engram --no-default-features`, the Bolt hostile suite in a build with an identity, and the live JavaScript driver test |
| the live OpenBao files | the live key-manager tests, against a throwaway `bao server -dev -dev-tls` |
| keystore and secret files on Windows | clippy and tests of the Windows code: key files, the console handler, the memory and CPU readers |
| memory governor on macOS | clippy and tests of the macOS memory reader, the memory ceiling and the production profile's boot |
| benchmark harness smoke | the harness builds, its catalogues parse, and one short stress level runs over TLS with the regression gate; [it is not a measurement](./benchmarking.md) |
| xtask gates | `cargo xtask all`, over a vendored lock file |
| publishable tree | `public-tree`, then `scrub`, then checks that the result holds the book, the workflows and the `cargo xtask` alias, and no unexpected dot-file or `measurements/` entry; skipped, with a notice, in a tree without `scrub-rules.txt` |
| clippy | `cargo clippy --workspace --all-targets` |
| builds on the declared MSRV | `cargo +1.89 build --workspace` |
| supply chain | `cargo deny check` |
| openCypher conformance | the [TCK](./testing-conformance.md) |
| every fuzz target builds | a check that `fuzz/`'s lock file is current, then `cargo +nightly fuzz build` |

`docs.yml` runs the docs gate, `mdbook build docs/book`, and `cargo doc` with warnings
denied, and keeps the site as an artifact. It publishes the site only in a repository
whose variable `PUBLISH_PAGES` is `true`. Leave it off in a private repository: Pages
published from one are public on every plan below Enterprise Cloud, and would come from
a tree that has not been through `public-tree`.

## Daily and on demand

| job | runs |
|---|---|
| fuzz every target | each of the twenty-six targets for ten minutes; a crash uploads its input |
| the isolation matrix in full | [every cell](./testing-isolation.md), at the graph layer and over Bolt |
| no tenant stalls another on two CPUs | the availability tests, pinned to two CPUs with `taskset` |
| every gate's canary makes its test fail | the [canary registry](./gates-canaries.md) in four shards, and the `G11` entries on Windows |

## How the jobs differ from a local run

- `RUSTFLAGS` is `-D warnings`, so a warning fails the build. Reproduce it with
  `RUSTFLAGS="-D warnings" cargo build --workspace --all-targets`.
- Builds use optimisation level 2 with debug assertions on, and line tables only.
- One test is skipped: the heavy arm of `review_fence_hammer`, which needs more cores
  than the runner has. [Run it yourself](./testing.md#run-a-test) when you change the
  write fence.
- A step whose test can skip itself, such as a live test, fails when the test prints
  `SKIP` or when no test ran.
- `cargo fmt --check` is not run, because the tree is not rustfmt-clean and a check that
  always fails is soon ignored.

`--examples` has a step of its own because `cargo test` compiles an example without
running its `main`; see
[Documentation examples](./testing-conformance.md#documentation-examples). The
`--no-default-features` step exists because a workspace build always includes the
library's listener.

## In the source

| What | Where |
|---|---|
| the checks | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml) |
| the book and the API reference | [`.github/workflows/docs.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/docs.yml) |
| the release | [`.github/workflows/release.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/release.yml) |
