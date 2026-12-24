# Publishing the source tree

The public repository is assembled from the development tree by `public-tree` and checked
by `scrub`. Only a maintainer with the development tree runs them. Read this page when you
add a file that must ship, or when you wonder why a published tree lacks one.

```sh
git worktree add --detach /tmp/clean HEAD
cd /tmp/clean
cargo xtask public-tree /tmp/public     # copies, then scrubs the copy
```

## `public-tree`

It copies an **allow-list** into a new directory. A file nobody listed stays behind.

| ships | from |
|---|---|
| workspace files | `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, `.gitignore`, `.gitattributes`, `.cargo/config.toml` |
| legal and top-level documents | `LICENSE`, `NOTICE`, `README.md`, and, where present, `TRADEMARKS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |
| Rust sources and manifests (`.rs`, `.toml`) | `crates/`, `xtask/`, `fuzz/` |
| registers | `xtask/file-writers.txt`, `xtask/surfaces.txt`, `xtask/plaintext-tests.txt` |
| fuzzing | the lock file, `fuzz/.gitignore` and the `.seed` files |
| the TCK | the feature files and their licence |
| benchmarks | the statement catalogue, the golden files, `measurements/baselines/` |
| the C ABI | the header, the ABI snapshots, the C and Python tests and the C examples |
| the book | the sources and theme of `docs/book` (`.md`, `.toml`, `.css`, `.js`, `.svg`, `.hbs`), not the rendered book |
| CI | the `.yml` files of `.github/` |

Everything else stays behind, the rest of `measurements/` included.

**Some files that the tree's own checks read are not on the list.** Without them, these fail in a published tree:

| not published | what fails without it |
|---|---|
| `crates/engram-bench/profiles/restartscale-sample.json` | the test `the_restart_scale_profile_loads_and_writes` |
| `crates/engram-server/tests/live/` | the live JavaScript driver's step in CI |

The gate fails when:

- a tracked file has uncommitted changes, since it copies a directory and not a commit. An *untracked* file does not count,
  and is copied if a rule matches it. Use a fresh worktree, as above;
- the destination is not empty;
- a rule matches no file, except the optional ones;
- `LICENSE`, `NOTICE` or `README.md` is missing from the result;
- the result does not scrub clean, or holds a
  [foreign name](./gates-hygiene.md#text).

A directory that is not a git checkout is accepted, so that an exported archive can be
assembled.

**To ship a file that is neither `.rs` nor `.toml`**, add an allow rule. A crate that
needs such a file to build or to pass its tests fails in the published tree without one. A new
top-level dot-file, or anything new under `measurements/`, must also be allowed in the
"publishable tree" job of `ci.yml`, which refuses entries it does not expect.

## `scrub`

`cargo xtask scrub [dir]` looks for words that must not be published, in the given
directory or the tree itself.

- It reads every file as bytes. A file that is not text is read too, and one that cannot
  be read is a finding.
- The words are in `scrub-rules.txt`, which is not published, because the list would
  itself disclose them. A missing, empty or unreadable list is a finding.
- Each rule has two fixed examples: one it must match, and one like it that it must not.

It is not part of `cargo xtask all`. The development tree fails it by design, and a gate
that always fails is soon ignored.

## In the source

| What | Where |
|---|---|
| the allow-list, `ALLOW`, and `dirty_files` | [`xtask/src/public_tree.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/public_tree.rs) |
| the scrubber | [`xtask/src/scrub.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/scrub.rs) |
| the foreign-name rule | [`xtask/src/foreign_names.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/foreign_names.rs) |

## Next

- [Releasing](./releasing.md): how a binary is built and published.
