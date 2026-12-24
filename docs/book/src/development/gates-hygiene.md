# The hygiene gate

`cargo xtask hygiene` holds rules about the source that no type or test can hold on
its own. It compiles small programs that must fail to build, and it scans the source.
Read this page when it reports a finding: look the finding's subject up in the tables
below.

Its result is one long line, because it reports how much each rule read. Any finding
fails the gate.

## Sealed types and fenced functions

Each of these eight rules is a claim about the compiler, so the gate compiles it in
both directions. A violation must fail to build for the rule's own reason, and a
legitimate use must build.

| rule | what a violation tries |
|---|---|
| `Structural` is sealed | a property value as a key component, which would be order-preserving encryption |
| `ColumnMode` is sealed | a third column-encryption mode outside `engram-crypto` |
| `SealedBytes` cannot be made from raw bytes | plaintext passed off as sealed |
| `KeyRng` is sealed, and the seeded generator is behind a feature | key material anyone with the seed can recompute |
| no secret has `Display` | a key share, bootstrap token, unlock key or `Secret` printed into a log line |
| `misroute_for_test` is behind a feature | a serving build that can point a graph at another namespace's rows |
| only the key ring makes a sealer | bytes sealed under a key the ring never issued |
| hooks that run a caller's step inside a change are behind a feature | a change landed where the engine's ordering forbids one |

```text
8 fixture pairs: 27 of 27 violations refused for the rule's reason (must be all),
8 of 8 legitimate builds OK (must be all)
```

The fixtures are built under the target directory (`CARGO_TARGET_DIR`, or `target`),
never in the source tree.

**If a pair fails** after you changed one of these types: either the seal is open, or
the error message changed and the gate does not recognise the reason. Restore the
seal, or update the fixture in the same change.

## Test hooks and measurement switches

| rule | holds |
|---|---|
| fenced features | a feature that adds a test hook, fault, seam, free sealer or seeded key generator may be enabled outside `[dev-dependencies]` only by `engram-sim`; `measurement-switches` by `engram-sim` and `engram-bench` |
| fenced items | what such a feature adds is named only by its own crate, those harnesses and tests; every `pub fn` whose name ends in `_for_test` is behind a feature, unless a reviewed list says it only reports what a test reads |
| serving builds | a workflow builds the server, the library or the C library in a cargo command of its own; beside a harness, cargo would build the harness's features into it. A build that names no package, or the whole workspace, builds the harnesses too: add `--exclude engram-bench --exclude engram-sim`. Only CI's MSRV build is excepted |
| measurement switches | `no-cancel-checkpoints`, `graph-pad-for-measurement`, `commit-word-levers` and `plaintext-refusal-lever` are named only as themselves, in the crates that declare or forward them; never as a default, in a serving crate, in the cargo configuration, a build script or a workflow. A workflow may not build with `--all-features` either |
| refusal to serve | the server's boot, its binary and the library's open each refuse a build with a switch that changes it by being on, before they open a store |

A build that asks for a switch on its command line is not refused, because that is
how a measurement asks. [Platforms and features](./building-platforms.md#cargo-features)
lists the features.

## Tenant data

| rule | holds |
|---|---|
| file writers | every call that creates, writes, renames or links a file in an engine crate is in `xtask/file-writers.txt` with its class; an unlisted writer and a listed one that is gone both fail |
| durable renames | a rename or link is followed, in its own function, by a sync of the directory, and the register says so |
| system key views | a view that reaches every realm, the security catalogue or one graph's administration is constructed only in the functions reviewed for it |
| change feed | the store's log feed hands out sealed values unopened; a consumer opens one through the statement's key view |
| one namespace registry | `NamespaceRegistry::new` appears once in the serving crates |
| write choke point | every function of `engram-graph` that writes to the store asks the authorization check, or is on a reviewed list |
| one materialisation site | a node or relationship value is built only in `materialise.rs`, where denied properties are stripped |
| client values | neither the server nor the library decodes a client's bytes as a graph value, so no client can send a node with an id of its choosing |
| audit isolation | `engram-audit` depends on no query crate, so it cannot name a query value |

The classes of a file writer:

| class | meaning |
|---|---|
| `store-values` | the store's own values: ciphertext exactly when the store seals |
| `sealed` | sealed by this code before it is written |
| `shape-only` | structure and no values; allowed only for a writer on the gate's reviewed list |
| `not-tenant-data` | nothing a tenant wrote |
| `unsealed-tenant-data` | plaintext tenant data; the entry names the refusal that guards it, which must be called before the write, and the step that seals it |

**Adding a file writer:** add a line in the form the file's header gives. If you
think `shape-only` applies, check again. A neighbour list or a posting list reveals
values, and is `store-values`.

## Secrets, logs and statement text

| rule | holds |
|---|---|
| secret exits | each call that takes a secret out of its type (`expose`, `into_exposed`, `expose_hex`, `expose_token`) is on a list with its count and reason |
| statements in logs | only `log_statement` formats a statement, with literals replaced by placeholders |
| client text in logs | a name or user agent a client chose reaches a line only through `ClientText::escaped` or `escape_for_log` |
| statement parsing | each call of a statement parser in the serving crates is on a list with where its text comes from, so nothing parses text built from a stored name |

## Resource accounting

| rule | holds |
|---|---|
| row-budget checks | every checkpoint that counts rows also charges the statement for the bytes they hold, through `held_check` |
| built-in functions | an evaluator reaches the function registry only through the call that charges for what a function builds |

## Tests

| rule | holds |
|---|---|
| tests over TLS | a test reaches a server through `engram-test-tls`; exceptions are listed by function in `xtask/plaintext-tests.txt`. See [Writing a test](./testing-writing.md#tests-reach-a-server-over-tls) |
| temporary paths | a path under the system's temporary directory holds the process id, so two runs never share one; `portbench` alone is exempt |
| serial tests | every test ignored for `cargo xtask serial-tests` is in `SERIAL`, and the reverse; the workflow runs that step |

## Text

| rule | holds | usual cause |
|---|---|---|
| line continuations | a one-line string literal has no run of eight or more spaces between two characters. A label of at most 24 bytes ending in `:` may be followed by one, and a literal that formats a value to a width is not checked | a `\` lost from the end of a line; to align a column after a word, write a width such as `{:<9}` |
| encoding | no text file holds UTF-8 that was read as Windows-1252 and written back | a script that opened the file in the system's code page |
| control bytes | no Rust, TOML or book source holds a control byte but tab and line feed | a literal NUL or carriage return; write `\0` or `\r` |
| foreign names | no file names a label, relationship type or property key on the list in `foreign-names.txt`, which holds digests | an example copied from another application's schema; use neutral names |

A distinctive foreign name fails wherever it stands as a word. A generic one, which is also a
plain word, fails only where it is used as a label or a relationship type.

`foreign-names.txt` is not published. In a tree without it the rule says so and
passes, but it fails where `scrub-rules.txt` is present and the list is not.

## In the source

| What | Where |
|---|---|
| every rule above but the last three, `gate`, `PAIRS`, `FENCES`, `SWITCHES`, `CLASSES` | [`xtask/src/hygiene.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/hygiene.rs) |
| tests over TLS | [`xtask/src/plaintext_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/plaintext_tests.rs) |
| foreign names | [`xtask/src/foreign_names.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/foreign_names.rs) |
| serial tests | [`xtask/src/serial_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/serial_tests.rs) |
| the file-writer register | [`xtask/file-writers.txt`](https://github.com/dsamford/engram/blob/main/xtask/file-writers.txt) |
| `ClientText`, `escape_for_log` | [`crates/engram-observe/src/client_text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/client_text.rs) |
