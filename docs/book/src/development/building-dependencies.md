# Workspace and dependencies

This page lists the workspace's members and every third-party crate Engram
depends on directly, with the reason for each. Read it before you add a crate,
a dependency or a cargo feature of one.

## The workspace

The workspace has 27 members: the 26 crates under `crates/`, and `xtask`, which
holds the [gates](./gates.md). What each crate does and which may depend on
which is on [Crate map and dependency rules](../architecture/crate-map.md).

Four rules hold for every member:

- **One version.** Each member takes `version.workspace = true`, so a release
  changes one line.
- **One MSRV and one set of lints.** Each takes `rust-version.workspace = true`
  and `[lints] workspace = true`.
- **Internal dependencies carry a path and a version.** `cargo publish` refuses
  a dependency with no version. The versions in `[workspace.dependencies]`
  move together with the workspace's own.
- **Some crates are never published.** `engram`, `engram-capi`, `engram-bench`,
  `engram-tck`, `engram-test-tls` and `xtask` say `publish = false`. The first
  two will change when the library's package name is decided.

`engram-capi` builds `engram_c` twice: as a `cdylib`, which a C program links, and as an
`rlib`, which its own tests link.

`fuzz/` is a workspace of its own. libFuzzer is C++ built through `cc`, and its
licence is not on the allow-list, so keeping it apart leaves the main
workspace's lock file and gates as they are.

## Lints

The workspace denies these for every member:

| lint | level | why |
|---|---|---|
| `unsafe_code` | deny; most crate roots forbid it | see [`unsafe-fence`](./gates-unsafe.md) for the files that may use it |
| `missing_docs` | deny | every public item is documented |
| rustdoc `broken_intra_doc_links`, `private_intra_doc_links` | deny | a link in the API reference must resolve |
| clippy `disallowed_types`, `disallowed_methods` | deny | the [determinism rules](./contributing.md#coding-rules) in `clippy.toml` |
| clippy `collapsible_if` | allow | `let` chains are optional style here |

## The one-`cc` rule

A native dependency may need one `cc` invocation. It may not need cmake,
bindgen, an external shared library, or a process at build time.

The rule belongs to the whole workspace because cargo unifies features: one
member that enables a cmake-driven backend changes what every other member
links. `ring` and `blake3` satisfy it. `aws-lc-rs` does not, and `deny.toml`
bans it by name. The cost is recorded there: AWS-LC is FIPS-validated and `ring`
is not. `libmimalloc-sys`, a whole C library, is the one exception, linked only
into musl builds.

[`cargo xtask c-deps`](./gates-build.md#c-deps) enforces the rule, and
`cargo deny check` enforces the bans.

## Direct dependencies

`Cargo.lock` resolves **231 third-party packages**, development dependencies and
every target included. All are permissively licensed, with no copyleft. The
first figure `cargo xtask c-deps` prints is the current count.

In this table a crate name is given without its `engram-` prefix.

### Cryptography, keys and identity

| dependency | used by | for |
|---|---|---|
| `ring` | crypto, keystore, authz, audit, oidc, server | AES-256-GCM, HKDF, HMAC and signatures; the only cryptographic backend |
| `blake3` | crypto, store, log, graph, blob, objstore, bolt, server | the log's hash chain, block integrity (keyed in a store that seals at rest), content keys and statement digests |
| `argon2` | authz, keystore | password verifiers, and stretching a keystore passphrase |
| `blahaj` | keystore | *k*-of-*n* Shamir shares of the unlock key |
| `rand_core` | keystore | the random-number trait `blahaj` takes; no generator |
| `zeroize` | crypto, keystore, authz, oidc, bao, server | overwriting secrets when they are dropped |
| `jsonwebtoken` | oidc | verifying single sign-on tokens |

### Transport and protocols

| dependency | used by | for |
|---|---|---|
| `rustls` | server, oidc, bao, bench, test-tls | TLS and mutual TLS, with `ring` as the provider |
| `rustls-webpki` | server, oidc, bao | certificate path verification, at the version `rustls` uses; the server calls it to learn which configured authority a client certificate's chain ended at |
| `rustls-native-certs` | oidc | the platform's trust roots for an identity provider, where configured |
| `x509-cert` | server | reading a verified client certificate's subject and SPIFFE ID |
| `rcgen` | bao, test-tls | certificate signing requests for OpenBao's PKI, and the tests' certificate authority |
| `ureq`, `serde_json` | oidc, bao, server | HTTPS to OpenBao, identity providers and embedding providers, and their JSON |
| `base64` | oidc, bao | the base64 those protocols carry |

### Language, data and configuration

| dependency | used by | for |
|---|---|---|
| `regex`, `regex-syntax` | cypher | the `=~` operator, and the trigram index's analysis of a pattern |
| `tz-rs`, `tzdb` | cypher | IANA time zones for temporal values |
| `getrandom` | cypher | the random bits of `randomUUID()`; never key material |
| `toml` | server | the configuration file |
| `serde` | server, oidc | typed parsing of the configuration file and an identity provider's JSON |
| `parquet`, `arrow-array`, `arrow-schema`, `arrow-ipc` | server | dataset `export` and `import`, the Parquet form of `engram.export.file`, and the row count of an opened export; Snappy is the only codec, and the engine never links them |

`regex` is a finite automaton. It cannot backtrack, its cost is linear in the
input, and it has no build script, thread or clock. `regex-syntax` is taken
separately so that the trigram index analyses the same parsed pattern the
matcher runs. See [Regular expressions](../reference/regex.md).

### Runtime and platform

| dependency | used by | for |
|---|---|---|
| `arc-swap` | crypto, store, graph, server, capi | lock-free publication of shared structures |
| `tokio` | runtime, behind the `tokio-runtime` feature | the `Runtime` that is not simulated |
| `mimalloc` | server and bench, **musl only**; also the measurement tests of store, graph, bolt, crypto and keystore | musl's own allocator serialises concurrent allocation |
| `signal-hook` | server | noticing SIGTERM and SIGINT, and Ctrl-Break on Windows, so that a stop is orderly; it only sets a flag |
| `fs4` | server | the free space of a paged store's volume, read before a full compaction |
| `windows-sys` | keystore and server, **Windows only** | Microsoft's bindings to the Win32 calls on [Platforms and features](./building-platforms.md#windows) |
| `libc` | server, **macOS only** | the process's physical footprint and the machine's memory |

### Tests only

| dependency | used by | for |
|---|---|---|
| `cc` | capi | compiling the C test programs |
| `time` | bao, server | dates in test certificates |
| `num-bigint` | server | the RSA keys of the single sign-on stand-in |
| `socket2` | server, test-tls | a test client's source address |

## Adding a dependency

The bar is high. Before you propose one:

1. Check that nothing already in `Cargo.lock` does the job.
2. Turn default features off and name the ones you need.
3. Put it in `[workspace.dependencies]` when more than one crate may take it,
   with a comment that says what it is trusted with.
4. Keep network clients out of the engine crates. HTTP belongs in an adapter
   crate such as `engram-bao` or `engram-oidc`, outside the
   [simulation](./simulation.md).
5. Run both checks:

   ```sh
   cargo xtask c-deps
   cargo deny check
   ```

`cargo deny check` allows these licences: MIT, MIT-0, Apache-2.0 (also with the
LLVM exception), ISC, BSD-2-Clause, BSD-3-Clause, Unicode-3.0, CC0-1.0 and
Zlib. It refuses a yanked version, a known advisory, a wildcard version, and any
source but crates.io.
One advisory is let through, with its reason in `deny.toml`: `chrono` is no longer maintained, and `arrow` and
`parquet` still use it.

## In the source

| What | Where |
|---|---|
| members, shared dependencies and the reason for each | [`Cargo.toml`](https://github.com/dsamford/engram/blob/main/Cargo.toml) |
| licences, advisories, bans and sources | [`deny.toml`](https://github.com/dsamford/engram/blob/main/deny.toml) |
| the purity gate, `gate_c_deps` and `classify` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| the fuzzing workspace | [`fuzz/Cargo.toml`](https://github.com/dsamford/engram/blob/main/fuzz/Cargo.toml) |
