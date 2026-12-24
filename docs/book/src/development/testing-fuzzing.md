# Fuzzing

Twenty-six coverage-guided targets search for input that makes a decoder panic,
hang or accept what it should refuse. They cover what a peer can send before it
logs on, and every decoder that reads bytes back from disk. Read this page to run
one, to handle a crash, or to add a target for a new decoder.

## Run a target

You need a nightly toolchain and `cargo-fuzz`:

```sh
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked --version 0.13.2

cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run cypher_parse -- -max_total_time=60
```

The targets that work on files write each input to the temporary directory, so on
a disk every open's fsyncs bound them: `wal_replay` ran 39 inputs a second there
and `key_table_decode` 631. On Linux run them with `TMPDIR=/dev/shm`, as CI does,
where they ran 506 and 8,679.

On Windows, with the MSVC toolchain, a target needs the AddressSanitizer runtime on
`PATH` (`clang_rt.asan_dynamic-x86_64.dll`, in Visual Studio's
`VC\Tools\MSVC\<version>\bin\Hostx64\x64`), or it exits with
`STATUS_DLL_NOT_FOUND`. A panic there writes no crash file. Find the input by
running the target on the corpus one file at a time, or run it on Linux.

## The targets

| area | targets |
|---|---|
| Bolt, before and during logon | `bolt_handshake`, `bolt_messages`, `bolt_logon`, `packstream_decode`, `bookmark_open` |
| the language and the configuration | `cypher_parse`, `config_parse` |
| single sign-on | `oidc_claims` |
| encryption and keys | `envelope_open`, `column_value_open`, `keystore_decode`, `key_table_decode`, `key_row_decode`, `key_codecs` |
| the log | `wal_replay`, `log_header_decode` |
| segments and records | `segment_decode`, `paged_decode`, `record_decode` |
| indexes and derived structures | `range_index_decode`, `derived_sidecar_decode`, `sealed_sidecar_open` |
| catalogue, blobs, audit and object storage | `catalogue_row_decode`, `blob_decode`, `audit_record_decode`, `beacon_decode` |

CI builds every target on every push, and runs each for ten minutes daily and on
demand. A search can always find something new, so it does not run on a push.

## When a target crashes

1. Get the input. CI uploads it from `fuzz/artifacts/<target>`; a local run writes
   it to the same directory.
2. Reproduce it: `cargo +nightly fuzz run <target> <input-file>`.
3. Add the input as a case in the owning crate's `hostile.rs`, and see it fail.
   That suite runs on every push.
4. Fix the decoder. The case and the fix land together.

## Seeds

Each target starts from the `.seed` files committed under
`fuzz/corpus/<target>`. A test in the crate that owns the decoder writes them from
real encodings, usually `tests/fuzz_seeds.rs`. The same test checks that the
committed bytes are what it writes, and runs each seed through the target's own
rules. So the rules run on every push without the fuzzer.

Whatever else the fuzzer adds to a corpus stays on your machine.

The key table's seeds together fill every field of its format. Their test fails when
the format changes, because a new field needs a seed of its own.

## Add a target

1. Write `fuzz/fuzz_targets/<name>.rs`. State what must hold for any input, and
   assert more than "no panic" where you can.
2. Add a `[[bin]]` with that name and path to `fuzz/Cargo.toml`.
3. Add the name to the `target:` matrix of the `fuzz` job in `ci.yml`.
4. Write the seeds from a test in the owning crate, and commit them.
5. Run `cargo xtask fuzz-matrix`. It fails when any of the first three
   [disagree](./gates-workflows.md#fuzz-matrix).

## Hostile input over a socket

The Bolt session's hostile cases also run against a started server over TLS, each
refused by name while another client is still served. They are in `engram-server`'s
`the_hostile_session_cases_hold_over_a_real_socket.rs` and
`hostile_cases_over_a_socket.rs`.

## In the source

| What | Where |
|---|---|
| the targets' manifest, and why it is a workspace of its own | [`fuzz/Cargo.toml`](https://github.com/dsamford/engram/blob/main/fuzz/Cargo.toml) |
| a target to copy | [`fuzz/fuzz_targets/cypher_parse.rs`](https://github.com/dsamford/engram/blob/main/fuzz/fuzz_targets/cypher_parse.rs) |
| the hostile cases | [`crates/engram-bolt/tests/hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/hostile.rs), [`crates/engram-cypher/tests/hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/hostile.rs), [`crates/engram-store/tests/hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/hostile.rs), [`crates/engram-blob/tests/hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/tests/hostile.rs) |
| a seed generator | [`crates/engram-key/tests/fuzz_seeds.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/fuzz_seeds.rs) |
| the gate over the three lists | [`xtask/src/fuzz_matrix.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/fuzz_matrix.rs) |
