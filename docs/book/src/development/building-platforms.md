# Platforms and features

Engram's server and library build on Linux, Windows and macOS from the same
source. This page says what differs on each, and which cargo features change a
build.

| platform | allocator | memory ceiling reads | key and secret files are checked by | tested in CI by |
|---|---|---|---|---|
| Linux (glibc) | the system's | the resident set | file mode and device | every push |
| Linux (musl) | mimalloc in the binaries | the resident set | file mode and device | no job of its own |
| Windows | the system's | the private commit | access control list and volume | a job for the platform's own code |
| macOS | the system's | the physical footprint | file mode and device | a job for the memory governor |

## musl

A static musl build links the binaries that serve or measure with `mimalloc`.
musl's own allocator is a single arena behind one lock, which would serialise
allocation-heavy statements running at once.

- The **server binary** installs mimalloc.
- So do the **benchmark binaries** that run the engine in their own process or
  time a server from many threads, and the measurement tests that run on a
  benchmark host.
- The **library crates set no global allocator** on any target. A program that
  embeds Engram in a static musl build gets musl's allocator unless it installs
  another.

Builds for other targets keep the system allocator.

## The memory ceiling

`--memory-max-mb` is enforced on Linux, Windows and macOS, each against the
figure that platform's own memory pressure acts on (see the table above). On a
platform where the server can read none of them, the boot reports the missing
ceiling as a weakened default, and the production profile refuses to boot. The
[statement growth report](../measurements/in-process-floor.md#the-settings-a-figure-depends-on)
reads the same figure, and reports nothing where the server reads none.

A data directory's lock is a file lock the kernel keeps, so one left by a
process that ended is taken over on every platform. It is refused only on a
filesystem that keeps no file locks. See
[The directory lock](../using/durability.md#the-directory-lock).

## Windows

The keystore and the server call Win32 through `windows-sys` to make the checks
Unix makes with a file's mode and device:

- An unlock file, a passphrase file or a key share that another account can read
  or change is refused. The file that is read is the one judged, so a symbolic
  link is judged by its target.
- Key files are created with an owner-only access control list. A keystore, key
  table, ledger or table lock whose list lets others in is given an owner-only
  list when it is next opened, and the keys directory beside a data directory
  when the server next boots.
- Unlock material on the data's own volume is refused however its path reaches
  it, a UNC path included.
- A path longer than `MAX_PATH` is passed in the verbatim form the standard
  library uses.
- A console handler holds a console close, logoff or shutdown until the audit
  trail has written its last beacon.
- The server can run as a Windows service, and sizes itself to the CPUs its
  affinity mask and job object allow.

The tests of these are compiled only on Windows, so a Linux run does not cover
them. One reaches the data's volume through `\\localhost\C$`, which needs the
Server service and an administrator's account.

## Other platforms

A build for a platform that is neither Unix nor Windows makes none of the file
checks. Its boot reports unlock material read from a file, and the bootstrap
token's file, as weakened defaults. The production profile refuses every file of
unlock material there: `unlock_file`, a `file:` passphrase and a `file:` share.

## Cargo features

Only two features change what a user of the crates gets:

| feature | crate | default | effect |
|---|---|---|---|
| `server` | `engram` | on | the Bolt listener over an embedded database; turn it off with `--no-default-features` |
| `tokio-runtime` | `engram-runtime` | off | the `Runtime` built on tokio |

The others exist for tests and measurements, and must never be in a build that
serves. [The hygiene gate](./gates-hygiene.md#test-hooks-and-measurement-switches)
holds each to the crates that may name it:

| features | crate | what they add |
|---|---|---|
| `deterministic-keys`, `sealers-for-test` | `engram-crypto` | a seeded key generator; sealers over any key |
| `misroute-for-test`, `race-hooks-for-test` | `engram-graph` | faults and hooks that run a test's step inside a change |
| `fault-hooks-for-test` | `engram-store` | storage faults |
| `stall-seam-for-test` | `engram-bolt` | a stall a canary can place |
| `measurement-switches` | `engram-bolt` | a switch that withholds bookmarks |
| `no-cancel-checkpoints` | `engram-cypher`, `engram-graph`, `engram-bench` | compiles the cancellation checkpoints out: no statement can be stopped |
| `graph-pad-for-measurement`, `commit-word-levers` | `engram-graph` | a larger `Graph`; a lever on the commit word |
| `plaintext-refusal-lever` | `engram-store`, `engram-bench` | a lever that serves a value in the clear from a sealed store's file |

A server or library database built with `no-cancel-checkpoints` or
`graph-pad-for-measurement` refuses to start unless it is told it serves a
measurement: `--measurement-build` on the command line, or the library's
`measurement_build` setting. It then reports that at startup and on its audit
trail as a weakened default, and the production profile refuses it.

`ENGRAM_BUILD_ID`, set in the environment of a build, gives the build an
identity that the server tells an authenticated client.

## In the source

| What | Where |
|---|---|
| the keystore's Win32 file checks | [`crates/engram-keystore/src/windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/windows.rs) |
| the console handler and the Windows service | [`crates/engram-server/src/console.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/console.rs), [`crates/engram-server/src/service.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/service.rs) |
| the memory and CPU readers | [`crates/engram-server/src/process_memory_windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_memory_windows.rs), [`crates/engram-server/src/process_memory_macos.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_memory_macos.rs), [`crates/engram-server/src/process_cpus_windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_cpus_windows.rs) |
| the switches a boot refuses, `measurement_build` | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) |
| the refusal, `measurement_build_admitted` | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) |
| the platform jobs | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml) |
