# Hardening

This page lists the ways a client, or someone holding the files, could try to harm the
server or learn what it should not, and what stops each one. It ends with the code's own
trust: memory safety, dependencies, fuzzing and the release workflow. Who may do what is
under [Access](./security-access.md), and what one tenant may take is under
[Limits](./security-tenancy.md#limits).

## Hostile messages

A stack overflow ends the process rather than one session, so what could cause one is
refused before it runs.

| input | bound |
|---|---|
| a Bolt message | 64 MiB (`--max-message-mb`); 64 KiB and 4,096 decoded values before `LOGON` succeeds |
| PackStream nesting | 64 levels (`MAX_DEPTH`) |
| Cypher expression nesting | 64 levels |
| a whole statement | its estimated stack (expression height, nested subqueries, clauses, paths and hops together) may not pass 3 MiB, three quarters of the 4 MiB stack that engine and morsel workers run on |
| a value built at run time | 128 levels of nesting (`MAX_VALUE_DEPTH`) |
| rows one query materialises | the [row budget](./result-paging.md), set by the server and never unbounded by default |
| a graph algorithm | each statement's projection, working set, all-pairs work and result cache have a [ceiling](../reference/tuning.md). One raised above its default is a weakened default |
| bytes queued for one connection | bounded: the reader waits rather than growing a queue |

**A panic in one session is contained.** Its client is answered a database error that no driver
retries and that names nothing of the panic, that connection is closed, and the worker goes on
serving every other session.

**A silent or slow peer** cannot hold threads for ever: an idle connection closes after 300 seconds
(`--read-timeout-secs`), writes have a timeout, and one that has not logged on closes after 10
seconds. A connection refused for want of a place is refused by name, so a client can tell a full
server from a broken one. Refusals are answered by one thread, so they hold none of the others. A
place is freed however its connection ends, so refused handshakes cannot lock an address out.

**The metrics listener** is plaintext HTTP that asks nobody who they are. Off loopback it is refused
unless `allow_plaintext` is set, and then is a weakened default. It answers one request at a time,
and drops one it cannot finish within five seconds.

## What reaches the log

- **Statement text is not logged.** A statement is written as its shape: every literal a placeholder,
  parameter values never, every control character escaped. A client can neither plant a password in
  the log nor forge a line. The text is written only under `trace_statement_text = true`, a weakened
  default.
- **Names a client chose** (a principal, a namespace, a column key, a constraint, an export's label)
  are escaped wherever the server logs them.
- **No key, share, token, password or unlock material** is written to the log. Shares and the bootstrap
  token go to files, and only paths are printed.
- **A refused configuration file** is named by line, column, key and table, never with a value from the
  file: a misspelt key can hold a secret.
- **Tracing is a privilege.** The `/* engram:trace */` marker is honoured only for a principal holding
  `TRACE` or the `server_admin` role, and a deny of `TRACE` beats both. For anyone else it is ignored
  without comment. With authentication off, only `marker = true` under `[trace]` honours it.
  The server ignores `ENGRAM_TRACE_MARKER`, and the other `ENGRAM_TRACE_*` variables are ignored under a
  configuration file. A traced statement is on the audit trail before its reply.

## Someone who can write the data files

With encryption at rest, someone who can write the files but holds no key cannot make the server accept
a value, a row, an index or a grant it did not write.
[Who can change what](./encryption-guarantees.md#who-can-change-what) explains how. In short:

| they try to | what happens |
|---|---|
| write a value in the clear | refused by name where it is read back |
| change or replace a segment file's block, index or footer | its keyed hash does not match, and it is refused |
| change or insert a write-ahead log record before a beacon | the boot is refused, naming it |
| add records after the last beacon | dropped. No sync covered them and nothing acknowledged them, and the boot says how many |
| plant a grant in the security catalogue | a row under any other key refuses the boot, naming it |
| replace an index or derived-structure file | refused, and rebuilt from the graph's rows |
| delete the encryption marker | a directory that holds data is refused at boot, not served in plaintext |
| test a guessed value against a unique constraint | markers are digests keyed by the graph's namespace key, so the files give no way to |
| replace `LOCK` with a symbolic link | refused by name: neither lock file is read or written through a link |

**They can still delete and roll back.** Nothing inside a data directory can prove it is the newest copy.
The [audit trail](./security-audit.md) is the evidence.

Without encryption at rest the checks on index files are unkeyed. They refuse a moved file, not a forged
one.

When a directory is first encrypted, the security catalogue's rows are moved under sealed keys in one
commit before anything is served, so a later `REVOKE`, `REVOKE ROLE`, `DROP ROLE` or `UNBIND ORG` finds the
row it takes back. Two rows for one fact refuse the boot, unless one was written before the switch and one
after, when the sealed row stands. A boot that finds rows of both kinds says to review `SHOW ROLES` and
`SHOW PRIVILEGES` and take back again what should not be there, since a missed deletion cannot be told from a
live fact.

## Files that hold keys

- The keystore, the key table and its ledger, a generated unlock file, each share and the bootstrap token are
  **created readable by their owner only**, and so are the directories the server makes for them: mode 0600
  (0700 for a directory) on Unix, and on Windows an access control list for the server's account, SYSTEM and
  Administrators.
- A keystore, key table, ledger or table lock that others can read is **closed to them** when it is next opened,
  and the server says so. So is the keys directory generated beside a data directory, though the files in it keep
  their own access. One that cannot be closed is refused by name.
- One **owned by another account is refused** whatever its mode says, since an owner can change it back: on Unix
  any account but the server's, root included, and on Windows any but the server's, SYSTEM and Administrators.
- **Unlock material** that anyone else can read or change is refused by name, asked of the file a symbolic link
  reaches. So is unlock material on the data's volume, or on the volume of a write-ahead log kept apart, unless
  `allow_colocated_unlock` accepts it. Volumes are compared by device on Unix and by serial number on Windows, so a
  UNC path or a mapped drive does not hide one.
- An empty passphrase is refused.
- **One process holds a key table at a time.** Restored tables are caught by a ledger, a witness and, under
  OpenBao, a record outside the host. See
  [Restoring the key table](./encryption-restore.md).

On Unix each rename of a key file is followed by a sync of its directory. On Windows, where that sync does nothing,
the keystore, the key table and its ledger are renamed written through, and the other key files rely on the
filesystem's journal. There, a file another process holds open without sharing deletion is not replaced, and the
change that wrote it is refused by name.

## The process and its data directory

- **The directory lock** is a file lock the kernel keeps, so a live server's is refused wherever it runs, and a dead
  one's is taken over. A pid is never the proof. See
  [The directory lock](./durability.md#the-directory-lock).
- **A write-ahead log that refuses a write**, the data's or the trail's, stops the process with exit status 3. No
  server stays up refusing every write while it answers reads. `/healthz` answers 503 until it has stopped. See
  [Durability](./durability.md#a-write-ahead-log-that-refuses-a-write).
- **A backup of an encrypted directory** is taken and restored only with its keys, carries a MAC over its manifest,
  and is refused when it was cut short or its MAC was removed. A failed restore leaves its target as it found it. See
  [Backup and restore](./backup-restore.md).

## Enforced below the query layer

Three rules hold whatever the authorization above them decides:

- **Some values can never be stored in plaintext.** They are addressed by a *protected* kind of key, and the storage
  layer refuses a plaintext write to that whole range of kinds, including ones this build has never heard of. There is
  no flag to disable it and no privileged caller.
- **A property value can never become part of a key.** A store sorts by key, so a plaintext value in one would leak its
  order. A sealed trait makes the mistake impossible to write, and `cargo xtask hygiene` compiles a violating program
  and requires it to fail for that reason.
- **A production build holds no test hooks.** The hooks the security tests land a fault or a race with are behind cargo
  features only tests and the simulation enable, and `cargo xtask hygiene` holds them there. A build with a measurement
  switch that removes the cancellation checkpoints refuses to start unless told `--measurement-build`.

## Memory safety

The workspace denies `unsafe`, and `cargo xtask unsafe-fence` fails on any outside three crates:

| crate | where | why |
|---|---|---|
| `engram-capi` | one directory, `src/ffi` | a C API dereferences the pointers it is given |
| `engram-keystore` | one file, on Windows only | reads and sets file access control lists, renames written through, asks which volume a path is on |
| `engram-server` | five files, each on its platform only | on Windows: the console handler, the service manager, memory limits, CPU limits. On macOS: memory limits |

On Linux, every crate the server is built from forbids `unsafe`. A memory-safety fault elsewhere would be in a dependency
or the compiler.

## Dependencies

- **229 third-party crates**, dev-dependencies included, are gated by `cargo deny check`: an allow-list of licences, a
  deny-list of crates, and advisory checks. All are permissively licensed. Count them yourself: they are the `name =`
  entries in `Cargo.lock` that are not workspace members.
- **`ring` is the only cryptographic backend**, for TLS, sealing, token signatures and certificate keys. Three pure-Rust
  crates do what it does not offer: `argon2` stretches passphrases and hashes passwords, `blahaj` splits an unlock key
  into shares, and `blake3` hashes the log's chain and segment files and, keyed, authenticates them. `aws-lc-rs` and
  `aws-lc-sys` are banned by name. They are FIPS-validated and `ring` is not: `deny.toml` records that cost.
- **Vetted crates do the rest**: `rustls` and `rustls-webpki` (TLS and certificate paths), `ureq` (HTTPS to OpenBao and
  identity providers), `jsonwebtoken` (tokens), `rcgen` and `x509-cert` (certificates), `toml` and `serde` (the
  configuration file).
- **Three are trusted with calls that need `unsafe`**: `signal-hook`, whose handler only sets a flag; `fs4`, which reads a
  volume's free space; and `windows-sys`, Microsoft's bindings to the Win32 calls, pure Rust with no
  build script (`libc` on macOS).
- **One `cc` invocation, at most**, for any native dependency: no cmake, no bindgen, no external shared library.
  `cargo xtask c-deps` enforces it.

Each is justified in the workspace manifest by what it is trusted with.

## Fuzzing

Twenty-six targets run on a schedule, and every one is built on every push.

- **Every parser an unauthenticated client reaches:** the Bolt handshake and messages; `HELLO`, `LOGON` and `LOGOFF`, which
  must authenticate only with the right credential and run nothing before `LOGON`; PackStream; and a token's claims.
- **What a client reaches after login, or an operator writes:** Cypher, bookmarks and change-feed positions, which must open
  only what the server sealed for that realm and namespace, and the configuration file.
- **Eighteen decoders of bytes read back from disk:** envelopes, encrypted column values, the keystore, the key table and its
  rows, key encoding, the write-ahead log as the store replays it, a record's routing header, segment files whole and paged,
  stored records, index and derived-structure files and their sealed wrapper, catalogue rows, audit records, root beacons and
  sealed blobs.

Where a hash anyone can compute guards a file, a target can recompute it first, so the decoder behind it is reached. A crash
becomes a test.

## The build and release workflow

Every action is pinned to a commit hash, every installed tool to one version and its own lock file, and every checkout drops the
job's token. `cargo xtask pinned-actions` enforces this, and refuses a job that signs what it does not attest. The release workflow
is written to publish an SBOM, sign every asset and attest its build, and has not run yet. See
[Verifying a release](./security.md#verifying-a-release).

## In the source

| What | Where |
|---|---|
| Message bounds, before and after login | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `MAX_MESSAGE_BYTES`, `PREAUTH_MAX_MESSAGE_BYTES`; [`packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs): `MAX_DEPTH` |
| A statement's stack | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs), [`parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs) |
| Statement shapes in the log | [`crates/engram-bolt/src/statement_log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statement_log.rs) |
| Checks on an encrypted directory at boot | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| The gates | [`xtask/src/unsafe_fence.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/unsafe_fence.rs), [`xtask/src/hygiene.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/hygiene.rs), [`deny.toml`](https://github.com/dsamford/engram/blob/main/deny.toml) |
| Fuzz targets | [`fuzz/fuzz_targets`](https://github.com/dsamford/engram/tree/main/fuzz/fuzz_targets) |
| Tests | [`the_deepest_statement_the_parser_accepts_is_answered_not_a_crash.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_deepest_statement_the_parser_accepts_is_answered_not_a_crash.rs), [`hostile_cases_over_a_socket.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/hostile_cases_over_a_socket.rs), [`no_secret_reaches_stderr.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/no_secret_reaches_stderr.rs) |
