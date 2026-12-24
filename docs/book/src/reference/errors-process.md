# Wire refusals and process exits

Some failures have no status code. Either the connection closes without an answer, or the server does not start
or stops. This page is for operators and for people writing a Bolt client.

| you see | read |
|---|---|
| a connection that drops with no `FAILURE` message | [Refusals on the wire](#wire-refusals) |
| a server that will not start, or that exited | [Exits](#exits) |
| one session dropped after an internal error | [A panic in a session](#a-panic-in-a-session) |

## Wire refusals

When a client breaks the protocol, the server cannot know what the next bytes mean, so it closes the
connection. It counts every such drop. It logs the first five, and every thousandth after that, as
`connection N refused at the wire and dropped`, with one of these errors:

| cause | `WireError` |
|---|---|
| the first four bytes are not Bolt's. An HTTP request to the Bolt port is named as one | `NotBolt` |
| no proposed protocol version is offered, or a manifest picks one that was not | `NoCommonVersion` |
| a message does not decode: cut short, an unknown marker, a malformed structure, invalid UTF-8, a map key that is not a string | `Pack` |
| a value cannot be put on the wire | `Pack` |
| a message, or a run of chunks with no end, larger than the limit: 64 MiB, or 64 KiB before `LOGON` succeeds | `TooLarge` |
| a manifest pick that does not decode, or that selects a capability. None is offered | `Handshake` |
| a message that is not a structure, or that is not valid in the session's state, such as `RUN` before `LOGON` | `Protocol` |
| a `RUN` with no query string, or whose parameters are not a map | `Protocol` |

Some malformed messages are answered instead:

| `PackError` | answer | the connection |
|---|---|---|
| `NotAParameter`: a node, relationship, path or unknown structure as a value | `Neo.ClientError.Statement.TypeError` | goes on, unless it was `HELLO` or `LOGON` |
| `OutOfBounds`: a date, time or duration out of range | `Neo.ClientError.Statement.ArgumentError` | the same |
| `TooManyValues`: more than 4,096 values before authentication | `Neo.ClientError.Request.Invalid` | closes |
| `TooDeep`: values nested deeper than 64 | `Neo.ClientError.Request.Invalid` | closes. Counted and logged as a wire refusal |

A message over the size limit is not answered, because its client may still be sending it.

## Exits

| condition | what happens | why |
|---|---|---|
| a data or paged directory cannot be opened | the start fails with exit 1 or 2 and the reason, or with a panic | starting empty would look like an empty database, and could overwrite a restore |
| the directory is locked by a running process | exit 1, naming the process. A lock left by a dead process is taken over | two writers on one log would destroy it |
| `--data-dir` with `--paged-dir` | exit 1 | a store has one layout on disk |
| `--data-dir` names a paged directory, one with `seg-*.seg` files | exit 1 | it would ignore every segment and serve part of the data |
| `--bulk-ingest` with `--data-dir` | exit 1 | bulk writes do not reach the log, so a replay would restore part of the data |
| the [audit trail](configuration-audit.md#audit) is damaged, cut short, rewritten or missing its beacons, or its beacon file cannot be written | exit 1 before serving, saying what was found | recording over damage would vouch for records it cannot. Use `engram-server audit verify` and `audit quarantine` |
| the log refuses a write, or an `fsync` fails | the server answers nothing more, stops in order, and exits with status 3 | going on would acknowledge writes that are not on disk. An embedded database is [poisoned](../embedding/overview.md#a-failed-disk-poisons-the-database) instead |
| `SIGTERM`, `SIGINT`, or Ctrl-Break on Windows | running statements are answered, the log and audit records are made durable, every thread is joined, the lock is released, and it exits 0 | an orderly stop |
| the same, but the audit beacon is not out within ten seconds, or a thread was not joined | exit 1, saying so. An unjoined thread keeps the lock | the next start must know |
| on Windows, a console close, logoff or shutdown | the process is held while each audit trail is made durable and publishes a beacon, then exits 0, or 1 if one is not out within four seconds, or 3 if a log refusal was already stopping it | Windows ends the process about five seconds later |

> **Two kinds of damage do not stop a start.** A damaged record inside `engram.wal` ends the log there, and the start
> removes it and every later record. A missing `seg-*.seg` file goes unnoticed. See
> [Durability](../using/durability.md#what-a-start-does-with-the-log).

The three refusals about command-line flags happen before the directory is locked or the port is bound, so they
leave nothing behind. See [Durability and recovery](../using/durability.md) and
[Restarting](../using/operations.md#restarting).

## A panic in a session

A panic while a statement runs is caught. The client is answered
`Neo.DatabaseError.General.UnknownError`, the session is dropped and its open transaction is rolled back. The
worker and every other connection go on. Whether a write the statement made took effect is not known, so check
before you run it again. The cause is on the server's standard error. A panic before the protocol version is
agreed has no answer the client could read, and the connection closes.

## In the source

| What | Where |
|---|---|
| wire errors, and which are answered | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `WireError` |
| decoding errors | [`crates/engram-bolt/src/packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs): `PackError` |
| start checks and exits | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
| the Windows console stop | [`crates/engram-server/src/console.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/console.rs): `CONSOLE_STOP_WITHIN` |
