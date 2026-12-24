# Startup, refusals and exit statuses

The server exits rather than start in a state you did not ask for. This page says what a boot
does in order, what refuses it, and what each exit status means.

## Waiting for the server to be ready

Wait for this line:

```text
[engram-server] listening on bolt+s://0.0.0.0:7687
```

It is printed once the keys are open, the audit trail has started, the store is open and
replayed, TLS is read and the derived structures are warmed. A connection made earlier waits in
the listener's queue. A boot refused after the port is bound exits without printing it.

```mermaid
flowchart TD
  A["Read the command line"] --> B["Read --config, check the profile"]
  B --> C["Lock the data directory"]
  C --> D["Bind the port"]
  D --> E["Open the keys, decide encryption at rest"]
  E --> F["Open the store, replay the log"]
  F --> G["Print weakened defaults, open the audit trail"]
  G --> H["Warm derived structures"]
  H --> I["listening on"]
```

The directory is locked before the port is bound, so a second server started on the same
directory never takes the port from the first.

Before that line the server prints what it chose: workers, the row budget and the memory
ceiling with their sources, the configuration's path, profile and digest, and every
[weakened default](./configuration-profiles.md#weakened-defaults). Read these lines as well as
the exit status. An in-memory server warns:

```text
[engram-server] WARNING: in-memory only — a restart LOSES ALL DATA. Pass --data-dir DIR for durability.
```

## Exit statuses

| status | meaning |
|---|---|
| 0 | a clean stop, by a signal or a service stop |
| 1 | the store, its lock, its log, the port or the audit trail refused the start, or a stop did not finish |
| 2 | the command line or the configuration was refused |
| 3 | the write-ahead log refused a write while serving, and the server stopped |
| a panic | a store that cannot be opened. The server does not start empty over a directory you named, which would look like an empty database |

[Stopping the server cleanly](./configuration-audit-chain.md#stopping-the-server-cleanly) says
what each kind of stop does.

## What a start refuses

No refusal leaves the data directory's lock behind.

### The command line

| condition | status |
|---|---|
| an argument the server does not take, a value written `--flag=value`, a number that does not parse, a flag with nothing after it or given twice, an `ADDR` anywhere but first | 2, before anything is read. A misspelt flag is answered with the closest one. An argument that does not look like a flag is named by its place and not repeated, in case it is a secret pasted in the wrong place |
| `--data-dir` and `--paged-dir` together | 1 |
| `--bulk-ingest` with `--data-dir` | 1 |
| `--wal-dir` or `--accept-lost-log` without `--paged-dir` | 2 |
| `--backup-every`, `--backup-keep` or `--backup-reserve-mb` without `--backup-dir` | 2 |
| `--backup-dir` without `--paged-dir`, on a server that does not authenticate, not absolute, inside the paged directory or beside its log; `--backup-every` under 60; `--backup-keep 0` | 2, before the lock and the bind |
| a flag beside its `--no-` form (`--precision-locking`, `--parallel-group-fold`, `--planner-statistics`) | 2 |
| an unknown `--statement-growth-report` mode, or an `--embed-provider` spec that cannot be used | 2 |
| `--realm-worker-reserve 0`, or beside `--no-realm-worker-share` | 2, under any profile |
| a [measurement build](./cli.md#a-measurement-build) without `--measurement-build` | 2, naming each switch |
| `--service` where the service control manager did not start the process | 2 |

### The configuration

| condition | status |
|---|---|
| a file with an unknown key, a literal secret, or settings that contradict each other | 2. See [the rules](./configuration.md#rules-the-server-enforces-at-boot) |
| `profile = "production"` and a setting it refuses | 2. See [when each refusal is made](./configuration-profiles.md#when-each-refusal-is-made) |
| `unlock_shares` with no keystore yet | 2, before the lock, naming [`keystore init`](./cli-commands.md#keystore-init) |
| off loopback and not allowed: plaintext, authentication off, no audit trail | 2 |
| `--metrics-addr` off loopback without `allow_plaintext` | 2, before the lock |
| a data directory that is a filesystem root | 2, before the lock |
| a directory encrypted at rest served with `at_rest = false` | 2, after the bind |
| an `[export] dir` that is the data directory or inside it, or that others may read or change | 1 |
| an `[audit] dir` with no `[keys]` and no data directory, so no key to seal records under | 1 |
| an OpenBao that does not answer, or an `http://` one off loopback | 2 with `custodian = "bao"` and a data directory, else 1 |
| a `[keys] keystore` in a directory that does not exist, or unlock material on the data's filesystem | 2, after the bind |
| a customer-held key declared for another realm than the key table records | refused as the keys open, naming the key and both realms. Declare it for its realm again, and run `UNBIND REALM r KEYS` before declaring it for another |

### The data directory

| condition | status |
|---|---|
| another process holds the lock | 1, naming its pid. A lock left by a process that ended is taken over, and the start says from whom |
| `--data-dir` on a directory that holds `seg-*.seg` files, or whose log is kept apart | 1. Resident mode would ignore every segment and serve an empty or partial database. Use `--paged-dir` |
| `--paged-dir` whose log is kept apart, with no `--wal-dir`, another one, or one that holds another directory's log | 1, naming the directory it records |
| `--wal-dir DIR` with a log still beside the segments, or with an `engram.wal` in `DIR` that no `engram.wal-owner` claims | 1. Moving `engram.wal` alone, as the first message suggests, leads to the second refusal. Follow [The log on another disk](../architecture/paged-mode-files.md#the-log-on-another-disk) |
| `--paged-dir` whose log does not stand on its segments' checkpoint, or is missing | 1. See [When the log does not match](./cli-storage.md#when-the-log-does-not-match) |
| the store cannot be opened for another reason | a panic |

### The audit trail

A chain that is damaged, cut short or rewritten, beacons that are missing, rolled back or not
authentic, or a beacon file that cannot be written refuse the boot with status 1 before anything
is served. For a chain, the boot prints the commands to run. See
[Why a boot refuses a chain](./configuration-audit-chain.md#why-a-boot-refuses-a-chain).

## Numbers that are clamped

These flags take the nearest value they can use, so `0` does not switch them off:

| flag | least value |
|---|---|
| `--workers`, `--max-connections`, `--seal-after` | 1 |
| `--compact-after` | 2 |
| `--maintenance-tick-secs`, `--compact-every` | 1 second |

Where `0` does mean something, the [flag's own row](./cli.md) says so.

## Running as a Windows service

Install the server with `--service` among its arguments. Only the service control manager can
start it then.

```sh
sc.exe create engram binPath= "C:\engram\engram-server.exe 127.0.0.1:7687 --data-dir D:\engram\data --config D:\engram\engram.toml --service"
```

A service stop, a machine shutdown or the warning before one is a
[clean stop](./configuration-audit-chain.md#stopping-the-server-cleanly). The service reports the
stop's exit status as its own error code, and none for status 0. A start the server refuses is
reported the same way. A user logging off stops nothing.

## In the source

| What | Where |
|---|---|
| The checks, in order | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs): `main`, `refuse_unlocking` |
| The argument rules | [`crates/engram-server/src/command_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/command_line.rs): `arguments_taken` |
| The stop and its exit statuses | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs): `serve_until_stopped` |
| The directory lock | [`crates/engram-store/src/dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs): `DirLock` |
| The Windows service | [`crates/engram-server/src/service.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/service.rs) |
