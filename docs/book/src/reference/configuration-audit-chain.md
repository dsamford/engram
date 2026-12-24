# Verifying the audit chain

Every record on the audit trail carries the hash of the one before it, so a
changed record is caught by the next. A chain cut short is still a valid chain, so
its length is attested separately, by beacons. This page says what the beacons
prove, why a boot refuses a chain, and what to do about it.

Check a chain at any time. This changes no byte of it, and runs beside a server:

```sh
engram-server audit verify /var/lib/engram/data.audit --config /etc/engram/engram.toml
```

It exits 0 when the chain stands.

## What a beacon is

A beacon is one line in the beacon file that says how long the chain was and which
record it ended at. It carries a MAC under the audit key, so a beacon that does not
authenticate is never trusted. Beacons are published:

- when the chain is created;
- once `beacon_every` records are durable;
- within `beacon_interval_secs` of the chain advancing;
- when the server stops.

If the beacon file cannot be written, the trail stops taking records until it can.
Under `fail_closed` that refuses new statements, so a trail never records past what
its beacons attest for long.

| attack or accident | caught? |
|---|---|
| a record changed | yes, by the chain |
| the chain cut back past the last beacon | yes, by the beacon |
| a forged beacon for a cut chain | yes, by its MAC, when you verify with the audit key |
| an older beacon put back at the end of the file | yes: beacons are published in order |
| records cut from the end after a kill, a crash or a power loss, before any beacon attested them | **no**: at most the last `beacon_interval_secs`, or the last `beacon_every` records |
| the beacon file cut back to an earlier beacon, and the chain cut to match | **no**: every line left is authentic |

The last row is why the beacon file belongs where the chain's writer cannot truncate
it: on storage that only lets it be appended to, or on another host that allows
nothing else. Another filesystem alone is not enough.

## Stopping the server cleanly

A clean stop publishes a last beacon. See
[Restarting](../using/operations.md#restarting) for the procedure.

| stop | what happens |
|---|---|
| **SIGTERM or SIGINT** (a Kubernetes pod stop, `systemctl stop`, Ctrl-C, and Ctrl-Break on Windows) | statements already given are answered, and those still running after five seconds are cancelled. The write-ahead log is made durable, the trail writes its queued records and publishes a beacon, every thread joins, and the data directory's lock is released. Exit status 0 |
| **a Windows service stop** (`--service`), a machine shutdown, or the warning before one | the same, reported to the service control manager as pending within 25 seconds and then as stopped, with the stop's status as the service's own error code (none for 0). A user logging off is not a stop |
| **closing the console window, logging off or shutting down** on Windows, for a console server | the queued records are made durable and beaconed within four seconds, inside the five or so Windows allows. Exit status 0, or 1 if a beacon was not out in time. Windows sends the logoff and shutdown events only in some cases ([Known limits](../known-limits.md)) |
| **a kill, a crash or a power loss** | no beacon is published |

A stop that does not finish, because a beacon is not out within ten seconds or a
thread does not join, exits with status 1 and says so. The lock is kept only when a
thread could not be joined. A write-ahead log that refused a write takes the same
stop, and exits with status 3. A second signal ends the process at once, and a stop
not over within 25 seconds ends it keeping the lock. A signal that arrives before the
server is listening closes the audit trail and exits at once. A lock a stop left behind
needs no action: the next start takes it over.

## Why a boot refuses a chain

The boot checks a read of the files before opening either for writing, so what you
inspect afterwards is what the server found. It exits with status 1, names what it
found, and prints the two commands below as this server's operator runs them.

| found | meaning |
|---|---|
| a damaged record | a record fails its check with more of the chain after it, or is a last record written to its final byte. The refusal names the record and its byte offset |
| a chain cut short or rewritten | it is shorter than its latest beacon attests, or holds a different record there. A missing chain file whose beacons attest records is a chain cut to nothing |
| a beacon that does not authenticate | or a last line in the beacon file that is not a beacon |
| a beacon file rolled back | its last beacon attests less than one before it |
| missing beacons | the chain holds records and there is no beacon file |
| a start no record names | a prefix of the chain was dropped. A rotation or a quarantine records where the chain now starts |

A crash in the middle of an append leaves one incomplete record at the end, its
unwritten part zero-filled or cut off. The boot discards it: it was never
acknowledged. Two cases it cannot tell apart from the shapes above:

- A whole last record whose hash happens to end in a zero byte, one in 256, looks
  torn and is discarded.
- A power loss on storage that reorders writes can leave a complete record after a
  torn one. That looks like damage, and is refused. `audit quarantine` is the way
  past it.

## Which checks need the audit key

| check | needs the key? |
|---|---|
| every record's hash, and the chain compared with its beacons | no. The chain hashes the sealed records as they stand |
| that a beacon is authentic | yes. Without it a beacon is compared, and a forged one for a cut chain would compare as consistent |
| where a rotated chain starts | yes. The record that names it is sealed |

## `audit verify`

`audit verify DIR` reads `DIR/audit.wal` and checks every record, the chain against
its latest beacon, that beacon's MAC, and where the chain starts.

| exit status | meaning |
|---|---|
| 0 | the chain stands |
| 1 | it does not stand, or there is no chain file |
| 2 | a usage error, a `DIR` that is not a directory, a configuration that does not load, or an audit key that cannot be read |
| 3 | it stands against beacons compared without the audit key |

With `--beacons FILE` and no `--config`, it compares against that file and needs no
key, so a chain that stands exits 3. A missing chain file is checked against its
beacons as an empty chain.

## `audit quarantine`

If the chain cannot be restored from a backup, set it aside:

```sh
engram-server audit quarantine /var/lib/engram/data.audit --config /etc/engram/engram.toml
```

It needs the audit key, and `DIR` must be the trail the configuration names. It exits
0 when done, 1 when not, and 2 for a usage error or a configuration that does not
load.

1. It moves the chain aside, byte for byte, as `audit.wal.quarantined-<ms>`, and
   moves beacons that do not stand aside as `<beacons>.quarantined-<ms>`.
2. It starts a new chain whose first record names the quarantined file, where it
   broke, and the hash of the last record that verified.
3. The new chain resumes past every sequence number already attested or exported, so
   a collector never sees one twice.

The server then boots over the new chain, and the quarantine is on its record.

**A missing chain** is quarantined the same way when its beacons attest records or do
not stand. There is nothing to move, the new chain resumes above the highest beacon
that authenticates, and its first record carries `missing: true`. A missing chain with
no beacons, or with beacons that stand and attest no record, is refused: the server
starts that one over itself. So is a chain that stands, with nothing to quarantine. A chain that appears while the quarantine runs is kept,
and the quarantine refused.

## Options for both commands

| option | default | use it when |
|---|---|---|
| `--config FILE` | the built-in defaults, as a server started without one | always, if the server has one |
| `--data-dir DATA` | `DIR` without its `.audit` suffix | the configuration names no `[audit] dir` or no `[keys]`. Always give it to `quarantine` when `[audit] dir` is elsewhere |
| `--beacons FILE` | where the configuration places them | they are elsewhere |

- Without `--config`, `quarantine` does not assume where the beacons are. If there is
  no beacon file beside the chain it refuses and changes nothing, unless `--beacons`
  names one.
- `quarantine` holds the key table to the witness `DATA` keeps of it, as a boot does,
  so a keys directory put back whole from an older copy is caught. With no data
  directory known, it is held to every witness the table records whose directory is
  there. A copy from before the table recorded `DATA`'s witness is caught by that
  witness alone, which is why `--data-dir` matters.

## In the source

| What | Where |
|---|---|
| The chain, its beacons and its checks | [`crates/engram-audit/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/log.rs): `AuditLog`, `BeaconCheck`, `ChainReport` |
| Both commands and their exit statuses | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `command_at`, `verdict_code` |
| The stop | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs), [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `SIGNALLED_STOP_BOUND` |
