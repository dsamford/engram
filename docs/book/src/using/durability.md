# Durability and recovery

This page says what survives a crash in each storage mode, how to choose one, and what the server does when it starts
again. Choose the mode before you load data. You can start a `--data-dir` directory with `--paged-dir` later, but not go
back: once it holds a segment file, `--data-dir` refuses it.

| Mode | Flag | Memory must hold | A crash loses |
|---|---|---|---|
| In-memory | None (the default) | The whole graph | **Everything** |
| Resident | `--data-dir DIR` | The whole graph | Nothing acknowledged |
| Paged | `--paged-dir DIR` | The part in use | Nothing acknowledged |
| Bulk ingest | `--bulk-ingest`, with or without `--paged-dir` | As the mode it runs with | **Everything since the load began** |

*Acknowledged* means that the client received success for the write.

```mermaid
flowchart TD
    A{"Must data survive a restart?"} -->|No| M["In-memory: no flag"]
    A -->|Yes| B{"Does the graph, with its indexes, fit in memory?"}
    B -->|"Yes, with room"| D["Resident: --data-dir"]
    B -->|"No, or it will grow"| P["Paged: --paged-dir"]
    P --> L{"First load of a large graph?"}
    L -->|Yes| K["Add --bulk-ingest, then restart without it"]
    L -->|No| S["Serve"]
    D --> S
```

`--data-dir` and `--paged-dir` give the same durability. They differ in how much must be in memory, and in what a backup
can do:

| | Resident | Paged |
|---|---|---|
| Restore to any past moment from a backup | Yes: the log holds the whole history | Only back to the newest segment |
| Back up while serving | `engram-server backup`, from the files | `BACKUP STORE`, or a schedule |

To take and restore backups, see [Backup and restore](./backup-restore.md).

## Resident

```sh
engram-server 127.0.0.1:7687 --data-dir ./data
```

Every write is appended to a write-ahead log and synced to disk **before** it is acknowledged. A restart replays the log.

Try it. Create some nodes, kill the process outright (`kill -9`, or `taskkill /F`), start it again, and count them:

```cypher
CREATE (:Person {name: 'Ada'}), (:Person {name: 'Alan'}), (:Person {name: 'Grace'});
```

```cypher
MATCH (p:Person) RETURN count(p) AS people;
```

The count is still 3, and the second start says what it recovered:

```text
[engram-server] NOTICE: the data directory's lock left by pid 76412 was taken over: that process ended without letting go, and holds it no longer
[engram-server] durable: ./data/engram.wal
[engram-server] warmed in 1 ms: 3 nodes, 0 out-edges, 0 in-edges, …
```

## Paged

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --paged-cache-mb 4096
```

New writes go to the same kind of log and are held in memory as the *tail*. From time to time the server seals the tail
into a *segment*, writes the segment to disk, and shortens the log to what no segment holds. Reads fetch blocks of
segments through a cache of `--paged-cache-mb` (by default a quarter of the memory, at most 4,096), so the graph can be larger than memory.

No flag turns the log on: `--paged-dir` always has it. To keep it on a disk of its own, add `--wal-dir DIR`.

The start says what it found and how many versions it replayed from the log:

```text
[engram-server] paged: ./paged — cache 4096 MiB, 12 segment(s) on disk; durable: ./paged/engram.wal fronts the tail (1840 version(s) replayed).
```

Because the log is shortened, a paged log alone is not the whole history. The two parts must stay together: see
[What a start refuses](#what-a-start-refuses).

## In-memory

With no directory flag, nothing is written to disk, and the server warns:

```text
[engram-server] WARNING: in-memory only — a restart LOSES ALL DATA. Pass --data-dir DIR for durability.
```

Use it for tests and experiments.

## Bulk ingest

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --bulk-ingest
```

For the first load of a large graph. Writes skip the log, ids are reserved in ranges of 4096, and autocommit is not
serialisable.

**Nothing written in this mode is protected until you finish.** If the load dies, start it again from the beginning in
an empty directory. When it completes, call [`engram.checkpoint`](./operations-maintenance.md#checkpointing), then
restart without the flag. `--bulk-ingest` is refused with `--data-dir`. See
[Loading data at scale](./bulk-loading.md).

## What a commit guarantees

**All or nothing.** A transaction's writes become visible together, and a crash never keeps half of them. Each log
record of a commit but the last is marked "more follow". If the last surviving commit in the log is incomplete, a start
removes all of it. Its sync never finished, so it was never acknowledged.

**Logged, then visible.** A write is appended to the log before any reader can see it.

**No answer means not known.** If the connection is lost during a write, the client cannot tell whether the write took
effect, as with any database. Make the work [safe to repeat](./transactions-retries.md).

### Group commit

Concurrent writers share syncs. A worker appends every write of its batch and holds the replies. One thread syncs the log
for all workers, and then the replies go out.

```mermaid
sequenceDiagram
    participant A as Client A
    participant B as Client B
    participant W as Workers
    participant F as Flusher
    participant D as Disk
    A->>W: write
    B->>W: write
    W->>F: appended, replies held
    F->>D: one sync
    D-->>F: durable
    F-->>A: success
    F-->>B: success
```

- With one client, each write costs one sync. No statement costs more than one.
- With several, writes that arrive during a sync share the next one. This works best where a sync takes longer than a
  statement. On a very fast disk a worker's clients may each pay for one, and more `--workers` lets them share.
- `--no-group-commit` syncs once a write. It exists for comparison and is slower with concurrent writers.

## What a start does with the log

A start reads the log from its beginning, checks each record against a BLAKE3 hash chain, and replays it. It keeps the
longest valid run of records.

> **A damaged record ends the log there.** A start does not tell a record that a crash cut short from one that a disk
> fault changed later. In both cases it keeps what comes before, and **removes that record and everything after it from
> the file**, acknowledged writes included. Then it serves. A plaintext directory reports nothing. An encrypted one may
> print a line about records "after its last beacon" that were never acknowledged. After a disk fault that is not true,
> and the number in the line leaves out everything after the damage.

### Check a log before you start

If you suspect the storage, do not start the server yet. With the server stopped, check a `--data-dir` log with a backup:

```sh
engram-server backup --data-dir ./data --out ./check.wal
```

- **It succeeds**: every record in the log is whole. You also have a backup.
- **It is refused with `the log is damaged: record <n>`**: that record fails its check, and more of the log follows it, or
  the record was damaged after it was written. **Do not start a server on the directory**, because a start would remove
  the rest. Restore the last good backup. After a power loss the command can, rarely, refuse a log whose last writes
  reached the disk out of order. Those were never acknowledged, but the command cannot tell the cases apart.

The command only reads the log. An encrypted directory needs its keys, as [any backup](./backup-restore.md) does.

**A paged store has no such check.** `engram-server backup` refuses it, and `BACKUP STORE` copies a damaged log up to the
damage and reports success: see [What a backup does not notice](./backup-restore.md#what-a-backup-does-not-notice). If the
storage of a paged store is in doubt, keep a copy of the directory and restore from an earlier backup.

### What a start refuses

A refused start serves nothing, and names the reason.

| Condition | Remedy |
|---|---|
| The file is not an Engram log: *"not an engram WAL (expected magic …, found …) — refusing to touch it"* | Check the path |
| The log is in a newer format than this build reads | Use the newer build |
| The log's header is cut short, or names an impossible position | Restore a backup |
| `--data-dir` names a directory that was served with `--paged-dir` | Use `--paged-dir`. Reading its log alone would serve part of the graph |
| A paged store's log is missing | Put it back. If it is lost, see below |
| A paged store's log is not the one its segments stand on: another store's, or a copy from another moment | As above |
| `engram.log-point`, the file that records which log the segments need, is damaged or was made under other keys | Restore a backup |
| The log holds a malformed record, or a commit time no clock reaches | Restore a backup |
| Values are sealed and no keys were given | Give the keys |
| Encrypted: a *beacon*, the keyed record that closes each synced batch, does not match the records before it | Someone without the keys changed the log. Restore a backup |
| Encrypted: a whole history without one beacon | It was not written by a build this one trusts. Restore a backup |
| Encrypted: a value in the clear that the switch to encryption did not adopt | As the changed log |
| Switching to encryption: a value already sealed in what would be adopted | The directory was encrypted before. Serve it with its keys |
| Any other failure to open the directory | The process ends. It never starts empty over a directory you named |

Encrypted records after the last beacon are dropped, not refused, and the log says how many. A crash during a write
leaves such records.

**A lost paged log.** If the log is gone for good and you have no backup, start once with `--accept-lost-log`. The server
takes the segments alone. **Every write after the last segment is lost.** The start says from which commit time, sets any
wrong log it found aside under a new name, and records the acceptance. Remove the flag afterwards.

### A missing segment file

> **A paged start does not notice that a `seg-*.seg` file is missing.** It opens the files it finds, and serves without
> the rows of the missing one. No error is reported, on an encrypted or a plaintext store. A file can hold the stored
> names of labels and properties, and without them queries find nothing at all, even in the files that remain.

**Keep the files of a paged directory together.** Copy, move and restore the directory as a whole, and never delete a
`seg-*.seg` file yourself.

To notice a loss, look at three things after you copy, move or repair a directory:

1. **The number of segments.** The start prints `<n> segment(s) on disk`. Compare it with the number of `seg-*.seg`
   files you copied, or with `engram_store_segments` from before the stop.
2. **A line with `derived sidecar REFUSED`.** It means that a saved structure describes other data than the start found.
   One form says that a segment was `added, removed or re-merged`. The other says `REFUSED and removed: its stamp`, when
   the newest file is missing, and appears at one start only. Neither is proof: the first can also follow a compaction.
   **No such line does not mean that the store is whole.** There is none when the graph had no saved structures, or when the
   missing file held none of that graph's rows.
3. **A count you know**, such as the number of nodes under a label.

If a file is missing, stop the server before anyone writes. Restore the whole directory from a copy, or
[restore a backup](./backup-restore.md). Do not add the lone file to a directory that has served since: the server may
have given its number or its commit times to new data. Set your older backups aside too, because a
[scheduled backup](./backup-restore.md#on-a-schedule) copies only the segments the server has, and then deletes older ones.

## A write-ahead log that refuses a write

If one write, flush or sync of the log fails (a full disk, a failing device), the server stops. Nothing after the
failure is acknowledged. Continuing could acknowledge writes that the next start would discard, and a later sync that
succeeds cannot vouch for pages the kernel already dropped.

1. The database answers nothing more, and `/healthz` answers 503 with the reason.
2. The server stops as it does on a termination signal: the audit trail is closed if it can be, threads end, and the
   directory's lock is released.
3. The process exits with status 3.

Free space or repair the disk, then start again. The start recovers what was acknowledged. A log of the audit trail that
refuses a write stops the server in the same way.

Writes that shared the failed sync may have been seen by readers for a moment, although they were never acknowledged and
may not survive.

An embedded database is *poisoned* instead of stopping the process: it answers nothing until you close it and open it
again. See [Embedding](../embedding/overview.md).

## The directory lock

One process uses a data directory at a time. The lock is taken before the port is bound, so a second server cannot take
the port from the first:

```text
[engram-server] the data directory is locked by another process (pid 78972).
Two servers writing one store interleave their log records and leave a hash chain that no recovery can verify.
A process that has ended lets go of the lock by itself, and the next start takes it over. Only on a filesystem that keeps no file locks is one left behind refused: there, if that process is NOT running, remove ./data/LOCK and start again.
```

- The lock is a kernel file lock on `LOCK.held`. The kernel releases it when the process ends, however it ends. The next
  start takes over the record left in `LOCK` and says so.
- A lock held by a running server is refused wherever that server runs: another container, or the host. The process
  number is shown for you, and never used as proof.
- **On a filesystem without file locks**, `LOCK` is all there is. After a crash, confirm that the process has gone, then
  remove the file.
- **Do not share a directory between machines** over a filesystem whose locks do not reach both, such as NFS mounted
  `nolock`.
- `LOCK` and `LOCK.held` must be regular files. A symbolic link in their place refuses the start, because it could make
  the server overwrite or lock a file someone else chose.
- With `--wal-dir`, the log's directory is locked as well.

A normal stop releases the lock last, once every thread has ended. If a thread does not end in time, the lock is kept and
the log says so. A start that is refused releases it, except when it had already started a thread that may still write.

## What is in the directory

| Entry | What it is | In |
|---|---|---|
| `engram.wal` | The write-ahead log: a 64-byte header, then records | Both |
| `LOCK`, `LOCK.held` | The lock's record, and the locked file, which stays | Both |
| `encrypted-at-rest` | Marks an encrypted directory. A new directory is encrypted by default | Both |
| `key-table-witness` and names that begin with it | Ties the directory to its key table, so that an old copy of the keys is noticed | Both, encrypted |
| `key-table-restore-owed` | Left by `engram-server restore`. The first start [treats the keys as an older copy](./encryption-restore.md#how-an-old-copy-is-caught), and removes it | Both, until that start |
| `engram.wal.purge` | Beside the log. An erasure is owed, or held back by a reader. The next start continues it | Both, for a time |
| `seg-<seq>.seg` | A sealed segment | Paged |
| `seg-<seq>-full.seg`, `seg-<seq>-young-<first>.seg` | The output of a full compaction, and of a merge of newer segments | Paged |
| `engram.log-point` | Which log the segments stand on | Paged |
| `engram.wal.released` | Which records earlier checkpoints released | Paged |
| `derived-….dsc` and index files | Saved [derived structures](../architecture/derived-structures.md) that shorten a start. Safe to lose | Paged |
| `warmset.tsv`, `warmset-carried.tsv` | Which property columns to load after a start. Safe to lose | Paged |

**The keys and the audit trail are beside the directory, not in it.** By default they are in `data.keys/` and
`data.audit/`. A copy of the data directory holds neither, and an encrypted copy cannot be opened without the keys. See
[Encryption](./encryption.md).

The log's file is longer than its content. The server writes zeros ahead of the end, 256 KiB at first and up to 8 MiB at
a time, so that a sync does not also have to record a new file size.

## Checking a log's integrity

Each log record contains the hash of the record before it. Two things follow:

- **Checking needs no key.** The hashes cover the records as stored, so a site that cannot read the data can verify it.
- **A chain that lost its end still verifies.** To notice, compare its last hash, the *head*, with a copy kept
  elsewhere. A backup's manifest holds the head for that reason.

The chain does not say who wrote it: anyone who can write the file can compute new hashes. On an encrypted directory the
beacons do, because only the keys can make them. See [Who can change what](./encryption-guarantees.md#who-can-change-what).

## Settings

| Flag | Default | Effect |
|---|---|---|
| `--seal-after N` | 65536 versions | How much stays in the tail before it is sealed. It sets how much a start replays, and what a crash costs only under `--bulk-ingest` |
| `--compact-after N` | 8 segments | How many segments may collect before a compaction |
| `--compact-every S` | Off | Paged: compact at least this often |
| `--compact-fold-percent P` | 25 | Paged: when a compaction rewrites the base segment |
| `--wal-dir DIR` | Beside the segments | Paged: the log on another disk |
| `--no-group-commit` | Group commit on | One sync for each write |

## What does not exist

- **No replication.** The library has a building block that applies a log elsewhere and refuses at the first broken
  record. No server feature uses it. See [Known limits](../known-limits.md).
- **No failover.** One process serves a directory.

## In the source

| What | Where |
|---|---|
| The log: format, open, chain, zeroed space | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs): `Wal`, `WalError`, `CommitLog` |
| The check of a log by `backup` | [`crates/engram-server/src/backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs): `read_whole`, `BackupError` |
| Recovery, group commit, refusals | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `open_wal_with`, `open_paged_dir_with_wal_opts`, `sync_pending`, `RecoverError` |
| The log point | [`crates/engram-log/src/point.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/point.rs): `LogPoint` |
| The directory lock | [`crates/engram-store/src/dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs): `DirLock`, `LockError` |
| The stop, and exit statuses | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs): `serve_until_stopped`, `EXIT_LOG_REFUSED` |
| Tests that kill the server | [`crates/engram-server/tests/durability.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/durability.rs): `acknowledged_writes_survive_kill_9`, `acknowledged_writes_survive_kill_9_in_paged_mode` |
| Tests of the pieces | [`crates/engram-store/tests/paged_wal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/paged_wal.rs), [`recovery.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/recovery.rs), [`a_commit_cut_short_by_a_crash_is_not_replayed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_commit_cut_short_by_a_crash_is_not_replayed.rs) |

## Next

- [Backup and restore](./backup-restore.md)
- [Operations](./operations.md): starting, stopping, upgrading, monitoring
- [Transactions and isolation](./transactions.md): what a commit means
- [The commit log](../architecture/commit-log.md): how the log works inside
