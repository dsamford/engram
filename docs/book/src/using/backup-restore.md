# Backup and restore

This page shows how to back up an Engram server, check the backup, and restore it, in full or to a past moment. A backup
has two parts: the data, and the **keys** that open it. Without the keys, a backup of an encrypted directory cannot be
restored. A new directory is encrypted by default.

| Your server runs with | Back up with | Restores to |
|---|---|---|
| `--data-dir` | `engram-server backup` | Any past commit |
| `--paged-dir`, logins on | `--backup-dir` (a schedule), or `BACKUP STORE TO` | Its end, or back to the newest commit in a segment |
| `--paged-dir`, logins off | Stop, and copy the directory | The moment of the stop |

```mermaid
flowchart LR
    A["Running server"] --> B["Backup"]
    A --> K["Copy of the keys, kept elsewhere"]
    B --> V["Verify"]
    V --> R["Restore into a new directory"]
    K --> R
    R --> S["Start and check"]
```

Test a restore before you need one, and repeat the test on a schedule.

## Runbook: a resident server

The example serves `/var/lib/engram/data`, encrypted with the keys the server made beside it in
`/var/lib/engram/data.keys`.

**1. Back up the keys once, and again whenever they change.** Keep them away from the data's backups.

```sh
cp -a /var/lib/engram/data.keys /secure/engram-keys
```

`-a` keeps the permissions. The key files must stay readable by their owner alone, or the server refuses them. See
[Encryption](./encryption.md) for keys configured in other ways, and for `--verify-keystore-backup`, which proves a copy.

**2. Back up the data.** The server may keep running.

```sh
engram-server backup --data-dir /var/lib/engram/data --out /backups/engram-monday.wal
```

```text
[engram-server] backed up 26 record(s), commit ts 0..14, head c9cc1aed…, to /backups/engram-monday.wal; encrypted at rest, its manifest authenticated under the store's keys
```

This writes the log's complete records, and a manifest beside them in `engram-monday.wal.manifest.json`. The copy is
checked before the command reports success. It only reads the live log, so a write in progress is not in the copy and
the server is not disturbed.

**3. Verify it**, and again after you copy it anywhere. `--data-dir` tells the command where the keys are:

```sh
engram-server verify-backup /backups/engram-monday.wal --data-dir /var/lib/engram/data
```

```text
[engram-server] /backups/engram-monday.wal is whole: 26 record(s), commit ts 0..14, head c9cc1aed…; its manifest is authenticated: its MAC verifies under the store's keys
```

**4. Restore into a new, empty directory.** Put the keys beside it first, under its name with `.keys` added:

```sh
mkdir -m 700 /var/lib/engram/restored.keys
cd /secure/engram-keys && cp -p keystore keystore.table unlock /var/lib/engram/restored.keys/
```

> **Copy these three files, and leave out `keystore.table.ledger`.** Without the ledger, the server knows that the keys
> are a copy, and gives every tenant a new key generation before it encrypts anything. `restore` also marks the directory
> it writes, so its first start does this even if the ledger was copied. A directory copied by hand has no such mark.

```sh
engram-server restore --from /backups/engram-monday.wal --data-dir /var/lib/engram/restored
```

```text
[engram-server] restored 26 record(s) (last commit ts 14) into /var/lib/engram/restored/engram.wal; verified faithful, opened under its keys, and marked encrypted at rest; its manifest is authenticated: its MAC verifies under the store's keys. Start the server with --data-dir /var/lib/engram/restored and the same keys.
```

**5. Start it and check the data.**

```sh
engram-server 127.0.0.1:7687 --data-dir /var/lib/engram/restored
```

The start says that the key table `was restored from an older copy`. That is expected. If you use encrypted columns,
their keys must be rotated before you can write to them: see
[Reopen the column keys](./encryption-restore.md#reopen-the-column-keys).

Read the `warmed in` line for the number of nodes and relationships, then run a query whose answer you know:

```cypher
MATCH (p:Person) RETURN count(p) AS people;
```

If your configuration file has a `[keys]` section, give `--config FILE` to `backup`, `verify-backup` and `restore`
instead of placing keys beside the directory. All three only read the keys, so they can run beside the server. Start the
restored server with the same configuration. It cannot run beside the original then, because
[one server holds a key table](./encryption-keys.md#one-server-per-key-table).

### Restore to a past moment

`--as-of TS` restores every write committed at or before commit timestamp `TS`:

```sh
engram-server restore --from /backups/engram-monday.wal --data-dir /var/lib/engram/before --as-of 12
```

As in step 4, the keys must first be beside the new directory, here in `/var/lib/engram/before.keys`. A transaction's
writes share one timestamp, so a restore never holds half of one.

To know a timestamp, record `engram_store_commit_ts` from the [metrics](../reference/observability.md) before a risky
change. To read the graph as it was without restoring anything, use a
[point-in-time read](../reference/procedures-snapshots.md).

**After an erasure the past is shorter.** When data is shredded, or a namespace or a column's old values are removed, the
log is rewritten without them. It records a *history floor*, and a restore to a moment before the floor is refused with
nothing written. The backup carries the floor, and so does the restored log.

## Runbook: a paged server

A paged store's history is in its segments, so `engram-server backup` refuses it. The running server takes the backup.

### On a schedule

```sh
engram-server 127.0.0.1:7687 --config /etc/engram/engram.toml \
  --paged-dir /data/store \
  --backup-dir /backups/engram --backup-every 86400 --backup-keep 2
```

```text
[engram-server] backup schedule: the paged store every 86400 s into '/backups/engram', the newest 2 complete backup(s) kept; the first round in 0 s
[engram-server] backup to '/backups/engram/engram-20261130T044000Z' finished: 14 segment(s), 5210 MB, 912 log record(s)
```

| Flag | Default | Meaning |
|---|---|---|
| `--backup-dir DIR` | No schedule | Where backups go. An absolute path, outside the store's directory and its log's |
| `--backup-every SECS` | 86400 | The time between rounds, 60 at least |
| `--backup-keep N` | 2 | Complete backups to keep, 1 at least. The oldest go, whether the newer ones open or not: copy a good one elsewhere |
| `--backup-reserve-mb N` | The larger of 5% of the volume and 20 GiB | Space a round leaves free on the volume |

The server must have logins on. A schedule that breaks one of these rules refuses the start before the directory is
locked.

**When a round runs.** The first is due one period after the newest complete backup in `DIR`, or at once if there is
none. So a server that restarts often still backs up once a period. A round that finds another backup running is
skipped, and the log says so.

**Room.** A round starts only if the volume has free the segments, the log, a tenth of the segments more, and the
reserve. Otherwise it writes nothing, counts as a failure, and the log gives the figures. The oldest backup is not deleted first to
make room. Where only that one is in the way, the log says so. Size the volume for one more
copy than you keep: old backups go only after the new one is complete. A backup directory on the log's volume is
possible, but a full log volume stops the server.

**When a round cannot run.** A round waits up to two hours for a [compaction](../architecture/paged-mode-spill-compaction.md#beside-a-backup) to end.
If it still runs, or there is no room, the server tries again after five minutes, then after pauses that double up to an
hour. The next regular round stays due. A backup that fails once begun is tried again at the next regular round.

**What is deleted.** After a round completes, the newest N complete backups stay. Older complete ones go, and so do
incomplete ones older than the newest complete. The round's own backup is always kept. A failed round deletes only its
own partial copy, so the last good backups stay. Only directories the schedule named are ever touched.

**Watch it** with `engram_backup_last_success_timestamp_seconds` and `engram_backup_failures_total`. `engram_backup_last_round_not_run`
says why the last round did not run, and [what to do](./operations.md#when-a-scheduled-backup-does-not-run).

### By statement

Take one now, for example before an upgrade. You need the `server_admin` role, over a connection that may run
[administrative statements](./administration.md):

```cypher
BACKUP STORE TO '/backups/before-upgrade'
```

The statement answers at once, and the copy continues in the background. Follow it with:

```cypher
SHOW BACKUP
```

| Column | Meaning |
|---|---|
| `destination` | The directory |
| `state` | `running`, `finished` or `failed` |
| `started`, `ended` | When |
| `sealed` | `true` when the backup is encrypted |
| `segments`, `bytes`, `records` | What it copied, once finished |
| `error` | Why it failed |

One row describes the backup that runs, or the last one since the server started. One backup runs at a time, and a
second is refused.

The directory must be absent or empty, and outside the store's. A directory that breaks this rule fails **after** the
statement has answered `started`, so always read `SHOW BACKUP`.

**How it affects the server.** The backup holds one moment of the store and copies it at the rate of
`--background-write-mb-per-sec`, without using the block cache. Reads, writes, spills and compactions continue. Until it
ends, the log is not shortened and replaced segments stay on disk. So a backup is refused if the store's own volume has
less free space than its segments and log take. Stopping the server ends the backup and leaves it incomplete.

### Restore a paged backup

Restoring verifies the whole backup: the manifest, every block of every segment, and the log.

**With keys from a configuration file.** Give the file that holds the store's `[keys]`, and start the restored server
with the same file:

```sh
engram-server restore --from /backups/engram/engram-20261130T044000Z \
  --paged-dir /data/restored --config /etc/engram/engram.toml
engram-server 127.0.0.1:7687 --config /etc/engram/engram.toml --paged-dir /data/restored
```

```text
[engram-server] restored 14 segment(s) and 912 log record(s) (last commit ts 88213) into /data/restored, the log at /data/restored/engram.wal; verified and opened as the server opens it. Start the server with --paged-dir /data/restored.
```

**With generated keys**, those the server made in `DIR.keys`. Copy them beside the new directory as in
[step 4 above](#runbook-a-resident-server), without the ledger. A paged restore does not look for keys there, so name them
in a small file, here `restore-keys.toml`:

```toml
[keys]
keystore = "/data/restored.keys/keystore"
unlock_file = "/data/restored.keys/unlock"
```

```sh
engram-server restore --from /backups/engram/engram-20261130T044000Z \
  --paged-dir /data/restored --config restore-keys.toml
engram-server 127.0.0.1:7687 --config /etc/engram/engram.toml --paged-dir /data/restored
```

The server's own configuration has no `[keys]` here, so it finds the keys in `/data/restored.keys` by itself.

> **Do not start the restored directory without its keys.** The command's last line names only `--paged-dir`. A start with
> neither `[keys]` nor a `/data/restored.keys` makes new keys, fails to open the segments, and leaves its mark in the
> directory, so that the right keys are refused afterwards. If that happened, delete `/data/restored` and
> `/data/restored.keys`, and restore again.

Then check the data, as for a resident server: count something you know.

- **The log on its own disk.** Add `--wal-dir DIR`, and start the server with the same `--paged-dir` and `--wal-dir`.
  Started any other way, the server refuses to open the store. A `DIR` that already holds an `engram.wal` is refused:
  move it aside first. So is one that belongs to another store. A log directory whose own data volume was lost is
  accepted.
- **To a past moment.** `--as-of TS` works back to the newest commit in a segment, and is refused before that. The refusal
  names that commit.
- **The first start is slower.** Saved indexes and tables are not in a backup, so the server builds them again.

`verify-backup` checks a paged backup too: its manifest, every block of every segment, and its log. An encrypted one needs
its keys.

```sh
engram-server verify-backup /backups/engram/engram-20261130T044000Z --config /etc/engram/engram.toml
```

### Without logins, or by copying files

Stop the server. Copy the whole paged directory, with its `--wal-dir` if it has one, as one unit. **Do not copy a
running store's files.** Copy every file: a start
[does not notice a missing segment](./durability.md#a-missing-segment-file).
Do not mix a log and segments from different copies: the server refuses to start on them.

To restore, put everything back and use the same flags. With `--wal-dir`, both directories must go back to the paths they
had, because each names the other. Put back the keys as in [step 4 above](#runbook-a-resident-server), without the ledger.

### What a backup does not notice

`BACKUP STORE` and the schedule copy what the running server has. Two kinds of damage are not reported, and the backup is
marked complete:

- **A damaged log.** The copy stops at the damage, and the writes after it are missing. To check, run
  `engram-server verify-backup DIR --figures`. It answers at once, for many backups and without keys, and exits 3 if
  records are missing. If any are, keep the server running, export or copy what you need,
  and go back to an earlier backup.
- **A segment file that was missing when the server started.** The backup lacks it too. See
  [A missing segment file](./durability.md#a-missing-segment-file).

A damaged block in a segment does fail the backup. Since the schedule deletes older complete backups, keep one from time to
time where the schedule cannot reach it, and count rows after a test restore.

## Keys, and an unencrypted backup

**`restore` refuses an unencrypted backup when it has keys**, from `--config` or from a keystore beside the new directory.
Keys can prove nothing about such a backup. It may be older than the database's encryption, or not the backup you took.
If you know the backup, add `--accept-unproved`. The output then says that nothing authenticated it:

```sh
engram-server restore --from /backups/before.wal --data-dir /var/lib/engram/restored \
    --config /etc/engram/engram.toml --accept-unproved
```

Without keys, an unencrypted backup is restored with the same notice.

A script can go by the exit status of `verify-backup`:

| status | meaning |
|---|---|
| 0 | The backup is whole. Without keys, or with `--accept-unproved`, it may be one that nothing authenticated. The line then says so |
| 1 | Refused: damaged, cut short, not a backup, or not one these keys open |
| 2 | The command line is wrong. Nothing was read |
| 3 | With `--figures` only: records are missing |
| 4 | Whole but unencrypted, though keys were given: `NOT PROVED` |
| 5 | Whole as far as it was read, but a key could not be had, so some records were not checked. Ask again when the key manager answers. `--accept-unproved` does not change this |

**Update a script that takes only 0 for a good backup.** It now stops at 4 and 5, which were both 0 before.

## What a backup holds

| Backup | Files |
|---|---|
| Resident | `FILE`, a complete log, and `FILE.manifest.json`: the number of records, the first and last commit timestamps, and the head of the hash chain |
| Paged | `segments/`, `engram.wal`, and `MANIFEST.json` with each file's length and hash. `INCOMPLETE` is present until the backup is whole |

- **Keys are never in a backup.**
- **An unencrypted store's backup is readable by anyone who has the file.** The statement's answer and the audit record
  say so.
- On Unix, a paged backup's files are readable only by the server's user.
- **A cut-short backup is noticed** because the manifest records the chain's head. A shorter log would verify by itself.
- **A changed manifest is noticed** on an encrypted store: it carries a code made with the store's keys. An encrypted
  backup whose code was removed is refused. Without the keys, `verify-backup` says that the manifest was **not**
  authenticated. An unencrypted backup has no such code, so someone who can write the file can shorten it unnoticed.
- Only records that were synced are restored from an encrypted backup.

A restore writes beside its target and puts the result in place only once it has verified it. A restore that fails
leaves the target as it was.

## When a command refuses

| Message contains | Meaning |
|---|---|
| `the log is damaged: record <n>` | That record fails its check. **Do not start a server on this directory**: a start would remove the record and everything after it. Restore the last good backup. See [Check a log before you start](./durability.md#check-a-log-before-you-start) |
| `encrypted at rest, and no keys were given` | Give `--config`, or place the keys beside the directory |
| `is open to others` | The copied key files lost their permissions. Make them readable and writable by their owner alone |
| `holds a paged store's segment files` | Use the paged runbook |
| `already holds a log` | The output file, or the directory to restore into, exists. Choose a new one |
| `does not verify under this server's keys` | The directory was started once with other keys. See [Restore a paged backup](#restore-a-paged-backup) |
| `this backup is in the clear on disk` | Not a refusal. The store is not encrypted |

## From a program

The Rust library and the C API back up, verify and restore too, with keys or without. See
[Back up a running database](../embedding/rust-api.md#back-up-a-running-database) and
[Offline tools](../embedding/rust-api.md#offline-tools).

## Limits

- **No incremental backup.** Every backup is a full copy.
- The audit trail is not part of a backup. See [`[audit]`](../reference/configuration-audit.md#audit).

## In the source

| What | Where |
|---|---|
| Resident backup, verification, restore | [`crates/engram-server/src/backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs): `backup_with`, `verify_backup_with`, `restore_with`, `BackupError` |
| Paged backup and restore | [`crates/engram-server/src/paged_backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/paged_backup.rs): `backup_paged`, `restore_paged_to`, `PagedManifest` |
| The schedule and the statements | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `backup_store`, `start_backup_schedule` |
| Checks of the schedule's flags | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `backup_schedule_admitted` |
| Tests | [`a_backup_restores_faithfully_and_to_a_point_in_time.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_backup_restores_faithfully_and_to_a_point_in_time.rs), [`a_backup_of_an_encrypted_directory_restores_with_its_keys.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_backup_of_an_encrypted_directory_restores_with_its_keys.rs) |

## Next

- [Durability and recovery](./durability.md)
- [Encryption](./encryption.md): the keys, and proving their backup
- [Operations](./operations.md)
