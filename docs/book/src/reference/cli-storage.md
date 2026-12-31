# Storage flags

The storage flags decide where data lives, what a crash costs, and how background
writes share the disk with commits. Choose a mode first. The flag table is in
[Server CLI](./cli.md#storage-modes).

## Choose a storage mode

```mermaid
flowchart TD
  A{"Must data survive a restart?"} -- no --> M["No flag: in memory"]
  A -- yes --> B{"Does the data fit in memory?"}
  B -- yes --> D["--data-dir DIR"]
  B -- no --> P["--paged-dir DIR"]
```

| mode | a restart | memory |
|---|---|---|
| in memory (no flag) | loses everything. The server says so at startup | holds all the data |
| `--data-dir DIR` | replays `DIR/engram.wal`, the whole history | holds all the data |
| `--paged-dir DIR` | opens the segments, and replays the log's tail | holds the block cache and the derived structures |

Both durable modes sync every acknowledged write before the acknowledgement. They
differ in layout on disk, not in what a crash costs, and they exclude each other:
giving both exits 1.

An in-memory server has nowhere to keep a default audit trail. Unless `[audit]` names
a `dir`, it keeps none, reports a weakened default, and refuses to start off loopback
without [`allow_unaudited`](./configuration-audit.md#audit).

A paged store's log holds the tail and not the history, because each spill checkpoints
the log behind the segments it wrote. Recovering a paged directory therefore needs the
segments and the log together. See
[Durability and recovery](../using/durability.md) and
[Paged mode](../architecture/paged-mode.md).

## A paged server

```sh
engram-server 0.0.0.0:7687 --paged-dir /data/engram --wal-dir /wal/engram \
    --paged-cache-mb 8192 --config /etc/engram/engram.toml
```

### The block cache

`--paged-cache-mb` (by default a quarter of the memory, at most 4,096) is the block cache's budget. It, and not the size
of the data, is the floor of the server's memory use. Size it so that the derived
structures, the reads' working memory at their busiest and the cache together stay under
80% of `--memory-max-mb`. At or above that mark the cache is held to a lower target,
never under a quarter of its budget or 64 MiB, whichever is more, and raised again once
the pressure has gone. See [The block cache](../architecture/paged-mode-cache.md) and
[Sizing the block cache](tuning-memory.md#sizing-the-block-cache).

On Linux, run the server with `MIMALLOC_ALLOW_THP=0` in its environment. Otherwise
memory the cache gives back can stay resident
([transparent huge pages](tuning-memory.md#unattributed-stays-high-on-linux-transparent-huge-pages)).

### A log on its own device

Every commit's reply waits for the log's sync, and that sync waits behind whatever else
is queued on its device. `--wal-dir DIR` keeps the log apart from the segments, so on a
device of its own it never waits for theirs.

- The paged directory records `DIR` in `engram.wal-dir`, and `DIR` records the paged
  directory in `engram.wal-owner`. A start without `--wal-dir`, with a different one, or
  with one another paged directory owns, exits 1.
- `DIR` is locked as the paged directory is.
- A log already beside the segments is not moved for you, and moving `engram.wal` alone is
  not enough: the start then refuses a log that no directory claims. Follow
  [The log on another disk](../architecture/paged-mode-files.md#the-log-on-another-disk).

### When the log does not match

The segments record the point they were checkpointed at, in `engram.log-point`. If the
log does not stand on that point, or is missing, the start exits 1 and replays nothing.
The log might be another store's, or a copy from before or after. Put the right log in
place, or restore from a backup.

> **Warning: data loss.** `--accept-lost-log` takes the segments alone, for that one
> start. Every write committed after the checkpoint that was not in a segment is lost.

The log found, if it holds any record, is kept as
`engram.wal.set-aside-from-<record>`. The boot says what was lost and, with an audit
trail, records `lost log accepted` before anything is served. Over a log that does
match, the flag does nothing and says so. It is allowed under every profile, because it
is a recovery act, and the configuration file refuses it as a key. See
[When the log is lost](../architecture/paged-mode-files.md#when-the-log-is-lost).

### Wide records sealed in chunks

`--seal-wide-records-in-chunks` seals a node or relationship record wider than 16 KiB in
chunks of 8 KiB, with its property directory in the first. A read of a few properties
then opens only the chunks that hold them. It applies to a paged store encrypted at rest,
as segment files are written, and a compaction reseals each record the way the flag is
set.

Every build from the one that brought the flag reads such records whether it is set or
not. **An older build cannot.** Set it only once no build you might roll back to predates
it.

## Bulk loading

`--bulk-ingest` is a mode for loading a corpus. Writes skip the commit log, so a crash is
recovered by loading again and not by replay. Ids are reserved in ranges of 4096, and
autocommit is not serialisable. It is refused with `--data-dir`, with status 1. Restart
without it to serve normally. See [Loading data at scale](../using/bulk-loading.md).

## Pacing background writes

A compacted segment and the derived sidecar beside it can be gigabytes. Unpaced, writing
them saturates the volume the log shares, and commits stall behind them. These flags
apply to a paged store.

| flag | default | what it trades |
|---|---|---|
| `--background-write-mb-per-sec N` | `64` | the rate a spilled segment, a compacted segment and a persisted sidecar are held to. `0` leaves them unpaced. A close stops the wait, so a compaction under way finishes at the volume's rate |
| `--background-sync-mb N` | `32` | a compacted segment and a persisted sidecar are synced every N MiB, so the log's sync waits behind at most one piece. Smaller shortens the longest pause and slows every commit while a bulk write runs. Larger does the reverse. `0` syncs only at the end. A spilled segment is always synced once, at its end |

A compaction runs on a thread of its own and streams its output to disk, so spills and
commits go on beside it.

| flag | when it compacts |
|---|---|
| `--compact-after N` | once there are N segments, also while the store is only read |
| `--compact-every S` | at least every S seconds while there is more than one segment, whatever the write volume |
| `--compact-fold-percent P` | decides what is merged. Under P% of the newest full compaction's output (the base), only the segments sealed since are merged, and the base's file is left as it is. Past P%, everything is folded into a new base |

## Scheduled backups

```sh
engram-server --paged-dir /data/engram --config /etc/engram/engram.toml \
    --backup-dir /backup/engram --backup-every 21600 --backup-keep 4
```

`--backup-dir DIR` backs a paged store up on a schedule, by the same code as
`BACKUP STORE`. It needs a server that authenticates, because the schedule runs under its
administration. Each round:

1. Is skipped, and logged, if a backup is already running.
2. Checks for room: the store's segments, its log and a tenth of the segments more, with
   `--backup-reserve-mb` beside them. Without it the round is not begun and writes
   nothing, and the log names the free space, the need and the reserve. It is then
   [tried again](../using/backup-restore.md#on-a-schedule) within the hour.
3. Writes `DIR/engram-<UTC moment>`, for example `engram-20261130T044000Z`. It is on the
   audit trail as the system's (`scheduled backup started`, then `finished` or `failed`)
   and in `SHOW BACKUP`.
4. Deletes complete backups past the newest `--backup-keep`, and incomplete ones older
   than the newest complete one. The round's own backup is always kept, and each deletion
   is logged. A failed round deletes only its own partial copy.

Size the volume for `--backup-keep` + 1 copies and the reserve, because a round copies
before it prunes. `DIR` may share the log's volume, and a full log volume stops the
server. That is what the reserve protects. The default reserve is judged at each round.

- The first round is due one period after the newest complete backup in `DIR`, and at once
  when there is none. A server restarted more often than the period still backs up once a
  period.
- `DIR` must be absolute, and neither inside the paged directory nor inside its log's own (`--wal-dir`). Beside them in one folder it may be. Only
  directories named as the schedule names them are ever touched.
- A backup is readable by the server's user alone (0700 and 0600 on Unix).

See [Backups on a schedule](../using/backup-restore.md#on-a-schedule). A paged store
served without authentication is backed up offline: stop the server and copy the whole
directory, with its `--wal-dir`. A `--data-dir` is backed up with the
[`backup` command](./cli-commands.md#backup).

## In the source

| What | Where |
|---|---|
| Reading the flags, the lock, the opens | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
| Placing the log | [`crates/engram-log/src`](https://github.com/dsamford/engram/tree/main/crates/engram-log/src): `place_wal` |
| Pacing | [`crates/engram-store/src/bulk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/bulk.rs): `DEFAULT_BACKGROUND_SYNC_BYTES` |
| The backup schedule's rules | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `backup_schedule_admitted` |
