# Files, the log and its matching

This page lists the files of a paged directory, explains how to keep the log on another disk, and says how a
start makes sure the log belongs to the segments. Read it before you copy, move or restore a directory. It is
a detail page of [paged mode](./paged-mode.md).

## The files

| File | What it is | If it is missing |
|---|---|---|
| `seg-<seq>.seg` | a spilled segment. **Data** | data is lost |
| `seg-<seq>-young-<first>.seg` | the output of a young merge. **Data** | data is lost |
| `seg-<seq>-full.seg` | the base: the output of a fold. **Data** | data is lost |
| `engram.wal` | the log: every write not yet in a segment. **Data** | the start is refused, if a log point was recorded |
| `engram.log-point` | where the log must start | a store without one accepts the log it finds, and writes one |
| `engram.wal-dir` | names the log's directory, when it is elsewhere | the log is looked for here |
| `engram.wal.released` | whose change-feed history was dropped | old change-feed positions are refused |
| `engram.wal.purge` | a [history purge](./commit-log-retention.md#history-purges) is owed | the purge would be forgotten |
| `idx-*.idx`, `index-sets.carry` | range indexes | rebuilt |
| `derived-*` | adjacency tables and memberships | rebuilt |
| `vec-*.egrx`, `rvec-*.egrx` | vector indexes | rebuilt |
| `warmset.tsv`, `warmset-carried.tsv` | names of property columns to warm | columns are built on first use |
| `*.tmp`, `*.segtmp`, `*.rewriting`, `*.rotating` | an unfinished write | nothing |

> **A start does not notice a missing segment file.** It serves the segments it finds, on an encrypted and on
> a plaintext store. Rows of the missing file read as absent, and if it held the names of labels and
> properties, queries find nothing in the other files either. Keep the files of a directory together, and
> restore a directory whole.

No file lists the segments that should be there. The log point records the newest commit the segments held,
and a start does not compare it with the segments it finds. What an operator can see is indirect:

| Sign | When it is there |
|---|---|
| `<n> segment(s) on disk` in the start's output is lower than the number of files there should be | always at the first start. Later starts also count what was sealed since |
| `derived sidecar REFUSED: it describes sealed set …` | the missing file held rows of a graph that has a [derived sidecar](./paged-mode-derived-sidecar.md). A compaction can cause the same line |
| `derived sidecar REFUSED and removed: its stamp …` | the missing file held the newest commits, at the first start only |
| none of the `REFUSED` lines | the graph has no derived sidecar, or the file held none of its rows |

[A missing segment file](../using/durability.md#a-missing-segment-file) says what to do.

`engram.wal`, `engram.wal.released` and `engram.wal.purge` are always in the log's directory. The server also
keeps a [directory lock](../using/durability.md#the-directory-lock) and, when encryption is on, key files.

Do not copy a directory while the server runs. Use
[`BACKUP STORE`](../using/backup-restore.md#runbook-a-paged-server).

## The log on another disk

Every commit waits for the log's sync, and that sync waits behind whatever else is queued on the same device:
spills, compactions and sidecars. `--wal-dir` puts the log on a device of its own:

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --wal-dir /fast/engram-log
```

The first start writes two marker files, before it creates the log:

- `engram.wal-dir` in the paged directory names the log directory;
- `engram.wal-owner` in the log directory names the paged directory.

Later starts are refused when:

| Situation | Why |
|---|---|
| `--wal-dir` is missing, or names another directory | the writes in the log would be left out |
| The log directory belongs to another paged directory | another store's writes would be replayed |
| The log directory holds a log and no owner marker | nobody can say whose it is |
| A log is still beside the segments | it is not moved for you |

**To move an existing log**, move its files and say whose log it is. A log moved without the owner marker is
refused, and the start's own message does not mention the marker.

1. Stop the server.
2. Move `engram.wal` and every file whose name begins with `engram.wal.` to the new directory. One of them can
   be a [purge that is still owed](./commit-log-retention.md#a-purge-is-not-forgotten).
3. Write the paged directory's absolute path to `engram.wal-owner` in the new directory.
4. Start with `--wal-dir`.

```sh
mv ./paged/engram.wal ./paged/engram.wal.* /fast/engram-log/
realpath ./paged > /fast/engram-log/engram.wal-owner
engram-server 127.0.0.1:7687 --paged-dir ./paged --wal-dir /fast/engram-log
```

Because each marker names a path, moving either directory afterwards needs its marker changed too. The log
directory is locked while the server runs, as the paged directory is.

The markers are plain text and are not signed. In a store encrypted at rest, a foreign log in a redirected
directory still fails its [beacon check](./commit-log-format.md#beacons). So a changed marker can hide the log
or bring back an older copy of it, and nothing else. Someone who can write the files can do that anyway. The
[audit trail](../using/security.md) is what shows it.

## How the log is matched to the segments

Segments and log can come from different backups, or from different stores. Replaying the wrong log would give
wrong data without an error. So each checkpoint records the **log point**: where the log must start for these
segments.

`engram.log-point` holds the sequence of the first record the log must have, the chain hash before it, and the
newest commit the segments held. It is authenticated with the store's key in an encrypted store, and hashed in
one that is not. It is synced *before* the log is shortened. A crash between the two leaves the longer log,
which still passes through the point.

A start reads the point before it reads any record:

```mermaid
flowchart TD
    A["read engram.log-point"] --> B{"is there one?"}
    B -->|no| C["accept the log, write a point"]
    B -->|damaged, or not signed with the store's keys| X["refuse"]
    B -->|yes| D{"is there a log file?"}
    D -->|no| X
    D -->|yes| E{"where does the log start?"}
    E -->|at the point, same hash| OK["replay"]
    E -->|before it| F{"does its chain pass through the point?"}
    F -->|yes| OK
    F -->|no| X
    E -->|after it| X
```

A refused start replays nothing. What each refusal usually means:

| The log | Likely cause |
|---|---|
| does not pass through the point | it is another store's log |
| starts after the point | it is from a later time than the segments. The writes between are in neither |
| does not reach the point, or is new and empty | it is an older copy, or the real log was lost |
| is not there | the log was lost |

The refusal names both files and the point. It also says when the log's directory is marked as another
store's.

**After running an older build.** A build that does not know about log points shortens the log and leaves the
point as it was. The log then starts after the point. If, and only if, such a build has run this store since,
delete `engram.log-point` and start again. The start cannot tell this case from another store's log, so it
does not guess.

## When the log is lost

> **`--accept-lost-log` loses data.** Every write committed after the last checkpoint that was not in a
> segment is gone. Restore from a backup if you have one.

If the log cannot be recovered, start once with the flag:

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --accept-lost-log
```

- A log that was found and holds any record is kept beside its place, as `engram.wal.set-aside-from-<record>`.
- A new empty log that starts at the point takes its place.
- The boot log says what was lost. A server with an audit trail records it (`lost log accepted`) before it
  serves anything.

The next start does not need the flag. It exists only on the command line. The configuration file refuses it,
so it cannot be left on by accident.

## In the source

| What | Where |
|---|---|
| Where the log lives, the markers | [`crates/engram-log/src/placement.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/placement.rs) (`place_wal`, `wal_path`) |
| The log point | [`crates/engram-log/src/point.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/point.rs) (`LogPoint`) |
| Refusals and the lost log | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`OpenPagedWalError`, `LogMismatch`, `LostLog`) |
| Tests | [`crates/engram-store/tests/a_paged_store_opens_only_over_the_log_its_segments_stand_on.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_paged_store_opens_only_over_the_log_its_segments_stand_on.rs) |
