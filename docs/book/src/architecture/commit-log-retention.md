# Checkpoints, retention and purges

The log would grow for ever if nothing shortened it. This page covers the three things that do: a checkpoint
of the file, a release of the copy in memory, and a purge of history that must not be kept. It is a detail
page of [the commit log](./commit-log.md).

| | Shortens | When | Loses |
|---|---|---|---|
| Checkpoint | the file, in paged mode | after each spill | nothing: the rows are in segment files |
| Release | the copy in memory | when the maintenance pass runs | change-feed history past the window you keep |
| Purge | both | after a shred, a dropped namespace, and the other events below | superseded versions, on purpose |

## Checkpoints

A paged store writes its sealed segments to files, and after that the log records behind those segments are no
longer needed for recovery. `Store::checkpoint_wal(seq)` replaces the file with a shorter one that starts at
`seq`.

1. Make everything appended so far durable.
2. Record, beside the segments, the point the new file will start at: see
   [How the log is matched to the segments](./paged-mode-files.md#how-the-log-is-matched-to-the-segments).
3. Write a new file holding the records from `seq` on, with the anchor for that point. Sync it.
4. Rename it over the old one, and sync the directory.
5. Switch group commit to the new file.

A crash at any step leaves either the old file or the new one, whole. Steps 3 to 5 happen under the same
latches as an append and a group sync, so no write can be synced on the wrong file. The boundary is always
moved back to the start of a commit.

Every spill the server runs is followed by a checkpoint: at boot, on the maintenance thread, and in
`CALL engram.checkpoint()`. Two cases delay one:

- **A failure.** It is reported, and it does not endanger any write. The file keeps its old records and grows
  until a later checkpoint succeeds.
- **A running backup** of a paged store. The checkpoint is taken after the backup lets go.

A log under `--data-dir` is the whole history and is never checkpointed.

## The log in memory

The store keeps the records it appended in memory as well, about **150 bytes per version**. The maintenance
pass releases them when it compacts, purges, or checkpoints the file.

| Flag | Keeps |
|---|---|
| neither | nothing past the last release |
| `--cdc-retain N` | the last N records |
| `--keep-full-log` | everything |

What is kept is the window a change-feed consumer can resume in. A release happens only between commits.

**A release affects all tenants, and each is told only of its own loss.** For each tenant, the log notes the
commit time of the newest record it released, 16 bytes a tenant. A change-feed position is refused only when
one of that graph's own changes after it is gone.

This survives a restart. Each checkpoint writes the same notes to `engram.wal.released`, bound to the file's
anchor. The file is authenticated with the log's beacon key in an encrypted store and hashed in one that is
not. If it is missing, does not match the log or does not verify, every tenant's positions before the file's
start are refused. A position is never answered short.

## History purges

Deleting data normally leaves older versions in the log and the segments. A **history purge** removes them. It
is asked for by:

- a [shred](../using/encryption-deletion.md#deleting-a-tenant) of a tenant, or a dropped namespace;
- a shred of an encrypted column, the encryption of existing values, or a reseal under a new key;
- the keying of uniqueness markers when a directory becomes encrypted.

### What a purge does

The diagram follows one purge from the request to its end:

```mermaid
flowchart TD
    A["purge asked: engram.wal.purge written and synced"] --> B["maintenance pass compacts every segment"]
    B --> C{"where is the log?"}
    C -->|data directory| D["rewrite engram.wal without purged records"]
    C -->|paged| E["checkpoint the file, rewrite the window in memory"]
    D --> F{"did a pin hold old versions?"}
    E --> F
    F -->|yes| G["purge stays owed, tried again"]
    F -->|no| H["remove engram.wal.purge"]
```

### Rewriting a data directory's log

`Store::purge_log_history` keeps a record when the store still holds the version it wrote, tombstones
included, and the tenant and namespace were not dropped.

- Kept payloads are copied byte for byte, so an encrypted value stays under the key it had.
- Records are numbered and chained again from the start, so **the log's last hash changes**. Compare a
  published head only with a head published after the purge.
- `continues` bits and beacons are made again for the new chain.
- The new file is written beside the log as `engram.wal.rewriting` and renamed over it. A crash leaves the old
  log whole, and the next rewrite overwrites the leftover.
- Most of the work holds no latch. Records appended meanwhile are added at the end, while writers wait.
- The old file is checked against the store's own chain as it is read. A file that is not the log this store
  wrote is refused.
- No compaction runs during the rewrite. A log with nothing to drop is left as it was.

### The history floor

After a rewrite the log holds only the newest version of each key below some point. The header records that
point as the **history floor**, and the file's version becomes 3. Below the floor:

- a point-in-time view, a restore to that time, and an export as of that time are refused, before and after a
  restart;
- a change-feed position at or below it is refused.

A backup carries the floor in its manifest and its log. A build that does not know the floor refuses a version
3 file.

### Rewriting the window in memory

A paged store's window below its checkpoint, and the whole log of a store with no file, exist only in memory.
`Store::purge_log_window` applies the same rule there. The kept records are renumbered up against the end of
the window, so every later record keeps its number and hash. A tenant that lost a node's or relationship's
record has its earlier change-feed positions refused. Others keep their window. If the purge's compaction did
not run, the whole window is released.

### A purge is not forgotten

- The request is written to `engram.wal.purge`, with its directory synced, before the call that asked returns.
  A start that finds the file asks for the purge again.
- The file names up to 16 graphs, and is at most 526 bytes. Past that it says `every`, so many tenants asking
  at once do not rewrite it each time. A file that is cut short, or that an older build wrote, is read as
  every graph.
- A caller that deletes in batches records the purge as owed **before** its first delete commits, and asks for
  it when it finishes or fails.
- A pass that fails is tried again after a wait that starts at one maintenance tick and doubles.

**An open snapshot delays a purge.** A transaction, a point-in-time view or a running scan that began before
the purge's deletes keeps the old versions alive. The pass then leaves the purge owed and starts again when
the pin is gone. From the moment a purge is asked, no new point-in-time view is allowed below its deletes, so
new readers cannot delay it further. Rows of a shredded tenant or a dropped namespace are removed at once
whatever is pinned.

## In the source

| What | Where |
|---|---|
| Rotation, release, rewrite | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) (`Wal::rotate`, `CommitLog::truncate_below`, `LogRewrite`) |
| The release notes | [`crates/engram-log/src/released.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/released.rs) (`ReleaseStamps`) |
| The window rewrite | [`crates/engram-log/src/window.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/window.rs) (`WindowRewrite`) |
| Checkpoints and purges | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::checkpoint_wal`, `Store::purge_log_history`, `Store::purge_log_window`, `Store::history_purge_done`, `OwedPurge`) |
| Tests | [`crates/engram-store/tests/a_failed_checkpoint_is_owed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_failed_checkpoint_is_owed.rs), [`crates/engram-store/tests/a_restart_keeps_whose_records_a_checkpoint_released.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_restart_keeps_whose_records_a_checkpoint_released.rs), [`crates/engram-log/tests/rewrite.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/rewrite.rs), [`crates/engram-log/tests/a_window_rewrite_keeps_the_chain_and_what_follows_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/a_window_rewrite_keeps_the_chain_and_what_follows_it.rs) |
