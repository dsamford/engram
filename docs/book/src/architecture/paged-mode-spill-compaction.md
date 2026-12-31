# Spilling, compaction and checkpoints

This page covers the background writes of a paged store: writing a sealed segment to a file, merging files,
and `CALL engram.checkpoint()`. Read it to tune compaction, to plan disk space, or to understand a pause. It
is a detail page of [paged mode](./paged-mode.md).

## Spilling

A **spill** writes every sealed segment that is still in memory to its own file. It happens at boot before the
server accepts connections, on the maintenance thread after each seal, and in a checkpoint. The log is
[checkpointed](./commit-log-retention.md#checkpoints) behind it each time.

1. Take the swap latch, list the segments to write, release it.
2. Write each one to a temporary file, sync it, rename it, sync the directory.
3. Take the swap latch, replace each segment in memory by the one that reads its file, release it.

The latch is not held while writing. A seal needs that latch while it holds every writer out, so a spill that
kept it would stop all writes until it finished.

If a compaction absorbed a segment while it was being spilled, the new file is removed.

## Compaction

Without merging, a read would ask more and more segments. A paged store keeps two tiers:

- the **base**: the output of the newest full compaction;
- the **young** segments: everything sealed after it.

The diagram shows how the server picks between a young merge and a fold, which merges everything:

```mermaid
flowchart TD
    A["something asks for a compaction"] --> B{"history purge or many tombstones?"}
    B -->|yes| F["fold: everything into a new base"]
    B -->|no| C{"is there a base?"}
    C -->|no| F
    C -->|yes| D{"young bytes at least 25% of the base?"}
    D -->|yes| F
    D -->|no| E{"two or more young segments?"}
    E -->|yes| Y["young merge: young segments only"]
    E -->|no| N["nothing"]
```

| | Young merge | Fold |
|---|---|---|
| Writes | the young segments' size | the whole store's size |
| Output | `seg-<seq>-young-<first>.seg` | `seg-<seq>-full.seg` |
| Superseded versions | dropped | dropped |
| Tombstones | kept, since the base may hold the row | dropped |
| Rows of a shredded tenant or dropped namespace | kept, for the same reason | dropped |
| Builds [adjacency tables and memberships](#a-fold-also-builds-derived-structures) | no | yes |

A fold is expensive: at SF3 it writes about 14 GB to absorb well under 1 GB of new data. Tiers make it rare.
`--compact-fold-percent` sets the share, 25 by default. `0` folds every time.

### What asks for a compaction

| Trigger | Setting |
|---|---|
| Number of segments, also while the store is only read | `--compact-after`, 8 |
| Tombstones | more than 0.2 of the versions, with at least 4,096 versions |
| Time since the last one | `--compact-every`, off by default |
| A history purge | [see there](./commit-log-retention.md#history-purges) |

`--compact-every S` acts only while the store has more than one segment. Within a process it counts from the
start of the last compaction. At a start it counts from the time the newest compaction output was last
written, so a restart does not make it due. A store never compacted, or last compacted longer ago than `S`, is
compacted soon after the start.

### Beside a backup

This applies where [the backup directory](../using/backup-restore.md#on-a-schedule) is on the store's volume. A compaction is put
off if it would leave too little room for a backup:

- the reserve (`--backup-reserve-mb`), when a scheduled round is due within the hour;
- the reserve and the copy, while a backup runs, a `BACKUP STORE` included.

An urgent compaction goes ahead: one for a history purge, one of a store with four times `--compact-after` segments, or one
put off for three hours. The log says so. A backup waits for a compaction that runs, so the two never wait for each other.

### When none starts

No compaction starts while the server is still warming its caches or adopting its sidecars, or once it has
begun to close.

The log names what started each one and which kind it is:

```text
[engram-server] t=<unix ms> paged compaction started by <what>, <which>: <n> segment(s), <n> young of <n> MB above a base of <size>, tombstones <ratio> of <n> version(s), the last <when>
```

`<which>` is `a young merge` or `a fold`. `<when>` is `<n> s ago`, or `before this process, or never`.

### How compaction is kept from slowing writes

Every commit waits for the log's sync. If that sync queues behind gigabytes of compaction output on the same
disk, every client waits.

| Measure | Setting | Effect |
|---|---|---|
| The output is streamed and synced in pieces | `--background-sync-mb`, 32 MiB | the log's sync waits behind at most one piece |
| The output is paced | `--background-write-mb-per-sec`, 64 MB/s. `0` removes the limit | the disk keeps room for the log |
| The merge has its own thread | `--no-background-compaction` turns this off | spills and seals continue beside it |

The pace also covers spills and the [derived sidecar](./paged-mode-derived-sidecar.md) (4.87 GB at SF3). A
spilled segment is small, so it is synced once at its end. Unpaced, a merge writes as fast as the volume takes
it (225 to 318 MB/s on the bench volume). A slower pace makes a compaction take longer, and young segments
wait longer to be merged. When the server closes, the pace is lifted so the close does not wait.

To take these writes out of the log's way completely, put the log on another disk: see
[The log on another disk](./paged-mode-files.md#the-log-on-another-disk).

### Disk space

The output is written whole before the inputs are deleted, so a fold needs about the store's size again. The
server checks the volume first and **declines** when there is not enough:

- needed: what the merge will write, plus a tenth of that. The extra is at least the same size again for a
  small store, up to 1 GiB, and never under 64 MiB;
- a declined compaction is tried again after a wait that doubles from one maintenance tick to 15 minutes;
- the first ten declines and every thousandth are logged, and
  `engram_server_compactions_declined_for_room_total` counts all;
- a declined **history purge** is also counted by `engram_server_history_purges_declined_for_room_total`.
  **What it was asked to remove stays in the files until there is room**;
- if the free space cannot be read, the compaction runs.

The check sees the volume and not the machine under it. Snapshots taken below the volume can keep the deleted
inputs' space, so on such storage every fold can grow the disk by about the store's size until the old
snapshot goes.

`engram_store_compaction_written_bytes_total` counts the bytes written, and
`engram_store_compaction_last_output_bytes` gives the last output's size.

### Memory used by a merge

The merge works through the key space in chunks. It holds the segments that are still in memory, one chunk of
rows, and the output's filter. A chunk is 64 block boundaries, or fewer once one has held more than 64 MiB.
`engram_store_compaction_merge_held_bytes` shows it while the merge runs.

A fold also holds a second copy of the adjacency tables and memberships it builds. Both are reserved against
the memory ceiling before the merge starts, and appear under `building` on the memory line. If the copies
would pass 80% of the ceiling, the compaction builds none and logs a warning. Readers then bring the existing
structures up to date themselves.

### A fold also builds derived structures

A fold reads every adjacency and label row in key order, and that order is exactly the layout of an
[adjacency table](./derived-structures-catalogue.md#adjacency-tables). So it builds the adjacency tables and
label memberships that are in use as it goes, instead of leaving them to a separate scan.

- A young merge builds nothing, because it sees only part of the rows.
- The membership of *every* node, used by `MATCH (n)`, is not built here. It comes from node records and not
  from label rows.
- Between folds, structures are kept up to date from their [change logs](./derived-structures.md).

### What a crash leaves

The output is written as a `.segtmp` file, synced, and renamed, and the directory is synced. Only then is it
used, and only after that are the inputs deleted.

| Crash | The next start |
|---|---|
| While writing | removes the unfinished `seg-*.segtmp` or `seg-*.tmp` |
| After the rename, before the inputs are deleted | uses the output, and removes the inputs without serving them |

The name says what an output replaces. A `-full` file replaces every segment with a lower number. A
`-young-<first>` file replaces the segments from `<first>` up to its own number. Serving an old input beside
the output would bring back rows that the merge had already dropped.

A file whose name carries an impossible number is refused by name before anything is removed, so a planted
file name cannot make a start delete good segments.

## What an open learns from the files

The log may no longer hold old commits, so a start sets two things from the segment files:

- the **commit clock** goes past the newest commit any file covers, so no timestamp is given out twice. A
  compaction's output records the newest commit it was *given*, even if that was a delete it then dropped;
- the **line for reading the past** goes to the newest commit a compaction covered. A point-in-time view below
  it is refused.

The line can move at a restart. It moves up when something held the compaction back in the old process, so a
view that worked before may be refused after. It moves down when commits had not been sealed yet.

**Files from an earlier build.** A `-full` file from an early build of this release, or any file in an older
format, does not say what its merge was given. A start that finds one moves the clock 2^40 timestamps past the
newest version in the file and logs a warning that names the directory. No view from before that start is
served. The next fold writes a file that records it properly.

## The checkpoint

`CALL engram.checkpoint()` prepares a server for a stop. Run it before a graceful stop, so the next start
replays nothing and rebuilds little:

```cypher
CALL engram.checkpoint();
```

| Step | Runs |
|---|---|
| 1. Seal the tail | always |
| 2. Spill every segment, and checkpoint the log | always |
| 3. Bring derived structures up to date, up to 64 passes | only with memory to spare |
| 4. Warm: build adjacency tables that are missing | only with memory to spare |
| 5. Write the [derived sidecar](./paged-mode-derived-sidecar.md) | always |
| 6. Write the vector indexes not written yet | only with memory to spare |

*Memory to spare* means that the process is at or below **half** the memory ceiling. With no ceiling, these
steps always run. They build new structures while the old ones are still in use.

Above that line the checkpoint logs that it skipped them, and **repairs** instead. It brings each adjacency
table and membership that is behind up to date from its change log, the untyped adjacency tables first, and
builds nothing new. It leaves out a structure whose log no longer reaches back far enough, that changed too
much, or whose repair would cost as much as the table. It stops at 80% of the ceiling or at the statement's
own stop. The log says what it repaired and what it left, by reason.

Step 5 writes the structures that are current at one moment, and leaves out any whose writing would need more
than half the memory left under the ceiling. The next start builds those. Writes to the graph may continue
while it runs. They are in the log, and the next start applies them.

A compaction that is still running when the checkpoint ends replaces segments the file names. When it
finishes, it writes the file again for the segments it leaves.

A server without `--paged-dir` refuses the procedure.

## In the source

| What | Where |
|---|---|
| Spilling | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::spill_sealed_into_report`) |
| Merging | [`crates/engram-store/src/compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/compact_paged.rs) (`Store::compact_paged_observed`, `Store::compact_paged_young`) |
| Which merge, room, pace | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) (`paged_compaction_kind`, `compaction_margin`, `derived_drain_has_headroom`), [`crates/engram-store/src/bulk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/bulk.rs) (`BulkWrite`) |
| Opening a directory | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::open_paged_dir_with`, `UNRECORDED_MERGE_MARGIN`) |
| Tests | [`crates/engram-store/tests/a_young_merge_writes_its_segments_and_leaves_the_base.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_young_merge_writes_its_segments_and_leaves_the_base.rs), [`crates/engram-store/tests/a_size_tiered_merges_segment_is_read_and_served_by_the_open.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_size_tiered_merges_segment_is_read_and_served_by_the_open.rs), [`crates/engram-server/tests/compaction_cadence.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/compaction_cadence.rs), [`crates/engram-server/tests/the_checkpoint_drain_needs_headroom.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_checkpoint_drain_needs_headroom.rs) |
