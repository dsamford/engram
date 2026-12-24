# The derived sidecar

The derived sidecar keeps a graph's adjacency tables and label memberships across a restart. Without it, a
start of a large graph walks every relationship before traversals are fast. This page explains when the file
is written, when a start uses it, and why it is refused when it is. It is a detail page of
[paged mode](./paged-mode.md). [Sidecars](./paged-mode-sidecars.md) covers what all sidecars share.

The danger with this file is specific. A table that lacks a few relationships gives a *wrong* answer, not a
slow one. Every rule below exists so that a file which might be short of a row is never used.

## The file

`derived-<prefix>.dsc` holds one record for each adjacency table and each membership, a list of the segments
it was written over, a table of contents, and a footer. Each record has its own hash. The reader checks and
publishes **one record at a time**, so adopting a file needs memory for one table and not for the whole file.

The file's **stamp** is a commit timestamp. Its records hold every change of the graph up to the stamp.

## At a start

The diagram shows what a start does with the file:

```mermaid
flowchart TD
    A["remove every graph's file stamped after the store's clock"] --> B["open this graph's file"]
    B --> C{"checks pass?"}
    C -->|no| X["refuse, build what is needed"]
    C -->|yes| D["find the graph's rows newer than the stamp"]
    D --> E["put them in the change logs"]
    E --> F["publish each record at the stamp"]
    F --> G["warm: catch up from the logs, build what is missing"]
```

The start adopts first and warms second. The warm builds whatever is missing, so the other order would build
everything and then read the file.

Rows newer than the stamp are written to the [change logs](./derived-structures.md) before any table is
published. Every adopted table is then simply *behind*, and catches up like any other.

### Which files are adopted

| The file was written over | Adopted when |
|---|---|
| the graph's segments as they are now | always |
| the segments the start found, before it sealed what it replayed from the log | no compaction has run in this process |
| the inputs of a fold that stopped between its rename and its cleanup | the same. The output holds what the inputs held |
| an older set of the graph's segments | every segment in it still stands, and no more than 2 million keys of one kind were written since (`OLDER_SET_CATCH_UP_KEYS_MAX`) |

A segment *stands* when it is still there, or is inside a young merge's output, or is inside a fold's output
that was given nothing newer than the stamp. For an older set the start says:

```text
[engram-graph] derived sidecar of an older sealed set, <set>, adopted: its <n> segment(s) stand, and the bases are caught up over what was sealed or merged since it was written
```

**Why a compaction matters.** A merge can drop a delete together with the row it deleted. Afterwards nothing
in the segments shows that the row is gone, but the file still has it. So:

- the server starts no compaction until the default graph's file has been adopted;
- once a compaction has finished in this process, files written over the segments the start found are refused;
- the adoption reads the segment list again after it has collected the newer rows, and refuses if it changed.

### Why a file is refused

| Reason | Why it matters |
|---|---|
| A segment it names holds rows of the graph newer than the stamp | those rows would be in no table and no log |
| The stamp is after the clock the store opened at | a crash lost commits the file describes |
| Damaged, unfinished, another graph's, an older format, not signed with the graph's key | nothing in it can be trusted |
| Too much was written since | building is cheaper |

The first check uses each segment's newest commit, over all tenants. A segment that mixes this graph's rows
with another tenant's newer ones therefore refuses the file too. That costs a rebuild and never an answer.

**A file from the future is removed, not only refused.** The restarted store will give out those timestamps
again. Once its clock passed the stamp, nothing would show that the file describes a different history. So
before a start commits anything, it checks every graph's file in the directory and removes each one stamped
after its clock. A file that cannot be removed is renamed to `derived-<prefix>.dscrefused`. If that fails too,
or the directory cannot be listed or synced, the start **fails** and names the file.

### The membership of every node

`MATCH (n)` reads a membership of all nodes. It is built from node records and stored as a record kind of its
own. It is adopted only when it holds every node that the file's other records mention. Files from earlier
builds stored it as a label's membership, which could lack nodes that have no label. That record is left out,
and the membership is built on first use.

### What the warm does

- It keeps every adopted table that is current, and catches up one that is behind.
- It walks the relationships of one direction only when that direction's untyped table is missing or cannot be
  caught up. That walk also builds the typed tables that are missing.
- A typed table that cannot be caught up is dropped. Its rows are read from the untyped table until the
  background thread has built it.
- A direction with no relationships gets no table.

- It takes the count store from the structures it holds: a label's count is the length of its membership, and
  relationships are counted in one pass over an adjacency table. It walks the store only for a part that no current
  structure covers. The `warmed in` line says which parts were walked.
- It leaves full-text indexes and property columns until [the server accepts connections](./indexes-text.md).

**When memory is short.** If the process is at or past 80% of the memory ceiling, the warm keeps what was
adopted, takes the count store, and tries the declared range and composite indexes within the memory limit.
It leaves adjacency tables, memberships the file did not hold, and trigram, vector and sparse indexes to the
first query that needs them. The `warmed in` line counts them as `left to readers past the build line`.

## When the file is written

| Writer | When |
|---|---|
| The maintenance tick | the graph is **quiet**: its segments did not change since the last look, and it committed nothing since the last tick |
| `CALL engram.checkpoint()` | always |
| A [fold](./paged-mode-spill-compaction.md#compaction) | when it ends. A young merge writes none, because the file stays valid across it |
| A start | once the server answers, if it adopted a file written over different segments than it now has, and only if it warmed its caches |

The last row matters after a crash. Such a start **owes** a file, and the boot log says so:
`derived bases owed for the sealed set this start stands on`. The maintenance thread writes it in the background:

1. For the first 600 seconds, it writes under the rules of any tick: the graph must be quiet.
2. After that it writes on any calm tick, quiet or not. A busy graph would otherwise never get its file. This write
   takes the tables that are current at one moment, and does not stop for later commits. Tables that are behind are
   left out, for the next start to build.
3. That second kind of write may hold a table twice for a while, so it starts only below 80% of the memory ceiling.
   Above it, the log says once that the file the start owes `waits for memory`.

Until the file is written, the adopted one stays. If the server is killed first, the next start adopts that one again
and catches up. The line `derived bases persisted … after the server began answering` says how long the write took.

A start that adopted nothing owes nothing, and its first quiet tick writes the file. A server that keeps crashing
before that tick therefore builds everything at every start.

### What makes a file safe to write

- **The log is synced first**, up to the stamp, so a crash cannot undo a commit the file describes. If the
  sync fails, no file is written. A store with no log writes one only while none of the graph's rows are in
  the tail.
- **Every table is checked for being current** before the first byte is written.
- **The stamp is the newest commit of this graph's own rows**, so other tenants' commits cannot put it ahead
  of what a restart recovers.
- **One writer at a time for each file.** A lock covers the check, the write and the rename, and adoption
  takes the same lock. A tick that fires during a slow adoption waits, sees that the file is current, and does
  nothing. Other graphs are not held up, except that the tick runs only one such write in a directory at a
  time.

### Busy graphs

The file can be gigabytes, and is written at the
[background rate](./paged-mode-spill-compaction.md#how-compaction-is-kept-from-slowing-writes).

- A tick's write **stops** at the first commit of that graph. The next try waits 5 seconds, then twice as long
  each time, up to 30 minutes. A finished file or a restart resets the wait.
- A checkpoint's write does not stop for commits. They are in the log, and the next start applies them. It
  does stop when the graph's rows are sealed meanwhile. It leaves out tables that are behind and tables that
  memory has no room to write.
- When only the number of tables has grown, the file is rewritten at most once in 600 seconds. A checkpoint
  ignores this pause, and so does a change in the segments.
- While the [memory reclaim](./indexes-memory.md#under-memory-pressure) is working, a tick waits up to five
  minutes. The file a start owes waits too. If the warm ran short of memory, the file is written again once more
  tables have been built.

### Tables that memory pressure let go of

A new file carries over, byte for byte, each record of the previous file whose table is no longer in memory
and has not changed since. The next start then still gets it. One that has changed is left out.

### After a fold

A finished fold writes whatever is **published and current**, like a tick does. That can be more than the
tables its own merge built, because queries may have built or repaired others meanwhile.

Only when it cannot do that does it write the tables from its merge, stamped at the merge. It writes nothing
when that file would be refused by the next start: when a newer segment or a newer row of the graph exists, or
when none of the merge's tables was used.

## In the source

| What | Where |
|---|---|
| The file format | [`crates/engram-graph/src/derived_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived_sidecar.rs) (`SidecarReader`, `sidecar_path`) |
| Writing, adopting, refusing | [`crates/engram-graph/src/merge_derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/merge_derived.rs) (`Graph::try_adopt_derived_sidecar`, `Graph::persist_derived_at_stop_within`, `OLDER_SET_CATCH_UP_KEYS_MAX`) |
| The start's order | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) |
| Tests | [`crates/engram-graph/tests/a_sidecar_of_an_older_set_is_adopted_over_what_followed_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_sidecar_of_an_older_set_is_adopted_over_what_followed_it.rs), [`crates/engram-graph/tests/persisted_derived_bases.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/persisted_derived_bases.rs), [`crates/engram-graph/tests/a_derived_sidecar_renamed_to_another_graph_is_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_derived_sidecar_renamed_to_another_graph_is_refused.rs), [`crates/engram-graph/tests/what_the_reclaim_let_go_of_stays_in_the_derived_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/what_the_reclaim_let_go_of_stays_in_the_derived_sidecar.rs) |
