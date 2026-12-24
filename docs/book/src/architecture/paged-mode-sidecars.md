# Sidecars

A **sidecar** is a file beside the segments that holds something the server could rebuild from the data: an
index, an adjacency table. It makes the next start faster. This page says what each kind holds, when it is
written, and when a start refuses one. It is a detail page of [paged mode](./paged-mode.md).

**Losing a sidecar costs time and never an answer.** The rows are always the authority. You can delete any
sidecar while the server is stopped.

## The kinds

| Kind | File | Holds | Written |
|---|---|---|---|
| Range index | `idx-<realm><ns>-<property>-<label>.idx` | one declared range index, for one label and property | when the store is quiet, once an hour beside writes, and at a clean stop |
| Derived | `derived-<prefix>.dsc` | adjacency tables and label memberships of one graph | when the graph is quiet, by a checkpoint, after a fold |
| Vector index | `vec-<realm><ns>-<hash of the name>.egrx`, `rvec-...` for relationships | an index's vectors, filter columns and search graph | when the store is quiet, and by a checkpoint |
| Property working set | `warmset.tsv`, `warmset-carried.tsv` | the **names** of the property columns that statements asked for, in the default graph | on the memory report's cycle |
| Sought indexes | `seeks.tsv` | the **names** of the undeclared indexes that statements sought, in the default graph. Only with `--index-build-thread` | with the property working set |

Full-text, sparse and trigram indexes have no sidecar. A start builds the declared ones in memory again, the
full-text ones [once it accepts connections](./indexes-text.md).

The property working set is written while the server runs, because a server is not always stopped cleanly. The
next start builds the columns it names, so the first query that filters on one of them does not have to.

- `warmset.tsv` names the columns that were in memory. `warmset-carried.tsv` names those that statements asked for
  and that were missing at that moment, as a write removes a column until it is next read. A column that no statement
  asks for during two starts in a row is dropped from the list.
- The start builds them **after** it accepts connections and after the full-text indexes, one label at a time. A label
  is read once for all its columns, as far as they fit in the column cache. Labels whose columns recent statements asked
  for come first, then those with the fewest nodes to read for each column.
- A query that needs a column while it is being built reads the rows. With `--gathers-in-turn` it waits for the column.
- A column is built only into free room of the column cache, so nothing is let go of for it. Building pauses while
  other work reads from disk, and stops at 80% of the memory ceiling.
- One line that begins `property working set after listening:` says how many were built, and why any were left out.

[The derived sidecar](./paged-mode-derived-sidecar.md) and
[the vector index's file](./indexes-vector.md#persistence) have their own pages. The rest of this page is
about what they share, and about range indexes.

## How a sidecar is trusted

```mermaid
flowchart TD
    A["sidecar found"] --> B{"written for this graph?"}
    B -->|no| X["refused: rebuild from the rows"]
    B -->|yes| C{"are its segments still there?"}
    C -->|no| X
    C -->|yes| D{"older than the store's clock?"}
    D -->|no| X
    D -->|yes| E["adopted, then caught up"]
```

A sidecar must describe **this** graph, and data the store still has. The check has three parts.

### It belongs to this graph

| | Store encrypted at rest | Store not encrypted |
|---|---|---|
| Range index | encrypted, and bound to its name, its segments and its graph | carries a hash of the same things |
| Derived | its table of contents is signed with the graph's key | the table of contents is hashed with the graph's prefix |
| Vector index | each record is encrypted and bound to its place | each record is hashed with its place |

A file renamed or copied from another graph is refused. In a store that is **not** encrypted, the check is a
plain hash. It catches a file that was moved or damaged. It does not catch one that someone changed and hashed
again.

In an encrypted store, a range index file that is not encrypted is refused and **deleted**, because it is a
property's values in sorted order.

### It describes segments the store still has

A **sealed set** is the list of segments that hold any of a graph's keys, each by its number and its newest
commit. A sidecar records the set it was written over.

The set belongs to one graph. A segment that holds only other tenants' rows is not in it, so other tenants'
writes never make a graph's sidecar stale. A seal of the graph's own rows changes the set. So does a
compaction, and so does a directory restored from an older copy.

### It is not newer than the store

A sidecar stamped later than the clock the store opened at describes commits that a crash lost. It is refused
and removed, before the start commits anything.

## Adopting a range index

A file is read when the store opens, and becomes the index when a query or the startup warm first needs it.
What was written since the file is then applied.

| The file's set | What happens |
|---|---|
| is the graph's set now, or the set the start found in the directory | adopted. Rows written outside those segments are read again and applied |
| is one the graph has left, and every segment in it still stands | adopted, as long as catching up costs less than building |
| was carried over by a compaction | adopted |
| anything else | refused, and the index is built |

A segment *stands* when it is still there, or is inside a young merge's output, or is inside a fold's output
that was given nothing newer than the file.

The limit on catching up compares measured costs: the number of the label's members times the cost to build
one, against the number of changed nodes times the cost to read one again (`range_sidecar_catch_up_bound`). Only nodes
that the index or its label holds are counted, so writes to other labels do not make a file useless.

- The memory for catching up is reserved like any [index build](./indexes-memory.md). If it cannot be had, the
  index is built instead.
- Entries are checked to be in order as they are read. A file with an entry out of order, or twice, is
  refused.
- A point-in-time view uses a file only when the view is at or after the moment the file describes.
- A copy that was read at the open and is not needed any more, because its index was built or it can no longer
  be adopted, is dropped from memory on a maintenance tick.

### Compaction carries the files over

A compaction rewrites the segments, so it changes every graph's set. It keeps the newest version of every row,
though, so the files still describe the data. It records that in `index-sets.carry`, and the next start
accepts them. In an encrypted store each graph's part of this record is encrypted. An unencrypted record is
refused and removed there.

A compaction does not carry the files of a graph that is owed a history purge, whose rows it dropped, or that
sealed new rows during the merge.

## Writing range index files

Only **declared** indexes are written, one file for each label and property. Each holds the index as a seek
reads it. A declared index that nothing has built yet is built for the file, within the memory limits.

Files are written on a maintenance tick when the store is **quiet**. That means either the tail holds rows
that did not change across the tick, or the graph's sealed set did not move and it committed nothing for a
whole tick. A read-only store reaches the second state.

A graph that is written to all the time is never quiet. So its files are written beside the writes too:

- each file once an hour (`--range-sidecar-every-secs`), but not in the first ten minutes after a start;
- at the next calm tick after a full compaction merged the segments a file names, since no start could load that file.

The log is synced first, so such a file never holds a commit that a crash could lose.

**A clean stop writes the files the next start would refuse.** It does this last, when all data is safe, largest first,
for at most sixty seconds. See [Restarting](../using/operations.md#restarting).

On a quiet store, a tick writes only a file that is missing, that describes a set the graph has left, or that no start would
adopt. After that an idle store reads and writes nothing.

- If a build does not fit in memory, it is tried again when room may have appeared.
- If writing fails, it is tried less and less often: the second failure in a row skips one tick, the third
  skips three, then doubling to an hour of ticks. Each failure is logged as
  `[engram-server] index sidecar write failed: …`.

### When a range index file is removed

| Event | Removed |
|---|---|
| `DROP INDEX` commits | its file, unless another declared range index covers the same label and property |
| A property is encrypted | every file over that property |
| A tenant is shredded | its files |
| A start finds a file whose index is no longer declared, or whose property is now encrypted | that file |
| A start finds a file stamped after the store's clock | that file |
| A start finds a file with an old name that does not name its graph (`idx-<token>.idx`) | that file |

A file that was being written when one of these happened is checked again once it is in place.

An index that an earlier build wrote over **all** nodes that carry a property
(`idx-<realm><ns>-<property>.idx`) is still adopted, cut down to each label's members. Once every declared
label has a file of its own it is removed, and the server says so:

```text
[engram-graph] retired 1 partition-wide range-index sidecar(s) an earlier build wrote in realm 1 namespace 1:
each declared label over the property has a file of its own
```

## When a file is refused

The server always says why. A silent refusal would look the same as a file that was never written, and the
only sign would be a slow start.

| Reason | Meaning |
|---|---|
| Present but unreadable | damaged, unfinished, another graph's, an older format, or not signed with the graph's key |
| Of a set the graph has moved past | see the table above |
| Naming a segment with newer rows | the segment was sealed while the file was made |
| Stamped above the store's clock | commits it describes were lost |
| More was written since than catching up is worth | the index is built |

**Older formats are refused on purpose.** An index or table that an earlier build saved may lack a node or a
relationship, and nothing in the file says so. The first start after such an upgrade rebuilds them, and the
next quiet tick writes current files. If the server restarts before that tick, it rebuilds again. The open
reports how many range index files it met, on a line that starts `range-index sidecars at the open:`.

`Store::remove_index_files_ahead_of_its_clock` removes only regular files that have the exact name and the
marker of a file this store writes. A tool that opens the directory without its log removes nothing.

## In the source

| What | Where |
|---|---|
| Reading and writing range index files | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::write_scoped_index_sidecar`, `IndexSidecarsAtOpen`, `Store::sealed_set_id_within`) |
| Carrying files over a compaction | [`crates/engram-store/src/index_carry.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index_carry.rs) (`CARRY_FILE`) |
| Adopting them | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`range_sidecar_catch_up_bound`, `RANGE_SIDECAR_BUILD_NS_PER_MEMBER`) |
| Vector index files | [`crates/engram-graph/src/retrieval_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/retrieval_sidecar.rs) |
| Tests | [`crates/engram-graph/tests/a_range_index_file_of_an_older_set_is_adopted_over_what_followed_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_range_index_file_of_an_older_set_is_adopted_over_what_followed_it.rs), [`crates/engram-graph/tests/a_sidecar_goes_with_its_index_its_encryption_and_its_realm.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_sidecar_goes_with_its_index_its_encryption_and_its_realm.rs), [`crates/engram-graph/tests/a_compaction_carries_its_range_index_sidecars_to_the_set_it_leaves.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_compaction_carries_its_range_index_sidecars_to_the_set_it_leaves.rs), [`crates/engram-store/tests/an_open_says_what_it_did_with_each_range_index_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/an_open_says_what_it_did_with_each_range_index_sidecar.rs) |
