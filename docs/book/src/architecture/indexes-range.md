# Range and composite indexes

A range index keeps the values of one property, sorted, with the node that holds each. It answers equality and `IN` for
every kind of value but vectors, ranges for numbers, strings, dates and times, and prefixes for strings. It also gives the
first page of an `ORDER BY`. A composite index answers equality on its first two properties or more.
This page explains how they are built, updated and folded. It is a detail page of [Indexes](./indexes.md).
[Seeks](./indexes-seeks.md) says when a query uses one.

```cypher
CREATE INDEX person_age FOR (p:Person) ON (p.age);
CREATE INDEX person_name FOR (p:Person) ON (p.last, p.first);
```

## The structure

An index is a sorted **base** and a small **overlay** of what changed since. Reads consult both.

```mermaid
flowchart LR
    Q["read"] --> O["overlay: added and withdrawn entries"]
    Q --> B["base: sorted chunks"]
    L["change log"] -->|catch up| O
    O -->|fold| B
```

- The base is cut into **chunks** of about 4,096 entries. Each chunk is shared on its own between one snapshot
  and the next.
- The overlay holds added entries and withdrawn ones.
- A value the index cannot order, such as a list, is left out and counted. The index then knows that it is
  incomplete.

Because values live here, in memory or in a [sidecar](./paged-mode-sidecars.md), no property value ever
appears in a [key of the store](./key-encoding.md#no-property-value-in-a-key).

### One index for each label

`Person.id` and `Company.id` have separate indexes. With one shared index, a lookup of person 7 would also
find company 7 and every other `id` 7, and would have to read and drop each. `--no-label-scoped-indexes`
shares them, for comparison.

A node is in the index while it carries the label. Adding or removing a label writes a log entry for each of
the node's properties, so each index takes the node in or out.

## How a write reaches the index

Each write to an indexed property records the node, its old and new value, the commit timestamp, the version
it replaced, and the node's labels before and after. When the index is next used, it reads the new entries and
works out, for each node, which entry to withdraw and which to add.

**By key.** Normally the index knows the exact entry it holds for the node. It withdraws that one, and a later
fold touches only the chunks involved. The entry it holds is:

- the newest entry the snapshot already applied for the node, if it applied one above its own stamp; otherwise
- the old value of the node's first write after the stamp. This is trusted only when that write replaced a
  version whose writer had finished recording.

The entry it should hold is the node's write with the highest **commit** timestamp, whatever order the entries
were logged in.

**By node.** When the held entry cannot be proven, the index withdraws the node wherever it is, and the next
fold has to read the whole base to find it. This happens for a node:

- written over a commit that was visible but still recording;
- written by bulk ingest;
- written while the index was being built.

| Counter | Counts |
|---|---|
| `engram_range_nodes_carried_by_key_total` | nodes handled by key |
| `engram_range_nodes_carried_by_body_total` | nodes handled by node |
| `engram_range_keyed_catch_ups_redone_total` | catch-ups by key that did not match and were done again by node |

Neither way rebuilds the index.

## Folding

A fold merges the overlay into the base. It rebuilds the chunks the overlay falls in and shares the others. It
reads the whole base only while withdrawals by node are waiting.

**Queries do not fold.** A query that catches up an index publishes base plus overlay and goes on. A
background thread, `range-fold`, folds.

| Setting or limit | Value |
|---|---|
| Overlay size at which a fold is due | 4,096 entries (`--range-fold-at`) |
| Entries merged in one step | 8,000,000 |
| Overlay size at which a query folds after all | 16 times the first |

- The thread takes the index furthest past the limit first, one for each graph at a time, step after step
  until it is done. At SF10 the 29M-entry `Message.id` index is four steps.
- Each visit to a graph folds the indexes that were due when it began, once each. Under constant writes an
  index is due again at once, and waits for the next visit. An index that is past half the queries' limit may
  be folded in between.
- Each tenant's folds run on one thread at a time, from a pool, so one tenant's long fold does not hold up
  another's.
- The fold works on the snapshot it took. When it is done, it applies what was logged meanwhile and publishes.
  If the index was rebuilt or replaced meanwhile, the fold is discarded.

The limit for queries bounds the overlay where no thread runs. An embedded graph has no `range-fold` thread,
and its maintenance pass takes one step each time. `--no-range-fold-thread` gives a server that behaviour.
`--no-deferred-range-fold` makes queries fold.

| Counter | Counts | Costs |
|---|---|---|
| `idx_builds` | full builds | the whole label |
| `idx_catchups` | catch-ups | the changes |
| `idx_folds` | all folds | the touched chunks, or the base |
| `idx_folds_reader` | folds made by a query | the same, on a client's time |
| `idx_folds_maint` | folds made in the background | the same, off it |

If `idx_folds_reader` grows, the background folds are not keeping up.

## Building

A build walks the label's members, reads the property of each, sorts the entries and cuts the base into
chunks. An index over a label that no node has ever carried is not built, and a seek of it answers empty.

The build reserves memory before it starts and can be declined: see [Indexes and memory](./indexes-memory.md).
It stops, and publishes nothing, when its statement is stopped or times out. Only one query builds an index.
Others wait for it.

## Composite indexes

A composite index is **computed from the range indexes** of its properties. Their entries are joined by node
into one key per node. That needs no read of the store.

```cypher
MATCH (p:Person {last: 'Berg', first: 'Kari'}) RETURN p;
```

- **Every node that has the first property is in it**, whatever kind its values are, also one that lacks the others.
  `--composites-of-strings-alone` keeps only nodes whose values are all strings, and then every property must be given.
- **It answers `=` on its first two properties or more**, and the first page of an `ORDER BY` over the next.
- **The widest one wins.** When several declared composites fit a lookup, the one with the most properties is
  used, and ties are broken the same way every time. If that one cannot be built, the next narrower one is
  used, and the remaining properties are checked on each candidate.
  `engram_seeks_served_by_a_narrower_composite_total` counts that.

### Keeping a composite current

It looks at its component indexes' change logs:

| Since its stamp | Done |
|---|---|
| no node of its label was written | it is still current |
| up to an eighth of its entries, and at least 4,096, of its label's nodes were written | each node's record is read once, and its entry replaced (`engram_composites_carried_their_label_written_total`) |
| more nodes, or more log entries than the composite holds (at least 4,096), or the logs no longer reach back | computed again from the component indexes |

The change logs keep what a composite still needs, even when another index over the same property has already caught up.

**A statement that only reads brings a composite current once**, at its first lookup, and answers all its rows from that.
A steady writer therefore cannot make it do the work again for each row. The rule covers a statement outside any
transaction that can write. A statement that writes, `MERGE` included, asks at each row.
`engram_composite_bytes_held_by_statements` shows what statements hold this way.

A composite is stamped before its components are read, so a write that lands during the computation is picked
up next time. `engram_composite_carries_held_below_their_logs_total` counts updates that a writer in flight
held below their logs' stamp.

## In the source

| What | Where |
|---|---|
| The index, its chunks and folds | [`crates/engram-store/src/index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index.rs) (`RangeIndex`, `FoldJob`, `CHUNK_ENTRIES`, `RangeIndex::with_keyed_changes`) |
| Catch-ups, composites, the fold's steps | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`RANGE_FOLD_STEP_ROWS`, `COMPOSITE_CARRY_MAX_NODES`, `composite_key_bytes`) |
| Tests | [`crates/engram-graph/tests/a_reading_statement_holds_its_composite_for_all_its_rows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_reading_statement_holds_its_composite_for_all_its_rows.rs), [`crates/engram-graph/tests/a_range_index_catches_up_by_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_range_index_catches_up_by_key.rs), [`crates/engram-graph/tests/a_reader_does_not_fold_the_index_base.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_reader_does_not_fold_the_index_base.rs), [`crates/engram-store/tests/a_keyed_fold_touches_only_the_chunks_its_overlay_falls_in.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_keyed_fold_touches_only_the_chunks_its_overlay_falls_in.rs), [`crates/engram-graph/tests/a_composite_carries_its_own_labels_writes_without_a_derivation.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_composite_carries_its_own_labels_writes_without_a_derivation.rs), [`crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs) |
