# Property columns

When a query filters or aggregates one property over a whole label, the engine reads that property from every
member and keeps the result: a **property column**. The next query that needs it does not read the label
again. This page explains the cache's budget, how a column stays correct while the graph is written to, and
what makes it disappear. It is a detail page of [Derived structures](./derived-structures.md).

A column is the sorted `(node id, value)` pairs of one property over one label. When only "does the node have
it?" matters, it is just the sorted ids.

## The budget

The cache has a byte budget, by default a sixteenth of the memory, at most 1 GiB (`--prop-column-budget-mb`). Past it, the column that was used
longest ago is let go. A value takes 80
bytes, and text more: a column of numbers over 700,000 members is 56 MB.

**Is the budget large enough?** Compare two counters. If `engram_property_columns_let_go_for_room_total`
climbs beside `engram_property_columns_kept_total`, the columns your queries read do not fit. Raise the
budget: the [tuning guide](../reference/tuning.md#analytical-queries-read-the-same-properties-again) says how far.

On a server the budget belongs to the process and is divided between tenants:

- Each tenant with an open graph gets an equal share, and divides it between its graphs.
- The number of tenants used for the division moves in steps once it passes 16. Each step is about a sixteenth
  larger than the one before. It goes up to the first step that covers the tenants, and goes down only when
  they fall to three quarters of it. So a tenant that opens or closes a graph usually moves no other tenant's
  share.
- As a result a share may be up to a quarter below an exact division, and some of the budget may stay unused
  after tenants leave.

The adjacency budget is divided in the same way. The row budget uses the same tenant count, and each tenant's
share is whole on each of its graphs.

An encrypted property is never cached.

## When a column is current

A column is used when nothing relevant has changed since it was read.

| The property | Is current while |
|---|---|
| has a change log, because an index uses it | neither the label's members nor the property's values have changed |
| has no change log | the graph has committed **nothing** |
| was read while a commit landed | as if it had no change log |

The second row uses a count of this graph's own commits. If it used the store's clock, one tenant's writes
would throw away every other tenant's columns, and the time that cost them could be measured.

That row also means that any write to the graph retires a column of an unindexed property. If your workload
mixes writes with aggregates over unindexed properties, see the next section.

### Waiting for a commit

While one of the graph's commits is being published, its count cannot be read, and nothing is kept or served
against it. A read that finds a column in the cache waits for the commit, which takes microseconds, for at
most 4,096 yields. If another commit is then publishing, it waits again. It does this once for each 65,536
members of the column (`--prop-column-round-members`), at least once and at most four times, and then reads
the label. A failed wait costs about as much as reading a few thousand small members, so a small label is read
after one wait.

## Merging commits into a column

> This is the default. `--no-prop-column-restamp` turns it off: then no commit is carried, and a column goes out of use
> as [the table above](#when-a-column-is-current) says.
>
> The server keeps cached columns past a commit that didn't touch them. A write it can't account for retires every column.
> [What the tests cover](#what-the-tests-cover) names the ways of writing that were tried.

A commit carries columns past itself instead of retiring them.

| The commit | The column |
|---|---|
| touched neither its label nor its property | moves on. Nothing to do |
| wrote only rows no column is read from: dictionary, adjacency, guard, uniqueness and imported-identity rows | moves on |
| touched its label or its property | gets a **note** for each changed node |

The next use of the column **folds** the notes in. The work is then proportional to what changed, and not to
the label's size.

The diagram shows one commit and the next use of the column:

```mermaid
sequenceDiagram
    participant C as commit
    participant K as cached column
    participant Q as next query
    C->>K: note: node 42 changed, value attached
    Q->>K: use this column
    K->>K: take the notes
    K->>K: read the nodes whose value is not attached
    K->>K: merge
    K-->>Q: current column
```

### What a note carries

A note carries the node's new value when it is small, taken from the transaction's own buffer just before the
commit. The fold then reads no record, however large the record is.

The node is read again instead when:

- the value is larger than 256 bytes;
- the property is encrypted;
- the node joined or left the label;
- the statement was not allowed to read the node or the property.

### How a fold is written

A read takes the cache's lock to learn whether a column is current, so a fold must not hold it for long. For a column
that is not in the cache, a read usually takes no lock: a small table of counters, 2 KiB for each graph that keeps
columns, says that it is not there.

| the fold | how it is made | who may make it |
|---|---|---|
| up to 256 nodes, each already in the column or past its last, and no statement holds the column | in place, under the lock, in time that grows with the nodes and not the column | any reader |
| any other: more nodes, a removed value, a node that belongs before the last, no room left, or a column in use | a copy of the whole column, made with the lock let go and then swapped in. It holds the column twice meanwhile | only a statement that reads the whole label |

A seek, the ends of a hop or a walk over part of a label never copies a column. It reads its own nodes instead, and leaves
the fold to the next statement that reads the whole label. That statement makes at most two copies that new commits
leave behind, and then reads the label. The first fold after a start or a long pause usually needs the copy.

To append in place, a column keeps spare room: a 256th of its length, and at least 256 slots. The room is charged with it.

### Order

Two commits can finish recording in the opposite order from their timestamps. So each note carries its
commit's timestamp:

- of several notes for one node, the fold uses the one with the **highest** timestamp;
- a column remembers the highest timestamp it has folded. A note below it is not trusted, and its node is read
  again;
- no fold takes notes while a commit of the graph is publishing.

`engram_property_column_notes_read_again_past_the_folded_stamp_total` counts notes that arrived too late, and
should stay at 0. `engram_property_column_notes_older_than_the_held_note_total` counts notes passed over for a
newer one. `engram_commits_stepped_out_of_stamp_order_total` counts commits seen out of order. It is a
diagnostic and not an exact count.

### Columns still being read

Reading a large label takes time, and commits keep landing. Before its first read, the walk files a note for
each column it is about to read. Commits treat that like a cached column. When the walk ends, the column is
kept with the changed nodes pending, and its next use reads only those again.

### When a column is still retired

- Too many of the label's members have notes waiting. The bound depends on what a note carries:
  - **half** of the members, at most 262,144, where each note carries the new value and the cache's budget has room;
  - an **eighth** of the members where the fold must read the nodes. Reading the label is then as cheap. On a label so
    large that an eighth is more than 262,144, the eighth is the bound for both.
- One commit changed more than 65,536 nodes of the label or the property.
- The graph was written outside a transaction since the column was read.

A use folds up to eight times in each of its rounds, while each fold still finds new notes. If notes are still
arriving after its last round, the query reads the label.

`--no-prop-column-fold` turns the notes off. A commit that touches the column then retires it.

## Reading a label in turn

When the cache holds none of the columns a statement needs, the statement reads the whole label to gather them. By
default every such statement does this for itself, so several can read one label at the same time.

`--gathers-in-turn`, off by default, changes that:

- A column is gathered once, and the statements that want it wait. If the one that gathers is stopped, its work is kept
  for those that wait.
- At most half the engine workers wait at once. A statement past them gathers for itself.
- The gathers in flight are held to an estimated sixteenth of the memory ceiling together. One that is larger runs alone,
  and small ones pass.

A statement that waited says so on its [slow-statement line](../reference/observability-tracing.md#slow-statements).

## What the tests cover

A test asks the same questions before and after a write and an unrelated commit, and compares the answers with those of a server
that caches no columns. It does so for:

- `SET`, `REMOVE`, `= {…}` and `+= {…}`, `CREATE`, `MERGE`, `FOREACH`, `DELETE` and `DETACH DELETE`, and labels added and removed;
- writes to relationships alone;
- transactions, rollbacks and refused statements;
- `CALL { } IN TRANSACTIONS`, `LOAD CSV` and `--bulk-ingest`;
- a uniqueness constraint and an index that are made, written under and dropped;
- a follower's replay, also one delivered twice;
- a second database, written beside the home, dropped and made again;
- a property that is encrypted and decrypted again, and one whose key is turned. An encrypted property has no cached column, so
  while the key turns it is its neighbour's column that is checked.

Another test writes at random while columns are read.

**Not covered:** an algorithm that writes its result, constraints other than uniqueness, full-text and vector indexes, and the
destruction of a property's key. `engram-server import` and `restore` run without a server, so no cached column exists then.

## In the source

| What | Where |
|---|---|
| The cache, notes and folds | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`PropColumn`, `PROP_COLUMN_BUDGET_BYTES`, `INDEX_TAGS_THAT_LEAVE_COLUMNS`, `FOLD_IDS_PER_TOKEN`, `FOLDS_BEFORE_A_WALK`), [`columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs) |
| Asking without the lock | [`crates/engram-graph/src/held_columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/held_columns.rs) (`HeldColumns`) |
| Dividing the budget | [`crates/engram-server/src/resident.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/resident.rs) |
| Tests | [`crates/engram-graph/tests/property_column_cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/property_column_cache.rs), [`crates/engram-graph/tests/a_cached_column_answers_as_a_walk_under_random_writes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_cached_column_answers_as_a_walk_under_random_writes.rs), [`crates/engram-graph/tests/a_cached_column_folds_the_commits_that_touch_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_cached_column_folds_the_commits_that_touch_it.rs), [`crates/engram-graph/tests/a_note_older_than_what_its_column_folded_is_read_again.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_note_older_than_what_its_column_folded_is_read_again.rs), [`crates/engram-graph/tests/a_restamped_column_is_not_revived_by_a_direct_write.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_restamped_column_is_not_revived_by_a_direct_write.rs) |
