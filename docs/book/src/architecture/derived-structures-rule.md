# How a snapshot stays correct

Every [derived structure](./derived-structures.md) is a snapshot that says which commits it holds. This page
explains what a reader does when the snapshot is behind, and why a snapshot can never claim a change it does
not hold. Read it before you change a cache or add one. It uses the terms *change log*, *epoch*, *slot* and
*stamp* from the hub page.

## How a reader gets a current snapshot

The diagram shows what a reader does with a snapshot:

```mermaid
flowchart TD
    A["load the snapshot"] --> B{"stamp at or past the source's epoch?"}
    B -->|yes| C["use it. No lock"]
    B -->|no| D{"does the log reach back to the stamp?"}
    D -->|yes| E["take the newer entries, apply them, publish"]
    D -->|no| F["load again. Did someone publish?"]
    F -->|yes| B
    F -->|no| G["wait for the build guard, check again"]
    G -->|still too old| H["build from the store, publish"]
    G -->|the log reaches it now| E
```

After waiting for the guard, a reader checks three cases and not two: the snapshot is current, the log reaches
it, or it must build. The middle case is common. A snapshot that was just built is stamped below the epoch
whenever a writer was in flight, and needs a small catch-up and no second build.

## Why a snapshot never claims a change it lacks

A stamp says "I hold everything up to here". A stamp that is too high would hide a missing row for ever,
because no later reader would look for it. Three rules prevent that.

| Rule | Prevents | Enforced in |
|---|---|---|
| A catch-up reads the log's epoch **in the same critical section** in which it takes the entries | a change recorded between the two reads | `ChangeLog::delta_since`, and the callers that take the log's lock |
| A build reads its stamp **before** it scans | a row committed during the scan, which the scan may have passed | each build |
| Every publish is lowered below all writers in flight | the case below | `Graph::fenced` |

### The write fence

A writer commits its rows, and only then records its log entry. In between, another writer can commit later
and record first. A reader that caught up at that moment would stamp itself past the first writer's change
without holding it.

So each writer registers the visible clock **before its first row** and unregisters **after its last log
entry**. A publish is clamped to the lowest registered clock. The snapshot is then stamped too low at worst,
and the next catch-up applies the entry.

**Only the stamp is lowered, not what is read.** A catch-up that has to read rows, such as a document's text,
reads them as they stand now. What it holds may be newer than its stamp. Those rows are in the log above the
stamp, so the next catch-up reads them again, which does no harm. Reading at the lowered stamp instead would
hide a session's own finished commit from its next query.

A structure with several sources looks at each of their logs in turn. It takes the newest of their epochs,
held down to what its first look can vouch for.

**If the rule is ever broken, the log fails closed.** An entry stamped at or below a point that a published
snapshot was already pruned to would mean a snapshot lacks it. The log then drops its entries, counts the
event in `engram_store_change_logs_poisoned_total`, and the snapshot is withdrawn and rebuilt.

A snapshot built while a statement was refused a row it may not see is never published.

## The change log

- **Writers only append.** A commit records the entries its transaction would have made, at its commit
  timestamp.
- **Entries are dropped only behind a published snapshot**, and for the slowest of the structures that use the
  log.
- **A full log drops its oldest half**, and raises its floor to the last dropped entry. A snapshot inside the
  kept half still catches up. An older one rebuilds. A log never hands out a list with a gap.
- **Readers do not hold up writers.** Entries are kept in sealed chunks of 128. A catch-up takes handles to
  the chunks and a copy of the newest few entries, releases the lock, and reads them afterwards.

| Log | Most entries |
|---|---|
| Label membership | 65,536 |
| Property values | one for each 8 rows of the largest index that uses it, between 16,384 and 524,288 |
| Adjacency, per type and direction | 262,144 |

The property log grows with its index because a log is worth keeping as long as it is cheaper than the rebuild
it saves. Encrypting a property or shredding a tenant removes its log at once. A catch-up that had already
taken entries finishes its own statement, and its result is kept by no cache.

## Folding

A fold turns base plus overlay into a new base. It changes the layout and not the content, so the stamp stays
the same. It therefore replaces the exact snapshot it started from, compared by **identity** and not by stamp.
If that snapshot was withdrawn meanwhile, the fold is discarded.

Folds copy a lot, so readers normally leave them to background threads: see
[The maintenance pass](./derived-structures-refresh.md).

## In the source

| What | Where |
|---|---|
| The log, the slot, the guard | [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs) (`ChangeLog`, `LogDelta`, `Slot`, `SingleFlight`, `CHANGE_LOG_CHUNK`) |
| The fence and the logs' sizes | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`Graph::fence`, `Graph::fenced`, `LABEL_LOG_CAP`, `ADJ_LOG_CAP`, `prop_log_cap_for`) |
| Tests | [`crates/engram-graph/tests/derived_refresh_concurrent.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/derived_refresh_concurrent.rs), [`crates/engram-graph/tests/derived_refresh_fenced_accounting.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/derived_refresh_fenced_accounting.rs), [`crates/engram-graph/tests/a_log_overflow_keeps_its_newest_half.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_log_overflow_keeps_its_newest_half.rs), [`crates/engram-graph/tests/a_structure_kept_across_a_commit_that_records_late_answers_as_the_records.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_structure_kept_across_a_commit_that_records_late_answers_as_the_records.rs) |
