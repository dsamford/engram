# Derived structures

A graph keeps many structures that are computed from its rows: adjacency tables, label memberships, indexes,
cached property columns. They make reads fast. Each one is a cache, and is correct only while its source has
not changed. This page explains the one mechanism that keeps them correct. Read it if a first query is slow,
if writes stall now and then, or before you add a cache to the engine.

## The short version

- Every structure has a **source**: a label's members, a property's values, the relationships of one type.
- Each source has a **change log** in memory. Every commit appends what it changed.
- A structure is a **snapshot** with a stamp: it holds every change up to that commit timestamp.
- A reader that finds the snapshot behind applies the missing changes and publishes the result for others.
- Only when the log no longer reaches back far enough is the structure **rebuilt** from the store.
- A background pass does the same work ahead of the readers.

The diagram shows how a commit reaches a query through a change log:

```mermaid
flowchart LR
    W["commit"] --> R["rows"]
    W --> L["change log of each source"]
    R -->|build| S["snapshot, stamped"]
    L -->|catch up| S
    S --> Q["queries"]
    P["maintenance pass"] -->|catch up, fold, rebuild| S
```

## The three mistakes the design prevents

1. **Checking the wrong clock.** A cache that compares itself with the store's commit clock is thrown away by
   every write, related or not. Here each structure compares its stamp with the last change **to its own
   source**.
2. **Copying to catch up.** Applying five changes must not copy a million entries. A snapshot is a large
   shared base and a small overlay.
3. **Losing a change.** If the first reader consumed the log, a second reader would miss the entries. An old,
   slow build could also replace a newer snapshot. Readers never consume the log, and an older snapshot can
   never replace a newer one.

## The parts

| Part | What it does |
|---|---|
| `ChangeLog` | the ordered changes of one source, each with a commit timestamp. Its **epoch** is the newest one |
| `Slot` | holds the current snapshot. Publishing is **monotone**: a snapshot replaces one with a lower stamp, never one with a higher stamp |
| `SingleFlight` | lets one thread build a structure while others wait for it. One per slot, so building one structure does not hold up another |
| Snapshot | an immutable base plus an overlay of changes. The overlay is **folded** into a new base when it passes a threshold |

## What you will notice as an operator

Structures catch up when they are first needed. A burst of writes with nobody reading would leave the whole
bill to the next reader. Four things keep it small:

1. **The startup warm.** Structures are built, or [adopted from a file](./paged-mode-derived-sidecar.md),
   before the server accepts connections. Full-text indexes and property columns are built just after, on a
   thread of their own.
2. **The maintenance pass** catches them up every few seconds, and after 8,192 commit timestamps.
3. **The pass has a budget**, so it cannot itself become the stall.
4. **A full log keeps its newest half**, so an idle index catches up instead of rebuilding.

Before a planned stop, run [`CALL engram.checkpoint()`](./paged-mode-spill-compaction.md#the-checkpoint) on a
paged server.

**Nothing here is authoritative except the rows.** Every structure can be thrown away and rebuilt. The worst
outcome of losing one is a slow query.

## The detail pages

| Page | Answers |
|---|---|
| [How a snapshot stays correct](./derived-structures-rule.md) | What exactly does a reader do? Why can a snapshot never hide a missing row? What is the write fence? How long is a change log? |
| [The catalogue](./derived-structures-catalogue.md) | Which structures exist? What does each hold, and which rule keeps it current? |
| [Property columns](./derived-structures-property-columns.md) | How are cached columns kept current, and how do commits merge into them? |
| [The maintenance pass](./derived-structures-refresh.md) | How is background work shared between tenants? Who builds and who folds? |
| [Indexes](./indexes.md) | the index-shaped structures |

## In the source

| What | Where |
|---|---|
| Logs, slots, guards, membership views | [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs) (`ChangeLog`, `Slot`, `SingleFlight`, `MembersView`) |
| The caches and their catch-ups | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`Graph`) |
| Tests | [`crates/engram-graph/tests/derived_structures.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/derived_structures.rs), [`crates/engram-graph/tests/a_session_reads_its_own_commit_in_every_cached_structure.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_session_reads_its_own_commit_in_every_cached_structure.rs) |
