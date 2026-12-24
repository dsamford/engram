# The maintenance pass

The maintenance pass keeps [derived structures](./derived-structures.md) current in the background, so queries
do not have to. This page explains when it runs, how much it does each time, how tenants share it, and which
flags change it. Read it if writes or first queries stall periodically, or if you run many tenants.

## When it runs

| Trigger | Setting |
|---|---|
| Every maintenance tick | `--maintenance-tick-secs`, 5 seconds |
| After a number of commit timestamps | `--refresh-after-writes`, 8,192. A write statement is about three |

`--no-derived-refresh` turns it off. The next reader then does the work. That can suit a load that only
writes, with nobody reading until it ends. Otherwise leave it on.

## What it does for a graph

The diagram shows the order of the work:

```mermaid
flowchart TD
    A["pass over one tenant's graph"] --> B["price each stale table"]
    B --> C["repair adjacency, cheapest first, within the row budget"]
    C --> D["memberships: catch up from the log, or rebuild one"]
    D --> E["fold memberships that readers left"]
    E --> F["vector indexes, from what is left"]
```

| Work | Measured in | Limit |
|---|---|---|
| Repairing adjacency tables | rows read | `--refresh-pass-rows`, 250,000 for the whole pass. `0` is no limit |
| Catching up memberships | log entries | 262,144 for a tenant's pass, when several tenants are open |
| Rebuilding a structure | whole structures | one for each tenant and pass |

Work that does not fit is **delayed and not dropped**. The structure is still behind at the next pass, and
stays correct meanwhile, because a reader that needs it catches it up.

**It hardly holds up writers.** The pass takes a log's lock only to take the entries, and does the rest after
releasing it. Holding the lock while it worked would stop every commit that records into that log. On Linux, a
waiting writer would also stop every new reader.

### Sharing rows between tables

Half of the rows are kept for memberships that need them. When none does, adjacency takes them all.

Stale tables share the budget from the cheapest up. Each takes what it needs or an even part of what is left,
whichever is smaller. A table with a large backlog then gets the remainder, and small tables are never
starved. A repair that is cut short is published at the last timestamp it holds completely.

An adjacency table that would need a full **rebuild** is not rebuilt by the pass. A
[fold](./paged-mode-spill-compaction.md#a-fold-also-builds-derived-structures) or a reader's request to the
build thread does that.

## Sharing between tenants

- **Every tenant is sure of an equal share of rows**, divided between its graphs. A tenant with many graphs is
  sure of no more than a tenant with one.
- **Tenants that need less go first.** Equal ones take turns, and so do a tenant's graphs. A backlog is
  therefore never ahead of a tenant that needs little.
- **Unused rows are passed on** to the tenants, and to the sibling graphs, that still want some.

Three things can leave rows unused while someone still wants them: what the last tenant leaves, a write that
arrives after the prices were read, and passes that run at the same time.

**Membership catch-ups** read no rows. They are limited by entries only while graphs of more than one tenant
are open. The server's own shared namespaces count as one tenant. A tenant alone on a server has no such
limit. One that ran out is run again as soon as a thread is free, starting with the label it stopped at.

**Vector indexes** use the same limits. A build, or a fold of pending changes, takes the tenant's one rebuild.
A catch-up takes entries. One that is larger than the entries left counts as a rebuild.

### Threads

Each tenant's pass runs on a thread of the **maintenance pool**, and a tenant never has two at once. The pool
starts at least two and at most four threads (a quarter of the CPUs), as tenants need them. A tenant whose
pass takes long holds one thread, and the others go on. When there are more tenants than threads, they take
turns in the order they fell due.

Rows are passed on only within one round of passes, to a pass that starts after the giver has finished.

## Folding for readers

A reader that catches up a structure leaves the overlay in place, because folding it would delay that query.
Background threads fold it:

| Structure | Folded by | A reader folds only past |
|---|---|---|
| Adjacency table | the pass | 16 times `--adj-overlay-fold` |
| Label membership | the pass. It counts as the tenant's one rebuild | 16 times 4,096 |
| Range index | the [`range-fold` thread](./indexes-range.md#folding) | 16 times `--range-fold-at` |

The readers' limit matters where no pass runs, such as an embedded graph or `--no-derived-refresh`. Without it
an overlay could grow without end.

## The comparison flags

Each of these switches one rule off, to measure what it is worth. None is meant for production.
[The CLI reference](../reference/cli.md) describes each.

| Rule | Flag |
|---|---|
| Share the row budget between stale tables | `--no-bounded-derived-repair` |
| Do not charge memberships for rows | `--no-unmetered-members-catch-up` |
| Give adjacency the whole budget when memberships need none | `--no-adjacency-takes-unneeded-membership-half` |
| Price repairs from the logs' lengths | `--no-cheap-repair-pricing` |
| Let the pass fold adjacency overlays | `--no-deferred-reader-fold` |
| Let the pass fold memberships | `--no-deferred-members-fold` |
| Let a background thread fold range indexes | `--no-deferred-range-fold` |
| Fold range indexes without a break on that thread | `--no-range-fold-thread` |
| Limit a tenant's membership catch-ups | `--no-catch-up-allowance` |
| Run each tenant on the maintenance pool | `--no-split-maintenance` |

## Pricing

A repair is priced from the lengths of its change logs while they hold no more than 4,096 entries since the
table was built. Past that, the pass walks the changed nodes, and uses the result again while nothing new is
written to the table. A table that would be rebuilt is priced at no rows, because the pass spends none on it.

## In the source

| What | Where |
|---|---|
| The pass, its shares and its pool | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs) (`REBUILDS_PER_REALM_PER_PASS`, `CATCH_UP_ENTRIES_PER_REALM_PER_PASS`) |
| Repairs, pricing, folds | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`ADJ_DEFERRED_FOLD_CEILING`, `READER_FOLD_FACTOR`) |
| Tests | [`crates/engram-graph/tests/derived_refresh_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/derived_refresh_budget.rs), [`crates/engram-graph/tests/refresh_budget_conserves_work.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/refresh_budget_conserves_work.rs), [`crates/engram-graph/tests/a_busy_realm_does_not_shrink_another_realms_row_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_busy_realm_does_not_shrink_another_realms_row_budget.rs), [`crates/engram-server/tests/maintenance_refresh.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/maintenance_refresh.rs), [`crates/engram-server/tests/the_refresh_must_not_queue_behind_a_compaction.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_refresh_must_not_queue_behind_a_compaction.rs) |
