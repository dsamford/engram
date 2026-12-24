# Seeks

A **seek** finds a pattern's starting nodes from an index instead of walking the label. This page says which
predicates can be sought, and when the engine decides a walk is better. Read it when an index you created
seems to be ignored. It is a detail page of [Indexes](./indexes.md).

## Why an index is not used

The diagram shows the decision for one starting node:

```mermaid
flowchart TD
    A["equality, list or range on a property"] --> B{"exactly a uniqueness constraint's properties?"}
    B -->|yes| M["read the marker"]
    B -->|no| C{"label has 512 nodes or more?"}
    C -->|no| W["walk the label"]
    C -->|yes| D["probe the index"]
    D --> E{"few enough matches?"}
    E -->|yes| S["read the matches"]
    E -->|no| W
```

Most of the time one of these is the reason:

| Rule | Limit |
|---|---|
| The label is small | under 512 nodes no index is asked |
| Too many nodes match | the label must be more than 16 times as large as the number of matches |
| Too many nodes match in absolute terms | more than 2,048 matches |

Walking a label reads one property from a compact column. A seek reads each matching node. Past these limits
the walk is faster. A query that is answered from cached columns can accept more matches, because it does not
read each node.

**The walk is always available.** The decision is made while the statement runs, with the real number of
matches. A wrong estimate costs one comparison.

`EXPLAIN` shows the plan: see [the planner](planner-explain.md#seeing-the-plan). `--no-property-seek` turns seeks
off, for comparison.

## What can be sought

Assume range indexes on `Person.email` and `Person.age`.

| Predicate | Sought |
|---|---|
| `(p:Person {email: $e})`, `WHERE p.email = $e` | yes |
| `WHERE p.email IN $list` | yes, once for each value |
| `WHERE p.email = 'a' OR p.email = 'b'` | yes, when **every** branch fixes the same declared property |
| `WHERE p.email STARTS WITH 'a'` | yes |
| `WHERE p.age >= 18 AND p.age < 65` | yes, as one range |
| `WHERE p.email = q.contact`, where `q` is already bound | yes, once for each row, when the property has an index or a uniqueness constraint |
| `WHERE p.email CONTAINS 'x'`, `ENDS WITH`, `=~` | by a [trigram index](./indexes-text.md#trigram-indexes) only |
| `WHERE NOT p.email = 'a'`, `<>` | no |
| `WHERE p.tags = ['x', 'y']` | no. A list is compared whole |
| `WHERE p.email = null` | nothing equals null. The answer is empty, and the label is not read |

A numeric range is sought only when the index holds no values of the other number type. An index over both
integers and floats has them in two sorted runs, and one range would miss some.

`(p:Person {email: null})` matches nothing, and the label is not read. A value that cannot be computed is left
to the `WHERE`.

### Which predicate is chosen

A [uniqueness or node key constraint](./indexes.md#constraint-markers) is asked first, when the `WHERE` or the map
gives a value for each of its properties. A constraint on one property also answers a list.

After that, a **declared** index always wins over an undeclared one, wherever it stands in the `WHERE`. In
`WHERE p.email IN $list AND p.nickname = $n`, the seek uses `email`, and no index is built for `nickname`.

### Properties you did not declare

A property with no declared index can still be sought:

1. from an index over the whole partition, if one is already there;
2. if the label holds an eighth of the partition or less, from an index on that label, built at first use;
3. otherwise, from an index over the partition, built from every node.

The statement that needs the index builds it, and others that need the same one wait. If that statement is stopped, its
work is lost and the next one begins again. So over a large label, clients that give up early may never get the index.
There are two remedies:

- **Declare the index.** This is the better one. A declared index is also saved to a file for the next start.
- **Start the server with `--index-build-thread`**, which is off by default. A thread then builds each undeclared index of
  more than 50,000 records, and the build goes on when the statement is stopped. At most half the engine workers wait
  at once; a statement past them reads its label. The names are kept in `seeks.tsv`, and the next start builds those
  indexes again once it serves. A name that no statement sought during two starts in a row is dropped.

These indexes are the first to go when memory is short. A property that is compared with a value from the row
is never sought without a declared index or a uniqueness constraint. The label is then scanned once for each row.

### Patterns without a label

```cypher
MATCH (d) WHERE d.id = $id AND (d:Book OR d:Article) RETURN d;
```

The `WHERE` says that `d` is a `Book` or an `Article`. The engine seeks each label's index and joins the
results. A label's uniqueness constraint serves as well as an index. A label with no nodes adds nothing, and one
under 512 nodes adds all its members. A label over that size with neither is walked, and the others are still sought.

Every node of the partition is read only when the `WHERE` does not imply a label, for example when one branch
of the `OR` names none.

Writing statements follow the same rules: see
[How a writing statement finds its rows](./write-path-statements.md).

## Seeks and conflicts

Under [precision locking](../using/transactions-isolation.md#conditions-that-are-recorded), a seek records what it
looked for. If another transaction meanwhile creates a node that matches, the commit is refused and the
statement runs again. A pattern without a label records one predicate for each label it could be. When a
transaction may record no more predicates, the engine walks instead, which records more.

> **A restricted session can notice a hidden node this way.** The predicate also covers labels the session may
> not see. If another transaction creates a matching node under a hidden label, the session's commit is
> refused. That is a faint sign that such a node exists. The seek itself never returns it.

## In the source

| What | Where |
|---|---|
| The limits | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`PROPERTY_SEEK_MIN_LABEL`, `PROPERTY_SEEK_SELECTIVITY`, `PROPERTY_SEEK_MAX_PROBE`) |
| Finding and choosing candidates | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) (`seek_candidates`, `best_declared_seek_kind`) |
| Tests | [`crates/engram-graph/tests/a_disjunction_of_equalities_seeks_its_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_disjunction_of_equalities_seeks_its_index.rs), [`crates/engram-graph/tests/a_numeric_range_on_a_declared_key_seeks_within_its_class.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_numeric_range_on_a_declared_key_seeks_within_its_class.rs), [`crates/engram-graph/tests/a_keys_range_bounds_are_sought_as_one_window.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_keys_range_bounds_are_sought_as_one_window.rs), [`crates/engram-graph/tests/a_start_with_no_label_is_found_from_the_labels_its_where_implies.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_start_with_no_label_is_found_from_the_labels_its_where_implies.rs), [`crates/engram-graph/tests/a_start_whose_map_holds_a_null_reads_nothing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_start_whose_map_holds_a_null_reads_nothing.rs) |
