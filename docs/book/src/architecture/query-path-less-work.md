# How queries avoid work

Engram looks for a way to read less before it runs a query. This page shows the ways it takes by itself, with a query each one helps,
and when it does not apply. You need no setting for any of them.

| Your query | What Engram does |
|---|---|
| [the first page of a sort, behind a hop](#the-first-page-behind-a-hop) | keeps only the page, or walks an index until the page is full |
| [several steps with conditions](#conditions-as-early-as-possible) | tests each condition as soon as what it reads is known |
| [a hop to a few nodes](#a-hop-to-a-few-nodes) | starts at those nodes, not at the many |
| [`IN` with a collected list](#a-list-that-is-only-tested-with-in) | makes the list first, and plans the rest over it |
| [`IN` with a long list](#in-with-a-long-list) | looks each value up in the sorted list |
| [conditions over many nodes](#conditions-in-batches) | tests nodes in batches |
| [`DISTINCT` and joins of many rows](#distinct-rows-and-joins) | sorts the keys |
| [any of these beside a writer](#beside-a-writer) | keeps cached columns, and waits briefly for a commit |

Some ways are chosen by the form of the query. Where a way could cost more than the ordinary one, Engram counts what each would read and
takes the cheaper. The rows are the same either way, and with an `ORDER BY` so is their order. [`EXPLAIN` and `PROFILE`](./planner-explain.md) show the plan.

## The first page behind a hop

```cypher
MATCH (p:Person {id: $id})-[:KNOWS]->(friend)<-[:HAS_CREATOR]-(m:Message)
RETURN friend.name, m.text, m.sentAt
ORDER BY m.sentAt DESC LIMIT 20
```

The friends may have written a million messages, and you want 20. Engram takes one of two ways, whichever costs less:

- **Gather in parts.** It takes some friends at a time, reads each of their messages once, and keeps only the best 20 between parts.
- **Walk an index.** With an index on `:Message(sentAt)`, it reads the index from its newest end, asks of each message whether a friend
  wrote it, and stops once the page is full.

**To help it:** declare an index on the property you sort by. **It doesn't apply** if the first sort key is not a property of the
pattern's last node, if a condition compares that node with another, or if a condition or sort key would fail for some node. The index is
walked only where it is in memory and the conditions on that node are bounds on the property you sort by. Otherwise Engram gathers. Turn it off with `--no-ordered-page-behind`.

For a sort over one label with no hop, see [Sorting](../using/schema-indexes.md#sorting).

## Conditions as early as possible

```cypher
MATCH (p:Person {id: $id})-[:KNOWS]->(friend)
WITH DISTINCT friend
MATCH (friend)<-[:HAS_CREATOR]-(m:Message)-[:HAS_TAG]->(t:Tag)
WHERE m.sentAt > $since AND t.name = $tag
RETURN friend.name, count(m)
```

`m.sentAt > $since` is tested as soon as `m` is known, before the hop to the tags is walked for messages that are too old. Of several
conditions the cheapest comes first. A condition that could raise an error still comes last. Turn it off with
`--no-stage-conditions-early`.

## A hop to a few nodes

```cypher
MATCH (e)-[r:LOCATED_IN]->(c:City)
WHERE c.name = 'Oslo'
RETURN e, r
```

Nothing says where `e` starts, so the plain way walks every `LOCATED_IN` relationship. Engram finds Oslo first and reads its
relationships alone. It does so for a label of at most 1,024 nodes, and for nodes that the `WHERE` names by an indexed or unique key, in a
graph of 65,536 relationships or more.

It spends at most a quarter of what the walk would cost. If the ends turn out to have many relationships, the walk answers. **It doesn't
apply** if the start has a label or a property map, if the path has a name or a variable length, or in a transaction that can write. Turn it
off with `--no-few-far-ends`.

The same idea serves a count or another aggregate over one hop from a few nodes: only their relationships are read.

## A list that is only tested with `IN`

```cypher
MATCH (p:Person {id: $id})-[:KNOWS]->(f)
WITH collect(f.id) AS ids
MATCH (m:Message)-[:HAS_CREATOR]->(a:Person)
WHERE a.id IN ids
RETURN m.text LIMIT 20
```

These are two queries in one. Engram runs the first, and puts its list into the second as if it were a parameter, so the second can
run over columns. **It applies** when the query begins with one `MATCH` and a `WITH` whose every item is a `collect` of a property,
with no `WHERE`, `ORDER BY` or `LIMIT` of its own, and the rest uses the list only behind `IN` and can run over columns.
Turn it off with `--no-list-prelude`.

## `IN` with a long list

`WHERE n.code IN [3, 7, 12, …]` looks each value up in the sorted list, and doesn't compare it with every item. The answer is the one `=`
gives. For lists that are not all strings, `--no-column-in-lookup` turns it off. The general path has [the same](./query-path-general.md#x-in-list).

## Conditions in batches

Where a query walks many nodes and no [cached column](./derived-structures-property-columns.md) covers what it asks, Engram reads the
nodes a batch at a time and tests a condition over the whole batch. Turn it off with `--no-judged-by-batches`.

## Distinct rows and joins

`DISTINCT` and joins over many rows find equal rows by sorting their ids side by side, which reads memory in order. For up to 1,024 rows a
small tree is faster, and is used. If sorting would take too much of the statement's memory, the tree is used too. The switches are
`--no-sorted-keys` and, for the distinct nodes within a group of rows, `--no-sorted-distinct-ids`.

`RETURN DISTINCT n.k AS k ORDER BY k` behind a hop is answered from columns, as `ORDER BY n.k` is (`--no-distinct-by-alias`).

## Beside a writer

Cached columns make all of this fast, and a writer changes what they hold. Three things keep them useful:

- **A commit leaves alone the columns it didn't touch**, and notes its changes on those it did. See
  [Merging commits into a column](./derived-structures-property-columns.md#merging-commits-into-a-column).
- **A query waits for a commit that is being published**: for fewer than 16,384 nodes at most about as long as reading them would take,
  for more up to two seconds, and never more than two seconds in all. In a transaction it doesn't wait. `--no-wait-by-price` turns off
  part of this.
- **Lining a column up with its label is done outside the cache's lock**, so short reads and commits don't wait for it
  (`--no-column-work-outside-lock`).

## When a query is still slow

1. Run it with `PROFILE`, and look for the step with the most rows.
2. Declare an index on what you look up and on what you sort by. See [Indexes](../using/schema-indexes.md).
3. Go through [the tuning guide](../reference/tuning.md).

The switches are for measuring, not for daily use. They are all on [one page](../reference/cli.md#measurement-levers).

## In the source

| What | Where |
|---|---|
| The page behind a hop: gather, walk | [`newest_k.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline/newest_k.rs), [`newest_walk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline/newest_walk.rs) |
| Which nodes a later hop may end at | [`far_ends/stage.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/far_ends/stage.rs) |
| A hop that begins at its few ends | [`interp/few_far_ends.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp/few_far_ends.rs), and an aggregate's: [`few_starts.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/few_starts.rs) |
| A list made first | [`pipeline/list_prelude.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline/list_prelude.rs) |
| Sorted keys | [`sorted_keys.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sorted_keys.rs) |
| Waiting for a commit | [`commit_ends.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/commit_ends.rs) |
| Tests that the rows are the same | [`a_page_behind_a_pattern_is_the_whole_orders_first_rows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_page_behind_a_pattern_is_the_whole_orders_first_rows.rs), [`a_stages_conditions_are_asked_as_soon_as_they_can_be.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_stages_conditions_are_asked_as_soon_as_they_can_be.rs), [`a_hop_to_a_few_ends_begins_at_them.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_hop_to_a_few_ends_begins_at_them.rs), [`a_list_only_an_in_reads_is_made_first.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_list_only_an_in_reads_is_made_first.rs) |

## Next

- [Columnar execution](./query-path-columnar.md)
- [The planner](./planner.md)
