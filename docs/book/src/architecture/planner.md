# The planner

The planner decides where each path of a `MATCH` starts, in which direction it runs, and in what order the paths of a
counting statement are joined. Read this page to learn why a statement uses an index or does not.

## In short

- Planning is rule-based and happens on every run. There is no plan cache. The parsed text is cached.
- The most important choice is the *seed*: the set of nodes a path starts from.
- A seek that turns out not to be selective gives way to a scan of the label. The scan is always there as a fallback.
- Estimates come from exact counts that the graph keeps, from samples, and from small sketches of a property's values.
  They change the order of work, never the answer.

```cypher
CREATE INDEX person_email IF NOT EXISTS FOR (p:Person) ON (p.email);
MATCH (p:Person {email: 'ann@example.com'})-[:KNOWS]->(f) RETURN f.name;
```

With enough people, the second statement seeks the index for one node and expands from it. Below 512 people it scans
the label, because that is already cheap.

| Detail page | What it answers |
|---|---|
| [Counting without rows](./planner-count-fold.md) | Join order for `count(*)`, folding, symmetry, the limits |
| [Seeing the plan](./planner-explain.md) | `EXPLAIN`, `PROFILE`, the plan dump, with an example |
| [The statement cache](./planner-statement-cache.md) | What is cached, how tenants share it, the sizes |

## The seed

`plan_seed` looks at the start of a path and takes the first rule that fits.

```mermaid
flowchart TD
    A{"Start already bound?"} -->|yes| B["Bound"]
    A -->|no| C{"id or elementId given?"}
    C -->|yes| D["ById, ByIdsIn"]
    C -->|no| E{"Few relationships of the hop's type, start unlabelled?"}
    E -->|yes| F["Rels"]
    E -->|no| G{"EXISTS narrows it, no declared equality?"}
    G -->|yes| H["ExistsProbe"]
    G -->|no| I{"A string predicate or equality?"}
    I -->|yes| J["TextMatch, PropEq, IndexEq"]
    I -->|no| K["Label, Rels or AllNodes"]
```

The full order:

| # | Seed | When | What it does |
|---|---|---|---|
| 1 | `Bound` | An earlier clause bound the variable | Nothing to choose |
| 2 | `ById` | `elementId(n) = …` or `id(n) = …`, where the other side can be computed first | Reads one node. A string that is not `n:<id>` is looked up as an [imported identity](../using/imported-identity.md). |
| 3 | `ByIdsIn` | `elementId(n) IN …` or `id(n) IN …` | Reads one node for each element |
| 4 | `Rels` | One typed hop from a start with no label and no seek, when 16 times the type's relationships is at most what the start would scan, and the type's adjacency table is in memory | Walks the relationships of that type |
| 5 | `ExistsProbe` | A top-level `EXISTS { … }` whose far end a declared index finds, and no equality on a *declared* key | Walks that pattern backwards from its far end |
| 6 | `AnyLabel` | No label on the start, but the `WHERE` says it has one of several: `n:A OR n:B` | Seeks or scans each of those labels |
| 7 | `TextMatch` | `=~`, `CONTAINS`, `STARTS WITH` or `ENDS WITH`, with a [trigram index](../reference/trigram-index.md) on the property | Reads candidates from the index |
| 8 | `PropEq` | `n.p = …` or `n.p IN […]` in the `WHERE` | Seeks the property's index |
| 9 | `IndexEq` | A map on the pattern: `(n:L {k: v})` | Seeks the map's key |
| 10 | `PropEq` | An `OR` in which every arm fixes one declared property | Seeks the values of every arm |
| 11 | `ExistsProbe` | As above, when an equality on a declared key was also present but did not become a seed | As above |
| 12 | `Label` | The start has a label | Scans the smallest of its labels |
| 13 | `Rels` | A path of one fixed hop, with no path variable and nothing known about the start | Walks the relationships |
| 14 | `AllNodes` | Nothing else fits | Scans every node |

Every seek returns candidates, and the `WHERE` is checked on each. So an index can narrow the work and cannot change
the answer. An identity seek for null, or for a string that no node has, matches nothing and reads no node. `IN null`
matches nothing, and an `IN` whose right side is not a list is refused.

**Two examples of order.** An `EXISTS` goes ahead of an equality on a key with no declared index, because seeking such a
key may build an index that nobody asked for. An equality on a declared key keeps its place, because the index is there
to be used.

**A path may be turned round first.** If the start offers no seek and the end does, the path runs from the end. See
[Which end a path runs from](./query-path-general.md#which-end-a-path-runs-from).

### What a seek tries

Within `PropEq` and `IndexEq`, the attempts run in this order until one answers:

1. A label with no nodes: the answer is empty.
2. A uniqueness constraint that covers the given keys: its marker names the node.
3. A declared composite index that the given keys cover, the widest first.
4. The declared indexes of single keys. With several, each is probed and the most selective is used.
5. With no declared key, the index Engram keeps by itself for the map's first key.
6. A test of the start's own conditions over the label's property columns.
7. The label scan.

A map with a null value matches nothing, and nothing is read.

## When a seek gives way to a scan

An index that returns half the label is slower than a scan. A seek is used only when it passes these tests:

| Constant | Value | Rule |
|---|---|---|
| `PROPERTY_SEEK_MIN_LABEL` | 512 | A label with fewer nodes is scanned |
| `PROPERTY_SEEK_SELECTIVITY` | 16 | The matches, times 16, must be fewer than the label's nodes |
| `PROPERTY_SEEK_MAX_PROBE` | 2,048 | More matches than this and the label is scanned |

These hold where each match is read as a whole record. A path that reads the matches from columns accepts up to
eight times as many, and needs only half the label's size.

This is the usual reason an index is not used. To check, run the statement with `--no-property-seek` and compare.

### Keys with no declared index

Engram can keep an index for a key that you did not declare. It covers the pattern's smallest label, or the whole
namespace when that label holds more than an eighth of the nodes. It is built on first use, for a label of 512 nodes
or more. Declare an index for any key you rely on.

**A map of several keys** in a writing statement, such as `MERGE (t:Tally {owner: $o, day: $d})`, is looked up by the
key that names the fewest nodes, whatever order you write them in. Keys that have an index are asked first. An index
for another key is built only once the statement has read as much as the build would cost, and a sample of the label
says the key is narrower. `EXPLAIN` lists the keys, and `PROFILE` says which one was taken.
`--no-undeclared-map-seek` walks the label instead, with the same rows in the same order.

### Composite indexes

```cypher
CREATE INDEX person_city_name IF NOT EXISTS FOR (p:Person) ON (p.city, p.name);
MATCH (p:Person {city: 'Oslo', name: 'Ann'}) RETURN p;
```

One probe finds the pair. The composite is built from the indexes of its single keys, not from records. It
also answers for its first two keys or more. When it cannot answer, the single keys are used. [Indexes](./indexes.md) has the details.

### Planner hints

Engram reads `USING INDEX`, `USING SCAN` and `USING JOIN`, and does not follow them. A hint that names an index the graph
does not have is refused. A hint that could be served changes nothing: the planner still makes its own choice. See
[planner hints](../using/cypher-support-clauses.md#planner-hints).

### Paths that start from their far end

A path can be walked from either end. It starts from the end that a lookup finds, in these cases too:

| Statement | Starts from |
|---|---|
| `MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k`, or `id(b)`, or `IN` a short list | `b` |
| `MATCH p = (a:C)-[:R*1..2]-(c:C {k: $k}) RETURN nodes(p) LIMIT 200`, with an index or constraint on `k` | `c`, when there is a `LIMIT` and no `ORDER BY`, `DISTINCT` or aggregate |

`nodes(p)` and `relationships(p)` keep the written order. Without an `ORDER BY`, the rows may come in any order, and a
`LIMIT` may keep any of them.

## Estimates

| Source | What it gives | Exact |
|---|---|---|
| `count_label_nodes`, `count_all_rels` | Nodes of a label, relationships of a type | Yes, kept up to date |
| `count_hop_estimate` | Average neighbours for one hop between two labels | No: a sample of about 4,096 nodes |
| `count_adjacent_memo` | One node's degree | Yes, remembered |
| Property sketches | How many nodes hold a value | No |

The sample takes every n-th node of the sorted label, so the same data always gives the same plan. Its results are
remembered until the hop's relationships or the labels' members change.

### Property sketches

Counts say how many people there are. They do not say how many have `{status: 'open'}`. A sketch of one label and
property holds:

- the number of nodes, and how many have the property;
- the number of distinct values, by HyperLogLog (about 1.6% standard error);
- up to eight of the most common values with their shares;
- a histogram of 32 buckets over the rest, for numbers or strings.

A sketch is built the first time the planner asks. It is kept across commits, and rebuilt when changes pass a fifth of
its rows, and at least 64. `--no-planner-statistics` turns sketches off, and a map is then priced as a point lookup.

```cypher
CALL engram.stats.property('Person', 'city');
```

shows one.

With sketches on, a chain whose start has a broad map can start from its other end instead: `(a:Person {status:
'open'})-[:KNOWS]->(b:Person {id: 7})` starts from `b` when `b`'s estimated rows are a quarter of `a`'s or fewer.

## What the planner does not do

- It does not compare whole plans by cost, except the [order of paths in a count](./planner-count-fold.md).
- It averages degrees, so a node with very many neighbours is not seen in advance. Rules that depend on one node read
  its real degree at run time.
- It keeps no plan between runs, so each run pays for planning.

## No plan cache

A recogniser plans and runs in one step, and its choice depends on label sizes, sketches and parameters as well as on
the text. So there is no plan to keep. What is kept is the parse of a text:
[The statement cache](./planner-statement-cache.md).

## In the source

| What | Where |
|---|---|
| The seed | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `plan_seed`, `Seed`, `hop_driver`, `exists_seed_path` |
| The attempts of a seek, in order | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `anchor_attempts`, `best_declared_seek_kind`, `Attempt` |
| The gates | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `property_seek_worth_probing`, `property_seek_wins`, `PROPERTY_SEEK_MIN_LABEL` |
| The wider gates of the columnar path | [`crates/engram-graph/src/batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/batch.rs): `SEEK_WALK_CAP`, `SEEK_WALK_SELECTIVITY`, `columnar_seek_ids` |
| Undeclared keys | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `probe_undeclared`, `label_for_an_undeclared_seek` |
| Row estimates | [`crates/engram-graph/src/cardinality.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cardinality.rs): `estimate_path_rows`, `hop_fanout` |
| Sketches | [`crates/engram-graph/src/statistics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/statistics.rs): `PropertyStats`, `Hll` |
| Starting from the other end | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `reroot_to_selective_end` |
| Hints | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `index_hint_unserved` |
| Test: the seed follows the plan, not the label's size | [`crates/engram-graph/tests/seed_by_plan_not_by_label_size.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/seed_by_plan_not_by_label_size.rs) |
| Test: an `EXISTS` seeds the scan | [`crates/engram-graph/tests/exists_probe_seeds_the_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/exists_probe_seeds_the_scan.rs) |

## Next

- [The query path](./query-path.md)
- [Indexes](./indexes.md)
- [Derived structures](./derived-structures.md)
