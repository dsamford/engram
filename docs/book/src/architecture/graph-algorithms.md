# Graph algorithms

Engram runs graph algorithms inside the database, as procedures. You call one with a map of settings and get one row
per node, a summary, or a written property. Read this page to choose an algorithm and a mode, and to see how the
results stay the same on every run.

```cypher
CREATE (a:Person {name: 'Ann'}), (b:Person {name: 'Bo'}), (c:Person {name: 'Cy'}),
       (a)-[:KNOWS]->(b), (c)-[:KNOWS]->(b), (b)-[:KNOWS]->(a);
CALL engram.algo.pageRank.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']})
YIELD node, score
RETURN node.name, score ORDER BY score DESC LIMIT 10;
```

| Page | What it answers |
|---|---|
| This page | The algorithms, the four modes, why results are reproducible |
| [Running algorithms](./graph-algorithms-running.md) | Projections, projections built from rows, size limits, caches, threads, what is absent |
| [Cypher procedures](../reference/procedures.md) | Each procedure's arguments and columns |

## The algorithms

| Procedure | Answers |
|---|---|
| `engram.algo.pageRank` | How important a node is by who points at it |
| `engram.algo.articleRank`, `engram.algo.eigenvector` | Two more measures of importance |
| `engram.algo.wcc` | Which nodes are joined, ignoring direction |
| `engram.algo.scc` | Which nodes can reach each other, following direction |
| `engram.algo.degree` | How many relationships a node has |
| `engram.algo.bfs` | How many hops away each node is |
| `engram.algo.sssp` | The cheapest distance to each node by weight |
| `engram.algo.triangleCount` | How many triangles a node is in |
| `engram.algo.localClusteringCoefficient` | How connected a node's neighbours are to each other |
| `engram.algo.labelPropagation`, `engram.algo.louvain` | Communities |
| `engram.algo.betweenness` | How many shortest paths pass through a node |
| `engram.algo.closeness` | How near a node is to all others |
| `engram.algo.kShortestPaths` | The `k` cheapest routes between two nodes. `stream` only. |
| `engram.algo.astar` | The cheapest route between two nodes that have a place. `stream` only. |
| `engram.algo.nodeSimilarity` | Which nodes share neighbours |
| `engram.algo.knn` | Which nodes have like values, or near vectors |

Two pairs are easy to confuse:

- **`wcc` and `scc`.** On a chain `a → b → c`, `wcc` gives one component and `scc` gives three. Both name a component by
  its smallest node id.
- **`degree` and `closeness`.** Degree is local. Closeness looks at the whole graph, and is scaled by the share of the
  graph that a node can reach (the Wasserman-Faust form). Without that, two nodes joined only to each other would both
  get a perfect score.

`kShortestPaths` returns routes that repeat no node, ordered by cost and then by node ids. So routes of equal cost always
come in the same order.

```cypher
MATCH (a:Person {name: 'Cy'}), (b:Person {name: 'Ann'})
CALL engram.algo.kShortestPaths.stream({sourceNode: id(a), targetNode: id(b), k: 2})
YIELD index, totalCost, nodeIds
RETURN index, totalCost, nodeIds;
```

In the query language itself, `shortestPath(…)` gives one shortest route and `allShortestPaths(…)` gives every route of
that length.

## The four modes

| Mode | Returns | Writes |
|---|---|---|
| `stream` | One row per node, by ascending node id | Nothing |
| `stats` | One summary row with a distribution | Nothing |
| `mutate` | A receipt. The result is kept in memory under a name. | Nothing, or with `keep: true` a file |
| `write` | A receipt | A node property. The two similarity algorithms write relationships |

`stream` is not sorted by score, because scores can tie. Add `ORDER BY`.

`mutate` lets you compute once and read many times:

```cypher
CALL engram.algo.pageRank.mutate({mutateKey: 'pr1'}) YIELD mutateKey, asOf RETURN mutateKey, asOf;
CALL engram.algo.result.stream({mutateKey: 'pr1'}) YIELD node, value RETURN node.name, value;
CALL engram.algo.result.list() YIELD mutateKey, asOf, stale RETURN mutateKey, asOf, stale;
CALL engram.algo.result.drop({mutateKey: 'pr1'}) YIELD dropped RETURN dropped;
```

### `write` happens after the computation

```cypher
CALL engram.algo.pageRank.write({writeProperty: 'pagerank'})
YIELD nodesWritten, asOf, committedAt
RETURN nodesWritten, asOf, committedAt;
```

The algorithm reads a copy of the graph and finishes. Only then are the values set, through the ordinary write path. So
no lock is held while it computes. All the values of one statement are committed together. `writeBatchSize` sizes the
steps of the work, not separate commits.

The values describe the graph at `asOf` and land at `committedAt`. Both count the graph's own commits since the server
started, and start again at zero when it does. They say nothing about other tenants. A graph that
the server closed while unused, and opened again, goes on from its earlier count.

`write` is refused inside an explicit transaction. There it would either read the transaction's own uncommitted writes,
or hold its locks for the whole computation. Inside a transaction use `mutate`, before the transaction's first write.

## Results are the same on every run

A run on one thread and a run on forty give the same bits. Four things make that true:

1. **Nodes are numbered by ascending id.** The numbering depends only on which nodes are in the graph.
2. **Each node's neighbours are sorted**, by number and then by weight. The order in which the store returns them does not matter.
3. **Each value is computed by one owner.** PageRank computes a node's next score from its incoming neighbours. No sum of
   floating-point numbers is shared between two threads.
4. **Parts are joined in order.** Each thread computes a range of nodes, and the ranges are joined by position.

Totals such as PageRank's convergence error are added on one thread, in node order. Floating-point addition depends on
order. If the threads added their parts, the total would depend on the number of threads, and so would the number of
rounds.

The other algorithms that use several threads keep the same promise. A round of label propagation reads only the round
before it. Triangle counts are whole numbers, so the order of adding does not matter.

### Proving it: a worked case

A test compares PageRank at several widths and requires identical bits. Such a test can pass and prove nothing. Four
things must hold, and the tests check each:

| Condition | How it can fail unseen | How it is checked |
|---|---|---|
| The parallel path runs | The code sizes its morsels by the width and then runs them in an ordinary loop. Only the arithmetic is tested. | A test counts calls to `for_each`, one for each round, and the morsels in each call. It counts on the test's side, because a counter fired on a worker thread is dropped. |
| The data can show a difference | If every node has the same degree, every score is equal, and parts joined in the wrong order look right | The graph has degrees from one to five, and the test checks that spread first |
| The schedule is unhelpful | Each part is so short that one thread finishes them all in order | An executor runs the morsels in reverse. The trait allows any order. |
| The graph is large enough | Below the size floor every width runs as one part | The tests lower the floor (`set_algo_min_vertices`), so a small graph splits. The width test uses 4,999 nodes, a prime, so that no width divides it evenly. |

The general rule: **a comparison is evidence only once you have shown that the path it compares ran, and that its
inputs can tell the two results apart.** A green test implies neither.

## LDBC Graphalytics

`graphalytics: true` selects the semantics of the LDBC Graphalytics specification. Five of its six algorithms differ from
Engram's defaults:

| Algorithm | Default | `graphalytics: true` |
|---|---|---|
| BFS | An unreachable node is `null` | `9223372036854775807` |
| SSSP | An unreachable node is `null` | `Infinity` |
| Label propagation | A neighbour in both directions votes once. A run that flips between two states stops. | It votes twice, and the run does not stop early |
| PageRank | Stops at `tolerance` | Runs exactly `maxIterations` rounds |
| Local clustering | Ignores direction | Keeps direction in the test for a triangle |

Weakly connected components are the same. For a query, `null` is the better answer for "not reachable", so it is the
default. The sentinel values appear in `stream` results.

The directed clustering coefficient takes a node's in- and out-neighbours as one set. It counts the ordered pairs of
them that a directed relationship joins, and divides by d(d - 1). In this coefficient self-loops do not count, and
parallel relationships count once.

All six are checked against the specification's own graphs and published results.

## In the source

| What | Where |
|---|---|
| The procedures, their settings | [`crates/engram-graph/src/algo/proc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/proc.rs): `algo_procedure`, `parse_config` |
| One run, one mode | [`crates/engram-graph/src/algo/run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/run.rs): `algo_run`, `algo_write_back`, `Algorithm` |
| The algorithms | [`crates/engram-graph/src/algo/kernels.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/kernels.rs): `pagerank`, `wcc`, `scc`, `louvain`, `triangles`, `yen_k_shortest` |
| The round-by-round driver | [`crates/engram-graph/src/algo/fixpoint.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/fixpoint.rs): `run`, `VertexProgram` |
| Modes and values | [`crates/engram-graph/src/algo/modes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/modes.rs): `Mode`, `AlgoConfig`, `AlgoResult` |
| Test: the same bits at every width | [`crates/engram-graph/tests/pagerank_is_bit_identical_at_every_scoped_exec_width.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/pagerank_is_bit_identical_at_every_scoped_exec_width.rs) |
| Test: the other parallel algorithms | [`crates/engram-graph/tests/a_graph_kernel_splits_across_the_executor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_graph_kernel_splits_across_the_executor.rs) |
| Test: the Graphalytics results | [`crates/engram-graph/tests/graphalytics_kernels_against_the_published_oracles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_kernels_against_the_published_oracles.rs) (BFS, components, clustering), [`crates/engram-graph/tests/graphalytics_pagerank_and_sssp_oracles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_pagerank_and_sssp_oracles.rs), [`crates/engram-graph/tests/graphalytics_cdlp_against_the_published_oracle.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_cdlp_against_the_published_oracle.rs) (label propagation) |

## Next

- [Running algorithms](./graph-algorithms-running.md)
- [Cypher procedures](../reference/procedures.md)
