# Running algorithms: projections, limits and threads

An algorithm does not read the store as it goes. It first builds a *projection*: a compact copy of the nodes and
relationships it needs. This page covers how projections are built and kept, the limits that refuse one, how threads are
used, and what is not there.

## The settings that choose a projection

| Key | Default | Meaning |
|---|---|---|
| `nodeLabels` | All nodes | The labels whose nodes take part |
| `relationshipTypes` | All types | The types that take part |
| `orientation` | `NATURAL` | `NATURAL`, `REVERSE` or `UNDIRECTED` |
| `relationshipWeightProperty` | None | The number to use as weight. A stored relationship without it, or whose value is not a number, counts as 1.0. |

A relationship whose other end is not in the projection is left out and counted. `stats` reports the count as
`outsideProjection`.

An unknown key is an error, with a suggestion when one is close. A misspelt `tolerance` that was ignored would converge
somewhere else and say nothing.

A negative weight is refused by `sssp`. Its method settles each node once, which is right only if no later step can make a
path cheaper.

## A projection built from rows

`engram.algo.project` builds a projection from rows that your statement has computed, without writing any relationship:

```cypher
MATCH (a:Person)-[k:KNOWS]->(b:Person)
WITH collect({source: id(a), target: id(b), weight: 1.0 / (1.0 + coalesce(k.replies, 0))}) AS edges
CALL engram.algo.project({name: 'g', nodeLabels: ['Person'], edges: edges, orientation: 'UNDIRECTED'})
YIELD projection
MATCH (s:Person {name: 'Cy'}), (t:Person {name: 'Ann'})
CALL engram.algo.kShortestPaths.stream({projection: projection, sourceNode: id(s), targetNode: id(t), k: 1})
YIELD totalCost
RETURN totalCost;
```

- The nodes are the members of `nodeLabels`, not the ends of the edges. A node with no edge is there, and a route to it
  is "none".
- Every weight must be a finite number. None is assumed.
- An edge with an end outside `nodeLabels` is left out and counted in `outsideProjection`.
- `projection` cannot be combined with the four keys in the table above, because it has already fixed them.
- The projection exists only in the statement that built it. `YIELD projection` gives a handle, `name#k`. Any other
  statement, or another graph, is told that there is no such projection.
- Call it once, after an aggregation such as `collect()`. It cannot be called for each row of a parallel step.

All the row-built projections of one tenant share one memory budget, the byte limit below. Another tenant's do not count.

## It refuses instead of trying

There is no slower way to compute PageRank, so a projection that is too large cannot fall back. It is priced before
anything is allocated, and refused with the numbers and the setting to change. In place of a crash, you get an error.

| Limit | Default | Setting | Variable |
|---|---|---|---|
| Nodes | 20,000,000 | `algo_node_ceiling` | `ENGRAM_ALGO_NODE_CEILING` |
| Edges | 200,000,000 | `algo_edge_ceiling` | `ENGRAM_ALGO_EDGE_CEILING` |
| Memory for one run | 2 GiB | `algo_byte_ceiling` | `ENGRAM_ALGO_BYTE_CEILING` |
| Nodes times edges, for all-pairs work | 10,000,000,000 | `algo_work_ceiling` | `ENGRAM_ALGO_WORK_CEILING` |
| Kept `mutate` results | 512 MiB | `algo_cache_bytes` | `ENGRAM_ALGO_CACHE_BYTES` |
| Rounds | 20, and at most 100: a higher number is cut to 100 with no message | `maxIterations` in the call | |

On the server program, a variable wins over a setting. An embedded database reads only its settings. A limit raised above
its default is reported at boot. See [Environment variables](../reference/environment.md).

**Memory.** A run is priced at 40 bytes for each node (32 for `kShortestPaths`), 8 to 60 more for the algorithm's own state,
and 8 for each edge, or 24 if it is weighted. An undirected edge counts from both ends. So SSSP over a graph of 50 million undirected edges needs about 2.4 GB and is refused at the default. The
[tuning guide](../reference/tuning.md#an-algorithm-is-refused-for-its-size) says when to raise the limit, and how far.

Each edge takes its own weight, so parallel edges between two nodes keep theirs apart.

**All-pairs work.** Betweenness and closeness search from every node, so their cost is nodes times edges. A million nodes
and four million edges is well inside the first limits and would still run for days. `kShortestPaths` is priced the same
way, times `k`, from `k = 2`. With `k = 1` it is one search, and only the first three limits apply.

**The price is cheap.** It is first read from the counts the graph keeps, as an upper bound. Only if that does not clear
every limit is each node's degree counted.

## How long results are kept

| | Projection | `mutate` result |
|---|---|---|
| What it is | A copy of the graph as it is | A measurement of the graph at `asOf` |
| When the graph changes | Rebuilt | Kept. `result.list` reports `stale`. |
| How many | At most two per graph, and all graphs together within a sixteenth of the server's memory. A larger one is built for each run | As many as fit the budget |
| When it goes | The graph's next commit, or when memory is short | `drop`, `mutate` with the same key, or eviction, oldest `asOf` first |
| After a restart | Gone | Gone, unless it was [kept](../reference/procedures-algorithms.md#keep-a-result-over-a-restart) |

**Projections** are kept between statements while their graph commits nothing. Another tenant's commits do not matter. A
transaction with writes neither uses nor keeps one. A projection weighted by an encrypted property is never kept. Within
one statement, a projection is built once, however many rows call the algorithm.

**Results** are never refreshed by themselves. Removing one because the graph changed would destroy the compute-once
pattern. Reading one that was evicted is an error that names the setting, not an empty answer: "nothing was found" and
"the result is gone" are different facts.

`mutate` returns its receipt but keeps nothing in two cases: a property it may have read was encrypted while it ran, or
the key holds a result that your session may not read. Encrypting a property also drops the results computed from it.

## Threads

An algorithm uses the same executor and the same budget as [any other step](./concurrency-parallelism.md).

| Uses several threads | Runs on one |
|---|---|
| PageRank, ArticleRank, eigenvector centrality, label propagation, triangle count, local clustering, node similarity, k nearest neighbours | BFS, SSSP, WCC, SCC, Louvain, degree, closeness, betweenness, k shortest paths, A\* |

Four things limit the threads:

- **An executor must be installed.** The server installs one by default. `--no-algo-parallel` turns it off for algorithms
  alone.
- **The graph must be large.** Below 65,536 nodes (`algo_min_vertices`) and below sixteen times as many edges,
  1,048,576, one thread is used. Edges count because a small, dense graph is heavy work too.
- **The shared budget** may be empty.
- **`concurrency` in the call** lowers the width. It cannot raise it.

The answer is the same in every case.

An algorithm may use several threads inside an explicit transaction, where other steps may not. Its workers read only the
finished projection, so they cannot miss the transaction's own writes.

**PageRank gains little.** Its speed is limited by memory bandwidth, and more threads do not add any. Two passes in each
round also stay on one thread, to keep the result the same bit for bit. The size floor sits
where splitting stops being slower. This book quotes no speed-up for it. Triangle counting and label propagation do
real work for each node, and gain more.

**Two will stay on one thread.** Louvain moves nodes one after another, and each move depends on the ones before it, so
the order is part of the definition. Betweenness adds up contributions from every start node. Adding them in thread order
would change the bits. Adding them in a fixed order would need a full array for each search in flight: 64 MB for eight
workers over a million nodes.

**Triangles** are found from the end with fewer neighbours, so a node with a million neighbours costs about the square
root of the number of edges, not the square of its degree.

## What is absent

- A changed graph is projected again from the start. Nothing is updated in place.
- The query planner does not read algorithm results. If it did, the same query could plan differently on two equal
  databases, depending on which procedure had been called.
- Nothing is approximated unless the call asks for it, with `samplingSize` for betweenness or `sampleRate` for `knn`. A run
  over the limit is refused.
- There are no `filtered` forms of the similarity algorithms.
- Triangle count treats the graph as undirected. So does the clustering coefficient, unless `graphalytics: true`.
- SCC uses Kosaraju's method and not Tarjan's. Tarjan's is recursive by nature, and a graph within the node limit would
  overflow the stack.

## In the source

| What | Where |
|---|---|
| Projections: price, build, keep | [`crates/engram-graph/src/algo/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/graph.rs): `algo_price`, `algo_graph`, `AlgoGraph`, `KEPT_PROJECTIONS` |
| Projections from rows | [`crates/engram-graph/src/algo/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/graph.rs): `algo_graph_from_edges`, `register_named_projection` |
| The limits | [`crates/engram-graph/src/algo/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/mod.rs): `NODE_CEILING`, `WORK_CEILING`, `Refusal` |
| Kept results | [`crates/engram-graph/src/algo/cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/cache.rs): `ResultCache` |
| Narrowing the width | [`crates/engram-graph/src/algo/proc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/proc.rs): `Capped` |
| Test: a handle opens only where it was made | [`crates/engram-graph/tests/a_projection_handle_opens_only_in_the_statement_and_graph_that_built_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_projection_handle_opens_only_in_the_statement_and_graph_that_built_it.rs) |
| Test: every key changes the answer | [`crates/engram-graph/tests/every_algorithm_config_key_changes_the_answer_it_names.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/every_algorithm_config_key_changes_the_answer_it_names.rs) |

## Next

- [Graph algorithms](./graph-algorithms.md)
- [Parallelism inside a statement](./concurrency-parallelism.md)
