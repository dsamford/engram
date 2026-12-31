# Graph algorithm procedures

These procedures run PageRank, community detection, centrality, traversal and shortest-path algorithms over
the graph you choose. This page is the reference for calling them. For how they work, their cost and their
determinism, see [Graph algorithms](../architecture/graph-algorithms.md).

```cypher
CREATE (a:Person {name: 'Ada'}), (b:Person {name: 'Bo'}), (c:Person {name: 'Cy'}), (d:Person {name: 'Di'}),
       (a)-[:KNOWS {years: 2}]->(b), (b)-[:KNOWS {years: 5}]->(c), (c)-[:KNOWS {years: 1}]->(a),
       (c)-[:KNOWS {years: 9}]->(d);
CALL engram.algo.pageRank.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']})
YIELD node, score
RETURN node.name AS name, score ORDER BY score DESC LIMIT 10;
```

## Names and modes

A name is `engram.algo.<algorithm>.<mode>`. Each of these fourteen algorithms has four modes:

| mode | returns | changes |
|---|---|---|
| `stream` | one row per node, in ascending node id | nothing |
| `stats` | one summary row | nothing |
| `mutate` | a receipt. The result is kept in memory under `mutateKey` | nothing in the graph |
| `write` | a receipt. The result is stored in the property `writeProperty` | a property on each node |

`mutate` and `write` need `WRITE` on the graph and are refused in a read-only transaction.

| algorithm | answers | `stream` value column |
|---|---|---|
| `pageRank` | which nodes are linked to by important nodes? | `score` (float) |
| `articleRank` | the same, where a link from a node with few links counts for less | `score` (float) |
| `eigenvector` | which nodes are linked to by nodes that score high themselves? | `score` (float) |
| `degree` | how many relationships has each node, or how much weight? | `degree` (float) |
| `closeness` | how near is a node to everything it can reach? | `score` (float) |
| `betweenness` | how many shortest paths run through a node? | `score` (float) |
| `wcc` | which nodes are connected, ignoring direction? | `componentId` (integer) |
| `scc` | which nodes can reach each other, following direction? | `componentId` (integer) |
| `labelPropagation` | which communities form as neighbours copy labels? | `communityId` (integer) |
| `louvain` | which communities give the best modularity? | `communityId` (integer) |
| `triangleCount` | how many triangles is each node in? | `triangleCount` (integer) |
| `localClusteringCoefficient` | how connected are a node's neighbours to each other? | `coefficient` (float) |
| `bfs` | how many hops from `sourceNode`? | `depth` (integer) |
| `sssp` | what is the least total weight from `sourceNode`? | `distance` (float) |

`articleRank` scores are not on the scale of `pageRank`, which divides by the number of nodes. The squares of all
`eigenvector` scores add up to 1.

Five more work on pairs or routes, and have their own sections: [`nodeSimilarity`](#engramalgonodesimilarity),
[`knn`](#engramalgoknn), [`kShortestPaths`](#engramalgokshortestpathsstream), [`astar`](#engramalgoastarstream) and
[`project`](#engramalgoproject).

A component is labelled with its smallest node id, so `wcc` and `scc` answers can be compared.
`closeness` uses the Wasserman-Faust form, which scales by the share of the graph a node reaches, and gives 0 to
a node that reaches nothing. `depth` and `distance` are null for a node that cannot be reached.

### Columns

| mode | columns |
|---|---|
| `stream` | `nodeId`, `node`, the value column above, `asOf` |
| `stats` | `nodeCount`, `relationshipCount`, `iterations`, `converged`, `asOf`, `distribution`, `outsideProjection` |
| `mutate` | `mutateKey`, `nodeCount`, `iterations`, `converged`, `asOf` |
| `write` | `writeProperty`, `nodesWritten`, `iterations`, `converged`, `asOf`, `committedAt` |

- `distribution` is a map with `min`, `max`, `mean`, `p50`, `p75`, `p90` and `p99`. It covers reachable nodes
  only, and is empty when there are none. It also holds `componentCount` for `wcc` and `scc`,
  `communityCount` and `oscillated` for `labelPropagation`, and `communityCount` and `modularity` for
  `louvain`.
- `asOf` counts the graph's own commits when the algorithm read it, and `committedAt` when the values were
  written. The count starts at zero when the server starts.
- `outsideProjection` counts relationships left out because an end was not among the chosen nodes.
- Yield `nodeId` instead of `node` when ids are enough. No node is read then.

## Configuration

Every call takes one optional map. Leave it out to run over the whole graph with the defaults. The map is
evaluated for each input row, and rows with the same map as the row before share one run.

| key | type | default | used by |
|---|---|---|---|
| `nodeLabels` | string or list | every node | all |
| `relationshipTypes` | string or list | every type | all |
| `orientation` | `'NATURAL'`, `'REVERSE'` or `'UNDIRECTED'` | `'NATURAL'` | all |
| `relationshipWeightProperty` | string | unweighted | `articleRank`, `eigenvector`, `degree`, `sssp`, `kShortestPaths`, `astar`, `nodeSimilarity` |
| `projection` | string | none | all: a handle from [`engram.algo.project`](#engramalgoproject) |
| `sourceNode` | node id | required | `bfs`, `sssp`, `kShortestPaths`, `astar` |
| `targetNode` | node id | required | `kShortestPaths`, `astar` |
| `k` | integer, at least 1 | 1 | `kShortestPaths` |
| `maxIterations` | integer, 1 to 100. A higher number is cut to 100 | 20 | `pageRank`, `articleRank`, `eigenvector`, `labelPropagation`, `louvain` |
| `tolerance` | number | 1e-7 | `pageRank`, `articleRank`, `eigenvector` |
| `dampingFactor` | number, at least 0 and below 1 | 0.85 | `pageRank`, `articleRank` |
| `samplingSize` | integer | every node | `betweenness`: [a sample](#betweenness-from-a-sample) |
| `samplingSeed` | integer | 0 | `betweenness`: which nodes are drawn |
| `resolution` | number | 1.0 | `louvain` |
| `mutateKey` | string | required | `mutate`, `result.stream`, `result.pairs`, `result.drop` |
| `keep` | boolean | `false` | `mutate`: [keep the result over a restart](#keep-a-result-over-a-restart) |
| `writeProperty` | string | required | `write` |
| `writeBatchSize` | integer | 10,000 | `write`: how many nodes are written at a time. It is not a transaction size |
| `concurrency` | integer, at least 1 | the server's width | lowers the number of threads. It cannot raise it |
| `graphalytics` | boolean | `false` | selects the [LDBC Graphalytics semantics](../architecture/graph-algorithms.md#ldbc-graphalytics) |

**`maxIterations` stops at 100.** A call that asks for 1,000 runs at most 100 rounds, and no message says so. `stats`
yields the `iterations` that ran and whether they `converged`. A value below 1 runs one.

**A self-loop**, a relationship from a node to itself, stands twice in an `UNDIRECTED` projection, once from each end,
and once in a `NATURAL` or `REVERSE` one. So it adds 2 to an undirected `degree`, or its weight twice, and counts twice
in `pageRank`, `articleRank`, `eigenvector`, a weighted `nodeSimilarity` and in `relationshipCount`. Triangles, clustering, communities, components and paths do not count
self-loops.

An unknown key is refused, with the closest known key as a suggestion. `sourceNode` and `targetNode` are node
ids: pass `id(n)`, not the node. A node outside the chosen labels is refused rather than answered as
unreachable. A relationship without the weight property, or whose weight is not a number, counts as 1.0.
`sssp` and `astar` refuse a negative weight.

A session that may not read the weight property, or write the target property, is refused.

### Betweenness from a sample

Exact betweenness searches from every node, and is refused on a large graph. A sample ranks it:

```cypher
CALL engram.algo.betweenness.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS'],
  samplingSize: 500, samplingSeed: 42})
YIELD node, score
RETURN node.name, score ORDER BY score DESC LIMIT 10
```

The searches start from `samplingSize` nodes. The scores are sums over those. For a rough estimate of the exact ones,
multiply by the number of nodes and divide by `samplingSize`. The same seed gives the same answer.

## Storing a result on the nodes

```cypher
CALL engram.algo.wcc.write({nodeLabels: ['Person'], relationshipTypes: ['KNOWS'], writeProperty: 'component'})
YIELD nodesWritten, asOf, committedAt
RETURN nodesWritten, asOf, committedAt;
```

The algorithm reads a snapshot, computes, and then sets the property in one transaction. A failure leaves
nothing behind. The values describe the graph at `asOf`, so they can already be out of date at `committedAt`.
A node with no value, such as one `bfs` cannot reach, is not written. `write` is refused inside an explicit
transaction. Use `mutate` there, before the transaction writes anything: after a write it is refused, because it is computed
from what is committed. `stream` and `stats` see the transaction's own writes.

## Reading a kept result

Compute once and read many times:

```cypher
CALL engram.algo.pageRank.mutate({nodeLabels: ['Person'], mutateKey: 'pr1'}) YIELD mutateKey
RETURN mutateKey;
CALL engram.algo.result.stream({mutateKey: 'pr1'}) YIELD node, value
RETURN node.name, value ORDER BY value DESC;
CALL engram.algo.result.list() YIELD mutateKey, algorithm, asOf, nodeCount, bytes, stale
RETURN mutateKey, algorithm, asOf, nodeCount, bytes, stale;
CALL engram.algo.result.drop({mutateKey: 'pr1'}) YIELD dropped
RETURN dropped;
```

| procedure | yields |
|---|---|
| `engram.algo.result.stream({mutateKey})` | `nodeId`, `node`, `value`, `asOf` |
| `engram.algo.result.pairs({mutateKey})` | `node1`, `node2`, `similarity`, `asOf`: the result of a similarity algorithm |
| `engram.algo.result.list()` | `mutateKey`, `algorithm`, `asOf`, `nodeCount`, `bytes`, `stale`, `kept` |
| `engram.algo.result.drop({mutateKey})` | `mutateKey`, `dropped` |

- A kept result never changes when the graph does. `stale` is true once the graph has committed since `asOf`.
  Run `mutate` again to replace it.
- Results live in memory, unless you [keep](#keep-a-result-over-a-restart) them. They are lost at a restart, and when the
  server closes a graph nobody has used for a while. Each graph's are held to 512 MiB unless
  `algo_cache_bytes` says otherwise. Reading a result that was evicted or never kept is an error, not an
  empty answer.
- A result belongs to the graph, whoever computed it. It is served only to a session that may read every
  property it was computed from. For a result built from rows, that is everything the computing statement could
  read. To any other session it does not exist: `stream` says nothing is cached, `list` omits it, `drop`
  answers `false`, and a `mutate` under the same key answers normally but keeps nothing.
- A `mutate` also keeps nothing if a property it read was encrypted while it ran.

### Keep a result over a restart

```cypher
CALL engram.algo.pageRank.mutate({nodeLabels: ['Person'], mutateKey: 'rank', keep: true}) YIELD nodeCount
RETURN nodeCount
```

`keep: true` also writes the result to a file beside the database's own.

- After a restart its `asOf` is null and `stale` is true. It describes the graph as it was. Run the algorithm again when you
  need today's answer.
- One user may keep 64 results of a graph. All kept results of a graph share the 512 MiB above. Past either, `keep` is
  refused.
- `result.drop` deletes the file, and so does a `mutate` of the same key. Encrypting a property deletes every result that may
  have been computed from it.
- The file is encrypted when the store is. **A backup does not hold it.**
- `keep` is refused in a database held in memory.

## `engram.algo.nodeSimilarity`

Compares nodes by the neighbours they share.

```cypher
CALL engram.algo.nodeSimilarity.stream({nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], topK: 5})
YIELD node1, node2, similarity
MATCH (a), (b) WHERE id(a) = node1 AND id(b) = node2
RETURN a.name, b.name, similarity ORDER BY similarity DESC
```

It compares the nodes that have outgoing relationships. Name the neighbours' label in `nodeLabels` too.

| key | default | meaning |
|---|---|---|
| `similarityMetric` | `JACCARD` | or `OVERLAP`, `COSINE` |
| `topK`, `bottomK` | 10 | how many of the most, or least, similar each node keeps |
| `topN`, `bottomN` | 0: all | how many pairs are kept in all |
| `similarityCutoff` | 1e-42 | above 0, at most 1 |
| `degreeCutoff`, `upperDegreeCutoff` | 1, none | how many different neighbours a compared node has, at least and at most |
| `relationshipWeightProperty` | none | compare by weight |

- **Cost.** A neighbour shared by `c` nodes costs `c × c` steps, so one book that a million readers borrowed is refused. Leave
  it out of the projection.
- Parallel relationships to one neighbour count as one, and their weights add up.
- A projection built from rows always has weights. Give each edge the weight 1 to compare plain sets.

## `engram.algo.knn`

For each node, the `topK` nodes most like it by the values of its properties.

```cypher
CALL engram.algo.knn.stream({nodeLabels: ['Reader'], nodeProperties: {age: 'DEFAULT', taste: 'COSINE'}, topK: 10})
YIELD node1, node2, similarity
RETURN node1, node2, similarity
```

`nodeProperties` is a name, a list of names, or a map of name to metric. Several properties score their mean.

| the property holds | `DEFAULT` | also |
|---|---|---|
| numbers | `1 / (1 + distance)` | |
| lists of integers, as sets | `JACCARD` | `OVERLAP` |
| lists of numbers, or vectors | `COSINE` | `EUCLIDEAN`, `PEARSON` |

- **Name the metric for vectors.** Lists that are all whole numbers count as sets unless you do.
- `similarityCutoff` is 0 by default, so a negative cosine is not answered.
- A node that lacks a property, or holds an empty list or NaN there, is left out and counted in `nodesLeftOut`. Lists of two
  lengths are refused.
- An encrypted property cannot be compared.

**Exact, unless you ask for less.** Every pair is compared. Within the default limit on work that is 100,000 nodes with one
number each, or about 3,600 with vectors of 768. Past it the call is refused. For one question against many embeddings, use a
[vector index](../using/schema-search-indexes.md#vector-indexes).

Give `sampleRate` or `deltaThreshold` to search approximately, which grows with the number of nodes and not with its square:

| key | default | meaning |
|---|---|---|
| `sampleRate` | 0.5 | above 0, at most 1. More finds more and costs more |
| `deltaThreshold` | 0.001 | stop when a round changes no more than this share |
| `maxIterations` | 100 | or after this many rounds |
| `randomJoins` | 10 | random nodes each one is compared with in a round |
| `randomSeed` | 0 | the same call gives the same answer |

A pair in the answer has its true similarity. What can be missing is a nearer node. `stats`, `mutate` and `write` say whether
the run was `exact`. Compare with an exact run over a part of your nodes before you rely on it.

### Pairs as relationships

`write` of both similarity algorithms makes a relationship for each pair:

```cypher
CALL engram.algo.nodeSimilarity.write({nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], topK: 5,
  writeRelationshipType: 'ALIKE', writeProperty: 'score'})
YIELD nodesCompared, relationshipsWritten
RETURN nodesCompared, relationshipsWritten
```

- Two nodes that keep each other get two relationships, one each way.
- **A second call makes them again.** Delete the old ones first, or `stream` the pairs and `MERGE` them.
- All are written in one transaction, or none. They are held in memory until then: about two million fit the default limit.
- It is refused inside an open transaction.

The pairs that `mutate` keeps are read with `engram.algo.result.pairs`.

## `engram.algo.astar.stream`

The cheapest route between two nodes that have a place, by A\*.

```cypher
MATCH (a:Stop {name: 'North Gate'}), (b:Stop {name: 'Old Harbour'})
CALL engram.algo.astar.stream({nodeLabels: ['Stop'], relationshipTypes: ['WAY'], relationshipWeightProperty: 'minutes',
  latitudeProperty: 'lat', longitudeProperty: 'lon', sourceNode: id(a), targetNode: id(b)})
YIELD totalCost, nodeIds, costs
RETURN totalCost, nodeIds, costs
```

It yields one row, or none where there is no route: `index`, `sourceNode`, `targetNode`, `totalCost`, `nodeIds`, `costs` (the
cost to reach each node) and `asOf`.

- `pointProperty` names one [point](../using/cypher-support-types.md#points) property in place of latitude and longitude.
- Every node of the projection needs a place. The weights may be in any unit.
- There is a `stream` form only: nothing is written back.
- It visits fewer nodes than `kShortestPaths` with `k: 1`, but first reads every node's place. It pays on long searches.

## `engram.algo.kShortestPaths.stream`

The `k` shortest routes that visit no node twice, by Yen's algorithm. This has only a `stream` mode, because a
route is not a value for one node.

```cypher
MATCH (s:Person {name: 'Ada'}), (t:Person {name: 'Di'})
CALL engram.algo.kShortestPaths.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS'],
  orientation: 'UNDIRECTED', relationshipWeightProperty: 'years',
  sourceNode: id(s), targetNode: id(t), k: 3})
YIELD index, totalCost, nodeIds
RETURN index, totalCost, nodeIds ORDER BY index;
```

It yields `index` (from 0), `sourceNode`, `targetNode`, `totalCost`, `nodeIds` and `asOf`, one row per route,
cheapest first. There are fewer than `k` rows when the graph has fewer routes. Without a weight, each
relationship costs 1.

## `engram.algo.project`

Builds a graph in memory from **rows**, for weights your query computes. It writes nothing to the store.

```cypher
MATCH (a:Person)-[r:KNOWS]->(b:Person)
WITH collect({source: id(a), target: id(b), weight: 1.0 / (1.0 + r.years)}) AS edges
CALL engram.algo.project({name: 'closeness', nodeLabels: ['Person'], edges: edges, orientation: 'UNDIRECTED'})
YIELD projection
MATCH (s:Person {name: 'Ada'}), (t:Person {name: 'Di'})
CALL engram.algo.kShortestPaths.stream({projection: projection,
  sourceNode: id(s), targetNode: id(t), k: 3})
YIELD index, totalCost
RETURN index, totalCost ORDER BY index;
```

| key | type | meaning |
|---|---|---|
| `name` | string, required | not empty, and without `#` |
| `edges` | list of maps, required | each `{source, target, weight}`. `source` and `target` are nodes or node ids |
| `nodeLabels` | string or list | the nodes of the projection, so a node with no edge is included. Every node unless set |
| `orientation` | as above | `'NATURAL'` unless set |

It yields `projection`, `nodeCount`, `relationshipCount`, `outsideProjection` and `asOf`. Pass `projection` to
an algorithm. It cannot be combined with `nodeLabels`, `relationshipTypes`, `relationshipWeightProperty` or
`orientation`, which it has already fixed.

- A missing, non-numeric or non-finite weight is refused. It is never defaulted.
- The projection lives until its statement ends, and only that statement can use it.
- Call it once, after an aggregation such as `collect()`, not once per row.
- Its size counts against the byte ceiling below, with your tenant's other live projections.

## Size limits

A run that would exceed a ceiling is refused with a `SemanticError` that names the measured size, the ceiling
and the environment variable that moves it, before anything large is allocated. For a server, set the environment variable: `ENGRAM_` and the setting's name in
capitals, such as `ENGRAM_ALGO_NODE_CEILING`. For an embedded database, set the setting by name.

| ceiling | default | setting |
|---|---|---|
| nodes | 20,000,000 | `algo_node_ceiling` |
| relationships | 200,000,000 | `algo_edge_ceiling` |
| working set | 2 GiB | `algo_byte_ceiling` |
| steps: nodes × relationships for `betweenness` (or `samplingSize` × relationships) and `closeness`, × `k` for `kShortestPaths` with `k` above 1, and the pairs compared by `nodeSimilarity` and `knn` | 10,000,000,000 | `algo_work_ceiling` |
| kept results | 512 MiB | `algo_cache_bytes` |

## In the source

| What | Where |
|---|---|
| configuration keys, modes and refusals | [`crates/engram-graph/src/algo/proc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/proc.rs): `parse_config`, `KEYS` |
| defaults and the `stats` distribution | [`crates/engram-graph/src/algo/modes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/modes.rs): `AlgoConfig`, `distribution` |
| the run and the write-back | [`crates/engram-graph/src/algo/run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/run.rs): `algo_run`, `algo_write_back` |
| ceilings | [`crates/engram-graph/src/algo/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/mod.rs) |
| tests | [`every_algorithm_config_key_changes_the_answer_it_names.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/every_algorithm_config_key_changes_the_answer_it_names.rs) |
