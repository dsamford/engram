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

A name is `engram.algo.<algorithm>.<mode>`. Each of the twelve algorithms has four modes:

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

> **Known limit.** Over a [projection built from rows](#engramalgoproject), `stats` reports the
> `relationshipCount` of the whole stored graph, not of that projection. Use the `relationshipCount` that
> `engram.algo.project` yields.

## Configuration

Every call takes one optional map. Leave it out to run over the whole graph with the defaults. The map is
evaluated for each input row, and rows with the same map as the row before share one run.

| key | type | default | used by |
|---|---|---|---|
| `nodeLabels` | string or list | every node | all |
| `relationshipTypes` | string or list | every type | all |
| `orientation` | `'NATURAL'`, `'REVERSE'` or `'UNDIRECTED'` | `'NATURAL'` | all |
| `relationshipWeightProperty` | string | unweighted | `degree`, `sssp`, `kShortestPaths` |
| `projection` | string | none | all: a handle from [`engram.algo.project`](#engramalgoproject) |
| `sourceNode` | node id | required | `bfs`, `sssp`, `kShortestPaths` |
| `targetNode` | node id | required | `kShortestPaths` |
| `k` | integer, at least 1 | 1 | `kShortestPaths` |
| `maxIterations` | integer, 1 to 100 | 20 | `pageRank`, `labelPropagation`, `louvain` |
| `tolerance` | number | 1e-7 | `pageRank` |
| `dampingFactor` | number, at least 0 and below 1 | 0.85 | `pageRank` |
| `resolution` | number | 1.0 | `louvain` |
| `mutateKey` | string | required | `mutate`, `result.stream`, `result.drop` |
| `writeProperty` | string | required | `write` |
| `writeBatchSize` | integer | 10,000 | `write`: how many nodes are written at a time. It is not a transaction size |
| `concurrency` | integer, at least 1 | the server's width | lowers the number of threads. It cannot raise it |
| `graphalytics` | boolean | `false` | selects the [LDBC Graphalytics semantics](../architecture/graph-algorithms.md#ldbc-graphalytics) |

A value of `maxIterations` outside 1 to 100 is brought into that range.

An unknown key is refused, with the closest known key as a suggestion. `sourceNode` and `targetNode` are node
ids: pass `id(n)`, not the node. A node outside the chosen labels is refused rather than answered as
unreachable. A relationship without the weight property, or whose weight is not a number, counts as 1.0.
`sssp` refuses a negative weight.

A session that may not read the weight property, or write the target property, is refused.

## Storing a result on the nodes

```cypher
CALL engram.algo.wcc.write({nodeLabels: ['Person'], relationshipTypes: ['KNOWS'], writeProperty: 'component'})
YIELD nodesWritten, asOf, committedAt
RETURN nodesWritten, asOf, committedAt;
```

The algorithm reads a snapshot, computes, and then sets the property in one transaction. A failure leaves
nothing behind. The values describe the graph at `asOf`, so they can already be out of date at `committedAt`.
A node with no value, such as one `bfs` cannot reach, is not written. `write` is refused inside an explicit
transaction: use `mutate` there.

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
| `engram.algo.result.list()` | `mutateKey`, `algorithm`, `asOf`, `nodeCount`, `bytes`, `stale` |
| `engram.algo.result.drop({mutateKey})` | `mutateKey`, `dropped` |

- A kept result never changes when the graph does. `stale` is true once the graph has committed since `asOf`.
  Run `mutate` again to replace it.
- Results live in memory and are lost at a restart. Each graph's are held to 512 MiB unless
  `algo_cache_bytes` says otherwise. Reading a result that was evicted or never kept is an error, not an
  empty answer.
- A result belongs to the graph, whoever computed it. It is served only to a session that may read every
  property it was computed from. For a result built from rows, that is everything the computing statement could
  read. To any other session it does not exist: `stream` says nothing is cached, `list` omits it, `drop`
  answers `false`, and a `mutate` under the same key answers normally but keeps nothing.
- A `mutate` also keeps nothing if a property it read was encrypted while it ran.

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

> **Known limit.** `betweenness` halves its scores for an undirected graph, but does not for an
> `'UNDIRECTED'` projection built from rows. Divide those scores by 2 to compare the two.

## Size limits

A run that would exceed a ceiling is refused with a `SemanticError` that names the measured size, the ceiling
and the environment variable that moves it, before anything large is allocated. For a server, set the environment variable: `ENGRAM_` and the setting's name in
capitals, such as `ENGRAM_ALGO_NODE_CEILING`. For an embedded database, set the setting by name.

| ceiling | default | setting |
|---|---|---|
| nodes | 20,000,000 | `algo_node_ceiling` |
| relationships | 200,000,000 | `algo_edge_ceiling` |
| working set | 2 GiB | `algo_byte_ceiling` |
| nodes × relationships, for `betweenness` and `closeness`, and × `k` for `kShortestPaths` with `k` above 1 | 10,000,000,000 | `algo_work_ceiling` |
| kept results | 512 MiB | `algo_cache_bytes` |

## In the source

| What | Where |
|---|---|
| configuration keys, modes and refusals | [`crates/engram-graph/src/algo/proc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/proc.rs): `parse_config`, `KEYS` |
| defaults and the `stats` distribution | [`crates/engram-graph/src/algo/modes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/modes.rs): `AlgoConfig`, `distribution` |
| the run and the write-back | [`crates/engram-graph/src/algo/run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/run.rs): `algo_run`, `algo_write_back` |
| ceilings | [`crates/engram-graph/src/algo/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/mod.rs) |
| tests | [`every_algorithm_config_key_changes_the_answer_it_names.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/every_algorithm_config_key_changes_the_answer_it_names.rs) |
