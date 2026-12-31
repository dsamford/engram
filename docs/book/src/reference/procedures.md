# Cypher procedures

A procedure is a named operation you run from Cypher with `CALL`. Engram has 85 of them: searches over
indexes, graph algorithms, the change feed, reads at an earlier point, exports and operational calls. Use
this page to find one and its signature, and follow the link for arguments, examples and refusals.

```cypher
CALL dbms.components() YIELD name, versions, edition
RETURN name, versions, edition
```

## How to call one

Arguments are positional and the parentheses are required. Procedure names are case-insensitive. The columns
in `YIELD` are case-sensitive.

| rule | example |
|---|---|
| A `CALL` that ends the query returns every declared column. | `CALL db.labels()` |
| Anywhere else, `YIELD` is required and names the columns to bind. | `CALL db.labels() YIELD label RETURN label` |
| `AS` renames a column, and `WHERE` filters the rows. | `CALL db.labels() YIELD label AS l WHERE l STARTS WITH 'P' RETURN l` |
| A procedure runs once for each input row. | `MATCH (d:Doc) CALL db.create.setNodeVectorProperty(d, 'embedding', [0.1, 0.9])` |
| The two `db.create.*` procedures yield nothing. Rows pass through them, and they never need `YIELD`. | as above |

`YIELD *`, and a call without its parentheses, are accepted only where the `CALL` is
the whole statement. A `YIELD` of a column the procedure does not have is refused,
and the message lists the ones it does.

**Whole-number floats.** Some drivers send every number as a float. A count argument of a search procedure
(`k`, `limit`, `skip`), the `ttlSeconds` of `engram.snapshot.pin` and the `appliedThrough` of
`engram.follower.advance` accept a float whose value is whole: `10.0` is `10`, and `2.5` is refused. Cypher's
own `SKIP`, `LIMIT` and `SEARCH … LIMIT`, function arguments, index options and the `limit` of
`db.cdc.query` take an integer only.

## Which page to read

| page | answers |
|---|---|
| [Search and vectors](./procedures-search.md) | How do I search a vector, full-text or sparse index, fuse or rerank results, or write an embedding? |
| [Graph algorithms](./procedures-algorithms.md) | How do I run PageRank, communities, centrality or shortest paths, and configure them? |
| [Change feed](./procedures-change-feed.md) | How do I follow every committed change, and when is a position refused? |
| [Point-in-time reads](./procedures-snapshots.md) | How do I read the graph as it stood earlier? |
| [Exports](./procedures-exports.md) | How do I take a label or a relationship type out of the graph? |
| [Introspection and operations](./procedures-operations.md) | What is in the graph, are its constraints sound, and how do I checkpoint, adopt identities or follow another engine? |

## Every procedure

An argument in square brackets is optional. **Mode** says what a call needs:

| mode | in a read-only transaction | right needed when sessions authenticate |
|---|---|---|
| read | allowed | `READ` on the graph |
| write | refused | `WRITE` on the whole graph |
| dbms | allowed | `READ` on the graph |
| server | as its read or write kind | the `server_admin` role |

A few calls need more, noted in the table. See [Administration](../using/administration-grants.md#the-statements).

| procedure | mode | purpose |
|---|---|---|
| [`ai.text.embedBatch(resources, provider, [configuration])`](./procedures-search.md#aitextembedbatch) | read | embed a list of texts in one provider call |
| [`db.awaitIndex(indexName, [timeOutSeconds])`](./procedures-operations.md#dbawaitindex) | read | wait until one index is built |
| [`db.awaitIndexes([timeOutSeconds])`](./procedures-operations.md#dbawaitindexes) | read | answer `true` at once, for drivers that call it |
| [`db.cdc.current()`](./procedures-change-feed.md) | read | the position after the graph's last change |
| [`db.cdc.earliest()`](./procedures-change-feed.md) | read | the oldest position the feed can answer from |
| [`db.cdc.query(from, [selectors], [options])`](./procedures-change-feed.md) | read | the changes after a position |
| [`db.create.setNodeVectorProperty(node, key, vector)`](./procedures-search.md#dbcreatesetnodevectorproperty) | write | store a node's vector as `VECTOR<FLOAT32>` |
| [`db.create.setRelationshipVectorProperty(relationship, key, vector)`](./procedures-search.md#dbcreatesetnodevectorproperty) | write | the same for a relationship |
| [`db.index.fulltext.queryNodes(indexName, queryString, [options])`](./procedures-search.md#dbindexfulltextquerynodes) | read | full-text search |
| [`db.index.fulltext.queryRelationships(indexName, queryString, [options])`](./procedures-search.md#dbindexfulltextqueryrelationships) | read | the same over relationships |
| [`db.index.fulltext.listAvailableAnalyzers()`](./procedures-search.md#dbindexfulltextlistavailableanalyzers) | read | the analyzers an index or a query may name |
| [`db.index.vector.queryNodes(indexName, numberOfNearestNeighbours, query)`](./procedures-search.md#dbindexvectorquerynodes) | read | nearest nodes in a vector index |
| [`db.index.vector.queryRelationships(indexName, numberOfNearestNeighbours, query)`](./procedures-search.md#dbindexvectorqueryrelationships) | read | nearest relationships in a vector index |
| [`db.labels()`](./procedures-operations.md#what-is-in-the-graph) | read | every label in use |
| [`db.propertyKeys()`](./procedures-operations.md#what-is-in-the-graph) | read | every property name the graph has used, deleted ones included |
| [`db.relationshipTypes()`](./procedures-operations.md#what-is-in-the-graph) | read | every relationship type in use |
| [`db.schema.nodeTypeProperties()`](./procedures-operations.md#dbschema) | read | the properties of each set of labels, with their types |
| [`db.schema.relTypeProperties()`](./procedures-operations.md#dbschema) | read | the same for each relationship type |
| [`db.schema.visualization()`](./procedures-operations.md#dbschema) | read | the labels, and the types that join them |
| [`dbms.components()`](./procedures-operations.md#dbmscomponents) | dbms | the server's name, version and edition |
| [`engram.algo.<algorithm>.stream([config])`](./procedures-algorithms.md) | read | one row per node, for each of the fourteen algorithms below |
| [`engram.algo.<algorithm>.stats([config])`](./procedures-algorithms.md) | read | one summary row |
| [`engram.algo.<algorithm>.mutate([config])`](./procedures-algorithms.md) | write | keep the result in memory under a key |
| [`engram.algo.<algorithm>.write([config])`](./procedures-algorithms.md) | write | store the result as a node property |
| [`engram.algo.kShortestPaths.stream([config])`](./procedures-algorithms.md#engramalgokshortestpathsstream) | read | the `k` shortest loopless routes between two nodes |
| [`engram.algo.nodeSimilarity.<mode>([config])`](./procedures-algorithms.md#engramalgonodesimilarity) | as the mode | nodes that share neighbours |
| [`engram.algo.knn.<mode>([config])`](./procedures-algorithms.md#engramalgoknn) | as the mode | the nodes nearest to each by their values |
| [`engram.algo.astar.stream([config])`](./procedures-algorithms.md#engramalgoastarstream) | read | the cheapest route between two nodes that have a place |
| [`engram.algo.project([config])`](./procedures-algorithms.md#engramalgoproject) | read | build a graph for an algorithm from rows |
| [`engram.algo.result.list()`](./procedures-algorithms.md#reading-a-kept-result) | read | the results `mutate` kept |
| [`engram.algo.result.stream(config)`](./procedures-algorithms.md#reading-a-kept-result) | read | the rows of a kept result |
| [`engram.algo.result.pairs(config)`](./procedures-algorithms.md#reading-a-kept-result) | read | the pairs of a kept similarity result |
| [`engram.algo.result.drop(config)`](./procedures-algorithms.md#reading-a-kept-result) | write | remove a kept result |
| [`engram.checkpoint()`](./procedures-operations.md#engramcheckpoint) | write, server | seal and spill the paged store |
| [`engram.constraints.check()`](./procedures-operations.md#engramconstraintscheck) | read | verify uniqueness and key constraints, member by member |
| [`engram.export.file(label, file, [options])`](./procedures-exports.md#engramexportfile) | read, and the `EXPORT` grant | write a label or type to a file on the server |
| [`engram.export.nodes(label, [options])`](./procedures-exports.md#engramexportnodes) | read | return a label's nodes as rows |
| [`engram.export.relationships(type, [options])`](./procedures-exports.md#engramexportrelationships) | read | return a type's relationships as rows |
| [`engram.follower.advance(stream, appliedThrough)`](./procedures-operations.md#engramfolloweradvance) | write, and the `follower:<realm>` role | raise a follower stream's mark |
| [`engram.follower.streams()`](./procedures-operations.md#engramfollowerstreams) | read, and the `follower:<realm>` role | where the caller's streams stand |
| [`engram.fulltext.search(indexName, query, [options])`](./procedures-search.md#engramfulltextsearch) | read | full-text search that also yields ids |
| [`engram.identity.adopt(node, elementId)`](./procedures-operations.md#engramidentityadopt) | write, and the `tenant_admin:<realm>` role | give a node the element id it had elsewhere |
| [`engram.rerank.maxsim(query, candidates, [options])`](./procedures-search.md#engramrerankmaxsim) | read | rerank candidates by late interaction |
| [`engram.search.hybrid(spec)`](./procedures-search.md#engramsearchhybrid) | read | fuse several searches by reciprocal rank |
| [`engram.snapshot.list()`](./procedures-snapshots.md) | read, server | the graph's live pins |
| [`engram.snapshot.pin(name, ttlSeconds)`](./procedures-snapshots.md) | read, server | pin the graph as it stands now |
| [`engram.snapshot.release(name)`](./procedures-snapshots.md) | read, server | release a pin |
| [`engram.snapshot.run(bookmark, statement, [params])`](./procedures-snapshots.md) | read | run a read statement at an earlier point |
| [`engram.sparse.search(indexName, query, k, [options])`](./procedures-search.md#engramsparsesearch) | read | the best matches in a sparse index |
| [`engram.stats.property(label, property)`](./procedures-operations.md#engramstatsproperty) | read | the planner's statistics for one property |
| [`engram.vector.search(indexName, k, query, [options])`](./procedures-search.md#engramvectorsearch) | read | vector search with filters inside the index |

The fourteen algorithms are `articleRank`, `betweenness`, `bfs`, `closeness`, `degree`, `eigenvector`, `labelPropagation`,
`localClusteringCoefficient`, `louvain`, `pageRank`, `scc`, `sssp`, `triangleCount` and `wcc`. Each has all
four modes, which makes 56 names. `nodeSimilarity` and `knn` have the four modes too, with rows of their own. `kShortestPaths` and
`astar` only `stream`.

## What a refusal looks like

| cause | status code |
|---|---|
| no such procedure | `Neo.ClientError.Procedure.ProcedureNotFound`, naming it |
| an index name that does not exist | `Neo.ClientError.Statement.ExecutionFailed` |
| the wrong number of arguments, an argument of the wrong type, an unknown option key, a missing `YIELD` | `Neo.ClientError.Statement.SemanticError` |
| the session lacks the right or the role, or may not read a property the call reads | `Neo.ClientError.Security.Forbidden` |
| a write-mode call in a read-only transaction | `Neo.ClientError.Statement.AccessMode` |

An unknown option is refused by name, so a misspelt `limit` never returns every row. One refusal has another code: a
wrong selector of `db.cdc.query` is `ExecutionFailed`.
 [Errors](./errors.md)
says what to do about each code.

## APOC procedures

Five of APOC's writing procedures are built in, for statements you bring along. Each runs as the Cypher beside it, with the
same rights, constraints and encryption. In new statements write the Cypher.

| procedure | the same as |
|---|---|
| `apoc.create.node(labels, props) YIELD node` | `CREATE (node:$(labels) …)` |
| `apoc.create.relationship(from, type, props, to) YIELD rel` | `CREATE (from)-[rel:$(type) …]->(to)` |
| `apoc.create.addLabels(nodes, labels) YIELD node` | `SET node:$(labels)`, for one node or a list |
| `apoc.merge.node(labels, identity, [onCreate], [onMatch]) YIELD node` | `MERGE (node:$(labels) …) ON CREATE SET … ON MATCH SET …` |
| `apoc.merge.relationship(from, type, identity, onCreate, to, [onMatch]) YIELD rel` | the same for a relationship |

```cypher
UNWIND $rows AS row
CALL apoc.merge.node([row.kind], {id: row.id}, {made: timestamp()}, {seen: timestamp()}) YIELD node
RETURN count(node) AS n
```

- Write the identity of a merge as a map: `{id: row.id}`. A parameter or a variable in its place is refused.
- Give nodes, not ids. A property value that turns out null is refused, where APOC accepts it.
- `DENY EXECUTE ON PROCEDURE` refuses them.

**If a program of yours lets statements through by looking for `CREATE`, `MERGE` or `SET`, it does not see these five.** Use a
read-only role, or open the transaction for reading. Both refuse them.

## What is not supported

These are often called by Neo4j tooling and are not available:

- `db.resampleIndex`, `db.resampleOutdatedIndexes`, `db.stats.*`, `dbms.queryJmx`, `dbms.listQueries`;
- `dbms.security.*`: manage roles, grants and bindings with
  [administrative statements](../using/administration.md);
- APOC, except [these five](#apoc-procedures).

You cannot add a procedure. There is no plugin interface: a procedure is a catalogue entry and a body in the
engine's source.

## In the source

| What | Where |
|---|---|
| the catalogue: every signature, mode and scope | [`crates/engram-proc/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/src/lib.rs): `CATALOG`, `ProcedureSignature` |
| dispatch to each body | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `call_procedure`, `call_signature` |
| `YIELD` binding | [`crates/engram-graph/src/procbind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/procbind.rs): `resolve_bindings`, `emit_procedure_rows` |
| the right each call needs | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer` |
| every procedure called through the library | [`crates/engram/tests/every_procedure_answers_through_the_library.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_procedure_answers_through_the_library.rs) |
