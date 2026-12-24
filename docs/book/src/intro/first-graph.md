# Your first graph

This page builds a small graph and asks it the kind of question a graph database is for. It takes about five minutes
and needs a running server from [Getting started](./getting-started.md).

Start on an empty graph to see the same rows. If you wrote the two people from the last page, delete them first:

```cypher
MATCH (p:Person) DETACH DELETE p
```

## The graph

Three people and how they are connected:

```mermaid
flowchart LR
    M["Mary Somerville, born 1780"]
    C["Charles Babbage, born 1791"]
    A["Ada Lovelace, born 1815"]
    M -->|"MENTORED from 1833"| A
    M -->|INTRODUCED| C
    A -->|"COLLABORATED_WITH on 'Analytical Engine'"| C
```

## Create the nodes

```cypher
CREATE (ada:Person     {name: 'Ada Lovelace',    born: 1815}),
       (charles:Person {name: 'Charles Babbage', born: 1791}),
       (mary:Person    {name: 'Mary Somerville', born: 1780})
```

- `Person` is a **label**: a set the node belongs to.
- `name` and `born` are **properties**.
- `ada`, `charles` and `mary` are variables. They exist only inside this statement.

## Connect them

A relationship needs both of its ends. Each statement finds two nodes with `MATCH`, then joins them with `CREATE`:

```cypher
MATCH (a:Person {name: 'Mary Somerville'}), (b:Person {name: 'Ada Lovelace'})
CREATE (a)-[:MENTORED {from: 1833}]->(b)
```

```cypher
MATCH (a:Person {name: 'Mary Somerville'}), (b:Person {name: 'Charles Babbage'})
CREATE (a)-[:INTRODUCED]->(b)
```

```cypher
MATCH (a:Person {name: 'Ada Lovelace'}), (b:Person {name: 'Charles Babbage'})
CREATE (a)-[:COLLABORATED_WITH {on: 'Analytical Engine'}]->(b)
```

A relationship has a **direction**, exactly one **type**, and properties of its own. A query can follow the direction,
go against it, or ignore it.

## Ask questions

### Everyone, oldest first

```cypher
MATCH (p:Person)
RETURN p.name AS name, p.born AS born
ORDER BY p.born
```

```text
name               born
Mary Somerville    1780
Charles Babbage    1791
Ada Lovelace       1815
```

### Every relationship

`type(r)` returns a relationship's type as a string.

```cypher
MATCH (m:Person)-[r]->(p:Person)
RETURN m.name AS from, type(r) AS rel, p.name AS to
ORDER BY from, to
```

```text
from               rel                  to
Ada Lovelace       COLLABORATED_WITH    Charles Babbage
Mary Somerville    MENTORED             Ada Lovelace
Mary Somerville    INTRODUCED           Charles Babbage
```

### Who can Mary reach in one or two hops?

`[*1..2]` is a **variable-length path**: follow one or two relationships of any type.

```cypher
MATCH (m:Person {name: 'Mary Somerville'})-[*1..2]->(p:Person)
RETURN DISTINCT p.name AS reached
ORDER BY reached
```

```text
reached
Ada Lovelace
Charles Babbage
```

There are two routes to Charles: directly, and through Ada. `DISTINCT` keeps one.

To look five hops away, change the bound to `[*1..5]`. The query stays the same size. In SQL, each fixed hop is another join.

### How connected is each person?

`OPTIONAL MATCH` keeps a person even when the pattern finds nothing, and sets `r` to null.

```cypher
MATCH (p:Person)
OPTIONAL MATCH (p)-[r]->()
RETURN p.name AS name, count(r) AS out
ORDER BY out DESC, name
```

```text
name               out
Mary Somerville    2
Ada Lovelace       1
Charles Babbage    0
```

With a plain `MATCH`, Charles would be missing. `count(r)` counts values that are not null, so his count is 0.

## Make lookups fast

`MATCH (p:Person {name: …})` looked at every `Person`. On a large graph, declare an index:

```cypher
CREATE INDEX person_name FOR (p:Person) ON (p.name)
```

The same query then seeks the index. If names must be unique, a constraint gives you both. See
[Schema, indexes and constraints](../using/schema.md).

## Check it survived

Stop the server, start it again, and find the `warmed in` line in its output:

```text
[engram-server] warmed in 0 ms: 3 nodes, 3 out-edges, 3 in-edges, 8 adjacency table(s) holding 0 MB in 0 MB allocated, 0 more adopted from disk holding 0 MB; …
```

The server replayed three nodes and three relationships, and built its lookup tables before it accepted a connection.
There are eight adjacency tables because each direction has one for each of the three types and one for all types. See
[Derived structures](../architecture/derived-structures.md).

## Next

- [Core concepts](./core-concepts.md): labels, tokens and timestamps underneath.
- [Cypher support](../using/cypher-support.md): what the engine accepts and refuses.
- [Transactions and isolation](../using/transactions.md): several statements as one change.

## In the source

| what | where |
|---|---|
| This page as a program, with its answers asserted | [`crates/engram-graph/examples/first_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/first_graph.rs) |

Run it with `cargo run -p engram-graph --example first_graph`.
