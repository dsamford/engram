# Core concepts

This page defines the words the rest of the book uses: first the data model you query, then how Engram stores it.
Read the first half before you design a graph, and the second before you tune or operate one. For a quick lookup, use
the [Glossary](../reference/glossary.md).

## The data model

### Nodes

A node is an entity with an **id**, a set of **labels** and a map of **properties**. The engine assigns the id, and it
stays the same for the life of the node.

```cypher
CREATE (p:Person:Writer {name: 'Ada', born: 1815})
```

This is one node with two labels and two properties.

### Relationships

A relationship connects exactly two nodes. It has an id, one **type**, a **direction** and its own properties.

```cypher
MATCH (a:Writer {name: 'Ada'})
CREATE (a)-[:WROTE {year: 1843}]->(b:Book {title: 'Notes'})
```

- It has exactly one type, never none and never several.
- The direction is always stored, and a query may ignore it: `-[r]-` matches either way, and `-[r]->` one way.

### Labels

A label is a set a node belongs to. `MATCH (p:Person)` scans a label, and indexes and constraints attach to one.

Engram stores labels twice: on the node, to read the labels of a node you already have, and as one row for each label
and node, to scan a label without touching other nodes. A scan of `Person` does not slow down as other labels grow.

### Properties

A property holds a boolean, an integer, a float, a string, a temporal value, a vector kind, or a list whose items all
have one simple type. A map is a value a query can build and return, but not store. Neither is a list of lists. See
[the value model](../using/cypher-support-types.md#the-types).

**Setting a property to null removes it.** `CREATE (:Person {nickname: null})` stores no `nickname`. `keys(n)` and
`properties(n)` omit it, and `n.nickname IS NULL` is true.

**Null means unknown.** `null = 'x'` is neither true nor false, and a `WHERE` drops a row whose condition is unknown.
Use `IS NULL` to test for it.

### Transactions

A statement on its own is a transaction. A driver can also open one explicitly and commit several statements together.
Either way, all of its writes become visible at once or not at all. See
[Transactions and isolation](../using/transactions.md).

### Realms and namespaces

A server can hold more than one graph. A **realm** is a tenant. A **namespace** is one graph inside a realm. A
statement acts on one graph, written `realm/namespace`. A server that declares nothing serves `1/1`, and you will not
meet these until you add a second. See [Administration](../using/administration-tenants.md#declaring-a-namespace).

## How Engram stores it

The diagram follows a write from the statement to the files.

```mermaid
flowchart LR
    Q["Statement"] --> K["Commit at one timestamp"]
    K --> W["Write-ahead log, synced"]
    K --> T["Tail, in memory"]
    T -->|seal| S["Segments, immutable"]
    S -->|compact| S2["Fewer, larger segments"]
    T -. "caught up from" .-> D["Derived structures"]
```

### Rows and keys

Everything is a row with a key. Every key has the same shape:

```text
realm:u32 │ namespace:u32 │ KIND:u8 │ partition:u32 │ <body> │ !commit_ts:u64
```

- The realm and namespace come first, so a scan stays inside one graph.
- **KIND** is one byte that says what the row is: a node, a relationship, a label membership, and so on.
- The partition groups rows that are scanned together.
- The commit timestamp comes last and is inverted, so the newest version sorts first.

See [Key encoding and on-disk formats](../architecture/key-encoding.md).

### Tokens

Label, relationship type and property names are stored once, in a catalogue, and each gets a 32-bit **token**. Records
hold tokens, so a long name costs four bytes in a record. A token never changes its meaning.

### Commit timestamps and versions

Each commit gets one **timestamp**, and every row it writes is a new version at that timestamp. This is MVCC:
multi-version concurrency control.

- A read uses a timestamp, its **snapshot**, and sees the newest version at or before it. Readers and writers do not
  block each other.
- [Compaction](../architecture/storage-engine.md) removes old versions that no open snapshot can see.
- A driver gets the timestamp back as a **bookmark**. With authentication on, it is sealed so that one tenant cannot
  see another's activity. See [Bookmarks](../using/result-paging-bookmarks.md#bookmarks).

A statement outside a transaction can see commits that land while it runs. An explicit transaction reads one snapshot
until it first writes. See [What one statement sees](../using/transactions-isolation.md#a-statement-on-its-own).

### Tail, segments and the log

New versions go to the **tail**, in memory, and to the **write-ahead log**, on disk. When the tail is large enough it
is **sealed** into an immutable **segment**. Compaction merges segments. In paged mode segments live in files and are
read through a bounded cache, so a graph can be larger than memory. See
[The storage engine](../architecture/storage-engine.md).

### Derived structures

Some things are computed from the rows and kept for speed: which nodes carry a label, which nodes are next to a node,
how many neighbours it has, and what an index contains. These are **derived structures**. A change log keeps them
current, and they can be rebuilt from the rows at any time. Only the rows are authoritative.

You meet them in three places:

- the `warmed in … ms` line at start-up, when the server builds most of them before it accepts connections;
- the `--refresh-after-writes` and `--refresh-pass-rows` flags, which control how a background thread keeps them
  current;
- a slower first read after a large burst of writes.

See [Derived structures](../architecture/derived-structures.md).

## Next

- [Cypher support](../using/cypher-support.md): the query language in detail.
- [How Engram is different](./how-its-different.md): these choices beside those of other systems.
- [Architecture overview](../architecture/overview.md): the map of the engine.

## In the source

| what | where |
|---|---|
| The key prefix | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs), `KeyPrefix`, `Realm`, `Namespace` |
| The kinds of row | [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs), `Kind` |
| Versions, the tail and segments | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs), `Store`; [`crates/engram-store/src/segment.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/segment.rs), `Segment` |
| The graph model | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs), `Graph` |
