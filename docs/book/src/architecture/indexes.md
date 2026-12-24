# Indexes

An index finds rows by value without reading a whole label. This page lists the kinds Engram has, what each
one answers, where it lives and how it is kept current. Read it to choose an index, or to find the page that
explains one. [Schema, indexes and constraints](../using/schema.md) shows the statements that create them.

## The kinds

| Index | Answers | Declared with | Kept across a restart |
|---|---|---|---|
| [Range](./indexes-range.md) | `=`, `IN`, `<`, `>`, `STARTS WITH`, ordering | `CREATE INDEX` on one property | yes, in paged mode |
| [Composite](./indexes-range.md#composite-indexes) | `=` on several string properties at once | `CREATE INDEX` on two or more | no, joined again from the range indexes |
| [Vector](./indexes-vector.md) | nearest neighbours of an embedding | `CREATE VECTOR INDEX` | yes, in paged mode |
| [Full-text](./indexes-text.md#full-text-indexes) | words, ranked by relevance | `CREATE FULLTEXT INDEX` | no |
| [Trigram](./indexes-text.md#trigram-indexes) | `CONTAINS`, `ENDS WITH`, `=~` | `CREATE TRIGRAM INDEX` | no |
| [Sparse](./indexes-text.md#sparse-indexes) | learned sparse vectors, a weight for each term | `CREATE SPARSE INDEX` | no |
| [Constraint markers](#constraint-markers) | `=` on a constraint's properties | `CREATE CONSTRAINT ... IS UNIQUE` or `NODE KEY` | they are rows of the store |

Adjacency tables and label memberships are not declared, but work the same way and are used the most. They are
in [the catalogue](./derived-structures-catalogue.md).

## What they share

**Every index is computed from the rows and never decides what is true.** Losing one costs time. The only
exception is the constraint markers, which are rows themselves.

They live in memory and follow [one mechanism](./derived-structures.md):

The diagram shows an index from its declaration to a query:

```mermaid
flowchart LR
    C["CREATE INDEX"] -->|records the definition| D["catalogue"]
    D --> B["build: at the next start, or at first use"]
    B --> S["snapshot in memory"]
    W["writes"] --> L["change log"] --> S
    S --> Q["seek proposes candidates"]
    Q --> V["the predicate is tested again"]
```

- **`CREATE INDEX` returns at once.** It records the definition. The first query that needs the index builds
  it, on its own thread. A server start builds every declared index as far as memory allows: full-text indexes
  once it accepts connections, all others before.
- **A write costs one log entry**, and the index catches up when it is next used.
- **Most indexes only propose candidates.** The query still tests each candidate, so an index can make an
  answer faster and not different.
- **Each index is held to memory limits.** When a build does not fit, the query scans instead and gives the
  same answer. See [Indexes and memory](./indexes-memory.md).

## The detail pages

| Page | Answers |
|---|---|
| [Range and composite indexes](./indexes-range.md) | How is one built, updated and folded? What is a composite made of? |
| [Seeks](./indexes-seeks.md) | Why was my index not used? Which predicates can use one? |
| [Vector indexes](./indexes-vector.md) | How is a search answered? What do quantization and filters do? |
| [Text and sparse indexes](./indexes-text.md) | How is text split and scored? When does a trigram index decline? |
| [Indexes and memory](./indexes-memory.md) | When is a build declined? What is let go of when memory is short? |

## Constraint markers

A uniqueness or node key constraint is enforced by the key space, and not by a lookup that could race. Each
constrained value writes a **marker row**, whose key holds a digest of the value and whose content names the
owner. Two transactions that create the same value write the same key, and
[one of them loses at commit](./write-path-commit.md#what-validation-checks).

The marker is also an index. A lookup on **exactly** the constraint's properties is one point read of the
marker, then a read of the node it names:

```cypher
CREATE CONSTRAINT book_isbn FOR (b:Book) REQUIRE b.isbn IS UNIQUE;
MATCH (b:Book {isbn: '978-0'}) RETURN b.title;
```

You do not need another index on `isbn` for this. The lookup sees the transaction's own writes.
`engram_seeks_served_by_a_constraints_markers_total` counts these seeks.

A list works the same way when the constraint has one property. Each value costs one point read:

```cypher
MATCH (b:Book) WHERE b.isbn IN $isbns AND b.status IN ['new', 'used'] RETURN b.title;
```

With a range index on `status`, this reads the books in `$isbns`, not every new or used book.

- **A statement that reads** keeps a range index on `isbn` itself when its seek would use that index and the index
  can answer without being built.
- **A statement that writes** takes the markers either way. It records every value in the list as a condition,
  also those that no node holds.

A value that comes from the row, as in `UNWIND $isbns AS i MATCH (b:Book) WHERE b.status = 'new' AND b.isbn = i`,
is looked up by the marker wherever it stands in the `WHERE`.

A constraint is not used this way while it is still being built, because a missing marker then proves nothing.
Neither is one over an encrypted property, nor a value no marker is written for, such as a null or a NaN.

**The key holds a digest and not the value.** In a store encrypted at rest the digest is keyed with the
graph's own key. Someone with a copy of the files cannot test a guessed value against it. In a store that is
not encrypted, the value is readable in the record beside it anyway. A directory that is
[encrypted later](../using/encryption-migration.md#turning-it-on-for-an-existing-directory) moves its markers
to the keyed digest before it serves a statement on that graph, and each start moves those of the graphs
nobody opens.

## What does not exist

- **No composite index over two labels**, and none over values that are not strings. A node with another type
  in one of the properties is left out of the composite.
- **No partial index**, that is, an index over only the rows that match a condition. A vector index's
  [filter properties](./indexes-vector.md#filtered-search) limit a search and not what the index holds.
- **Hints do not force a plan.** A hint is checked and never changes the plan. A hint that names an index the
  graph does not have is refused.
- **No build when an index is created.** `CREATE INDEX` does not wait for one.
- **No choice of full-text analyzer**, and no setting for BM25's parameters.
- **No full-text index over relationships.** Vector indexes over relationships do exist.

See [Roadmap](../roadmap.md).

## In the source

| What | Where |
|---|---|
| Definitions and the statements behind them | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs) (`IndexDef`) |
| Range, trigram and full-text structures | [`crates/engram-store/src/index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index.rs), [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs), [`crates/engram-store/src/term.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/term.rs) |
| Vector and sparse structures | [`crates/engram-graph/src/vector_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vector_index.rs), [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs) |
| Constraint markers | [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) (`marker_body`, `tuple_digest`) |
| Tests | [`crates/engram-graph/tests/constraint_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/constraint_markers.rs), [`crates/engram-graph/tests/a_list_on_a_constraints_key_is_sought_by_its_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_list_on_a_constraints_key_is_sought_by_its_markers.rs), [`crates/engram-graph/tests/a_small_label_is_sought_by_its_uniqueness_constraints_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_small_label_is_sought_by_its_uniqueness_constraints_markers.rs), [`crates/engram-graph/tests/unique_markers_are_keyed_once_the_directory_is_encrypted.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/unique_markers_are_keyed_once_the_directory_is_encrypted.rs) |
