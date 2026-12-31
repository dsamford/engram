# Schema, indexes and constraints

You can store nodes and relationships without declaring anything. You declare two
things when you need them:

- an **index**, to find data faster;
- a **constraint**, to refuse data that breaks a rule.

| page | what it answers |
|---|---|
| [Range and trigram indexes](./schema-indexes.md) | finding nodes by property value or by part of a string. Is my index used? When is it built? |
| [Search indexes](./schema-search-indexes.md) | vector, full-text and sparse indexes, and their settings |
| [Constraints](./schema-constraints.md) | uniqueness, keys and required properties. How one is built over existing data |
| [Schema statements](./schema-statements.md) | `SHOW`, `DROP`, what `IF NOT EXISTS` does, schema changes in a transaction |

## The short version

```cypher
CREATE CONSTRAINT person_id IF NOT EXISTS FOR (p:Person) REQUIRE p.id IS UNIQUE
```

```cypher
CREATE INDEX person_name IF NOT EXISTS FOR (p:Person) ON (p.name)
```

```cypher
MATCH (p:Person {name: 'Ada'}) RETURN p.id AS id
```

Declare a uniqueness constraint on whatever identifies a thing in your
application. It also gives you a fast lookup by exact value, but it
[does not serve ranges or prefixes](./schema-constraints.md#a-constraint-does-not-serve-ranges).
Then add a range index for each other property you search by.

## Choose an index

```mermaid
flowchart TD
    Q{What do you search by?} -->|"exact value, prefix or range"| R[Range index]
    Q -->|"a value that identifies it"| U[Uniqueness constraint]
    Q -->|"a place, a distance"| P[Point index]
    Q -->|"part of a string, regex"| T[Trigram index]
    Q -->|"words, ranked"| F[Full-text index]
    Q -->|"similar embeddings"| V[Vector index]
    Q -->|"learned term weights"| S[Sparse index]
```

| you write | declare |
|---|---|
| `MATCH (p:Person {email: $e})` | range index on `email`, or a uniqueness constraint |
| `WHERE p.born > 1800` | range index on `born`, also for a date or a time |
| `WHERE p.name STARTS WITH 'A'` | range index on `name` |
| `WHERE p.id IN $ids` | range index or uniqueness constraint on `id` |
| `WHERE d.body CONTAINS 'loom'`, `ENDS WITH`, `=~` | trigram index on `body` |
| `WHERE point.distance(s.at, $here) < 500` | point index on `at` |
| the best matches for some words | full-text index |
| the nearest embeddings | vector index |

## Every kind

| kind | create | on relationships |
|---|---|---|
| range | `CREATE INDEX name FOR (n:Label) ON (n.a, n.b)` | [yes](./schema-indexes.md#on-relationships) |
| trigram | `CREATE TRIGRAM INDEX name FOR (n:Label) ON (n.a)`, or `CREATE TEXT INDEX` | no |
| point | `CREATE POINT INDEX name FOR (n:Label) ON (n.a)` | no |
| vector | `CREATE VECTOR INDEX name FOR (n:Label) ON n.a` | yes |
| full-text | `CREATE FULLTEXT INDEX name FOR (n:A\|B) ON EACH [n.a, n.b]` | yes |
| sparse | `CREATE SPARSE INDEX name FOR (n:Label) ON (n.a)` | no |
| uniqueness | `CREATE CONSTRAINT name FOR (n:Label) REQUIRE n.a IS UNIQUE` | yes |
| key | `… REQUIRE (n.a, n.b) IS NODE KEY` | yes, `IS RELATIONSHIP KEY` |
| existence | `… REQUIRE n.a IS NOT NULL` | yes |
| property type | `… REQUIRE n.a IS :: INTEGER` | yes |

List what exists with `SHOW INDEXES` and `SHOW CONSTRAINTS`. Remove with
`DROP INDEX name` and `DROP CONSTRAINT name`.

`CREATE LOOKUP INDEX` is refused with `Neo.ClientError.Statement.NotSupported`.
Finding nodes by label and relationships by type is always fast and needs no index.

## What does not exist

- **No schema migrations.** Nothing tracks versions or order. Write your
  statements with `IF NOT EXISTS` and run them from your own tool.
- **No way to force an index.** A [planner hint](./cypher-support-clauses.md#planner-hints)
  is checked and never followed.
- **No statement that says how a label is owned** by tenants.

See the [Roadmap](../roadmap.md).

## Next

- [Indexes](../architecture/indexes.md): how each kind is built and read.
- [Tuning guide](../reference/tuning.md): when a query is slow.

## In the source

| what | where |
|---|---|
| The schema grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `schema_cmd` |
| Definitions, options, `SHOW`, constraint builds | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `IndexDef`, `VectorConfig`, `SparseConfig`, `show_schema` |
| Tests | [`crates/engram-graph/tests/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/schema.rs), [`crates/engram-graph/tests/show_schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/show_schema.rs) |
