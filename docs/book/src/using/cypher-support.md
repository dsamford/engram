# Cypher support

Engram runs **openCypher**, with much of Neo4j 5's syntax and some of Cypher 25's.
This page says what is supported, clause by clause, and where to read more.
Start here to find out whether a statement will run.

| page | what it answers |
|---|---|
| [Clauses](./cypher-support-clauses.md) | what each clause accepts, with examples. Subqueries, updates, procedures, parameters, `EXPLAIN` |
| [Patterns and subquery expressions](./cypher-support-patterns.md) | how patterns match. Variable length, quantified relationships, shortest paths, `EXISTS { }`, `COLLECT { }`, comprehensions |
| [Repeated parts and path selectors](./cypher-support-paths.md) | `((a)-->(b)){1,3}`, `SHORTEST 2`, `ALL SHORTEST`, and where a condition goes |
| [Operators and functions](./cypher-support-functions.md) | the complete list, taken from the evaluator |
| [Types and values](./cypher-support-types.md) | null, numbers, temporal values, vectors, equality and ordering, what a property can hold |
| [Search](./cypher-support-search.md) | vector, full-text, sparse and hybrid search, the `SEARCH` clause, reranking, embedding |
| [Gaps and differences](./cypher-support-gaps.md) | what openCypher or Neo4j has and Engram lacks, and statements that answer differently |

## Clauses at a glance

| clause | supported | notes |
|---|---|---|
| `MATCH`, `OPTIONAL MATCH` | yes | with [label expressions](./cypher-support-patterns.md#label-expressions) such as `A\|B` |
| `WHERE` | yes | after `MATCH`, `WITH`, `YIELD`, inside subqueries, and [inside a pattern](./cypher-support-patterns.md#a-condition-inside-a-pattern) |
| `RETURN`, `WITH` | yes | `DISTINCT`, `*`, aliases, grouping |
| `ORDER BY`, `SKIP`, `LIMIT` | yes | `OFFSET` is another word for `SKIP` |
| `UNWIND` | yes | |
| `UNION`, `UNION ALL` | yes | also inside `CALL { }`, `EXISTS { }`, `COUNT { }` and `COLLECT { }`. The two cannot be mixed |
| `CREATE` | yes | takes a parameter map: `CREATE (n:Person $props)` |
| `MERGE` | yes | `ON CREATE SET`, `ON MATCH SET`. Properties are written as a map literal |
| `SET`, `REMOVE` | yes | properties, `= map`, `+= map`, labels, and [names chosen at run time](./cypher-support-clauses.md#names-chosen-at-run-time) |
| `DELETE`, `DETACH DELETE` | yes | |
| `FOREACH` | yes | |
| `FINISH` | yes | ends a statement that returns nothing |
| `CALL { }`, `OPTIONAL CALL` | yes | `CALL (a, b) { }`, `CALL (*) { }`, and `CALL { WITH a … }` |
| `CALL { } IN TRANSACTIONS` | yes | `OF n ROWS`, `ON ERROR`, `REPORT STATUS`. Not inside another subquery or in a `UNION` |
| `CALL procedure() YIELD` | yes | a call that is the whole statement may leave the parentheses out, and may say `YIELD *` |
| `SEARCH` | yes | vector and full-text indexes |
| `USE NAMESPACE n` | yes | Engram's own. It reads a [shared namespace](./shared-namespaces.md) |
| `USE database` | yes | at the start of a statement. See [Several databases](./databases.md) |
| `USING INDEX`, `USING SCAN`, `USING JOIN` | checked, not followed | [planner hints](./cypher-support-clauses.md#planner-hints) |
| `EXPLAIN`, `PROFILE` | yes | |
| `CREATE` and `DROP` of indexes and constraints, `SHOW` | yes | [Schema](./schema.md) |
| `LOAD CSV` | yes | [From a folder on the server](./bulk-loading.md#load-csv) |
| `INSERT`, `LET`, `FILTER` | yes | GQL's words for `CREATE`, and for `WITH` and its `WHERE` |
| `CYPHER 5`, `CYPHER 25` and options | read, and change nothing | |

Administrative statements such as `GRANT READ ON GRAPH 0/5 TO clinicians` have
their own page, [Administration](./administration.md).

## A first look

```cypher
CREATE (ada:Person {name: 'Ada', born: 1815}),
       (charles:Person {name: 'Charles', born: 1791}),
       (ada)-[:KNOWS {since: 1833}]->(charles)
```

```cypher
MATCH (p:Person)-[k:KNOWS]->(q:Person)
WHERE p.born > 1800
RETURN p.name AS from, q.name AS to, k.since AS since
ORDER BY since
```

```text
from   to        since
Ada    Charles   1833
```

## How a statement runs

```mermaid
flowchart LR
    A[Text] --> B{Parses?}
    B -- no --> E1[SyntaxError]
    B -- yes --> C{Within the stack budget?}
    C -- no --> E1
    C -- yes --> D{All parameters sent?}
    D -- no --> E2[ParameterMissing]
    D -- yes --> F[Run]
    F --> G{Within row budget and time?}
    G -- no --> E3[Refused by name]
    G -- yes --> H[Rows]
```

The diagram shows where a statement can be refused. Nothing runs before the
last check that depends only on the text and the parameters.

## Limits

These bounds keep one statement from ending the process. They are not gaps in
the language.

| bound | value | what happens past it |
|---|---|---|
| nesting of expressions, `CALL { }`, `FOREACH` and subqueries | 64 | refused as a syntax error |
| a statement's estimated stack | 3 MiB (`MAX_STATEMENT_STACK_BYTES`) | refused by that name. [Known limits](../known-limits.md#cypher) lists how many clauses and hops fit |
| nesting of a value built at run time | 128 (`MAX_VALUE_DEPTH`) | refused by that name |
| nesting of a parameter on the wire | 64 | the connection closes |
| one Bolt message | 64 MiB | the connection closes |
| rows one statement may hold | derived from memory, `--row-budget` | refused. See [Result limits](./result-paging-limits.md) |
| values one expression may build | the row budget, at least 1,000,000 | refused |
| running time | 30 minutes by default | cancelled |

A long chain of one operator, such as thousands of terms joined by `AND` or `+`,
is not limited by the nesting bound. A chain longer than ten operators is built
in a shallow form that gives the same answer.

## Error codes

Failures use Neo4j's status codes, so a driver's error handling works.

| condition | code |
|---|---|
| it does not parse | `Neo.ClientError.Statement.SyntaxError` |
| a construct Engram does not have | `Neo.ClientError.Statement.NotSupported` |
| a function that does not exist, or types that cannot fit | `Neo.ClientError.Statement.SyntaxError` |
| a procedure that does not exist | `Neo.ClientError.Procedure.ProcedureNotFound` |
| it parses but makes no sense, such as an unknown variable | `Neo.ClientError.Statement.SemanticError` |
| a function or operator got a value of the wrong type | `Neo.ClientError.Statement.TypeError` |
| it got a value of the right type that will not do | `Neo.ClientError.Statement.ArgumentError` |
| a parameter was not sent | `Neo.ClientError.Statement.ParameterMissing` |
| a failure while running | `Neo.ClientError.Statement.ExecutionFailed` |
| a constraint refused a write | `Neo.ClientError.Schema.ConstraintValidationFailed` |
| it lost a race and can be retried | `Neo.TransientError.Transaction.Outdated` |

From Bolt 5.7 a failure also carries `gql_status`, `description`, `neo4j_code`
and a diagnostic record. See [Errors](../reference/errors.md).

## Conformance

**3,772 of 3,776 evaluated scenarios of the openCypher TCK pass**, which is
99.9%. A test in CI fails if fewer than 3,771 pass or more than four fail. The
one pass of margin is for a scenario that runs close to the harness's
five-second limit.

Three of the four failures are scenarios where the TCK wants a bare pattern used
as a value to be refused. Engram accepts it, as Neo4j does. The fourth is a
historical time-zone offset on which Engram's time-zone database differs from
the TCK's expectation.

A scenario the harness cannot run is reported as a skip and is never counted as
a pass.

## In the source

| what | where |
|---|---|
| Statements and clauses | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `parse_any` |
| Expressions and the depth limit | [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs): `parse_expression`, `MAX_EXPR_DEPTH` |
| The stack budget | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs): `MAX_STATEMENT_STACK_BYTES` |
| Functions and operators | [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs) |
| Running a statement | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_stmt`, `run_query` |
| The conformance test | [`crates/engram-tck/tests/baseline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/tests/baseline.rs): `MIN_PASS`, `MAX_FAIL` |
| Documented behaviour, asserted | [`crates/engram-graph/examples/documented_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/documented_gaps.rs) |
