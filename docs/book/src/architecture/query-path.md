# The query path

This page follows a statement from its text to its rows. Read it to learn which code answers a statement, and why two
statements that look alike can take different paths.

## In short

1. The text is parsed into a statement, or found already parsed in a cache.
2. The statement is checked: rights, encrypted properties, scope of variables.
3. A few rewrites put it into a simpler, equivalent form.
4. A list of *recognisers* looks at its shape. The first one that fits answers it, using columns and adjacency tables.
5. If none fits, the *general path* answers it: rows are streamed through the clauses, or, for writes and procedure
   calls, each clause runs over all its rows before the next.

Every path gives the same answer. The choice changes only the cost.

```mermaid
flowchart TD
    A["Text"] --> B["Parse, or statement cache"]
    B --> C["Admit: memory, rights, checks"]
    C --> D["Rewrite"]
    D --> E{"A recogniser fits?"}
    E -->|yes| Z["Rows"]
    E -->|no| F["Fuse adjacent MATCH clauses"]
    F --> G{"A recogniser fits now?"}
    G -->|yes| Z
    G -->|no| H{"Reads only, can stream?"}
    H -->|yes| S["Streaming path"]
    H -->|no| L["Clause loop"]
    S --> Z
    L --> Z
```

| Detail page | What it answers |
|---|---|
| [How queries avoid work](./query-path-less-work.md) | What Engram does by itself to read less, with a query for each |
| [Rewrites](./query-path-rewrites.md) | What is changed before a path is chosen, and why the answer stays the same |
| [Columnar execution](./query-path-columnar.md) | What each recogniser claims, and how the batch pipeline works |
| [The general path](./query-path-general.md) | Streaming, the clause loop, paths bound in the middle, `EXISTS`, splitting across threads |
| [The planner](./planner.md) | Where a path starts and in what order its parts run |

## The front end

`engram-cypher` turns text into a statement. It knows nothing about the store.

| Step | File | Notes |
|---|---|---|
| Lexer | `token.rs` | Hand-written. Keywords match in any case. Variables keep theirs. |
| Expressions | `parser.rs` | Recursive descent, one function for each precedence level. Nesting is limited to 64 levels. |
| Clauses | `clause.rs` | `parse_any` gives a query, a schema command or an administrative statement |
| Stack budget | `stack.rs` | Refuses a statement that would need too much stack to run |
| Statement cache | `cache.rs` | Reuses the parse of a text. See [The statement cache](./planner-statement-cache.md). |
| Evaluation | `eval.rs` | Expression values and three-valued logic. Reaches the graph only through `GraphHooks`. |
| Regular expressions | `regex/` | `=~`, a cache of compiled patterns, and the conditions a trigram index can check |

**The stack budget.** Clauses, patterns and subqueries all nest as stack frames. The parser estimates the stack a
statement will need as it parses, and refuses one past 3 MiB. Threads that parse and run statements have at least 4 MiB.
So a statement that the parser accepts can be run, and one that would overflow the stack is refused instead of ending
the process. A long chain of operators is not deep: past 10 operators, `a AND b AND c …` is built as a balanced tree.

## Before anything runs

`run_stmt` admits the statement:

- When the process is short of memory, a new statement is refused at once with an error the client can retry.
- The statement is counted as running, which divides the row budget (below).
- A statement that may write is refused on a point-in-time view.
- In an explicit transaction, a statement that may write and a schema command cannot be mixed.

`run_query` then applies three checks to the statement's text form, before a plan exists:

| Check | File |
|---|---|
| Reading another namespace: only what that allows | `federation.rs` |
| What a restricted session may see | `access.rs` |
| Each use of an encrypted property | `columns.rs` |

**Predicates are recorded here too.** A writing transaction must notice a row that another session adds and that its
`MATCH` would have returned. So the predicates of each `MATCH`, with its `WHERE`, are registered from the statement
itself, before any path is chosen. Several paths can answer one statement, and a hook inside a path would cover only
the statements that path wins. See [Transactions and isolation](../using/transactions.md).

## Choosing a path

| The statement | Goes to |
|---|---|
| Counts a label's nodes or one directed hop, with no filter | The counts the graph keeps |
| Reads, in a shape that a recogniser knows | [Columnar execution](./query-path-columnar.md) |
| Reads, in any other shape, ends in `RETURN` and not `RETURN *` | The streaming path |
| Calls a procedure or uses `shortestPath` after some `MATCH` clauses, and writes nothing | A streamed prefix, then the clause loop |
| Writes, or is any other shape | The clause loop |

Recognisers are skipped, and the general path used, in three cases:

- the statement runs inside an outer row that binds a name it reads, such as the body of a `CALL` subquery;
- the transaction records or validates each relationship it reads, because a recogniser reads tables and not records;
- a required hop names a relationship type with no live relationship, so there is nothing to match.

`EXPLAIN` names the recogniser that *may* answer a statement as you wrote it. `PROFILE` names the one that did. See
[Seeing the plan](./planner-explain.md).

## The row budget

A statement that materialises too many intermediate rows is refused before it can exhaust memory:

<!-- quoted from the source -->
```text
row budget exceeded: the statement materialised more intermediate rows than its
share of the 20000000-row budget allows; it would exhaust memory rather than
stream
```

`--row-budget` sets the whole budget. A server divides it among the tenants it holds graphs for, and each tenant's
share among that tenant's statements in flight. Another tenant's statements do not shrink your share. Parallel workers
of one statement share one count, so they stop where the serial run would.

Two more limits apply while a statement runs. The bytes it holds are counted, and the largest holder can be stopped
when the process is short of memory. And a stop flag, set by the timeout, a `RESET` or a disconnect, is read at
checkpoints. See [Tuning](../reference/tuning.md) and [Bolt](../reference/bolt-statements.md#stopping-a-running-statement).

## In the source

| What | Where |
|---|---|
| Entry points | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_stmt`, `run_query`, `run_single` |
| The choice of path | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `try_recognisers`, `fuse_consecutive_matches`, `streamable`, `streamable_prefix_end` |
| Admission and the row budget | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `memory_admit`, `row_budget_check`, `row_budget_share` |
| Recording predicates | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `note_query_restrictions` |
| Parsing | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `parse_any`, `parse_statement`, `plan_prefix` |
| The stack budget | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs): `MAX_STATEMENT_STACK_BYTES` |
| Bytes held by a statement | [`crates/engram-graph/src/stmt_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/stmt_memory.rs) |
| Stopping a statement | [`crates/engram-graph/src/cancel.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cancel.rs), [`crates/engram-cypher/src/cancel.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/cancel.rs) |
| Test: the recogniser `EXPLAIN` names is the one that runs | [`crates/engram-graph/tests/the_recogniser_named_is_the_one_that_claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_recogniser_named_is_the_one_that_claims.rs) |
| Test: the columnar path answers as the general path does | [`crates/engram-graph/tests/the_columnar_lane_answers_a_subquery_as_the_general_path_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_columnar_lane_answers_a_subquery_as_the_general_path_does.rs) |

## Next

- [Rewrites](./query-path-rewrites.md)
- [Columnar execution](./query-path-columnar.md)
- [The general path](./query-path-general.md)
