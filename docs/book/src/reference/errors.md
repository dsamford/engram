# Errors

Every failure Engram sends a client has a status code from Neo4j's vocabulary, so your driver's error handling
works unchanged. Look a code up here to learn what it means, whether to retry and what to do.

| page | answers |
|---|---|
| this page | What does this code mean, and should I retry? |
| [When each error happens](./errors-conditions.md) | Exactly which situation produces which code? |
| [Wire refusals and process exits](./errors-process.md) | Why did the connection close without an answer? Why did the server not start, or stop? |
| [Error types in the source](./errors-types.md) | Which Rust error is behind a message, and how does it map to a code? |
| [Library error codes](./library-errors.md) | What does a number such as 2002 mean in the Rust or C library? |

## Should I retry?

```mermaid
flowchart TD
    A[A statement failed] --> B{Class in the code?}
    B -- TransientError --> C{"Transaction.Terminated?"}
    C -- yes --> D[The server is closing. Reconnect later]
    C -- no --> E[Run the whole transaction again, after retry_after_ms if given]
    B -- ClientError --> F[Change the request or the setup first]
    B -- DatabaseError --> G[Do not retry blindly. Check the server log]
```

The class is the second part of the code. The diagram shows how to act on it.

- Retry the **whole transaction**, not the one statement. A driver's managed transaction
  (`execute_write` and its equivalents) does this for you.
- `retry_after_ms`, when present, is how long to wait first.
- A retry is safe after a transient code. Once any of a statement's writes has taken effect, Engram answers
  `Neo.ClientError.Statement.ExecutionFailed` instead, and the message says what took effect.
- A `ClientError` from `CALL { … } IN TRANSACTIONS` leaves the batches before it committed.

### Did my write commit?

For a statement on its own, the answer says so:

| answer | what is committed |
|---|---|
| `Neo.TransientError.*` | nothing. Send it again. After `Transaction.Terminated` the server is shutting down, so wait until it is back |
| `Neo.ClientError.Statement.ExecutionFailed`, with a message that begins `the statement was refused once it had taken effect:` | **the statement.** Sent again, it writes again |
| any other refusal of a `CALL { … } IN TRANSACTIONS` | the batches before the one that failed. If the statement was stopped, the message says how many batches and rows stand. Run again as it is, it writes them again |
| `Neo.DatabaseError.General.UnknownError` | not known. Check |
| the connection closed with no answer | not known. Send it again only if running it twice does no harm, such as a `MERGE` on a key. A managed transaction does send it again |

## Every status code

### Transient: retry

| code | meaning | what to do |
|---|---|---|
| `Neo.TransientError.Transaction.Outdated` | another commit changed what this one relied on. Nothing was published | run the transaction again |
| `Neo.TransientError.Transaction.MaximumTransactionLimitReached` | the graph already holds 16 views of its past, for transactions, pins and point-in-time reads | retry when one has ended. Release [pins](./procedures-snapshots.md#pins) you no longer need |
| `Neo.TransientError.Transaction.Terminated` | the server closed before the statement finished. Of the official drivers, only .NET retries this one | reconnect when the server is back |
| `Neo.TransientError.General.MemoryPoolOutOfMemoryError` | the server is short of memory, or results you have not read take all the room allowed | read or discard open results, then retry. If it persists, see [Tuning](tuning-memory.md#statements-are-refused-for-memory) |
| `Neo.TransientError.General.RateLimitExceeded` | a limit on statements or rows was reached, for you or your tenant | wait `retry_after_ms`. See [`[limits]`](configuration-limits.md#limits) |
| `Neo.TransientError.General.ConnectionLimitExceeded` | too many connections, for the server, your identity or your tenant | close idle connections or use a smaller pool |
| `Neo.TransientError.General.DatabaseUnavailable` | an encryption key cannot be reached now. Nothing was decided | retry. The operator finds the cause in the server log under the reference in the message |
| `Neo.TransientError.General.AuditUnavailable` | the audit trail cannot take the record | retry. The operator must check the audit trail's disk |
| `Neo.TransientError.General.ProviderUnavailable` | an embedding provider did not answer | retry later, or fall back to full-text search |
| `Neo.TransientError.Security.AuthProviderFailed` | the identity provider that must vouch for your token is not answering | retry after `retry_after_ms` |
| `Neo.TransientError.Request.NoThreadsAvailable` | too many logins are waiting to be verified, or a verification failed | retry after `retry_after_ms` |

### Client: the statement

| code | meaning | what to do |
|---|---|---|
| `Neo.ClientError.Statement.SyntaxError` | the statement does not parse, its types cannot fit, a function does not exist, or a planner hint names a label its variable does not have | fix the text. The message gives a byte offset |
| `Neo.ClientError.Statement.SemanticError` | it parses but cannot run as written. This includes the row budget, a bad regular expression and most procedure refusals | change the statement. For the row budget, return or materialise less |
| `Neo.ClientError.Statement.NotSupported` | a construct Engram does not have | see [Cypher support](../using/cypher-support-gaps.md#what-is-missing) |
| `Neo.ClientError.Statement.ArgumentError` | a value of the right type that will not do, such as `left('a', -1)` or a date that does not exist. Also the wrong number of arguments | fix the value |
| `Neo.ClientError.Statement.ArithmeticError` | a division of integers by zero, or an integer past 64 bits | fix the value |
| `Neo.ClientError.Statement.EntityNotFound` | the node or relationship was deleted, or is not there | read it again |
| `Neo.ClientError.Statement.ParameterMissing` | the statement names parameters you did not send. The message lists them | send them |
| `Neo.ClientError.Statement.TypeError` | a value of the wrong type that shows only as the statement runs, such as `toUpper(n.age)` where `n.age` is a number; a map stored as a property, or a node, relationship, path or unsupported structure sent as a parameter | fix the type. For a node send its `elementId` |
| `Neo.ClientError.Statement.AccessMode` | a write in a transaction or statement opened for reading | open it for writing |
| `Neo.ClientError.Statement.InvalidUsage` | `PULL` or `DISCARD` with no open result, or an unknown `qid` | a driver error |
| `Neo.ClientError.Statement.ExecutionFailed` | the graph refused it. Also a failure after some of its writes took effect | read the message. Check the data before you run it again |
| `Neo.ClientError.Procedure.ProcedureNotFound` | no such procedure | see [the list](./procedures.md), or `SHOW PROCEDURES` |
| `Neo.ClientError.Procedure.ProcedureCallFailed` | an APOC function or procedure failed | read the message |
| `Neo.ClientError.Procedure.ProcedureTimedOut` | `db.awaitIndex` ran out of time | wait longer |
| `Neo.ClientError.Request.Invalid` | a malformed request, such as an unknown `mode` or a bad `n` | a driver or client error |

### Client: the schema

| code | meaning | what to do |
|---|---|---|
| `Neo.ClientError.Schema.ConstraintValidationFailed` | a write would break a constraint: at the statement for a value already taken, at the `COMMIT` of an explicit transaction for a missing property or a wrong type. Also `DELETE` of a node that still has relationships | change the data. The message names the label and properties. For the delete use `DETACH DELETE` |
| `Neo.ClientError.Schema.ConstraintCreationFailed` | existing data breaks the constraint you are creating | clean the data, then create it |
| `Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists` | the same rule exists | nothing, or use `IF NOT EXISTS` |
| `Neo.ClientError.Schema.ConstraintAlreadyExists` | a constraint already covers this | drop it first, or keep it |
| `Neo.ClientError.Schema.IndexAlreadyExists` | an index already covers this | drop it first, or keep it |
| `Neo.ClientError.Schema.ConstraintWithNameAlreadyExists` | a constraint has that name | choose another name |
| `Neo.ClientError.Schema.IndexWithNameAlreadyExists` | an index has that name | choose another name |
| `Neo.ClientError.Schema.IndexNotFound` | a planner hint names an index the graph does not have, or you may not see | create the index or remove the hint |

[When a rule or its name already exists](../using/schema-statements.md#when-a-rule-or-its-name-already-exists) explains the
five "already exists" codes.

### Client: transactions

| code | meaning | what to do |
|---|---|---|
| `Neo.ClientError.Transaction.TransactionTimedOut` | the statement ran past the server's timeout | make it cheaper, or raise `statement_timeout_seconds` |
| `Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration` | it ran past the `tx_timeout` your client set | raise your timeout |
| `Neo.ClientError.Transaction.Terminated` | your client sent `RESET` or disconnected, the read timeout closed the connection, an administrator stopped the transaction, or its graph was dropped. For a `CALL { … } IN TRANSACTIONS` with batches committed, also the server's shutdown and an expired login | nothing, if you meant it. The message says which batches stand |
| `Neo.ClientError.Transaction.TransactionStartFailed` | a transaction is already open, or the point you asked to read is no longer held | end the first one, or take a newer bookmark |
| `Neo.ClientError.Transaction.TransactionCommitFailed` | the commit failed. Nothing was published | read the message |
| `Neo.ClientError.Transaction.InvalidBookmark` | a bookmark this server did not issue for this graph | drop it |
| `Neo.ClientError.Transaction.ForbiddenDueToTransactionType` | an administrative statement in a transaction, or schema and data changes mixed in one | run them separately |
| `Engram.ClientError.Follower.AlreadyApplied` | this [follower replay](./procedures-operations.md#follower-replays) was applied before. Nothing ran | go to the next one |

### Client: security

| code | meaning | what to do |
|---|---|---|
| `Neo.ClientError.Security.Unauthorized` | the login failed, or your session was revoked | log in again, with a valid credential |
| `Neo.ClientError.Security.TokenExpired` | the credential expired | get a new one and log in again |
| `Neo.ClientError.Security.AuthenticationRateLimit` | too many failed logins | wait. There is no `retry_after_ms`, so a guesser learns nothing |
| `Neo.ClientError.Security.Forbidden` | you are logged in and may not do this | ask for the [grant](../using/administration.md) the message names |
| `Neo.ClientError.Database.DatabaseNotFound` | the graph or database named is not served to you. One message covers every reason | check the realm, the namespace and the [database](../using/databases.md) name. To someone who may list a stopped database, the message says that it is stopped |
| `Neo.ClientError.Database.ExistingDatabaseFound` | the namespace has a database of this name | use another name, or `CREATE DATABASE … IF NOT EXISTS` |
| `Neo.ClientError.Database.DatabaseLimitReached` | the namespace has as many databases as it may, or the tenant dropped as many as it may in a day | drop one, wait, or raise the [limit](./configuration-limits.md#databases-in-limits) |
| `Neo.ClientError.General.WriteOnReadOnlyAccessDatabase` | the database is `READ ONLY` | write elsewhere, or ask its administrator to open it to writes |

### Database

| code | meaning | what to do |
|---|---|---|
| `Neo.DatabaseError.General.UnknownError` | a statement ended in an internal error, or an administrative statement could not be carried out | check whether your write took effect before running it again. Report it with the server log |
| `Neo.DatabaseError.Statement.ExecutionFailed` | the statement reached data outside its namespaces, or an internal marker leaked. Nothing was returned | report it |
| `Neo.DatabaseError.Transaction.TransactionCommitFailed` | the store could not publish the commit, for example because the log could not be written | check the server's disk and log |
| `Neo.DatabaseError.Transaction.TransactionStartFailed` | a point-in-time view could not be opened | check the server log |
| `Neo.DatabaseError.Schema.ConstraintCreationFailed` | at `COMMIT`, a constraint the transaction created does not fit the data. Nothing was published | clean the data, then create it |
| `Neo.DatabaseError.Schema.IndexDropFailed`, `Neo.DatabaseError.Schema.ConstraintDropFailed` | there is no index or constraint of that name | use `IF EXISTS` |

These 56 `Neo` codes and one `Engram` code are all the server sends. `engram_bolt_failures_by_code_total` counts
failures by code (see [Observability](./observability.md)).

## What a client receives

A failure is a Bolt `FAILURE` message holding a map:

```json
{
  "code": "Neo.ClientError.Statement.SyntaxError",
  "message": "…",
  "neo4j_code": "Neo.ClientError.Statement.SyntaxError",
  "gql_status": "42001",
  "description": "error: syntax error or access rule violation - invalid syntax",
  "diagnostic_record": { "CURRENT_SCHEMA": "/", "OPERATION": "", "OPERATION_CODE": "0", "_classification": "CLIENT_ERROR" }
}
```

| key | when |
|---|---|
| `code`, `message` | always |
| `retry_after_ms` | when the server can say how long to wait |
| `neo4j_code`, `gql_status`, `description`, `diagnostic_record` | from Bolt 5.7 |

`gql_status` is `42001` for a syntax error and `50N42` for everything else. After a failure, the session ignores
messages until the driver sends `RESET`. See [Bolt](./bolt.md#session-states).

## In the source

| What | Where |
|---|---|
| every code the server sends | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `FAILURE_CODES` |
| the code of a statement's error, and of a commit's | same file: `statement_failure_code`, `commit_failure`, `schema_commit_failure` |
| the failure map | same file: `failure_meta`, `gql_of` |
| tests | [`every_statement_error_a_client_can_provoke_is_sent_with_its_code.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_statement_error_a_client_can_provoke_is_sent_with_its_code.rs) |
