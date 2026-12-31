# When each error happens

This page lists the exact situations behind each status code, by area. Start with [Errors](./errors.md) for what
a code means and what to do. Use this page when you need to know precisely why you got it, or are writing code
that depends on the difference. Codes are shortened: `Statement.SyntaxError` with class *client* is
`Neo.ClientError.Statement.SyntaxError`.

## Statements

| situation | class | code |
|---|---|---|
| the text does not parse, nests more than 64 deep, or is estimated to need more than [3 MiB of stack](../known-limits-engine.md#statement-size) | client | `Statement.SyntaxError` |
| a planner hint names a label its variable has neither in the `MATCH` pattern nor in a label predicate joined by `AND` at the top of the `WHERE` | client | `Statement.SyntaxError` |
| a planner hint names an index the graph being read does not hold, or one on a label, type or property you may not see. The graph is the one a `USE NAMESPACE` names, or the graph at its point for a point-in-time read. Nothing runs | client | `Schema.IndexNotFound` |
| the types of the statement cannot fit, [found before it runs](../using/cypher-support-gaps.md#the-type-check-before-a-statement-runs); a function that does not exist | client | `Statement.SyntaxError` |
| an unsupported construct; `EXPLAIN` or `PROFILE` of an administrative statement, or of a plan more than 512 operators deep | client | `Statement.NotSupported` |
| an unknown procedure | client | `Procedure.ProcedureNotFound` |
| an APOC function or procedure that fails. One that a constraint refuses keeps the constraint's code | client | `Procedure.ProcedureCallFailed` |
| a semantic error, the row budget included. A regular expression that is malformed or uses what Engram lacks: the message begins `Invalid Regex:` | client | `Statement.SemanticError` |
| an argument of the right type that will not do, or the wrong number of arguments | client | `Statement.ArgumentError` |
| a value of a type that does not fit where it stands, such as `toUpper(n.age)` where `n.age` is a number, or that no property can hold | client | `Statement.TypeError` |
| a division of integers by zero, or an integer past 64 bits | client | `Statement.ArithmeticError` |
| a node or relationship that was deleted or is not there | client | `Statement.EntityNotFound` |
| a parameter the statement names was not sent, wherever it stands. Refused before anything runs, naming every missing one. `EXPLAIN` does not need parameters | client | `Statement.ParameterMissing` |
| a node, relationship, path or unknown structure in the parameters or extras, at any depth | client | `Statement.TypeError` |
| a date, time, offset, zone or duration in the parameters or extras that is out of range. The message names the structure and field | client | `Statement.ArgumentError` |
| a write in a transaction or statement opened with `mode: "r"` | client | `Statement.AccessMode` |
| a node or relationship record larger than 1 GiB | client | `Statement.ExecutionFailed` |
| any other refusal by the graph | client | `Statement.ExecutionFailed` |
| an embedding provider cannot answer: repeated failures, a timeout, or its rate or concurrency limit | transient | `General.ProviderUnavailable`. The message names the provider and its HTTP status, never its address or what it said |
| the statement reached rows outside the namespaces it may read | database | `Statement.ExecutionFailed`. Nothing is returned, and the message names no coordinate |
| the statement ended in a panic | database | `General.UnknownError`. The session closes and its transaction is rolled back. Counted in `engram_server_connection_panics_total` |

The row budget is a *client* error because the statement asked for more than the server will build, and
rewriting it is the fix. A constraint message names the label and properties if `SHOW CONSTRAINTS` lists the constraint to
you, and never the entity that holds the value.

### Constraints and schema

| situation | class | code |
|---|---|---|
| a write breaks a constraint. In an explicit transaction a taken value is refused at the `RUN`, a missing property or a wrong type at the `COMMIT` | client | `Schema.ConstraintValidationFailed` |
| `DELETE` of a node that still has relationships | client | `Schema.ConstraintValidationFailed` |
| `DROP INDEX` or `DROP CONSTRAINT` of a name that does not exist | database | `Schema.IndexDropFailed` or `Schema.ConstraintDropFailed` |
| `CREATE CONSTRAINT` over data that breaks it | client | `Schema.ConstraintCreationFailed` |
| the same, found at the `COMMIT` of an explicit transaction | database | `Schema.ConstraintCreationFailed` |
| `CREATE CONSTRAINT` or `CREATE INDEX` whose rule, an equivalent one, or name exists, at `RUN` or decided again at `COMMIT` | client | `Schema.EquivalentSchemaRuleAlreadyExists`, `Schema.ConstraintAlreadyExists`, `Schema.IndexAlreadyExists`, `Schema.ConstraintWithNameAlreadyExists` or `Schema.IndexWithNameAlreadyExists` |
| a schema statement after a write in one transaction, or a write after a schema statement | client | `Transaction.ForbiddenDueToTransactionType` |

### Stopped statements

Nothing a stopped statement computed is answered. In an explicit transaction the session fails, and `RESET`
rolls the transaction back.

**A stopped `CALL { … } IN TRANSACTIONS` keeps the batches it committed.** The message says how many batches and rows. Its
code is then a timeout's own, or client `Transaction.Terminated` for every other cause below, so no driver runs it again.

| what stopped it | class | code |
|---|---|---|
| the server's statement timeout | client | `Transaction.TransactionTimedOut` |
| the `tx_timeout` the client set, on the statement or its transaction | client | `Transaction.TransactionTimedOutClientConfiguration` |
| the client's `RESET`, or its disconnection | client | `Transaction.Terminated` |
| the idle read timeout (`--read-timeout-secs`) closed the connection as the statement began. A connection with a statement running is not idle | client | `Transaction.Terminated`, naming the timeout |
| the credential, or the connection's client certificate, expired | client | `Security.TokenExpired` |
| the session was revoked | client | `Security.Unauthorized` |
| a reloaded revocation list names the connection's certificate or an intermediate it was verified through | client | `Security.Unauthorized`, saying so |
| an administrator's `TERMINATE TRANSACTIONS`, or the graph was dropped or its keys destroyed | client | `Transaction.Terminated` |
| the server closed and its grace period ended | transient | `Transaction.Terminated` |

### Memory

All of these are transient `General.MemoryPoolOutOfMemoryError` unless noted. Nothing the statement or
transaction wrote took effect. [Tuning](tuning-memory.md#statements-are-refused-for-memory) explains the limits.

| situation | note |
|---|---|
| the memory ceiling is reached as the statement starts | carries `retry_after_ms` |
| the statement holds more than its equal share of the memory allowed to statements, while together they hold all of it. The one furthest past its share is refused | "the statement held … MB of working memory" |
| a statement is stopped to relieve memory past 90% of the ceiling, or a result held for its client is dropped | "stopped to relieve the server's memory" |
| an idle explicit transaction is rolled back past 90% of the ceiling. The session's next message is told, except `RESET`, `ROLLBACK` and `LOGOFF`, which end the transaction as usual | "the transaction was rolled back to relieve the server's memory" |
| the `COMMIT` of a writing transaction, one of whose unread results was dropped | the transaction is rolled back |
| your unread results leave no room for another. On a server that authenticates nobody, all its sessions share one allowance | read or discard results, then retry |
| one result is larger than the whole allowance | client `Statement.ExecutionFailed` |
| the same kind of statement from the same identity was stopped for memory three times in a minute. It is refused for ten seconds, and not run | carries `retry_after_ms` |

### Conflicts

All of these are transient `Transaction.Outdated`. Nothing was published.

| situation |
|---|
| an autocommit statement lost a race at every re-run, up to 4,096 times (`--autocommit-retries`) |
| a statement or the `COMMIT` of an explicit transaction conflicted with another commit |
| the `COMMIT` of a transaction whose `DELETE` matched a node that another transaction committed after it began |
| any other write matched a [node or relationship newer than its transaction](../using/transactions-retries.md#a-write-that-cannot-see-its-node). On its own, a statement is run again by the server first |
| the `COMMIT` of a transaction that wrote a label, type or property you have since been denied, or that a narrower `WRITE` grant no longer covers. A retry is authorized afresh |
| a point-in-time transaction's view could not be read again under the current schema |
| a change-feed read met a log rewrite, or a change of the graph's encrypted properties, at each of its three attempts |
| the statement met a value it has no key for because the encrypted properties changed after it began: a rotation, a reseal, or an `ENCRYPT` |

## When a retry would repeat a write

`CALL { … } IN TRANSACTIONS` commits batch by batch. A batch that fails keeps its own code, such as
`Statement.ArgumentError`, and the batches before it stay committed.

Drivers retry transient codes on their own. So once any of a statement's work has taken effect, a refusal that
would have been transient is sent as `Neo.ClientError.Statement.ExecutionFailed`. The message says why it
failed, what took effect, and that running it again repeats it.

| when work has already taken effect | |
|---|---|
| with serialisable autocommit off, as `--bulk-ingest` sets it | each write is published as the statement runs |
| with it on | the statement's transaction committed before its audited reads were recorded, or its result was held |
| a `CREATE` or `DROP` of an index or constraint | the change is made as the statement runs |
| an administrative statement that changes something | its result is kept only after it was carried out |
| a batch of `CALL { … } IN TRANSACTIONS` has committed, and the commit of what a later clause wrote lost a race | the batches stand, and the statement is not run again |

A `CREATE CONSTRAINT` whose build fails is dropped again and changed nothing, so it keeps its own code. If the
drop could not be made because a key was unavailable, the constraint stays, building and enforced, and the
message says the change was made. The server's maintenance finishes or drops it when the key returns.

A statement is stopped or refused for memory only while nothing it wrote has taken effect.

## Sessions and requests

| situation | class | code |
|---|---|---|
| the session names a realm or namespace that is not served, or whose graph cannot be made ready. One message covers every case. The connection closes, at `HELLO` without authentication and at `LOGON` with it | client | `Database.DatabaseNotFound` |
| a `db` extra or a `USE` names a database that does not exist, or that the session may not open. Both get the same words, and the session goes on | client | `Database.DatabaseNotFound` |
| the database is stopped, and `SHOW DATABASES` lists it to the session, or the session had a transaction open on it. The message says so | client | `Database.DatabaseNotFound` |
| a write to a database that is `READ ONLY` | client | `General.WriteOnReadOnlyAccessDatabase` |
| an `imp_user` extra: impersonation is not supported | client | `Security.Forbidden` |
| a `mode` other than `"r"` or `"w"`, or a `tx_timeout` that is not a whole number of milliseconds | client | `Request.Invalid` |
| `engram.asOf` on `RUN`, or given twice on `BEGIN` | client | `Request.Invalid` |
| a malformed `engram.follower`, one whose `at` is refused, or one given twice, with `engram.asOf` or in read mode | client | `Request.Invalid` |
| in a follower replay, a statement that names another namespace or calls an `engram.follower.*` procedure | client | `Request.Invalid` |
| `PULL` or `DISCARD` with no integer `n`, or an `n` that is neither at least 1 nor -1 | client | `Request.Invalid` |
| `PULL` or `DISCARD` with no open stream, or an unknown `qid` | client | `Statement.InvalidUsage` |
| values nested deeper than 64. The connection closes | client | `Request.Invalid` |
| before `LOGON` succeeds, a message of more than 4,096 values. The connection closes | client | `Request.Invalid` |

A result left open when a session's credential expires can still be read for a while. It is released, and the
next `PULL` is refused with `Security.TokenExpired`, when the client does not pull for a minute, or when ten
minutes have passed since the expiry (`expired_stream_drain_secs`; 0 ends it at the expiry). After a revocation
the refusal is `Security.Unauthorized`. See [Result paging](../using/result-paging.md).

## Security

### Logging in

Every failed login closes the connection.

| situation | class | code and message |
|---|---|---|
| the credential is wrong, for any reason not listed here | client | `Security.Unauthorized`: `authentication failed`. It does not say whether the account exists |
| you are known, but may not open the graph you asked for | client | `Security.Unauthorized`: `this identity may not open the requested graph`, or that the realm was shredded |
| your identity has more attributes, values or bytes than the server holds, or a subject longer than 4,096 bytes | client | `Security.Unauthorized`, naming the bound |
| your client certificate matches a `strong` binding but is not from an administrative authority | client | `Security.Unauthorized`, saying so |
| your tenant's audit subject table is full (`subjects_per_tenant`) | client | `Security.Unauthorized`, naming the limit |
| the credential has expired | client | `Security.TokenExpired` |
| too many failures from this source, or for this account | client | `Security.AuthenticationRateLimit` |
| your token needs an answer from an identity provider that is not responding | transient | `Security.AuthProviderFailed`, with `retry_after_ms` |
| 64 logins are already waiting to be verified | transient | `Request.NoThreadsAvailable` |
| 8 logins from your address are waiting (`unauthenticated_per_source`, never more than half the queue; an IPv6 address counts by its /64) | transient | `Request.NoThreadsAvailable` |
| the verification ended without an answer | transient | `Request.NoThreadsAvailable` |
| your identity or tenant already holds its share of connections | transient | `General.ConnectionLimitExceeded` |
| the server is at `--max-connections`, or at its limit of connections that have not logged in | transient | `General.ConnectionLimitExceeded`, in answer to `HELLO`. Past a further limit the connection is closed unanswered |

The three `NoThreadsAvailable` cases give a `retry_after_ms` of 1,000. Transient login refusals never count
as failed attempts.

### After logging in

A credential and its session are checked again at every statement, `BEGIN`, `COMMIT` and `ROUTE`. A refused
`COMMIT` publishes nothing.

| situation | class | code |
|---|---|---|
| the credential has expired | client | `Security.TokenExpired` |
| the session was revoked, its organisation was unbound from the realm, or its identity now exceeds a bound | client | `Security.Unauthorized` |
| no right to read, write, delete, change the schema, or call a procedure | client | `Security.Forbidden` |
| a statement passed to `engram.snapshot.run` that is not a literal or parameter, or that runs another | client | `Security.Forbidden` |
| a write to a label, type or property your grants leave out. The message names it | client | `Security.Forbidden` |
| an encrypted property used without `DECRYPT` or `SEARCH`, or written after its key was destroyed | client | `Security.Forbidden` |
| a value computed from an encrypted property written to another property, whatever your grants | client | `Security.Forbidden` |
| a `USE NAMESPACE` you may not read, or a statement that needs a graph on a session bound to none | client | `Security.Forbidden` |
| the `COMMIT` of writes made under a `WRITE` or `DELETE` right that was since revoked or expired | client | `Security.Forbidden` |
| a limit under [`[limits]`](configuration-limits.md#limits) | transient | `General.RateLimitExceeded`, saying whose limit it was |
| the audit trail cannot take the record of a login, a statement or a refusal | transient | `General.AuditUnavailable`. It replaces the refusal's own code |

### Encryption keys

| situation | class | code |
|---|---|---|
| a key cannot be reached: as the statement starts, inside it, or at `COMMIT` | transient | `General.DatabaseUnavailable` |
| the key that opens a bookmark or change identifier cannot be reached | transient | `General.DatabaseUnavailable`. It may be valid, so keep it |
| a key that no retry can produce: one that never existed, one whose stored row fails authentication, or a realm that has used every generation | client | `Statement.ExecutionFailed`, saying which |

The message for an unreachable key is `keys unavailable` and a reference. The server's log has the cause under
that reference. One outage keeps one reference for a minute.

## Transactions

| situation | class | code |
|---|---|---|
| `BEGIN` while a transaction is open | client | `Transaction.TransactionStartFailed` |
| `engram.asOf` names a point no longer held | client | `Transaction.TransactionStartFailed` |
| `engram.asOf` cannot be opened for another reason | database | `Transaction.TransactionStartFailed` |
| `engram.asOf` is not a bookmark of this session's graph; or, with authentication, a bookmark in `bookmarks` is not | client | `Transaction.InvalidBookmark` |
| all 16 places for views of the graph's past are held | transient | `Transaction.MaximumTransactionLimitReached` |
| a follower replay already applied | client | `Engram.ClientError.Follower.AlreadyApplied` |
| an administrative statement inside a transaction | client | `Transaction.ForbiddenDueToTransactionType` |
| the store could not publish the commit | database | `Transaction.TransactionCommitFailed` |
| the commit failed for another reason | client | `Transaction.TransactionCommitFailed` |

## Administrative statements

Refused before it runs:

| situation | class | code |
|---|---|---|
| inside an explicit transaction | client | `Transaction.ForbiddenDueToTransactionType` |
| the server does not authenticate, or does not execute administrative statements | client | `Security.Forbidden` |
| the connection is not TLS, outside `profile = "development"`. A program's own in-process session is exempt | client | `Security.Forbidden` |
| the bootstrap session is not on loopback | client | `Security.Forbidden` |
| a stepped-up authentication is required and missing | client | `Security.Forbidden` |

Refused or failed as it runs:

| situation | class | code |
|---|---|---|
| you lack the right | client | `Security.Forbidden` |
| it is well formed but cannot be done: the role exists, the realm is unknown, the audit subject table is full | client | `Statement.SemanticError` |
| the audit trail could not take or confirm the record | transient | `General.AuditUnavailable` |
| a key was unavailable before anything changed | transient | `General.DatabaseUnavailable` |
| the server could not carry it out | database | `General.UnknownError` |

An erasure that answers `AuditUnavailable` may have been done: the trail may have made it and failed to confirm
it in time, to make its records durable, or to publish the beacon that attests them. Check before you repeat it.
See [Erasure](../using/administration-legal-holds.md#erasure).

## In the source

| What | Where |
|---|---|
| statement, commit and session refusals | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `answer_statement_error`, `extras_admit`, `refuse_logon` |
| why a statement was stopped | [`crates/engram-bolt/src/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statements.rs): `StopReason` |
| results released after an expiry | [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs) |
| administrative failures | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs) |
