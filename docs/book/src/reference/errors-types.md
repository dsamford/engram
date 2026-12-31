# Error types in the source

This page maps Engram's internal Rust error types to the status codes a client sees, and lists their variants.
Read it if you work on the engine or need to trace a message to its origin. A program that embeds Engram sees
[library error codes](./library-errors.md) instead.

```mermaid
flowchart LR
    S[StoreError] --> G[GraphError]
    G --> R[RunError]
    E[EvalError] --> R
    P[ParseError] --> C[Status code]
    R --> C
    A[AuthError] --> C
    C --> F[FAILURE message]
    W[WireError] --> X[Connection closes]
```

The diagram shows how a lower layer's error is wrapped on its way to the client.

## From `RunError` to a status code

`statement_failure_code` and `answer_statement_error` in `engram-bolt` decide a statement's code. The first
matching row applies.

| `RunError` | status code |
|---|---|
| `Graph(Unavailable)`, or `Graph(Store(…))` with `AtRest(Unavailable)` or `ReadRefused(Unavailable)` | `Neo.TransientError.General.DatabaseUnavailable` |
| `Graph(Store(OutsideView))` | `Neo.DatabaseError.Statement.ExecutionFailed` |
| `Graph(ColumnsChanged)` when the statement's writes were already published | `Neo.ClientError.Statement.ExecutionFailed` |
| `Graph(TxnConflict)`, `Graph(LogRewritten)`, `Graph(ColumnsChanged)`, `Graph(TooManyWait)` | `Neo.TransientError.Transaction.Outdated` |
| `Graph(SnapshotViewsHeld)` | `Neo.TransientError.Transaction.MaximumTransactionLimitReached` |
| `Graph(TransactionType)` | `Neo.ClientError.Transaction.ForbiddenDueToTransactionType` |
| `Graph(SchemaRefused)` | the code its `SchemaRefusal` holds |
| `Graph(ConstraintViolation)` | `Neo.ClientError.Schema.ConstraintCreationFailed` for a schema statement, else `Neo.ClientError.Schema.ConstraintValidationFailed` |
| `Graph(StillConnected)` | `Neo.ClientError.Schema.ConstraintValidationFailed` |
| `Graph(NotStorable)` | `Neo.ClientError.Statement.TypeError` |
| `Graph(Missing)` of a node or relationship | `Neo.ClientError.Statement.EntityNotFound` |
| any other `Graph` | `Neo.ClientError.Statement.ExecutionFailed` |
| `Eval(Unavailable)` | `Neo.TransientError.General.ProviderUnavailable` |
| `Eval(DivisionByZero)`, and `Eval(Overflow)` of integer arithmetic | `Neo.ClientError.Statement.ArithmeticError` |
| `Eval(Type)` | `Neo.ClientError.Statement.TypeError` |
| `Eval(DeletedEntity)` | `Neo.ClientError.Statement.EntityNotFound` |
| `Eval(UnknownFunction)`, `NoFunction` | `Neo.ClientError.Statement.SyntaxError` |
| `Eval(Regex)` | `Neo.ClientError.Statement.SemanticError` |
| `Eval(Function)` of an APOC function | `Neo.ClientError.Procedure.ProcedureCallFailed` |
| any other `Eval` | `Neo.ClientError.Statement.ArgumentError` |
| `NoProcedure` | `Neo.ClientError.Procedure.ProcedureNotFound` |
| `Unsupported` | `Neo.ClientError.Statement.NotSupported` |
| `Semantic` | `Neo.ClientError.Statement.SemanticError` |
| `Forbidden` | `Neo.ClientError.Security.Forbidden` |
| `HintRefused` | `Neo.ClientError.Schema.IndexNotFound`, or `Neo.ClientError.Statement.SyntaxError` when the variable does not have the label |
| `Cancelled` | the code of [why it was stopped](./errors-conditions.md#stopped-statements) |
| `MemoryPressure`, `StatementMemory`, `StoppedForMemory`, `StoppedTooOften` | `Neo.TransientError.General.MemoryPoolOutOfMemoryError` |
| `Saturated` | `Neo.DatabaseError.Statement.ExecutionFailed`. An internal marker that should never reach a client |

`Forbidden`, `Cancelled` and `StatementMemory` inside a `GraphError` or an `EvalError` become the `RunError` of
the same name.

At `COMMIT`:

| `GraphError` | status code |
|---|---|
| a key that could not be produced | `Neo.TransientError.General.DatabaseUnavailable` |
| `TxnConflict` | `Neo.TransientError.Transaction.Outdated` |
| `ConstraintViolation` | `Neo.ClientError.Schema.ConstraintValidationFailed`, or `Neo.DatabaseError.Schema.ConstraintCreationFailed` when the transaction ran schema statements |
| `SchemaRefused`, in a transaction that ran schema statements | its own code |
| `Store` | `Neo.DatabaseError.Transaction.TransactionCommitFailed` |
| anything else | `Neo.ClientError.Transaction.TransactionCommitFailed` |

## `engram-graph`

| type | variants |
|---|---|
| `RunError` | `Eval`, `Graph`, `Unsupported`, `NoProcedure`, `NoFunction`, `Semantic`, `Forbidden`, `Cancelled`, `MemoryPressure{retry_after_ms}`, `StatementMemory{held_mb}`, `StoppedForMemory{held_mb}`, `StoppedTooOften`, `HintRefused`, `Saturated` |
| `GraphError` | `Corrupt`, `BadPropertyValue`, `NotStorable`, `Store`, `Missing`, `StillConnected`, `SchemaConflict`, `SchemaRefused`, `ConstraintViolation`, `Txn`, `TransactionType`, `TxnConflict`, `Unavailable`, `Unsettled`, `Forbidden`, `Cancelled`, `StatementMemory{held_mb}`, `SnapshotViewsHeld`, `LogRewritten`, `ColumnsChanged`, `TooManyWait` |

- `StillConnected` is behind `node N still has relationships — use DETACH DELETE`.
- `Unavailable` is a key that could not be produced now and might be later. A key that no retry can produce is
  a `SchemaConflict`. A destroyed column key reads as absent, and a write under it is `Forbidden`.
- `Unsettled` is an administrative rewrite that did not start because an older write had not finished. Run it
  again.

## `engram-cypher`

| type | variants |
|---|---|
| `ParseError` | `Lex`, `Unexpected{expected,found,at}`, `DuplicateMapKey{key,at}`, `MergeParameterMap{at}` |
| `LexError` | `Unterminated{what,at}`, `BadNumber{at,text}`, `BadChar{ch,at}`, `EmptyParam{at}` |
| `EvalError` | `UnknownParam`, `UnknownVar`, `UnknownFunction`, `AggregateInScalarContext`, `Type{what,got}`, `Overflow`, `DivisionByZero`, `Regex{pattern,detail}`, `GraphDependent`, `Function{name,detail}`, `Unavailable{name,detail}`, `DeletedEntity`, `Cancelled`, `ListBudget{what}`, `Nesting{what}`, `StatementMemory{held_mb}`, `Forbidden` |

A `ParseError` and a `LexError` are a `SyntaxError` and carry a byte offset.

## `engram-bolt`

| type | variants |
|---|---|
| `WireError` | `NotBolt{detail}`, `NoCommonVersion`, `Pack`, `Protocol`, `TooLarge`, `Handshake` |
| `PackError` | `Truncated{at}`, `UnknownMarker{marker,at}`, `BadStructure{tag,detail}`, `TooDeep{limit,at}`, `BadUtf8{at}`, `Unrepresentable`, `NotAParameter{tag}`, `OutOfBounds{tag,field,detail}`, `TooManyValues{limit,at}` |
| `ResolveError` | `NotServed`, `Unavailable`. A client is told the same message for both |

[Wire refusals](./errors-process.md#wire-refusals) says which of these a client sees.

## `engram-authz`

`AuthError` is why a login failed. The variant goes to the audit record, and the client is told less:

| variant | told to the client |
|---|---|
| `Expired` | `Neo.ClientError.Security.TokenExpired` |
| `Throttled{retry_after_ms}` | `Neo.ClientError.Security.AuthenticationRateLimit` |
| `ProviderUnavailable{retry_after_ms}` | `Neo.TransientError.Security.AuthProviderFailed` |
| `ClaimsRefused` | `Neo.ClientError.Security.Unauthorized`, saying why |
| `Unauthenticated`, `IssuerNotTrusted`, `Malformed`, `BadSignature`, `LockedOut{until_ms}`, `UnsupportedScheme` | `Neo.ClientError.Security.Unauthorized`: `authentication failed` |

The last row does not reveal whether an account exists or is locked.

## `engram-store`

| type | variants |
|---|---|
| `StoreError` | `ProtectedKindPlaintext{kind_byte}`, `InvalidKind`, `Durability`, `CasMismatch{current}`, `Conflict`, `ReadOnlySnapshot{ts}`, `SnapshotUnavailable{ts,floor,now}`, `AtRest`, `OutsideView{realm,namespace,write}`, `ReadRefused`, `NoKeyView{write}`, `RecordTooLarge{bytes,bound}` |
| `AtRestError` | `Shredded`, `Unavailable`, `NoKey`, `Refused`, `NoRealm`, `OutsideView{realm,namespace}`, `NoKeyView` |
| `OpenWalError` | `Io`, `Format`, `Recover` |
| `OpenPagedWalError` | `Paged`, `Wal`, `Point`, `LogNotTheSegments` |
| `LockError` | `Held{path,holder}`, `NotAFile`, `Io` |
| `AdjacencyError` | `ContentionExhausted`, `CorruptChunk{chunk}`, `Store` |
| `SstError` | `Truncated{what}`, `BadMagic`, `UnsupportedVersion`, `HashMismatch{at}`, `Corrupt{why}`, `AtRest`, `Keyed`, `Unkeyed`, `InTheClear{at}`, `Closed` |

| variant | what it tells you |
|---|---|
| `StoreError::ProtectedKindPlaintext` | a plaintext write to a protected kind of row. No flag or caller can override it, and it covers kinds this build does not know |
| `StoreError::Durability` | the `fsync` failed and the write was undone. Nothing was acknowledged |
| `StoreError::CasMismatch` | carries the current value, so a retry needs no second read |
| `StoreError::RecordTooLarge` | a value over 1 GiB. Nothing was logged |
| `StoreError::ReadOnlySnapshot` | a write through a point-in-time view |
| `StoreError::SnapshotUnavailable` | a point the store can no longer, or cannot yet, answer exactly |
| `StoreError::NoKeyView`, `AtRestError::NoKeyView` | work that touched the store without saying which keys it may use |
| `AtRestError::NoKey` | a key that never existed. No retry helps |
| `AtRestError::NoRealm` | a value held at a key too short to name a realm. No path makes one |
| `OpenPagedWalError::Point` | the recorded point that ties the segments to their log cannot be read |
| `OpenPagedWalError::LogNotTheSegments` | the log beside the segments is not the one they were written with. Nothing was replayed |
| `LockError::NotAFile` | the lock file is a link, a directory or a device. Nothing it points to was touched |
| `SstError::Keyed`, `SstError::Unkeyed` | a segment written with an integrity key and read without one, or the reverse in an encrypted store |
| `SstError::InTheClear` | a cleartext value in an encrypted store's file |
| `SstError::Closed` | a read from a store whose owner closed it |

### Recovery

`RecoverError` is why a log could not be replayed at a start.

> **Not every damaged log is refused.** Opening the file comes first. It cuts the log at the first record that does not
> verify, and removes that record and every later one without an error. These variants are for faults in the records that
> are left. See [What a start does with the log](../using/durability.md#what-a-start-does-with-the-log).

| variant | meaning |
|---|---|
| `BrokenChain{seq}` | the hash chain does not verify |
| `SequenceGap{expected,found}` | an entry is missing or out of order |
| `MalformedPayload{seq}` | a payload does not decode |
| `SealedWithoutKeys{seq}` | a sealed value, in a store given no keys |
| `AtRest{seq,error}` | a sealed value that did not open |
| `InTheClear{seq}` | a cleartext value in a store that seals every value |
| `SealedAtOptIn{seq}` | a value already sealed in a log that is being adopted as cleartext, when encryption is turned on |
| `ForgedBeacon{seq}` | a beacon does not authenticate the chain before it |
| `Integrity` | the integrity key that checks beacons could not be produced |
| `Unbeaconed{records}` | a sealed store's log has records and no beacon |
| `PastTheClock{seq,commit_ts}` | a commit time beyond any the store's clock reaches |
| `BelowTheSegments{seq,commit_ts,covered}` | a replicated entry committed below what the segments cover, which would be skipped |

`InTheClear`, `ForgedBeacon` and `Unbeaconed` mean that something without the store's keys changed the log.

### Replication

`ApplyError` is why a replica refused a batch of its primary's log. `Replica::apply` is a building block that no
server runs (see [Known limits](../known-limits.md#availability-and-operations)). The batch stops at the entry
named. What came before it stays applied, unless the table says otherwise.

| variant | meaning | applied from the batch |
|---|---|---|
| `Gap{expected,found}` | an entry past the next one expected | up to it |
| `ChainMismatch{seq}` | the entry does not extend the replica's chain: changed, or from another history | up to it. With keys, nothing |
| `Malformed{seq}` | a payload does not decode | up to it |
| `NotOpened{seq,error}` * | a sealed value did not authenticate, or has no key. A key that is only unavailable now refuses nothing | up to it |
| `InTheClear{seq}` * | a cleartext value that no authentic adoption beacon covers | nothing of the entry |
| `ForgedBeacon{seq}` * | a beacon does not authenticate the replica's chain | what earlier beacons cover |
| `IntegrityKeyUnavailable{error}` * | the key that checks beacons is unavailable. Try again when it returns | nothing |
| `Unbeaconed{seq}` * | a stream from its first record that has sealed values and no covering beacon | nothing |
| `PastTheClock{seq,commit_ts}` | a commit time beyond any clock | nothing of the entry |
| `BelowTheSegments{seq,commit_ts,covered}` | committed below what the replica's segments cover. Seed the replica again | nothing of the entry |

Rows marked * apply only to a replica that holds the keys. One without keys keeps each value as it came and
checks the chain alone. A replica with keys applies a batch only as far as an authentic beacon covers. It holds
the rest until the next batch brings it again, which is not a refusal.

## `engram-objstore`

`TierError` is `NotFound`, `Unavailable{detail}`, `Throttled`, `Indeterminate{detail}` or `Corrupt{detail}`. The
crate is not on the serving path. Anything it does not recognise is `Unavailable`, never `NotFound`, so a network
fault is not read as a missing object.

## In the source

| What | Where |
|---|---|
| `RunError` | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) |
| `GraphError` | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) |
| `EvalError`, `ParseError`, `LexError` | [`eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs), [`parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs), [`token.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/token.rs) |
| `StoreError`, `RecoverError`, `OpenWalError`, `OpenPagedWalError` | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) |
| `AtRestError`, `ApplyError`, `LockError`, `AdjacencyError`, `SstError` | [`at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs), [`replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/replica.rs), [`dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs), [`adjacency.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/adjacency.rs), [`sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs) |
| `AuthError` | [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs) |
| `TierError` | [`crates/engram-objstore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/lib.rs) |
