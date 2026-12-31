# Library error codes

Every failure the [Rust library](../embedding/rust.md) or the [C API](../embedding/c-api.md) returns has one of
these codes. Look a number up here. In a program, branch on the code or its category, never on the message.

```rust,ignore
match session.run("CREATE (:Person {email: $e})", [("e", "ada@example.org")]) {
    Ok(_) => {}
    Err(e) if e.code() == ErrorCode::ConstraintViolation => println!("already there"),
    Err(e) if e.is_retryable() => { /* wait e.retry_after(), then try again */ }
    Err(e) => return Err(e),
}
```

A number never changes once assigned, and new codes are only added.

| you have | Rust | C |
|---|---|---|
| the number | `code().number()` | the status every function returns |
| a short name | `code().name()`: `invalid_argument` | `engram_status_name`. The constant is `ENGRAM_ERR_INVALID_ARGUMENT` |
| the category | `category()` | `engram_status_category`, `engram_error_category` |
| whether a retry can work | `is_retryable()` | `engram_error_retryable` |
| how long to wait | `retry_after()` | `engram_error_retry_after_ms` |
| the Neo4j status | `status()` | `engram_error_status` |

## Categories

The thousands digit gives the kind of failure:

| Range | `Category` | C constant | Who acts |
|---|---|---|---|
| 1xxx | `Misuse` | `ENGRAM_CATEGORY_MISUSE` (1) | fix the program |
| 2xxx | `Client` | `ENGRAM_CATEGORY_CLIENT` (2) | fix the statement. Unchanged, it fails again |
| 3xxx, 4xxx | `Transient` | `ENGRAM_CATEGORY_TRANSIENT` (3) | see the next paragraph |
| 5xxx | `Security` | `ENGRAM_CATEGORY_SECURITY` (4) | fix the credential or the grants |
| 6xxx | `Database` | `ENGRAM_CATEGORY_DATABASE` (5) | the operator |
| 9xxx | `Fatal` | `ENGRAM_CATEGORY_FATAL` (6) | close the database |

**Retryable** codes are `Conflict` (3001) and all of 4xxx. The other 3xxx codes are not retryable, although
their category is `Transient`. Once a statement's writes have taken effect, its refusal is `ExecutionFailed`
whatever caused it, because running it again would repeat them.

## The Neo4j status behind a code

When the engine decided the failure, the error also carries the status a Bolt client would have received. Those
are listed in [Errors](./errors.md). A failure of the library's own, such as a closed database, has none. A
status with no code of its own is classified by its class: transient as `Conflict`, database as `Internal`, any
other as `ExecutionFailed`.

## 1xxx: misuse of the library

| Code | Name | Meaning |
|---|---|---|
| 1001 | `InvalidArgument` | An argument was not one the call takes. |
| 1002 | `Closed` | The database is closed, or closing. |
| 1003 | `SessionClosed` | The session has ended: it was closed, or the engine dropped it (a statement panicked, a reply was withheld). Open another. |
| 1004 | `UnknownOption` | No option has that name. The message names the closest one. |
| 1005 | `BadOptionValue` | The option exists and cannot hold that value. |
| 1006 | `FeatureNotBuilt` | The call needs a feature this build was made without. Assigned; no call returns it in this release. |
| 1007 | `TransactionState` | A transaction was committed or rolled back that was not open, or one was begun inside another. |
| 1008 | `Protocol` | The engine answered with something that is not an answer to what was asked. A defect in this library or the engine, never in the caller. |
| 1009 | `TimedOut` | A reply did not arrive in the time allowed. Assigned; no call waits with a time limit in this release, so none returns it. |
| 1010 | `NotOffered` | The call is not offered in this mode — administration on a database opened without security, for one. |

The codes from 1011 come only from the C API. Rust's types rule out the mistakes they report, so no call of the
Rust library returns one.

| Code | Name | Meaning |
|---|---|---|
| 1011 | `InvalidHandle` | A handle names no live object: it was freed, was never issued, or is a handle of another kind. |
| 1012 | `NullPointer` | A pointer the call needs was null. |
| 1013 | `InvalidUtf8` | Text passed in was not UTF-8. |
| 1014 | `Busy` | The object is in use by another call, on another thread. Nothing was done and nothing waited: call again when the other call has returned. |
| 1015 | `Panicked` | A call panicked inside the library. It was caught, the object it happened on is broken, and that object can now only be freed. |
| 1016 | `WrongMode` | A result is being read the other way: by cursor where chunks were asked for first, or the reverse. |
| 1017 | `WrongKind` | The value a reader is positioned on is not of the kind the read asked for. |
| 1018 | `EndOfData` | Nothing is left to read where a reader is: the row, list or map is finished. |

## 2xxx: the statement

| Code | Name | Meaning |
|---|---|---|
| 2001 | `Syntax` | The statement does not parse. |
| 2002 | `Semantic` | It parses and does not mean anything the engine will run — a variable bound twice, an aggregate where none belongs, the row budget exceeded. |
| 2003 | `NotSupported` | A construct the engine does not support. |
| 2004 | `Argument` | A bad argument, or an expression that could not be evaluated. |
| 2005 | `Type` | A value of a type the statement cannot take there: a node passed as a parameter, text where a number belongs, a map stored as a property. |
| 2006 | `AccessMode` | A write, in a transaction or statement opened for reading. |
| 2007 | `InvalidUsage` | The request was made in a state that does not take it. |
| 2008 | `ExecutionFailed` | The graph refused it: a node, a relationship, an index or a constraint that is not there, or an APOC function or procedure that failed. Or it was refused once what it wrote took effect, which running it again would do again; the message says why and what took effect. |
| 2009 | `ConstraintViolation` | A write a constraint refused, or the delete of a node that still has relationships. |
| 2010 | `ConstraintCreationFailed` | A constraint that could not be created over the data as it stands. |
| 2011 | `RequestInvalid` | The request itself is malformed. |
| 2012 | `StatementTimedOut` | The statement ran past its timeout — the database's statement timeout, or a shorter one its transaction was given — and was cancelled. Nothing it computed is answered. |
| 2013 | `IndexNotFound` | A planner hint names an index the graph does not hold, or one the session may not see. The statement was refused and nothing ran; remove the hint or declare the index. |
| 2014 | `StatementStopped` | The statement was stopped while it ran: from another thread, by `TERMINATE TRANSACTIONS`, or because its graph is no longer served. The message says which. The session goes on, nothing the statement wrote is kept, and a transaction it ran in is rolled back. Batches that a `CALL { … } IN TRANSACTIONS` had committed stand, and the message says how many. |

## 3xxx: transactions

| Code | Name | Meaning |
|---|---|---|
| 3001 | `Conflict` | A conflict the statement could not outlast, or a transaction overtaken by a change to what it may do. Nothing was published; run it again. |
| 3002 | `TransactionStartFailed` | The transaction could not start. |
| 3003 | `TransactionCommitFailed` | The commit failed. Nothing was published. Or, where the message says that the write was not made durable, whether it stands is known only when the database is opened again. |
| 3004 | `InvalidBookmark` | A bookmark this database did not issue for this graph. |
| 3005 | `ForbiddenInTransaction` | A statement that cannot run in the kind of transaction it is in. |

## 4xxx: transient

| Code | Name | Meaning |
|---|---|---|
| 4001 | `RateLimited` | A limit was reached: a rate, the statements running at once, the views of their snapshots a graph's transactions read at once, or the connections an identity or its tenant may hold. Where the limit refills, `Error::retry_after` says when to try again. |
| 4002 | `ProviderUnavailable` | An embedding provider or an identity provider did not answer. |
| 4003 | `KeysUnavailable` | The graph's keys could not be reached. Nothing was decided. |
| 4004 | `AuditUnavailable` | The audit trail could not take the record, so the statement was not run (or its answer was withheld, and nothing it wrote took effect). |
| 4005 | `MemoryCeiling` | The database's memory ceiling was reached, or the results this identity has not yet read take all the room it has. The statement was not run, or its result not kept and nothing it wrote took effect; `Error::retry_after` says when to try again. |
| 4006 | `Overloaded` | Every thread that verifies logons is busy and as many logons as may wait are waiting, or a verification ended without an answer. Nothing was decided about the credential: try again. |

## 5xxx: security

| Code | Name | Meaning |
|---|---|---|
| 5001 | `Unauthorized` | Not logged on, or the logon failed. |
| 5002 | `Forbidden` | Logged on, and not allowed. |
| 5003 | `TokenExpired` | The credential expired. |
| 5004 | `AuthenticationRateLimit` | Too many failed logons. |

## 6xxx: the database

| Code | Name | Meaning |
|---|---|---|
| 6001 | `GraphNotServed` | The database does not serve that graph. |
| 6002 | `Internal` | The engine failed in a way that is its own defect. |
| 6003 | `OpenFailed` | The database could not be opened. |
| 6004 | `Locked` | The data directory is in use by another database. |
| 6005 | `Io` | A file could not be read or written. |

A security configuration that cannot be read, does not parse or breaks its own rules is `InvalidArgument`, not
`OpenFailed`, because the caller must correct it. This holds for `Database::open`, `export_with` and
`import_with`, and in C for `engram_database_open`, `engram_export_with` and `engram_import_with`. `OpenFailed`
is anything else an open finds wrong with the directory, the configuration or the platform.

## 9xxx: fatal

| Code | Name | Meaning |
|---|---|---|
| 9001 | `Poisoned` | A durability failure poisoned the database: writes that were visible could not be made durable, so nothing more is answered. Close it and open it again; what was acknowledged is there. |
| 9002 | `CloseIncomplete` | The database did not stop: a thread that may still write was running after the grace period and the cancel of what still ran, so the data directory's lock was kept. Not final: close again, which waits again, and releases the directory once everything has ended. |

## In the source

| What | Where |
|---|---|
| the codes, their names and categories, and the status table | [`crates/engram/src/error.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/error.rs): `ErrorCode`, `Category`, `STATUSES` |
| the append-only record of the numbers | [`crates/engram-capi/abi/error-codes.txt`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/abi/error-codes.txt), checked by `cargo xtask capi-abi` |
| the test that holds this page to the codes | [`every_error_code_is_in_the_reference_with_its_number.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_error_code_is_in_the_reference_with_its_number.rs) |
