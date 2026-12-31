# Conflicts and retries

Two transactions conflict when one changes what the other read or wrote. The first
to commit wins. The other is refused, nothing of it is published, and it must run
again. This page says when that happens and how to handle it.

## Who retries

```mermaid
flowchart TD
    A[Statement or COMMIT] --> B{Lost a race?}
    B -- no --> OK[Done]
    B -- yes --> C{Autocommit write?}
    C -- yes --> D[Server re-runs it, up to 4,096 times]
    D --> B
    D -- still losing --> E[Neo.TransientError.Transaction.Outdated]
    C -- "no, a transaction" --> E
    E --> F{Managed transaction?}
    F -- yes --> G[Driver runs your function again]
    F -- no --> H[Your code must run all of it again]
    G --> A
    H --> A
```

| you use | who retries |
|---|---|
| a write statement on its own | the server |
| `executeWrite`, `execute_write`, `executeQuery` | the driver |
| `BEGIN` and `COMMIT` by hand | you |

## What conflicts

Two transactions run at once, and the first commits. Does the second one's commit
succeed?

| first | second | second commits? |
|---|---|---|
| sets a property of a node | sets the same property | no |
| sets property `a` of a node | sets property `b` of the **same node** | no. A node is written as one record |
| sets a property | read the node in a statement that only reads, and wrote anything, anywhere | no, whichever property it read |
| sets a property | one statement matched the node, used only **other** properties of it, and wrote elsewhere | yes |
| sets a property | only read | yes |
| `MERGE`s a node | `MERGE`s the same node | no. Its retry finds the first one's node |
| adds a relationship to a hub | adds another relationship to the same hub | yes |
| deletes a node | read or wrote that node | no |
| anything on another node or label | | yes |

**Setting a property to the value it already has is not a write.** The value compared
is the one the node held when the transaction began. If every write in a transaction
does so, the transaction counts as one that only read, and it commits. A property that
a constraint names, or that is encrypted as a column, is always written.

Statements on their own follow the same table, but you do not see the refusals,
because the server retries.

`--no-guard-exemption` makes relationship writes to one hub conflict, for
comparison.

## Taking a node as a lock

Code written for Neo4j sometimes writes to a node first, to take its write lock, and reads it after:

```cypher
MATCH (j:Job {id: $id})
SET j.guard = randomUUID()
WITH j WHERE j.state = 'open'
SET j.state = 'taken', j.owner = $me
RETURN j.id
```

This works on Engram too, and one session gets the job. The way there is different, because nobody waits for a lock:

1. Two sessions run it at once. Both see the job open, and both write `guard`.
2. The first to commit has the job. The second is refused.
3. The second runs again, sees `taken`, and returns no row.

[Who retries](#who-retries) says who runs it again. With `BEGIN` and `COMMIT` by hand it is you. A row returned
inside a transaction does not mean that you have the job. Only a successful `COMMIT` does.

**Write a value that is new each time**, such as `randomUUID()`. `SET j.name = j.name` usually
[writes nothing](#what-conflicts), so it locks nothing. Setting the lock property and removing it again in the same
transaction does count as a write.

## Taking the next job from a queue

```cypher
MATCH (j:Job) WHERE j.status = 'waiting'
WITH j ORDER BY j.created LIMIT 1
SET j.status = 'taken'
RETURN j.id
```

Find and take the job in one statement. If you must look first and take later, put the
condition in `WHERE`, not in a map. A map also covers nodes added later, so each new job
that matches refuses your commit. Use a map, or one statement, when your decision
depends on no such node existing.

**Declare an index on the status**, so that fewer changes refuse the statement:

```cypher
CREATE INDEX job_status FOR (j:Job) ON (j.status)
```

With a range index on the condition, a label with 512 nodes or more, and at least as many
jobs waiting as you take, the statement is refused, as a rule, only by:

- another worker that takes or changes the same job
- a change to another waiting job
- a new job that would have come first

Otherwise the statement reads every job, and any new waiting job, or any job's change of
status, refuses it too.

Sent on its own, the server runs it again. In a transaction, your driver's managed
transactions do.

## A retry loop

Use your driver's managed transactions if you can. If you call `beginTransaction`
yourself, copy this:

```js
async function withRetry(driver, work, attempts = 10) {
  for (let attempt = 1; ; attempt++) {
    const session = driver.session()
    const tx = session.beginTransaction()
    try {
      const result = await work(tx)
      await tx.commit()
      return result
    } catch (error) {
      if (tx.isOpen()) await tx.rollback()
      const retry = error.code?.startsWith('Neo.TransientError.')
        && error.code !== 'Neo.TransientError.Transaction.Terminated'
      if (!retry || attempt === attempts) throw error
      const wait = Math.min(250, 10 * 2 ** attempt) * (0.5 + Math.random() / 2)
      await new Promise(resolve => setTimeout(resolve, wait))
    } finally {
      await session.close()
    }
  }
}
```

**When many sessions write to the same records**, a driver's managed transaction can be a poor fit. The driver waits
longer after each loss, up to several seconds, and gives up with the `TransientError` when its retry time ends. Two
things work better:

- **Send the write as one statement on its own**, with `session.run`, outside any transaction. The
  server runs it again itself, with no wait in the driver.
- **Use the loop above.** It waits about 20 ms first, doubles that each time, and never waits more than a quarter of a
  second. Raise `attempts` if you must not give up.

Three rules make a retry safe:

1. **Run everything again, the reads included.** What you read before is out of
   date. That is why you were refused.
2. **Keep other side effects out.** The function may run many times. Send the email
   after the commit.
3. **Use a new transaction each time.** The refused one is over.

**If the connection breaks during `COMMIT`, you do not know whether it took
effect.** A driver may then run your function again after a commit that succeeded.
Make the work safe to repeat: `MERGE` on a unique key, or store a request id under
a uniqueness constraint in the same transaction.

## Under heavy contention

A write statement on its own that loses a race over a key it writes stops racing.
It waits in line for that key's lock and runs while holding it. This is called
**conflict escalation**. It saves work and decides nothing: the check at commit
still has the last word. After 32 further conflicts while holding locks, the
statement lets them go and returns to plain retries. `ENGRAM_CONFLICT_ESCALATION=0`
turns escalation off.

`--autocommit-retries` changes the server's limit of 4,096.

The server prints counters every 30 seconds when they have changed:

| counter | meaning |
|---|---|
| `txn_conflicts` | commits refused for a conflict |
| `autocommit_reruns` | statements the server ran again |
| `won@1`, `won@2`, `won@3-4`, `won@5-8`, `won@9+` | how many attempts a statement needed |
| `max_attempts` | the most any statement needed |
| `escalations`, `escalated_losses` | how often escalation started, and conflicts lost while holding locks |

On a healthy system almost everything is under `won@1`. If not, see
[Tuning](../reference/tuning.md). Common causes are one node that everything
updates, and transactions left open across a network call.

## A write that cannot see its node

A transaction begins. Another session creates a node and commits. A writing statement
of the first transaction then matches that node, because a writing statement matches
the newest data. But the node is newer than the transaction, so the transaction cannot
write it. That is a conflict like any other, `Neo.TransientError.Transaction.Outdated`.
When you see it depends on the write:

| the statement | what happens |
|---|---|
| `DELETE`, `DETACH DELETE` | it answers its rows as usual, and the `COMMIT` is refused |
| `SET`, `REMOVE`, creating a relationship on the node, `MERGE … SET`, or a `SET` on a relationship | the statement ends at once. A `COMMIT` after it is refused the same way |

Nothing is published in either case. A driver's managed transaction runs the work again.
A statement on its own is run again by the server, within the usual limit. Its rows are held until an
attempt commits, so you get each row once, and the summary counts only that attempt.
A batch of `CALL { } IN TRANSACTIONS` is run again the same way.

### When another transaction deletes what you matched

A statement can match a node that another transaction deletes before the statement reads it again.

| the statement | what happens |
|---|---|
| a read | the server runs it again, up to eight times, and answers as if the delete came first. After that, or if it calls a procedure, you get `Neo.TransientError.Transaction.Outdated` |
| on its own, and can write | the server runs it again, as for any conflict |
| in a transaction that can write | it ends with `Neo.TransientError.Transaction.Outdated`, and a driver's managed transaction runs again |

A node or relationship that never existed, or that the transaction deleted itself, is
different. It fails with `Neo.ClientError.Statement.EntityNotFound` and `… does not exist`,
and a retry does not help.

`engram_commits_refused_target_newer_than_snapshot_total` counts the refused commits.

## Error codes

| what happened | code | retry? |
|---|---|---|
| lost a race, at `COMMIT` or after all the server's retries | `Neo.TransientError.Transaction.Outdated` | yes |
| a write matched a node or relationship [newer than its transaction](#a-write-that-cannot-see-its-node) | the same | yes |
| the graph already keeps 16 views of its past | `Neo.TransientError.Transaction.MaximumTransactionLimitReached` | yes |
| the statement or transaction timed out | `Neo.ClientError.Transaction.TransactionTimedOut`, or `…TransactionTimedOutClientConfiguration` for the driver's own timeout | no |
| a write broke a constraint: at the statement for a value already taken, at `COMMIT` for a missing property or a wrong type | `Neo.ClientError.Schema.ConstraintValidationFailed` | no |
| a write in a transaction opened for reading | `Neo.ClientError.Statement.AccessMode` | no |
| a schema change and a write in one transaction | `Neo.ClientError.Transaction.ForbiddenDueToTransactionType` | no |
| a new constraint does not fit the data, at `COMMIT` | `Neo.DatabaseError.Schema.ConstraintCreationFailed` | no |
| a new rule or its name was taken meanwhile, at `COMMIT` | a [`Neo.ClientError.Schema`](./schema-statements.md#when-a-rule-or-its-name-already-exists) code | no |
| the transaction could not start | `Neo.ClientError.Transaction.TransactionStartFailed` | no |
| the store could not write the commit | `Neo.DatabaseError.Transaction.TransactionCommitFailed` | no |
| any other refusal at `COMMIT` | `Neo.ClientError.Transaction.TransactionCommitFailed` | no |

**If the log cannot be written**, the server does not acknowledge the write, and it
stops. A restart recovers everything that was acknowledged. You never get a success
for a write that did not reach the disk. See
[Durability](./durability.md#a-write-ahead-log-that-refuses-a-write).

## In the source

| what | where |
|---|---|
| The server's retry loop and escalation | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `ESCALATED_LOSS_BOUND`, `a_driver_retries`, `statement_failure_code`, `commit_failure` |
| The limit | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `AUTOCOMMIT_RETRIES_DEFAULT` |
| Compare-and-swap in the store | [`crates/engram-store/tests/cas.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/cas.rs) |
| Tests | [`crates/engram-server/tests/a_lock_taken_by_a_fresh_value_lets_one_contender_through.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_lock_taken_by_a_fresh_value_lets_one_contender_through.rs), [`crates/engram-bolt/tests/a_commit_conflict_is_a_transient_error_a_driver_retries.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_commit_conflict_is_a_transient_error_a_driver_retries.rs), [`crates/engram-graph/tests/guard_exemption_canary.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/guard_exemption_canary.rs), [`crates/engram-graph/tests/a_delete_of_a_node_committed_after_its_transaction_began_is_never_acknowledged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_delete_of_a_node_committed_after_its_transaction_began_is_never_acknowledged.rs), [`crates/engram-bolt/tests/a_write_that_cannot_see_its_node_is_run_again_or_answered_as_a_retryable_conflict.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_write_that_cannot_see_its_node_is_run_again_or_answered_as_a_retryable_conflict.rs), [`crates/engram-bolt/tests/a_statement_whose_batches_committed_is_never_run_again_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_statement_whose_batches_committed_is_never_run_again_whole.rs) |
