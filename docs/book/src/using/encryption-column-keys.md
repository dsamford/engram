# Column keys

A column key seals the properties you [encrypt](./encryption-columns.md) with it. This
page covers its life after that: rotating it, resealing its columns, destroying it, and
returning a column to plaintext.

| you want to… | statement | rewrites values? | second approval? |
|---|---|---|---|
| seal new values under a new key | `ROTATE COLUMN KEY hr_pii ON GRAPH 7/1` | no | no |
| retire a key that may have leaked, and keep the data | `ROTATE COLUMN KEY hr_pii ON GRAPH 7/1 RESEAL` | yes | yes |
| **destroy** every value the key sealed | `DROP COLUMN KEY hr_pii ON GRAPH 7/1 CASCADE` | no: they become unreadable | yes |
| return a column to plaintext | `ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE` | yes | yes |

Where a second approval is needed, the statement answers with a request that another
principal approves (see [Dual control](./administration-dual-control.md#the-statements)):

```cypher
APPROVE REQUEST 'the-request-id'
```

## Where the key lives

A column key is random and lives in the key table, like a tenant key. The
[custodian](./encryption-keys.md#the-keys) of the root key wraps it, **not the tenant
key**: a key wrapped by the tenant key would open for whoever holds the tenant key, and
that is who an encrypted column must stay closed to. Each column key belongs to its
graph's namespace, so `DROP NAMESPACE` destroys it. With OpenBao, the namespace's own
Transit key wraps it.

If a statement that makes a generation fails after the key was made, the generation is
destroyed again, or at the next start if its fate was not known then.

## Rotate a column key

```cypher
ROTATE COLUMN KEY hr_pii ON GRAPH 7/1
```

New values are sealed under the new generation. Older values keep opening. Nothing is
rewritten.

- A transaction that was open when the new generation started, and wrote, is refused at
  commit as a conflict. Its retry seals under the new generation.
- A statement that began before the rotation and meets a value sealed after it is refused
  as one to run again (`Neo.TransientError.Transaction.Outdated`), with nothing it wrote
  published. It is never answered with the value absent. With `--bulk-ingest`, a statement
  that may write has published as it ran, so it is refused with
  `Neo.ClientError.Statement.ExecutionFailed`, saying what it wrote was published.
- A schema statement writes as it runs, inside a transaction or not. One refused this way
  after its change was made gets the same code, which no driver retries, and is told that
  the change was made. A constraint whose failed build dropped it again changed nothing, so
  it keeps the code a driver retries.
- **A key keeps at most 64 generations**, because every one is asked at each `SEARCH`. A
  rotation is refused once the key holds 63. A reseal brings it back to one, from as many as 64,
  and holds one more while it runs.

To rotate on a schedule, set `column_rotation_days` under
[`[keys]`](../reference/configuration-keys.md#keys). It is `0`, never, by default. The server
checks at its start and every hour, and records each rotation as its own. It never reseals.
A key with 63 generations is left as it is, and the log names it at every check until you
reseal it. A key being resealed is left alone.

## Reseal a column key

```cypher
ROTATE COLUMN KEY hr_pii ON GRAPH 7/1 RESEAL
```

A reseal starts a new generation, rewrites every value of the key's columns under it, and
then **destroys the older generations**. Use it when a key may have leaked, or to bring a
key with many generations back to one.

> Destroying a generation cannot be undone. A copy of the data taken before the reseal
> keeps values under the old generations that open for no one, unless you kept a backup of
> the keys from before it.

While it runs:

- every value opens, under whichever generation holds it, and `SEARCH` finds every match;
- `SHOW ENCRYPTED PROPERTIES` reports `RESEALING`, and `awaiting_reseal` counts what is
  left;
- open transactions and running statements are refused and retried as for a rotation;
- the key is not rotated again, no property is encrypted under it, and none of its
  properties is decrypted. Each refusal says what finishes the reseal.

A reseal is refused while one of the key's properties is `PENDING` or `DECRYPTING`.

**If it is interrupted**, the next start finishes it, and so does running the statement
again, which needs no second approval. Each batch records how far it has got in its own
commit. The old generations are taken out of the key only once no value is left under
them, and destroyed after that.

The purge that follows removes the values' earlier copies from the files (see
[What completes when](./encryption-deletion.md#what-completes-when)). Once that pass has
run, no directory holds anything under the old generations. Where the reseal runs at once,
without dual control or to finish one, the statement answers with `key`, `generation`, `values_resealed` and
`generations_destroyed`.

## Drop a column key

```cypher
DROP COLUMN KEY hr_pii ON GRAPH 7/1 CASCADE
```

> **This destroys data for good.** Every value the key sealed becomes unreadable, in the
> live data and in every copy of it. The one exception is a backup of the *keys* taken
> before the drop, which can still open copies of the data taken before it.

`CASCADE` is required. The rest of each row, and every other column, is untouched.

Each property the key encrypted stays in the catalogue as `SHREDDED`:

- it reads as absent to every session, `DECRYPT` or not;
- a write to it is refused with `Neo.ClientError.Security.Forbidden`, naming the property,
  since the value would be stored in the clear. A write that arrives while the drop is
  still running is refused the same way, not told to retry;
- if it was still `PENDING`, the values its rewrite never reached are plaintext on disk.
  They are **deleted**, since no key can encrypt them now;
- the blind-index rows of a `SEARCHABLE` column, which would still say which rows shared a
  value, are deleted in the commit that records the property shredded.

Earlier copies of the values and blind rows leave the files at the
[purge](./encryption-deletion.md#what-completes-when) that follows.

The destruction of every generation is recorded in one write before any is destroyed. From
that moment none of them opens, not even in a statement already reading the property. If
the server stops part way, the next start finishes the drop, on the audit trail first.
Until then `SHOW ENCRYPTED PROPERTIES` already reports the property `SHREDDED`.

To store the property again, encrypt it under a new column key, or run `DECRYPT FORCE`,
which ends its encryption. Neither opens a shredded value. Both are refused while a value
still waits in the clear to be deleted, which the next start does.

## Return a column to plaintext

```cypher
ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE
```

> **This discloses every value in the column** to every session that may read the graph.
> Without `FORCE` it is refused.

The property becomes `DECRYPTING`. From then on it is written and read in the clear, and its
values are rewritten in batches. **A value the rewrite has not reached yet reads as
absent.** If the server stops or the rewrite fails, the next start finishes it, and so does
running the statement again. `ENCRYPT` of the property is refused until it has finished.

## In the source

| what | where |
|---|---|
| The statements, and finishing them after a stop | `rotate_column_key`, `begin_reseal`, `finish_reseal`, `shred_column_key`, `resume_shreds`, `resume_reseals` in [`crates/engram-server/src/admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) |
| The bounds on generations | `MAX_COLUMN_GENERATIONS`, `MAX_RESEAL_GENERATIONS` in [`crates/engram-authz/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/catalogue.rs) |
| Column generations in the key ring | `COLUMN_EPOCHS`, `create_column_key_for` in [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs) |
| Tests | [`column_encryption_across_a_restart.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/column_encryption_across_a_restart.rs), [`a_column_key_rotates_on_its_configured_period.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_column_key_rotates_on_its_configured_period.rs) |
