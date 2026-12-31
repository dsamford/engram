# Column encryption

Column encryption seals chosen properties under a key of their own, so a login can
read a graph without reading, say, its salaries. Use it to separate who may query the
data from who may see a sensitive value. [Encryption at rest](./encryption.md)
already protects copies of the files.

Each encrypted property is sealed under a **column key**, and then sealed again at
rest with the rest of its record. A session needs the `DECRYPT` grant to read it.

> Column keys live in the same key table as the tenant keys and share their custodian.
> Whoever holds the keystore and its unlock material, or the OpenBao access, holds
> both. Column encryption protects against **logins**, not against the key holder. A
> separate custodian for column keys is not built.

## A worked example

Realm 7, namespace 1 holds people with an email and a salary. Payroll may read
salaries. Support may find a person by email without seeing any email.

The tenant's administrator (`tenant_admin:7`) sets it up:

```cypher
CREATE ROLE payroll FOR REALM 7
CREATE ROLE support FOR REALM 7
CREATE COLUMN KEY hr_pii ON GRAPH 7/1
ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii
ALTER PROPERTY email  ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE SEARCHABLE
GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll
GRANT SEARCH  ON GRAPH 7/1 PROPERTIES email  TO support
```

The roles also need `READ` on the graph. What each session then gets:

| session | `RETURN p.salary` | `RETURN p.email` | `MATCH (p:Person {email: 'ada@example.com'}) RETURN p.name` | `RETURN p` |
|---|---|---|---|---|
| payroll | the salary | refused | refused | the node without `email` |
| support | refused | refused | the person's name | the node without either |
| any other reader | refused | refused | refused | the node without either |

A refusal is `Neo.ClientError.Security.Forbidden`, and it is recorded as a denial. It
is never an empty answer, because a query that silently counted nothing would be
wrong.

Who may run each statement is in
[Administration](./administration.md#a-tour-of-the-statements). Administering a tenant is not
reading it: a tenant's administrator holds no `DECRYPT` by being one.

## Choose a mode

| mode | a query may | the stored value reveals |
|---|---|---|
| `RANDOMIZED` (the default) | return it, compute with it, set it, remove it, test it with `IS NULL` | nothing about the value: the same value encrypts differently every time |
| `SEARCHABLE` | all of that, plus `=`, `IN`, `DISTINCT` and grouping | which rows share a value, and so how often each value occurs |

No mode answers a range, a prefix or an order. See
[Queries over encrypted columns](./encryption-column-queries.md).

A `SEARCHABLE` value carries a **blind tag**: a keyed hash of the value under a key
derived from the column key. Equal values have equal tags, and an equality looks the
tag up. Tags are in no order related to their values.

> **Choose `SEARCHABLE` for identifiers, never for categories.** For an email
> address, an account number or a national ID, knowing which rows match tells an
> attacker almost nothing. For a country, a status or a plan tier, counting how often
> each tag occurs is enough to guess which is which.

`ENCRYPT` warns you when a `SEARCHABLE` column looks like a category: at least 100
values rewritten, with fewer distinct values than a tenth of them.

Both modes leave two things visible to whoever can open the record around the value, such
as a holder of the tenant keys: **which rows have the property**, and **roughly how long the value is**. Values are
padded to a multiple of 16 bytes, so a length shows only as a bucket.

An encrypted value is bound to its row and its property. Moved to another node, to a
relationship with the same id, or to another property, it does not open and reads as
absent.

## Who reads it

**`DECRYPT`** returns the value. Without it:

- a returned node or relationship, and `properties(n)`, leave the property out;
- any *use* of the value is refused with `Neo.ClientError.Security.Forbidden`: a
  projection, a comparison, `IS NULL`, an argument to a function, or a procedure
  setting that names the property;
- an order or a range over it is refused first, to every session, with
  `Neo.ClientError.Statement.SemanticError`;
- a graph algorithm's cached result that was computed from the property is answered as
  a result never cached;
- the planner's sketch of the property (`engram.stats.property`) is refused. An
  encrypted property's sketch holds counts alone, for every session.

These rules hold however the query reaches the property: an element `UNWIND` takes from
a list of nodes, a comprehension's variable, what a procedure yields.

**`SEARCH`** answers an equality on a `SEARCHABLE` column without returning the value.
It works for a named node or relationship in a `MATCH`, against values the statement
names:

```cypher
MATCH (p:Person {email: 'ada@example.com'}) RETURN p.name
MATCH (p:Person) WHERE p.email IN ['ada@example.com', 'grace@example.com'] RETURN p.name
```

- Nothing else may be done with the property. A function of it, or an alias of it, is
  not compared.
- **One statement looks up at most 64 values**, counting every list, every lookup, every
  namespace it reads and every statement it runs through `engram.snapshot.run`. Past
  that it is refused by name. The bound keeps one statement from testing a dictionary.
- An equality with a list is one value, not a test of its items.
- It compares stored forms, so an integer does not match the same number written as a
  float.

`DECRYPT` implies `SEARCH`, and a session holding it has no such bound.

**Writing** an encrypted property needs only `WRITE`, with a value
[not computed from another encrypted property](./encryption-column-queries.md#writing-a-computed-value).
`SET n = {…}` replaces every property, so it is refused to a session that cannot see
them all.

## Encrypt a property that already has values

`ENCRYPT` applies to the property on every node and relationship of the graph. Where
values exist, it rewrites them all before it returns:

```cypher
ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii
```

It answers with `property`, `mode`, `key`, `values_encrypted`, `distinct_values` and
`warning`.

**Drop indexes and constraints on the property first.** Each would hold its values in
the clear, so `ENCRYPT` is refused, naming them, and none can be declared afterwards.
That includes an index that carries the property as a filter column. To search
embeddings, see [Vectors the application encrypts](./encryption-vectors.md).

Encrypting a property also drops what the server kept from its values: its indexes' files
and memory, algorithm results computed from it, and projections weighted by it. An index
build, or an algorithm's `mutate`, that was reading the property at that moment keeps
nothing. If an index is left over an encrypted property all the same, it is neither built
nor served, and is refused by name. A start removes any index file that a crash left behind,
before its graph serves a statement.

### Copies of the old plaintext

> **Encrypt a column before it holds data, if you can.** Encrypting does not reach
> what was copied before: a backup, a replica's history, a change feed already read.
> Those keep the plaintext.

In the directory itself, the superseded plaintext versions are removed by a **history
purge**: the next maintenance pass rewrites every segment, and a `--data-dir`
directory's write-ahead log, without them. The purge is asked for whenever the property
has ever been written, and it is recorded before the first value is rewritten, so a stop
does not lose it.

Two consequences reach beyond the property:

- **The purge is the whole directory's.** It drops every superseded version of every
  graph and tenant. From then on a point-in-time read, a `restore --as-of` or an
  `export --as-of` of an earlier moment is refused, for every tenant.
- **An open reader holds it back.** An explicit transaction, a point-in-time read or a
  long walk that began before the rewrite, any tenant's, delays the pass until it ends,
  with no time limit. The old plaintext stays in the files meanwhile. The server logs it
  once, and `engram_server_history_purge_held_ms` says how long it has waited.

### While the rewrite runs

The property is `PENDING` until its last value is rewritten, then `ACTIVE`.

- **It is withheld at once.** A session without `DECRYPT` cannot read a pending
  property, including values the rewrite has not reached, which are still plaintext on
  disk. `DECRYPT` reads it in full.
- **`SEARCH` waits.** Until the rewrite is done, an equality from a session with only
  `SEARCH` is refused by name, not answered short.
- **Concurrent work is retried, not lost.** A transaction that was open when the
  property was encrypted, and wrote, is refused at commit as a conflict, and its retry
  encrypts. A statement that began before the `ENCRYPT` and reads the property after it
  is refused as one to run again (`Neo.TransientError.Transaction.Outdated`). With
  `--bulk-ingest`, a statement that may write has published its writes as it ran, so it
  is refused with `Neo.ClientError.Statement.ExecutionFailed` instead.
- **A busy row does not block the rest.** The rewrite commits batches of up to 256 rows
  and splits a batch that keeps losing to concurrent writes, down to one row. A row that
  loses 64 times in a row is left to the next pass. If a pass has nothing else to
  rewrite and the row loses 64 times again, the statement fails naming the property.
  Running it again finishes it.

**If it is interrupted**, by a stop, a timeout or a failure, the property stays
`PENDING` and withheld. The next start finishes the rewrite in the background, and so
does running `ENCRYPT` again with the same key and mode. If `DECRYPT FORCE` or
`DROP COLUMN KEY … CASCADE` lands meanwhile, `ENCRYPT` fails naming the property.

## See what is encrypted

```cypher
SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1
```

| column | meaning |
|---|---|
| `graph`, `property`, `mode`, `key` | which property, and how it is encrypted |
| `key_generations` | how many generations its key keeps |
| `audit_reads` | whether its reads are recorded |
| `awaiting_backfill` | values its rewrite has still to reach: in the clear for `PENDING` or `SHREDDED`, still sealed for `DECRYPTING` |
| `state` | `PENDING`, `ACTIVE`, `RESEALING`, `DECRYPTING` or `SHREDDED` |
| `awaiting_reseal` | values still under generations a [reseal](./encryption-column-keys.md#reseal-a-column-key) is retiring |
| `key_closed`, `generations_lost`, `generations_never_made` | damage after a [key table restore](./encryption-restore.md#reopen-the-column-keys), null when there is none |

This diagram shows how a property moves between those states:

```mermaid
stateDiagram-v2
  [*] --> PENDING: ENCRYPT
  PENDING --> ACTIVE: every value rewritten
  ACTIVE --> RESEALING: ROTATE COLUMN KEY RESEAL
  RESEALING --> ACTIVE: old generations destroyed
  ACTIVE --> DECRYPTING: DECRYPT FORCE
  DECRYPTING --> [*]: every value in the clear
  PENDING --> SHREDDED: DROP COLUMN KEY
  ACTIVE --> SHREDDED: DROP COLUMN KEY
  RESEALING --> SHREDDED: DROP COLUMN KEY
```

## Reads on the record

```cypher
ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS
```

Every statement that returns the column decrypted is then recorded on the
[audit trail](../reference/configuration-audit.md#audit): which column, how many values, and
the statement's digest.

Under the default `full_policy`, the values reach the client only once the record is on
disk. That costs the statement one disk sync of the trail, which it shares with every
record written in the same pass: a session reading the column alone waits about a sync
per statement, and many reading it at once share the syncs.

If the trail cannot take the record, the statement returns none of its rows:

| the statement | the error |
|---|---|
| only read | `Neo.TransientError.General.AuditUnavailable`, which drivers retry |
| wrote outside an explicit transaction, or under `--bulk-ingest` | `Neo.ClientError.Statement.ExecutionFailed`, saying the audit trail was unavailable **and that its writes took effect**. No driver runs it again |

A statement that sends an audited property to an embedding provider is on the record. **The record is written after the
statement has run**, so an interrupted statement can have sent text without one. Where the trail refuses the record, the answer is
withheld, but the text has been sent. Configure only a provider you trust with that text, and keep its own log.

Taking reads off the record is not the tenant's to do. A security administrator asks,
and a second one approves:

```cypher
ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS
```

## Limits

- Encryption is per property, not per label. `ALTER LABEL … ENCRYPT` is refused by name.
- No index or constraint covers an encrypted property.
- Whole-property ordering, ranges and text search are refused. See
  [Queries over encrypted columns](./encryption-column-queries.md).

## In the source

| what | where |
|---|---|
| The two modes and what each permits | `Mode`, `Shape` in [`crates/engram-crypto/src/column.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/column.rs) |
| Sealing and opening a property, the rewrite, the check before a statement runs | `ColumnCatalog`, `ColumnPhase`, `encrypt_existing` in [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs) |
| The statements | `encrypt_property`, `audit_reads`, `show_encrypted` in [`crates/engram-server/src/admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) |
| Test: the worked example over Bolt | [`column_encryption_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/column_encryption_over_the_wire.rs) |
| Test: encrypting while others write | [`column_encryption_backfill.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/column_encryption_backfill.rs) |
