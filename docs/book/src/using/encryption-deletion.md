# Deleting encrypted data

Destroying a key deletes everything it sealed, at once, in every copy of the data. That is
called a **shred**. This page covers shredding a tenant or one of its namespaces, when each
part of the deletion is complete, and what a deletion does not reach. It also covers the
opposite need: getting your own data out in the clear.

> **No backup of the data undoes these statements.** Check the realm and namespace numbers
> before you approve one. If you may need the data, [export it](#exporting-in-the-clear)
> first.

To destroy one column, see [Drop a column key](./encryption-column-keys.md#drop-a-column-key).

## Choose the statement

| statement | what goes | what stays |
|---|---|---|
| `DESTROY KEYS FOR REALM 7` | every value of the tenant | the tenant's entries in the server's catalogue |
| `DROP REALM 7` | the same, and then the namespaces declared for the tenant by statement and its graphs' encryption settings | its roles, grants and bindings, as a record |
| `DROP NAMESPACE 2 FOR REALM 7` | every value of one graph, its column keys and its encryption settings | the tenant's other graphs, exactly as they were |

Each needs `key_admin`, and a second key administrator's approval:

```cypher
DESTROY KEYS FOR REALM 7
SHOW REQUESTS
APPROVE REQUEST 'the-request-id'
```

The first statement answers with the request's id, and a different person approves it. With
`dual_control = false` it runs at once.

The server's own realms are never destroyed: the security catalogue with the shared
namespaces, the audit trail and the bookmark key.
[Tenants and namespaces](./administration-tenants.md#destroying-a-tenant-or-a-namespace) has the full rules.

## Deleting a tenant

From the next statement on, the realm is refused to every session, open ones included, and
nothing can be granted in it again. Its values read as absent, and its neighbours are
untouched. The realm's number is retired: no key is ever made for it again.

`DROP REALM` destroys the keys in the same way, then retires the tenant from the catalogue.
From the next start, namespaces declared for it by statement are not declared, and its
graphs' encrypted properties and column keys are not listed.

## Dropping a namespace

```cypher
DROP NAMESPACE 2 FOR REALM 7
```

This destroys the namespace's own key, and with it what each of its values was sealed under,
at every generation. The column keys of its graph go in the same step. The tenant's other
namespaces derive their keys from keys of their own, so they keep every value, file and
answer.

From the record on, nothing of the namespace opens and nothing is written to it. A session
bound to it is refused at its next statement, and a new one cannot open it. Its number is
retired in the realm: it cannot be declared again, and a configuration that still declares it
serves nothing there. `SHOW NAMESPACES` lists it as `dropped`.

A namespace the server neither serves nor holds a key for is refused, so a mistyped number
retires nothing.

## What a deletion does not reach

**A backup of the keys from before the shred.** It still holds the destroyed keys. With its
unlock material, it opens every copy of the data made before the shred. This is inherent to a
keystore that can be backed up. **Expire key backups on the schedule your deletions must
meet.** What each custodian leaves:

| custodian | after `DESTROY KEYS` or `DROP REALM` | after `DROP NAMESPACE` |
|---|---|---|
| the built-in keystore | a key backup from before still opens the data | the same |
| [OpenBao](./encryption-openbao.md) | the server deletes the tenant's Transit keys, so a key-table backup unwraps nothing of it. A backup of OpenBao itself would | the same, for the namespace's Transit key |
| a [key the tenant holds](./encryption-openbao.md#let-a-tenant-hold-its-own-key) | a key-table backup still unwraps with that key, until the tenant deletes it | the same. One key wraps the whole realm, and this server never deletes it |

Two cases differ from the table:

- A **failed `BIND` or `UNBIND`** can leave some keys of a realm under another custodian than
  the one the realm is bound to. The shred reaches each key through the custodian that wraps
  it. See [Administration](administration-dual-control.md#changing-who-holds-a-realms-keys).
- With OpenBao, a **column key made by an earlier build** may be wrapped by the tenant's
  Transit key. The next start moves it under its namespace's own, and says how many it moved.
  A key-table backup from before that start keeps the old wrapping. If the key manager does
  not answer, the server asks again at least every minute. Until then the column's values are
  read, and writes to it are refused with "keys unavailable".

**The shape of the data in older copies.** Keys were never encrypted, so a copy taken before
still shows which ids existed and how they connected.

**Exports made in the clear.** A sealed export goes with the keys. A cleartext one does not.

## What completes when

A tenant has several keys, and a crash can come between any two of them. So the shred is one
recorded step, and everything else is completion work that the next start finishes. The
diagram shows the order, for a tenant and for a namespace alike.

```mermaid
flowchart TD
  A["1. The shred is recorded"] --> B["2. Each key becomes a tombstone"]
  B --> C["3. Caches and index files go"]
  C --> D["4. A maintenance pass drops the rows"]
  A -.->|"a stop here"| E["The next start finishes the rest"]
  B -.-> E
  C -.-> E
  E --> B
```

| step | what is true once it is done | done by |
|---|---|---|
| 1. recorded | every key is refused: nothing opens, nothing is written. **The data is unreadable** | the statement |
| 2. tombstones | no live copy of the keys exists in the key table or at OpenBao | the statement, or the next start |
| 3. caches and files | what was held in memory, and the index files, are gone | the statement, and every start |
| 4. rows | no file in the directory holds a row of the tenant, its structure included | the next maintenance pass |

1. **The shred is recorded**, in the key table and its ledger, before any key is destroyed. A
   crash after this is a shred. A key table restored from before it gets the shred back from
   its ledger.
2. **Each key becomes a tombstone**, a record that it was destroyed. Every configured
   custodian destroys what it holds for the tenant, even if another does not answer. If one
   does not, the statement says so, the tenant stays shredded, and the next start that can
   reach it finishes.
3. **What was kept beside the keys goes**: the graphs' caches and algorithm projections, the
   statements the tenant's sessions had sent (kept parsed for reuse, with their text and
   literals), and the range-index, derived and vector-index files. For a namespace, its
   encrypted properties and column keys leave the catalogue. While one of those keys is not
   yet destroyed they are listed `SHREDDED`.
4. **The rows leave the files.** The pass, asked for at once, seals and spills what is in
   memory, checkpoints the log past it, and rewrites every segment without any row of the
   tenant. A `--data-dir` directory's write-ahead log is its whole history, so the pass
   rewrites that too.

### The history purge

The pass in step 4 is a **history purge**. `DESTROY KEYS`, `DROP REALM`, `DROP NAMESPACE`,
dropping or resealing a column key, encrypting a property that has been written, and
[keying unique-constraint markers](./encryption-migration.md#what-the-first-boot-does) all
ask for one.

- **It ends point-in-time access to earlier history, for every tenant.** A point-in-time read,
  a `restore --as-of`, an `export --as-of` or a change-feed position from before the pass is
  refused by name, before and after a restart. See [Known limits](../known-limits.md).
- **It survives a stop.** The purge is recorded in `engram.wal.purge` beside the write-ahead
  log until it is finished, and a start that finds the file runs the pass again.
- **It is retried.** If rewriting the log fails, the server says so, and the log keeps what it
  held: the old log is untouched until the new one replaces it. It tries again after one
  maintenance tick, doubling the wait with each failure, up to
  fifteen minutes.
- A server with no data directory has no file to rewrite. The pass drops the change feed's
  window kept in memory (`--keep-full-log`, `--cdc-retain`).

The records the rewritten log keeps are written as they were, each value sealed under the key
it was sealed with, and the hash chain and its beacons are made again over them.

## Exporting in the clear

Encryption never takes away the owner's ability to read their own data. There are three ways
out:

| way | needs | what you get |
|---|---|---|
| `CALL engram.export.nodes('Person')` or `engram.export.relationships` | `READ` on the graph | rows streamed to the client in the clear, as any result is |
| `CALL engram.export.file('Person', 'people.sealed')` | the `EXPORT` grant, and an [export directory](../reference/configuration-limits.md#export) | a file on the server, **sealed** under the graph's key |
| the same with `{cleartext: true}` | the same | a file on the server in the clear |
| `engram-server export … --config FILE`, server stopped | the keys | a label's nodes as a Parquet or Arrow file, in the clear |

```cypher
CALL engram.export.nodes('Person') YIELD id, properties RETURN id, properties
```

- **An encrypted column is in an export, decrypted, only for a session holding `DECRYPT` on
  it.** Otherwise it is left out. A cleartext file that *names* a column the session cannot
  decrypt is refused.
- **A sealed file opens only with the keys**, by `engram-server open-export FILE --config
  FILE`. A shred of the tenant, or `DROP NAMESPACE`, makes it unreadable with the rest. The
  file names its key, and every record is bound to the file and its place in it.
- **The offline tool leaves encrypted columns out**, since their values open only in a session
  holding `DECRYPT`. Without `--config` it refuses an encrypted directory by name, one whose
  marker was deleted included. See [Datasets](./datasets.md).
- Every export is on the audit trail, naming the encrypted columns that left decrypted. See
  [Exports](security-access.md#exports).

## In the source

| what | where |
|---|---|
| Recording a shred and finishing it | `destroy_realm`, `drop_namespace`, `resume_destruction` in [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs) |
| The statements, and what goes beside the keys | `shred`, `shred_namespace`, `execute_drop_realm` in [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs) |
| Deleting a tenant's Transit keys | `destroy_realm` in [`crates/engram-bao/src/transit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/transit.rs) |
| Exports | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs), `export_keyed` in [`crates/engram-server/src/dataset.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/dataset.rs) |
| Tests | [`a_shred_is_a_shred_under_either_custodian_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_shred_is_a_shred_under_either_custodian_over_the_wire.rs), [`dropping_a_namespace_shreds_it_and_spares_its_sibling.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/dropping_a_namespace_shreds_it_and_spares_its_sibling.rs), [`a_shredded_realms_rows_go_at_compaction.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_shredded_realms_rows_go_at_compaction.rs) |
