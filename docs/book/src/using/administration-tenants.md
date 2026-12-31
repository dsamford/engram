# Tenants and namespaces

A tenant is a *realm*, a number. Each of its graphs is a *namespace*, a number within the realm. This page covers
declaring a graph, listing what a server serves, destroying a graph or a whole tenant, and taking an online backup.

## The common case

Onboard tenant 7 with one graph, and let its own administrator take over:

```cypher
CREATE NAMESPACE 1 AS OVERLAY FOR REALM 7
GRANT ROLE `tenant_admin:7` TO USER 'carol@example.com' ISSUER 'https://idp.example.com'
SHOW NAMESPACES
```

The first statement is a server administrator's and the second a security administrator's. For single sign-on,
[`BIND ORG`](./administration-roles.md#organisations) ties the tenant's organisation to the realm. The identity must belong to
realm 7 for its binding to count.

A realm needs no statement of its own: it exists once a namespace is declared for it, and its keys are made at its first
write.

## Declaring a namespace

```cypher
CREATE NAMESPACE n AS OVERLAY FOR REALM r
CREATE NAMESPACE n AS SYSTEM
SHOW NAMESPACES
```

**Needs** `server_admin`. `SHOW NAMESPACES` is also a security administrator's and the auditor's.

`AS OVERLAY FOR REALM r` declares a graph of tenant `r`. `AS SYSTEM` declares a [shared namespace](./shared-namespaces.md), which
lives in realm 0 and which any tenant can be granted a read of. The server serves either from then on, and after every restart. A
tenant's first namespace makes it one of the tenants the server [divides itself between](./security-tenancy.md#limits), from that
statement on. Namespaces can also be declared in the
[configuration file](../reference/configuration-auth.md#namespace).

**Refused:** a namespace already declared; the server's own numbers (4,294,967,040 and up); an
overlay for one of the server's own realms; a number `DROP NAMESPACE` retired; and any namespace of a realm whose keys were
destroyed.

`SHOW NAMESPACES` lists every declared coordinate, and the default graph, `1/1`:

| realm | namespace | role | state |
|---|---|---|---|
| `0` | `5` | `system` | `live` |
| `1` | `1` | `tenant` | `live` |
| `7` | `1` | `tenant` | `live` |
| `7` | `2` | `tenant` | `dropped` |

`state` is `live` for one the server serves, `dropped` after `DROP NAMESPACE`, and `shredded` when its realm's keys were destroyed. A
dropped or shredded namespace stays listed and is refused to every session, because its number is never used again.

A namespace can hold several databases, which its own administrator makes. See [Several databases](./databases.md).

## Destroying a tenant or a namespace

Each of these destroys keys, which makes the data unreadable for good. **Each needs a second key administrator**: it returns a
[request](./administration-dual-control.md) and acts only when that is approved.

```cypher
DROP NAMESPACE n FOR REALM r
DESTROY KEYS FOR REALM r
DROP REALM r
```

**Needs** `key_admin`, and encryption at rest.

| statement | destroys | leaves |
|---|---|---|
| `DROP NAMESPACE n FOR REALM r` | the keys of the namespace and of every database in it, and their column keys | the tenant's other namespaces, untouched. The declaration stays, `dropped` |
| `DESTROY KEYS FOR REALM r` | every key of the realm | its declarations, `shredded`, and its roles, grants and bindings, as the record of who could reach it |
| `DROP REALM r` | the same, unless they were destroyed already, then the namespaces declared for it by statement and its graphs' column catalogue | its roles, grants and bindings, as above. A namespace the configuration file declares stays, `shredded`, until it is removed from the file |

From the moment it is recorded, every session is refused it, open ones included, and nothing can be granted in it again. It is no
longer counted among the tenants the server divides itself between. A realm whose every namespace was dropped is not counted
either. After `DROP REALM`, the declarations made by statement are listed `shredded` until the next start.

**A stop part way is safe.** The destruction is recorded before any key is destroyed, and the next start finishes it. A `DROP REALM`
that stopped after its keys went leaves its request pending: approve it again, or once it has expired ask again, to delete the
rest.

**Refused:** a realm or namespace the server neither serves nor holds a key for, so a mistyped number retires nothing; one destroyed
already; a `DROP REALM` with nothing left to drop; and the server's own realms (the security catalogue and shared namespaces, the
audit trail, the bookmark key).

**What a destruction does not reach**, a backup of the keys taken before it above all, and when the rows leave the files, are in
[Deleting encrypted data](./encryption-deletion.md).

**A drop ends what runs there.** `DROP NAMESPACE`, `DROP REALM` and `DESTROY KEYS` stop the statements on the graphs they take
and roll open transactions back. Each such session is told once, with `Neo.ClientError.Transaction.Terminated`. The statement
waits up to five seconds for them. If something is left, its answer has a column `still_ending` with the number.

## Backups

```cypher
BACKUP STORE TO '/backups/engram-2030-01-01'
SHOW BACKUP
```

**Needs** `server_admin`, since a backup holds every tenant's data. No second approval: it destroys nothing.

`BACKUP STORE` takes an online backup of a paged store into a directory on the server, on a thread of its own, and answers at once:

| column | is |
|---|---|
| `destination`, `state` | the directory, and `started` |
| `sealed` | whether the store is encrypted at rest |
| `note` | a sealed backup holds no key and opens only with the store's. **One that is not sealed is in the clear on disk**, and the note says so |

**`started` does not mean it worked.** The directory must be absent or empty, and outside the store's own. That is checked once the
backup runs, so a wrong one shows as `failed` in `SHOW BACKUP`, with the reason in `error`. Give an absolute path: a relative one is taken
from the directory the server was started in.

`SHOW BACKUP` reports the one running, or the last one since the server started: `destination`, `state` (`running`, `finished` or
`failed`), `started`, `ended`, `sealed`, `segments`, `bytes`, `records` and `error`. It returns no row when none has run. The start and
the end are on the audit trail, naming the directory.

One backup runs at a time, a [scheduled one](./backup-restore.md#on-a-schedule) included. A second is refused with
`Neo.TransientError.General.DatabaseUnavailable`. A server that keeps no paged store refuses the statement: back a `--data-dir` up with
`engram-server backup`. What a backup holds and how to restore it is in
[Backup and restore](./backup-restore.md).

## Running transactions

See what runs, and stop it:

```cypher
SHOW TRANSACTIONS YIELD transactionId, username, elapsedTime, currentQuery ORDER BY elapsedTime DESC
```

```cypher
TERMINATE TRANSACTIONS 'neo4j-transaction-6812345678901234567'
```

The list holds every statement that runs now and every open explicit transaction, those waiting for their client included.
Several ids go in one statement, or as a list in a parameter. A stopped transaction ends with
`Neo.ClientError.Transaction.Terminated`, and nothing it wrote is published.

| whose | who sees and stops them | what is shown |
|---|---|---|
| your own | every session | everything |
| a realm's | its `tenant_admin` | all but `connectionId` and `clientAddress` |
| every realm's | `server_admin` | all but those, `currentQuery` and `parameters` |

- For anything else the id counts as not found. Ids are random and say nothing about how many there are.
- The last two rows need TLS, and a second factor where the server asks for one, as administrative statements do.
- Stopping someone else's transaction is written to the audit trail of its realm first. While the trail takes no record, the
  transaction is not stopped.
- **`currentQuery` shows the values written in a statement.** Send values as parameters: `parameters` shows names only. On a
  graph with encrypted properties, others see `?` for each written value.
- Both answer while every worker is busy, as long as the part after `YIELD` only names, filters and sorts columns.

## In the source

| What | Where |
|---|---|
| The statements | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `create_namespace`, `drop_namespace`, `destroy`, `drop_realm`, `backup_store` |
| The backup itself | [`crates/engram-server/src/paged_backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/paged_backup.rs) |
| Tests | [`dropping_a_namespace_shreds_it_and_spares_its_sibling.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/dropping_a_namespace_shreds_it_and_spares_its_sibling.rs), [`a_paged_store_is_backed_up_online_and_restored_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_paged_store_is_backed_up_online_and_restored_whole.rs), [`an_undeclared_namespace_refuses_rather_than_being_created_empty.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_undeclared_namespace_refuses_rather_than_being_created_empty.rs) |
