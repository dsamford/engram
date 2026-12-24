# Encryption

Engram encrypts the values in its data files, so a copy of those files shows no
property value to anyone who does not hold the keys. Read this page to decide what
that protects for you and what to configure before production. The
[detail pages](#the-detail-pages) cover each task.

> **A default install keeps its unlock material on the data's disk.** With no
> `[keys]` in the configuration, the server generates the keys and the file that
> unlocks them in `DIR.keys/`, beside the data directory. Whoever takes that disk
> takes both, and reads everything. Configure `[keys]` before you store data that a
> stolen disk must not expose.

## Decide in two minutes

| question | answer |
|---|---|
| Is it on? | Yes, for a new data directory: the first boot creates the keys and encrypts from the first write. A directory that already holds plaintext stays in plaintext until you [opt it in](./encryption-migration.md). |
| What is protected? | Every value, in every copy of the files that is not the running server: a copied data directory, a backup, a replica's files. |
| What is not? | The **shape** of the graph: which ids exist, how they connect, and roughly how large each value is. The running server: whoever controls it, or reads its memory, reads everything. |
| What does the default protect? | A copy of the data directory, a backup of it, a replica's files. Not a stolen disk. |
| What does production need? | Unlock material on another filesystem or split between people, or keys in OpenBao, and `profile = "production"` to enforce it. |
| How is data lost for good? | Losing the keystore, its key table or the unlock material loses every encrypted tenant. [Back the keys up](./encryption-keys.md#back-up-the-keys-and-verify-the-backup) and prove the backup. |

[What encryption guarantees](./encryption-guarantees.md) states each of these in
full, with every exception.

## Configure it for production

Name where the keys live, how they unlock, and the production profile:

```toml
profile = "production"

[keys]
keystore      = "/var/lib/engram-keys/keystore"
unlock_shares = [
    "file:/run/custody/a/share",
    "file:/run/custody/b/share",
    "file:/run/custody/c/share",
]
```

Then create the keystore once, before the first boot. This deals five shares, any
three of which open it:

```text
engram-server keystore init --config /etc/engram/engram.toml --split 3/5 --share-dir /root/ceremony
```

[`profile = "production"`](../reference/configuration-profiles.md#profile) refuses to run
without `[keys]`, with unlock material on the data's filesystem, or with unlock
material in an environment variable. It has requirements outside encryption too,
which the reference lists.

This tree picks the unlock method:

```mermaid
flowchart TD
  A{"Do you run OpenBao?"} -->|yes| B["custodian = bao"]
  A -->|no| C{"Must no single operator open the keys?"}
  C -->|yes| D["unlock_shares"]
  C -->|no| E{"Can a secret file sit on a filesystem apart from the data?"}
  E -->|"yes, a random key"| F["unlock_file"]
  E -->|"yes, a passphrase you choose"| G["unlock_passphrase"]
  E -->|no| H{"Is this a test or CI run?"}
  H -->|yes| I["unlock_env, or no keys section"]
  H -->|no| J["Add another filesystem, or use OpenBao"]
```

[Encryption keys](./encryption-keys.md#choose-how-the-keystore-unlocks) has a
worked example of each unlock method, and
[Keys in OpenBao](./encryption-openbao.md) the OpenBao setup.

## How the keys fit together

Every key is stored only in wrapped form, that is, encrypted under another key. The
diagram shows what wraps what, from the unlock material down to a value on disk.

```mermaid
flowchart TD
  U["Unlock material"] -->|opens| R["Root key, in the keystore"]
  B["Transit keys in OpenBao"] -.->|"instead of the root key"| K
  R -->|wraps| K["Key table"]
  K --> T["Tenant key, per generation"]
  K --> N["Namespace key"]
  K --> C["Column key"]
  T -->|derives| V["Value key"]
  N -->|derives| V
  C -->|seals| P["Encrypted property"]
  P --> D["Values on disk"]
  V -->|seals| D
```

- Destroying the **tenant keys** makes every value of that tenant unreadable.
- Destroying a **namespace key** does the same for one graph and leaves the
  tenant's other graphs as they were.
- A **column key** adds a second layer over chosen properties. A login reads them
  only with the `DECRYPT` grant.

[Encryption design](../architecture/encryption-design.md) explains the mechanism,
with the read and write paths.

## Encrypt chosen properties

Encryption at rest protects copies of the files. **Column encryption** also
protects a property from logins that may read the rest of the graph:

```cypher
CREATE COLUMN KEY hr_pii ON GRAPH 7/1
ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii
GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll
```

A session without `DECRYPT` sees each row without `salary`, and a query that uses
the value is refused. See [Column encryption](./encryption-columns.md).

## Destroy data for good

These statements destroy keys. **No backup of the data undoes them.** Each waits
for a second administrator's approval, unless dual control is turned off.

| statement | what becomes unreadable |
|---|---|
| `DESTROY KEYS FOR REALM 7` | every value of the tenant |
| `DROP REALM 7` | the same, and the tenant leaves the server's catalogue |
| `DROP NAMESPACE 2 FOR REALM 7` | every value of one graph |
| `DROP COLUMN KEY hr_pii ON GRAPH 7/1 CASCADE` | every value the column key encrypted |

A backup of the **keys** taken before the statement can still open copies of the
data taken before it. [Deleting encrypted data](./encryption-deletion.md) says when
each deletion is complete.

## The detail pages

| page | what it answers |
|---|---|
| [What encryption guarantees](./encryption-guarantees.md) | What is and is not encrypted. Who can read or change what. What the server refuses to serve. What it costs. |
| [Encryption keys](./encryption-keys.md) | Where the keys live, how to unlock, rotate and back them up, and how to change the unlock material. |
| [Keys in OpenBao](./encryption-openbao.md) | The OpenBao custodian, its policy, keys a tenant holds, and moving the keys in or out. |
| [Restoring the key table](./encryption-restore.md) | What to put back after a loss, how an old copy is detected, and what the server does then. |
| [Column encryption](./encryption-columns.md) | Modes, grants, encrypting a property that has values, recording reads. |
| [Queries over encrypted columns](./encryption-column-queries.md) | Which queries are answered, which are refused, and why. |
| [Column keys](./encryption-column-keys.md) | Rotating, resealing and dropping a column key, and returning a column to plaintext. |
| [Vectors the application encrypts](./encryption-vectors.md) | Searching embeddings Engram cannot read: the recall it costs and what it leaks. |
| [Deleting encrypted data](./encryption-deletion.md) | Deleting a tenant or a namespace, what completes when, and exporting in the clear. |
| [Encrypting an existing directory](./encryption-migration.md) | Turning encryption on over plaintext, which is one-way. |
| [Encryption design](../architecture/encryption-design.md) | Envelopes, nonces, key views, the key table, crash behaviour. |

The statements themselves, and who may run them, are in
[Administration](./administration.md#a-tour-of-the-statements). The settings are in
[`[keys]`](../reference/configuration-keys.md#keys),
[`[encryption]`](../reference/configuration-keys.md#encryption) and
[`[bao]`](../reference/configuration-keys.md#bao).

## In the source

| what | where |
|---|---|
| The decision to encrypt a directory, and the generated keys | `prepare`, `default_keys` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| What the production profile refuses | `check_profile` in [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs) |
| The statement grammar | `AdminCmd` in [`crates/engram-cypher/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/admin.rs) |
| Sealing and opening values | `AtRest` in [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs) |
