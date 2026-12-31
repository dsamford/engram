# Restoring the key table

Read this page before you put a backup of the keys back, and when a boot says the key
table was restored from an older copy. It covers what to restore, how the server
detects an old copy, and what you must do afterwards.

An old key table is dangerous in two ways. It has forgotten how much **nonce space**
each key has used, so the server could seal two values under one key and one nonce,
which breaks the encryption of both. And it still holds the keys of tenants deleted
since. The server detects an old copy and closes both holes before it seals anything.

> **Did you restore with a copy of the keys that is older than the backup? Then keep the backup, and write nothing yet.** Some encrypted
> values read as absent now. They come back only if you restore the same backup again with newer keys, and
> [removing them is not refused](../known-limits.md#backup-and-restore).

## Put the keys back

These steps repair the server the keys came from, with its own data directory. To open a restored or copied
directory with a copy of the keys, follow [the next section](#copy-the-keys-for-a-restored-or-copied-directory) instead.

1. Stop the server.
2. Restore the keystore file and `keystore.table` from the same backup. With OpenBao
   there is only the table.
3. **Leave `keystore.table.ledger` as it is.** Never restore an old one. It is the
   record that catches an old table. If the whole keys directory was lost, restore the two
   files alone: a table found without its ledger is treated as restored.
4. Leave the data directory's `key-table-witness` as it is, too.
5. Boot, and read the log. It says the table was restored and what was done.
6. [Rotate every closed column key](#reopen-the-column-keys).

> **Keys made after the backup are lost, and what they sealed does not open.** That
> includes a tenant, a namespace or a generation made since. Nothing brings those
> values back. [Verify a backup](./encryption-keys.md#back-up-the-keys-and-verify-the-backup)
> before you need it, and take a new one after every rotation.

## Copy the keys for a restored or copied directory

A directory restored from a backup, or a copy of one, needs the keys that sealed it. With the built-in
keystore, copy exactly three things: the keystore, `keystore.table` and the unlock material.

> **Leave `keystore.table.ledger` out.** A table without its ledger is treated as restored, so the copy moves to fresh keys
> before it encrypts anything. A directory that `engram-server restore` wrote gets the same treatment even with the ledger.
> A directory you copied by hand does not: there the server takes a table with its ledger for the original, and gives no
> warning. The two then share keys, and only [random counters](#what-is-not-caught) keep their nonces apart.

For keys the server made in `DIR.keys`, copied from `/secure/engram-keys`:

```sh
mkdir -m 700 /var/lib/engram/restored.keys
cd /secure/engram-keys && cp -p keystore keystore.table unlock /var/lib/engram/restored.keys/
```

Without the ledger, the first start says that the table `was restored from an older copy`. That is expected: it does
[what follows](#what-the-server-does-with-an-old-table), and you then
[reopen the column keys](#reopen-the-column-keys). If the log says neither that nor `It is treated as a restored table`,
stop the server and check for a ledger. The exception is a restored directory whose keys OpenBao shows to be the latest.

- **A key destroyed after the copy was made is live again** in it, since the ledger that lists the destruction stays behind.
  Destroy that tenant's or namespace's keys again on the copy.
- **Name the keys at the first start of a paged directory**, through `[keys]` or a `DIR.keys` beside it. A start without them
  makes new keys, fails, and leaves a `key-table-witness` in the directory that the right keys are then refused over. To recover,
  delete the restored directory and the new `DIR.keys`, and restore again.

[Backup and restore](./backup-restore.md) has the whole procedure. A copy whose keys OpenBao holds is made
[another way](./encryption-openbao.md#serve-a-copy-of-the-store-elsewhere).

## How an old copy is caught

The key table carries a **generation**, one higher at every change. Copies of that
number are kept in up to three other places, and a table behind any of them is an old
one. The diagram shows which record catches which mistake.

```mermaid
flowchart TD
  A["The table alone is put back"] --> L["The ledger beside it is ahead"]
  B["The whole keys directory is put back"] --> W["The witness in the data directory is ahead"]
  C["The whole disk is put back"] --> O["The record in OpenBao is ahead"]
  C --> X["With the built-in keystore, nothing shows it"]
  L --> R["Treated as restored"]
  W --> R
  O --> R
```

| record | where | what it holds |
|---|---|---|
| the **ledger** | `keystore.table.ledger`, beside the table | the highest generation, and every key destroyed |
| the **witness** | `key-table-witness` in each data directory the table serves | the generation, authenticated under a key that someone who can write only the data directory does not hold |
| the **OpenBao record** | a KV secret, only with [`custodian = "bao"`](./encryption-openbao.md#what-needs-openbao-to-answer) | the generation, written with check-and-set |

**A restored directory is caught whatever its keys show.** `engram-server restore` leaves a file,
`key-table-restore-owed`, in the directory it writes, encrypted at rest or not. The keys a backup is restored with may be
older than the last ones its server used, and nothing else would show it. The first start over the directory treats the key
table as restored, unless the OpenBao record shows the table is current. The log says which, and the file is then removed.

A missing record counts as evidence too. A table whose ledger, witness or OpenBao
record is **gone**, when the table shows it wrote one, is treated as restored, because
removing it is how someone would hide a rollback. So is a table whose `anchor_mount`
or `transit_prefix` was changed, since nothing is found at the new place. The log
names what was missing, and the record is written afresh. The one exception is a table
an earlier release wrote before ledgers existed: it is taken as it is, once, and its
ledger begun.

A witness that is there but **does not verify** refuses the boot, naming the file: it
was altered, or written beside other keys. Put back the one the data directory was
backed up with. Or, once you know the keys directory is the one the server last
wrote, remove it, and the next start writes it afresh.

### What is not caught

- **A full copy of the keys directory, ledger included, used with a data directory copied by hand.** The copied witness
  agrees with the copied table. [Leave the ledger out](#copy-the-keys-for-a-restored-or-copied-directory).
- **A whole disk rolled back, with the built-in keystore.** Nothing outside the host
  records the generation. Keep sealed data on a disk the machine encrypts, or use
  OpenBao. See [Security posture](security-deployment.md#the-running-server-and-its-host).
- **A copy from before the table first wrote a witness**, put back whole while the
  witness is removed. That table does not know to look for one.
- **A destruction made after a copy of the whole keys directory was taken.** The copy
  is detected as old, but neither the ledger it carries nor the witness lists the
  keys destroyed since, so those keys are live again. See
  [What a deletion does not reach](./encryption-deletion.md#what-a-deletion-does-not-reach).

In these cases two servers, or one server before and after, can use the same key. What protects the values then is that no
counter starts from 0. Each sealer, the part of the server that encrypts values under one key, starts counting at a random
number below 2⁶³ from the operating system. Two sealers with the same key and stream repeat a nonce only if their counts
overlap. For two that encrypt 100,000 values each, the chance is about 2 in 10¹⁴. Over a whole copy the chances add up
to at most the number of values both servers encrypt, divided by 2⁶³: for a billion values, about 1 in 10¹⁰.

**Never resume one memory snapshot of a running machine twice.** The snapshot holds live sealers with their counters, so
both copies count on from the same number and repeat nonces. A disk snapshot does not have this problem, because a
server started from it makes new sealers.

## What the server does with an old table

Before it seals anything, the server:

1. destroys again every key the ledger says was destroyed, so a deleted tenant stays
   deleted;
2. seals nothing more under any key the table holds;
3. moves every tenant to a new key generation. What was sealed before keeps opening;
4. leaves each encrypted column's key **closed** until you rotate it.

If a tenant's own key manager does not answer at that boot, the tenant stays on its
old generation: its reads work once its keys can be had, its writes are refused and
say why, and a later boot moves it. Every other tenant is served meanwhile.

`keystore rotate-root`, `keystore change-unlock` and `keystore change-custodian`
refuse a restored table, or a restored data directory, until a server has booted over it. `audit quarantine` and
`open-export` do the move themselves before they seal their record. Give each command
`--data-dir` so it can check the witness. (`audit quarantine` also finds the directory from a
trail kept beside it as `DATA.audit`.) Without it, a command checks every witness
the table records whose directory is still there. Commands that only read the keys,
such as `audit verify`, read the ledger too, so a tenant deleted since the copy opens
nothing there either.

## Reopen the column keys

A write to an encrypted property whose key is closed is refused with
`Neo.ClientError.Statement.ExecutionFailed`, which a driver does not retry. Reads of
values the table can open work as before. The boot names each closed key, at every
start until you rotate it:

<!-- quoted from the source -->
```text
column key hr of graph 7/1 seals nothing more: the nonce streams of its generation … were
closed when the key table was found restored from an older copy, so writes to `salary` are
refused. ROTATE COLUMN KEY hr ON GRAPH 7/1 gives it a new generation that seals again; every
value sealed before keeps opening
```

Find them all, then rotate each:

```cypher
SHOW ENCRYPTED PROPERTIES
ROTATE COLUMN KEY hr ON GRAPH 7/1
```

The tenant's administrator or a key administrator runs the rotation, and it needs no
second approval. The server does not do it for you. A schedule set with
`column_rotation_days` reaches a closed key only when its newest generation comes due,
and never when the restored table does not hold that generation.

Three columns of `SHOW ENCRYPTED PROPERTIES` report the damage. Each is null when
there is none:

| column | what it means | what to do |
|---|---|---|
| `key_closed` | the key's newest generation cannot seal | run the rotation it names |
| `generations_lost` | the key was rotated after the backup was taken. Values sealed under these generations do not open and read as absent. Values under the others open | restore a newer key backup if you have one. Otherwise [reseal](./encryption-column-keys.md#reseal-a-column-key) the key to retire the lost generation |
| `generations_never_made` | the catalogue names a generation that the key table never held and no restore lost: **the catalogue was altered or damaged** | investigate. A statement that needs the key is refused at its start, naming it |

A lost generation is never made again, so nothing new can be sealed under its number.
It stays in the key, counted among the 64 a key keeps, until the key is resealed or
dropped.

When the table cannot tell which generations a restore lost, it reports every one it
does not hold as lost. That happens when the record that caught the restore was
missing, or was written by an earlier build that did not keep column generations.

### A reseal that was under way

If a [reseal](./encryption-column-keys.md#reseal-a-column-key) was running when the
table was put back, its new generation may be closed or lost, and the reseal cannot
finish. The boot and `key_closed` then name this statement instead:

```cypher
ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL
```

It begins the reseal again under a fresh generation, moves every value the table can
open, and destroys the generations it leaves. It needs no second approval, since the
reseal was approved when it began. Each such restore can leave the key one more
generation while the reseal runs. Past 128 the statement is refused, naming
`DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE`, which ends the reseal by destroying the
key and every value under it.

## Moving or copying a data directory

This section is about the data directory. If you copy its keys too,
[leave out their ledger](#copy-the-keys-for-a-restored-or-copied-directory).

One key table can serve several directories, and a directory can move. The witness
names the directory it was written for, so the server can tell a move from a copy: a
move leaves nothing behind, and a copy leaves the original.

This matters for one kind of leftover. A statement that makes a column key generation
records the directory it made it for. If the statement's own catalogue write is not
seen to land, that directory's next start destroys the unused generation.

| what the start finds | what becomes of the records |
|---|---|
| the directory, moved, with the witness of the table's latest write | they move with it |
| a copy, booted elsewhere while the original is in place | the copy gets none of them |
| a directory found in another's place, or behind the key table | none are handed over |

A generation whose record is let go of stays live, named by nothing. The start says so
in its log. The same happens to one made by a server whose catalogue is kept in memory,
and to one in a table found restored.

> **One case is not told apart.** Take a copy between a statement's making of a column
> key generation and its catalogue write, then remove or replace the original before
> the write is settled. The copy is taken for the original, and its start can destroy
> a generation that the original's catalogue names. Stop the server before you copy a
> directory you will boot in the original's place.

## In the source

| what | where |
|---|---|
| The table, its ledger, its witness and its anchor | `FileKeyTable`, `Witnessed`, `GenerationAnchor` in [`crates/engram-keystore/src/table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/table.rs) |
| Moving every realm to a new generation | `settle_restore` in [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs) |
| Closed, lost and never-made column generations | `Shut`, `closed_column_keys` in [`crates/engram-server/src/admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) |
| Holding the table to its witness and its record | `witness_key_table`, `anchor_key_table` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Test: each kind of restore | [`one_server_holds_a_key_table_and_its_restores_are_caught.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/one_server_holds_a_key_table_and_its_restores_are_caught.rs) |
