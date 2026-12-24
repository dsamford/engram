# Limits: encryption and keys

This page holds the detail behind the encryption rows of [Known limits](./known-limits.md#encryption-and-keys). Read
it before you destroy keys, restore a key table, move a data directory, or run on Windows.
[Encryption](./using/encryption.md) explains the features.

A few terms. The **key table** holds the wrapped tenant, namespace and column keys. Its **ledger** is the file beside
it that records its changes. The **witness** is the file in the data directory that records which generation of the
key table that directory last saw.

## What encryption at rest does not hide

- **The graph's shape.** Which ids exist and which connect to which.
- **Anything from root on the running server.** The process holds the keys and the plaintext it serves. A confidential
  virtual machine (AMD SEV-SNP or Intel TDX), with OpenBao releasing keys only against its attestation, hides them from
  the machine's host, and not from root inside it. Engram neither makes nor checks the attestation. A host that can
  change the binary, the configuration file or any file it names gets past it. So does a copy of the disk booted
  elsewhere, if the verifier admits any machine that booted the image. See
  [the conditions](using/security-deployment.md#the-running-server-and-its-host).
- **Plaintext already in a `--data-dir` log.** That log is the directory's whole history and is never checkpointed.
  Records written before encryption was turned on stay in the clear, except superseded versions a purge drops.
  `profile = "production"` refuses such a directory, and other profiles report the count at every boot. Serve it paged
  (`--paged-dir`, or `Options::paged`), whose checkpoints drop them, or rebuild into a fresh directory.
- **A stolen disk, by default.** With no `[keys]`, the keystore and its unlock file sit beside the data directory.

**A directory stripped of its marker.** A directory that was encrypted, moved, and had its marker deleted is refused
by what its segment files and log show. Someone without the keys who rewrote every segment under an unkeyed hash, and
the log without its beacons and with each sealed value marked as clear, would leave no sign. The directory could then
be opted in to encryption with what they put in it.

See [Turning it on for an existing directory](using/encryption-migration.md#turning-it-on-for-an-existing-directory).

## Encrypted columns

- **A property is encrypted on every node and relationship, or on none.**
- **Only equality works.** Ranges, prefixes, `ORDER BY`, `MIN` and `MAX` are refused to every session, over the column
  or a value computed from it. So are an algorithm weighted by it, and a vector or full-text search whose query is
  computed from it. A few harmless statements are refused with them, because the check cannot tell them apart.
- **Equality through `SEARCH` compares stored forms.** An integer does not match the same number written as a float. It
  answers a value the statement names, not a join of two encrypted columns.
- **A comparison that does not filter is not followed.** After `RETURN m.copy = n.score AS same`, or a `CASE` in a
  `WITH` that compares them, `m.copy` may still be ordered.
- **A computed value goes back only into the same property.** A copy by `SET`, a `CREATE` or `MERGE` map, or
  `db.create.setNodeVectorProperty` is refused to every session, with or without `DECRYPT`.
- **The rule follows values, not choices.** A session holding `DECRYPT` can still record a filter's answer: after
  `WHERE n.score % 2 = 1`, `SET n.odd = true` is allowed.
- **`ALTER PROPERTY … DECRYPT FORCE` rewrites values one by one.** A statement running meanwhile may read a value not
  yet rewritten as absent.
- **Column keys share the tenant keys' custodian.** Whoever holds the keystore or the OpenBao access holds both.

See [What is refused](using/encryption-column-queries.md#the-short-version).

## What a shred does not reach

| after you | what still opens the old data |
|---|---|
| `DESTROY KEYS` or `DROP REALM`, with the built-in keystore | a backup of the keystore and key table from before it |
| `DROP NAMESPACE`, with the built-in keystore | such a backup, for that namespace |
| `DESTROY KEYS` or `DROP REALM`, with OpenBao | nothing the server's own Transit keys wrapped, since the shred deletes them |
| `DROP NAMESPACE`, with OpenBao | nothing the namespace's Transit key wrapped, since the drop deletes it. A column key moved under that key at a start keeps its older wrapping in key-table backups from before that start, until they expire |
| any of these, where the tenant holds its own key (`[[keys.tenant]]`) | a key-table backup from before it, until the tenant deletes its key |
| `keystore change-unlock` | an older keystore and key table copied together, with the old unlock material |

The tenant's own key wraps every key of its realm, with one exception: a key that a failed change of the realm's keys
left under the server's own keys. The shred reaches that one as it reaches the server's keys.

Destroy old copies of the keys as part of a shred. After changing the unlock because it may have leaked, rotate the
tenant keys too. See [Deleting a tenant](using/encryption-deletion.md#deleting-a-tenant).

**A purge shortens history.** A shred, a dropped namespace, a column shred, a reseal, an `ENCRYPT` of a written property
and the keying of unique-constraint markers each cause a purge. It rewrites a `--data-dir` log to what the store still
holds, for every tenant. Afterwards a point-in-time read, `restore --as-of`, `export --as-of` or change-feed position
from before it is refused. Backups taken earlier keep their history.

## Dropping a realm, or changing its keys

- **A dropped realm's namespaces are listed until the next start**, as `shredded`, and every session is refused them.
  The realm stops counting towards tenant shares at once. A namespace declared in the configuration file stays
  declared until you remove it there.
- **A key change that fails twice leaves the realm refused.** If `BIND` or `UNBIND REALM … KEYS` fails after writing
  the current generation, and moving it back fails too, the realm's keys are on one key and its binding on the other.
  The error says so. Run the change again to finish it, or run the opposite change to go back.
  - A change that was an approved request stays pending, to be approved again. The change back withdraws it.
  - A restart before then binds the realm to the key the change was moving it to, and serves it. After a failed
    `UNBIND` that is the server's own key, which the tenant's revocation does not reach.

See [Administration](using/administration-dual-control.md#changing-who-holds-a-realms-keys).

## Restored, moved and copied directories

**A key table put back from an older copy** is caught in one of these ways:

| what was put back | what catches it |
|---|---|
| the key table alone | the ledger beside it |
| the table and its ledger | the witness in the data directory |
| both, with the witness removed | the table's own record that a witness was written |
| both, used with a directory `engram-server restore` wrote | the mark `restore` leaves in the directory |
| both, used with a data directory copied by hand | nothing, with the built-in keystore. [Leave the ledger out](using/encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory) |
| both, with a table copied before its first witness | nothing. The copy is taken as current, with its nonce records rewound |
| the whole disk | only `custodian = "bao"`, which records the generation in OpenBao |

Where nothing catches a copy, its sealers still start counting at random numbers, so a repeated nonce is
[very unlikely](using/encryption-restore.md#what-is-not-caught).

**A memory snapshot of a running server must be resumed only once.** Resumed twice, both copies count on from the same
number and seal different values under one key and nonce. A disk snapshot does not have this limit.

**Whoever can write into a data directory can force new keys.** They can create the mark that `restore` leaves. The next
start then moves every tenant to a new key generation and closes each encrypted column's key until it is rotated. That
costs time, and neither opens nor loses anything.

A server or command given no data directory checks every witness the table names whose directory is present. With the
built-in keystore, keep sealed data on a disk the machine encrypts.

A copy that is caught is moved to fresh keys. It still holds, live, every key destroyed after it was taken. See
[Restoring the key table](using/encryption-restore.md#restoring-the-key-table).

**A column key can be left live and unnamed.** If a statement's catalogue write fails, it may still have landed, so the
statement leaves its new key generation. The key table records it, and the directory's next start destroys it if the
catalogue does not name it. That record is dropped, and the generation stays live until its realm is shredded, when:

- the key table is found restored;
- the start finds the directory where another was, or behind the key table, because another directory's server or a
  command wrote the table, an older copy of the directory was put back, or a crash fell between the table's write and
  the witness's;
- a copy is booted at another path. While the original is in place, or if the copy booted there first, the copy takes
  none of the records.

A server whose catalogue is in memory records none.

**A copy booted in its original's place can destroy a key the original needs.** A move and a copy look the same: only
the original's place tells them apart. The risk needs a copy taken between a column statement's key and its catalogue
commit, with the original stopped before that settled and nothing written to the key table since. Booted after the
original was moved or removed, or put back in the original's place while the original is kept elsewhere, the copy's
start destroys a generation the original names.

- Start a moved directory before any copy of it.
- Put a copy back in its original's place only if the original will never be started again.

## Files and permissions

**A directory you name keeps the access it has.** The server makes key directories owner-only when it creates them, and
closes a keystore, key table, ledger or lock that others can read. Of existing directories, it closes only the keys
directory generated beside a data directory. The others are yours to close: the keystore's directory, the share
directory, and the configuration file's, where the bootstrap token goes. Others who can write to one can remove or
replace files in it. Use `chmod 700`, or on Windows `icacls` with `/inheritance:r` and a grant for the server's account.
Unlock material others can read is refused until you close that file too.

On a platform that is neither Unix nor Windows, nothing is checked. The boot reports this, and the production profile
refuses it.

### Windows

- **Renames.** Windows has no directory sync. The keystore, key table and ledger are renamed written through, so each
  is on disk before the change is acknowledged. Other renames (audit beacons, the subject table, its note of
  unfinished erasures, sidecars, segments and log rotation) rely on the filesystem's journal, and a power loss moments
  later can undo one.
- **Files held open.** A process that holds a key file open without allowing deletion blocks its replacement.
  - If it holds the key table, the change is refused. Run it again once the file is closed.
  - If it holds the ledger or a witness, the table already holds the change. The error says **not** to run it again.
    The file is written at the table's next change.
- **Permissions** are judged from the owner and the access control list.
  - Unlock material is refused if the list gives anyone but its owner, the server's account, SYSTEM and Administrators
    more than reading attributes and the list itself.
  - An entry that denies access is not weighed against one that grants it, so a file closed by a denial is refused as
    if open. A keystore, key table, ledger or lock closed that way is given the owner-only list.
  - Those files, and the generated keys directory, are refused when any other account owns them.
- **Volumes** are told apart by serial number. A cloned disk with the same serial counts as the same volume, so unlock
  material on it is refused as beside the data.

## In the source

| what | where |
|---|---|
| The keystore, its files and permissions | [`crates/engram-keystore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/lib.rs), [`crates/engram-keystore/src/windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/windows.rs) |
| Column rules in statements | [`crates/engram-server/src/admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) |
| Encryption of a data directory | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Restores of the key table are caught | [`crates/engram-server/tests/one_server_holds_a_key_table_and_its_restores_are_caught.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/one_server_holds_a_key_table_and_its_restores_are_caught.rs) |
| Shreds over the wire | [`crates/engram-server/tests/a_shred_is_a_shred_under_either_custodian_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_shred_is_a_shred_under_either_custodian_over_the_wire.rs) |
