# Encryption keys

This page is for whoever runs the server: where the keys live, how they unlock, how
they rotate and how to back them up. If OpenBao holds your keys, read
[Keys in OpenBao](./encryption-openbao.md) as well.

> **Losing the keys loses the data.** The keystore, its key table and the unlock
> material are needed together. Lose any one of them and every encrypted tenant is
> unrecoverable. Engram has no recovery key. Back all three up, apart from the data
> and apart from each other, and [prove the backup](#back-up-the-keys-and-verify-the-backup).

## The keys

| key | what it does | who wraps it | rotates | destroyed by |
|---|---|---|---|---|
| **root key** | wraps every key in the key table | the unlock material | on request, or on `root_rotation_days` | its own rotation, which forgets the old root |
| **tenant key**, one per generation | seals the tenant's values, together with a namespace key | the root key | every 90 days by default | `DESTROY KEYS`, `DROP REALM` |
| **namespace key** | seals one graph's values, together with the tenant key, and hashes its schema names | the root key | never | `DROP NAMESPACE`, or with its tenant |
| **column key**, one per generation | seals the properties you encrypt with it | the root key, never the tenant key | on request, or on `column_rotation_days` | `DROP COLUMN KEY`, or with its graph or tenant |
| **bookmark key** | seals the bookmarks clients hold | the root key | with the tenant keys, unless `bookmark_rotation_days` is set | never |

A tenant is a *realm*, named by number. A graph is a *namespace* of a realm. A
**generation** is one version of a key: new values are sealed under the newest, and
older generations keep opening what they sealed.

The key that seals a value is derived from the tenant key's current generation and
the namespace key together. It is never stored, and neither key alone produces it.
With OpenBao, [Transit keys](./encryption-openbao.md#what-wraps-what) take the root
key's place.

## Where the files are

`keystore` under [`[keys]`](../reference/configuration-keys.md#keys) names the keystore
file. The others sit beside it, named from it with its extension replaced. For
`keystore = "/var/lib/engram-keys/keystore"`:

| file | what it is | back it up? |
|---|---|---|
| `keystore` | the root keys, sealed under the unlock key | **yes** |
| `keystore.table` | every other key, wrapped | **yes** |
| `keystore.table.ledger` | how far the table has got and every key it destroyed. It is how an old table is caught | **no**. Leave it in place when you repair this server, and [never copy it](./encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory) to another |
| `keystore.table.lock` | the lock that keeps a second server out | no |
| `keystore.backup-verified` | when a backup was last proven | no |
| `keystore.root-rotated` | when the root was last rotated on record | no |

**Create the keystore's directory before the first boot**, owned by the server's account. A
boot does not make it, and fails without it. `keystore init` makes it. So does a boot with no
`[keys]`, for the directory it generates.

The keys never go inside the data directory, so a copy of the data directory never
carries them. The files the server writes are readable by its own account only.

## The default: keys generated beside the data

With no `[keys]`, the first boot creates `DIR.keys/` beside the data directory
`DIR`, holding the `keystore`, its `unlock` file and the key table. **The unlock
file shares the data's disk.** That protects a copy of the data directory, a backup
of it and a replica's files. It does not protect a stolen disk, and every boot says
so among the weakened defaults. The production profile refuses it.

To move a default install to unlock material elsewhere, name the generated files
under `[keys]` and run [`keystore change-unlock`](#change-the-unlock-material).

## Choose how the keystore unlocks

Give exactly one `unlock_*` setting:

| setting | the material | use it for |
|---|---|---|
| `unlock_shares` | *k* of *n* Shamir shares. Fewer than *k* reveal nothing | production: no single operator can open the keystore |
| `unlock_file` | a random 256-bit key, as 64 hex digits | a platform that delivers a secret file |
| `unlock_passphrase` | a passphrase you choose, stretched with argon2id (64 MiB, 3 passes) | a single node or an air-gapped install |
| `unlock_env` | the key itself, in an environment variable | CI. A weakened default, refused in production |

The server checks every *file* of unlock material:

- **It must be readable and writable by its owner only.** On Unix, any group or
  other permission bit refuses it. On Windows, its access control list may let in
  only its owner, the server's account, SYSTEM and Administrators. The refusal names
  who else can read it.
- **It must not be on the data's filesystem**, nor on the filesystem of a write-ahead
  log kept apart with `--wal-dir`. The check asks the filesystem, not the path, so a
  link or a mapped drive does not defeat it. `allow_colocated_unlock = true` accepts
  it, as a weakened default that production refuses.

A shares or passphrase setting takes *references*: `file:PATH` or `env:NAME`. A
`bao:` reference is refused here. To keep the keys in OpenBao, use
[`custodian = "bao"`](./encryption-openbao.md) instead. An `env:` reference is as
exposed as `unlock_env`, and production refuses it too.

### Shares

```toml
[keys]
keystore      = "/var/lib/engram-keys/keystore"
unlock_shares = [
    "file:/run/custody/a/share",
    "file:/run/custody/b/share",
    "file:/run/custody/c/share",
]
```

A boot never creates a keystore unlocked by shares: the shares would have nowhere to
go but the server's log. Create it with a command first:

```text
engram-server keystore init --config /etc/engram/engram.toml --split 3/5 --share-dir /root/ceremony
```

1. The command writes `share-1` to `share-5` in the share directory, each readable by
   its owner only. It prints the paths, never a share.
2. It opens the new keystore with the first three, to prove they work.
3. Give each file to a different custodian, and remove it from the share directory.
4. Deliver at least three of them to the paths `unlock_shares` names, then boot.

`K/N` needs 2 ≤ K ≤ N ≤ 255. The command never overwrites a keystore or a share.

### An unlock file

```toml
[keys]
keystore    = "/var/lib/engram-keys/keystore"
unlock_file = "/run/secrets/engram-unlock"
```

If neither file exists, the first boot creates the keystore and writes a fresh key
to the unlock file. If the unlock file exists and there is no keystore, its key is
used, so it must already hold 64 hex digits.

### A passphrase

```toml
[keys]
keystore          = "/var/lib/engram-keys/keystore"
unlock_passphrase = "file:/run/secrets/engram-passphrase"
```

Write the passphrase to the file before the first boot, which creates the keystore
from it. An empty passphrase is refused.

### An environment variable

```toml
[keys]
keystore   = "/tmp/engram-ci/keystore"
unlock_env = "ENGRAM_UNLOCK_KEY"
```

The variable must hold 64 hex digits before the first boot. An environment is
readable from `/proc`, inherited by child processes and captured by crash reporters,
so every boot reports this setting.

## Rotate the keys

**Tenant keys** rotate every 90 days (`rotate_every_days`, `0` for never). The
server checks at its start and every hour. A key administrator can rotate one at
once:

```cypher
ROTATE KEYS FOR REALM 7
```

New writes are sealed under the new generation at once, in every namespace of the
tenant. Older values keep opening, and compaction seals them under the current key
as it rewrites them. A rotation rewrites no data and needs no job.

**The bookmark key** follows `rotate_every_days` unless `bookmark_rotation_days`
gives it a period of its own (`0` never rotates it). A bookmark issued before the
rotation still opens.

**Column keys** rotate on a schedule only when you set `column_rotation_days`. See
[Column keys](./encryption-column-keys.md#rotate-a-column-key).

**The root key** rotates with the server stopped:

```text
engram-server keystore rotate-root --config /etc/engram/engram.toml --data-dir /var/lib/engram/data
```

The keystore gets a new root, every key row is rewrapped under it, and the old root
is forgotten. No value is rewritten, and every key stays the key it was. A root that
leaked then opens nothing in the live key table.

`root_rotation_days` does the same on a schedule while the server runs. It has a
price: the server then **keeps the unlock key in memory** for as long as it runs, so
a memory dump yields the key that opens every backup of the keystore. Without it, the
server lets go of the unlock key once the keystore is open.

Both are recorded in the audit trail. **After a root rotation, back the keystore and
its table up again**, together: the old backup of the keystore does not open the
live table's rows.

## Change the unlock material

Do this when a custodian leaves, when an unlock file may have leaked, or to move the
material off the data's disk. Stop the server first.

```text
engram-server keystore change-unlock --config /etc/engram/engram.toml --data-dir /var/lib/engram/data \
    --to split 3/5 --share-dir /root/ceremony
```

`--to` also takes `file:PATH`, `env:NAME`, `passphrase:file:PATH` or
`passphrase:env:NAME`. The command:

1. refuses new material that is on the data's or the log's filesystem (given
   `--data-dir`, `--wal-dir`), and new material that is really the old: the same
   file under another name, a copy of it, or the same passphrase kept elsewhere;
2. rewraps the keystore under the new material, and proves that it opens;
3. overwrites the old unlock file or share files with zeros and removes them. One it
   cannot write, such as a file on a read-only mount, it names for you to remove;
4. rotates the root, so a copy of the keystore taken before the change, opened with
   the old material, opens no row of the live key table.

Then set the new `unlock_*` setting, boot, and back the keys up again. The change clears the
record of the last proven backup, so the boot reminds you until you prove a new one.

> **A keystore and key table copied together before the change still open with the
> old material**, and they hold the tenant keys as they were. Destroy such copies. If
> the old material may have leaked, also run `ROTATE KEYS FOR REALM r` for each
> tenant, so new values are sealed under keys no old copy holds.

The current material may be on the data's disk: this command is how you move it off.
Both this and `rotate-root` refuse to run while a server holds the key table, and
over a key table [restored from an older copy](./encryption-restore.md) until a
server has booted over it.

## Back up the keys, and verify the backup

Back up the keystore file and `keystore.table` beside it, separately from the data,
and the unlock material apart from both.

**Make a new copy after every new key.** A copy opens what was written under the keys it holds, and nothing that was
written under a later one. Each tenant's key is replaced every 90 days unless you change `rotate_every_days`, so an
older copy cannot open what was written since. `ROTATE KEYS`, `ROTATE COLUMN KEY`, the first write to a new tenant or
graph, a graph's first encrypted property and the first start after a restore make new keys too.

> **Leave `keystore.table.ledger` out when you put a copy of the keys to use**, even if your backup tool took the whole keys
> directory. Over a data directory copied by hand, a server started on a full copy does not know it is a copy, and goes on
> using the original's keys. See
> [Copy the keys for a restored or copied directory](./encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory).

Then prove the backup opens:

```text
engram-server --config /etc/engram/engram.toml --verify-keystore-backup /backup/keystore
verified: 14 live key(s) in 6 realm(s) unwrap from /backup/keystore; 1 destroyed
```

The command compares the copy with the **live** key table. It opens the copy with
the configured unlock material. Every live key must be in the copy and unwrap from it
to the same key. A key that OpenBao wraps is unwrapped through OpenBao. It exits 0
when the backup verified and 1 when it did not. No server starts, no data is read,
and it runs beside a live server. Without `[keys]`, give `--data-dir` to name the
generated keystore.

| a copy taken… | verifies? |
|---|---|
| before a tenant's first key, or before a tenant key's rotation | no. The command names the key it lacks |
| before a root rotation, keystore and table together | yes. It recovers every live key. It also still carries the old root, so destroy it if that root leaked |
| as the live keystore or live table itself | refused. A file is not its own backup |

With `[keys]` configured, every boot reports it when no backup has been proven within
30 days, or when keys were made since the last proven copy (`verify_backup_within_days`, `0` for never). A server without
`[keys]` does not remind you.

**The server says when your copy is out of date.** As a key is made, the log says that no older copy opens what is written
under it. The metric `engram_keys_newer_than_verified_copy` counts the keys no verified copy holds: alert on it above 0. It
sees only copies you have verified.

### Verify an encrypted copy without unpacking it on the server

Give `-` in place of the path, and send a tar archive on standard input:

```bash
gpg -d copy.tar.gpg | kubectl exec -i POD -c engram -- /engram-server --paged-dir DIR --verify-keystore-backup -
```

- Name the data directory as the server does, with `--paged-dir` or `--data-dir`, or give its `--config`.
- The archive is a plain tar with `keystore` and `keystore.table`, in any folder, at most 256 MiB each. Make one with
  `tar -c -C DATA.keys keystore keystore.table | gpg -c -o copy.tar.gpg`. Keep a copy of `unlock` too, somewhere else: without
  it this copy opens nothing.
- It is held in memory only, never written to a disk, and wiped after use.
- An `unlock` file in it is passed over. The check uses the server's own, so it proves the keys and not your copy of the unlock
  file.

**A backup of the keys keeps deleted tenants readable.** It holds every key as it was
when the backup was taken, including keys destroyed since. Expire key backups on the
schedule your deletions must meet. See
[What a deletion does not reach](./encryption-deletion.md#what-a-deletion-does-not-reach).

## One server per key table

A server holds its key table locked (`keystore.table.lock`) for as long as it runs.
A second server with the same keystore is refused, naming the table. So is a
program's embedded database, and any command that writes under the keys, such as
`audit quarantine`. The key table records how far each key's nonce space has been
handed out, and two writers with separate records would hand out the same space twice.
Only their random starting counters would then keep one key and one nonce from sealing
two values, which breaks the encryption of both.

The lock guards one table file. It does not stop a second server on a *copy* of the table: see
[Copy the keys](./encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory).

The lock is the operating system's, so a server that is killed gives it back. An
embedded database gives it back when it closes. Commands that only read the keys,
`audit verify` and `--verify-keystore-backup`, take no lock.

On Windows, a held lock file cannot be read. A tool that copies the keys directory
while the server runs reports `keystore.table.lock` as unreadable, and robocopy keeps
retrying it. The file holds nothing. Leave it out of the copy.

## In the source

| what | where |
|---|---|
| The keystore file, its unlock sources and its file checks | `Keystore`, `UnlockSource`, `KdfParams`, `check_not_colocated` in [`crates/engram-keystore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/lib.rs) |
| The key table, its ledger and its lock | `FileKeyTable` in [`crates/engram-keystore/src/table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/table.rs) |
| The `keystore` commands | `rotate_root`, `change_unlock` in [`crates/engram-server/src/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/keystore.rs) |
| Rotation on a schedule, and proving a backup | `spawn_rotation_on`, `spawn_root_rotation_on`, `verify_backup` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Opening the keys at a boot | `open_ring`, `open_keystore` in [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs) |
| Tests | [`crates/engram-keystore/tests/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/tests/keystore.rs), [`a_keystore_backup_is_verified_without_starting_a_server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_keystore_backup_is_verified_without_starting_a_server.rs) |
