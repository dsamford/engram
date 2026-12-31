# Commands

`engram-server` has commands that do one job and exit. None of them starts a server.
Use them to back up and restore, move data in and out, prepare keys, and check the audit
trail.

| command | what it does | while a server runs? |
|---|---|---|
| [`backup`](#backup) | copy a `--data-dir` log to one file | yes |
| [`verify-backup`](#verify-backup) | check a backup file | yes |
| [`restore`](#restore) | restore a backup into an empty directory | into a directory no server uses |
| [`export`](#export) | write a label's nodes as Parquet or Arrow | yes for a plaintext directory. No with `--config` |
| [`import`](#import) | load a Parquet or Arrow file | no |
| [`open-export`](#open-export) | open a sealed export file | no, if the configuration keeps an audit trail |
| [`keystore init`](#keystore-init) | create a keystore | before the first boot |
| [`keystore rotate-root`](#keystore-rotate-root) | give the keystore a new root | no |
| [`keystore change-unlock`](#keystore-change-unlock) | move the keystore to new unlock material | no |
| [`keystore change-custodian`](#keystore-change-custodian) | move the key table between the keystore and OpenBao | no |
| [`audit verify`, `audit quarantine`](./configuration-audit-chain.md#audit-verify) | check the audit chain, or set a broken one aside | verify yes, quarantine no |
| [`embed-model`](#embed-model) | list the models of the built-in embedder, or check a folder | yes |
| [`--hash-password`](./configuration-auth.md#authlocal--local-accounts) | make a local account's verifier | yes |
| [`--verify-keystore-backup`](#verify-a-keystore-backup) | prove a keystore backup | yes |

## Exit statuses

| status | meaning |
|---|---|
| 0 | done |
| 1 | not done, with the reason on standard error |
| 2 | a usage error, refused before anything is read or written: an argument the command does not take, a flag given twice, a number that does not parse |
| 3 | `audit verify` only: the chain stands against beacons compared without the audit key |

A missing required option exits 1 for `backup`, `verify-backup`, `restore`, `export` and
`import`, and 2 for the `keystore`, `audit` and `open-export` commands. A configuration that
does not load exits the same way: 1 for the first group, 2 for the second.

## Which keys a command uses

A directory encrypted at rest can be opened only with its keys. The commands find them in
the `[keys]` of the `--config` you give or, with none there, in the keystore a server
generated beside the directory (`DIR.keys/`).

## Dataset and backup commands

### `embed-model`

```sh
engram-server embed-model show
engram-server embed-model check /models/granite-small
```

`show` lists the models the [built-in embedder](../using/operations-built-in-embedder.md) knows, with the address, length
and SHA-256 of each file. `check DIR` says whether a folder holds one of them, and `check-own DIR` whether a model of your
own can be used. Neither uses the network. A folder that cannot be used exits 2.

### `backup`

```sh
engram-server backup --data-dir /var/lib/engram/data --out /backup/engram.wal
```

Copies `DIR`'s write-ahead log to `FILE`, and writes `FILE.manifest.json` beside it with the
record count and the chain head. It reads the live log and never opens it for writing, so it
is safe beside a running server. **The keys are not in it.** Back up the keystore and its key
table separately, or an encrypted backup cannot be opened. It takes a `--data-dir` only. Back a paged store up with
[`BACKUP STORE`](../using/backup-restore.md#runbook-a-paged-server) or
[on a schedule](./cli-storage.md#scheduled-backups).

| option | meaning |
|---|---|
| `--data-dir DIR` | required: the directory to back up |
| `--out FILE` | required: where to write the backup |
| `--config FILE` | the keys of a directory encrypted at rest. Its manifest then carries a MAC under them. Without the keys the backup is refused and nothing is written |

### `verify-backup`

```sh
engram-server verify-backup /backup/engram.wal --config /etc/engram/engram.toml
```

Checks the backup's chain and its manifest, and exits 1 if either disagrees. A truncated
backup is caught by the head. With the keys (`--config`, or `--data-dir DATA` for those
generated beside `DATA`) it checks a sealed backup's MAC too, and without them it says the
backup was not authenticated. A sealed backup whose manifest carries no MAC is refused.

It takes a paged backup's directory too. `--figures` with one or more of those prints a line for each from its manifest
and verifies nothing. `--accept-unproved` makes an unencrypted backup exit 0 instead of 4 when keys are given. See
[the exit statuses](../using/backup-restore.md#keys-and-an-unencrypted-backup).

```text
[engram-server] /backup/engram.wal is whole: 1 record(s), commit ts 0..0, head 280de3097b38…; its manifest is authenticated: its MAC verifies under the store's keys
```

### `restore`

```sh
# A backup file, into an empty directory.
engram-server restore --from /backup/engram.wal --data-dir /var/lib/engram/restored \
    --config /etc/engram/engram.toml

# A paged backup, a directory that BACKUP STORE wrote.
engram-server restore --from /backup/engram/engram-20261130T044000Z \
    --paged-dir /data/restored --config /etc/engram/engram.toml
```

Restores into an empty directory, then verifies the result by opening it as the server
would. A refused restore leaves the directory as it was.

| option | meaning |
|---|---|
| `--from FILE` | required: the backup |
| `--data-dir DIR` or `--paged-dir NEWDIR` | one required: where to restore. A paged backup goes to `--paged-dir` |
| `--wal-dir DIR` | with `--paged-dir`: put the log there, for a server started with the same `--wal-dir`. A `DIR` that holds a log is refused |
| `--accept-unproved` | take an unencrypted backup though keys are given. Without this it is refused |
| `--as-of TS` | restore only what was committed at or before the commit timestamp `TS`, never half a transaction |
| `--config FILE` | the keys of an encrypted backup. With no `[keys]` there, a `--data-dir` restore uses the keystore beside the **new** directory (`DIR.keys/`), so copy the original's there first, without `keystore.table.ledger`. The first start [moves every tenant to a new key generation](../using/encryption-restore.md#how-an-old-copy-is-caught). A paged backup's keys come only from `[keys]`. The restored directory is marked encrypted |

Start the restored directory with the same keys: the `--config` that names them, or `DIR.keys/`.
The command's last line does not mention `--config`.

See [Backup and restore](../using/backup-restore.md#backup-and-restore).

### `export`

```sh
engram-server export --data-dir /var/lib/engram/data --label Person \
    --props name,born --out /tmp/people.parquet
```

Writes the nodes of one label, one row for each node and a column for each property. An
embedding becomes a `FixedSizeList<Float32>`.

| option | meaning |
|---|---|
| `--data-dir DIR`, `--label L`, `--out FILE` | required |
| `--props a,b` | the properties to write. Every one by default |
| `--as-of TS` | the graph as it stood at the commit timestamp `TS` |
| `--format F` | `parquet` (Snappy-compressed, the default) or `arrow` (the Arrow IPC file format) |
| `--config FILE` | the keys of a directory encrypted at rest |

> **Warning.** With `--config`, a directory encrypted at rest is exported **in the clear**, to
> a new file only its owner may read. The act is on the file's audit trail before a byte is
> written. It holds the key table while it runs, so stop the server serving those keys first.

Without `--config` an encrypted directory is refused. So is one whose at-rest marker was
deleted, with or without `--config`: the key table still records it.

### `import`

```sh
engram-server import --data-dir /var/lib/engram/data --label Person --in people.parquet \
    --config /etc/engram/engram.toml
```

Loads a Parquet or Arrow file as nodes of one label, durably, one committed transaction for
each batch. Refused while a server holds the directory.

| option | meaning |
|---|---|
| `--data-dir DIR`, `--label L`, `--in FILE` | required |
| `--config FILE` | seal what is loaded under the keys the file names. A directory holding no data is encrypted first, as a server's first boot would |
| `--plaintext` | accept that a directory holding no data is written in the clear and stays unencrypted. Without it, or `--config`, such a directory is refused, because a server would encrypt it |

See [Datasets](../using/datasets.md).

### `open-export`

```sh
engram-server open-export /exports/people.engx --config /etc/engram/engram.toml --out people.jsonl
```

Opens a sealed export that the server wrote with
[`engram.export.file`](../using/security-access.md#exports), and prints one JSON object a line: its
header, every node or relationship, and an end that counts them. A file that was changed, cut
short or put together from another is refused.

| option | meaning |
|---|---|
| `--config FILE` | the keys it was sealed under. Without `[keys]`, give `--data-dir DATA` for the keystore generated beside `DATA` |
| `--out OUT` | write to `OUT` instead of standard output. A Parquet export needs it, and comes out as the Parquet file |

- `OUT` must be new, and outside `DATA` and every data directory the key table records as
  encrypted. It is readable by its owner only on Unix. On Windows it takes its directory's
  access control list, and is refused if that lets anyone else read it.
- When the configuration keeps an audit trail, the opening is recorded before a line is
  printed or written, and refused if the trail does not take it. The command then holds the key
  table, so stop the server serving those keys first. With no audit trail nothing is recorded,
  and it runs beside a server.
- With `--data-dir DATA` the key table is held to the witness `DATA` keeps, as at a boot. If a
  keys directory was put back whole from an older copy, every tenant is moved to a new key
  generation before the opening is recorded.

## Keystore commands

Run these as the account the server runs as, with the server stopped. Each exits 0 when done,
1 when not and 2 for a usage error, and none prints unlock material.

Unlock material on the data's filesystem (`--data-dir DATA`) or a separate log's
(`--wal-dir LOG`) is refused, as a boot refuses it, unless the configuration's
[`allow_colocated_unlock`](./configuration-keys.md#keys) accepts it.

An unlock source is written `file:PATH`, `env:NAME`, `passphrase:file:PATH` or
`passphrase:env:NAME`.

### `keystore init`

Creates a keystore before any server boots. It is the only way to make one unlocked by shares.

```sh
engram-server keystore init --config /etc/engram/engram.toml \
    --split 3/5 --share-dir /root/ceremony
```

This deals the unlock key into five shares, any three of which open the keystore, and writes
them to `share-1` to `share-5`, each readable by its owner only. It prints only the paths, then
opens the keystore with the first three to prove they work. Afterwards:

1. Give each file to a different custodian, and remove it from the share directory.
2. Before the server boots, deliver at least three to the paths `unlock_shares` names.

| option | meaning |
|---|---|
| `--config FILE` or `--keystore FILE` | one required: the keystore `[keys]` names, or a file |
| `--split K/N --share-dir DIR` | deal the unlock key into N shares (2 ≤ K ≤ N ≤ 255) |
| `--unlock SOURCE` | with `--keystore`: another unlock source. With `--config` the configuration's own is used |
| `--data-dir DATA`, `--wal-dir LOG` | refuse an unlock file on their filesystems. The share directory is not compared: a boot compares the shares where you deliver them |

It never overwrites a keystore or a share. A share directory it creates is its owner's alone,
and an existing one is left as it is. "Owner only" means mode 0600 on Unix, and on Windows an
access control list for your account, SYSTEM and Administrators.

### `keystore rotate-root`

```sh
engram-server keystore rotate-root --config /etc/engram/engram.toml --data-dir /var/lib/engram/data
```

Gives the keystore a new root, rewraps every key row under it and forgets the old one, so a
root that leaked opens nothing in the live key table. No data is rewritten. The act is recorded
in the audit trail of `--data-dir`, or of `[audit] dir`. With neither, the command is refused
unless the configuration turns the trail off.

Refused while a server holds the key table, and over a key table restored from an older copy
until a server has booted over it and moved its tenants to new keys. Back the keystore and its
table up again afterwards.

### `keystore change-unlock`

```sh
engram-server keystore change-unlock --config /etc/engram/engram.toml \
    --data-dir /var/lib/engram/data --to split 3/5 --share-dir /root/ceremony
```

Rewraps the keystore's roots under new unlock material, retires the old, and then rotates the
root. This is how a departed custodian's share is retired. `--to SOURCE` takes another source.

- The old unlock file or share files are overwritten with zeros and removed. One that cannot be
  written where it is kept, such as on a read-only mount, is named for its owner to remove. The
  record of a verified backup is removed too, because that backup opens only with the old
  material.
- A copy of the keystore from before the change opens no row of the live key table.
- New material read from where the old is, or holding the same key or passphrase, is refused
  before anything is written, because it would retire nothing.
- New material, or a `--share-dir`, on the data's or the log's filesystem is refused before the
  keystore is opened. The current material there is not, because this is how it is moved off.
- A keystore made with an empty passphrase, which a boot refuses, opens here alone.

> **Warning.** A keystore and key table copied **together** before the change still open with the
> old material, and hold the tenant keys as they were. Destroy such copies. If the old material
> may have leaked, rotate the tenant keys too.

Point the unlock setting under `[keys]` at the new material before the next boot, and back up
the keystore and its table again. It is refused in the same cases as `rotate-root`.

### `keystore change-custodian`

```sh
engram-server keystore change-custodian --config /etc/engram/engram.toml \
    --target-config /etc/engram/engram-bao.toml --to bao --data-dir /var/lib/engram/data
```

Moves the key table between the built-in keystore and OpenBao Transit. `--config` is the
configuration the server boots with now, and `--target-config` the one it boots with afterwards.

| option | meaning |
|---|---|
| `--config`, `--target-config` | required. Both must name the same key table, the same `[[keys.tenant]]` and the same audit trail, and the target must name the custodian `--to` does |
| `--to bao` or `--to keystore` | required: where the rows go |
| `--data-dir DATA` | required: the data directory the key table serves |
| `--split K/N --share-dir DIR` | with `--to keystore`: deal the new keystore's unlock key into shares |
| `--wal-dir LOG` | refuse unlock material on the log's filesystem |

Every row is rewrapped, opened again through the new custodian, and written in one write of the
table. The table is proven against a copy of itself from before, the change is recorded in the
audit trail, and only then is the old custodian retired:

- `--to bao` overwrites the keystore, its unlock file and its stamps with zeros and removes
  them. A file only marked read-only is made writable first. One it cannot overwrite is named
  and left for its owner to remove.
- `--to keystore` makes a new keystore, never over one already there. It deletes nothing in
  OpenBao, and names the Transit keys and the record it leaves.

**A stop at any point is safe.** The table is left where one of the two configurations serves
it, and running the command again finishes the move. A keystore that a killed `--to keystore`
left before its write is refused by name until you remove it and its unlock material.

It is refused, with nothing written, in these cases, and the refusal names the configuration to
boot first:

- OpenBao does not answer, or a server holds the key table;
- the key table was restored from an older copy, or a shred or a drop is unfinished;
- OpenBao holds a Transit key or a record at the target's place that the table does not record.

There is one exception on the way to OpenBao. If the table's own record there is ahead of it, or
was removed, the command settles the record, closes every key's fence, moves nothing, and asks
for one start under `--config` before you run it again.

See [Moving the keys between the keystore and
OpenBao](../using/encryption-openbao.md#moving-the-keys-between-the-keystore-and-openbao).

## Verify a keystore backup

```sh
engram-server --config /etc/engram/engram.toml --verify-keystore-backup /backup/keystore
```

Proves that a backed-up keystore and the key table beside it recover every key the **live** key
table holds. Each live key must be in the backup, and unwrap from it, under the live unlock
material, to the live key itself. A key OpenBao wraps is unwrapped through OpenBao. It exits 0
when verified and 1 when not.

- With no `[keys]`, give `--data-dir DATA` for the keystore generated beside `DATA`.
- The live keystore and the live key table are refused as their own backup.
- With `-` in place of the path, it reads a plain tar archive of the two files from
  [standard input](../using/encryption-keys.md#verify-an-encrypted-copy-without-unpacking-it-on-the-server).
- The key tables are read and not locked, so it runs beside a server.
- Only a complete proof is recorded beside the live keystore. That record is what
  [`verify_backup_within_days`](./configuration-keys.md#keys) looks for.

## In the source

| What | Where |
|---|---|
| `backup`, `verify-backup`, `restore`, `export`, `import` | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs), over [`backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs), [`paged_backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/paged_backup.rs) and [`dataset.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/dataset.rs) |
| The keystore ceremonies | [`crates/engram-server/src/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/keystore.rs): `command` |
| `open-export` | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs): `command_open` |
| Verifying a keystore backup | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs): `verify_backup` |
| Tests | [`a_key_table_changes_custodian_by_ceremony.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_key_table_changes_custodian_by_ceremony.rs), [`root_rotation_and_unlock_changes_are_reachable.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/root_rotation_and_unlock_changes_are_reachable.rs), [`the_command_like_flags_do_their_work_and_exit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_command_like_flags_do_their_work_and_exit.rs) in `crates/engram-server/tests` |
