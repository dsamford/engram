# Key and encryption settings

These sections decide who holds the root keys that wrap every other key, how the
keystore is unlocked, when keys rotate, and whether data is encrypted at rest.
This page covers `[keys]`, `[[keys.tenant]]`, `[encryption]` and `[bao]`.
[Encryption](../using/encryption.md) explains the design and the procedures.

There are two custodians:

```mermaid
flowchart TD
  Q{"Who holds the root keys?"}
  Q -->|"custodian = keystore"| K["The keystore: one file, sealed under an unlock key"]
  Q -->|"custodian = bao"| B["OpenBao Transit: root keys never land on the node"]
  K --> U["unlock_file, unlock_env, unlock_passphrase or unlock_shares"]
  K --> T["Key table beside it: every tenant key, wrapped"]
  B --> T
```

A keystore unlocked by any three of five shares, so no single operator can open
it:

```toml
[keys]
keystore      = "/var/lib/engram-keys/keystore"
unlock_shares = [
  "file:/run/secrets/engram-share-1",
  "file:/run/secrets/engram-share-2",
  "file:/run/secrets/engram-share-3",
]
```

Root keys in OpenBao:

```toml
[bao]
address = "https://bao.example.com:8200"
ca      = "/etc/engram/bao-ca.pem"

[bao.auth]
method = "kubernetes"
role   = "engram-server"

[keys]
keystore  = "/var/lib/engram-keys/keys"
custodian = "bao"
```

## `[keys]`

| key | type | default | effect |
|---|---|---|---|
| `keystore` | path | required | the keystore file. Created on first boot if absent, except one unlocked by shares. Its directory must exist: a boot does not make it, and [`keystore init`](./cli-commands.md#keystore-init) does. With `custodian = "bao"` there is no such file, and this names only where the key table goes: `<keystore>.table` |
| `custodian` | string | `"keystore"` | `"keystore"` or `"bao"` (OpenBao Transit). `"bao"` needs [`[bao]`](#bao) and takes no `unlock_*` key. Changing it does not move an existing key table: use [`keystore change-custodian`](./cli-commands.md#keystore-change-custodian) |
| `unlock_file` | path | none | a file holding the unlock key. Created, readable by its owner only, on first boot |
| `unlock_env` | variable name | none | an environment variable holding the unlock key. A **weakened default**, refused under [`"production"`](./configuration-profiles.md#profile) |
| `unlock_passphrase` | reference | none | a passphrase, stretched with argon2id |
| `unlock_shares` | list of references | none | *k*-of-*n* Shamir shares. Name at least *k* |
| `allow_colocated_unlock` | bool | `false` | accept unlock material on the data's filesystem, or on the filesystem of a paged store's separate write-ahead log. A **weakened default**, refused under `"production"` |
| `rotate_every_days` | days | `90` | rotate each tenant key after this long. New writes seal under a new generation, and compaction re-seals the rest. `0` never rotates |
| `bookmark_rotation_days` | days | `rotate_every_days` | rotate the key bookmarks are sealed under. A bookmark issued before the rotation still opens. `0` never rotates it on a schedule |
| `column_rotation_days` | days | `0` | rotate each [column key](../using/encryption-column-keys.md) whose newest generation is older than this, as `ROTATE COLUMN KEY` does. See [Column keys](#rotating-column-keys-on-a-schedule). `0` never does |
| `root_rotation_days` | days | `0` | rotate the keystore's root. See [The root](#rotating-the-root-on-a-schedule). `0` never does. Refused with `custodian = "bao"`, whose root OpenBao holds |
| `verify_backup_within_days` | days | `30` | report at every boot when no backup of the keystore has been [verified](./cli-commands.md#verify-a-keystore-backup) in this long. `0` never reports |
| `max_resident_keys` | count | `1024` | keys held unwrapped at once, at least `64`. See [Sizing the key cache](#sizing-the-key-cache) |
| `transit_mount` | string | `"transit"` | with `"bao"`: the Transit mount |
| `transit_prefix` | string | `"engram-realm-"` | with `"bao"`: a tenant's Transit key is this and its realm number (`engram-realm-7`), and a namespace's adds `-ns-` and its number (`engram-realm-7-ns-1`) |
| `anchor_mount` | string | `"secret"` | with `"bao"`: the KV version 2 mount that records the key table's generation. See [The table's record in OpenBao](#the-key-tables-record-in-openbao) |

With `custodian = "keystore"`, exactly one `unlock_*` key is required.

### Rules for unlock material

- **It must not be on the data's filesystem.** A stolen disk that carries both
  the ciphertext and its key is the threat encryption exists for. The comparison
  is by filesystem and not by path, so a symlink does not defeat it, nor on
  Windows a UNC path or a mapped drive. The filesystem of a separate write-ahead
  log (`--wal-dir`) counts too. `allow_colocated_unlock` accepts both.
- **Only its owner may read or change it.** This holds for the unlock file, a
  passphrase file and each share. On Unix any group or other mode bit refuses
  the boot. On Windows the access control list may give nobody but the owner, the
  server's account, SYSTEM and Administrators more than reading its attributes
  and its list. The refusal names who can read it. A symbolic link is judged by
  the file it reaches.
- **The server never prints it**, because stderr is a log others read.

### A keystore unlocked by shares

A boot never creates one, because its shares would have nowhere to go but the
server's log. A boot with `unlock_shares` and no keystore is refused, and names
the command that makes one:

```sh
engram-server keystore init --config /etc/engram/engram.toml --split 3/5 --share-dir /root/ceremony
```

See [`keystore init`](./cli-commands.md#keystore-init). Before the server boots,
deliver at least *k* shares to the paths `unlock_shares` names.

### Files beside the keystore

| file | what it is | back it up? |
|---|---|---|
| `keystore` | the root keys, sealed under the unlock key | **yes**, separately from the data |
| `keystore.table` | every tenant key, wrapped by the custodian | **yes**, with the keystore |
| `keystore.table.ledger` | how the server catches a table restored from an older copy | no. When you restore, leave the live one as it is, and do not put a copy beside a restored table: without a ledger, the server knows that the table is a copy |
| `keystore.table.lock` | held by the running server | no. On Windows it cannot be read while held, so leave it out of a backup job |

The keystore, its table and its unlock material are the only way back into
anything sealed under them. [`--verify-keystore-backup`](./cli-commands.md#verify-a-keystore-backup)
proves that a backup recovers every live key. See
[Restoring the key table](../using/encryption-restore.md).

One server holds a key table at a time, and a second configured with the same
keystore is refused. The server also refuses a keystore, key table, ledger or
lock owned by another account: on Unix any account but its own, a server running
as root included, and on Windows any but its own, SYSTEM and Administrators. Run
the [`keystore` commands](./cli-commands.md#keystore-commands) as the server's
account.

### Without `[keys]`

A data directory `DIR` that is encrypted at rest or audited, which by default it
is, gets a keystore generated beside it in `DIR.keys/`, never inside it. Its
unlock file shares the data's filesystem, so the boot reports a weakened default,
and `"production"` refuses it. The keystore protects a copy of the data
directory. It does not protect a copy of the whole disk.

`DIR` is the directory's full path, so `--data-dir .` keeps its keystore beside
the directory it names. A filesystem root has nothing beside it, and is refused
as a data directory. For a paged store with a separate log, the report names the
log's directory and says whether the unlock file shares its filesystem too: a
generated keystore accepts that.

### Rotating column keys on a schedule

A scheduled rotation adds a generation that new values seal under, and is
recorded in the audit trail as the server's own. Older values keep opening,
nothing is rewritten and no generation is destroyed. Every generation is asked at
each `SEARCH`, and a key keeps at most 64. A key one short of that is not
rotated, and the log names it at every check until
`ROTATE COLUMN KEY … RESEAL` brings it back to one. A key being resealed is not
rotated.

### Rotating the root on a schedule

A rotation gives the keystore a new root, rewraps every key row under it and
forgets the old one. It rewrites key rows only, never data, and is recorded in
the audit trail.

With `root_rotation_days` set, the server keeps the keystore and its unlock key
in memory for as long as it runs. A memory dump of the process then yields the
unlock key, which opens every backup of the keystore, old roots included. Left at
`0`, the unlock key is let go once the keystore is open.
[`keystore rotate-root`](./cli-commands.md#keystore-rotate-root), with the server
stopped, avoids this.

### Sizing the key cache

Holding every tenant's keys takes about realms × (1 + 2 × namespaces), plus the
server's own. Past `max_resident_keys`, a key of the realm holding the most is
let go, each realm keeping a share, and is unwrapped again at its next use (about
3 µs with the keystore, a round trip with OpenBao). A smaller value bounds what a
memory dump could yield.

A spill, a compaction or a boot's replay that meets more keys than the cache
holds unwraps the missing ones at its own start, every time it runs, and lets go
of none that serving tenants use. Under OpenBao, set the value above the number
of keys OpenBao and the tenants hold.

### With `custodian = "bao"`

Each tenant's keys are wrapped by a Transit key of the tenant's own, and each
namespace's own key by one of the namespace's. A server that cannot reach
OpenBao at boot refuses to start.

A tenant's shred deletes the Transit keys the server made for it, so a key table
backed up before the shred unwraps nothing of them afterwards. `DROP NAMESPACE`
deletes the namespace's in the same way. A key the tenant holds in its own
OpenBao is the tenant's to delete.

### The key table's record in OpenBao

The table's generation is recorded at `<anchor_mount>/data/<transit_prefix>key-table`,
and each tenant's newest column key generation at
`<anchor_mount>/data/<transit_prefix>key-table-columns`. That is how a table
restored from an older copy is caught.

`anchor_mount` is a mount's path as OpenBao mounts it: letters, digits, `-`, `_`
and `.`, segments joined by `/` (`team/kv`), with no slash at either end and no
empty, `.` or `..` segment. Anything else is refused.

> **Warning.** Changing `anchor_mount` or `transit_prefix` once the table has
> recorded its generation makes the next boot find nothing at the new place. It
> then treats the table as restored: it closes every key's fence, moves every
> realm to fresh keys, and records the generation at the new place. Its log names
> both places.

That is also how you serve a copy of a store elsewhere under the same Transit
keys: an `anchor_mount` of its own keeps its record apart from the source's,
which it never writes.

## `[[keys.tenant]]` — customer-held keys

A tenant can hold its own key: a Transit key in its own OpenBao namespace, under
its own policy. [`BIND REALM r KEYS TO 'name'`](../using/administration-dual-control.md#changing-who-holds-a-realms-keys)
puts a realm under it. Needs [`[bao]`](#bao).

```toml
[[keys.tenant]]
name      = "acme"
key       = "acme-engram"
realm     = 7
namespace = "acme"
```

| key | type | default | effect |
|---|---|---|---|
| `name` | string | required | the name a statement uses. Each is declared once |
| `key` | string | required | the tenant's Transit key |
| `realm` | integer | required | the one realm whose keys it holds. `BIND REALM` refuses it for any other. A boot whose key table records it holding another realm is refused, naming both |
| `mount` | string | `"transit"` | its Transit mount |
| `namespace` | string | the connection's | the tenant's OpenBao namespace |

The tenant grants this server's OpenBao identity `encrypt` and `decrypt` on the
key, and can revoke that at any moment. Its realm is then offline until access is
restored: every statement in it is refused with
`Neo.TransientError.General.DatabaseUnavailable`, and nothing is destroyed.
`verify_every_secs` under `[bao]` bounds how long a revocation takes to reach the
server. The server never creates or deletes a customer's key.

**Removing the table does not take its realm off the key**, because the key table
records which key holds a realm. The boot serves every other realm and names this
one in its log and on its audit record. The realm is not served, and gets no new
key, until the key is declared again. To take a realm off its tenant's key:

1. Run `UNBIND REALM r KEYS` while the key is still declared, and have it
   approved.
2. Remove the `[[keys.tenant]]` table.

Done the other way round, nothing can unwrap the realm's keys to move them, and
an `UNBIND` or `BIND` of the realm is refused until the key is declared again.

## `[encryption]`

| key | type | default | effect |
|---|---|---|---|
| `at_rest` | bool | on for a fresh data directory, off for one that already holds plaintext | seal every value where it reaches disk |

| the directory | `at_rest` unset | `true` | `false` |
|---|---|---|---|
| fresh | encrypted | encrypted | plaintext, a **weakened default** |
| holds plaintext | served in the clear, new writes too, a **weakened default** | adopted: new writes are sealed, and the boot adopts what is there, rewriting a paged directory's segment files before it serves | plaintext, a **weakened default** |
| ever encrypted | encrypted | encrypted | refused |

Under `"production"` every weakened case is refused, and so is `true` over a
`--data-dir` directory that holds plaintext. A directory cannot go back to
plaintext. See
[Encrypting an existing directory](../using/encryption-migration.md).

## `[bao]`

The OpenBao the server talks to, for its keys, customer-held keys, `bao:`
references and [PKI certificates](./configuration-tls.md#tlsbao_pki--certificates-from-openbao-pki).

| key | type | default | effect |
|---|---|---|---|
| `address` | URL | required | `https://…`. `http://` is accepted only for a loopback address, and is a **weakened default**. No user or password in it, and no redirect is followed: name the active server of a cluster, not a standby that redirects |
| `ca` | path | none | the authority OpenBao's certificate is verified against. Required for `https`: no bundled root store is consulted |
| `namespace` | string | none | an OpenBao namespace, sent on every request |
| `timeout_secs` | seconds | `10` | the longest a request may take. `0` is taken as `1` |
| `verify_every_secs` | seconds | `300` | how long a realm's OpenBao-wrapped keys are trusted before a statement asks OpenBao again, and so the longest a withdrawn key keeps serving. A namespace's own key is asked for at the next statement that reads the namespace. Also how long a spill or a compaction waits before asking again for a realm whose key manager did not answer. `0` is taken as `1` |

## `[bao.auth]`

| key | type | default | effect |
|---|---|---|---|
| `method` | string | required | `"approle"`, `"kubernetes"` or `"token"` |
| `mount` | string | `approle` or `kubernetes`, as the method | the auth mount |
| `role_id` | string | required for `approle` | the AppRole's role id |
| `secret_id` | reference | required for `approle` | its secret id, read again at every login, so a file that is refreshed with single-use ids works. `env:` is a **weakened default**, refused under `"production"` |
| `role` | string | required for `kubernetes` | the Kubernetes auth role |
| `jwt_file` | path | `/var/run/secrets/kubernetes.io/serviceaccount/token` | the service-account token, read again at every login |
| `token` | reference | required for `token` | a static token. A **weakened default**, because it is never replaced when it expires. Refused under `"production"` |

A login is renewed at two thirds of its lease, and made again when it cannot be
renewed. A failure to reach OpenBao is reported as unavailable, never as a
destroyed key: cached tenants keep reading, uncached ones refuse, writes refuse,
and nothing falls back to plaintext.

## In the source

| What | Where |
|---|---|
| The keys and defaults | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileKeys`, `FileTenantKey`, `FileEncryption`, `FileBao`, `FileBaoAuth` |
| The encryption decision and the generated keystore | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs): `prepare_with_log_dir`, `prepare_resident`, `default_keys` |
| The keystore file | [`crates/engram-keystore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/lib.rs): `Keystore`, `UnlockSource` |
| The OpenBao client | [`crates/engram-bao/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/client.rs): `BaoClient` |
| The live OpenBao test | [`crates/engram-server/tests/openbao_end_to_end.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/openbao_end_to_end.rs) |
