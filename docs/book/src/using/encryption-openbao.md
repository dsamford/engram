# Keys in OpenBao

With `custodian = "bao"`, OpenBao's Transit engine wraps Engram's keys and the root
key never reaches the server's host. Read this page to set that up, to let a tenant
hold its own key, or to move existing keys in or out of OpenBao.

The trade: the keystore holds the root key in the server's memory, while OpenBao must
be reachable whenever the server needs a key it does not already hold. **A server
that cannot reach OpenBao at boot does not start.**

> **How far this page is checked.** Its steps were checked against the code. They were not run against a live
> OpenBao for this edition. Rehearse them before you depend on them.

## Set it up

```toml
[bao]
address = "https://bao.example.com:8200"
ca      = "/etc/engram/bao-ca.pem"

[bao.auth]
method    = "approle"
role_id   = "engram-server"
secret_id = "file:/run/secrets/engram-secret-id"

[keys]
keystore  = "/var/lib/engram-keys/keystore"
custodian = "bao"
```

There is no keystore file. `keystore` names only where the key table goes:
`/var/lib/engram-keys/keystore.table`. An `unlock_*` key or `root_rotation_days` with
this custodian is refused. OpenBao rotates its own Transit keys.

The login methods are `approle`, `kubernetes` and `token`. A static token is a
weakened default, refused in production. See
[`[bao]`](../reference/configuration-keys.md#bao). The server needs
[this policy](#the-least-policy) and a KV version 2 mount.

## What wraps what

| key | wrapped by the Transit key |
|---|---|
| a tenant's generations and its stable key | `<transit_prefix><realm>`, such as `engram-realm-7` |
| a namespace's own key and its graph's column keys | `<transit_prefix><realm>-ns-<namespace>`, such as `engram-realm-7-ns-1` |
| every key of a realm bound to a customer-held key | the customer's Transit key, whatever its name |

The server makes the first two kinds on first use, and deletes them when the tenant
is [shredded](./encryption-deletion.md) or the namespace dropped. A key-table backup
from before the deletion then unwraps nothing they wrapped. **A backup of OpenBao
itself still would.** The server never makes or deletes a customer's key.

The server's own realms have Transit keys too: realm 0 (the security catalogue),
4294967293 (bookmarks) and 4294967294 (the audit trail).

## What needs OpenBao to answer

| work | while OpenBao does not answer |
|---|---|
| a boot | refused |
| a statement whose keys the server holds in memory | runs, until `verify_every_secs` (300) has passed since OpenBao last answered for the key |
| a statement that needs a key the server does not hold | refused at its start: `Neo.TransientError.General.DatabaseUnavailable`, "keys unavailable" |
| any change of the key table: a tenant's or namespace's first write, a column key, a rotation, a destruction | refused, for every tenant |
| a writer that has used up its nonce space and needs more | refused by name, as unavailable, whatever keys are in memory |
| a spill or a compaction | runs. A value whose key it lacks is kept sealed as it is, and sealed afresh by a later pass |

A key manager that is slow or down holds up only its own tenant's statements, at
their start. It never holds up another tenant's reads or writes, with one exception:
**a change of the key table waits for the server's own OpenBao for every tenant**,
those holding their own keys included, because the table is the server's. The server
hands out nonce space 4,096 streams at a time to keep those waits rare.

Every change is also recorded in OpenBao, as the table's **generation**: a number
one higher at each change. That record is how a whole disk rolled back is caught (see
[Restoring the key table](./encryption-restore.md)). It lives in the KV version 2
secret `<anchor_mount>/data/<transit_prefix>key-table`, by default
`secret/data/engram-realm-key-table`, with each tenant's newest column key generation
beside it in `…key-table-columns`. If OpenBao made a write whose answer was lost, the
server finds its own mark on the record and goes on. A record moved by *another*
writer refuses the change and names the secret in the log: two servers are recording
at one place.

## The least policy

For the default prefix `engram-realm-` and the default `secret` mount:

```hcl
path "transit/keys/engram-realm-*" {
  capabilities = ["create", "read", "update", "delete"]
  allowed_parameters = { "type" = ["aes256-gcm96"], "deletion_allowed" = [] }
}
path "transit/encrypt/engram-realm-*" { capabilities = ["update"] }
path "transit/decrypt/engram-realm-*" { capabilities = ["update"] }
path "secret/data/engram-realm-key-table" { capabilities = ["create", "read", "update"] }
path "secret/data/engram-realm-key-table-columns" { capabilities = ["create", "read", "update"] }
path "secret/metadata/engram-realm-key-table" { capabilities = ["read"] }
path "secret/metadata/engram-realm-key-table-columns" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
```

- `allowed_parameters` keeps a write to a Transit key's paths to the key's type and
  its deletion switch. A key can then be neither made exportable, nor given a minimum
  decryption version, nor trimmed.
- The metadata paths are read where a record was never written, or was deleted, and
  so answers without its version.
- A policy that lacks the `-columns` secret still works. The server writes the column
  generations into the first secret with every change, and says at its start what to
  grant.
- The glob also reaches `transit/keys/KEY/rotate`, which the server never calls. A
  rotation only adds a version, and every earlier version still decrypts. To refuse
  it, `deny` the exact path for each key, such as
  `transit/keys/engram-realm-7/rotate`. OpenBao applies one rule to a path, the exact
  name before any pattern, so a `deny` of `transit/keys/+/rotate` loses to the glob
  and refuses nothing. An exact deny does not cover a key made later.

Two servers that share an OpenBao need different `transit_prefix` values.

## Let a tenant hold its own key

A tenant can keep a Transit key in its own OpenBao namespace, and take its realm
offline whenever it chooses. Declare the key for one realm:

```toml
[[keys.tenant]]
name      = "acme"
key       = "engram"
realm     = 7
namespace = "acme"
```

The tenant grants the server's OpenBao identity `encrypt` and `decrypt` on that key.
A key administrator then binds the realm:

```cypher
BIND REALM 7 KEYS TO 'acme'
```

Every key of the realm is rewrapped by the tenant's key. The rest of the server can
use either custodian.

**When the tenant revokes access**, its statements are refused as unavailable, its
neighbours do not notice, and nothing is destroyed. When access returns, so does the
realm. The server notices within `verify_every_secs`: once that long has passed since
OpenBao last answered for a key, the next statement that may open the key asks again.
A namespace whose key alone is withdrawn goes offline alone.

**To take the realm back** onto the server's own keys, run `UNBIND` while the key is
still declared:

```cypher
UNBIND REALM 7 KEYS
```

`UNBIND`, and a `BIND` to another of the tenant's keys, each need a second key
administrator's approval. One change of a realm's keys waits at a time.
[Administration](administration-dual-control.md#changing-who-holds-a-realms-keys) covers approvals and a change that fails
part way, which can leave a key wrapped by the wrong custodian until the statement is
run again.

- A key declared for another realm is refused by `BIND`. A boot whose configuration
  now declares the key for another realm than the key table records is refused,
  naming both.
- A boot whose configuration does not declare the key at all serves every other
  realm, and names the realm and the key in its log and audit record. That realm is
  not served, and gets no new key, until the key is declared again.

> The tenant's key is the tenant's to delete. After a shred of the realm, a key-table
> backup from before it still unwraps with that key, until the tenant deletes it.

## Moving the keys between the keystore and OpenBao

A key table moves to OpenBao, and back, with the server stopped. Changing `custodian`
in the configuration does not move it.

```text
engram-server keystore change-custodian --config /etc/engram/engram.toml \
    --target-config /etc/engram/engram-bao.toml --to bao --data-dir /var/lib/engram/data
```

`--config` is the configuration the server boots with now, and `--target-config` the
one it boots with after. Both must name the same key table, the same
`[[keys.tenant]]` entries and the same audit trail. If the current configuration has
no `[keys]`, the target's `keystore` names the generated one,
`DIR.keys/keystore`. A realm under a customer-held key stays under it.

The keys stay the same keys, so nothing sealed under them is rewritten. The command:

1. **checks, writing nothing**: it logs in to OpenBao, opens every row through its
   present custodian, and compares the table with its record in OpenBao and with the
   data directory's [witness](./encryption-restore.md#how-an-old-copy-is-caught);
2. **keeps a copy** of the table beside it, `keystore.table.before-custodian-change`,
   and records its start on the audit trail;
3. **writes every row in one write** of the table, each proven first to open through
   OpenBao to the key it was;
4. **proves the table** against the copy, and records the end on the audit trail;
5. **retires the old custodian's files**: the copy, the keystore, its unlock file and
   its stamps, each overwritten with zeros and then removed.

It prints what it moved, proved and retired, and names the Transit keys used. It
makes at most four Transit calls a row, plus one a Transit key and a few of its own.
It exits 0 when the change is made or was made already, 1 when it is not, and 2 for a
usage error.

**If it stops part way**, the table is wholly under one custodian, never some rows of
each. Run the command again: it starts over, or finishes, as needed. Before the write
the server boots with `--config`, and after it with `--target-config`. The data directory's
witness is only read. The next start writes it.

### After the change to OpenBao

> **The change rewraps the keys. It does not change them.** A copy of the keystore,
> its unlock material and the key table from before the change still opens every key.
> That includes backups and volume snapshots. The stable and namespace keys never
> rotate, so for those the copy works for good.

1. Destroy every such copy.
2. Rotate every realm's keys, the server's own included, and each column key, so new
   values are sealed under keys no copy holds:

   ```cypher
   ROTATE KEYS FOR REALM 7
   ROTATE KEYS FOR REALM 0
   ROTATE KEYS FOR REALM 4294967293
   ROTATE KEYS FOR REALM 4294967294
   ROTATE COLUMN KEY hr_pii ON GRAPH 7/1
   ```

3. Remove unlock material the command could not overwrite, such as a file on a
   read-only mount, a passphrase or a variable. It opens nothing now, and the command
   names it.
4. On a volume that writes elsewhere what it overwrites, such as a copy-on-write
   filesystem or a block device with snapshots, trim the filesystem. Treat a snapshot
   taken before the trim as holding the keys.

### What refuses the change

Each is refused by name, with nothing written:

- OpenBao does not answer, or a server holds the key table;
- the table was restored from an older copy, or a stop left a destruction unfinished.
  Boot the server once under the configuration the refusal names, stop it, and run
  the change again;
- OpenBao already holds a Transit key the rows would go under, or a key table's record
  at the target's place, and this table did not put it there;
- a row is wrapped by a custodian neither configuration declares.

One case on the way to OpenBao is settled by the command. If the table's own record in
OpenBao is ahead of it, or has been deleted, the command treats the table as restored,
moves nothing, and asks you to boot once under `--config` before you run it again.

### The way back

```text
engram-server keystore change-custodian --config /etc/engram/engram-bao.toml \
    --target-config /etc/engram/engram.toml --to keystore --data-dir /var/lib/engram/data \
    --split 3/5 --share-dir /root/ceremony
```

This makes a new keystore from the target's unlock setting. Give `--split` and
`--share-dir` exactly when the target uses `unlock_shares`. OpenBao must answer, since
it unwraps every row. A keystore or a share that already exists at the target is
refused, never overwritten, and so is unlock material on the data's filesystem, or on
the log's (`--wal-dir`), unless the target sets `allow_colocated_unlock`. If the
process was killed before its write, the next run names the leftover keystore for you
to remove.

The command deletes nothing in OpenBao. A copy of the table taken while OpenBao held
it opens with those Transit keys, so **deleting them is the shred of such copies**,
and is yours to do. For each Transit key the command names, and for the record:

```text
bao write transit/keys/KEY/config deletion_allowed=true
bao delete transit/keys/KEY
bao kv metadata delete -mount=secret engram-realm-key-table
bao kv metadata delete -mount=secret engram-realm-key-table-columns
```

A later move back to OpenBao finds the record gone and settles it, as above.

## Serve a copy of the store elsewhere

You can boot a copy of a store whose keys OpenBao holds, for a rehearsal or a test,
under the same Transit keys. Copy the data directory and the key table with its
ledger. Give the copy the same `transit_mount` and `transit_prefix`, and **a KV mount
of its own** in `anchor_mount`:

```toml
[keys]
keystore               = "/var/lib/engram-copy-keys/keystore"
custodian              = "bao"
anchor_mount           = "engram-copy-kv"
rotate_every_days      = 0
bookmark_rotation_days = 0
column_rotation_days   = 0
```

The first boot finds no record at its own mount and treats the table as
[restored](./encryption-restore.md): it moves every live realm to a new generation and
leaves each column key closed until you rotate it. The copy therefore seals nothing in
nonce space the source uses, and writes nothing at the source's record. It is the mount of its own that makes this safe.
With the built-in keystore there is no such record, and the
[ledger must be left out](./encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory). A copy
configured with the source's mount by mistake, under a role that cannot read it, is
refused at boot, naming the record.

Its least policy is to decrypt with the source's keys, to encrypt with each live
realm's own key by exact name, and to keep its own record:

```hcl
path "transit/decrypt/engram-realm-*" { capabilities = ["update"] }
path "engram-copy-kv/data/engram-realm-key-table" { capabilities = ["create", "read", "update"] }
path "engram-copy-kv/data/engram-realm-key-table-columns" { capabilities = ["create", "read", "update"] }
path "engram-copy-kv/metadata/engram-realm-key-table" { capabilities = ["read"] }
path "engram-copy-kv/metadata/engram-realm-key-table-columns" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
# For each live realm in the copied table, 0, 4294967293 and 4294967294 included:
path "transit/keys/engram-realm-7" {
  capabilities = ["update"]
  allowed_parameters = { "type" = ["aes256-gcm96"] }
}
path "transit/encrypt/engram-realm-7" { capabilities = ["update"] }
```

`update` without `create` makes no key. A namespace's Transit key needs only the
decrypt glob, unless you rotate a column key of its graph on the copy.

To end the copy's access with its run, log it in by AppRole with a secret id minted
for one login (`secret_id_num_uses = 1`) and a token whose longest life is the run's.
A request the policy refuses makes the server log in again, which then fails, so the
policy must grant everything the copy needs. **The policy bounds what OpenBao does for
the copy, not what the copy learns**: its process holds the keys it unwraps in memory
while it runs.

## In the source

| what | where |
|---|---|
| The Transit custodian: names, wrapping, deletion | `TransitCustodian`, `TransitKey` in [`crates/engram-bao/src/transit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/transit.rs) |
| Login, renewal and verified TLS | `BaoClient` in [`crates/engram-bao/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/client.rs) |
| Which custodian each configured key uses | `custodians` in [`crates/engram-server/src/bao.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/bao.rs) |
| The table's record in OpenBao | `OpenBaoAnchor`, `key_table_anchor_path` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Moving the keys | `change_custodian`, `Change` in [`crates/engram-server/src/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/keystore.rs) |
| Tests | [`a_key_table_changes_custodian_by_ceremony.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_key_table_changes_custodian_by_ceremony.rs), [`a_copy_of_an_openbao_store_opens_elsewhere.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_copy_of_an_openbao_store_opens_elsewhere.rs), [`custodian_paths_against_a_live_openbao.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/custodian_paths_against_a_live_openbao.rs) |
