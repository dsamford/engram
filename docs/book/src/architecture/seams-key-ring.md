# The key ring and the keystore

Two crates hold Engram's encryption keys. `engram-crypto` seals values and manages tenant keys. `engram-keystore` holds
the root keys that wrap them. This page explains the design. For what to configure, read
[Encryption](../using/encryption.md).

## In short

- Each tenant has random keys of its own. They are stored only wrapped by a root key.
- Every sealed value names the key that sealed it. So keys can be replaced without rewriting data.
- Destroying a tenant's keys makes its data unreadable everywhere, once older copies of the keys are gone too.
- The root key comes from a *custodian*: the built-in keystore, or OpenBao.

```mermaid
flowchart TB
    U["Unlock key: file, passphrase, shares"] --> R["Root key, in the keystore"]
    BAO["Or OpenBao Transit"] --> T
    R --> T["Tenant keys, wrapped, in the key table"]
    T --> N["Namespace keys and column keys"]
    N --> V["Sealed values: log, segments, sidecars"]
```

## A sealed value

Values are sealed with AES-256-GCM. The envelope is:

```text
version | algorithm | key generation | nonce | ciphertext | tag
```

It adds 34 bytes. The version, the algorithm, the tenant and the generation are all authenticated. So is a *binding* that
says what the value is, such as its key in the store. A value moved to another tenant's row, or relabelled with another
generation, does not open.

A wide value can be sealed in chunks of 8 KiB, so that a read of one field opens only the chunks it needs. A chunk that
was moved, dropped or taken from another value does not open.

**A nonce must never repeat.** Repeating one under the same key would reveal what both values hold. Each sealer takes a
stream number, given out once from a durable counter, and counts within it from a random start. Two sealers of one key
table therefore cannot repeat a nonce, and nothing has to be recovered after a restart. If an old copy of the table hands
a stream out again, the random starts make a repeat [very unlikely](./encryption-design.md#nonces). Bookmarks are the exception. Their nonce
is derived from what they seal, under keys of its own, so that no counter reveals other tenants' activity.

## Tenant keys

Keys are random, not derived from a master key. A derived key can be derived again for as long as the master exists, so
it could never be destroyed.

| Key | One for each | Destroyed by |
|---|---|---|
| Tenant key | Tenant and generation | The destruction of the realm |
| Namespace key | Namespace | `DROP NAMESPACE`, or the realm's destruction |
| Column key | Encrypted column key declared | Dropping it, or the realm's destruction |

A namespace's values are sealed under a key made from the tenant's current generation and the namespace's own key. That
combined key is never stored. So dropping a namespace makes its values unreadable at every generation and touches no
sibling.

### Destroying keys

The ring first records, durably, that the keys are being destroyed. From that moment they are refused, whatever else is
still to be done. Then each key's row is replaced by a *tombstone*. A crash in between is finished at the next start.

**Destruction is complete only when older copies of the keys are gone.** A backup of the root keys from before, with a
backup of the key table from the same time, still opens the data. Let such backups expire.

### "Cannot answer" is never "destroyed"

| State | Meaning | What a statement sees |
|---|---|---|
| Unavailable | The key table or the custodian cannot be reached | A temporary failure. Reads and writes of that tenant are refused until it returns. |
| Pending | The key is not in memory, and may not be fetched now | A temporary failure. The next statement fetches it. |
| Destroyed | A tombstone, or a recorded destruction | A permanent refusal, reported as destroyed and not as corruption |

A network failure that read as destruction would delete a tenant.

### A remote custodian is asked at the start, never inside

A statement may hold the store's latches. Waiting for OpenBao under them would stop every reader and writer. So:

1. A statement's keys are fetched before it touches the store, and travel with it.
2. Inside a statement or a maintenance pass, a missing key is refused as pending. Nothing is fetched.
3. A pass over many tenants, such as a compaction, a spill, a replay or a replica's batch, fetches what it needs at its
   start. It never pushes a serving tenant's key out of memory.
4. A key that was destroyed is refused at once, even to a statement that already carries it.
5. Such a pass waits `verify_every_secs` before it asks again for a tenant whose key manager did not answer. That
   tenant's own statements ask meanwhile.
6. A pass nested in a statement, such as a checkpoint's spill, asks no key manager.
7. A statement that makes a key, such as a rotation, has the custodian wrap it as it runs, and holds no store latch.

The keystore answers inside the process, so its keys are unwrapped whenever they are missing.

Keys in memory are shared out by tenant. When the limit is reached, the tenant that holds the most gives one up. So a
tenant with many keys cannot push out a tenant with few. Of tenants that hold equally many, one with no statement running
gives a key up first. The server's bookmark key goes only when
nothing else is left. Reading a key that is in memory takes no lock.

## Only the key ring can seal

The store refuses an unsealed value for a protected kind of key. It accepts a `SealedBytes`, which no caller can build. Only a
sealer makes one, and in a serving build only the key ring makes a sealer. So "this value is sealed" is a fact that
the compiler checks. `cargo xtask hygiene` compiles several attempts to cheat and requires each to fail.

Tests and the simulation use a seeded random source and sealers of their own, behind features that no serving build
turns on.

`Secret` holds plaintext in memory. It cannot be printed, its debug form shows only a length, and its memory is
overwritten when it is dropped.

## The keystore

One file holds the root keys, each sealed under an *unlock key*. Keep that key off the data's disk. A server with no `[keys]`
does not: it generates both beside the data directory.

| Unlock source | Notes |
|---|---|
| A file | Only its owner may be able to read or change it |
| A passphrase | Stretched with argon2id |
| *k* of *n* shares | No one person can unlock it |
| An environment variable | Accepted with a warning. Meant for CI. |

**The keystore and its unlock key are useless apart, and enough together.** If you lose the unlock key, every encrypted
tenant is unrecoverable.

### Checks on files

- **An unlock file that others can open is refused.** Unix checks the mode. Windows checks the access control list. The
  check is made on the opened file, so a symbolic link is judged by the file it leads to.
- **An unlock file on the same filesystem as the data is refused.** So is one on the filesystem of a separate write-ahead log.
  A stolen disk must not carry both. The comparison uses the device on Unix and the volume's serial number on Windows, so
  a link, a mapped drive or a network path does not hide it.
- **Files that Engram writes are readable by their owner only.** A keystore, key table, ledger or lock left open to others
  is closed when it is next opened.

There are two exceptions to the filesystem rule, and both are reported at every boot as weakened: the setting
`allow_colocated_unlock`, and the keystore that a server makes beside its data when no `[keys]` is configured.

### Changing keys

| Command | What it does |
|---|---|
| `engram-server keystore rotate-root` | Makes a new root key and wraps the tenant keys under it. No data is rewritten. A server can also do this on a schedule, `root_rotation_days`. |
| `engram-server keystore change-unlock` | Seals the root keys under a new unlock key, retires the old one, and makes a new root key. No earlier copy of the keystore then opens the live key table. |

A keystore backup can be verified without starting a server. The check proves that it recovers every key in the live key
table.

## In the source

| What | Where |
|---|---|
| Sealing, envelopes, nonces | [`crates/engram-crypto/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/lib.rs): `Sealer`, `SealedBytes`, `Dek`, `Secret`, `StreamAllocator` |
| The key ring | [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs): `KeyRing`, `Custodian`, `KeyTable`, `KeyError`, `Resolved` |
| Column encryption modes | [`crates/engram-crypto/src/column.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/column.rs): `Randomized`, `Searchable` |
| Bookmarks | [`crates/engram-crypto/src/bookmark.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/bookmark.rs): `BookmarkCipher` |
| The keystore and unlock sources | [`crates/engram-keystore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/lib.rs): `Keystore`, `UnlockSource`, `same_filesystem` |
| The key table's file | [`crates/engram-keystore/src/table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/table.rs): `FileKeyTable` |
| Windows file checks | [`crates/engram-keystore/src/windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/windows.rs) |
| OpenBao as custodian | [`crates/engram-bao/src/transit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/transit.rs) |
| Sealing in the store | [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs): `AtRest` |
| The commands and the schedule | [`crates/engram-server/src/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/keystore.rs), [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |

## Next

- [Encryption](../using/encryption.md)
- [Key encoding](./key-encoding.md)
- [Seams](./seams.md)
