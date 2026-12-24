# Encryption design

This page explains how encryption works inside Engram: the key hierarchy, the sealed
formats, how nonces stay unique, how a statement gets its keys, and what a crash leaves.
Read it before you change this code or review its security. For what it protects and how to
run it, start at [Encryption](../using/encryption.md).

Five rules shape the design:

1. **Values are sealed where they cross to disk, and opened where they come back.** Memory
   holds plaintext, except an encrypted property's value, which stays sealed in its record.
2. **Every data key is random and stored only wrapped**, so destroying it destroys what it
   sealed. No key is derived from a master alone.
3. **Every sealed value names its key generation and is bound to its place.**
4. **What has nothing to seal is authenticated instead.**
5. **Fail closed.** "Cannot answer" is never taken for "destroyed", and never becomes
   plaintext.

## The write and read paths

The diagram follows one value to disk and back.

```mermaid
flowchart TD
  S["Statement writes a value"] --> C["Encrypted property: seal under the column key"]
  C --> L["Seal under the value key"]
  L --> W["Write-ahead log, closed by a keyed beacon"]
  C --> M["In-memory tail"]
  M -->|"spill or compaction: seal"| F["Segment file, hashes keyed"]
  F --> B["Block cache, still sealed"]
  B --> H["Check the hash, pick the version, open it"]
  M --> R["Statement reads the record"]
  H --> R
  R --> D["Encrypted property: open only with DECRYPT"]
```

- The log's routing header stays in plaintext, so the hash chain verifies with no key.
- One encoder writes every segment, for a spill, a conversion to paged storage and a
  compaction. A compaction opens what it reads and seals under the *current* generation,
  which is how a rotation reaches old data without a job of its own.
- Paged blocks are cached as they are on disk. A read opens only the versions it picks, and a
  scan or a gather asks for each key once.

## Key hierarchy

| key | `KeyId` | made |
|---|---|---|
| tenant data generation | realm, no namespace, a generation counted from the low half of the range | on the tenant's first write, and at each rotation |
| the tenant's stable key | realm, no namespace, `STABLE_EPOCH` | on first use, never rotated |
| namespace key | realm, namespace, `STABLE_EPOCH` | on the namespace's first write, never rotated |
| column key generation | realm, namespace, a generation in `COLUMN_EPOCHS` (the high half) | by a column key statement |
| **value key** | realm, namespace, the data generation | derived when needed, never stored |

A value key is derived from two stored keys with HKDF-SHA256, so destroying either one makes
it impossible to derive again:

```text
prk(K)    = HKDF-Extract(salt = "engram-mac-v1", K)
t         = HKDF-Expand(prk(namespace key), "engram-ns-key-v1" ‖ realm ‖ namespace)
value key = HKDF-Expand(prk(tenant generation), "engram-ns-v1" ‖ namespace ‖ t)
```

- Shredding the tenant destroys the generations. Dropping a namespace destroys its key and
  leaves its siblings, which derive from keys of their own.
- One rotation of the tenant moves every namespace on at once.
- The namespace key also keys its graph's schema-name hashes and its unique-constraint
  markers, and authenticates its structure files. It never rotates, since those hashes must
  stay findable. The same name in two namespaces hashes to two unrelated values.
- Each subkey has an HKDF label of its own, so a key that computes a hash never opens a value.

Three realms are the server's own: 0 holds the security catalogue, 4294967293 the bookmark
key and 4294967294 the audit trail's key.

### Custodians

A **custodian** wraps and unwraps the stored keys. It is the only part that differs between
the keystore and OpenBao. Rotation, destruction, the cache and nonces are common to both.

| custodian | wraps with |
|---|---|
| `LocalCustodian` | AES-256-GCM under the newest root key, with a random nonce. The key's identity and the root's generation are in the associated data |
| `TransitCustodian` | OpenBao Transit, with the key's identity as associated data |

A wrapped key moved to another key's row does not unwrap. The keystore file seals each root
under the unlock key, with the whole file header in the associated data.

## The sealed formats

All use AES-256-GCM.

| format | layout | used for |
|---|---|---|
| envelope v2 | version, algorithm, generation (4), nonce (12), ciphertext, tag (16) | every value but the next row's |
| envelope v3 | the v2 header, the total length (8), then chunks of 8 KiB, each with its own tag | records wider than 16 KiB in segment files, with `--seal-wide-records-in-chunks` |
| column value | `0xC1`, mode, blind tag (16, `SEARCHABLE` only), a v2 envelope | encrypted properties |
| bookmark | version, generation, nonce, sealed commit timestamp, tag | bookmarks |

The **associated data** authenticates what the ciphertext does not carry: the version, the
algorithm, the realm, the generation, and a **binding** that says where the value belongs.
The binding is not stored. The reader supplies it, so a value found in the wrong place does
not open.

| what is sealed | bound to |
|---|---|
| a value in the log or a segment | its logical key, which is the row's key without the commit timestamp |
| an encrypted property | its record's key, its property, its mode and its blind tag |
| a retrieval sidecar's record | realm, namespace, index name, token, format version, record index and the build's vintage |
| a range-index sidecar | its file name, which carries the realm, the namespace and the token |
| a v3 chunk | the value's binding, plus the chunk's index, the count, the total and the chunk size |

The commit timestamp is left out so that a value opens at every snapshot that reads it, and
after a compaction rewrites it.

A column value is padded to a multiple of 16 bytes before sealing. Its blind tag is an
HMAC-SHA256 of the property and the value, cut to 16 bytes, under a subkey of the column key.
The blind index holds one row per value, keyed by property, tag and entity. Each row carries a
marker sealed under the column key and bound to that row, so a row copied under another
entity's id answers nothing.

## Nonces

GCM fails completely if one key seals two messages under one nonce. Engram prevents that by
how it builds nonces:

```text
nonce = stream (32 bits) ‖ counter (64 bits)
```

- A **sealer** owns one stream of one key and counts within it. A sealer cannot be cloned.
- Its counter **starts at a random number** below 2⁶³ (`NONCE_START_BELOW`) that the operating system gives for that
  sealer alone. That leaves 2⁶³ counts above it.
- The key table hands each stream out **once**. It reserves 4,096 at a time and makes the
  reservation durable before the first is used. A process that stops leaves the rest of its
  block unused.
- Every key derived from a generation shares that generation's streams, so a stream given out
  once is used under one value key at most.
- A key's 2³² streams are far beyond reach. Running out refuses, and never wraps around.

This is why [one server holds a key table](../using/encryption-keys.md#one-server-per-key-table),
and why a [restored table](../using/encryption-restore.md) closes every key's reservation
before anything is sealed.

**The random start is for a table that went back unnoticed.** Handing out streams once works only while one key table is
in use. Some copies [are not caught](../using/encryption-restore.md#what-is-not-caught), and they hand out the original's
streams again. Two sealers with one stream then repeat a nonce only if their counts overlap. For sealers of `a` and `b`
values, the chance is at most `(a + b) / 2^63`. Over all the streams two copies share, the chances add up to at most the
number of values both seal, divided by 2^63. A reader takes the nonce from the envelope, so the format does not depend
on where a counter started. A sealer copied in a machine's memory snapshot is not protected: both copies count on from the
same number.

**A restored data directory is always treated as a copy.** `engram-server restore` writes `key-table-restore-owed` into it.
At the first start `honour_restore_owed` calls `FileKeyTable::treat_as_restored`, unless the OpenBao record has just shown
the table to be current, and then removes the file.

Two uses do not take a stream:

- **Bookmarks** use a synthetic nonce, an HMAC of the realm and the timestamp under a subkey
  of the bookmark key. The same point always gives the same bookmark. Different points repeat
  a nonce only with negligible probability.
- **Wrapping a key** uses a random nonce, since wraps are rare.

Only the key ring can make a sealer in a build that serves. The store accepts sealed column
values only as `SealedBytes`, a type nothing else can construct, and `cargo xtask hygiene`
checks that a forgery does not compile.

## What is authenticated instead of sealed

Adjacency and label membership are rows whose key is all there is to them. They hold no value
to seal, so everything around them is authenticated with keyed BLAKE3.

| what | keyed by |
|---|---|
| each segment block's hash, the segment's index and its footer | the **store integrity key** |
| the log's beacons | the same, in a domain of its own |
| a backup's manifest | the same, in a domain of its own |
| the key table's [witness](../using/encryption-restore.md#how-an-old-copy-is-caught) | the same, in a domain of its own |
| the derived-structure sidecar's table of contents | its graph's namespace key |

The store integrity key is derived from the stable key of realm 0. It never rotates and never
leaves the key ring.

A **beacon** is a log record that authenticates the chain up to itself. A sync appends one
before it makes anything durable, so a record after the last beacon was never acknowledged. A
new log begins with a beacon, and an [opt-in](../using/encryption-migration.md) closes the old
history with one.

What this does not prove is freshness: see
[Who can change what](../using/encryption-guarantees.md#who-can-change-what).

### Retrieval sidecars

A file that serves retrieval, such as a vector index's, reveals values: a neighbour list says
which lie close together. So each such writer seals one envelope per record, under its graph's
namespace key. A store that seals refuses a record in the clear, never reads it as plaintext.
A vector index checks every row of a file against the store before it serves from it, so an old
file never answers wrongly. A shred deletes the files. None is written over an
encrypted property.

## Key views

A **key view** is the list of namespaces one piece of work may touch: which it may read, and
the one it may write. The store checks every get, scan, seek and put against it, once per call,
on every thread the work runs on.

| work | its view |
|---|---|
| a statement | reads its own namespace and those it names with `USE NAMESPACE` that its session may read, writes its own |
| an administrative statement | no row at all. The steps nested in it reach the security catalogue, and the one graph they rewrite |
| maintenance of one graph: opening it, its indexes, its column rewrites | that graph |
| recovery, compaction, a spill, a replica's batch | every realm |
| anything without a view, once the server has started | refused, and no key is opened |

A read outside the view returns nothing **and** marks the view as refused. The statement then
fails, and is never answered as if the row were absent. This guards against a routing fault
inside the server, not against a missing permission, which the session checks first. For a
value read from disk, the other tenant's key is never fetched. For one already in memory, the
check is a comparison, not cryptography.

A value that exists but does not open fails the statement in the same way.

## When keys are fetched

With the keystore, a missing key is unwrapped in process wherever it is needed. With OpenBao,
or a key the tenant holds, it is a network round trip. A statement may hold the store's locks,
so a fetch in the middle of one would stall every tenant. The rule is therefore: **a remote
custodian is asked at a boundary, never inside.**

```mermaid
sequenceDiagram
  participant S as Statement
  participant R as Key ring
  participant O as OpenBao
  S->>R: start: the keys for my namespaces
  R->>O: unwrap what is not held, or is due a check
  O-->>R: keys, or no answer
  R-->>S: keys to carry, or "keys unavailable"
  S->>S: read and write, asking OpenBao for nothing
  S->>R: a key it does not carry
  R-->>S: held in memory, or refused at once
```

- **A statement** resolves its keys at its start and carries its own copy until it ends. The
  column keys of the encrypted properties it reads are fetched at its start under every
  custodian. A key it misses later is refused at once, as retryable, and its next run fetches
  it.
- **A shred reaches running work.** From the moment a destruction is recorded, the ring refuses
  the doomed keys even to a statement that carries them.
- **Administrative work in a graph**, such as a column rewrite, fetches that graph's keys as it
  starts. The statements that *make* a key, `CREATE COLUMN KEY`, `ROTATE COLUMN KEY` and
  `ROTATE KEYS`, have the custodian wrap it as they run, holding up only that realm's own such
  statements.
- **A spill, a compaction or a replay** fetches at its start the remote keys of the realms whose
  rows it may meet. A value whose key it could not get is **kept sealed as it is**, and sealed
  afresh by a later pass. It asks a custodian that did not answer again only after
  `verify_every_secs`. The spill of a `CALL engram.checkpoint()` asks none.
- **Opening a graph**, which installs its encrypted properties and moves its constraint markers,
  may wait on its tenant's key manager. It holds up only sessions opening that graph and
  administrative statements that name it.
- **The bookmark key** is kept in memory from the boot, since every session may need it.

### The key cache

The ring holds up to [`max_resident_keys`](../reference/configuration-keys.md#keys) keys unwrapped
(1,024 by default). Past that, the realm holding the most gives one up. The realm asking gives
up its own when it would otherwise hold as many as any other. So a tenant with many keys evicts
its own, never those of a tenant holding fewer. A hit takes no lock.

## The key table file

`FileKeyTable` keeps wrapped keys and **tombstones**, the records of destroyed keys. A change
is durable before the call returns.

- **Small changes are appended.** A stream reservation, a key's making and the settling of its
  record are written as one checked, synced frame. At 10,000 tenants, beside a table of about
  3 MB, a reservation wrote 207 bytes and a key's making 294, the witness written whole among
  them.
- **Everything else rewrites the table whole**, through a temporary file and a rename: a shred, a
  destruction, a restore, and every rewrap. A rewrap is never appended, because the file would
  keep the row under the root or custodian it moved off. Appended frames are folded into a whole
  rewrite once they are as long as the table, or 64 KiB for a smaller one.
- **A frame cut short by a crash is not a frame.** The next start drops it and writes the table
  whole.
- **Order of writes**: the table, then its ledger, then its witnesses, then its record in
  OpenBao. No record is ever ahead of a table that was not put back. The one exception is each
  tenant's newest *column* generation in OpenBao, written before the table's generation there.

The witness is a few bytes, written whole at every change. Each tenant's newest column
generation is in a file beside it, `key-table-witness.columns-…`, named by its digest and written
only when a column key is made. A witness whose columns file is gone still verifies, and says
nothing of the column generations a restore lost.

A copy of the keys directory taken while the server runs holds the table up to its last whole
change.

## What a crash leaves

Each multi-step operation first records its intent in one durable write, then does work that can
be repeated.

| operation | the write that decides it | a crash before it | a crash after it |
|---|---|---|---|
| a tenant's shred, a namespace's drop | the record in the key table | nothing happened | it is shredded. The next start finishes the tombstones, files and rows |
| dropping a column key | the record of every generation's destruction | nothing happened | no generation opens. The next start records the properties shredded |
| encrypting a property | the property recorded `PENDING` | nothing happened | it is withheld, and the next start finishes the rewrite |
| a reseal | the new generation and the reseal, in one commit | the unused generation is destroyed at the next start | every value opens, and the next start goes on from the last batch |
| returning a column to plaintext | the property recorded `DECRYPTING` | nothing happened | the next start finishes the rewrite |
| making a key | the key's row in the table | a wrapping nobody kept, for a key never used | the key exists |
| a root rotation | one write of every rewrapped row | every root is kept, so every key unwraps | every row is under the new root, and the old one is forgotten last |
| a change of custodian | one write of every row | the old custodian serves the table | the new one does |
| opting a directory in | its marker, written after the adoption | the next boot adopts it again | it is encrypted |

A purge that is owed is recorded beside the log, in `engram.wal.purge`, before the first delete
or rewrite. A pass that ends while another operation is still deleting keeps the file.

## In the source

| what | where |
|---|---|
| Envelopes, sealers, key identity, `SealedBytes`, `Secret` | `Sealer`, `KeyId`, `Dek`, `IntegrityKey` in [`crates/engram-crypto/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/lib.rs) |
| The ring: rotation, shreds, the cache, resolving at a start | `KeyRing`, `Custodian`, `LocalCustodian`, `KeyError`, `hold_remote_unwraps` in [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs) |
| Column values, blind tags, the two modes | `seal_column`, `blind_tag` in [`crates/engram-crypto/src/column.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/column.rs) |
| Bookmarks | `BookmarkCipher` in [`crates/engram-crypto/src/bookmark.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/bookmark.rs) |
| Sealing at the disk boundary, bindings, the sidecar contract | `AtRest`, `seal_sidecar`, `structure_mac` in [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs) |
| Key views | `KeyView`, `MaintenanceView` in [`crates/engram-store/src/key_view.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_view.rs) |
| The key table, ledger, witness and stream blocks | `FileKeyTable`, `WITNESSED_STREAM_BLOCK` in [`crates/engram-keystore/src/table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/table.rs) |
| The mark a restore leaves | `KEY_TABLE_RESTORE_OWED`, `honour_restore_owed` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Keyed constraint markers | [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) |
| Tests: envelopes and the ring | [`crates/engram-crypto/tests/envelope_v2.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/envelope_v2.rs), [`crates/engram-crypto/tests/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/keyring.rs) |
| Tests: repeated streams, and restored directories | [`a_stream_handed_out_twice_repeats_no_nonce.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/a_stream_handed_out_twice_repeats_no_nonce.rs), [`one_server_holds_a_key_table_and_its_restores_are_caught.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/one_server_holds_a_key_table_and_its_restores_are_caught.rs) |
| Tests: views, and no wait under a lock | [`a_key_outside_the_statements_view_never_opens.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_key_outside_the_statements_view_never_opens.rs), [`a_key_miss_never_waits_under_a_store_lock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_key_miss_never_waits_under_a_store_lock.rs) |
| Test: a shred interrupted anywhere | [`a_shred_is_one_step_whatever_interrupts_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/tests/a_shred_is_one_step_whatever_interrupts_it.rs) |
