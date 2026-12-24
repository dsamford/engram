# Records, columns and sealed values

A node or relationship is stored as one **record**: its properties, each under a numeric id. This page covers
how a record is laid out, how the store arranges similar records by column, how values are encrypted when they
reach disk, and the size limits. It is one of the detail pages of [the storage engine](./storage-engine.md).

## The record format

All integers are little-endian.

```text
count:u32
then, count times, in ascending property id:
  property id:u32
  tagged value       one tag byte, then a payload whose length the tag rule gives
```

There is no length in front of a value. The tag says how long the value is, and
[the skip rule](./key-encoding.md#value-tags) lets a reader step over a tag it does not know.

Ids 0 to 7 are reserved, and 0 to 3 are used. Ids from 8 on are the graph's property-name tokens.

| Id | Holds | On |
|---|---|---|
| 0 | the label tokens, as a `BYTES` value of 4 bytes each | nodes |
| 1 | the source node's id | relationships |
| 2 | the target node's id | relationships |
| 3 | the type token | relationships |

**A worked example.** A node with label token 9 and one property, id 12, holding the integer 7:

```text
02 00 00 00                                count = 2
00 00 00 00                                property 0, the labels
06 04 00 00 00 09 00 00 00                 BYTES, 4 bytes long, label token 9
0C 00 00 00                                property 12
03 07 00 00 00 00 00 00 00                 INT64, 7
```

Two rules make the format safe to extend:

- **A reader steps over what it does not understand.** Properties after an unknown one are still readable.
- **A writer keeps what it does not understand.** `Record` holds values as encoded bytes. A build that changes
  one property writes the others back unchanged, unknown ones included.

A record that is truncated, has a value the skip rule cannot measure, repeats a property id, or has bytes
after its last property is refused.

### Reading part of a record

| Function | What it does |
|---|---|
| `Record::decode` | copies every property into a map |
| `Record::decode_projected` | copies only the properties asked for, and steps over the rest |
| `RecordWalk` | yields each `(id, bytes)` pair borrowed from the buffer, copying nothing |

All three make the same structural checks, so a damaged record is refused whichever way it is read. The two
narrow readers can miss one case the full decode catches: a repeated id. `decode_projected` sees a repeat of a
property it wants or one that is adjacent, and `RecordWalk` leaves repeats to its caller.

### The size limit

One write may log at most 1 GiB (`MAX_RECORD_BYTES`), counted as 4 bytes plus the key body plus the value. A
larger write is refused by name before any of it is written (`StoreError::RecordTooLarge`). A record a store
already holds past the limit is still read, replayed, compacted and restored.

## Column blocks

A **signature** is the set of property ids a record holds. In a resident segment that compaction produced,
records of one partition that share a signature are stored by column: all the values of property 12 together,
then all the values of property 14, and so on. Reading one property of many records then touches only that
property's bytes.

A record goes into a column block only when all of these are true:

- at least 64 records share its signature (`COLUMNAR_MIN_ROWS`);
- its key has exactly one version, and that version is a value;
- its value is plaintext;
- encoding the decoded record gives back the same bytes.

Every other record stays in row form. Column blocks exist only in memory. A segment file always holds rows,
and [paged segments](./paged-mode-reads.md#column-reads) read a column out of them.

A column read of row-form data stops when it holds more than 256 MiB (`COLUMN_SCAN_BYTE_BUDGET`). It returns
nothing in that case, and the caller reads its records one by one. No read returns part of a column as if it
were all of it.

Columns kept **between** statements are a different thing: see
[Property columns](./derived-structures-property-columns.md).

## Values sealed at rest

With [encryption at rest](../using/encryption.md) on, every value is encrypted as it leaves memory for disk,
and decrypted as it is read back.

| Copy of the data | Holds |
|---|---|
| Tail and resident segments | plaintext |
| Commit log | ciphertext, sealed before the append |
| Segment files | ciphertext, sealed as each version is written |
| Blocks in the block cache | ciphertext, opened one version at a time when read |

What this protects is every copy that is not the running process.

- **Keys are not encrypted.** The store sorts by key. Someone with the disk can see which ids exist, which
  nodes connect, and how long each value is. They cannot see a property value.
- **Empty values are written as they are.** Adjacency, label and guard rows have nothing to encrypt. The
  store's keyed hashes cover them.
- **Each value is bound to its row.** The logical key is part of what the encryption authenticates, so a value
  moved to another row does not open.
- **Compaction re-encrypts.** It writes each value under its realm's current key, which is how a key rotation
  reaches old data.
- **A destroyed key means an absent value.** A value of a shredded realm is dropped as a segment is written,
  and reads as absent before that. A key that is only *unavailable* refuses the read instead.

### Plaintext is refused for protected kinds

`Store::put` refuses a plaintext value under a protected KIND (`StoreError::ProtectedKindPlaintext`). There is
no flag to turn this off and no privileged caller. The check is a range check on the KIND byte, so it also
covers kinds a build has never heard of. A sealed value arrives as a `SealedBytes`, which only the key ring in
`engram-crypto` can make.

### A wide record is sealed in chunks

A value sealed as one envelope must be decrypted whole, even to read one property. With
`--seal-wide-records-in-chunks` (off by default, paged mode only), a node or relationship record wider than 16
KiB is sealed in chunks of 8 KiB when a segment file is written.

The first chunk starts with a directory that says where each property's value lies:

```text
dir_len:u32 │ count:u32 │ count × (property id:u32, offset:u32, length:u32) │ record
```

- A read of a few properties opens the first chunk, then only the chunks that hold them. Column reads, gathers
  and the per-node reads of a statement all do this.
- A read of the whole record opens every chunk.
- Each chunk has its own nonce, and authenticates its position, the number of chunks and the total length. A
  chunk that was moved, dropped, taken from another value or cut differently does not open.
- The disk shows the record's length, as it does without chunks.
- The log still seals each value in one envelope, because replay reads values whole.
- This release reads both forms, whatever the setting. **A build from before the setting cannot read a record
  sealed in chunks**, so you cannot go back to one after you turn it on. Compaction rewrites each record the way
  the setting stands.

## Reads are held to a key view

Each thread that works for a statement carries a **key view**: the realm and namespaces the statement was
routed to. Once the server has finished starting, the store refuses any read or write outside the current view
(`StoreError::OutsideView`) and any work with no view at all (`StoreError::NoKeyView`). Compaction and
recovery run under a view that covers every realm. This is a second barrier behind the realm in the key: a
routing mistake fails the statement rather than returning another tenant's rows.

## In the source

| What | Where |
|---|---|
| The record format and its readers | [`crates/engram-store/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/record.rs) (`Record`, `RecordWalk`, `get_property`) |
| Column blocks | [`crates/engram-store/src/columnar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/columnar.rs) |
| Sealing, chunks and the directory | [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs) (`AtRest`, `CHUNK_RECORDS_ABOVE`), [`crates/engram-crypto/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/lib.rs) (`CHUNK_LEN`, `SealedBytes`) |
| Key views | [`crates/engram-store/src/key_view.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_view.rs) (`KeyView`) |
| Tests | [`crates/engram-store/tests/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/record.rs), [`crates/engram-store/tests/columnar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/columnar.rs), [`crates/engram-store/tests/encryption_at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/encryption_at_rest.rs), [`crates/engram-store/tests/a_wide_records_properties_are_read_from_its_chunks.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_wide_records_properties_are_read_from_its_chunks.rs) |
