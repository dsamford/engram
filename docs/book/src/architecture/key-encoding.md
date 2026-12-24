# Key encoding and on-disk formats

Every row in Engram has a key that sorts, byte by byte, in the order the engine wants to read rows. This page
gives the byte layout of keys and property values, with a key decoded by hand. Read it if you work on the
storage layer, inspect files, or want to know why a traversal is a range scan.

The layouts are frozen: changing one would make existing data unreadable. The decision record is
[ADR-001](../development/adr-001-on-disk-formats.md).

## The key

```text
realm:u32 │ namespace:u32 │ KIND:u8 │ partition:u32 │ body │ !commit_ts:u64
└──────────────── 13-byte prefix ────────────────┘   varies  └─ 8 bytes ─┘
```

| Part | Meaning |
|---|---|
| `realm` | the tenant |
| `namespace` | a graph within the tenant |
| `KIND` | what sort of row this is |
| `partition` | a shard of the graph. A graph today uses partition 0 |
| `body` | depends on the KIND: a node id, an adjacency entry, a dictionary name |
| `!commit_ts` | the commit timestamp with every bit flipped |

All integers in a key are big-endian, so comparing bytes compares numbers.

### Where the timestamp is kept

The timestamp part belongs to the encoding, and `encode_key` and `split_key` write and read it. The store
itself does not repeat a key once per version. It keeps the **logical key**, which is everything before the
timestamp, once, with a chain of versions beside it, oldest first. Segment files are laid out the same way
([Segment files](./paged-mode-reads.md#the-segment-file)), and the commit log carries the timestamp in its
record header.

In the encoded form, the flipped timestamp puts the newest version of a key first. The store reads its chain
from the newest end, which gives the same order: the first version at or below a read's timestamp is the
answer.

### A key decoded by hand

This is the full tuple, timestamp included, for the current version of node 42's record, in realm 1, namespace
1, committed at timestamp 1000:

```text
00 00 00 01   00 00 00 01   01   00 00 00 00   00 00 00 00 00 00 00 2A   FF FF FF FF FF FF FC 17
```

| Bytes | Field | Decoding |
|---|---|---|
| `00 00 00 01` | realm | 1 |
| `00 00 00 01` | namespace | 1 |
| `01` | KIND | `NODE` |
| `00 00 00 00` | partition | 0 |
| `00 00 00 00 00 00 00 2A` | body | node id 0x2A = 42 |
| `FF FF FF FF FF FF FC 17` | `!commit_ts` | flip every bit: `00 00 00 00 00 00 03 E8` = 1000 |

A later commit at 1001 ends in `... FC 16`, which sorts before `... FC 17`. The newer version comes first.

And this is the outgoing half of relationship 5, of type 9, from node 42 to node 99 (logical key only):

```text
00 00 00 01   00 00 00 01   05   00 00 00 00   4F   00 00 00 00 00 00 00 2A   00 00 00 09   00 00 00 00 00 00 00 63   00 00 00 00 00 00 00 05
realm 1       namespace 1   INDEX_ENTRY        'O'  source 42                 type 9        target 99                 relationship 5
```

To list every type-9 relationship out of node 42, scan the keys that start with everything up to and including
the type. They are next to each other, sorted by target. That is why Engram needs no separate adjacency
structure on disk.

## The rows of a graph

A graph writes four main kinds of row. In the index kind, the first byte of the body names a family.

| KIND | Body | Row |
|---|---|---|
| `NODE` 0x01 | `node:u64` | a node's record |
| `EDGE` 0x02 | `rel:u64` | a relationship's record |
| `INDEX_ENTRY` 0x05 | `'L' │ label:u32 │ node:u64` | the node carries the label |
| | `'O' │ source:u64 │ type:u32 │ target:u64 │ rel:u64` | outgoing half of a relationship |
| | `'I' │ target:u64 │ type:u32 │ source:u64 │ rel:u64` | incoming half |
| | `'G' │ node:u64` | [guard row](./write-path-commit.md#guard-rows) |
| | `'U' │ constraint digest:8 │ value digest:16` | [uniqueness marker](./indexes.md#constraint-markers) |
| | `'X' │ identity digest:16` | an imported element id, pointing to its node |
| | `'Y' │ node:u64` | a node's imported element id |
| `KV` 0x07 | text | the dictionary of names, id counters, and index and constraint definitions |

Adjacency, label and guard rows have empty values. Everything they say is in the key.

`INDEX_ENTRY` holds adjacency because the graph's rows share one partition of index rows. The KIND `ADJACENCY`
(0x04) is used only by lower-level primitives of `engram-store` that no server path calls.

The diagram shows how the start of a key narrows a scan. Each step down is a longer prefix, and a smaller
range of rows.

```mermaid
flowchart TD
    R["realm: one tenant"] --> N["+ namespace: one graph"]
    N --> K["+ KIND: one sort of row"]
    K --> F["+ 'O': outgoing relationships"]
    F --> S["+ node: of one node"]
    S --> T["+ type: of one type"]
    T --> D["+ target: to one node"]
```

## What the order gives

| Property | Because |
|---|---|
| A tenant's data is one contiguous range | `realm` comes first |
| A tenant can be dropped by range | the same |
| Every relationship of one type from one node is one range | the adjacency body starts with node, then type |
| Newer versions come before older ones | the timestamp is flipped in the encoded form, and the store reads a chain from its newest end |
| Encryption needs no record of which key sealed a row | the realm and namespace in the key name it |
| A sealed value cannot be moved to another row | the logical key is part of what its encryption authenticates |

### Realm first

The tenant prefix is the isolation boundary, so a scan stays inside one tenant by construction. The realm a
row is filed under is also the realm its sealed value authenticates. A value moved under another tenant's rows
opens under no key.

**No encryption key is derived from the prefix.** Each tenant's keys are random and kept wrapped in a key
table. A key that could be computed again could never be destroyed, and destroying a tenant's keys is how its
data is [shredded](../using/encryption-deletion.md#deleting-a-tenant).

Putting the tenant first also decides a conflict with spatial data. A space-filling curve can keep nearby
places together within one tenant's partition, and never across tenants.

## The KIND registry

The KIND is one byte. Its values are divided into blocks whose limits are frozen.

| Range | Block |
|---|---|
| `0x00` | invalid. A zeroed byte is the likeliest corruption |
| `0x01` to `0x3F` | core |
| `0x40` to `0x7F` | reserved |
| `0x80` to `0xBF` | protected: only sealed values are accepted |
| `0xC0` to `0xFE` | extension |
| `0xFF` | escape: the real kind is a `u16` at the start of the body. Nothing uses it yet |

**Protection is a range check.** `Kind::is_protected` tests the block and not a list of names. A build that
meets an unknown kind in the protected block still refuses to store plaintext there.

**Bodies are decoded by registration.** `split_key` returns the body as bytes, and a `KindRegistry` maps a
KIND to its decoder. A new KIND therefore needs no change to the key codec. The registry keeps three failures
apart, because each needs a different response:

| Outcome | Means |
|---|---|
| `Unregistered` | this build does not know the kind. Newer data |
| `Corrupt` | the decoder rejected the bytes |
| `Trailing` | the decoder used fewer bytes than the body has. The decoder is wrong |

`INDEX_DEF` (0x06) is reserved and unused. Index definitions are `KV` rows whose body starts with `idx:`.

## No property value in a key

> A user's property value never appears in a sorted key position.

A sorted plaintext value gives away its order to anyone who holds the disk, whatever encrypts the rest. So a
property value cannot become a key component. Only types that implement the `Structural` trait can, and that
trait is sealed inside `engram-key`: realm, namespace, partition, entity id, cell id and blind index tag.

Two cases need a value's equality in a key, and use a digest:

- a uniqueness marker holds a digest of the value, keyed by the graph's key when the store is encrypted;
- a searchable encrypted property is found by a **blind tag**, a 16-byte keyed hash. It reveals which rows
  hold equal values, and nothing about their order.

`cargo xtask hygiene` checks the rule in both directions. It compiles programs that break it and requires each
to fail for the right reason, and compiles correct programs and requires them to build.

### Variable-length and fixed-width components

- A variable-length component is escaped: `0x00` becomes `0x00 0xFF`, and the component ends with `0x00 0x01`.
  A shorter value then always sorts before a longer one that extends it. No key uses this today. It exists
  because an escape cannot be added once data exists.
- A cell id of a space-filling curve is written as it is. Escaping would destroy the ordering that makes it
  useful.

## Value tags

A property value starts with a one-byte tag. All integers in values are **little-endian**, unlike keys. Values
are never sorted, and the difference makes an encoder that mixes the two fail its tests at once.

| Range | Block | Assigned |
|---|---|---|
| `0x00` | invalid | |
| `0x01` to `0x3F` | core | `NULL` 01, `BOOL` 02, `INT64` 03, `FLOAT64` 04, `STRING` 05, `BYTES` 06, `LIST` 07, `LIST_TEMPORAL` 08, `DATE` 10, `TIME` 11, `LOCAL_TIME` 12, `DATETIME_OFFSET` 13, `DATETIME_ZONE_ID` 14, `LOCAL_DATETIME` 15, `DURATION` 16 |
| `0x40` to `0x6F` | reserved | |
| `0x70` to `0x9F` | spatial | `POINT_2D` 70, `POINT_3D` 71 |
| `0xA0` to `0xCF` | vector | `VECTOR_F32` A0, `VECTOR_F64` A1, `VECTOR_I8` A2, `VECTOR_I16` A3, `VECTOR_I32` A4, `VECTOR_I64` A5, `MATRIX_F16` A6, `MATRIX_I8` A7, `MATRIX_BIN` A8, `SPARSE_F32` A9 |
| `0xD0` to `0xFE` | extension | an encrypted property, D0 |
| `0xFF` | escape | the real tag is a `u16` after it. Nothing uses it yet |

### Skipping a value

A reader can step over any value, known or not, from its first few bytes:

| Shape | Length after the tag | Tags |
|---|---|---|
| Fixed | `NULL` 0, `BOOL` 1, `INT64`, `FLOAT64`, `DATE` and `LOCAL_TIME` 8, `TIME` and `LOCAL_DATETIME` 12, `DATETIME_OFFSET` 16, `POINT_2D` 20, `DURATION` and `POINT_3D` 28 | those named |
| List | `count:u32`, one element tag, then the packed fixed-width elements | `LIST` |
| Escaped | `real tag:u16`, `length:u32`, then that many bytes | `0xFF` |
| Length-prefixed | `length:u32`, then that many bytes | every other valid tag, **including ones not yet assigned** |

The last row is what lets an old build read a new build's records. It has a price: a new fixed-width tag can
no longer be added, because existing readers would look for a length. Every new type is length-prefixed.

### Points and vectors

A 2D point and a two-dimensional vector can have the same bytes, and only the tag tells them apart. They sit
in different blocks so that an unassigned tag of one can never be taken for the other.

A 2D point is `srid:u32 │ x:f64 │ y:f64`, 20 bytes. A 3D point adds `z:f64`, 28 bytes. The coordinate system
id is part of the value, because the same `(x, y)` means different places in different systems.

### Null is a tag

The format can tell a stored null from an absent property. Cypher does not use the difference: setting a
property to null removes it. The format keeps it because the information could not be recovered later.

## How the layouts stay frozen

- Golden tests compare encoded keys, both registries, point payloads and the commit log's hash rule against
  bytes written out in the test.
- Order is tested as order. A round-trip test would pass an encoding that sorts wrongly.
- Fuzz targets decode crafted keys and values, starting from seeds made from real encodings.

The commit log and segment files have their own formats: see [The log's format](./commit-log-format.md) and
[The segment file](./paged-mode-reads.md#the-segment-file).

## In the source

| What | Where |
|---|---|
| The key tuple, escaping, `Structural` | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs) (`KeyPrefix`, `encode_key`, `split_key`, `encode_var_bytes`) |
| KINDs and the registry | [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs) (`Kind`, `KindBlock`, `KindRegistry`) |
| Value tags and the skip rule | [`crates/engram-key/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/value.rs) (`Tag`, `payload_shape`, `skip_value`) |
| Row families | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`membership_row`, `adjacency_row`, `guard_row`), [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) (`marker_body`), [`crates/engram-graph/src/identity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity.rs) |
| Golden and order tests | [`crates/engram-key/tests/encoding.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/encoding.rs), [`crates/engram-key/tests/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/value.rs), [`crates/engram-key/tests/dispatch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/dispatch.rs) |
