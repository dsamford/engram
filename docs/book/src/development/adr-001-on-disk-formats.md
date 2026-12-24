# ADR-001: On-disk formats

This record freezes the key encoding, the value tags and the commit log's hash
rule. It says what is fixed and why.
[Key encoding and on-disk formats](../architecture/key-encoding.md) explains the
same formats as working material.

**Status:** accepted, frozen.
**Date:** 2026-08-19.

## Context

The key encoding is the on-disk format. A mistake in it cannot be fixed once data
exists. Several properties of the engine follow from its shape:

- the realm at the front of the key is the isolation boundary between tenants,
  and names the realm a sealed value belongs to;
- the namespace component is how one realm holds several graphs;
- the partition before the entity id makes a partition one contiguous range;
- the kind byte lets the storage layer refuse a protected property in plaintext.

## Decision 1: the key tuple

```text
realm:u32 | namespace:u32 | KIND:u8 | partition:u32 | <body> | !commit_ts:u64
```

The prefix is 13 bytes and the timestamp 8.

- **Byte order is logical order**, for every pair of keys. Every fixed-width
  integer is big-endian. Ordering tests assert this; a round-trip test would
  pass for an encoding with no order at all.
- **`commit_ts` is inverted**, so a newer version sorts first and a point read is
  the head of a prefix scan. A test proves it holds when the clock moves
  backwards.
- **The realm comes first.** This puts tenant locality ahead of spatial
  locality: a space-filling curve is contiguous within one tenant's partition and
  never across tenants. That cost is accepted.

**How the store applies it.** `encode_key` and `split_key` implement the whole
tuple, and the golden test pins it. The store does not write a key once for
each version. It keeps the tuple without `commit_ts` once, the *logical key*,
with a chain of versions beside it, oldest first, each with its own timestamp.
Segment files have the same shape. The commit log holds the timestamp in its
record header. So no file on disk holds an inverted timestamp, and a point read
takes the newest visible version from the chain. See
[Where the timestamp is kept](../architecture/key-encoding.md#where-the-timestamp-is-kept).

## Decision 2: the kind registry

One byte says what a key is. Its values are allotted in frozen blocks:

| range | block |
|---|---|
| `0x00` | invalid |
| `0x01`–`0x3F` | core |
| `0x40`–`0x7F` | reserved for core |
| `0x80`–`0xBF` | **protected** |
| `0xC0`–`0xFE` | extension |
| `0xFF` | escape: the real kind is a `u16` at the head of the body |

- **`Kind::is_protected` is a range check, not a list.** It answers for a kind
  this build has never seen: an unknown byte in the protected block is
  protected. The other default would let a newer writer's protected data be
  treated as plain by an older build.
- **Bodies are decoded by dispatch** (`KindRegistry`), never inside the codec.
  `split_key` returns the body as bytes, so a new kind does not touch the frozen
  code. The registry tells three failures apart: `Unregistered` is a newer
  format, `Corrupt` is damage, and `Trailing` is a decoder that is wrong about
  its own format.

## Decision 3: no property value in a key

> A user property value must never appear in a sort-ordered key position.

A log-structured store sorts by key. A value placed in a key would be
order-preserving encryption, open to a sorting attack.

The rule is a type. Only a `Structural` value can be a key component, and the
trait is sealed inside `engram-key`. `cargo xtask hygiene` compiles a program
that breaks the rule, requires it to fail for that reason, and requires a
legitimate program to build.

- A `CellId<N>`, a spatial cell id, is written **unescaped**, because a Z-order or
  Hilbert id carries its locality in its exact bits.
- A `BlindTag`, the 16-byte keyed hash a searchable encrypted column is found by,
  may be a key component. Its order says nothing about the plaintext's order. It
  reveals equality, which the column's mode declares.
- Variable-length parts are escaped (`0x00` becomes `0x00 0xFF`, and `0x00 0x01`
  ends the part). The rule is defined and tested although no current key part
  needs it, because escaping cannot be introduced once data exists.

## Decision 4: value tags

A second one-byte registry names the type of a stored property value:

| range | block |
|---|---|
| `0x00` | invalid |
| `0x01`–`0x3F` | core scalars and containers |
| `0x40`–`0x6F` | reserved for core |
| `0x70`–`0x9F` | spatial and other fixed layouts |
| `0xA0`–`0xCF` | vectors and other numeric arrays |
| `0xD0`–`0xFE` | extension |
| `0xFF` | escape: a `u16` tag, then a `u32` length |

- **A reader can step over a value it does not know.** A payload's length follows
  from its tag, from a `u32` length right after the tag, or, for a list, from its
  count and element tag. An unknown tag in any valid block has a length prefix.
  The cost: **new fixed-width tags could be assigned only before any reader
  shipped. Every type added since then is length-prefixed.**
- **A point is not a vector.** A 2-D point and a two-element vector can hold the
  same numbers. Different blocks keep a coordinate from being read as an
  embedding.
- **Point payloads are fixed.** 2-D is `srid:u32 | x:f64 | y:f64`, 20 bytes; 3-D
  adds `z:f64`, 28 bytes. The SRID is part of the value, because the same `x` and
  `y` name different places under 4326 and 7203.
- **Values are little-endian and keys are big-endian.** Values are never sorted.
  Reusing the key encoder for a value fails a golden test at once.
- **`NULL` is a tag**, distinct from an absent property, so the difference is kept
  on disk.
- **Type counts use the same tags.** The per-tag histogram counts an unknown tag
  by its own byte.

## Decision 5: the commit log's hash rule

```text
payload_digest = BLAKE3(payload_len || payload)
hash           = BLAKE3(prev_hash || seq || header || payload_digest)
genesis        = BLAKE3("engram-log-v1-genesis")
```

`payload_len` and `seq` are big-endian `u64`.

There are two hashes because the chain makes the log latch the point where every
write is serialised. A writer computes the payload's digest, the bulk of the
work, before it takes the latch, and only a short input of fixed size is hashed
inside. A log written under any other rule does not verify.

## Consequences

- **Golden byte tests pin the formats.** A change to a layout is a visible diff
  and a failing test.
- **Index definitions do not use their reserved kind.** `INDEX_DEF` (`0x06`) is
  reserved, but the engine writes each index definition as a `KV` (`0x07`) entry
  whose body begins `idx:`, holding the definition as JSON text. A reader skips
  an index type it does not know, so an older build opens a catalogue a newer one
  wrote. Moving the definitions would be a format migration.
- **An index entry's payload never moves into its key.** `INDEX_ENTRY` inherits
  Decision 3.
- **No key is derived from the tenant prefix.** Each tenant's keys are random and
  kept wrapped in a key table, because a key that can be derived again cannot be
  destroyed. `derive_dek` exists only for tests and the simulation. See
  [Key encoding](../architecture/key-encoding.md#realm-first).

## In the source

| What | Where |
|---|---|
| `KeyPrefix`, `encode_key`, `split_key`, `Structural`, `CellId`, `BlindTag`, `encode_var_bytes` | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs) |
| `Kind`, `is_protected`, `KindRegistry` | [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs) |
| `Tag`, `payload_shape`, `skip_value`, `TagHistogram` | [`crates/engram-key/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/value.rs) |
| `payload_digest`, `chain_hash` | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) |
| `GOLDEN_the_encoded_bytes_are_frozen` | [`crates/engram-key/tests/encoding.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/encoding.rs) |
| `GOLDEN_point2d_payload_is_exactly_20_bytes` | [`crates/engram-key/tests/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/value.rs) |
| `GOLDEN_the_hash_rule_is_frozen` | [`crates/engram-log/tests/chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/chain.rs) |
| index definitions, `scan_range_indexes` | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs) |
