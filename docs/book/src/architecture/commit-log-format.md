# The log's format

This page gives the bytes of `engram.wal`: the file header, a record, the hash chain, and the beacons an
encrypted store adds. Read it to inspect a log file or to change the code that writes one. It is a detail page
of [the commit log](./commit-log.md).

All integers in the log are big-endian.

## The file

The file is a header, then records, then zeros:

```mermaid
flowchart LR
    H["header, 64 bytes"] --> R0["record"]
    R0 --> R1["record"]
    R1 --> R2["last record"]
    R2 --> Z["zeros written ahead"]
```

### The header

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | the bytes `ENGRWAL1` |
| 8 | 4 | format version |
| 12 | 8 | `first_seq`: the sequence of the first record in this file |
| 20 | 32 | `prev_hash`: the chain hash just before that record |
| 52 | 8 | history floor: a commit timestamp, or 0 |
| 60 | 4 | reserved, 0 |

A new log starts like this:

```text
00000000: 454e 4752 5741 4c31 0000 0002 0000 0000  ENGRWAL1........
00000010: 0000 0000 114b bb63 f1fd 971c 8735 92bd  .....K.c.....5..
00000020: 6483 b998 fea7 d0db 04e8 5770 29c5 c80b  d.........Wp)...
00000030: 844c 1b8e 0000 0000 0000 0000 0000 0000  .L..............
```

The version is 2, `first_seq` is 0, and `prev_hash` is the genesis hash that begins at offset 0x14.

`first_seq` and `prev_hash` together are the file's **anchor**. A file that was never shortened is anchored at
sequence 0 and the genesis hash. A [checkpoint](./commit-log-retention.md#checkpoints) drops old records and
writes a new anchor, so the records that remain can still be checked.

### Versions

| Version | Means |
|---|---|
| 1 | the first format. Read as it is, and stamped 2 when opened for writing |
| 2 | a record may carry the `continues` bit. What a new log is stamped |
| 3 | the header carries a history floor. Written only by a [history purge](./commit-log-retention.md#history-purges) |

A build refuses a version newer than it knows, and does not touch the file. A file that is not an Engram log
is refused in the same way:

<!-- quoted from the source -->
```text
not an engram WAL (expected magic …, found …) — refusing to touch it
```

## A record

| Size | Field |
|---|---|
| 8 | `seq`: position in the log, counting from 0 with no gaps |
| 22 | the routing header, below |
| 4 | payload length |
| varies | the payload |
| 32 | the record's hash |

### The routing header

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | realm |
| 4 | 4 | namespace |
| 8 | 1 | KIND |
| 9 | 4 | partition |
| 13 | 1 | operation: put or delete. Its high bit is `continues` |
| 14 | 8 | commit timestamp |

### The payload

```text
body_len:u32 │ body │ value
```

The body is the key's body. The key's prefix is already in the header. A delete has no value. The top bit of
`body_len` says that the value is encrypted at rest.

### The `continues` bit

A commit that writes several rows writes one record for each. They share a timestamp and sit next to each
other. Every one but the last sets `continues`, which says that more of the commit follows.

A crash can leave only the first few records of a commit on disk, and those records form a valid chain. The
bit is how recovery knows the commit is incomplete. It then drops all of it. The bit is inside the header, so
the hash covers it.

## The hash chain

```text
genesis        = BLAKE3("engram-log-v1-genesis")
payload_digest = BLAKE3(payload_len:u64 ‖ payload)
hash           = BLAKE3(previous hash ‖ seq ‖ header ‖ payload_digest)
```

There are two hashes so that the expensive one can be computed early. A writer hashes its payload before it
takes the log latch. Inside the latch, which every write must pass through one at a time, only the second hash
is left, over a few fixed-size fields.

The payload's length is hashed before the payload, so two different splits of the same bytes cannot give the
same digest. A golden test holds the rule to fixed bytes.

## Beacons

The chain uses no key, so someone who can write the file could change a record and recompute every hash after
it. A store encrypted at rest closes that gap with **beacons**.

A beacon is a record like any other, whose payload is:

| Size | Field |
|---|---|
| 8 | the bytes `ENGRBCN1` |
| 1 | kind: 1 for a batch, 2 for an adoption |
| 8 | the number of records before it |
| 32 | a keyed MAC over the kind, that number, and the chain hash there |

- The log appends a **batch** beacon each time it makes records durable, after them and in the same sync. No
  record is acknowledged before a beacon covers it.
- An **adoption** beacon is written by the start that turns encryption on for a directory that held plaintext.
  Only records it covers may hold a plaintext value.
- The key is the store's integrity key, which the file does not hold.
- A beacon carries KIND `LOG_BEACON` under a namespace no graph has (`0xFFFFFFFD`), so no change feed reports
  one and replay skips it.
- An empty log of an encrypted store begins with a beacon.

## Space written ahead

The file runs on past its last record. The log writes zeros ahead of its end and appends into them.

| When | How much |
|---|---|
| On opening, or after a rotation | 256 KiB |
| When less than a quarter of the last step is left | twice the last step, up to 8 MiB |

This lets a commit use a data-only sync (`fdatasync`). A sync after an append that grows the file must also
record the new size, which costs more. The zeros are really written, because on XFS and ext4 only blocks that
were written give the cheaper sync. If an append runs past the zeros, the sync on Linux still records the new
size, so no guarantee depends on the space. Creating, opening and rotating the file use a full sync.

**The file's size therefore does not say how much log it holds.** `Wal::logical_len` finds where the last
valid record ends.

## In the source

| What | Where |
|---|---|
| Header, records, chain, beacons, space ahead | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) (`Wal`, `WalAnchor`, `RoutingHeader`, `payload_digest`, `BeaconKind`, `WAL_PREALLOC_FIRST`) |
| The payload | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::log_payload`) |
| Tests | [`crates/engram-log/tests/chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/chain.rs) (the frozen hash rule), [`crates/engram-log/tests/a_beacon_is_checked_only_over_a_chain_its_records_hash_to.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/a_beacon_is_checked_only_over_a_chain_its_records_hash_to.rs), [`crates/engram-log/tests/no_payload_byte_reaches_the_plaintext_header.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/no_payload_byte_reaches_the_plaintext_header.rs), [`crates/engram-store/tests/a_wal_writes_zeroed_space_ahead_of_its_end.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_wal_writes_zeroed_space_ahead_of_its_end.rs) |
