# Reading a paged segment

This page follows a read into a segment file: how one key is found, how many keys are gathered, and how a scan
of any length keeps a fixed amount in memory. It also gives the file's byte layout. It is a detail page of
[paged mode](./paged-mode.md).

## Reading one key

The diagram follows one key in one segment:

```mermaid
sequenceDiagram
    participant Q as query
    participant S as segment
    participant C as block cache
    participant D as seg file
    Q->>S: key at a snapshot
    S->>S: outside first..last key? not here
    S->>S: filter says no? not here
    S->>S: binary search the sparse index
    S->>C: block at this offset?
    alt not cached
        C->>D: read the block, 16 KiB
        D-->>C: bytes
        C->>C: check its hash
    end
    C-->>S: block
    S->>S: search the block
    S-->>Q: the value
```

The store asks its segments newest first until one holds the key. Between two full compactions, each segment
holds writes from all over the key space, so nearly every key falls inside nearly every segment's range. The
**key filter** answers for most of them. A segment that does not hold the key costs one probe of a 32-byte
filter block. About one time in a hundred the filter cannot rule the key out, and a block is read for nothing.

A segment without a filter is skipped only when the key is outside its first and last keys.

### The filter

The filter is a split-block Bloom filter with 10 bits a key. It is stored in the file next to the index and
covered by the same hash, so opening a segment verifies it. Each segment that is written builds its own filter
from the keys it holds, so a row that compaction drops leaves no trace. The filter reveals nothing the file
does not already show: keys are stored in the clear, and only values are encrypted.

## Reading many keys

`Store::get_many_with` reads a list of keys with one open block per segment. When the keys are sorted, all the
rows of a block are read together. The cache is then asked once per **block** and not once per key, which is
most of the cost when the block is already in memory. Unsorted keys give the same answer without that saving.

## Scanning a range

A scan covers a label's members, a count, a build of an index, or every node.

**The simple case.** When the tail is empty and one paged segment holds the range, blocks are streamed one
after another.

**The general case.** When the tail holds anything, or several segments are involved, they have to be merged.
The scan does that one **window** at a time:

1. A window ends where some segment's next 64 blocks end, at the nearest such edge.
2. The rows in the window are read from each source and merged in key order. Each key gives only the one
   version the scan's time selects.
3. The rows are handed to the reader, and the window is freed before the next one is read.

What this guarantees:

| | |
|---|---|
| Memory | at most one window of each segment, about a megabyte of 16 KiB blocks each, however long the range is |
| A key with thousands of versions | costs one version in the window |
| The tail | its rows are copied one shard at a time, at most 65,536 a window. No writer waits for the scan |
| Consistency | the scan pins its start time, so no compaction removes a version it still has to read. A seal or a compaction between two steps makes it read that window again |
| Many tenants | a segment finds the blocks that hold the range directly. A short scan does not pay for other tenants' blocks |
| Stopping early | a scan whose reader has enough stops inside the current window |

`--no-tail-copyout` makes a window borrow the tail's rows under every shard's latch instead, which holds
writers out for that window. It exists for comparison.

A long scan also delays a [history purge](./commit-log-retention.md#a-purge-is-not-forgotten) that was asked
after the scan began.

## Column reads

A **column read** takes one property's value from every row of a range, for example to aggregate a label or
build a vector index. A segment file has no columns, so the read goes over the rows a window at a time. It
decodes the one property and lets the window go. The first window is one block, and each next one is twice as
large, up to 64.

- **A read with a budget returns nothing until it is sure to stay within it.** When a label's range is too
  wide, or the values it holds pass the statement's share of memory, the caller reads the members one by one
  instead. The statement is not refused.
- **It checks for a stop** at every window and every 1,024 rows. A statement's read ends with the statement. A
  build ends with its statement, or when the server tells builds to stop.
- Resident segments are read the same way when a store has two or more segments, because an older segment's
  row can sit beside a newer segment's column block.

## How corruption shows

Every block carries a BLAKE3 hash, and it is checked when the block is read from the file. A damaged block
makes the read that needs it fail. It never gives a wrong answer. If the start itself reads the block, for
example to warm a table, the server ends with an error that names the segment and the offset. There is no
background scan of the files. A [missing file](./paged-mode-files.md#the-files) is a different case: nothing
checks for it.

| Checked | When |
|---|---|
| The footer and the sparse index | when the segment opens |
| A block | each time it is read from the file |

In a store encrypted at rest these hashes are keyed. A block that someone changed and hashed again without the
keys fails like a damaged one, and a file written without the keys does not open.

## The segment file

All integers here are little-endian. A `varint` is unsigned LEB128.

```text
data block │ hash:32 │ data block │ hash:32 │ ... │ index region │ footer
```

**A data block** holds entries in key order. A block is closed once it reaches 16 KiB, so a block holding one
wide value is as wide as that value.

```text
key_len:varint │ logical key │ version count:varint │ versions, oldest first
version: commit_ts:u64 │ flags:u8 │ value_len:varint │ value     (length and value only if bit 0 is set)
```

| Flag bit | Means |
|---|---|
| 0 | has a value. Clear for a tombstone |
| 1 | sealed by the caller, as protected kinds are |
| 2 | encrypted at rest by the store |

**The index region** holds the number of blocks, then each block's first key, offset and length, then the
greatest key in the file, then the key filter if there is one.

**The footer** is 136 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | offset of the index region |
| 8 | 8 | its length |
| 16 | 8 | the segment's sequence number |
| 24 | 8 | number of keys |
| 32 | 8 | the newest commit timestamp covered |
| 40 | 8 | number of tombstones |
| 48 | 8 | number of versions |
| 56 | 32 | hash of the index region |
| 88 | 4 | flags: 1 when the hashes are keyed, 2 when the newest commit covers everything a compaction merged |
| 92 | 4 | format version, 5 |
| 96 | 8 | the bytes `ENGRSEG1` |
| 104 | 32 | hash of the footer |

Each hash also covers its place: a block's hash includes the segment's number and the block's offset. A block
moved within a file or taken from another file does not verify.

**Older formats.** Formats 2, 3 and 4 are still read by a store that is not encrypted. Their files carry no
hash of the index. Compaction rewrites them in format 5.

## Counters

`engram_store_span_windows_total` and `engram_store_column_windows_total` count the windows that scans and
column reads walked. The counters line carries them as `span_windows` and `column_windows`, with
`span_window_rows_max` and `column_window_rows_max`, the most rows one window held. See
[Storage reads](../reference/observability.md#block-cache-and-storage-reads).

## In the source

| What | Where |
|---|---|
| Point reads and spans | [`crates/engram-store/src/paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/paged.rs) (`PagedSegment`) |
| The filter | [`crates/engram-store/src/key_filter.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_filter.rs) (`KeyFilter`, `BITS_PER_KEY`, `MAX_KEYS`) |
| The format | [`crates/engram-store/src/sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs) (`SegmentWriter`, `encode_entry`, `FOOTER_LEN_V5`, `SstError`) |
| Windows and gathers | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`SPAN_WINDOW_BLOCKS`, `Store::for_each_span`, `Store::get_many_with`) |
| Tests | [`crates/engram-store/tests/a_point_read_touches_only_the_segments_that_hold_its_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_point_read_touches_only_the_segments_that_hold_its_key.rs), [`crates/engram-store/tests/a_span_walk_holds_a_window_of_its_span.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_span_walk_holds_a_window_of_its_span.rs), [`crates/engram-store/tests/a_column_scan_holds_a_window_of_its_span.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_column_scan_holds_a_window_of_its_span.rs), [`crates/engram-store/tests/a_file_a_keyless_writer_changed_is_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_file_a_keyless_writer_changed_is_refused.rs) |
