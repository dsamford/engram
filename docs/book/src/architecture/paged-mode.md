# Paged mode

Paged mode serves a graph that is **larger than memory**. Sealed segments are written to files and read a
block at a time through a bounded cache. The part of the data you use, and not all of it, decides how much
memory you need. Use it when the graph does not fit in RAM, or when a restart must not replay the whole
history.

```sh
engram-server 127.0.0.1:7687 --paged-dir ./paged --paged-cache-mb 8192
```

## The short version

- Writes go to `engram.wal` and the tail, exactly as with `--data-dir`. An acknowledged write is on disk.
- A sealed segment is **spilled** to a `seg-*.seg` file, and the log is shortened behind it.
- A read finds the one block that can hold a key and gets it from the **block cache**, or from the file.
- **Compaction** merges segment files in the background, at a limited write rate.
- **Sidecar** files keep indexes and adjacency tables across a restart, so the next start does not rebuild
  them.

The diagram shows where data is written and read:

```mermaid
flowchart LR
    W["writes"] --> L[("engram.wal")]
    W --> T["tail"]
    T -->|seal| S["segment in memory"]
    S -->|spill| F[("seg-*.seg")]
    F -->|compaction| F
    F -->|block read| C["block cache"]
    C --> R["queries"]
    T --> R
    F -.->|adopted at start| X[("sidecars")]
    X -.-> R
```

`--paged-dir` and `--data-dir` cannot be used together. They are two layouts of a directory, with the same
durability.

## What a segment keeps in memory

| Part | Size |
|---|---|
| The footer | 136 bytes |
| A sparse index: the first key of each block, and where the block is | one entry per 16 KiB of data |
| A key filter | about 10 bits a key: about 1.25 MB for a segment of a million keys. None for a segment of more than 8,388,608 keys |

Everything else is read when it is needed.

## What it costs

| | |
|---|---|
| Durability | one data sync per group commit, as with `--data-dir` |
| Point reads | a cache miss is a file read and a hash check |
| History | the log holds only what is not in a segment file. A crash replays it. It cannot be used to restore to an arbitrary time in the past |
| Compaction | rewrites large files, and also builds adjacency tables and label memberships |

## The detail pages

| Page | Answers |
|---|---|
| [Reading a paged segment](./paged-mode-reads.md) | How is a key found? What are the bytes of a segment file? How much memory does a scan hold? |
| [The block cache](./paged-mode-cache.md) | What stays in memory? What happens under memory pressure? How big should the cache be? |
| [Spilling, compaction and checkpoints](./paged-mode-spill-compaction.md) | When are files written? What does `CALL engram.checkpoint()` do? How is compaction kept from slowing writes? |
| [Files, the log and its matching](./paged-mode-files.md) | What is each file in the directory? Can the log live on another disk? What if the log is lost? |
| [Sidecars](./paged-mode-sidecars.md) | Which indexes survive a restart? When is a sidecar refused? |
| [The derived sidecar](./paged-mode-derived-sidecar.md) | How are adjacency tables and memberships kept across a restart? |

## Reading the memory line

The server prints a memory line when any of its figures moves by more than 64 MiB. It is one line in the log,
wrapped here:

```text
[engram-server] t=<ms> memory: cache <resident>/<budget> MB, adjacency <MB> MB in <n> table(s) (<MB> MB allocated),
memberships <MB> MB in <n> label(s), range indexes <MB> MB in <n> index(es),
property columns <MB> MB in <n> column(s), building <MB> MB in <n> build(s) (measured <MB> MB),
statements <MB> MB in <n> (largest <MB> MB), results <MB> MB, transactions <MB> MB in <n>; rss <MB> MB,
unattributed <MB> MB
```

- **`cache` at its budget** is normal. It is a cache.
- **`adjacency` larger than everything else** means more cache will not help. The adjacency tables are your
  memory: see [Derived structures](./derived-structures.md).
- **`unattributed`** is `rss` less the cache and every structure listed before it. If it keeps growing,
  investigate. `rss` is the figure the memory ceiling is compared with: the resident set on Linux, the private
  commit on Windows, the physical footprint on macOS.

[Observability](../reference/observability-logs.md#memory) describes every field.

## In the source

| What | Where |
|---|---|
| The segment reader and the cache | [`crates/engram-store/src/paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/paged.rs) (`PagedSegment`, `BlockCache`) |
| The file format | [`crates/engram-store/src/sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs) |
| Compaction to files | [`crates/engram-store/src/compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/compact_paged.rs) |
| Opening a paged directory | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::open_paged_dir_with_wal_opts`) |
| Tests | [`crates/engram-store/tests/paged_wal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/paged_wal.rs), [`crates/engram-store/tests/compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/compact_paged.rs) |
