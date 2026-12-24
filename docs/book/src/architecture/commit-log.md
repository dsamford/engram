# The commit log

The commit log is the ordered record of every committed write. It is what makes a write survive a crash. It
also feeds [change feeds](../reference/procedures-change-feed.md), backups and the replication primitives.
This page gives the short version and points to the details. [Durability and recovery](../using/durability.md)
is the operator's view.

## The short version

- Each committed row is one **record**: a small plaintext header, then a payload the log never interprets.
- Each record holds a hash of the record before it. A changed, missing or reordered record is found by
  checking the chain.
- With `--data-dir`, the file `engram.wal` holds the whole history. With `--paged-dir`, it holds what is not
  yet in a segment file.
- At a start, the store checks the log and replays it into memory. It stops at the first record that fails its
  check and removes the rest. That is right for an unfinished last write, and **loses acknowledged writes when
  the damage is in the middle**: see [Recovery](./commit-log-recovery.md).

The diagram shows where the log's records go.

```mermaid
flowchart LR
    W["commit"] -->|append| B["log in memory"]
    W -->|append, sync| F["engram.wal"]
    F -->|replay at start| T["tail"]
    F -->|checkpoint after a spill| R["shorter engram.wal"]
    B --> C["change feed"]
    F --> K["backup"]
```

The log is kept twice: in the file, and in memory. The copy in memory serves the change feed, and is released
as maintenance runs.

## Why each record is split

```text
seq:8 │ header:22 (plaintext) │ payload_len:4 │ payload (opaque) │ hash:32
```

The header holds only identifiers: realm, namespace, KIND, partition, operation, timestamp. The types that can
go in it are the same closed set that can go in a [key](./key-encoding.md#no-property-value-in-a-key), so user
data cannot reach it.

With encryption at rest on, the payload is encrypted before the append and the format stays the same. Two
things follow:

- **Destroying a tenant's key makes its records unreadable in every copy of the log at once**: the local file,
  a replica and a backup. None of them ever held readable values.
- **Checking the chain needs no key.** The hashes cover the payload as it is stored. A site that holds a copy
  can check every record without being able to read any tenant's data.

## What the chain proves, and what it does not

| Question | Answer |
|---|---|
| Was a record changed in place, or moved? | Yes, the chain shows it to a reader that checks strictly, such as `engram-server backup`. A start [does not report it](./commit-log-recovery.md) |
| Was the end of the log cut off? | **The chain cannot show it.** The start of a valid chain is itself a valid chain |
| Who wrote the records? | **The chain cannot show it.** Its hashes use no key, so anyone who can write the file can recompute them |

Two mechanisms cover those gaps:

- **A published head.** Checking the chain returns its last hash. Compare it with a copy kept where the
  database cannot write, and a cut-off end shows.
- **Keyed beacons.** A store encrypted at rest writes a keyed signature of the chain into the log with every
  sync. Records that were written without the key do not verify. See
  [Beacons](./commit-log-format.md#beacons).

## The detail pages

| Page | Answers |
|---|---|
| [The log's format](./commit-log-format.md) | What are the bytes of the header, a record and a beacon? How is the hash computed? Why does the file run past its last record? |
| [Recovery](./commit-log-recovery.md) | What happens at a start, in what order? What is dropped, and what is refused? |
| [Checkpoints, retention and purges](./commit-log-retention.md) | What shortens the file? What is released from memory? How is purged data removed from the log? |
| [Group commit](./write-path-commit.md#group-commit) | When is the log synced? |
| [The log's place in paged mode](./paged-mode-files.md) | Where does the file live, and how is it matched to its segments? |

## Replication primitives

`engram-store` has a replica that applies a stream of log records, and functions that restore to a point in
time and check a restore. No server feature ships a log to a second node: see [Roadmap](../roadmap.md).

- `Replica::apply` recomputes the chain from its own last record. A changed record, a fork or a gap is refused
  at the record that broke, by sequence. A record it already applied is skipped. A record from too far ahead
  is a gap and is never skipped.
- A replica that holds the keys applies only records that a genuine beacon covers, and holds the rest until
  the beacon arrives.
- `verify_restore` checks a restored store against the source records themselves: the chain, the count, and
  the last hash. It does not rely on what the restore reported.

## In the source

| What | Where |
|---|---|
| The log and its file | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) (`CommitLog`, `Wal`, `RoutingHeader`, `Entry`) |
| Opening a store over a log | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::open_wal_with`, `Store::open_paged_dir_with_wal_opts`) |
| Replica and restore checks | [`crates/engram-store/src/replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/replica.rs) (`Replica`, `recover_to`, `verify_restore`) |
| Tests | [`crates/engram-log/tests/chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/chain.rs), [`crates/engram-store/tests/replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/replica.rs), [`crates/engram-store/tests/recovery.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/recovery.rs) |
