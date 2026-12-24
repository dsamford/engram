# Recovery

This page says what a start does with the commit log: the steps in order, what is dropped without an error,
and what stops the start. Read it before you rely on a restart to detect damage. It is a detail page of
[the commit log](./commit-log.md). [Durability and recovery](../using/durability.md#what-a-start-refuses) is
the operator's version.

> **A start does not detect damage in the middle of the data log.** When a record fails its check, the start
> treats that record **and every record after it** as an unfinished last write, removes them from the file,
> and serves what came before. If a byte in the middle of `engram.wal` was damaged, acknowledged writes after
> it are lost. A store that is not encrypted reports nothing. An encrypted one may report the records between
> the last good beacon and the damage as never acknowledged, which is wrong in this case, and does not count
> the ones after the damage. This holds for `--data-dir` and for `--paged-dir`.
>
> `engram-server backup` reads a `--data-dir` log strictly, changes nothing, and refuses a damaged one. Run it
> **before** the start when you do not trust a disk: see
> [Check a log before you start](../using/durability.md#check-a-log-before-you-start). A paged store has no
> such check.

## The steps

The diagram shows the steps of a start and where it can refuse. The list below explains each.

```mermaid
flowchart TD
    A["open engram.wal"] --> B{"header: magic, version, anchor"}
    B -->|not valid| X["refuse, change nothing"]
    B -->|valid| C["read records while each chains from the last"]
    C --> D["drop a last commit that says more follows"]
    D --> E["cut the file there, write zeros ahead, sync"]
    E --> F{"encrypted store?"}
    F -->|yes| G["check every beacon, drop records after the last"]
    F -->|no| H["replay in order, with the recorded timestamps"]
    G --> H
    H --> I["seal the tail"]
    I --> J["append from here on"]
```

1. **Identify the file.** The header is checked before anything is read or written. A refusal leaves the file
   as it was.
2. **Read the valid part.** Records are read in order. Each must have the next sequence number, a readable
   header, and a hash that follows from the one before. Reading stops at the first that does not.
3. **Drop an incomplete commit.** If the last record says that more of its commit follows, every record of
   that commit is dropped.
4. **Cut the file.** Everything after the last good record is removed. This is required for safety. The bytes
   there could hold a complete record that was never acknowledged, and a later write could make it valid
   again.
5. **Write zeros ahead** of the new end, and sync. A log stamped version 1 is stamped 2.
6. **Check the beacons**, in a store encrypted at rest. A beacon that does not verify refuses the start.
   Records after the last beacon were covered by no sync, so none was acknowledged. They are removed from the
   file, and the start says how many.
7. **Replay.** Each record is put back in the tail **with its original timestamp**. The commit clock moves
   past every timestamp seen.
8. **Seal**, so reads do not go through the tail's latches.
9. **Attach the file** for new writes.

Recovery only repeats writes. It never undoes one, because a write is logged before it becomes visible: the
log always holds at least what readers could see.

### In paged mode

The segment files are opened first. Then:

- the log must **stand on the point** the segments were checkpointed at, or nothing is replayed: see
  [How the log is matched to the segments](./paged-mode-files.md#how-the-log-is-matched-to-the-segments);
- the log may start partway through the history. Its records are checked from the anchor in its header;
- a record whose timestamp a segment already covers is kept in the chain and not replayed.

## What is dropped without refusing

| Found | Done | Why |
|---|---|---|
| A torn record at the end | cut from the file | its commit was never acknowledged |
| A commit whose last record is marked as continued | the whole commit is cut | the same |
| Zeros after the last record | cut and written again | space written ahead |
| Encrypted store: records after the last beacon | cut, and counted in the start's output | no sync covered them |
| A record that fails its check, **with good records after it** | cut, **with everything after it** | the start's file reader does not look past the first failure. See the warning above |

## What refuses the start

| Condition | Message names |
|---|---|
| The file is not an Engram log | the bytes found |
| The format version is newer than this build | both versions |
| The header is cut short | its length |
| The header's anchor is impossible: a sequence past any a log reaches, or sequence 0 with a hash that is not genesis | the sequence |
| A shortened log is opened as a whole history, for example `--data-dir` on a directory that was served with `--paged-dir` | the sequence the file starts at |
| A record's payload is malformed | the record |
| A record carries a timestamp past any a store's clock reaches | the record and the timestamp |
| Values are encrypted and no keys were given | the first such record |
| A value does not open under the store's keys | the record and the reason |
| Encrypted store: a beacon does not verify | the beacon's record |
| Encrypted store: a whole history with no beacon at all | how many records |
| Encrypted store: a plaintext value outside what an opt-in adopted | the record |
| Turning encryption on: a value that is already encrypted, among records about to be adopted as plaintext | the record |

A sequence gap and a broken chain have refusals of their own (`RecoverError::SequenceGap`,
`RecoverError::BrokenChain`). They apply where records come from somewhere other than the start's own file
reader: a replica's stream, or a restore from a set of records.

Refusing a whole history without a beacon matters because dropping it would leave an empty store, which looks
like an empty database and not like a failure.

## The audit log is stricter

The [audit trail](../using/security.md) uses the same file format and opens it in **strict** mode, because it
is evidence. `engram-server backup` judges a data log by the same rule. A failing record is discarded only when
a crash could have left it: one incomplete record at the very end, whose missing part is still zeros or is cut
off by the end of the file. Anything else refuses
the open before a byte is written, including a last record that was written in full and damaged later.

A record's length field can be damaged like any other byte. So a strict open also looks for a later record
that chains correctly inside the length the failing record claims, and tries the failing record at the length
its bytes suggest.

One case remains ambiguous. A complete last record whose hash happens to end in a zero byte, one in 256, looks
as if it were cut off in the zeros. If it is damaged, it is discarded as torn.

## In the source

| What | Where |
|---|---|
| Reading, cutting, strict mode | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) (`Wal::open`, `Wal::open_strict`, `complete_prefix`, `WalError`, `WalTail`) |
| Beacons and replay | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) (`Store::authenticate_log`, `Store::recover_with`, `RecoverError`) |
| The offline backup's check | [`crates/engram-server/src/backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs) |
| Tests | [`crates/engram-store/tests/recovery.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/recovery.rs) (`corruption_mid_log_keeps_the_longest_valid_prefix` pins the warning above), [`crates/engram-store/tests/paged_wal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/paged_wal.rs), [`crates/engram-log/tests/strict.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/strict.rs), [`crates/engram-server/tests/durability.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/durability.rs) |
