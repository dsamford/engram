# Bulk-ingest mode

A server mode for loading a very large graph once. It is faster because it gives up
durability while it runs. Use it when you can start the load again from the source.

> **Data-loss warning.** In this mode, writes skip the log. If the server stops during the
> load, anything not yet sealed to a file is gone, and you load again. Never serve
> production traffic in this mode.

## Do it

1. Start the server, paged so that the graph need not fit in memory:

   ```sh
   engram-server 127.0.0.1:7687 --paged-dir ./paged --bulk-ingest --no-group-commit --background-write-mb-per-sec 0
   ```

   The last two flags let the server write to disk as the load goes. Without them it writes only after five minutes, or once the load
   stands still, and memory can fill until then.

2. Load, with one client. See [Batches](./bulk-loading.md#batches).
3. Write what is still in memory to disk. With authentication on, this needs the
   `server_admin` role:

   ```cypher
   CALL engram.checkpoint() YIELD spilled, segments, resident, tail
   RETURN spilled, segments, resident, tail
   ```

4. Stop the server, and start it **without** `--bulk-ingest`.
5. Read the `warmed in` line, and check that the counts are what you loaded:

   ```text
   [engram-server] warmed in <ms> ms: <nodes> nodes, <out-edges> out-edges, …
   ```

6. Wait for the merge. A load leaves many segments, and every read asks each of them. From `--compact-after` (8) segments on,
   the server merges them in the background soon after its start. The log says `paged compaction started by the segment count`,
   and `paged-compacted in …, N segment(s) remain` when it is done. The merge writes the whole store once more, so the volume
   needs the store's size free, and a margin. It is held to `--background-write-mb-per-sec` (64). While the server serves
   nobody, `0` lets it write as fast as the volume can.
7. Create your indexes and constraints.

## What changes

The server says so when it starts:

```text
[engram-server] BULK INGEST ON: writes skip the commit log (durability by re-ingest, NOT by replay), ids reserve in ranges of 4096, autocommit is not serialisable. Restart without --bulk-ingest to serve normally.
```

- **Writes skip the log.** Every write otherwise passes through the log one after another,
  so this is the largest saving.
- **Ids are reserved 4,096 at a time**, not 256. Each reservation is one durable write under
  a lock that all writers share.
- **Statements on their own are not transactions.** They are not checked against other
  sessions and are not run again. A statement's writes are published as it runs.
- **Writes are not protected against each other**, not even by a uniqueness constraint. Use
  this mode only while nothing else writes.

Publishing as it runs changes errors. **A statement that fails part way has already published what
it wrote.** So a refusal that would normally be retried is answered
`Neo.ClientError.Statement.ExecutionFailed`, and the message says why, and that the writes
were published. Otherwise the driver would retry and write the rows twice. A statement
refused before it wrote anything keeps its transient code.

The memory ceiling refuses statements only as they start, so it never stops one that has
published. See [Errors](../reference/errors.md).

**It cannot be combined with `--data-dir`.** The server exits with
`--bulk-ingest cannot be combined with --data-dir.`

## Settings that matter

| flag | effect on a load |
|---|---|
| `--id-reservation N` | how many ids one durable write reserves. Outside bulk mode the default is 256 |
| `--seal-after N` | how much stays in memory before it is sealed. In this mode, that is how much a crash can lose |
| `--paged-cache-mb N` | memory for the block cache |
| `--no-group-commit`, `--background-write-mb-per-sec 0` | together they let a load in this mode be written to disk as it goes. Do not use `--no-group-commit` for a load outside this mode. Syncing many writes together is what makes loading fast |

## If something goes wrong

| what you see | why |
|---|---|
| the load stopped, and the store is empty | nothing had been sealed. Load again |
| the load stopped in paged mode, and some data is there | only sealed files survived. Load again into an empty directory. This comes from bulk ingest. A paged server in normal mode has its log |
| memory grows for the whole load | without `--paged-dir`, the graph is held in memory. With it, `--no-group-commit` or `--background-write-mb-per-sec 0` is missing: see step 1 |
| statements are refused for memory | the load is faster than the disk. Send the refused batch again, and give the server more memory |

## In the source

| what | where |
|---|---|
| The mode | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `set_bulk_ingest`, `BULK_ID_RANGE` |
| The flag and its banner | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
| Refusals after a publish | [`crates/engram-bolt/tests/a_statement_whose_writes_were_published_as_it_ran_is_not_told_to_run_again.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_statement_whose_writes_were_published_as_it_ran_is_not_told_to_run_again.rs) |
