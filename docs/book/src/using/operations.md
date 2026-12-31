# Operations

How to run an `engram-server` day to day: start it, check it, stop it, upgrade it, size it, and handle the common
incidents. Security comes first: accounts, TLS and the audit trail are set in the
[configuration file](../reference/configuration.md), and a server started without one refuses every login. See
[Security posture](./security.md).

| Page | Answers |
|---|---|
| This page | Start, check, stop, upgrade, size, and what to do in an incident |
| [Background work](./operations-maintenance.md) | What the maintenance threads do, and how to checkpoint |
| [The built-in embedder](./operations-built-in-embedder.md) | How to answer `ai.text.embed` without a model server |
| [Embedding providers](./operations-embedding-providers.md) | How to connect `ai.text.embed` to a model server |
| [Backup and restore](./backup-restore.md) | Runbooks for both |
| [Durability and recovery](./durability.md) | Storage modes, and what a crash costs |
| [Counters and observability](../reference/observability.md) | Metrics and alerts |
| [Tuning guide](../reference/tuning.md) | Performance, by symptom |

```mermaid
flowchart LR
    A["Start"] --> B["Warm: load and build indexes"]
    B --> C["listening on: ready"]
    C --> D["Serve"]
    D -->|"SIGTERM"| E["Finish statements, sync, release lock"]
    D -->|"Log refuses a write"| F["Stop, exit 3"]
    E --> G["Exit 0"]
    G --> A
    F -->|"Repair the disk"| A
```

## Starting

```sh
engram-server 127.0.0.1:7687 --config /etc/engram/engram.toml \
  --data-dir /var/lib/engram/data --metrics-addr 127.0.0.1:9464
```

Read these lines every time:

| Line | Check |
|---|---|
| `memory ceiling:` | The figure is what you meant to give it. By default it is the container's limit, or the machine's memory |
| `configuration:` | The right file, profile and digest |
| `WEAKENED DEFAULT:` | One line for each setting less safe than the default. In production, expect none you did not choose |
| `durable:` or `paged:` | The right directory. If you see `in-memory only`, nothing is saved |
| `warmed in` | The number of nodes and relationships is what you expect |
| `listening on bolt://…` | Printed last. **The server is ready** |

The server builds its [derived structures](../architecture/derived-structures.md) before it is ready, so the first
query does not pay for them. A large graph takes longer to start. If the start is too slow, see
[the tuning guide](../reference/tuning.md#my-first-query-after-a-restart-is-slow).

On Windows the server can run as a service: start it with `--service` from the service manager. On Linux, run it under
systemd or in a container, and set `MIMALLOC_ALLOW_THP=0` in its environment: see
[why](../reference/tuning-memory.md#unattributed-stays-high-on-linux-transparent-huge-pages).

## Check that it is healthy

| Question | How to ask |
|---|---|
| Is it ready? | Run a query, such as `RETURN 1` |
| Is it alive? | `GET /healthz` on the metrics address: `200` and `ok`, or `503` and the reason |
| Is it well? | The [alerts](../reference/observability.md#what-to-alert-on) |

```sh
curl -fsS http://127.0.0.1:9464/healthz
```

```text
ok
```

Use `/healthz` as a liveness check and a query as a readiness check. While the server is short of memory it refuses
queries but stays healthy, and restarting it would only cost you the warm. The metrics listener has no authentication,
so keep it on loopback or a private network.

## Restarting

1. On a paged server, [checkpoint](./operations-maintenance.md#checkpointing) first. It shortens the next start. It is
   not needed for safety.
2. Send SIGTERM, or SIGINT (Ctrl-C). On Windows use Ctrl-Break, or stop the service.
3. Wait for the process to end. Allow at least 30 seconds before you kill it, and two minutes or more for a large paged
   store.
4. Start it with the **same** directory flags, and check the `warmed in` line.

What a stop does: it gives running statements five seconds and then cancels them, syncs the log, closes the audit trail,
ends every thread, and releases the directory's lock.

**A paged server then writes index files, for up to sixty seconds.** These are the declared range indexes that the next
start would otherwise have to build. All data is safe by then. If the server is killed during this minute, the next start
builds those indexes and nothing else is lost. The log says how many files were written, and why any were not. A
Windows service does not write them at its stop. A program that embeds Engram does so only if it asks, with
`Host::shutdown_for_index_files` and then `Host::write_index_files`.

| Exit status | Meaning |
|---|---|
| 0 | Everything finished |
| 1 | Something did not finish in time, or the start was refused. If a thread could not be ended, the lock is kept and the log says so |
| 2 | The start was refused for its flags or configuration |
| 3 | A write-ahead log refused a write, and the server stopped itself. See [below](#incidents) |

If the part before the index files takes over 25 seconds, the process ends with status 1. A second signal ends it at once.

**A kill is safe for data.** Acknowledged writes are in the log, and the next start takes over the lock that was left. It
costs the end of the audit trail its last beacon, the record that makes a cut to the trail visible.

**On Windows, closing the console window, logging off or shutting down** leaves about five seconds. The server uses four
of them to close the audit trail and then exits, with status 0, or 1 if a beacon was not written. The next start recovers
the data as after a kill. Windows does not always send the event at a logoff or shutdown: see
[Known limits](../known-limits.md).

To check that a trail was closed properly, run:

```sh
engram-server audit verify /var/lib/engram/data.audit --config /etc/engram/engram.toml
```

Its `verified:` line gives the number of records and the head, and `beacon:` the beacon file it read. The last line of
that file must give the same number and head. The file is `DATA.audit.beacons` for a server started without `--config`.
With one, it is beside the configuration file, named after the chain, unless `[audit] beacons` names another.

## Upgrade

**A newer version may change the files, and an older one may then refuse them. Your copy from before is the only way
back.**

1. Read the [release notes](../release-notes-0-3-2.md). The [changelog](https://github.com/dsamford/engram/blob/main/CHANGELOG.md)
   has the detail, and the notes for versions you skip.
2. Verify the new binary: see [Security posture](./security.md).
3. Take a [backup](./backup-restore.md), or stop the server and copy its directory. Copy the keys and the audit trail
   too: they are beside the directory.
4. Try the new version on a restored copy, with your configuration file and your most important queries.
5. Checkpoint, stop, replace the binary, and start.
6. Check the start's lines, then the alerts. Saved indexes from another version are built again in the background, one at
   a time, and serve as before until then: `engram_indexes_to_build_again` says how many are left. A large store that was only read
   may be [merged once](../release-notes-0-3-2.md#updating), which needs its size free on the volume.

To go back, stop the new version and start the old one **on the copy**. Writes made since the upgrade are lost.

If you start an old version on data a newer one has written, it may meet a value it does not know. A value written by a
newer version can't be read by the older one, and its node can't be changed or deleted there either: go back to the newer
version and remove or convert the value. A value whose bytes are damaged is named and refused in the same way; the way out
today is a backup.

## Sizing

| Resource | What sets it |
|---|---|
| Memory, resident | The whole graph, plus the derived structures, plus what queries hold |
| Memory, paged | `--paged-cache-mb`, plus the derived structures, plus what queries hold at the busiest moment. Together they must stay under 80% of `--memory-max-mb`: see [Sizing the block cache](../reference/tuning-memory.md#sizing-the-block-cache). Add a copy of the largest structure while structures are saved (an adjacency table: hundreds of MB to about 1 GB at SF3), for up to four tenants at once while memory is under half the ceiling, and for one above it |
| Disk, paged | Twice the store, and a tenth more. A full compaction writes the store again before it removes its inputs |
| Disk, resident | The log, which keeps every version until an erasure rewrites it |
| Disk, backups | One copy more than you keep, plus the [reserve](./backup-restore.md#on-a-schedule) |
| Threads | Two for each connection. `--workers`, as many standby workers again, two for short turns and two for logins. Then the background threads, and the parallel workers of running queries |
| Connections | `--max-connections` (512). Each takes two threads and a socket |
| Open files | The connections, up to 64 more for refusals waiting to be answered, and the store's, the audit trail's and the listeners' files |

The adjacency tables are often the largest structure. They grow with the relationship types and directions that queries
use, not with the size of the graph alone. The [memory line](../reference/observability-logs.md#memory) shows every
part.

The background threads are: storage maintenance, refresh and its pool, index folds and adjacency builds, saving of
structures, statistics, the log's flusher, the memory reclaim, the signal watcher, and the statement watchdog. A metrics
address, a compaction, a backup schedule, an audit trail, key rotation and TLS each add their own while in use.

## Logs

The log is on standard error. Collect it with your platform's log service: Engram does not rotate it. Two lines repeat
every 30 seconds while something changes: `counters:` and `memory:`. [Log lines](../reference/observability-logs.md)
explains both and lists the lines worth alerting on.

To follow one statement, or all of them, see
[Per-statement tracing](../reference/observability-tracing.md#per-statement-tracing).

**What is not logged.** The [audit trail](../reference/configuration-audit.md#audit) records logins, denials, administration,
key events, and reads of columns marked `AUDIT READS`. Statements that were allowed are otherwise recorded nowhere.

## Incidents

| What you see | Do this first |
|---|---|
| Clients get `MemoryPoolOutOfMemoryError` | Read the largest term of the memory line. See [Statements are refused for memory](../reference/tuning-memory.md#statements-are-refused-for-memory). Do not restart: the server is protecting itself |
| The process exited with status 3, or the log says `FATAL:` | The log's disk is full or failing. Free space or repair it, then start again. Nothing acknowledged is lost. See [A write-ahead log that refuses a write](./durability.md#a-write-ahead-log-that-refuses-a-write) |
| You suspect the disk returned wrong data | **Do not start the server.** Copy the directory, and check the copy. See [What a start does with the log](./durability.md#what-a-start-does-with-the-log) |
| `the data directory is locked by another process` | Another server is using it. Find that one. Remove `LOCK` only on a filesystem without file locks, after a crash. See [The directory lock](./durability.md#the-directory-lock) |
| `REFUSED: the log … is not the one` | The log and the segments do not belong together. Check `--wal-dir`. See [What a start refuses](./durability.md#what-a-start-refuses) |
| The kernel killed the process | `--memory-max-mb` is above what the container may use, or is 0. Set it to the container's limit or less |
| Every session pauses together | The log's disk is slow. See [Every session pauses at once](../reference/tuning.md#every-session-pausing-at-once) |
| One query is slow | `/statement-shapes`, then [Reads are slow](../reference/tuning.md#reads-are-slower-than-they-should-be) |
| Analytical queries are slower than expected | The width follows the CPU quota. See [Parallelism](../reference/tuning.md#parallelism) |
| `row budget exceeded` | See [the row budget](../reference/tuning-memory.md#the-row-budget-refuses-a-query) |
| Connections drop after five minutes | `--read-timeout-secs`. See [Idle connections](../reference/tuning.md#connections-drop-after-five-minutes) |
| Connections refused, `ConnectionLimitExceeded` | Raise `--max-connections`, or pool connections in the client |
| `/healthz` says `degraded: thread(s)` | A server thread failed. Keep the log, report it, and restart |
| The store's disk fills | `engram_store_volume_free_bytes`. Compaction needs free space to reclaim any: add space, or restore to a larger volume |
| `engram_server_history_purge_held_ms` above 0 | A long reader keeps erased values on disk. End it |

## When a scheduled backup does not run

`engram_backup_last_round_not_run` has a series for each reason, and is 1 for the one that holds. The log's warning gives the figures.

| `reason` | meaning | what to do |
|---|---|---|
| `room` | the volume has no room for the copy and the reserve | if the warning says that only the oldest backup is in the way, move that one elsewhere. Otherwise enlarge the volume, or lower `--backup-keep` or `--backup-reserve-mb` |
| `merge` | a compaction ran for more than two hours | wait: the round begins once it has ended |
| `failed` | the backup failed, or its start could not be put on the audit trail | read the log, then run `BACKUP STORE`, or wait for the next regular round |
| `none` | the last round ran, or none was due | nothing |

After `room` or `merge` the server tries again within the hour. `engram_backup_next_due_timestamp_seconds` says when.

## What does not exist

- **No push of metrics**, and no `tracing` integration. Metrics are pulled.
- **No readiness endpoint.** Ready is "a query answers".
- **No rolling upgrade or failover.** One process serves a directory.

## In the source

| What | Where |
|---|---|
| Flags and the start's checks | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
| Stopping, and exit statuses | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs): `serve_until_stopped`, `STOP_GRACE`, `EXIT_LOG_REFUSED` |
| Signals and the stop's bound | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `stop_on_termination_signals`, `SIGNALLED_STOP_BOUND` |
| Windows service and console | [`crates/engram-server/src/service.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/service.rs), [`console.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/console.rs) |
| Health | [`crates/engram-server/src/metrics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/metrics.rs): `health` |
| Tests | [`a_terminated_server_leaves_no_lock_and_restarts_cleanly.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_terminated_server_leaves_no_lock_and_restarts_cleanly.rs), [`a_latched_wal_stops_the_server_rather_than_dropping_writes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_latched_wal_stops_the_server_rather_than_dropping_writes.rs) |

## Next

- [Background work](./operations-maintenance.md)
- [Backup and restore](./backup-restore.md)
- [Tuning guide](../reference/tuning.md)
