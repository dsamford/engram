# Change feed procedures

The change feed reports every committed change to your graph's nodes and relationships, oldest first. Use it to
keep a cache, a search index or another system in step with the graph. It follows Neo4j's change data capture
procedures and is read from Engram's commit log.

```cypher
CALL db.cdc.current() YIELD id RETURN id;
```

Store that `id`. Later, ask for what has changed since, with the `id` as `$from`:

```cypher
CALL db.cdc.query($from, [{select: 'n', labels: ['Document'], changesTo: ['text']}])
YIELD id, txId, seq, metadata, event
RETURN event.elementId, event.operation, event.changed, id
```

Process the rows, store the last `id`, and call again with it.

```mermaid
flowchart LR
    A[db.cdc.current] --> B[store id]
    B --> C[db.cdc.query from id]
    C --> D[process rows]
    D --> E[store the last row's id]
    E --> C
    C -- "position no longer held" --> F[re-read the graph, then db.cdc.earliest]
    F --> B
```

The diagram shows a consumer's loop, and where it restarts when the server no longer holds its position.

## The procedures

| procedure | yields | meaning |
|---|---|---|
| `db.cdc.current()` | `id` | the position after the graph's last change. A query from it returns only later changes |
| `db.cdc.earliest()` | `id` | the position before the oldest change this session can still be answered |
| `db.cdc.query(from, [selectors], [options])` | `id`, `txId`, `seq`, `metadata`, `event` | the changes after `from` |

### What a row holds

| column | meaning |
|---|---|
| `id` | the position after this change. Resume from it |
| `txId` | the transaction, as a bookmark of its commit. All changes of one transaction share it. [`BEGIN {engram.asOf}`](./procedures-snapshots.md#a-point-in-time-transaction) opens it, to read the graph as that commit left it |
| `seq` | the change's place in its transaction, from 0 |
| `metadata` | `{beforeImage}`: `'log'`, or `'store'` when the log no longer held the previous version |
| `event` | the change, below |

| `event` key | meaning |
|---|---|
| `elementId` | the entity's element id |
| `eventType` | `'n'` for a node, `'r'` for a relationship |
| `operation` | `'c'` created, `'u'` updated, `'d'` deleted |
| `labels` | a node's labels |
| `type`, `start`, `end` | a relationship's type, and the `{elementId}` of each end |
| `changed` | the names of the properties that changed |
| `state` | `{before, after}`. Each is null when the entity did not exist then. If a value can't be read, because a newer version wrote it or it is damaged, that state also has `unreadable`, a list of the properties' names |

Neo4j's `commitTimestamp` is not given, because the store's clock moves with every tenant's commits.

### Selectors

A list of maps. A change is returned when it matches any of them, and it matches one when every key does. With
no selectors, every change is returned.

| key | value |
|---|---|
| `select` | `'n'`, `'r'` or `'e'` (either) |
| `operation` | `'c'`, `'u'` or `'d'` |
| `labels` | a list: the node has every one. After the change, or before it for a deletion |
| `type` | a relationship type |
| `changesTo` | a list: every one of these properties changed |
| `elementId` | one entity |

An unknown key is refused, and so is `type` with `select: 'n'` or `labels` with `select: 'r'`.

### Options

| key | default | meaning |
|---|---|---|
| `includeValues` | `false` | put the `properties` map in `state.before` and `state.after`. Without it they hold labels only |
| `limit` | 10,000 | the most rows one call returns, as a positive integer. Page by resuming from the last `id` |

Values are left out by default because a feed is often copied further than the data it describes. The names in
`changed` are enough to decide what to read again.

## Positions

A change identifier names a place in **your graph's own** stream: one of its commits, and how far into that
commit you have read. It says nothing about other tenants' activity. It survives a restart, and you can resume
from the middle of a transaction. Resume from the last `id` you processed and you see each change once.

| the server | form | accepted |
|---|---|---|
| authenticates | sealed, `eg3c:…` | only in the realm and namespace that issued it. A clear `eg:…` identifier is refused |
| does not authenticate | `eg:<commit>.<n>` | as written |

Two sessions that see different encrypted properties get different `id`s for the same change. Either one resumes
at the same place.

## Who may read it

- **The whole graph only.** The feed reports every property's changes, so `db.cdc.query` refuses a session held to
  any scope, such as a label, property or relationship type it may not read, with `Forbidden`. A session denied only
  a property can still call `db.cdc.current` and `db.cdc.earliest`, which return a position and no data.
- **Encrypted properties** are opened only for a session with `DECRYPT` on them. Each read is on the audit
  trail, as a `MATCH` of it would be. A property withheld from you is left out of `changed` and of the values.

## How long changes are kept

A position is answered while the log still holds every change of your graph after it. Once some are gone it is
**refused**, never answered with changes missing. Start again from `db.cdc.earliest()`, and re-read the graph
to cover the gap.

| setting | what is kept |
|---|---|
| default | the server releases its in-memory log once the history is durable elsewhere |
| `--cdc-retain N` | the last `N` log entries, of all graphs together. About 150 bytes each |
| `--keep-full-log` | everything, for as long as the server runs. It grows with the data |

A release takes whole transactions and never happens inside one. It refuses your position only when it took a
change of **your** graph after that position. Releases of other graphs' changes do not affect you.

After a restart:

- a `--data-dir` server's feed reads back to what its log file holds, and the checkpoint that cut the file
  recorded what lay below it (`engram.wal.released`). If that record is missing, altered or belongs to another
  file, the entries below the file are treated as every graph's, and a position before the first change the
  file holds is refused once your graph has committed after it;
- a `--paged-dir` server's feed starts at the restart, because the start writes out what its log held and then
  releases it. A consumer that had read every change continues from its position. Any other is refused, and starts
  again from `db.cdc.earliest()`. With `--cdc-retain` or `--keep-full-log`, the changes since the last spill before
  the restart are still answered.

### After a purge

A history purge follows a realm's shred, a dropped namespace, a column shred, an `ENCRYPT` or a reseal (see
[What completes when](../using/encryption-deletion.md#what-completes-when)).

- Every change of a shredded realm or a dropped namespace is removed from the window.
- For a graph whose values were replaced, the superseded versions are removed. Its positions from before the
  purge are refused, and `db.cdc.earliest()` moves past them.
- Other graphs keep every change on a `--paged-dir` server and on one with no data directory. If a purge's
  compaction does not run, the whole window goes.
- On a `--data-dir` server the log file keeps only the newest version of each key from before the purge.
- After a restart, a purge on a `--paged-dir` server counts as a release: the `id` of the last change your session
  saw in the graph's last commit before the purge is answered again, to a session that sees the same properties.
- A purge still owed from before a restart takes the superseded versions of the graphs it was asked for, up to
  16. If its record (`engram.wal.purge`) names more, or does not say, it takes every graph's.

### The id of a transaction's last change

The `id` of the last change of a transaction **that your session sees** also stands for the end of that
transaction. It stays valid after a release takes the transaction, but only for a session that sees the same
properties, read under the same column keys. It is refused:

- for a session that sees other properties, including the same consumer after it is granted `DECRYPT`;
- for a session that reads an encrypted property under another column key. A key rotation alone does not cause
  this;
- when it comes from an earlier Engram release, was handed to a session that reads an encrypted property
  decrypted, and its transaction has been released.

In each case, start again from `db.cdc.earliest()`.

## Before-images

An update's `changed` and `state.before` need the previous version. The feed looks for it in the log, back
over at most 65,536 of your graph's entries below your position. Further back, it reads the store and says so
with `beforeImage: 'store'`.

- Once the log has been released, compaction keeps every version that a change still in the log replaced, so
  the store's answer is exact for changes in the window. The cost is the space those versions take.
- A version that compaction removed anyway makes the update read as a creation, and a value written again read
  as a change. This can happen for compactions from before the log was first released, on a log that was never
  released and only for before-images beyond the 65,536 entries, in segments an earlier process compacted, and
  after a purge. The `id`s are the same as before.
- For a session that withholds an encrypted property, such a read is refused, because it could reveal a write
  to that property. On a log released or purged, `db.cdc.earliest()` gives that session the first position it
  can be answered from.

**On a log kept whole** (`--keep-full-log`), a session that withholds a property is answered from the log
however far back the before-image is. The first such query builds an index of the graph's log by key, and later
queries only add what is new. The index takes about 16 bytes for each write and 128 for each key, from the
graph's share of the memory for derived indexes. It is given back when the server needs the memory and dropped
when the log is released or purged. If it does not fit, each query instead reads at most 1,048,576 more entries
below your position, on every page, and is refused when a before-image lies further back. A consumer of a large
graph with a small memory share is better served by `--cdc-retain`.

## Refusals

| you see | code | what to do |
|---|---|---|
| the change identifier was not issued by this server for this graph | `Neo.ClientError.Statement.ExecutionFailed` | take one from `db.cdc.current()` or `db.cdc.earliest()` |
| the change identifier is before the earliest change still held | `Neo.ClientError.Statement.ExecutionFailed` | start from `db.cdc.earliest()` and re-read the graph |
| `keys unavailable` | `Neo.TransientError.General.DatabaseUnavailable` | the key that opens the identifier cannot be reached now. Retry with the same `id` |
| the log was rewritten by a history purge | `Neo.TransientError.Transaction.Outdated` | run it again |
| the graph's encrypted properties changed under the read, or since the statement began | `Neo.TransientError.Transaction.Outdated` | run it again |
| the session may not read every property | `Neo.ClientError.Security.Forbidden` | use a session that may read the whole graph |

The feed reads again by itself up to three times before it answers one of the two `Outdated` refusals. The
second happens when an `ENCRYPT`, a `DECRYPT FORCE` or a shred changes what is withheld from your session while
the query reads, or when a property you read decrypted got other column keys after your statement began (a
`ROTATE COLUMN KEY`, a `DECRYPT FORCE`, or the end of a reseal). A change that leaves the same properties
withheld does not refuse the query.

## Cost

A query's work follows your graph's changes, not other tenants'. It copies at most 4,096 log entries at a time
under the lock that commits also take, so a busy server can make each step wait briefly. Several queries that
extend the by-key index take turns, one step each.

## In the source

| What | Where |
|---|---|
| positions, selectors, retention and before-images | [`crates/engram-graph/src/cdc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cdc.rs): `cdc_query`, `cdc_earliest`, `cdc_current`, `CdcSelector` |
| identifier forms | [`crates/engram-graph/src/positions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/positions.rs), [`crates/engram-bolt/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/session.rs): `CURSOR_PREFIX` |
| tests | [`a_change_feed_reports_each_committed_change_once.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_change_feed_reports_each_committed_change_once.rs), [`a_change_feed_tells_a_session_nothing_of_a_column_it_cannot_read.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_change_feed_tells_a_session_nothing_of_a_column_it_cannot_read.rs) |
