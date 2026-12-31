# Compiled-in constants

These are thresholds built into the binary. Use this page when you meet behaviour it explains: why a
table was not built, why a seek was declined, why a message was refused. Most of them can be changed only
by editing the source and rebuilding.

- **settable:** `--flag` means the value is a flag's default, listed here because it is what you meet.
- **in-process** means a program that embeds the engine can set it, and the server cannot.

| I want to know | section |
|---|---|
| what is refused on the wire, and how deep a query may nest | [Protocol and parser](#protocol-and-parser) |
| when statements are refused for memory | [Memory guards](#memory-guards) |
| why an index was not used | [Query planning and execution](#query-planning-and-execution) |
| when tables and indexes are built, repaired and dropped | [Derived structures](#derived-structures) |
| what an algorithm may project | [Graph algorithms](#graph-algorithms) |
| how vector search is tuned | [Vector search](#vector-search) |
| block, segment and log formats | [Storage](#storage), [Log and crypto](#blobs-log-and-crypto) |

## Protocol and parser

| constant | value | what it governs |
|---|---|---|
| `MAX_MESSAGE_BYTES` | **64 MiB** | the largest Bolt message a session assembles. The default of [`--max-message-mb`](./cli.md#listeners-and-the-process) |
| `PREAUTH_MAX_MESSAGE_BYTES` | **64 KiB** | the largest Bolt message before `LOGON` succeeds |
| `PREAUTH_MAX_VALUES` | **4,096** | values one Bolt message may decode to before `LOGON` succeeds |
| `MAX_CREDENTIAL_BYTES` | **16 KiB** | the longest principal or credential a `LOGON` may carry |
| `MAX_DEPTH` | **64** | PackStream nesting |
| `MAX_EXPR_DEPTH` | **64** | Cypher expression nesting, and the nesting of `CALL { }`, `FOREACH` and subquery bodies |
| `MAX_STATEMENT_STACK_BYTES` | **3 MiB** | the stack a statement is estimated to need as it is parsed: expression height, nested queries, clauses, matched paths and hops together. Past it the statement is refused by this name |
| `MIN_PARSER_STACK_BYTES` | **4 MiB** | the stack a thread that parses must have for `MAX_EXPR_DEPTH` to be reachable |
| `MAX_VALUE_DEPTH` | **128** | how deep a value built at run time may nest |
| `CHAIN_SPINE_MAX` | **10** | operators in one chain (`a + b + c …`) before it is built shallow and not as a left-deep tree. A long chain is not refused: 200,000 terms parse and evaluate |
| `LIST_VALUES_FLOOR` | **1,000,000** | the fewest list values one evaluation of an expression is allowed when the row budget sets the allowance. settable: [`list_values`](./configuration-limits.md#limits) |
| `MatrixValue::MAX_ROWS` / `MAX_DIM` / `MAX_BYTES` | **2,048** / **1,024** / **4 MiB** | the rows, the dimension and the payload of a matrix value |
| `SparseValue::MAX_TERMS` | **16,384** | the terms of a sparse vector |
| `MAX_IDENTITY_BYTES` | **512** | the longest [imported identity](../using/imported-identity.md) |
| `CDC_DEFAULT_LIMIT` | **10,000** | events `db.cdc.query` returns when it names no limit |
| `AUTOCOMMIT_RETRIES_DEFAULT` | **4,096** | re-runs of an autocommit statement that lost a race. settable: `--autocommit-retries` |
| `ESCALATED_LOSS_BOUND` | **32** | conflicts an escalated statement tolerates while holding its locks before it falls back to optimistic retries |
| `RSS_GROWTH_REPORT_BYTES` | **32 MiB** | growth of the process's memory at which a statement is named in the log |
| `GROWTH_PROBE_AFTER_MICROS` | **1 ms** | a shorter statement is not asked what it did to memory |
| `GROWTH_BASELINE_MAX_AGE_MICROS` | **100 ms** | how old the memory sample a statement starts from may be |

## Memory guards

The row budget and the memory ceiling both default from the memory the process may use. See
[Resource flags](./cli-resources.md#the-memory-ceiling) for how they act. The governor samples memory
every 100 ms, so 10 samples are a second.

### The two budgets

| constant | value | what it governs |
|---|---|---|
| `BUDGET_SHARE_DIVISOR` | **4** | the share of the ceiling one statement's rows may take in the derived row budget |
| `ASSUMED_BYTES_PER_ROW` | **96** | bytes assumed for each row in that derivation, above the measured cost so that the budget errs small |
| `MIN_AUTO_ROW_BUDGET` / `MAX_AUTO_ROW_BUDGET` | **1,000,000** / **4,000,000,000** | the bounds on a derived row budget. settable: `--row-budget` |
| `MIN_SHARED_SHARE` | **1,000,000** | the least a statement's share of the row budget falls to under concurrency |
| `MEMORY_SAMPLE_MS` | **100** | how often the governor reads the process's memory |
| `DEFAULT_STATEMENT_TIMEOUT_SECS` | **1,800** | how long a statement may run. settable: [`statement_timeout_seconds`](./configuration-limits.md#limits) |
| `STATEMENT_WATCHDOG_TICK` | **100 ms** | how often running statements are checked against their timeout |

### Refusing and stopping statements

| constant | value | what it governs |
|---|---|---|
| `MEMORY_HIGH_WATER_PCT` / `MEMORY_LOW_WATER_PCT` | **90** / **80** | percentages of the ceiling at which new statements start and stop being refused |
| `MEMORY_RETRY_AFTER_MS` | **1,000** | the `retry_after_ms` a refused statement is told |
| `UNSENT_AUDIT_SHARE_DIVISOR` / `MIN_UNSENT_AUDIT_BYTES` / `MAX_UNSENT_AUDIT_BYTES` | **64** / **64 MiB** / **1 GiB** | the share of the process's memory that audit records [waiting for an export](./configuration-audit.md#what-waits-for-an-export) may take, its least and its most. settable: `export_unsent_max_mb` |
| `NARROW_WINDOW` | **30 samples** | how long refusals must see memory not fall before admission narrows to one statement for each tenant |
| `NARROW_FALL_BP` / `NARROW_RISE_HOLD_BP` | **1%** / **0.5%** | over that time, a fall of this much of the ceiling, or a rise past it, keeps admission from narrowing |
| `NARROW_RISE_BP` | **2%** | the rise above the lowest point since narrowing at which every statement is refused again |
| `STATEMENT_SHARE_FLOOR` | **64 MiB** | the least one statement's share of memory falls to. The pool is what is left under the high-water mark, and never less than a tenth of the ceiling |
| `STOP_FLOOR_BP` / `STOP_FLOOR_BYTES` | **1%** / **64 MiB** | the least a statement holds, whichever is more, to be worth stopping |
| `STOP_WAIT` | **10 samples** | how long the next stop waits for the last one's memory to go |
| `STOP_ANY_PCT` / `STOP_ALL_PCT` | **97** / **98** | past 97% any holder may be stopped without waiting. Past 98% with memory rising, every running statement is |
| `STORM_STOPS` | **3** | stops of one kind of statement in its tenant within a minute that have the kind refused there |
| `STORM_REFUSED_MS` | **10 s** | how long that refusal lasts |

### Charging a statement

| constant | value | what it governs |
|---|---|---|
| `CHARGE_STEP_BYTES` | **1 MiB** | a statement's meter is charged each time what an operator holds grows by this much |
| `SCAN_LOOK_BYTES` | **1 MiB** | a column read reports the bytes it decoded each time they grow by this much, so a read of large values is refused near its statement's share |
| `HELD_LIST_ITEMS` | **1,024** | the fewest items of a list an `UNWIND` iterates that are charged while it does |
| `MEMO_ENTRY_BYTES` | **48 bytes** | what one remembered `EXISTS` answer is charged at |
| `WALK_NOTE_AGE_MS` | **10 min** | how long the note of a column walk that gave up at its statement's share stands. Statements with no more room decline the walk meanwhile. settable: `--walk-note-age-ms` |

### Giving memory back

| constant | value | what it governs |
|---|---|---|
| `MEMORY_RECLAIM_TARGET_PCT` | **75** | the percentage of the ceiling a reclaim brings the process down to |
| `MEMORY_RESTORE_PCT` | **70** | the percentage memory must stay at or under for five seconds, with statements admitted, before the declared indexes let go of are rebuilt and the reclaim counts as at rest. The block cache's target is raised under `MEMORY_RECLAIM_TARGET_PCT` |
| `RECLAIM_EVERY` | **10 samples** | the least time between two reclaim steps |
| `PENDING_MS` | **60 s** | the longest what a step let go of counts as pending while memory has yet to show it |
| `RECLAIM_SMALL_FLOOR` | **1 MiB** | a smaller structure is never let go of |
| `RECLAIM_HOT_EPOCHS` | **300 samples** | a structure a running statement used this recently is kept while anything else is left |
| `RECLAIM_PERIOD_MIN` / `RECLAIM_PERIOD_MAX` | **50** / **3,000 samples** | the gaps between two reads of a structure that count toward its period, five seconds to five minutes. A structure idle for under one and a half times its period is let go of after the cold ones |
| `RECLAIM_HOT_TIER_FLOOR` | **64 MiB** | the least a hot structure holds to be let go of, and then only when a stopped statement has not helped, when statements are refused for a full pool and nothing cold is left, or past 95% with memory rising |
| `PAUSE_FALL_PERMILLE` / `PAUSE_STEPS` | **500‰** / **3** | the reclaim pauses when the median of its last three falls is under half what it let go of |
| `PROBE_PCT` / `PROBE_EVERY` / `PROBE_BYTES` | **85** / **100 samples** / **256 MiB** | a paused reclaim still tries past 85%, once every ten seconds, for at most 256 MiB |
| `PRESS_PCT` | **95** | past it, with memory rising, builds in flight stop and hot structures go |
| `RESTORE_STEP_DIVISOR` | **64** | the fraction of its budget the block cache's target is raised by each second |
| `RESTORE_QUIET` | **300 samples** | how long after a reclaim step that target is not raised |
| `RESTORE_STATEMENTS_BP` | **10%** | while statements, held results and open transactions hold this much of the ceiling, it is not raised |

## Query planning and execution

An index sometimes appears unused because seeking one that is not selective is slower than scanning the
label. The first three rows are those gates. `--no-property-seek` forces the scan, for comparison.

| constant | value | what it governs |
|---|---|---|
| `PROPERTY_SEEK_MIN_LABEL` | **512** | a smaller label is scanned, not sought |
| `PROPERTY_SEEK_SELECTIVITY` | **16×** | a predicate less selective than this is scanned |
| `PROPERTY_SEEK_MAX_PROBE` | **2,048** | ids a seek may match. Past it the scan wins however selective the ratio |
| `INTERSECT_PROBE_CAP` | **16,384** | ids a second declared key may answer for an index intersection |
| `PROP_COLUMN_BUDGET_BYTES` | **1 GiB** | the most the property-column cache's budget is by default; a server takes a sixteenth of its memory where that is less. settable: `--prop-column-budget-mb` |
| `WHOLE_LABEL_READ_MAX` | **262,144** | the label size past which a whole-label column read is declined. settable: `--whole-label-read-max` |
| `MATCH_START_CHUNK` | **4,096** | start candidates a writing statement's matcher carries at once. settable: `--match-start-chunk` |
| `WIDE_COLUMN_BYTES` | **64 MiB** | what a property's column may hold before a page reads it for its own rows. settable: `--wide-column-mb` |
| `LATE_PAGE_ROWS` | **1,024** | the most rows a page may have for that |
| `MEMBERS_A_ROUND_STANDS_FOR` | **65,536** | a cached column's members for each more round a read waits for a publishing commit. settable: `--prop-column-round-members` |
| `WAITS_BEFORE_A_WALK` | **4** | the most such rounds |
| `ESTIMATE_SAMPLE_BUDGET` | **4,096** | probes the cardinality estimator makes into a larger labelled side. in-process |
| `ORDER_SEARCH_MAX_PATHS` | **6** | paths in one `MATCH` past which the ordering search falls back to the greedy. Six paths are 720 orderings |
| `HOP_COUNT_MEMO_MAX` | **512** | memoised labelled hop counts |
| `CONSTANT_END_CAP` | **65,536** | the size of a resolved constant end set |
| `COLUMNAR_AGG_BATCH` | **131,072** | members a columnar aggregate folds in one batch. in-process |
| `PRED_CHUNK` | **4,096** | rows in one predicate-evaluation chunk |
| `MULTISTAGE_TOPK_BATCH` | **1,024** | driving rows in each second-stage batch of a multi-stage top-k |
| `ENTITY_LATCH_STRIPES` | **1,024** | write-latch stripes for entities |
| `FOLD_HOIST_AFTER_DEFAULT` | **8** | probes before a fold's bound row is copied. settable: `--fold-hoist-after` |
| `parallel_min_rows` | **256** | driving rows below which an expansion is not split over threads. in-process |
| `parallel_fold_min_rows` | **2** | the same for the count fold. It is low because one of a fold's driving rows is a whole nested walk: at 256, a fold that starts on a small label would stay serial. in-process |

## Derived structures

See [Derived structures](../architecture/derived-structures.md) for what these are.

### Adjacency tables

| constant | value | what it governs |
|---|---|---|
| `ADJ_TABLE_MAX_ENTRIES` | **64 M** | entries one adjacency table may hold: the engine's default, and the server's **floor**. With 2 GiB of memory that alone may ask for more than fits beside the rest. The server sizes the budget as the memory ceiling ÷ 16 ÷ 24 B an entry, and never below this. It is divided among the tenants with graphs open, and each share among a tenant's graphs. The count of tenants moves in steps of about a sixteenth past 16, so a share may be up to a quarter below an equal one |
| `ADJ_TABLE_CACHE_MAX` | **512** | adjacency tables cached. Past it the one asked for least recently goes. The key is the direction and the set of types, so this bounds a fan-out such as `-[:A\|B]->`, `-[:A\|C]->` … An LDBC SNB schema needs 32 |
| `ADJ_LOG_CAP` | **262,144** | change-log entries for each side and type, about 4 MB a log |
| `ADJ_OVERLAY_FOLD` | **4,096** | overlay rows before folding. settable: `--adj-overlay-fold` |
| `ADJ_DEFERRED_FOLD_CEILING` | **16** | multiples of that a reader may leave to the maintenance pass before it folds itself |
| `ADJ_REPAIR_MAX` | **4,096** | changed nodes up to which a stale table is always repaired. Past it a cost model chooses between repair and rebuild |
| `ADJ_READER_REPAIR_MAX_ROWS` | **8,192** | rows a reader may repair, about 256 changed nodes. `--amortised-reader-repair` raises it to `ADJ_LOG_CAP` |
| `ADJ_CHANGE_FILTER_SLOTS` | **262,144** | the filter that says whether one node changed, 2 MiB for each graph |
| `DEGREE_TABLE_AFTER` | **1,024** | probes before a degree table may be built. settable: `--degree-table-after` |
| `DEGREE_TABLE_MAX_ID` | **268,435,456** | the highest node id a degree table covers |

### Label membership

| constant | value | what it governs |
|---|---|---|
| `MEMBERS_CACHE_MAX` | **1,024** | label memberships cached |
| `MEMBERS_FOLD_AT` | **4,096** | overlay rows before the maintenance pass folds them |
| `MEMBERS_BITMAP_AFTER` | **4,096** | probes before a presence bitmap is built. settable: `--members-bitmap-after` |
| `MEMBERS_BITS_MIN` | **4,096** | ids below which a bitmap is not worth it |
| `LABEL_LOG_CAP` | **65,536** | the membership change log's cap |
| `CATCH_UP_ENTRIES_PER_REALM_PER_PASS` | **262,144** | log entries of membership catch-ups one tenant's refresh pass folds while more than one tenant's graphs are held |

### Range, composite and text indexes

A declared index never counts against a cache bound, and is never let go of by one. What bounds declared
indexes is the memory ceiling (see
[Builds under the memory ceiling](../architecture/indexes-memory.md#building-an-index)).

| constant | value | what it governs |
|---|---|---|
| `RangeIndex::FOLD_AT` | **4,096** | overlay entries before they are folded into a new base. settable: `--range-fold-at` |
| `READER_FOLD_FACTOR` | **16** | multiples of the range and membership fold thresholds a reader may leave to a background thread. Past it one reader folds |
| `RANGE_FOLD_STEP_ROWS` | **8,000,000** | entries a fold merges in one step. A close is seen between two steps |
| `CHUNK_ENTRIES` | **4,096** | entries in each chunk of an index's base. A fold rebuilds only the chunks its overlay falls in |
| `PROP_LOG_CAP` / `PROP_LOG_CAP_MAX` | **16,384** / **524,288** | the least and the most a property's change log holds. Between them it is one entry for every eight of the index's rows |
| `RANGE_CACHE_MAX` / `COMPOSITE_CACHE_MAX` | **256** / **64** | **undeclared** range indexes, and composite indexes whose declaration was dropped, kept cached |
| `TRIGRAM_CACHE_MAX` | **16** | trigram index slots. Full-text indexes have no such constant: a graph holds every one it declares, or as many as `--term-cache-max` says |
| `OLDER_SET_CATCH_UP_KEYS_MAX` | **2,000,000** | keys of one kind a start may find above an older derived sidecar's stamp and still use the file. Each key takes about 100 B until the catch-up ends |

Past its cap a change log drops its oldest half. A snapshot inside the half kept still catches up, and an
older one is rebuilt.

### Builds and memory

| constant | value | what it governs |
|---|---|---|
| `RANGE_BUILD_BYTES_PER_ROW` | **136 B** | what each candidate row of a range-index build reserves before it starts. A label-scoped build reserves by what its label's keys hold instead: 96 B a row of numbers. A composite build reserves 24 B for each entry of each leading component, and the tuple's entry twice for each of its last |
| `RANGE_BUILD_KEY_SAMPLE` | **16** | members of a label whose key is read to judge that. Read again once the label has doubled |
| `BUILD_STEP_BYTES` | **64 MiB** | the steps a partition-wide build reserves in. It stops, publishing nothing, when a step does not fit |
| `SMALL_BUILD_CEILING_SHARE` / `SMALL_BUILD_FLOOR_BYTES` | **1/4,096** / **1 MiB** | a build estimated at this share of the ceiling or less, and never less than 1 MiB, is made whatever the low-water mark says: 7 MiB of a 28 GiB ceiling |
| `SMALL_BUILDS_IN_FLIGHT` / `SMALL_BUILD_CEILING_PCT` | **64** / **97** | while such builds together hold no more than 64 of them, and memory is under 97% of the ceiling |
| `HOT_REBUILD_SEEKS` | **1** | seeks after which a declared index let go under pressure is rebuilt, while memory is under the high-water mark |

### Point-in-time views

| constant | value | what it governs |
|---|---|---|
| `SNAPSHOT_VIEWS_MAX` / `SNAPSHOT_PIN_MAX` | **16** / **8** | point-in-time views of one graph held at once, and how many may be pins. Each is lent a sixteenth of the graph's adjacency and column budgets. Past sixteen, a view or a pin is refused as transient. Past eight, a pin is refused until one is released. See [Transactions](../using/transactions.md) |

## Graph algorithms

An operator raises the first five by [environment variable](./environment.md#graph-algorithm-ceilings), or
by the setting of the same name. See [Graph algorithms](../architecture/graph-algorithms.md).

| constant | value | what it governs |
|---|---|---|
| `NODE_CEILING` | **20,000,000** | nodes a projection may hold before the algorithm is refused |
| `EDGE_CEILING` | **200,000,000** | the same for edges |
| `BYTE_CEILING` | **2 GiB** | the same for the projection's working set |
| `WORK_CEILING` | **10,000,000,000** | the `V x E` product an all-pairs algorithm may cost |
| `CACHE_BYTES` | **512 MiB** | the `mutate` result cache's budget |
| `MAX_ITERATIONS` | **100** | the most iterations any fixpoint runs. Nothing changes it |
| `algo_min_vertices` | **65,536** | nodes below which a fixpoint stays on one thread. in-process |

## Vector search

Level assignment is seeded from the external id, so the same data builds the same graph.

| constant | value | what it governs |
|---|---|---|
| `M` / `M0` | **24** / **48** | HNSW connections for each node above level 0, and at level 0 |
| `EF_CONSTRUCTION` | **200** | the beam width while building |
| `EF_SEARCH_MIN` | **400** | the least search beam. The beam is `max(400, 4k)` |
| `LEVEL_NORM` | **0.3606737602222409** | `1 / ln(16)`. A node's level is `floor(-ln(u) × LEVEL_NORM)` |
| `VECTOR_OVERSAMPLE` | **2** | candidates proposed for each result, when the index declares no `vector.default_search_expansion_factor` (3 for binary codes). Each is rescored exactly from the stored value |
| `VECTOR_EXACT_MAX_DEFAULT` | **10,000** | up to this many live vectors, a cosine index scores every one and builds no HNSW. A filtered search scales it by its beam (see [Indexes](../architecture/indexes.md)). A Euclidean or dot-product index is always scored exactly. in-process |
| `VECTOR_FOLD_MIN` / `VECTOR_FOLD_FRACTION` | **4,096** / **0.25** | pending changes before they are folded into a new base: this many, or this fraction of the base if that is more |
| `VECTOR_GATHER_SHARE` | **4** | a build reads its labels' records where they are at most one in this many of the partition's nodes, and scans the property's columns past it |
| `VECTOR_CACHE_MAX` / `SPARSE_CACHE_MAX` | **64** / **32** | vector and sparse index slots kept |

## Storage

| constant | value | what it governs |
|---|---|---|
| `MAX_RECORD_BYTES` | **1 GiB** | the most one write may log: a record with every property of its node or relationship. A larger one is refused before anything is written. A record a store already holds past it is still read |
| `TAIL_SHARDS` | **64** | shards of the writable tail, each behind its own latch |
| `VISIBILITY_RING` | **4,096** | commit timestamps in flight at once |
| `COMMIT_WINDOW_CAP` | **65,536** | recent commits validation consults. A transaction whose snapshot is older falls back to a lookup for each key it read, and walks the store to test its conditions |
| `PRECISION_MAX_DELTA` | **4,096** | node records committed meanwhile that one round of the condition check reads. With more, a commit tests them in rounds, counted by `engram_store_precision_tested_before_the_latch_total` |
| `PRECISION_ROUNDS_MAX` | **4** | rounds before such a commit is refused with a retryable error |
| `RESTRICTIONS_PER_TXN_MAX` / `PRINTS_PER_TXN_MAX` | **10,000** / **1,000,000** | conditions a transaction holds one by one, and by a 64-bit print of their values. Past both it holds a label whole |
| `TAIL_COPYOUT_CAP` | **65,536** | rows one span read may copy out of the tail. Past it the read declines and never truncates |
| `SPAN_WINDOW_BLOCKS` | **64** | blocks of each paged segment one window of a span walk covers |
| `COLUMN_SCAN_BYTE_BUDGET` | **256 MiB** | bytes a row-form column read may hold before it declines |
| `COLUMNAR_MIN_ROWS` | **64** | rows below which columnar layout does not pay |
| `CHUNK_CAPACITY` | **1,024** | peers in each adjacency chunk |
| `MAX_CAS_RETRIES` | **32** | retries on an adjacency chunk before `ContentionExhausted` |
| `SERVING_ID_RANGE` | **256** | ids a session reserves with each counter write. settable: `--id-reservation` |
| `BULK_ID_RANGE` | **4,096** | the same for a bulk load |
| `SLOW_PAUSE_MICROS` | **100 ms** | a group-commit sync or a seal this long is named in the log |
| `BACKUP_EVERY_LEAST_SECS` | **60** | the shortest `--backup-every` |

### On-disk format

A 16 KiB block is the unit of everything in paged mode: what the cache holds, what a read fetches and what
a hash covers.

| constant | value | what it governs |
|---|---|---|
| `FORMAT_VERSION` | **5** | the segment format. Every block, the sparse index and the footer are hashed, and the hashes are keyed in a store encrypted at rest |
| `TARGET_BLOCK_BYTES` | **16 KiB** | the size at which a data block closes |
| block hash | **32 bytes** | a BLAKE3 trailer on each block |
| `BlockCache` shards | **8** | each with a probation queue of 10% of its budget, and a ghost queue of as many keys as it holds blocks, at least 64 (S3-FIFO) |
| `STREAM_CHUNK_BYTES` | **8 MiB** | the largest piece a compaction hands its output file at once |
| `DEFAULT_BACKGROUND_SYNC_BYTES` | **32 MiB** | how often a bulk background write is synced. settable: `--background-sync-mb` |
| `LOCK_FILE` / `HELD_FILE` | `"LOCK"` / `"LOCK.held"` | the directory lock's record naming its holder, and the empty file whose kernel lock holds the directory |

## Blobs, log and crypto

The blob tiers are not on the serving path (see [Seams](../architecture/seams.md)). The log and the key
ring are.

| constant | value | what it governs |
|---|---|---|
| `T0_MAX` / `T1_MAX` | **4 KiB** / **1 MiB** | blob sizes kept inline, then in the engine, then outside |
| `WAL_MAGIC` | `"ENGRWAL1"` | the first bytes of a log |
| `WAL_FORMAT_VERSION` | **2** | the log's version. A version-1 file is read, and stamped 2 when opened for writing |
| `WAL_FORMAT_VERSION_FLOORED` | **3** | a log whose header carries a history floor, which a history purge writes |
| `WAL_HEADER_LEN` | **64 bytes** | magic (8), version (4), first sequence (8), the hash before it (32), the history floor (8), reserved (4) |
| `HEADER_LEN` of a log entry | **22 bytes** | the plaintext routing header |
| AEAD | AES-256-GCM | from `ring`, with a 12-byte nonce |
| `MAX_COLUMN_GENERATIONS` | **64** | generations one [column key](../using/encryption-column-keys.md) keeps |

## Why these are not flags

Some are the **format**: changing one changes what is on disk, so it is a migration. The rest are **tuned
thresholds** whose defaults were measured. The ones worth changing at run time have a flag, marked settable
above.

## In the source

| What | Where |
|---|---|
| Storage, segments, cache | [`crates/engram-store/src`](https://github.com/dsamford/engram/tree/main/crates/engram-store/src): `lib.rs`, `sst.rs`, `paged.rs`, `adjacency.rs`, `index.rs` |
| Derived structures and planning | [`crates/engram-graph/src`](https://github.com/dsamford/engram/tree/main/crates/engram-graph/src): `lib.rs`, `derived.rs`, `build_budget.rs`, `interp.rs`, `batch.rs`, `pipeline.rs` |
| Vector search, algorithms | the same crate: `hnsw.rs`, `vector_index.rs`, `algo/mod.rs` |
| Memory guards | the same crate: `reclaim.rs`, `stmt_memory.rs`, and [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs) |
| Protocol and parser | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs), [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs) |
| The log | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) |
