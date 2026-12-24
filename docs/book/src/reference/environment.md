# Environment variables

A few `ENGRAM_*` variables tune a running server. The rest configure tests and benchmarks. Use this page to
find out whether a variable is read, by what, and what wins over it.

- Most configuration is [command-line flags](./cli.md). A flag wins over its variable.
- Every security setting is in the [configuration file](./configuration.md), never in a variable.

```sh
ENGRAM_QUERY_PARALLELISM=4 ENGRAM_STATS_SECS=60 \
    engram-server --data-dir /var/lib/engram/data --config /etc/engram/engram.toml
```

**Who reads them.** The server binary does, and so does a program that calls `run_server`,
`run_server_with_workers` or `run_server_with_config` from the `engram-server` crate. **A database opened
through the library or the C API reads none of them.** The one exception is `Options::from_env()`, which
applies `ENGRAM_<SETTING>` for each [setting](./server-config.md#settings-by-name), such as
`ENGRAM_WORKERS` or `ENGRAM_ROW_BUDGET`. Those are the settings' names, not the ones below.

## Runtime variables

| variable | value | default | effect |
|---|---|---|---|
| `ENGRAM_SERVER_WORKERS` | integer, at least 1 | one per CPU available | the default for `--workers`. Any other value is ignored |
| `ENGRAM_QUERY_PARALLELISM` | integer | every CPU available | threads one statement may use. The default for `--query-parallelism`. See [below](#what-query-parallelism-turns-on) |
| `ENGRAM_PARALLEL_SLOTS` | integer, at least 1 | the parallelism width | threads all statements share. A statement takes what is free and never waits. See [below](#what-query-parallelism-turns-on) |
| `ENGRAM_NO_PARALLEL_FOLD` | present | unset | keep the count fold on one thread. There is no flag for it |
| `ENGRAM_CONFLICT_ESCALATION` | `0` or `false` | on | turn conflict escalation off |
| `ENGRAM_PATH_ESTIMATE` | `1` | off | the same as `--path-estimate` |
| `ENGRAM_STATS_SECS` | seconds, at least 1 | `30` | how often the counters line is printed when a counter moved. The memory line is printed no more often than every 30 seconds whatever this says, because it walks every graph's structures |
| `ENGRAM_ALGO_TIMING` | `1` | off | write each graph algorithm's phase timings to the log |

`MIMALLOC_ALLOW_THP=0` is read by the allocator of the Linux release and not by Engram. Set it so that memory
the block cache gives back does not stay resident (see
[transparent huge pages](tuning-memory.md#unattributed-stays-high-on-linux-transparent-huge-pages)).

### What query parallelism turns on

A width of 2 or more installs a thread pool and arms four things: the shared slot budget, parallel expansion,
the graph-algorithm lane, and the parallel count fold unless `ENGRAM_NO_PARALLEL_FOLD` is set. Below 2, every
statement runs on one thread, and `ENGRAM_PARALLEL_SLOTS` and `--no-algo-parallel` do nothing.

At width 1 the analytical battery measures 1.3x-5.8x slower on eight of nine LSQB queries. The ninth goes the
other way: q1 is 2.1x *slower* with parallelism on.

The slot budget defaults to the width, so one analytical statement gets the full parallel fold, and a second
one finds the pool empty and runs serially rather than contending for the same cores. Setting it to
`width x clients` gives every concurrent statement the full width. See the [tuning guide](./tuning.md).

### Graph-algorithm ceilings

| variable | setting | default | effect |
|---|---|---|---|
| `ENGRAM_ALGO_NODE_CEILING` | `algo_node_ceiling` | 20,000,000 | nodes a projection may hold before the algorithm is refused |
| `ENGRAM_ALGO_EDGE_CEILING` | `algo_edge_ceiling` | 200,000,000 | the same for edges |
| `ENGRAM_ALGO_BYTE_CEILING` | `algo_byte_ceiling` | 2 GiB, in bytes | the same for the projection's working set |
| `ENGRAM_ALGO_WORK_CEILING` | `algo_work_ceiling` | 10,000,000,000 | the `V x E` product an all-pairs algorithm may cost: betweenness, closeness, and Yen's k-shortest paths scaled by `k`. Their cost is `O(V x E)` where other algorithms are `O(V + E)`, so a projection inside the other ceilings can still be days of work |
| `ENGRAM_ALGO_CACHE_BYTES` | `algo_cache_bytes` | 512 MiB, in bytes | the `mutate` result cache's budget |

- A variable wins over its [setting](./server-config.md#settings-by-name). A database opened through the
  library uses the settings.
- A refusal names the ceiling it hit, by variable and by setting.
- A ceiling raised above its default is a
  [weakened default](./configuration-profiles.md#weakened-defaults): one tenant's algorithm may take that much
  more of the memory and CPU every tenant shares. The boot reports it and names the variable, because the
  environment is in no configuration's digest.
- A variable that does not parse is ignored, and the default stands. A setting that does not parse refuses the
  open.

### Tracing variables

| variable | effect | under `--config` |
|---|---|---|
| `ENGRAM_TRACE_STATEMENTS` | write every statement's shape to the log as it is received | ignored. Use `trace_statements` |
| `ENGRAM_TRACE_COUNTERS` | trace every statement and write its counters, largest first | ignored. Use `trace_counters` |
| `ENGRAM_TRACE_PLAN` | write the plan each statement gets | ignored. Use `trace_plan` |
| `ENGRAM_TRACE_MARKER` | none: the binary always ignores it | ignored. Use `marker` under [`[trace]`](./configuration-limits.md#trace), or grant `TRACE` |

Presence is what counts, not the value. Without a configuration file each of the first three is reported as a
weakened default. The boot names every one it ignores. See
[`[diagnostics]`](./configuration-limits.md#diagnostics).

To trace one statement rather than the whole server, prefix it with the marker, as a principal who holds
[`TRACE`](./configuration-auth.md#tracing-is-a-privilege):

```cypher
/* engram:trace */ MATCH (p:Person)-[:KNOWS]->(f) RETURN count(f)
```

Without the permission the marker is an ordinary comment. The statement runs untraced,
`bolt.trace marker ignored: tracing not permitted` is counted, and the server's log notes it once.

## Variables the configuration file names

A reference in the [configuration file](./configuration.md#rules-the-server-enforces-at-boot) may be
`env:NAME`, and `unlock_env` names a variable. The server then reads that variable, whatever it is called. A
database opened through the library does too, because its configuration asked for it. Each is a weakened
default.

## Other variables the server reads

| variable | effect |
|---|---|
| `HOSTNAME` | the host name an exported audit record's syslog line carries |
| `RUST_BACKTRACE` | Rust's own: a panic prints its backtrace |

## Not configurable by environment

Storage mode, durability, the listen address and every security setting. The first three are command-line
arguments, so that a server never changes its durability because of a variable left in a shell.

## Build-time variables

| variable | effect |
|---|---|
| `ENGRAM_BUILD_ID` | read by the compiler: a revision the server then sends beside its serving hint, as `engram_build`. A build given none sends no such key |
| `ENGRAM_CDEPS_SRC_DIRS` | more directories for the `c-deps` gate to look for package sources in. CI fills it from `cargo vendor` |
| `CARGO_HOME` | where that gate looks first, else `.cargo` in the user's home |

## Test variables

These parameterise tests and never affect a server.

| variable | default | effect |
|---|---|---|
| `ENGRAM_SEED` | `424242` | the seed the determinism test runs |
| `ENGRAM_EXPECTED_DIGEST` | unset | the trace digest that test must reach. Unset, its two runs are compared with each other only |
| `ENGRAM_SWEEP_SEEDS` | `48` | seeds the simulation sweep runs |
| `ENGRAM_SWEEP_N` | per test | the corpus size of the vector-index sweeps |
| `ENGRAM_TCK_PRECISION_LOCKING` | unset | `1` runs the TCK with precision locking on |
| `ENGRAM_CAPI_SKIP_C`, `ENGRAM_CAPI_SKIP_PYTHON` | unset | `1` says this machine has no C compiler, or no Python. The tests that need one then say they tested nothing |
| `ENGRAM_CAPI_SKIP_EXPORT_TABLE` | unset | `1` says the built library's export table is known not to be readable |
| `ENGRAM_CAPI_ELF_SAMPLE` | unset | a real shared object to run the test's ELF reader on |
| `ENGRAM_MEASURE_*`, `ENGRAM_TEST_SEMI_SEEK` | per test | the size, the samples and the arm of tests that measure, most of them run with `--ignored`. Each test's own header names what it reads |

Some tests need something outside the repository, and **say they skipped** when it is not there:

| variable | names |
|---|---|
| `ENGRAM_LSQB_ALL_NINE_DIRS`, `ENGRAM_LSQB_ALL_NINE_SKIP`, `ENGRAM_LSQB_ALL_NINE_SKIP_GENERAL`, `ENGRAM_LSQB_ATTRIB_DIR`, `ENGRAM_LSQBREF_AGREEMENT` | LSQB corpus directories, and what to leave out |
| `ENGRAM_TEST_BAO_ADDR`, with `_TOKEN`, `_CA`, `_NAMESPACE`, `_TRANSIT`, `_KV` | a live OpenBao. See below |
| `ENGRAM_TEST_NEO4J_DRIVER` | a directory whose `node_modules` holds the official JavaScript driver, version 6 or later, run under `node` |
| `ENGRAM_PGWIRE_TEST_ADDR`, with `_USER`, `_DB`, `_SNB_DB` | a live PostgreSQL, for the benchmark harness's client. `ENGRAM_PGWIRE_TEST_REQUIRE_LIVE=1` makes a skip a failure |
| `ENGRAM_TEST_COMPAT_SERVER_BIN`, with `ENGRAM_TEST_COMPAT_SERVER_SHA256` | another build of the server, checked against its digest, for a key-table compatibility test |
| `ENGRAM_TEST_OTHER_FILESYSTEM` | a directory on another filesystem, for the production profile's split-unlock test. Unset, the test looks for one itself |

`ENGRAM_TEST_ZITADEL_ISSUER`, with the `ENGRAM_E2E_*` identities, points the single sign-on test at a live
Zitadel. Unset, the same tests run against an in-process stand-in.

**The OpenBao tests.** CI starts a throwaway `bao server -dev -dev-tls`, names it, and fails if a test says it
skipped. The token must also reach the key table's record, `<kv>/data/<transit prefix>key-table`, and
`<kv>/data/<transit prefix>key-table-columns` beside it, or the server under test is refused at boot. `<kv>` is
the mount `ENGRAM_TEST_BAO_KV` names, `secret` when unset, which the test gives its server as `anchor_mount`.

**The driver test.** CI installs `neo4j-driver` 6.2.0 with `npm ci` from
`crates/engram-server/tests/live/package-lock.json`, and fails if the test says it skipped.

## Benchmark harness variables

Read only by `engram-bench`, and by its tests.

| variables | for |
|---|---|
| `ENGRAM_PORT_OPEN_PAGED`, `ENGRAM_PORT_PAGED`, `ENGRAM_PORT_PAGED_DIR`, `ENGRAM_PORT_PERSIST_IDX`, `ENGRAM_PORT_ROW_BUDGET`, `ENGRAM_PORT_COLUMN_BUDGET_FACTOR`, `ENGRAM_PORT_DEGREE_TABLE_AFTER`, `ENGRAM_PORT_BISECT`, `ENGRAM_PORT_BISECT_SQL` | `portbench`: how it opens the store, and what it bisects |
| `ENGRAM_PORT_NO_LATE`, `_NO_SEEK`, `_NO_FRONTIER`, `_NO_COLUMNAR`, `_NO_DEGREE`, `_NO_COMPACT`, `_NO_MS_BATCH`, `_NO_BI7` | `portbench`: one mechanism, or one query, switched off |
| `ENGRAM_PORT_IC2`, `_IC3`, `_IC11` | `portbench`: turn on three plans that are off by default, because each needs the relationship-type names of LDBC's schema. A server has no switch for them |
| `ENGRAM_BURST_ATTRIB_DIR`, `_N`, `_PAGED`, `_SET_FIRST`, `_CHURN_THREADS`, `_CHURN_PAD`, `_LEVERS`, `_MAINT` | what a rebuild after a burst of writes costs |
| `ENGRAM_RELATTRIB_PLAN`, `_BATCH`, `_BULK`, `_LIMIT`, `_MODES` | relationship ingest |
| `ENGRAM_BENCH_BASELINE` | `portserve`: turn off selectivity-based anchor choice and incremental cache maintenance, to measure the difference |
| `ENGRAM_BENCH_SYS_ROOT`, `ENGRAM_BENCH_PROC_ROOT` | stand-ins for `/sys` and `/proc` where the report reads the machine |

## In the source

| What | Where |
|---|---|
| The boot's variables | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig::from_env`, `installed_query_parallelism`, `apply_algo_ceilings` |
| The tracing variables | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `DIAGNOSTIC_VARIABLES`, `adopt_diagnostic_variables` |
| The library's | [`crates/engram/src/options.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/options.rs): `Options::from_env` |
| That the library reads nothing else | [`crates/engram/tests/the_library_reads_no_environment_unless_it_is_asked.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/the_library_reads_no_environment_unless_it_is_asked.rs) |
