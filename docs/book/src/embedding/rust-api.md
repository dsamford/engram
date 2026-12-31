# Rust API tour

This page covers the public API of the `engram` crate, type by type. New to the crate? Start with
[the tutorial](./rust.md).

| type or module | what it is |
|---|---|
| [`Options`](#options), `Storage`, [`Security`](#security), `OnFatal` | how to open a database |
| [`Database`](#database), `OpenReport`, `CloseReport`, `Health` | the open database |
| [`Session`](#sessions), `Credentials`, `RunOptions` | one conversation |
| [`Transaction`](#transactions), `TxOptions` | statements published together |
| [`Params`, `Param`](#parameters) | values going in |
| [`Rows`, `Row`, `ResultSet`, `RowRef`, `Summary`, `Counters`](#results) | what a statement returned |
| [`Value`, `ValueRef`, `ValueKind`](#values) | values coming out |
| [`Error`, `ErrorCode`, `Category`](#errors) | failures |
| [`graph`](#typed-graph-operations) | operations without Cypher |
| [`admin`](#looking-after-it) | upkeep and reports |
| [`tools`](#offline-tools) | backup, export and other offline tools |
| [`server`](./serving.md) | the Bolt listener |

`engram::VERSION` is the library's version.

## Options

| constructor | storage |
|---|---|
| `Options::in_memory()` | memory only. A close loses everything |
| `Options::durable(dir)` | a directory, held fully in memory, with a write-ahead log |
| `Options::paged(dir, cache_bytes)` | a directory that may be larger than memory, read through a cache of `cache_bytes` |

| method | sets | default |
|---|---|---|
| `security(Security)` | whether sessions authenticate | `Security::Off` |
| `default_graph(realm, namespace)` | the graph of a session that names none | `(1, 1)` |
| `workers(n)` | how many statements run at once | one for each CPU the process may use, container limits included |
| `row_budget(Option<usize>)` | the most rows a statement may build | sized from the machine's memory. `None` or 0 is no bound, a weakened default |
| `on_fatal(OnFatal)` | what a failed disk does: `Poison` or `Abort` | `Poison` |
| `log_sink(Arc<dyn LogSink>)` | where log lines go | standard error |
| `embed_provider(spec)`, `provider(Provider)`, `embedder_fn(name, space, f)`, `embedder(name, Arc<dyn Embedder>)`, `embed_builtin(dir)`, `embed_builtin_own(dir, length)` | [what `ai.text.embed` asks](#turning-text-into-vectors) | nothing |
| `handoff_spin(u32)` | how often a thread looks for a reply before it sleeps | 4,000 |
| `set(name, value)` | any engine setting, by name | |
| `from_env()` | settings from `ENGRAM_<SETTING>` variables | not read |

```rust,ignore
let options = Options::durable("./data")
    .workers(4)
    .set("group_commit", "true")?
    .set("statement_cache", "512")?;

for (name, takes, does) in Options::settings() {
    println!("{name} ({takes}): {does}");
}
```

`set` refuses a name that does not exist, suggesting the closest one, and a value the setting cannot hold. `-`
and `_` are the same in a name. `from_env` returns the options and a list of each variable it read, with whether
it was applied. `effective()` lists every setting's value.

`metrics_addr` starts a Prometheus endpoint, in plaintext and without authentication. On an address other
machines can reach, it is refused if the security configuration does not allow plaintext there. If it does, or
security is off, it is a weakened default.

### Opens that are refused

| situation | code |
|---|---|
| another database, here or in another process, has the directory open | `Locked` |
| a security configuration that cannot be read or breaks its rules | `InvalidArgument` |
| a paged directory opened with `durable` | `OpenFailed` |
| a directory encrypted at rest, opened with `Security::Off` | `OpenFailed` |
| a directory that cannot be created | `Io` |
| anything else wrong with the directory or configuration | `OpenFailed` |

A refused open leaves no thread and no lock.

### Security

| `Security::` | meaning |
|---|---|
| `Off` | nobody authenticates. There is no audit trail and no administration, and a session may name any graph, which is created when first named. For tests and programs with one user |
| `Defaults` | the server's secure defaults: authentication, an audit trail beside the data, only the default graph, and encryption at rest in a new directory, with a keystore generated beside it |
| `File(path)`, `Toml(text)` | a [configuration](../reference/configuration.md), as the server reads it |

With `Off`, all sessions share one allowance for results not yet taken, `unpulled_results_mb` (1 GiB unless set).
A larger result is refused. 0 removes the bound and is a weakened default.

## Database

| method | returns |
|---|---|
| `Database::open(options)` | the database, ready to answer |
| `open_report()` | `notices`, what the open did, and `weakened`, every default you have weakened |
| `session()`, `session_on(realm, namespace)` | a session on a database that does not authenticate |
| `authenticate(credentials, graph)`, `authenticate_from(client, credentials, graph)` | a session on one that does |
| `authenticates()`, `storage()` | how it was opened |
| `health()` | `Ready`, `Closing`, `Poisoned` or `Closed`. Never waits |
| `admin()` | [upkeep and reports](#looking-after-it) |
| `backup(directory)` | [backs up](#back-up-a-running-database) a paged database while it runs |
| `serve(addr, options)`, `serve_on(listener, options)` | [a Bolt listener](./serving.md) |
| `close()`, `close_within(grace)` | a `CloseReport` |

Check `open_report().weakened` in production. It lists, for example, a keystore kept beside the data, no row
budget, or a metrics endpoint other machines can reach. The same lines go to the log and to the audit trail's
first record.

### Closing

A close does this in order:

1. It takes no new session and stops every listener.
2. It waits for the statements it was given, up to the grace period: 30 seconds (`DEFAULT_CLOSE_GRACE`), or what
   you give `close_within`.
3. It cancels what still runs and refuses what has not begun. Both fail with `Closed`.
4. It makes the log and the audit trail durable, joins every thread, and releases the directory.

| result | meaning |
|---|---|
| `Ok(CloseReport)` | done. `audit_beaconed` says whether the audit trail confirmed its last records, or is `None` without one |
| `CloseIncomplete` | a thread did not stop, so the lock is kept. Call `close` again. It waits again |
| `Poisoned` | the database was poisoned, or its last sync failed. The directory is released: open it again |

Sessions that outlive the database return errors and never hang. After a close, you can move or delete the
directory even while old handles exist. If the last handle is dropped after an incomplete close, the lock is
kept until the process ends.

## Sessions

```rust,ignore
let mut a = db.session()?;                  // the default graph
let mut b = db.session_on(1, 7)?;           // realm 1, namespace 7
a.run("USE harbor MATCH (n) RETURN count(n)", ())?;   // another database of its namespace
let mut c = db.authenticate(
    Credentials::Basic { principal: "alice", password: "…" },
    None,                                   // or Some((realm, namespace))
)?;
```

On a database that authenticates, `session()` is refused with `Unauthorized`. On one that does not,
`authenticate` is refused with `NotOffered`, because no credential would be checked. `Credentials` is `Basic`,
for a local account, or `Bearer { token }`, for a token from a configured identity provider.

| method | what it does |
|---|---|
| `run(text, params)` | runs a statement and returns `Rows` |
| `run_with(text, params, &RunOptions::read_only())` | the same, refusing a write |
| `begin()`, `begin_with(&TxOptions)` | opens a [transaction](#transactions) |
| `graph()` | [typed operations](#typed-graph-operations) |
| `stopper()` | a `Stopper`, which [stops](#limit-or-stop-a-statement) what the session runs, from any thread |
| `last_bookmark()` | the point the last statement or transaction reached |
| `principal()`, `graph_coordinate()`, `id()` | who and where the session is, and its id in audit records |
| `in_transaction()` | whether a transaction is open |

### Limit or stop a statement

```rust,ignore
use std::time::Duration;
use engram::{RunOptions, TxOptions};

// Ended after ten seconds. Nothing of it is kept.
session.run_with("MATCH (n) RETURN count(n)", (), &RunOptions::within(Duration::from_secs(10)))?;

// The same for a whole transaction, and for a typed operation outside one.
let tx = session.begin_with(&TxOptions::within(Duration::from_secs(60)))?;
tx.rollback()?;
let stats = session.graph().within(Duration::from_secs(10))?.algorithm("louvain", "stats", ())?;
```

Each shortens the database's own `statement_timeout`, 30 minutes unless set, and never lengthens it. A statement may run
about a tenth of a second past it.

To stop a statement from another thread, take a `Stopper` first:

```rust,ignore
let stopper = session.stopper();
let run = std::thread::spawn(move || session.run("MATCH (a), (b), (c) RETURN count(*)", ()).map(drop));

// On this thread. `stop` is false while nothing runs yet, so ask until it is true.
while !run.is_finished() && !stopper.stop() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}
```

- A stopped statement fails with `StatementStopped` (2014), and one past its time with `StatementTimedOut` (2012). The
  session goes on. A transaction it ran in is rolled back.
- `true` means that the statement was told. If it was done by then, it answers as usual.
- `stop` ends whatever the session is running. One that comes late can meet the next statement.
- **Batches of `CALL { … } IN TRANSACTIONS` that were committed stay.** The message says how many.

### Relaying other people's logins

`authenticate` opens a session for **your program**. It has local privileges: it may present the bootstrap token
and administer without TLS. So never pass it a credential that arrived from a client.

If your program is a gateway, use `authenticate_from(client, credentials, graph)`. `client` is a label you
choose for the caller, such as its address, of 1 to 256 bytes (`MAX_CLIENT_LABEL_BYTES`).

| | `authenticate` | `authenticate_from` |
|---|---|---|
| failed logins count against | the account | the account and this client's label |
| local privileges | yes | none |
| connection limits | not counted | counted, as a Bolt connection is |

A label that is an IPv6 address is counted by its /64. The audit trail records the whole label.

## Parameters

Pass an array of pairs, a `Params`, or `()`.

```rust,ignore
session.run("RETURN $a + $b", [("a", 1), ("b", 2)])?;

let params = Params::new()
    .with("name", "Ada")
    .with("scores", vec![1.5, 2.5])
    .with("nickname", Option::<String>::None);
session.run("CREATE (p:Person) SET p = $props", Params::new().with("props", Param::Map(
    [("name".to_string(), Param::from("Ada"))].into_iter().collect(),
)))?;
session.run("CREATE (:Person {name: $name, scores: $scores, nickname: $nickname})", params)?;
```

`Param` converts from `bool`, `i32`, `i64`, `u32`, `f64`, `&str`, `String`, and an `Option`, `Vec` or
`BTreeMap<String, _>` of those. It also has variants for dates, times, durations and `Vector(Vec<f32>)`.
`Param::from_value` turns a returned value into a parameter.

- There is no way to pass a node, relationship or path. Pass its id.
- A parameter may nest 62 levels deep (`MAX_PARAM_DEPTH`). A list, a map, a temporal value and a vector are each
  a level.
- A statement and its parameters may take up to `max_message_bytes` (64 MiB unless set).

Past either limit the call is refused with `InvalidArgument` before anything is sent, and the session goes on.
A datetime with a named zone sends its instant and the zone's name, not its offset.

## Results

| type | what it is |
|---|---|
| `Rows` | an iterator of `Result<Row, Error>` that borrows its session |
| `ResultSet` | the whole result, owned |
| `Row`, `RowRef` | one row, owned or borrowed |

| on `Rows` | |
|---|---|
| `columns()`, `len()`, `is_empty()` | the column names and the rows left |
| `single()` | the value of a one-row, one-column result |
| `into_result_set()` | the rows left, owned. The session is free again |
| `summary()` | `bookmark` and `counters` |

`ResultSet` adds `get(row, column)`, `iter()` and `into_rows()`. On a `Row`, use `get(i)`, `by_name(name)`,
`values()`, `into_values()`, and the shortcuts `int(i)`, `float(i)`, `str(i)` and `bool(i)`.

`Counters` holds `nodes_created`, `nodes_deleted`, `relationships_created`, `relationships_deleted`,
`properties_set`, `labels_added`, `labels_removed`, `indexes_added`, `indexes_removed`, `constraints_added` and
`constraints_removed`, counted [as Neo4j counts them](../reference/bolt-statements.md#what-a-statement-changed).
`contains_updates()` says whether any is above 0.

## Values

`Value` owns a value, and `ValueRef` borrows one from a row. Both have `kind()`, `is_null()`, `as_bool()`,
`as_int()`, `as_float()` and `as_str()`, which return `None` for another kind. `ValueRef` also has `as_list()`,
`as_map()`, `as_node()`, `as_relationship()`, `as_path()` and `to_owned()`. `Value::view()` gives a `ValueRef`.

| `ValueRef::` | holds |
|---|---|
| `Null`, `Bool`, `Int`, `Float`, `Str` | the value |
| `List`, `Map` | `len()`, `get()`, `iter()` |
| `Node` | `id()`, `labels()`, `has_label()`, `properties()`, `get(key)` |
| `Relationship` | `id()`, `start()`, `end()`, `rel_type()`, `properties()`, `get(key)` |
| `Path` | `nodes()`, `relationships()`, `elements()` |
| `Date`, `Time`, `LocalTime`, `DateTime`, `LocalDateTime`, `Duration` | their fields: days since 1970-01-01, nanoseconds since midnight, epoch seconds and so on |
| `Vector`, `Matrix`, `Sparse` | `to_f64()` and `as_f32()`; `rows()`, `dim()` and `to_lists()`; `terms()` and `weights()` |
| `Peer` | an entity read from another namespace: `realm()`, `namespace()`, `value()` |

Nothing is lost that Bolt would lose: a path stays a path, and a zoned datetime keeps its zone and its offset.
`ValueRef`, `ValueKind` and `Param` may gain variants, so end a `match` with `_`.

## Transactions

| method | what it does |
|---|---|
| `run(text, params)` | runs a statement. It sees the transaction's own writes, but for a [vector search](../using/cypher-support-search.md#in-a-transaction) |
| `graph()` | typed operations inside it |
| `commit()` | publishes everything and returns the bookmark, once durable |
| `rollback()` | discards everything. So does dropping it |

`TxOptions` has `read_only`, `bookmarks` and `as_of`:

```rust,ignore
// The point just after this write.
session.run("CREATE (:Person {name: 'Cy'})", ())?;
let bookmark = session.last_bookmark().expect("a write leaves a bookmark").to_string();

// Later: read the graph as it was then.
let options = TxOptions::as_of(bookmark);
let mut then = session.begin_with(&options)?;
let count = then.run("MATCH (n) RETURN count(n)", ())?.single();
then.commit()?;
```

`TxOptions::read_only()` refuses writes. `TxOptions::as_of(bookmark)` reads the graph
[as it was](../reference/procedures-snapshots.md). It writes nothing, and its `commit` returns `None`, so
`last_bookmark()` stays where your own work left it.

## Errors

| on `Error` | |
|---|---|
| `code()` | an `ErrorCode`. `number()` and `name()` never change |
| `category()` | whose mistake it was |
| `message()` | text for a person |
| `status()` | the Neo4j status, when the engine decided the failure |
| `is_retryable()`, `retry_after()` | whether to try again, and when |

[Library error codes](../reference/library-errors.md) lists them all. `ErrorCode` may gain codes, so end a
`match` with `_`.

## Turning text into vectors

`ai.text.embed` in a statement can ask one of three things. You name it when you open the database, and nothing else can: no
environment variable, no setting, no default. [Turn text into vectors](../using/text-to-vectors.md) has a whole program.

| what | how | the text |
|---|---|---|
| a function of yours | `embedder_fn` or `embedder` | goes to your function |
| an embedding service | `embed_provider` or `provider` | goes to the host in `url`, over TLS verified against `ca` |
| the [built-in embedder](../using/operations-built-in-embedder.md) | `embed_builtin` | stays in the process |

```rust,ignore
let options = Options::in_memory().embedder_fn("mine", "my-model@1", |texts| {
    // One vector for each text, all of one length.
    Ok(texts.iter().map(|text| my_model(text)).collect())
})?;
let db = Database::open(options)?;
db.session()?.run("MATCH (n:Note) SET n.meaning = ai.text.embed(n.text, 'mine')", ())?;
```

`"mine"` is the name a statement uses, and `"my-model@1"` the space of its vectors.

For a service, `embed_provider` takes the same text as the server's
[`--embed-provider`](../reference/cli.md#embedding-providers). To give the key from memory and not from a file, use
`Provider::with_key(spec, ProviderKey::bearer(key))`.

What your function must know:

- It runs on threads of the database, up to 64 at once. If your model takes one caller at a time, use a lock.
- It cannot be ended from outside. A statement that runs out of time stops waiting, and the call's answer is thrown away. A
  close waits for calls that still run.
- It may not call the database. Such a call is refused as busy.
- The reason it gives for a failure reaches whoever ran the statement.
- Vectors have 1 to 4,096 coordinates.

Within one statement each different text is asked for once, as long as the answers fit in 64 MiB.

## Typed graph operations

`session.graph()` and `tx.graph()` return an `engram::graph::Graph`.

| group | methods |
|---|---|
| nodes | `create_node`, `create_nodes`, `node`, `set_node_properties`, `replace_node_properties`, `add_labels`, `remove_labels`, `delete_node` |
| find nodes | `nodes_with_label`, `find_nodes`, `find_nodes_in_range`, `count_nodes` |
| relationships | `create_relationship`, `relationship`, `set_relationship_properties`, `delete_relationship`, `neighbors`, `count_relationships` |
| search | `vector_search`, `vector_search_within` (among nodes that pass a filter), `vector_search_relationships`, `fulltext_search` |
| procedures | `call`, `algorithm` |
| schema | `create_index`, `create_unique_constraint`, `drop_index`, `drop_constraint`, `indexes`, `constraints`, `labels`, `relationship_types`, `property_keys` |

```rust,ignore
let mut g = session.graph();
let ids = g.create_nodes(&["Person"], vec![
    Params::new().with("name", "Ada"),
    Params::new().with("name", "Bo"),
])?;
g.create_index("person_name", "Person", &["name"])?;
let found = g.find_nodes("Person", "name", "Ada")?;                       // column "n"
let ranked = g.algorithm("pageRank", "stream", [("nodeLabels", vec!["Person"])])?;
```

`algorithm` takes the name, the mode and the [configuration](../reference/procedures-algorithms.md#configuration) of any graph
algorithm, and returns its columns. `keep: true` needs a paged database.

Each call is one statement, with names quoted and values passed as parameters, so it is authorized, limited and
audited like any statement. For many nodes, `create_nodes` is one statement. A name may contain any character
except NUL, and a backtick in it is quoted safely.

## Looking after it

`db.admin()`:

| method | what it does |
|---|---|
| `sync()` | makes the log durable now. If the disk refuses, the database is poisoned |
| `seal()` | seals recent writes into a segment |
| `compact()` | merges segments. Refused with `NotOffered` on a paged database, which does this itself |
| `store()`, `memory()`, `graphs()`, `threads()`, `sessions()`, `security()` | reports |
| `metrics()`, `counters()` | every counter as Prometheus text, or those without labels as a map |
| `settings()`, `settings_asked()` | the settings in force, and those you asked for |
| `poison(reason)`, `poisoned()` | declares the storage lost, and says why it was |

Maintenance threads already seal, sync and compact. Counters belong to the process, so two databases add to the
same ones.

Roles, grants, namespaces, keys and encrypted columns are managed by
[administrative statements](../using/administration.md) on an authorized session. An in-process session needs no
TLS for them, in any profile.

### The log

```rust,ignore
use std::sync::Arc;
use engram::{Database, LogLevel, LogSink, Options};

struct ToMyLogger;

impl LogSink for ToMyLogger {
    fn log(&self, level: LogLevel, line: &str) {
        println!("{level:?} {line}");
    }
}

let db = Database::open(Options::in_memory().log_sink(Arc::new(ToMyLogger)))?;
```

| level | meaning |
|---|---|
| `Error` | the database cannot go on as it was: a failed spill, an audit trail that refuses records |
| `Warn` | something to act on, while the database goes on: a refusal, a long commit pause, a write that will be retried |
| `Info` | everything else |
| `Debug` | diagnostics you switched on |

The sink belongs to the process, so all databases share one. Statements appear with their literals masked, unless
`trace_statement_text` under `[diagnostics]` asks for the text.

### Back up a running database

```rust,ignore
let taken = db.backup("backups/monday")?;                     // a paged database, into an absent or empty directory
tools::verify_backup("backups/monday".as_ref())?;
```

- It returns when the backup is whole. Other sessions go on, and what they commit after the cut is not in it.
- `backup_reserve_mb` stays free on the volume beside the copy. Unless set, it is 5% of the volume or 20 GiB, whichever is
  larger, so **set it on a small disk**.
- One runs at a time. A second is refused with `Busy`.
- On a database that authenticates its sessions it is refused. There a backup is a right: run `BACKUP STORE TO '<directory>'`
  in a session that has it.
- A `durable` database is backed up by `tools::backup`, while it runs too.
- **No backup holds a key.** Copy the keystore after each backup.

## Offline tools

`engram::tools` does what the server's subcommands do. `backup` works while the database runs. The others need a directory
that no database has open.

| function | what it does |
|---|---|
| `backup(data_dir, out)`, `verify_backup(backup)` | copy a durable database's log to a file, and check it |
| `restore(backup, data_dir, as_of)` | restore into an empty directory, all of it or up to a commit timestamp |
| `restore_paged(backup, dir, wal_dir, as_of, security, unproved)` | the same for a paged database's backup |
| `backup_with(…, security)`, `verify_backup_with(…, security)`, `restore_with(…, security, unproved)` | the same for a database encrypted at rest |
| `export(data_dir, out, label, properties, as_of, format)` | write a label's nodes to Parquet or Arrow |
| `import(data_dir, input, label, plaintext)` | load such a file as nodes |
| `export_with(…, security)`, `import_with(…, security)` | the same for an encrypted directory, with the keys the configuration names |
| `audit(arguments)`, `keystore(arguments)` | the server's `audit` and `keystore` commands. Return the exit code |
| `hash_password(password)` | the verifier a local account's configuration needs |

- `backup` is for `durable` databases. For a paged one, see [above](#back-up-a-running-database).
- **Without keys, an encrypted backup is checked but not proved.** The report's `authenticated` says which it was.
- **An unencrypted backup is refused where the database keeps its data encrypted**, because nothing proves who wrote it. If you
  know the backup, pass `Unproved::Accepted`.
- **The keys must be as new as the backup.** Older ones are refused, and the message names the generation that is missing.
- A restore checks everything first and then puts it in place at once. If it fails, the directory is as it was.
- The first open of a restored database gives every tenant a fresh key. An encrypted property takes no new value until
  [`ROTATE COLUMN KEY`](../using/encryption-column-keys.md). Do not open the original again with the same keystore.
- `import` into a directory without data is refused unless `plaintext` is true, because a later open with
  encryption on would find values it did not seal.
- `export` and `import` refuse a directory encrypted at rest. The `_with` forms open it with its keys, given the
  same `Security` you open the database with. Close any database that uses those keys first.
- `export_with` writes the data **in the clear**, to a new file only its owner may read, after recording it on
  the audit trail. `import_with` encrypts an empty directory first, as an open would, unless `plaintext` is
  true.
- Properties encrypted as columns are left out of an offline export. Export them from a session that holds
  `DECRYPT`, with [`engram.export.nodes`](../reference/procedures-exports.md).
- If a directory's encryption marker was deleted, these tools still refuse it when its key table or its files
  show it was encrypted. `export` and `import` look only at the key table beside the directory. If the keys are
  kept elsewhere and the directory holds no data yet, only the `_with` forms can tell.

## In the source

| What | Where |
|---|---|
| options and security | [`crates/engram/src/options.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/options.rs) |
| open, sessions, close | [`crates/engram/src/database.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/database.rs), [`session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/session.rs) |
| results and values | [`crates/engram/src/rows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/rows.rs), [`value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/value.rs) |
| typed operations | [`crates/engram/src/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/graph.rs): `Graph`, `Direction` |
| upkeep and tools | [`crates/engram/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/admin.rs), [`tools.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/tools.rs) |
| the settings table | [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs): `LEVERS` |
| tests | [`a_setting_is_set_by_name_or_refused_by_name.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_setting_is_set_by_name_or_refused_by_name.rs), [`typed_graph_operations_do_what_their_statements_do.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/typed_graph_operations_do_what_their_statements_do.rs) |
