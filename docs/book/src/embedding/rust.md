# The Rust library

This tutorial builds a small program with the `engram` crate: it opens a database, writes and reads data, uses a
transaction, handles errors, works from several threads and closes cleanly. When you need the detail of a type
or an option, go to the [Rust API tour](./rust-api.md).

## Add the crate

The crate is not on crates.io. Use a path or git dependency:

```toml
[dependencies]
engram = { git = "https://github.com/dsamford/engram", tag = "v0.3.2" }
```

The one Cargo feature, `server`, is on by default and adds [Bolt serving](./serving.md).

## Open, write, read, close

```rust,ignore
use engram::{Database, Error, Options, Param};

fn main() -> Result<(), Error> {
    let db = Database::open(Options::durable("./data"))?;
    let mut session = db.session()?;

    session.run(
        "CREATE (:Person {name: $name, born: $born})",
        [("name", Param::from("Ada")), ("born", Param::from(1815))],
    )?;

    for row in session.run("MATCH (p:Person) RETURN p.name, p.born", ())? {
        let row = row?;
        println!("{} was born in {}", row.str(0).unwrap_or("?"), row.int(1).unwrap_or(0));
    }

    db.close()?;
    Ok(())
}
```

```text
Ada was born in 1815
```

- `Options::durable` keeps the data in a directory. `Options::in_memory()` keeps nothing after a close, and
  suits tests.
- A `Session` runs one statement at a time. Get as many as you need.
- Parameters are pairs of a name and a value, and `()` means none. All values in one array have one type, so
  mix types with `Param::from`.
- When `run` returns, the write is on disk.

Always pass values as parameters. Never build Cypher from user input.

## Read results

A result borrows its session until you have read it or dropped it.

```rust,ignore
use engram::ValueRef;

// One value: the shortest way for a count.
let people = session.run("MATCH (p:Person) RETURN count(p)", ())?.single();
let people = people.and_then(|v| v.as_int()).unwrap_or(0);

// Any value: match on its kind.
for row in session.run("MATCH (p:Person) RETURN p AS person, p.born AS born", ())? {
    let row = row?;
    match row.by_name("person") {
        Some(ValueRef::Node(node)) => {
            let labels: Vec<&str> = node.labels().collect();
            println!("node {} {labels:?}", node.id());
        }
        Some(other) => println!("{other}"),
        None => {}
    }
}

// Keep a result and go on using the session.
let kept = session.run("MATCH (p:Person) RETURN p.name", ())?.into_result_set();
session.run("CREATE (:Person {name: 'Bo'})", ())?;
println!("{} rows, {people} people before", kept.len());
```

`run(…)?.summary().counters` says what a statement changed.

## Use a transaction

Statements in a transaction are published together, or not at all.

```rust,ignore
use engram::{Error, Session};

fn move_funds(session: &mut Session, amount: i64) -> Result<(), Error> {
    let mut tx = session.begin()?;
    tx.run("MATCH (a:Account {name: 'from'}) SET a.balance = a.balance - $n", [("n", amount)])?;
    tx.run("MATCH (a:Account {name: 'to'}) SET a.balance = a.balance + $n", [("n", amount)])?;
    tx.commit()?;
    Ok(())
}
```

- Dropping `tx` without `commit` rolls it back, so an early `?` leaves nothing behind.
- If a statement in it fails, the transaction is already rolled back. Every later call on it is refused.
- While `tx` lives, the compiler stops you using `session` directly.

## Handle errors and retry

Every failure is an `engram::Error` with a stable code. Two transactions can conflict, and then one is refused
with a retryable error and publishes nothing. Run the whole transaction again:

```rust,ignore
use engram::{Error, Session};

fn move_funds_retrying(session: &mut Session, amount: i64) -> Result<(), Error> {
    let mut attempts = 0;
    loop {
        match move_funds(session, amount) {
            Err(e) if e.is_retryable() && attempts < 5 => {
                attempts += 1;
                if let Some(wait) = e.retry_after() {
                    std::thread::sleep(wait);
                }
            }
            done => return done,
        }
    }
}
```

A single statement outside a transaction is retried for you. Branch on `e.code()`, never on the message.
[Library error codes](../reference/library-errors.md) lists every code.

## Work from several threads

`Database` is cheap to clone, and every clone is the same database. Give each thread its own session:

```rust,ignore
use engram::{Database, Error};

fn record_events(db: &Database) -> Result<(), Error> {
    let results: Vec<Result<(), Error>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4i64)
            .map(|worker| {
                let db = db.clone();
                scope.spawn(move || -> Result<(), Error> {
                    let mut session = db.session()?;
                    session.run("CREATE (:Event {worker: $w})", [("w", worker)])?;
                    Ok(())
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("a worker thread")).collect()
    });
    results.into_iter().collect()
}
```

| type | across threads |
|---|---|
| `Database` | share it, or clone it |
| `Session` | move it (`Send`). It cannot be shared (not `Sync`) |

Statements run on the database's own worker threads, one for each available CPU unless you set `workers`. One
session uses one worker at a time, so use several sessions to run statements in parallel. A statement blocks the
calling thread. In async code, call it from a blocking task. Give a calling thread at least 512 KiB of stack: musl gives
128 KiB where nobody says otherwise.

## Skip Cypher for simple work

```rust,ignore
use engram::graph::Direction;

let mut g = session.graph();
let ada = g.create_node(&["Person"], [("name", "Ada")])?;
let note = g.create_node(&["Note"], [("title", "G")])?;
g.create_relationship(ada, "WROTE", note, [("year", 1843)])?;

for row in g.neighbors(ada, Direction::Outgoing, Some("WROTE"))?.iter() {
    // "r" is the relationship and "m" the node at its other end.
    if let Some(node) = row.by_name("m").and_then(|v| v.as_node()) {
        println!("wrote node {}", node.id());
    }
}
```

Each call is one statement, so a loop of calls costs a statement each. See
[Typed graph operations](./rust-api.md#typed-graph-operations).

## Go further

- [Limit or stop a statement](./rust-api.md#limit-or-stop-a-statement) from another thread.
- [Turn text into vectors](./rust-api.md#turning-text-into-vectors) with a function of yours, a service or a built-in model.
- [Back up a running database](./rust-api.md#back-up-a-running-database).

## Close

```rust,ignore
db.close()?;
```

`close` waits up to 30 seconds for running statements, then cancels them, makes everything durable and releases
the directory. Dropping the last `Database` does the same, but you do not see the error. Call it yourself and
check the result. See [Closing](./rust-api.md#closing).

## Turn on security

`db.session()` above is trusted, because `Options` authenticates nobody unless you ask. To hold users to roles
and grants:

```rust,ignore
use engram::{Credentials, Database, Options, Security};

let db = Database::open(Options::durable("./data").security(Security::Defaults))?;
let mut session = db.authenticate(Credentials::Basic { principal: "alice", password: "…" }, None)?;
```

The first open writes a [bootstrap token](../using/administration.md#the-first-administrator) for the first
administrator. See [Security](./rust-api.md#security).

## Next

- [Rust API tour](./rust-api.md): every option and type.
- [Serving an embedded database](./serving.md): let drivers connect.
- [Transactions and isolation](../using/transactions.md): what a statement and a transaction read.

## In the source

| What | Where |
|---|---|
| the crate's front page and re-exports | [`crates/engram/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/lib.rs) |
| sessions and transactions | [`crates/engram/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/session.rs): `Session`, `Transaction` |
| tests that read as examples | [`a_session_runs_statements_and_reads_what_they_return.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_session_runs_statements_and_reads_what_they_return.rs), [`a_transaction_publishes_everything_or_nothing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_transaction_publishes_everything_or_nothing.rs) |
