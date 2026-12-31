# Serving an embedded database

A program that embeds Engram can also serve its database over Bolt, so that drivers and `cypher-shell` can
connect to it. You can start and stop serving while the database stays open.

```rust,ignore
use engram::server::ServeOptions;
use engram::{Database, Error, Options, Security};
use std::time::Duration;

fn main() -> Result<(), Error> {
    let db = Database::open(Options::durable("./data").security(Security::Defaults))?;
    let server = db.serve("127.0.0.1:7687", &ServeOptions::new())?;
    println!("listening on {}", server.url());

    // Your program's sessions and the drivers now share one database.

    server.shutdown(Duration::from_secs(10)); // the port is free, and the database goes on
    db.close()?;
    Ok(())
}
```

Drivers and your own sessions use the same store, graphs, grants, limits and audit trail. Each sees the other's
committed writes.

## An open port has to be asked for

If your database authenticates nobody, anyone who reaches the port can read and change everything. So serving it
is refused with `NotOffered` until you say you mean it:

```rust,ignore
// Refused: nobody asked for an open port.
let refused = db.serve("127.0.0.1:0", &ServeOptions::new());
assert!(refused.is_err());

// Served to this machine only.
let local = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;

// Served to other machines.
let public = db.serve(
    "0.0.0.0:7687",
    &ServeOptions::new().allow_unauthenticated().allow_off_loopback(),
)?;
```

| database | loopback address | address other machines can reach |
|---|---|---|
| authenticates | served | served as its configuration allows. Plaintext is refused unless the configuration permits it |
| does not authenticate | needs `allow_unauthenticated` | needs `allow_off_loopback` as well |

`Security::Off` has no certificate, so it always serves plaintext. Use a configuration with a `[tls]` section to
serve TLS.

**What serving weakens.** `Server::weakened()` lists what this address adds to the
[open report](./rust-api.md#database), such as plaintext or no authentication reachable from other machines.
Each line also goes to the log, and to the audit trail when there is one, before the first connection is
accepted. If the audit trail cannot take the record and is set to fail closed, the listener is refused.

## The listener

`serve(addr, options)` binds the address and returns once it accepts connections. Port 0 asks the system for a
free port. `serve_on(listener, options)` takes a `TcpListener` you bound yourself, for example one from a
supervisor.

| `Server` method | |
|---|---|
| `local_addr()`, `url()` | the address, and `bolt://…` or `bolt+s://…` |
| `accepting()` | whether it still accepts connections |
| `weakened()` | see above |
| `connections()` | each connection's id and peer address |
| `close_connection(id)` | disconnects one. `false` if this listener has no such connection. Nothing the client sent that had not started is run after it returns. A statement already running is stopped, unless it finishes first |
| `shutdown(within)` | stops it |
| `wait()` | blocks until it stops accepting |

You can run several listeners on one database, such as a local one for tools beside a public one. Each has its
own connections. Dropping a `Server` value does **not** stop the listener. Closing the database stops them all.

## Stopping

`shutdown(within)` stops accepting, waits up to `within` for that to take effect, and then disconnects this
listener's clients.

| it returns | meaning |
|---|---|
| `true` | the port is free and the connections are closed |
| `false` | it had not stopped in time, and its connections are still open |

There is no grace period for running statements. A statement whose client is disconnected is cancelled. Replies
already produced are still sent. A write the client was told about is durable. One it was not told about was
not acknowledged.

To let statements finish, use `db.close()`, which waits for them. See [Closing](./rust-api.md#closing).

## From C

`engram_database_serve`, `engram_server_address`, `engram_server_accepting`, `engram_server_weakened`,
`engram_server_shutdown` and `engram_server_free` do the same. See
[C API functions](./c-api-functions.md#serving).

## Compared with `engram-server`

The server binary starts the same engine and adds command-line options, signal handling, a memory ceiling and
exit codes. It reads environment variables, writes its log to standard error and ends its process when the disk
fails.

## In the source

| What | Where |
|---|---|
| `serve`, `ServeOptions` and `Server` | [`crates/engram/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/server.rs) |
| the listener | [`crates/engram-server/src/host.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/host.rs): `ServerHandle` |
| tests | [`a_database_is_served_over_bolt_and_stops_being_served.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_database_is_served_over_bolt_and_stops_being_served.rs) |
