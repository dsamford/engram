# Connection problems and limits

What to check when a program cannot connect, or loses its connection, and the
limits that a connection meets.

## What the error means

| what the driver reports | likely cause | what to do |
|---|---|---|
| the server is "not a genuine Neo4j instance", or an unsupported server product | the driver checks for a server named `Neo4j/…` | use a release that does not ([Driver examples](./connecting-drivers.md#what-has-been-tested)) |
| an unknown Bolt protocol version, or a handshake that ends at once | the driver speaks plaintext and the server expects TLS, or the reverse | match the address scheme to the server: `bolt+s://` for TLS |
| the same, with the right scheme | the driver is too old. It speaks no version of Bolt from 5.0 up, as the Python driver's 4.4 releases do not | use a newer release of the driver |
| it connects, then cannot reach `localhost:7687` | the address uses `neo4j://` | use a `bolt` scheme |
| `Neo.ClientError.Security.Unauthorized`, `authentication failed` | wrong or missing credentials, a locked account, or a server with no accounts configured | check `[auth]`. The server does not say which it is |
| `Neo.ClientError.Security.AuthenticationRateLimit` | too many failed logons for this account or address | wait. Each failure lengthens the wait, up to five minutes |
| `Neo.ClientError.Security.TokenExpired` | the credential expired | log on again |
| `Neo.ClientError.Database.DatabaseNotFound` | the [database](./databases.md) does not exist, is stopped or is not yours to open, or the client named a coordinate the server does not serve | check the name with `SHOW DATABASES`, or leave the database out |
| `Neo.TransientError.General.ConnectionLimitExceeded` | the server is at its connection cap | the driver retries. Close sessions you do not use, or raise the cap |
| the connection closes with no message | it sat idle past the read timeout, or did not log on in time | see [below](#limits-and-timeouts) |

[Errors](../reference/errors.md) lists every code.

## What the handshake does

You need this only when you debug a connection byte by byte.

1. The client sends four bytes, `60 60 B0 17`.
2. The client sends sixteen bytes: four version proposals.
3. The server answers with the version it chose.
4. The client sends `HELLO`, then `LOGON`, then statements.

Engram offers two entries, written `major.minor.range`:

```text
6.0.0    and    5.8.8
```

That is Bolt 6.0, and Bolt 5.8 with the eight minors below it, down to 5.0. A
driver that proposes the manifest form of the handshake gets a manifest reply.
A client with no version in common is refused, and the connection closes.

If the first four bytes are wrong, the server refuses at once. It does not wait
for the other sixteen, so an HTTP client sent to this port fails quickly.

With authentication on, the reply to `HELLO` names the server only as `engram`.
The version comes in the reply to `LOGON`.

## Limits and timeouts

| setting | default | what a client sees |
|---|---|---|
| `--max-connections N` | 512 | a connection past the cap gets as far as `HELLO`, which is refused with `Neo.TransientError.General.ConnectionLimitExceeded` |
| `--read-timeout-secs N` | 300 | a connection that has been idle this long is closed |
| `login_deadline_secs` under `[auth]` | 10 | a connection that has not logged on by then is closed |
| `unauthenticated_per_source` under `[auth]` | 8 | how many connections from one address may be waiting to log on |
| the statement timeout | 30 minutes | a statement is cancelled. See [Result limits](./result-paging-limits.md#timeouts) |

Each connection costs two operating-system threads, a reader and a writer. That
is why there is a cap.

**What counts as idle.** A connection is idle when it has sent nothing, has no
statement running, and has nothing waiting for a worker. A client waiting for a
long query is not idle. A client that holds an unread result and sends nothing
is idle.

The server looks at each connection every half second, or every read timeout
when that is shorter. Idle time counts from the first look after the last
activity. So a client that waited on a long statement has the whole timeout
again after its answer, and at most one look more. If the read timeout stops a
statement that began just as its connection was closed, the failure names
`--read-timeout-secs`.

**Refusals at the cap.** The server negotiates a connection past the cap, over
TLS where it serves TLS, so that it can say why it refuses. It answers these one
at a time and gives each two seconds. At most `unauthenticated_per_source` from
one address, and `unauthenticated_connections` in all, wait to be told. None
waits more than two seconds. One past those numbers is closed without an answer.

## Backpressure

A connection may have at most 8 MiB sent and not yet processed. Past that, the
server stops reading from it until the engine catches up. A client that sends
faster than the engine works is slowed down, and cannot use memory without
limit.

One message may be at most 64 MiB. Before logon succeeds, the limits are 64 KiB
and 4,096 values.

## In the source

| what | where |
|---|---|
| Handshake, message limits | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `MAX_MESSAGE_BYTES`, `PREAUTH_MAX_MESSAGE_BYTES`, `PREAUTH_MAX_VALUES` |
| Caps, timeouts, backpressure | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig` (`max_connections`, `read_timeout`, `max_inflight_bytes`) |
| Wire tests | [`crates/engram-bolt/tests/wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/wire.rs), [`crates/engram-bolt/tests/hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/hostile.rs) |
