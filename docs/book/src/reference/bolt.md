# Bolt and PackStream

Engram's network protocol is **Bolt**, the one Neo4j uses, with values encoded in **PackStream**. You need this
page to write a client, read a packet capture or work on the server. To use an existing driver, read
[Connecting](../using/connecting.md) instead.

| page | answers |
|---|---|
| this page | How does a connection open? Which messages exist, and in which state is each valid? |
| [Running statements over Bolt](./bolt-statements.md) | What do the extras do? How are results paged, stopped, counted, explained and traced? |
| [Values over Bolt](./bolt-types.md) | How is each value encoded, and what is lost? What are the size limits? |

## A connection from start to finish

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: 60 60 B0 17, then four version proposals
    S->>C: the chosen version
    C->>S: HELLO
    S->>C: SUCCESS (server agent, connection_id)
    C->>S: LOGON (credentials)
    S->>C: SUCCESS
    C->>S: RUN, PULL
    S->>C: SUCCESS (fields), RECORD ..., SUCCESS (bookmark)
    C->>S: GOODBYE
```

The diagram shows a session that runs one statement on Bolt 5.1 or later. `RUN` and `PULL` can be sent
together without waiting.

## The handshake

The client sends 20 bytes: the magic `60 60 B0 17`, then four proposals of four bytes each. The server answers
with the four bytes of the version it chose.

| version | support |
|---|---|
| Bolt 6.0 | yes |
| Bolt 5.0 to 5.8 | yes |
| anything else | refused, and the connection closes |

A proposal is a range: `00 range minor major`. The server takes the first proposal that overlaps what it offers,
and picks the highest version in the overlap. 5.0 is the lowest because that is where `element_id` begins.

A wrong magic is refused after four bytes, so an HTTP client that reaches the port fails at once.

**Manifest negotiation.** A client that proposes `00 00 01 FF` receives every version the server offers
(`6.0`, and `5.8` down to `5.0`) and an empty set of capabilities, then names its choice. Choosing a version
that was not offered, or any capability, is refused.

## Messages

Each message is a PackStream structure, sent in chunks of at most 65,535 bytes and ended by an empty chunk.

### Client to server

| message | tag | what it does |
|---|---|---|
| `HELLO` | `0x01` | opens the session. Carries `user_agent` and, optionally, the integers `realm` and `namespace`. Before Bolt 5.1 it also carries the credentials |
| `LOGON` | `0x6A` | sends credentials: `basic`, `bearer`, or none with a verified client certificate. See [`[auth]`](configuration-auth.md#auth) |
| `LOGOFF` | `0x6B` | ends the login, closes open results and rolls back an open transaction |
| `RUN` | `0x10` | runs a statement, with parameters and [extras](./bolt-statements.md#extras) |
| `PULL` | `0x3F` | fetches records: `{n, qid}` |
| `DISCARD` | `0x2F` | the same, without sending the records |
| `BEGIN` | `0x11` | starts an explicit transaction, with extras |
| `COMMIT` | `0x12` | publishes the transaction's writes |
| `ROLLBACK` | `0x13` | discards them |
| `RESET` | `0x0F` | clears a failure, closes open results and rolls back an open transaction |
| `ROUTE` | `0x66` | asks for a routing table |
| `TELEMETRY` | `0x54` | accepted and ignored |
| `GOODBYE` | `0x02` | closes the connection, in any state |

`ROUTE` names one address, `localhost:7687`, as router, reader and writer for the database `neo4j`, with a `ttl`
of 300. That is right only for a client on the server's own host and default port, so use `bolt://` rather than
`neo4j://`.

### Server to client

| message | tag | meaning |
|---|---|---|
| `SUCCESS` | `0x70` | it worked, with metadata below |
| `RECORD` | `0x71` | one result row |
| `IGNORED` | `0x7E` | the session has failed and waits for `RESET` |
| `FAILURE` | `0x7F` | the [failure map](./errors.md#what-a-client-receives) |

| `SUCCESS` of | metadata |
|---|---|
| `HELLO` | `server`, `connection_id`, and `protocol_version` after a manifest negotiation |
| `RUN` | `fields`, `qid`, `t_first`, and from Bolt 5.8 `db` |
| `BEGIN` | from Bolt 5.8, `db` |
| `PULL`, `DISCARD` | `has_more`, or at the end `t_last`, `bookmark` and, when something changed, [`stats`](./bolt-statements.md#what-a-statement-changed) |
| `COMMIT` | `bookmark` |

`t_first` and `t_last` are the statement's
[server time](observability-tracing.md#a-statements-server-time-in-its-summary).

## Session states

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> ManifestPending: manifest proposed
    Handshake --> Negotiated: version chosen
    ManifestPending --> Negotiated: version named
    Negotiated --> AwaitingLogon: HELLO, Bolt 5.1+
    Negotiated --> Ready: HELLO, Bolt 5.0
    AwaitingLogon --> Authenticating: LOGON
    Authenticating --> Ready: verified
    Authenticating --> Closed: refused
    Ready --> AwaitingLogon: LOGOFF
    Ready --> Failed: FAILURE
    Failed --> Ready: RESET
```

The diagram shows a session's states. `GOODBYE` or a broken connection closes it from any of them. With
authentication off, `LOGON` leads straight to `Ready`.

| state | accepts |
|---|---|
| `Negotiated` | `HELLO` |
| `AwaitingLogon` | `LOGON` |
| `Ready` | `RUN`, `PULL`, `DISCARD`, `BEGIN`, `COMMIT`, `ROLLBACK`, `ROUTE`, `TELEMETRY`, `LOGOFF`, `RESET` |
| `Failed` | `RESET`. Everything else is answered `IGNORED` |

`COMMIT` and `ROLLBACK` with no open transaction succeed and change nothing.

A message that its state does not accept, or that is not in the table, gets no `FAILURE`: the connection closes.
See [Wire refusals](./errors-process.md#wire-refusals).

### Logging on

- `HELLO` claims a realm and namespace. With authentication on, `LOGON` verifies the credentials and binds the
  session to that graph, or refuses both and closes the connection. With it off, `HELLO` binds the graph and
  `LOGON`'s credentials are not checked.
- A `HELLO` before Bolt 5.1 must carry credentials when authentication is on, or come over a connection with a
  verified client certificate.
- Messages sent behind the first `LOGON` wait for it. Together they may be at most 64 KiB, or the connection
  closes without a reply. Behind a later `LOGON`, the usual message limit applies.
- After `LOGOFF`, the session has no graph until the next `LOGON` binds one. With authentication off it keeps
  the one `HELLO` bound. The connection still counts toward the
  [connection limits](configuration-limits.md#limits) of the identity that last used it.
- An administrator's session may be bound to no graph. It runs administrative statements and
  [`engram.checkpoint`](./procedures-operations.md#engramcheckpoint), and is refused anything that needs a graph.

With authentication on, every `RUN`, `BEGIN`, `COMMIT` and `ROUTE` first checks that the credential has not
expired and the session has not been revoked, and picks up changed grants. `COMMIT` also decides again the
rights its writes were made under. See
[After logging in](./errors-conditions.md#after-logging-in).

## What the server tells a client about itself

| when | `server` |
|---|---|
| authentication off, in `HELLO` | `engram/<version>` |
| authentication on, in `HELLO` | `engram` |
| authentication on, in `LOGON`, or in `HELLO` before Bolt 5.1 | `engram/<version>` |

Some drivers, such as the Python driver's 5.x releases, refuse a server whose agent does not start with `Neo4j/`. See
[Connecting](../using/connecting.md). A program that embeds the protocol can change the agent with
`BoltServer::set_server_agent`. `engram-server` has no setting for it.

Before authentication, a client learns only the agent, `protocol_version` and `connection_id`: `bolt-` and 32
random hex digits, so clients cannot count each other. Two more keys follow a login, or appear in `HELLO` when
authentication is off:

- `engram_serving`: the block cache size, per-statement parallelism and worker count. In `LOGON`'s reply with
  authentication on.
- `engram_build`: the build's identity, only in builds compiled with `ENGRAM_BUILD_ID`, and only in `HELLO` with
  authentication off.

## Two parts of `engram-bolt` you can reuse

**The protocol without a network.** `BoltServer::feed(&[u8]) -> Result<Vec<u8>, WireError>` takes bytes and
returns bytes. It never touches a socket, which is how the protocol is tested. `engram-server` connects it to
sockets.

**A small client.** `engram_bolt::client::Client` is a synchronous Bolt 5.0 to 5.8 client, used by the tests and
benchmarks. It runs one statement at a time.

| call | what it does |
|---|---|
| `run`, `run_fetching`, `query`, `query_with` | run one statement and read its result |
| `begin`, `commit`, `rollback` | an explicit transaction. After `commit`, `last_bookmark` holds its bookmark |
| `execute_write` | a managed transaction: runs your work again when it is refused with a retryable code, up to a number of attempts you set |
| `client::failure_code` | the status code inside an error |
| `server::a_driver_retries` | whether a driver retries a code: every `Neo.TransientError` except `Neo.TransientError.Transaction.Terminated` |

After a refusal, the client sends `RESET` itself, so it is ready for the next statement.

## In the source

| What | Where |
|---|---|
| states, messages, handshake and routing | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer`, `State`, `OFFERED`, `handshake`, `handle` |
| the encoding | [`crates/engram-bolt/src/packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs): `Decoder`, `encode_value_for` |
| what a server says about how it serves | [`crates/engram-bolt/src/serving.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/serving.rs): `ServingHint`, `BUILD_ID` |
| the client | [`crates/engram-bolt/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/client.rs): `Client` |
| tests | [`wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/wire.rs), [`hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/hostile.rs), [`an_authenticating_session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/an_authenticating_session.rs) |
