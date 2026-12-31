# Connecting

Engram speaks **Bolt**, the wire protocol Neo4j uses, so a program reaches it
through a Neo4j driver. This page gets you connected and says which options to
set. The detail pages cover each driver, and what to do when a connection fails.

| page | what it answers |
|---|---|
| [Driver examples](./connecting-drivers.md) | complete programs for JavaScript, Python, Java, Go and Rust, with TLS, each way to log on, and retries. What a driver sends and receives. What has been tested. |
| [Connection problems and limits](./connecting-problems.md) | what an error means, the handshake, connection limits, timeouts, backpressure |

A program that embeds the engine needs no driver and no socket. See
[Embedding Engram](../embedding/overview.md).

## The shortest working program

This connects to a server on the same machine that has authentication turned
off, as in [Getting started](../intro/getting-started.md). The empty name and
password are ignored.

```js
import neo4j from 'neo4j-driver'

const driver = neo4j.driver('bolt://127.0.0.1:7687', neo4j.auth.basic('', ''))
const { records } = await driver.executeQuery('RETURN 1 AS n')
console.log(records[0].get('n').toNumber()) // 1
await driver.close()
```

```python
from neo4j import GraphDatabase

with GraphDatabase.driver("bolt://127.0.0.1:7687", auth=("", "")) as driver:
    records, summary, keys = driver.execute_query("RETURN 1 AS n")
    print(records[0]["n"])  # 1
```

Use the Python driver's 6.x releases. Older ones cannot connect
([why](./connecting-drivers.md#python)).

## Choose the address

| the server | address |
|---|---|
| has a TLS certificate from an authority your system trusts | `bolt+s://db.example.com:7687` |
| has a TLS certificate from your own authority | `bolt://…` with the driver's custom-authority setting ([example](./connecting-drivers.md#javascript)) |
| has no TLS, and is on this machine | `bolt://127.0.0.1:7687` |

**Use a `bolt` scheme, never `neo4j://`.** A `neo4j://` driver asks the server
for a routing table. Engram's answer always names `localhost:7687` as router,
reader and writer, so such a driver works only on the server's own machine at
the default port.

`bolt+ssc://` encrypts and accepts any certificate, so it does not protect you
from an impostor. Keep it for experiments.

By default the server refuses to serve without TLS on an address that is not
loopback. See [Security posture](./security.md).

## Log on

Authentication is on by default. With nothing configured, the server refuses
every logon. The [configuration file](../reference/configuration.md) decides
which of these it accepts:

| what the driver sends | what the server checks it against |
|---|---|
| `basic`: a name and a password | a local account, `[[auth.local]]` |
| `bearer`: a token | a single sign-on issuer, `[[oidc.issuer]]` |
| no credentials, and a client certificate in the TLS handshake | a certificate identity, `[[auth.certificate]]` |
| anything | nothing, when `[auth]` sets `mode = "off"`. The server accepts that only on loopback, unless the file also sets `allow_off_loopback = true` |

A wrong password, an unknown account and a locked account all get the same
answer: `Neo.ClientError.Security.Unauthorized`, `authentication failed`.

```mermaid
sequenceDiagram
    participant D as Driver
    participant S as Server
    D->>S: TLS handshake (bolt+s)
    D->>S: Bolt magic and version proposals
    S->>D: chosen version
    D->>S: HELLO
    S->>D: server name, connection id
    D->>S: LOGON (credentials)
    S->>D: session bound to one graph
    D->>S: RUN and PULL, or BEGIN
```

The diagram shows a connection opening. The session is bound to a graph at
`LOGON`, and every statement before that is refused.

## Databases and namespaces

**A session is bound to one namespace, and its home is the database `neo4j`.**
Leave the driver's `database` setting out to use it, or name another database of
that namespace. See [Several databases](./databases.md). A name you may not open
is refused with `Neo.ClientError.Database.DatabaseNotFound`.

Engram divides data by **realm** (a tenant) and **namespace** (one graph of that
tenant). A session's graph is chosen like this:

1. The client may name integers `realm` and `namespace` in the Bolt `HELLO`
   message.
2. With authentication on, they are only a claim. `LOGON` binds them if the
   identity belongs to that realm and may use that graph, and refuses the logon
   otherwise.
3. If the client names no realm, the session gets the identity's realm, when it
   has exactly one. If it names no namespace, the session gets the server's
   default namespace, 1.
4. With authentication off, the default is realm 1, namespace 1.

The JavaScript driver 6.2.0 has no setting for these two fields, and no test in
the repository shows another official driver sending them. So with an official
driver, plan for each account to use the default namespace of its one realm. The
in-tree Rust client can name a namespace (`Client::over_in`).

The server serves only the coordinates its configuration declares
([`[[namespace]]`](../reference/configuration-auth.md#namespace)). To read another
graph from a statement, use `USE NAMESPACE`. See
[Shared namespaces](./shared-namespaces.md).

A session bound to no graph can run administrative statements only. That is
what an account whose roles only administer gets.

## Check what you connected to

```cypher
CALL dbms.components() YIELD name, versions, edition
RETURN name, versions, edition
```

```text
name     versions     edition
Engram   ["0.3.2"]    engram
```

## What differs from Neo4j

| | Engram |
|---|---|
| Server name | `engram/<version>`, not `Neo4j/…`. A driver that insists on `Neo4j/` refuses to connect |
| Routing | one server, `bolt` schemes only |
| Databases | [several in a namespace](./databases.md), without aliases or queries across them |
| Impersonation | refused with `Neo.ClientError.Security.Forbidden` |
| Paths | sent as a list of nodes and relationships, not as a `Path` object |
| Fetch size | does not bound the server's memory. See [Result paging](./result-paging.md) |
| Cypher | see [Cypher support](./cypher-support.md) and [the gaps](./cypher-support-gaps.md) |

## Next

- [Cypher support](./cypher-support.md): what you can run.
- [Transactions](./transactions.md): what concurrent sessions see, and how to
  retry.
- [Bolt and PackStream](../reference/bolt.md): the messages in detail.

## In the source

| what | where |
|---|---|
| Offered versions, `HELLO`, `LOGON`, `ROUTE` | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer`, `secure_hello`, `secure_logon`, `finish_logon`, `HOME_DB` |
| Which realm a logon binds | [`crates/engram-bolt/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/session.rs): `logon_realm` |
| Accounts, certificates and namespaces as configured | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `SecurityConfig`, `LocalAccountSetting`, `CertBindingSetting` |
| Tests | [`crates/engram-bolt/tests/an_authenticating_session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/an_authenticating_session.rs), [`crates/engram-server/tests/an_undeclared_namespace_refuses_rather_than_being_created_empty.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_undeclared_namespace_refuses_rather_than_being_created_empty.rs) |
