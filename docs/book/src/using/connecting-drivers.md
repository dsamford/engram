# Driver examples

Complete programs for connecting to Engram, for each way to log on, and for
retrying work that lost a race. Read [Connecting](./connecting.md) first for the
choice of address and how a session gets its graph.

## What has been tested

| client | in the repository's tests |
|---|---|
| JavaScript, `neo4j-driver` 6.2.0 | yes. A test runs the official driver over TLS with a custom authority: `basic` logon, `executeWrite`, explicit transactions and bookmarks |
| Rust, `engram_bolt::client` | yes. The integration tests and the benchmarks use it |
| Python, `neo4j` | no automated test. The 6.x releases do not check the server's name. The 5.x releases do, and refuse Engram. The 4.4 releases share no Bolt version with it |
| Java, Go, .NET and others | no test connects one |

**Which programs on this page were run.** The JavaScript programs were run against
Engram with `neo4j-driver` 6.2.0, except the `bearer` one. The Python, Java, Go and
Rust programs were not run or compiled.

Engram offers Bolt 6.0 and Bolt 5.8 down to 5.0. A driver that speaks one of
those and does not insist on a server named `Neo4j/…` should connect. Wire
compatibility is shown by the tests above. Full compatibility with every driver
feature is not claimed: a driver that uses something Engram lacks finds out when
it runs.

These driver behaviours are **not established by a test in the repository**:

- reactive and streaming APIs, notifications, and query logging;
- `bearer` logon and client certificates through an official driver. The server
  side of both has its own tests;
- a driver's automatic re-authentication when a token expires;
- connection-pool tuning under load;
- anything on `neo4j://`, except that the routing answer names only
  `localhost:7687`.

## JavaScript

```sh
npm install neo4j-driver
```

This program uses TLS with your own certificate authority, logs on with a
password, writes in a retried transaction, and reads the result back.

```js
import neo4j from 'neo4j-driver'

const driver = neo4j.driver(
  'bolt://localhost:7687',
  neo4j.auth.basic('alice', process.env.ENGRAM_PASSWORD),
  {
    encrypted: 'ENCRYPTION_ON',
    trust: 'TRUST_CUSTOM_CA_SIGNED_CERTIFICATES',
    trustedCertificates: ['/etc/engram/ca.pem'],
  },
)

const session = driver.session()
try {
  await session.executeWrite(tx =>
    tx.run('MERGE (p:Person {id: $id}) SET p.name = $name', {
      id: neo4j.int(1),
      name: 'Ada',
    }),
  )
  const result = await session.executeRead(tx =>
    tx.run('MATCH (p:Person) RETURN p.id AS id, p.name AS name LIMIT 10'),
  )
  for (const record of result.records) {
    console.log(record.get('id').toNumber(), record.get('name'))
  }
} finally {
  await session.close()
  await driver.close()
}
```

For a certificate your system already trusts, use `bolt+s://…` and leave out the
three TLS settings.

**Send integers as `neo4j.int(10)` or a `BigInt` (`10n`).** The driver sends
every plain JavaScript number as a Float. Most comparisons still work, because
`10 = 10.0`. These do not:

- `LIMIT $n` and `SKIP $n` refuse a Float: `LIMIT takes a non-negative integer,
  got Float(2.0)`. Write `LIMIT toInteger($n)` if you cannot change the caller.
- A stored property becomes a Float.
- A list index and a temporal component refuse one.

The driver returns integers as its own `Integer` type. Call `.toNumber()`, or
open the driver with `disableLosslessIntegers: true`.

## Python

```sh
pip install neo4j
```

```python
from neo4j import GraphDatabase, TrustCustomCAs

driver = GraphDatabase.driver(
    "bolt://localhost:7687",
    auth=("alice", "the password"),
    encrypted=True,
    trusted_certificates=TrustCustomCAs("/etc/engram/ca.pem"),
)

def add_person(tx, person_id, name):
    tx.run("MERGE (p:Person {id: $id}) SET p.name = $name", id=person_id, name=name)

def list_people(tx):
    result = tx.run("MATCH (p:Person) RETURN p.id AS id, p.name AS name LIMIT 10")
    return [(record["id"], record["name"]) for record in result]

with driver.session() as session:
    session.execute_write(add_person, 1, "Ada")
    for person_id, name in session.execute_read(list_people):
        print(person_id, name)

driver.close()
```

Use a 6.x release. Older ones cannot connect, for two different reasons:

- The 5.x releases read the server's name and refuse one that does not begin with
  `Neo4j/`.
- The 4.4 releases speak only versions of Bolt older than 5.0, the oldest Engram
  offers. The connection closes in the handshake.

Engram's name is `engram/<version>`, and the
`engram-server` program has no setting to change it. A Rust program that serves
Bolt itself can set another (`BoltServer::set_server_agent`).

Python integers arrive as integers, so `LIMIT $n` works with an `int`.

## Java and Go

No test in the repository runs these. They are written from the protocol facts
above. If your driver's release checks for a server named `Neo4j/…`, it refuses
at the first connection, and Engram has no setting to satisfy it.

```java
import java.util.Map;
import org.neo4j.driver.*;

public class People {
    public static void main(String[] args) {
        try (var driver = GraphDatabase.driver("bolt+s://db.example.com:7687",
                AuthTokens.basic("alice", System.getenv("ENGRAM_PASSWORD")));
             var session = driver.session()) {
            session.executeWriteWithoutResult(tx ->
                tx.run("MERGE (p:Person {id: $id}) SET p.name = $name",
                       Map.of("id", 1, "name", "Ada")).consume());
        }
    }
}
```

```go
package main

import (
	"context"
	"os"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func main() {
	ctx := context.Background()
	driver, err := neo4j.NewDriverWithContext("bolt+s://db.example.com:7687",
		neo4j.BasicAuth("alice", os.Getenv("ENGRAM_PASSWORD"), ""))
	if err != nil {
		panic(err)
	}
	defer driver.Close(ctx)
	session := driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)
	_, err = session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		result, err := tx.Run(ctx, "MERGE (p:Person {id: $id}) SET p.name = $name",
			map[string]any{"id": 1, "name": "Ada"})
		if err != nil {
			return nil, err
		}
		return result.Consume(ctx)
	})
	if err != nil {
		panic(err)
	}
}
```

## Rust

The `engram-bolt` crate holds a small synchronous client. It is not on
crates.io, so depend on it by path or git. It speaks Bolt 5.0 to 5.8, runs one
statement at a time, and logs on with no credentials or with a password.

```rust
use engram_bolt::client::Client;
use std::num::NonZeroU32;

fn main() -> std::io::Result<()> {
    let mut client = Client::connect("127.0.0.1:7687")?;
    let attempts = NonZeroU32::new(10).unwrap();
    client.execute_write(attempts, |c, _attempt| {
        c.run("MERGE (p:Person {id: 1}) SET p.name = 'Ada'")
    })?;
    for row in client.query("MATCH (p:Person) RETURN p.id, p.name")? {
        println!("{row:?}");
    }
    Ok(())
}
```

`Client::connect` uses scheme `none`, which only a server with authentication
off accepts. `Client::connect_with_credentials(addr, name, password)` logs on
with a password. Neither encrypts. For TLS, open the TLS stream yourself and
hand it to `Client::over(stream, Logon::Basic { principal, password })`.
`Client::over_in` also names a namespace.

A Rust program that runs the database in its own process should use the
[library](../embedding/rust.md) instead.

## Each way to log on

### A password

The driver sends `basic`. The server checks it against `[[auth.local]]`:

```toml
[tls]
certificate = "/etc/engram/tls/server.pem"
private_key = "file:/etc/engram/tls/server.key"

[[auth.role]]
name = "writer"

[[auth.grant]]
role = "writer"
action = "read"
resource = "realm:1"

[[auth.grant]]
role = "writer"
action = "write"
resource = "realm:1"

[[auth.local]]
subject = "alice"
verifier = "file:/etc/engram/secrets/alice.phc"
realms = [1]
roles = ["writer"]
```

Make the verifier file with `engram-server --hash-password`, which reads the
password from standard input. To let `alice` create indexes and constraints,
grant `schema_write` too. The driver's `realm` argument to `basic` is not read.

### A single sign-on token

The driver sends `bearer`. The server checks the token against an
[`[[oidc.issuer]]`](../reference/configuration-oidc.md#oidcissuer--single-sign-on).

```js
const driver = neo4j.driver('bolt+s://db.example.com:7687', neo4j.auth.bearer(token))
```

```python
from neo4j import GraphDatabase, bearer_auth

driver = GraphDatabase.driver("bolt+s://db.example.com:7687", auth=bearer_auth(token))
```

When the token expires, the session's next statement is refused with
`Neo.ClientError.Security.TokenExpired`, and an open transaction is rolled back.
Results already computed can still be pulled for a while. See
[Result paging](./result-paging-limits.md#results-and-an-expired-credential).

### A client certificate

The server asks for one in the TLS handshake (`client_auth`), and
[`[[auth.certificate]]`](../reference/configuration.md) maps it to an identity.
The driver sends no credentials.

```js
const driver = neo4j.driver('bolt://localhost:7687', undefined, {
  encrypted: 'ENCRYPTION_ON',
  trust: 'TRUST_CUSTOM_CA_SIGNED_CERTIFICATES',
  trustedCertificates: ['/etc/engram/ca.pem'],
  clientCertificate: neo4j.clientCertificateProviders.rotating({
    initialCertificate: { certfile: '/etc/app/client.pem', keyfile: '/etc/app/client.key' },
  }),
})
```

## Retries

A statement or a commit can lose a race with another session. Engram answers
those with a `Neo.TransientError.*` code, which is the class drivers retry.

| you use | what happens |
|---|---|
| `executeWrite` / `execute_write`, `executeQuery` / `execute_query` | the driver runs your function again in a new transaction. The function may run many times, so keep other side effects out of it |
| `session.run` on its own | the driver does not retry. The server itself re-runs a statement that lost a race, up to 4,096 times by default |
| `beginTransaction`, then `commit` | nobody retries. Catch the error and run the whole transaction again |

One transient code is not retried by drivers:
`Neo.TransientError.Transaction.Terminated`, which a closing server sends.

[Conflicts and retries](./transactions-retries.md) has the full flow, a retry
loop to copy, and every error code.

## What a driver sends and receives

| Cypher value | what the driver gives you |
|---|---|
| integer, float, string, boolean, null, list, map | the driver's own form |
| date, time, datetime, duration | the driver's temporal types |
| node, relationship | the driver's `Node` and `Relationship`. `elementId` is a string such as `n:12` or `r:7`, or the node's [imported identity](./imported-identity.md) |
| path | a list: node, relationship, node, … There is no `Path` object |
| [`VECTOR`](./cypher-support-types.md#vectors) | the driver's vector type on Bolt 6.0, a list of numbers on older versions |
| `MATRIX` | a list of lists of floats |
| `SPARSE` | a map from term to weight |

As a parameter you may send any of the first two rows, and a vector on Bolt 6.0.
A byte array becomes a list of integers. A node, relationship or path is refused
as a parameter. Send its `elementId` instead:

```cypher
MATCH (n) WHERE elementId(n) = $id RETURN n
```

A statement must be sent every parameter it names. See
[Parameters](./cypher-support-clauses.md#parameters).

## In the source

| what | where |
|---|---|
| The Rust client | [`crates/engram-bolt/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/client.rs): `Client`, `Logon`, `execute_write` |
| Which codes a driver retries | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `a_driver_retries` |
| Values on the wire | [`crates/engram-bolt/src/packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs) |
| The live JavaScript driver test | [`crates/engram-server/tests/a_live_driver_keeps_its_bookmarks_through_a_transaction_bound_to_no_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_live_driver_keeps_its_bookmarks_through_a_transaction_bound_to_no_graph.rs), [`crates/engram-server/tests/live/absent-bookmark.mjs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/live/absent-bookmark.mjs) |
