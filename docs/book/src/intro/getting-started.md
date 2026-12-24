# Getting started

This page takes you from a clean checkout to a running server that you have logged in to, written to and restarted.
Most of the time is the compile.

You will build the server, create one account, start the server, connect, and check that your data survives.

## Before you start

- **Rust.** Install it with [`rustup`](https://rustup.rs). The repository pins version 1.95.0, and `rustup` fetches it
  on the first build. The oldest version that can build Engram is 1.89.
- **A C compiler.** Two dependencies, `ring` and `blake3`, need one.
- **About 2 GB of disk** for the build.

[Building from source](../development/building.md) has the detail for each platform.

## 1. Build the server

```sh
git clone https://github.com/dsamford/engram
cd engram
cargo build --release -p engram-server
```

The program is `target/release/engram-server` (`engram-server.exe` on Windows).

## 2. Create an account

Clients must log in. A server with no configuration refuses every login, so you need an account first.

Hash a password. The command reads one line from standard input: type the password and press Enter.

```sh
mkdir secrets
./target/release/engram-server --hash-password > secrets/ada.phc
```

The file holds an argon2id verifier, and not the password. There is no prompt, and the password shows as you type it.

**In Windows PowerShell**, use `| Out-File -Encoding ascii` in place of `>`. PowerShell's `>` writes an encoding that the
server does not read as plain text. The start then fails with `the verifier of local account "ada" is not text`, or it
succeeds and refuses every login.

```powershell
./target/release/engram-server --hash-password | Out-File -Encoding ascii secrets/ada.phc
```

Save this as `engram.toml`:

```toml
# One account, allowed to read, write and change the schema of the default graph.
[[auth.local]]
subject  = "ada"
verifier = "file:secrets/ada.phc"
realms   = [1]
roles    = ["app"]

[[auth.role]]
name = "app"

[[auth.grant]]
role     = "app"
action   = "read"
resource = "realm:1"

[[auth.grant]]
role     = "app"
action   = "write"
resource = "realm:1"

[[auth.grant]]
role     = "app"
action   = "schema_write"
resource = "realm:1"
```

A **realm** is a tenant. A server that declares none serves realm 1. A role can do nothing until a grant says so. The
path after `file:` is relative to the directory you start the server from.

## 3. Start it

```sh
./target/release/engram-server 127.0.0.1:7687 --data-dir ./data --config engram.toml
```

The server prints what it set up. The lines to look for:

```text
[engram-server] configuration: engram.toml (profile default, digest <digest>)
[engram-server] created the keystore at <full path>/data.keys/keystore. BACK IT UP, separately from the data: …
[engram-server] encryption at rest: ON for ./data — every value is sealed in the WAL and in every segment file
[engram-server] durable: ./data/engram.wal
[engram-server] WEAKENED DEFAULT: keys: no [keys] configured — the data is encrypted at rest under a keystore generated beside it at <full path>/data.keys, …
[engram-server] WEAKENED DEFAULT: audit.beacons data.audit-<digest>.beacons shares a filesystem with the audit chain — …
[engram-server] listening on bolt://127.0.0.1:7687
```

- `listening on` comes last. When you see it, the server answers.
- `WEAKENED DEFAULT` names each setting that is less strict than production should be. The two here say that the keys
  and the audit trail's marks share a disk with the data. Both are fine on your own machine. See
  [Weakened defaults](../reference/configuration.md#weakened-defaults).
- A line about a **bootstrap token** also appears, because no account is a security administrator. You can ignore it
  here. It is for [the first administrator](../using/administration.md#the-first-administrator).

If the last line is missing, the message above it says why the server refused to start.

## 4. Connect

Use the `bolt://` scheme, not `neo4j://`.

### Python

```sh
pip install "neo4j>=6"
```

```python
from neo4j import GraphDatabase

driver = GraphDatabase.driver("bolt://127.0.0.1:7687", auth=("ada", "your password"))

with driver.session() as session:
    result = session.run("RETURN 'hello from Engram' AS greeting")
    print(result.single()["greeting"])

driver.close()
```

Older releases of the Python driver cannot connect. The 5.x releases refuse a server that does not call itself Neo4j,
and the 4.4 releases speak only versions of Bolt older than Engram's.

### JavaScript

```sh
npm install neo4j-driver
```

Save this as `hello.mjs` and run it with `node hello.mjs`:

```js
import neo4j from 'neo4j-driver'

const driver = neo4j.driver('bolt://127.0.0.1:7687', neo4j.auth.basic('ada', 'your password'))
const session = driver.session()

const result = await session.run("RETURN 'hello from Engram' AS greeting")
console.log(result.records[0].get('greeting'))

await session.close()
await driver.close()
```

Either program prints `hello from Engram`. To see what you connected to, run:

```cypher
CALL dbms.components() YIELD name, versions, edition
RETURN name, versions, edition
```

```text
name     versions     edition
Engram   ["0.3.0"]    engram
```

## 5. Write something and restart

Run these two statements:

```cypher
CREATE (a:Person {name: 'Ada', born: 1815})
CREATE (b:Person {name: 'Charles', born: 1791})
CREATE (a)-[:KNOWS {since: 1833}]->(b)
```

```cypher
MATCH (p:Person)-[k:KNOWS]->(q:Person)
RETURN p.name AS from, q.name AS to, k.since AS since
```

```text
from   to        since
Ada    Charles   1833
```

Stop the server with `Ctrl-C`, start it again with the same command, and run the `MATCH` again. The row is still there.
Every write is synced to the log in `./data` before the server acknowledges it, and a start replays the log.

## If it does not work

| you see | cause and fix |
|---|---|
| `Neo.ClientError.Security.Unauthorized`: `authentication failed` | A wrong name or password, or an account locked for 15 minutes after five failures in a row. If the password is right, check how `ada.phc` was written: see the PowerShell note above |
| `Neo.ClientError.Security.Unauthorized`: `this identity may not open the requested graph` | The account's roles have no grant on realm 1 |
| `Neo.ClientError.Security.AuthenticationRateLimit` | Several failed logins in a row. Wait, then try once with the right password |
| `Neo.ClientError.Security.Forbidden` on a write | The role has no `write` grant. Check `engram.toml` and restart |
| `Neo.ClientError.Security.Forbidden` saying administrative statements need TLS | Statements such as `SHOW ROLES` need TLS, or `profile = "development"`. See [Administration](../using/administration.md#who-may-run-them) |
| The driver complains about routing | Use `bolt://`, not `neo4j://` |
| The server refuses to start on `0.0.0.0` | Off loopback it needs [`[tls]`](../reference/configuration-tls.md#tls) |
| Your data is gone after a restart | The server ran without `--data-dir`, which keeps everything in memory |

## What was created

| path | what it is |
|---|---|
| `data/` | the database: the write-ahead log `engram.wal`, a lock, and small marker files |
| `data.keys/` | the keystore that encrypts `data/`, and its unlock file. **Without it the data cannot be read** |
| `data.audit/` | the audit trail |
| `data.audit-<digest>.beacons` | marks that show whether the audit trail was cut, beside `engram.toml` |
| `engram.bootstrap-token` | a one-use administrator token, valid for 15 minutes |

The keys sit outside `data/`, so a copy of `data/` alone reads as ciphertext. Back up both, separately. See
[Encryption](../using/encryption-keys.md#encryption-keys).

## Without accounts

For a throwaway test on your own machine you can turn authentication off. Use this as the whole configuration file:

```toml
[auth]
mode = "off"
```

Any credentials are then accepted. The server allows this only on loopback, unless the file says otherwise, and reports
it at every start.

Without `--data-dir` the server keeps everything in memory:

```text
[engram-server] WARNING: in-memory only — a restart LOSES ALL DATA. Pass --data-dir DIR for durability.
```

## Before other people can reach it

Configure [TLS](../reference/configuration-tls.md#tls) and [`[keys]`](../reference/configuration-keys.md#keys), and set
[`profile = "production"`](../reference/configuration-profiles.md#profile), which refuses to start with an unsafe setting. Read
[Security posture](../using/security.md) and [Known limits](../known-limits.md).

## Next

- [Your first graph](./first-graph.md): a worked example that uses the graph.
- [Core concepts](./core-concepts.md): what the words mean here.
- [Connecting](../using/connecting.md): drivers, limits and timeouts.
- [Server CLI](../reference/cli.md): every flag. `--help` lists them too.

## In the source

| what | where |
|---|---|
| The flags and start-up | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
| The configuration file | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs), `FileLocal`, `FileGrant` |
| Logging in, tested end to end | [`crates/engram-server/tests/authentication_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authentication_over_the_wire.rs) |
| Surviving a kill | [`crates/engram-server/tests/durability.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/durability.rs) |
