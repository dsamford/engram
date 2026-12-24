# Shared namespaces

One copy of common data that many tenants can read from their own statements, such as a drug
formulary, a table of units or a taxonomy. Without it, each tenant would keep a copy, and the copies
would drift apart.

A tenant's session can read a shared namespace and never write it. What it reads comes back as values:
you can return a node and use its properties, and you cannot walk from it or change it.

```cypher
MATCH (p:Prescription)
WITH p.patient AS patient, p.drug AS code
CALL (code) {
  USE NAMESPACE 5
  MATCH (d:Medicine {code: code})
  RETURN d
}
RETURN patient, d.name AS drug
```

## Set one up

```mermaid
flowchart LR
    A[Declare the namespace] --> B[Fill it, as a member of realm 0]
    B --> C[Grant a tenant's role READ]
    C --> D[The tenant reads it with USE NAMESPACE]
```

### 1. Declare it

In the [configuration file](../reference/configuration.md):

```toml
[[namespace]]
realm = 0
namespace = 5
role = "system"
```

Or by statement, as a server administrator:

```cypher
CREATE NAMESPACE 5 AS SYSTEM
CREATE NAMESPACE 3 AS OVERLAY FOR REALM 8
SHOW NAMESPACES
```

| form | declares |
|---|---|
| `AS SYSTEM` | a shared namespace. It lives in realm 0, the system realm |
| `AS OVERLAY FOR REALM r` | another graph of tenant `r`, which only that tenant reads |

Run each statement on its own, [over TLS](administration.md).

A namespace declared by statement is served from then on, after restarts too. A shared namespace's
number is its own: no tenant can have it. Two tenants may each have an overlay with one number. In one
realm, a number is never declared twice, even after a drop. `SHOW NAMESPACES` lists each with its role (`system` or
`tenant`) and its state: `live`, `dropped` after `DROP NAMESPACE`, or `shredded` once its realm's keys
are destroyed. The last two are refused to every session. See
[Administration](administration-tenants.md#declaring-a-namespace).

### 2. Fill it

It is an ordinary graph of realm 0. Use an account that belongs to realm 0 and may write it:

```toml
[[auth.role]]
name = "curator"

[[auth.grant]]
role = "curator"
action = "read"
resource = "namespace:0/5"

[[auth.grant]]
role = "curator"
action = "write"
resource = "namespace:0/5"

[[auth.local]]
subject = "curator"
verifier = "file:/run/secrets/curator.phc"
realms = [0]
roles = ["curator"]
```

The client must name namespace 5 in its Bolt `HELLO`. The JavaScript driver 6.2.0 has no setting for
that. The in-tree Rust client does (`Client::over_in`). See
[Databases and namespaces](./connecting.md#databases-and-namespaces).

### 3. Grant a read

A security administrator does this, because the data belongs to no tenant:

```cypher
GRANT READ ON GRAPH 0/5 TO clinicians
```

**The role must be declared without `FOR REALM`:** `CREATE ROLE clinicians`. A role declared
`FOR REALM r` belongs to that tenant and can be granted nothing outside it, so this grant is refused. See
[Roles](administration-roles.md).

Or in the configuration file, with `resource = "namespace:0/5"`. The grant covers this one namespace. A
write still needs membership of realm 0, whatever is granted.

## Read it

`USE NAMESPACE n` goes first in a statement, first in an arm of a `UNION`, or first in a `CALL { }` body.
First in a statement or an arm, it applies to all of it:

```cypher
USE NAMESPACE 5 MATCH (d:Medicine) RETURN d.name AS name
```

In a `CALL { }` body, the body sees only what you import, in `CALL (…)` or by a `WITH` right after
`USE`. Import values such as a code or a name. A node of your own namespace cannot be passed in.

You can name your own namespace, a shared one, or another of your tenant's. Anything else is refused
with `namespace n is not open to this session`. The words are the same whether the namespace belongs to
someone else or does not exist.

A read of another namespace always sees its newest data, even in a transaction that is reading its own
graph at a snapshot.

## What comes back

A node or relationship arrives whole, with its labels or type and its properties. Ids belong to one
namespace, so node 12 there and node 12 here are different nodes:

- they are never equal, and `DISTINCT` and grouping keep them apart;
- the element id names the namespace: `n:5:12`, where your own is `n:12`.

**Take element ids outside the body.** `elementId(d)` *inside* a read of namespace 5, or in a statement
that begins with `USE NAMESPACE 5`, gives the short form `n:12`. In your own namespace that names another
node. Return `d` from the `CALL { }` body and call `elementId(d)` after it, or take the element id from
the node your driver receives.

## What is refused

Each is refused by name:

| you try to | instead |
|---|---|
| match, walk from, change or delete a node from there: `MATCH (d)-->(x)`, `SET d.x = 1` | do the matching inside the `CALL { }` body |
| call `id(d)` outside the body | `elementId(d)` |
| pass one of your own nodes into the body | pass its properties |
| write inside the body | write as a member of realm 0 |
| read a third namespace from inside the body | use two `CALL { }` clauses |
| put `USE NAMESPACE` anywhere but first, or inside `EXISTS { }` or `COUNT { }` | move it |

A node, relationship or path can never be sent back as a parameter, whichever namespace it is from. Send
the properties you need.

## Encrypted properties

A shared namespace has its own [encrypted properties](encryption-columns.md#column-encryption) and its own
keys. To read one, a tenant needs `DECRYPT` on it there:

```cypher
GRANT DECRYPT ON GRAPH 0/5 PROPERTIES code TO clinicians
```

- Your own namespace's encrypted properties do not affect this read, even if the names match.
- A value keeps the rules of the namespace it came from for the rest of the statement. Without `DECRYPT`
  it is refused by name, and is never read as missing. With it,
  [the rules](encryption-column-queries.md#the-short-version) for values computed from encrypted properties apply. So do
  they to a value you decrypt in your own namespace and import.
- A `SEARCH` without `DECRYPT` looks up at most 64 values in one statement, over all the namespaces it
  reads.

## Audit

A refused read of another namespace is recorded as a denial that names it. `AUDIT READS` on a shared
namespace's property records reads made through `USE NAMESPACE`, and names the namespace.

## In the source

| what | where |
|---|---|
| Reading another namespace | [`crates/engram-graph/src/federation.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/federation.rs): `Federation`, `PeerRef` |
| Which namespaces a session may name | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) |
| Tests | [`crates/engram-graph/tests/reading_another_namespace.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reading_another_namespace.rs), [`crates/engram-server/tests/a_cross_namespace_read_is_authorized_per_source.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_cross_namespace_read_is_authorized_per_source.rs) |
