# Imported identity

A node can keep the element id it had in the store it came from. You need this when you migrate a
graph whose element ids your applications have stored or handed to clients, such as Neo4j's
`4:<database>:<n>`.

```cypher
UNWIND [{elementId: '4:abc:17', props: {name: 'Ada'}}] AS r
CREATE (n:Person)
SET n = r.props
WITH n, r
CALL engram.identity.adopt(n, r.elementId)
```

```cypher
MATCH (n) WHERE elementId(n) = '4:abc:17'
RETURN n.name AS name, elementId(n) AS id
```

```text
name   id
Ada    4:abc:17
```

## Where it shows

| | |
|---|---|
| `elementId(n)` | answers it, in place of `n:<id>` |
| a node sent to a driver, and the ends of its relationships | carry it as their element id |
| `WHERE elementId(n) = $x`, `WHERE elementId(n) IN $xs` | find the node in one lookup. A list may mix imported ids and Engram's own |
| exports and the change feed | name the node by it, so exporting and importing again keeps it |
| `id(n)` | stays Engram's integer |
| `properties(n)`, `keys(n)`, `n {.*}`, the property map | never show it. It is not a property |

A node without one answers `n:<id>`. Relationships cannot have one.

## Rules

- It is **unique** in the graph and **set once**. A different identity for the same node is refused.
  Setting the same one again does nothing, so you can repeat a load.
- It may not be empty, longer than 512 bytes, or in Engram's own `n:` or `r:` form.
- When the node is deleted, its identity goes in the same transaction, and another node may take it.
- [Dataset import](./datasets.md#import) sets it from a file's `element_id` column.

**Who may set one.** Over Bolt, the session needs the `tenant_admin` role of the graph's realm
(`tenant_admin:<realm>`), and the right to write that node. Applications often decide who may read a
node by its element id, so whoever sets identities could make a node answer to someone else's id. The
server's own roles, `server_admin` included, cannot set one. On a server without authentication, every
session can.

## How it is stored

Two index rows hold each identity: one from a digest of it to the node, and one from the node to it.
The node's own record does not change.

- With encryption at rest, the digest is keyed with the namespace's key, so no identity appears in a
  stored key, and both values are encrypted.
- Backup and restore carry both rows.
- Each lookup is checked against the second row. If two digests ever collide, the answer is "not
  found", and never the wrong node.

## What it costs

A graph with no imported identities pays nothing. Once there is one, statements that call
`elementId()` use the general execution path instead of the faster columnar one.

Identities that have been read are cached, about half a million for the whole server in each of two
generations at most, about 110 MB. The cache holds only committed identities, forgets a node when its
deletion commits, and forgets a realm's or a namespace's when its keys are destroyed. It is the first
thing released when memory is short. Four metrics describe it: `engram_identity_cache_bytes`,
`engram_identity_cache_entries`, `engram_identity_cache_served_total` and
`engram_identity_cache_let_go_total`.

## In the source

| what | where |
|---|---|
| Rules and rows | [`crates/engram-graph/src/identity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity.rs): `identity_refusal`, `MAX_IDENTITY_BYTES` |
| The cache | [`crates/engram-graph/src/identity_cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity_cache.rs) |
| Tests | [`crates/engram-graph/tests/an_imported_identity_is_the_nodes_element_id.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_imported_identity_is_the_nodes_element_id.rs), [`crates/engram-graph/tests/an_imported_identity_is_served_from_the_resolver_cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_imported_identity_is_served_from_the_resolver_cache.rs) |
