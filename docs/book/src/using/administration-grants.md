# Grants and denies

A grant lets a role do something to a resource, and a deny forbids it. This page gives the
statements, what each kind of statement a client sends needs, and what a session sees when it is
granted only part of a graph.

**Absence is a denial, and a deny beats every allow.**

## The common case

```cypher
GRANT READ  ON GRAPH 7/1 TO staff
DENY  READ  ON GRAPH 7/1 PROPERTIES salary TO staff
GRANT WRITE ON GRAPH 7/1 NODES Person TO support
SHOW PRIVILEGES ON GRAPH 7/1
```

`staff` reads the whole graph but never a `salary`. `support` writes only `Person` nodes.

## The statements

```cypher
GRANT  action ON resource TO role [WHERE condition] [VALID UNTIL 'timestamp']
DENY   action ON resource TO role [WHERE condition]
REVOKE [GRANT | DENY] action ON resource FROM role
```

**Needs:**

| on | who |
|---|---|
| a resource of realm `r` | `tenant_admin:r`, and only to a role declared `FOR REALM r` |
| a read of a [shared namespace](./shared-namespaces.md) (`READ`, `DECRYPT` or `SEARCH` in realm 0) | `security_admin`, because the data is no tenant's |
| anything else in realm 0 | realm 0's own `tenant_admin:0` |
| `SERVER`, or a `PROCEDURE` | `security_admin` |

A role declared `FOR REALM r` can be granted nothing outside realm `r`. So a grant on a shared namespace, the
server or a procedure goes to a role declared without `FOR REALM`, which a security administrator also gives to
the tenant's identities.

`REVOKE` without `GRANT` or `DENY` takes back both. Making a grant that stands already changes nothing.
Every change is felt at a session's next statement.

| resource | is |
|---|---|
| `SERVER` | the server itself, never any tenant's data |
| `REALM r` | every graph of realm `r` |
| `GRAPH r/n` | one graph |
| `GRAPH r/n NODES Label` | one label's nodes |
| `GRAPH r/n RELATIONSHIPS TYPE` | one relationship type |
| `GRAPH r/n PROPERTIES name` | one property, on every label |
| `PROCEDURE name` | one procedure, in any case |

| action | means | on |
|---|---|---|
| `READ` | read nodes, relationships and properties | a realm, a graph, its labels or types; a `DENY` also on a property |
| `WRITE` | create, set, remove and label. On a graph it gives `DELETE` too, unless `DELETE` is denied | a realm, a graph, its labels or types; a `DENY` also on a property |
| `DELETE` | delete nodes and relationships | a realm or a graph |
| `SCHEMA` | indexes and constraints | a realm or a graph |
| `EXECUTE` | call a procedure: a `DENY` only | a procedure, or the server for every procedure |
| `DECRYPT` | return an [encrypted property](./encryption-columns.md#who-reads-it)'s value. It gives `SEARCH` too | a property |
| `SEARCH` | look an encrypted property up by equality without returning it | a property |
| `TRACE` | trace one's own statements | the server |
| `EXPORT` | write the graph's data to a [file on the server](./security-access.md#exports) | a realm or a graph |

### What is refused

**Only what is enforced can be granted.** A deny that is stored and never consulted would forbid nothing, so
every other pair is refused with `Neo.ClientError.Statement.SemanticError`, naming it:

- `TRAVERSE` on anything: a walk is a `READ`;
- `ADMIN` on anything: administration comes from a [built-in role](./administration-roles.md#the-built-in-roles);
- `DELETE` or `SCHEMA` on a label, type or property;
- a `GRANT READ` or `GRANT WRITE` of one property: deny the others instead;
- a `GRANT EXECUTE`: a call needs what the procedure does, and no more;
- a `DENY EXECUTE` naming a procedure the server does not have.

The [configuration file](../reference/configuration-auth.md#roles-and-grants) is held to the same rule, and refuses the
boot. A grant of such a kind already in the catalogue is kept, reported at every boot as a weakened default, and
listed `not enforced` until it is revoked.

Also refused: a data grant to a built-in role, any grant in a realm whose keys were destroyed, a `VALID UNTIL` that is
not in the future, a condition of more than 16 terms, an `IN` list of more than 256 values, and any name or value over
4,096 bytes.

## What each statement needs

A statement needs everything it does, wherever it does it: in a `CALL { … }` body, a `UNION` arm, a `FOREACH`, an
`EXISTS` or a `COUNT`.

| it | needs |
|---|---|
| `CREATE`, `MERGE`, `SET`, `REMOVE` | `WRITE` on the graph, or on some of its labels or types, and then it writes only those |
| `DELETE`, `DETACH DELETE` | `DELETE`, or `WRITE` on the graph. A deny of either forbids it |
| creates or drops an index or constraint | `SCHEMA` |
| calls a procedure that reads | `READ` |
| calls a procedure that writes, an algorithm's `mutate` or `write` mode among them | `WRITE` on the whole graph |
| calls `engram.export.file` | `EXPORT`, beside `READ` |
| calls `engram.checkpoint`, `engram.snapshot.list`, `.pin` or `.release` | the `server_admin` role |
| calls `engram.identity.adopt` | the `tenant_admin:r` role, beside `WRITE` |
| calls `engram.follower.*` | the `follower:r` role |
| calls `engram.snapshot.run` | whatever the statement it runs needs |
| anything else, `SHOW INDEXES` and `SHOW CONSTRAINTS` among them | `READ` on the graph, or on some of its labels |

A statement missing one is refused with `Neo.ClientError.Security.Forbidden`, naming what it needed.

## Granting part of a graph

> **Not a barrier against a hostile user.** Plans and some error texts let a session test guesses about what is
> hidden from it: see [What a plan reveals](../known-limits-access.md#what-a-plan-reveals). Give a user you do not
> trust a graph of their own.

A grant on some labels or types reads, or writes, only those. A deny takes a label, type or property from a role that
can otherwise use the whole graph.

```cypher
GRANT READ  ON GRAPH 7/1 NODES Person TO support          // only people
GRANT READ  ON GRAPH 7/1 RELATIONSHIPS KNOWS TO support   // and who knows whom
DENY  READ  ON GRAPH 7/1 PROPERTIES salary TO staff       // all but the salary
DENY  WRITE ON GRAPH 7/1 NODES Payroll TO staff           // never a payroll node
DENY  WRITE ON GRAPH 7/1 PROPERTIES salary TO staff       // nor anyone's salary
DENY  DELETE ON GRAPH 7/1 TO staff                        // and no deletes
```

### Hidden nodes and relationships

A node is hidden if it carries a denied label, or if the role was granted only some labels and it carries none of them.
**A hidden node or relationship is not there**: no pattern binds it, by a scan, an index, an anonymous or variable-length
hop, a pattern predicate, `EXISTS`, `COUNT` or a comprehension, and no aggregate counts it. No write reaches it, however its
id was learned.

> **To keep a label away, deny it.** A grant on `Person` alone shows every node that carries `Person`, whole: a node that is
> both `Person` and `Payroll` is seen, and `labels(n)` names both. A deny wins over any grant:
>
> ```cypher
> DENY READ ON GRAPH 7/1 NODES Payroll TO support
> ```

One thing shows through: a plain `DELETE` of a node joined by a relationship the session cannot see is refused as still
connected.

### Denied properties

- **In the final `RETURN` it is absent.** `n.salary` is `null`, and `RETURN n`, `properties(n)` and `n {.*}` carry no
  `salary`. `keys(n)` leaves it out everywhere.
- **Anywhere else it is refused**: a `WHERE`, an `ORDER BY`, an aggregate, a `WITH`, an inline property map or a write that
  names it, and any lookup by a computed name. A filter over a value it cannot see would answer wrongly rather than hide it.

### Procedures

Each procedure declares the properties it reads. A call that names a denied one, such as an algorithm's
`relationshipWeightProperty` or `writeProperty`, is refused. So is one naming an encrypted property the session cannot
`DECRYPT`.

- A **cached algorithm result** computed from a denied property is answered as one never cached, so a guessed key does not
  tell that it exists. One built from rows by `engram.algo.project` is served only to a session that may read everything the
  statement that built it could. `engram.algo.result.list` lists only what the session would be served.
- A **full-text, vector or sparse search** over an index that covers a denied property is answered as a search over an index
  that does not exist. The search is answered over the index definition it was checked against, so an index dropped and made
  again under one name never answers with a property the role may not read.
- A procedure that may read any property of the graph, the change feed among them, is refused to a session denied any property or
  held to some labels or types. So is one that declares nothing.

### The schema

- `SHOW INDEXES`, `SHOW CONSTRAINTS` and `db.propertyKeys` leave out every label, type and property the role cannot see.
- A search, a `DROP INDEX`, a `DROP CONSTRAINT` or a filtered `SHOW` that names a hidden index or constraint is answered as one
  that names nothing, and leaves it in place.
- `CREATE INDEX` or `CREATE CONSTRAINT` naming something the role cannot see is refused by name before the graph is read, so the
  refusal says nothing about what the graph holds.
- A name is the graph's. Creating an index under a hidden index's name is refused as already taken, or declares nothing with
  `IF NOT EXISTS`.
- A uniqueness constraint holds over what the role cannot see. Its refusal says that a value already exists, and names no node,
  nor the constraint's label and properties to a role that may not read one of them.

### Writes

Every write is held to what the role may write, whichever clause, procedure or planner makes it.

- A node is written only if it carries a label the role may write and none denied to it. A relationship, only if its type may be
  written. A label denied to it is neither added nor removed, and the node a change of labels leaves behind must
  still be one it may write.
- **`GRANT WRITE … NODES Person` does not limit which labels a `Person` node carries.** The role may add any label not
  denied to it, to a node that keeps a label it may write, and may create `(:Person:Payroll)`. `DENY WRITE` on a label
  keeps the role from adding it.
- A property denied `WRITE` is never set, removed or created, by `SET n = …`, `SET n += …` and an algorithm's `write` mode
  included.
- A label or type denied `WRITE` also keeps its entities from being deleted. A role may still delete a relationship *to* such a
  node, if it may write the relationship's type.

A write the role may not make is refused, naming the label, type or property. It is never skipped, and the statement leaves
nothing behind, except under [`--bulk-ingest`](./bulk-loading.md), whose writes are not transactional.

### What a partial session cannot do at all

These cannot be held to part of a graph, so they are refused by name to a session that sees only part of one:

- `shortestPath`, `MERGE` and `DETACH DELETE`;
- the `SEARCH` clause, which is refused to a session denied any property too;
- `CREATE CONSTRAINT` over any label or type. Building one reads what the session cannot see, and its answer would say something
  about it. An index build answers nothing about values, so `CREATE INDEX` is allowed;
- writing a label or type the session could not then see;
- procedure calls, except the server's own (`engram.checkpoint`, `engram.snapshot.list`, `.pin`, `.release`),
  `engram.snapshot.run`, and the [exports](./security-access.md#exports), which hold what they read to the scope themselves.

Its other statements run more slowly than an unrestricted session's, since every pattern is checked.

The same scope holds in a [shared namespace](./shared-namespaces.md): the grants there decide what a role sees there.

## Conditions

A grant can be limited to principals whose attributes satisfy a condition. Attributes come from a
[single sign-on](../reference/configuration-oidc.md#oidcissuer--single-sign-on) token's metadata claim.

```cypher
GRANT READ ON GRAPH 7/1 TO analysts WHERE attr.dept = 'finance'
GRANT READ ON GRAPH 7/1 TO analysts WHERE attr.region IN ['eu', 'uk'] AND attr.dept = 'risk'
DENY  READ ON GRAPH 7/1 NODES Payroll TO analysts WHERE attr.clearance = 'low'
```

A term is `attr.name = 'value'` or `attr.name IN ['a', 'b']`, and terms are joined by `AND`.

| the attribute | a `GRANT` | a `DENY` |
|---|---|---|
| has exactly one value, and it matches | applies | applies |
| has exactly one value, and it does not match | does not | does not |
| is missing, or has several values | does not | **applies** |

So a missing attribute is never a way out from under a deny. A local account or a certificate carries no attributes: a
conditioned `GRANT` never applies to one, and a conditioned `DENY` always does.

**No condition is decided on part of an attribute.** A token's metadata is taken up to 32 entries, each name at most 64 bytes and
each value at most 256. An entry past that is left out, which makes its attribute missing, and the login's audit record says how
many were left out. An identity that reaches the server with more than 64 attributes, 64 values of one or 256 bytes in one is
refused at `LOGON`.

## Time-boxed grants

```cypher
GRANT READ ON GRAPH 7/1 TO support VALID UNTIL '2030-01-01T00:00:00Z'
```

The timestamp is RFC 3339, in the future. From that moment a session's next statement runs without the grant.
`SHOW PRIVILEGES` shows when each stops. A deny cannot be time-boxed.

This is also the emergency path to a tenant's data: its administrator grants it, for a while.

## In the source

| What | Where |
|---|---|
| Actions, resources, conditions, and which pairs are enforced | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs): `ENFORCEMENT`, `Grant`, `AttrPredicate` |
| Deciding a question for a session | [`crates/engram-authz/src/policy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/policy.rs): `SessionPolicy::decide`, `scope`, `write_scope` |
| What a statement needs | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `authorize` |
| Rows, properties, schema and writes below the statement | [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs) |
| Tests | [`authorization_below_the_statement_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authorization_below_the_statement_over_the_wire.rs), [`an_unenforced_grant_is_refused_when_it_is_made.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_unenforced_grant_is_refused_when_it_is_made.rs) |
