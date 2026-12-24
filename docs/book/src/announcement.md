# Hello, World! Meet Engram 👋

**Engram 0.3.0 is public: a property-graph database written in Rust.** openCypher over Bolt, MIT licensed, one binary, no JVM. Or embed the same engine through a Rust crate or C ABI.

## Many tenants, one database
**Realms.** Each tenant is a realm, with its own graphs, encryption keys, roles and limits. A login is bound to one realm, and every storage key starts with it, so a query can't wander into another tenant's graph.

**Shared upstream graphs.** Keep common data once (a drug catalogue, a taxonomy) and let every tenant combine it with their private graph in one query:
```cypher
MATCH (p:Prescription)
WITH p.patient AS patient, p.drug AS code
CALL (code) {
  USE NAMESPACE 5  // the shared graph
  MATCH (d:Medicine {code: code}) RETURN d
}
RETURN patient, d.name
```
Tenants need a grant, can only read it, and never see who else uses it. Graphs join on values; stored relationships stay inside one graph.
How it works: <https://dsamford.github.io/engram/using/shared-namespaces.html>

## Security
**On by default:** logins, encrypted data files, an audit trail, and TLS for anything beyond localhost.
- **Sign-in:** OIDC single sign-on, client certificates or passwords.
- **Permissions:** by graph, label, relationship type or property.
- **Encrypted properties:** give `salary` its own key, and only roles you choose can read it. Support staff can find a person by exact email without ever being shown one.
- **Your keys:** built-in keystore or OpenBao, where a tenant can hold its own key. Destroy a tenant's keys and its data is unreadable.
- **Audit:** hash-chained, so tampering shows. Logins, denials and admin actions are recorded.
- **Two-person approval** for destroying keys, dropping a tenant and other one-way steps.
More: <https://dsamford.github.io/engram/using/security.html>

## Under the hood
- **Storage:** multi-version LSM. Commits are synced to disk before they're acknowledged, and graphs can outgrow RAM.
- **Writes:** many concurrent writers, validated at commit.
- **Queries:** adjacency tables, columnar batches, one query across every core, `EXPLAIN`/`PROFILE`.
- **Search:** vector, BM25, sparse and hybrid, in the same query as your traversal.
- **Algorithms:** PageRank, Louvain, WCC/SCC, SSSP, betweenness, k-shortest paths.
- **Operations:** online backup, change feed, point-in-time reads, Prometheus.

## Performance
Against Neo4j 5.26 Community and PostgreSQL 17, each alone on the same type of server (40 cores, 140 GB). LDBC-derived, not official LDBC results. SF3: 9M nodes, 53M relationships. Engram was measured on a build shortly before this release.
- **Pattern counting (LSQB):** fastest on all 9 queries. Typically 57× Neo4j, 7× PostgreSQL.
- **Analytics (SNB BI):** faster than Neo4j on 18 of 20 queries, PostgreSQL on 14 of 22.
- **64 clients:** 7,836 reads/s (Neo4j 3,408, PostgreSQL 1,466). All updating one node: 8,749/s (713, 571).
- **Where we lose:** PostgreSQL wins heavy joins and most write loads. Neo4j also wins plain writes at 64 clients. Both win on money-transfer paths (FinBench).
Every table: <https://dsamford.github.io/engram/measurements/three-engines-sf3-sf10.html>

## Hello, World
```cypher
CREATE (:Greeting {text: 'Hello'})-[:GREETS]->(:Place {name: 'World'});
MATCH (g:Greeting)-[:GREETS]->(p:Place) RETURN g.text + ', ' + p.name + '!';
```
**Code:** <https://github.com/dsamford/engram>
**Book:** <https://dsamford.github.io/engram/>
**Getting started:** <https://dsamford.github.io/engram/intro/getting-started.html>

## Know before you go
- **Cypher:** 3,769 of 3,773 evaluated openCypher TCK scenarios pass. From newer Cypher and Neo4j, we don't have quantified path patterns, label expressions like `(n:A|B)`, `COLLECT {}`, `LOAD CSV`, spatial types, or APOC beyond five functions.
- **Single node:** no clustering or failover.
- **Security review:** no outside audit yet, so keep it off the open internet.
All limits: <https://dsamford.github.io/engram/known-limits.html>

What would you throw at it first?
