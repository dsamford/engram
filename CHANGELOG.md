# Changelog

Dates are UTC.

## 0.3.0 — 2026-12-24

The first full public release. The [release notes](docs/book/src/release-notes.md) say what is in it, what changed after
the benchmark was run, and what is missing.

- **Tenants and security**: realms, shared namespaces, logins, roles and grants, TLS, encryption at rest and of single
  properties, an audit trail, and rate limits.
- **Queries and search**: openCypher over Bolt, with vector, full-text, sparse and hybrid search, and graph algorithms.
- **Operations**: online backup and restore, metrics, `EXPLAIN` and `PROFILE`, a change feed and point-in-time reads.
- **Embedding**: a Rust crate and a C ABI.

A server started without a configuration refuses every login. See
[Getting started](docs/book/src/intro/getting-started.md).

## 0.2.1 — 2026-09-28

A preview. Built on its declared minimum Rust version.

## 0.2.0 — 2026-09-28

A preview.
