# Licence and trademarks

Engram is **MIT licensed**, and all of it is public. Read this page before you redistribute a binary, or if you need to
know what the project says about other companies' marks and its own name.

```text
Engram
Copyright (c) 2026 The Engram Authors
```

The full text is in `LICENSE` at the repository root.

## Dependencies

There are 229 third-party packages in `Cargo.lock`, counting development dependencies and every target. All are
permissively licensed, and none is copyleft.

`cargo deny check` enforces this against a list of allowed licences in `deny.toml`: MIT, MIT-0, Apache-2.0, Apache-2.0
WITH LLVM-exception, ISC, BSD-2-Clause, BSD-3-Clause, Unicode-3.0, CC0-1.0 and Zlib.

**If you distribute a binary, ship `NOTICE` with it.** Four dependencies have terms that travel with a binary, and
`NOTICE` reproduces or points to them: `ring`, `unicode-ident`, `arrayref`, and `mimalloc` (in musl builds only).

The fuzzing workspace under `fuzz/` is outside this check. The engine never links it, and no release contains it.

### Crates that are banned

| crate | why |
|---|---|
| `aws-lc-rs`, `aws-lc-sys` | Their C and assembly need several C compiler calls, and Engram allows a native dependency one. They are FIPS-validated and `ring`, which Engram uses, is not. A deployment that needs FIPS would have to lift this ban |
| `openssl-sys` | `deny.toml` gives no reason |

## The openCypher TCK

The conformance suite under `crates/engram-tck/` is Apache-2.0, copyright Neo4j Sweden AB, and is redistributed under
its own terms. The conformance figures in this book come from running it. That crate is not published to crates.io.

## Trademarks

**Neo4j** and **Cypher** are trademarks of Neo4j, Inc. **openCypher** is a project of Neo4j, Inc. **LDBC**, **SNB** and
the LDBC benchmark names are marks of the Linked Data Benchmark Council.

**This project is not affiliated with, endorsed by, sponsored by, or derived from** Neo4j, Inc. or the Linked Data
Benchmark Council. It uses the names only to say what the software is compatible with, what it implements, and what it
is measured against.

**On the wire**, the server calls itself `engram/<version>`, or `engram` until a client has authenticated. It does not
present itself as Neo4j. A program that serves Bolt itself can change the string (`BoltServer::set_server_agent`). The
server program has no setting for it.

**Benchmarks.** The results here are not official LDBC results. Data made with this project's `snbgen` is synthetic, on
a schema like SNB's, and is not LDBC Datagen output. [Measurements](./measurements/index.md) says which data produced
which figure.

### Engram's own name

The project has not cleared its own name. No search has been made for "Engram" among database software, and no
registration has been sought or granted. `TRADEMARKS.md` records this.

The `engram` and `engram-capi` crates are not on crates.io (`publish = false`). An unrelated crate holds the name
`engram` there, and the package name is undecided.

## Reporting a security problem

Use the repository's Security tab, privately. [Security posture](./using/security.md#reporting-a-vulnerability) has the
scope and what to expect.
