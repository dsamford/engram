# Using this book as an agent

This page tells an AI agent how to find answers in this documentation and repository, how to check them, and what not
to assume. It works for a person in a hurry too.

The pages are plain Markdown under `docs/book/src` in the repository. Read them there; you do not need the rendered
site.

## Where each kind of answer lives

| you need | go to |
|---|---|
| Whether a feature exists, or why something was refused | [Known limits](../known-limits.md), then [Errors](../reference/errors.md) |
| Cypher syntax that works | [Cypher support](../using/cypher-support.md) |
| Administrative statements (roles, keys, backups) | [Administration](../using/administration.md) |
| A procedure's arguments and columns | [Procedures](../reference/procedures.md) |
| A configuration key | [The configuration file](../reference/configuration.md) |
| A command-line flag | [Server CLI](../reference/cli.md), or `engram-server --help` |
| An environment variable or a compiled-in limit | [Environment variables](../reference/environment.md), [Constants](../reference/constants.md) |
| What a metric means | [Observability](../reference/observability.md) |
| What a crash, a restart or a commit guarantees | [Durability](../using/durability.md), [Transactions](../using/transactions.md) |
| How a part works inside | [Architecture overview](../architecture/overview.md) |
| Which file holds the code for something | [The source map](../architecture/source-map.md) |
| How to change the code | [Contributing](../development/contributing.md), [The gates](../development/gates.md), [Testing](../development/testing.md) |
| What a word means | [Glossary](../reference/glossary.md) |
| What changed between versions | `CHANGELOG.md` at the repository root. The book describes only the present |

## Which source to believe

When two sources disagree, believe the one higher in this list:

1. **The code**, at the commit you are working on.
2. **Tests that run.** Most are named after the behaviour they hold.
3. **Reference pages** (`reference/`). Several are checked against the code by a gate.
4. **Guides and architecture pages** (`using/`, `embedding/`, `architecture/`, `intro/`).
5. **Files outside the book**, such as plans under `docs/`. They record past thinking and may be out of date.

Treat a comment in the code as a hint, and the code beside it as the fact. If you find a page that is wrong, fix the
page or report it.

## How to check a claim

1. **Find the page's source table.** Pages that describe behaviour end with "In the source", which names files and
   symbols. It gives no line numbers, so search for the symbol.
2. **Search for the exact words.** An error message, metric, flag or setting is a string in the code. Search `crates/`
   for it.
3. **Read the test.** Search test names with the words of the claim:

   ```sh
   ls crates/*/tests | grep backup
   ```

4. **Run it.** Test one crate and one file at a time. A whole workspace build is large.

   ```sh
   cargo test -p engram-graph --test authorization_below_the_statement
   ```

5. **Ask a server.** Start one in memory with authentication off ([how](./getting-started.md#without-accounts)) and
   send the statement. Put `EXPLAIN` in front of it to see the plan without running it.

Finding nothing proves little if the search was cut short. Search the whole tree before you say that something does
not exist.

## Where things are in the repository

| path | what is there |
|---|---|
| `crates/engram-cypher` | lexer, parser, expression evaluation |
| `crates/engram-graph` | graph model, planner, execution, indexes, algorithms |
| `crates/engram-store` | versions, segments, the write path |
| `crates/engram-log` | the write-ahead log |
| `crates/engram-server` | the server program, configuration, administration, metrics |
| `crates/engram`, `crates/engram-capi` | the Rust library and the C ABI |
| `crates/*/tests` | integration tests |
| `xtask` | the gates |
| `docs/book/src` | this book |

[Crate map](../architecture/crate-map.md) has every crate and the rules between them.

## The gates

A gate is a program that fails the build when a rule is broken. Before you propose a change, run:

```sh
cargo clippy --workspace --all-targets
cargo xtask all
```

and the tests of the crates you changed. The ones that most often catch a change:

| gate | fails when |
|---|---|
| `cargo xtask docs` | a link is dead, a flag is undocumented, a quoted server message does not match the source, or a page names a capability with no test |
| `cargo xtask d3` | a subsystem's events or counters are not declared |
| `cargo xtask hygiene` | a source rule is broken. Its message names the rule and the file |
| `cargo xtask unsafe-fence` | `unsafe` appears outside the allowed files |
| `cargo xtask capi-abi` | the C header does not match the source |

Do not make a gate pass by weakening it. [The gates](../development/gates.md) says what each protects.

## What not to assume

| do not assume | because |
|---|---|
| Neo4j features exist | The language and protocol are shared, the rest is not. There is no `CREATE USER`, there are no database aliases, and of APOC only [45 functions and five procedures](../using/cypher-support-functions.md#apoc). Ask the server: `SHOW FUNCTIONS`, `SHOW PROCEDURES` |
| Neo4j's procedure names | Algorithms are `engram.algo.*`, not `gds.*` |
| `neo4j://` works | Use `bolt://`, or `bolt+s://` with TLS |
| A new server accepts logins | It refuses every one until the configuration names an account |
| Data survives by default | Without `--data-dir` or `--paged-dir` it is in memory |
| Rows come back in an order | Only `ORDER BY` gives one |
| `id()` identifies a node everywhere | Ids are separate in each namespace. Use a property you control |
| A small fetch size saves server memory | A result is built whole first. Use `LIMIT` |
| A managed transaction runs your function once | The driver runs it again after a transient error, so the function must be safe to repeat |
| A crate in the tree is a feature | `engram-objstore`, `engram-blob` and `engram-exec` are [not on the serving path](../architecture/seams.md) |
| You may round or recompute a performance figure | Quote it with its workload, scale and machine from [Measurements](../measurements/index.md) |

## Working safely

- Do not delete `DIR.keys` beside a data directory. Without it an encrypted directory cannot be read.
- Do not point two servers at one data directory. The second is refused; do not remove `LOCK` files to force it.
- `DESTROY KEYS`, `DROP REALM`, `DROP NAMESPACE` and `ERASE SUBJECT` cannot be undone. Leave them to a person.
- Never put a password on a command line. Pass values as statement parameters, not by building the text.
- Before you change an on-disk format or a key layout, read
  [Key encoding](../architecture/key-encoding.md) and [ADR-001](../development/adr-001-on-disk-formats.md).
