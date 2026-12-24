# The docs gate

`cargo xtask docs` holds this book, `--help` and `SECURITY.md` to the source. It
takes seconds. Run it after any edit to a page, a CLI flag, a configuration key, an
administrative statement or a message the server prints.

It cannot check that prose is true. It checks the claims that have a right answer in
the tree.

## The eight checks

| check | the rule |
|---|---|
| orphans | every page is reachable from `SUMMARY.md`, and every entry there exists |
| links | every link and section anchor within the book resolves |
| reference | [Server CLI](../reference/cli.md) names every flag the binary parses |
| usage | `--help` names exactly the flags the binary parses |
| taken | each command's table of the flags it takes holds exactly the flags its code reads |
| verification | every command that verifies a release names one exact signing identity |
| surfaces | every capability the book names is reached and tested through a public surface |
| quotes | every message a page quotes from the server is one the source holds |

The `reference` check runs one way: it does not catch a documented flag that the
binary does not parse.

## Common findings

| finding | fix |
|---|---|
| a page is an orphan | add it to `SUMMARY.md` |
| a link or anchor does not resolve | correct it; an anchor is the heading in lower case, with spaces as hyphens and punctuation removed |
| a flag is parsed and not documented | add it to `reference/cli.md` and to the usage text in `main.rs` |
| a capability has no row | [add a row](#the-surface-register) to `xtask/surfaces.txt` |
| a `cypher` line begins no known statement | correct the statement; the server would refuse it |
| a quoted message is not in the source | copy it from the source again |

## The surface register

`xtask/surfaces.txt` has a row for each administrative statement, configuration key,
subcommand, command-like flag and procedure that the *Using* and *Reference* chapters
name:

```text
CREATE ROLE | statement | crates/engram-server/tests/administration_over_the_wire.rs::a_tenant_cannot_squat_another_realms_role_name
[keys] root_rotation_days | configuration | crates/engram-server/tests/root_rotation_and_unlock_changes_are_reachable.rs::a_scheduled_root_rotation_is_audited
db.labels | procedure | crates/engram/tests/every_procedure_answers_through_the_library.rs::the_introspection_procedures_answer_from_the_graph
```

A row is `capability | surface | test`. The surface is `statement`, `configuration`,
`configuration-parse`, `cli`, `flag` or `procedure`.

**The test must drive the capability as a user does.** It is a test of
`engram-server` or `engram`, and it reaches the server through the TLS harness or the
real binary, or the library through `engram::Database`. The strings it sends must
hold the statement's words, the key with its section, the subcommand or flag, or the
procedure's name. A test that builds a `Graph` and calls `run_stmt` is refused. So is one
that runs the server's code in process without booting it, unless `IN_PROCESS_ROWS` lists the
row; that list is empty. The test may not be compiled out by a `#[cfg]` other than a
platform's.

**The check runs from four sides:**

| from | what must have a row |
|---|---|
| the book | an administrative statement in a `cypher` block or code span; a key in a key table or `toml` block; a subcommand in a command line; a flag whose row says it does its work and exits; a procedure that is called or named |
| the grammar | every statement form written in the doc of an `AdminCmd` variant |
| the procedure catalogue | every procedure `engram-proc` declares |
| the register | the reverse: a row's test exists, is a `#[test]`, is not ignored, and reaches its surface; a row the book never names is refused, except a procedure's |

In a statement row, `…` stands for more words, and a row holds every statement that
begins with its words. A key whose test shows only that it parses is
`configuration-parse`, and a row may say `untested: why` in place of a test. Both are
counted against allowances in the gate, `PARSE_LEVEL_ROWS` and `UNTESTED_ROWS`, which
are zero.

Queries and schema commands need no row. The [TCK](./testing-conformance.md) tests
those.

## Quoted messages

The `quotes` check reads three things in a `text` block:

- a line that begins with `[engram-server]`, `[engram]`, `[bolt]` or `[plan]`, with
  the lines under it that wrap it;
- a status code such as `Neo.ClientError...`, with the rest of its line;
- the whole block, when the line above it is `<!-- quoted from the source -->`.

Every run of three or more plain words must appear in a string literal of some
crate's `src`. A number, a path, a name in backticks, a `<placeholder>` or an
ellipsis ends a run, so write a value that varies as one of those. The check finds
words in any literal: a quote pieced together from two messages would pass.

## Release verification

The gate reads the book, `SECURITY.md` and the workflows. Together they must hold a
reader to one signer:

- No `cosign` pattern flag appears anywhere. A regular expression that matches the
  workflow's path matches a workflow of that name in any repository.
- Every `gh attestation verify` with arguments gives `--repo` and `--cert-identity`,
  and no flag outside the gate's list of flags that only narrow the check or shape its
  output. `--owner`, `--signer-repo` and `--signer-workflow` are refused, with the
  reason.
- `SECURITY.md` and [Security posture](../using/security.md#verifying-a-release) name
  the repository `dsamford/engram` exactly, not a placeholder.
- A workflow that signs a release also attests it.

## The flag tables

The server and each command it parses refuse an argument that is not in their table
(`SERVE_FLAGS` and others in `main.rs`; `AUDIT_FLAGS`; `OPEN_EXPORT_FLAGS`). The
`taken` check compares each table with the code of its own command. A flag in the
table that the command never reads would be silently ignored, and one it reads that
the table lacks could never be given. Both are findings.

## A tree without the whole book

On a tree with no `SUMMARY.md` the gate skips the chapter checks and still checks the
flags, and says so in its result. A book of fewer than two pages, fewer than ten flags
or fewer than twenty quoted messages is a finding, because its reader must be broken.

## In the source

| What | Where |
|---|---|
| all eight checks, `PARSE_LEVEL_ROWS`, `UNTESTED_ROWS`, `IN_PROCESS_ROWS`, `ATTESTATION_ALLOWED_FLAGS` | [`xtask/src/docs.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/docs.rs) |
| the register | [`xtask/surfaces.txt`](https://github.com/dsamford/engram/blob/main/xtask/surfaces.txt) |
| the administrative grammar, `AdminCmd` | [`crates/engram-cypher/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/admin.rs) |
| the procedure catalogue | [`crates/engram-proc/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/src/lib.rs) |
| the flag tables, `SERVE_FLAGS` | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) |
