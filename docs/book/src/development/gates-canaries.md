# Canaries

A canary is a deliberate break: a small change to the code that a named test must
catch. It answers a question a passing suite cannot: would this test fail if the rule
it checks were broken? The registry holds 589 of them. Read this page to write one, or
when one fails.

## Check the registry

```sh
cargo xtask canary-registry
```

This runs in `cargo xtask all`. It checks that every entry is well formed and that the
text each one replaces is in its file exactly once. It lists a gate with no entry
without failing on it.

**The usual failure:** you edited code that an entry changes. Find the entry it names in
`xtask/canaries/` and update `old`, and `new` if needed, so that it still breaks the same
rule. Then run that entry.

## Run canaries

```sh
cargo xtask canaries g10-a-passing-test-counts-as-caught   # these entries only
cargo xtask canaries --file g10-runner                     # one registry file
cargo xtask canaries --gate G4                             # one gate's entries
cargo xtask canaries                                       # everything; hours
```

| option | effect |
|---|---|
| `--check` | check the registry and run nothing |
| `--gate GATE`, `--file NAME` | only these entries; repeat for more |
| `--shard K/N` | shard K of N; every file is whole and in one shard |
| `--include-ignored` | also run entries whose test is `#[ignore]`d, which are timings |
| `--uncovered-ok` | do not fail when a gate has no entry |
| `--budget SECS` | stop after this long, name what was not reached, and fail |
| `--scratch DIR` | where the copy and build go; must be new, empty or left by an earlier run, and outside the tree |
| `--keep` | keep the copy and its build |

The whole registry took 72 minutes on a development machine building with eight jobs and
no optimisation.

## What a run does

```mermaid
flowchart TD
    A["Check the registry"] --> B["Copy the tree to a scratch directory"]
    B --> C["Run each named test unchanged: it must pass"]
    C --> D["Make one canary's change in the copy"]
    D --> E["Build with warnings denied, run its tests"]
    E --> F{"Did every named test fail, for the expected reason?"}
    F -->|yes| G["Killed"]
    F -->|"a test passed"| H["Survived: the run fails"]
    F -->|"did not build or run"| I["Not judged: the run fails"]
    G --> J["Restore the files, next canary"]
```

The working tree is never edited. A test that passes its time limit (an hour, unless the
entry gives another) is stopped with every process it started. Each test's output is kept
under `logs/` in the scratch directory, with `times.tsv` saying how long each took.

**If a canary survives**, its test does not check what it claims. Strengthen the test; do
not weaken the canary.

## Write a canary

Add an entry to a file in `xtask/canaries/`:

```toml
[[canary]]
name = "d3-a-lease-is-given-twice"     # lower case, digits and hyphens; unique
gate = "D3"
what = "a lease is granted while another holder has it"
file = "crates/engram-example/src/lease.rs"
old = '''
    if self.holder.is_some() {
'''
new = '''
    if false {
'''

[[canary.must_fail]]
package = "engram-example"
test = "a_second_holder_is_refused"
fn = "a_second_holder_is_refused"
expect = "a second holder was given the lease"
```

| key | meaning |
|---|---|
| `file`, `old`, `new` | the change; `old` must be in the file exactly once |
| `[[canary.edit]]` | further `file`, `old`, `new` edits, in order |
| `[[canary.must_fail]]` | a test that must fail; every one listed must |
| `package`, with `test`, `lib = true` or `bin` | the test target |
| `fn` | the test's full name |
| `xtask` | in place of a test, a gate that must fail |
| `expect` | text the failure must print |
| `platform` | `windows`, `linux`, `macos` or `unix`; other hosts name the entry and skip it |
| `ignored = true` | the test is `#[ignore]`d; needs `--include-ignored` |
| `release = true` | run in an optimised build, for a test whose margin a debug build hides |
| `timeout_secs` | the test's time limit |

The gate refuses a key it does not know, so a misspelt key cannot leave an entry that
checks nothing. The change must build without a warning, as CI builds. An entry for a
subsystem's own gate is also named by `Canary::new` in that subsystem; see
[`d3`](./gates-subsystems.md#every-canary-is-executed).

## The gates a canary proves

Each entry names one:

| gate | the rule |
|---|---|
| `G1` | nothing a client sends can become a node, relationship or path value |
| `G2` | every action and resource a grant can name is enforced end to end, or the grant is refused |
| `G3` | nothing one tenant can observe depends on what another tenant does |
| `G4` | no tenant, and no peer that has not logged on, can stall another tenant, lock it out or have it refused |
| `G5` | a flood of audited events fills its own source's share of the audit path, never another tenant's |
| `G6` | whoever can write the files but holds no key cannot make the server accept a value, grant, index or audit record it did not write |
| `G7` | every capability the documentation names can be reached and is tested through a public surface |
| `G8` | no key, share, token, password or unlock material is written to standard error or output |
| `G9` | no text a client controls reaches a log line unless it is reduced to its shape and escaped |
| `G10` | every gate's canary is a change that is made, run and reverted |
| `G11` | every check the documentation claims holds on every supported platform, or that platform refuses the configuration by name |
| `G12` | every test that talks to a server reaches it over TLS, to a server configured as a deployment's is |
| `D3` | a gate a subsystem registers, where the change breaks none of the twelve |

An entry names one gate, never a list. A run of the whole registry, or `--check` on it,
fails when any of `G1` to `G12` has no entry. A run of part of it does not check that. An
entry this run skips, for its platform or because it is ignored, still counts as its gate's.

## In CI

Four Linux jobs each run one shard daily, with `--include-ignored` and a time budget. A
Windows job runs every `G11` entry, because some build only there. Each Linux job first checks
the whole registry with `--check`. Each job uploads its test logs when it fails, and
`times.tsv` always. The time budgets are estimates: no hosted run has measured them yet.

## In the source

| What | Where |
|---|---|
| the runner, the registry's reader and `registry_gate` | [`xtask/src/canaries.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/canaries.rs) |
| the entries that hold the runner to its own rules | [`xtask/canaries/g10-runner.toml`](https://github.com/dsamford/engram/blob/main/xtask/canaries/g10-runner.toml) |
| `Canary`, `Gate` | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs) |
