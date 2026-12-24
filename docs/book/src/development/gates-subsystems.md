# Subsystem declarations (`d3`)

`cargo xtask d3` checks what each subsystem declares about its own testing: crash
points, `sometimes!` events, counters, and gates with their canaries. The name is
the third of [the three decisions](../architecture/three-decisions.md). Read this
page when `d3` fails, or when you add a subsystem. How to declare something, with an
example, is on
[Deterministic simulation](./simulation.md#declare-an-event-a-counter-or-a-crash-point).

```text
[PASS] d3           1727 file(s), 25 Subsystem impl(s) checked, 3 test fixture(s) excluded,
                    canary detected 3 of 3; 544 sometimes! site(s) held to a declaration,
                    3 owed; 2249 counted! site(s) held to a declaration, 0 owed;
                    49 crash_point site(s) held to a declaration;
                    394 canaries held to 589 executed entries
```

The counts move with the tree.

## Every subsystem declares four things

Every `impl Subsystem` under `crates/` must declare at least one of each: a crash
point, a `sometimes!` event, a counter and a gate. A subsystem that no crash could
leave half-written says `.no_crash_points("why")` instead of a crash point. Code
under `tests/` and `benches/` is not checked, and the line counts what was left out.

These 25 register:

| area | subsystems |
|---|---|
| storage | `store`, `replica`, `commit-log`, `key-codec`, `objstore`, `blob` |
| query and graph | `cypher`, `graph`, `exec-operators`, `executor`, `federation`, `access`, `column_crypto` |
| keys and identity | `crypto`, `keyring`, `keystore`, `authz`, `limit`, `oidc`, `bao` |
| serving | `bolt`, `server`, `admin`, `audit`, `capi` |

## Declarations match the code

`d3` reads every crate's `src`:

| name in | must be | and the reverse |
|---|---|---|
| `sometimes!("...")` | declared by a `.sometimes("...")` of a subsystem in the same crate, or owed | the [simulation](./simulation.md#the-coverage-floor) requires a declared event to fire |
| `counted!("...")` | declared by a `.counter("...")` in the same crate, or owed | a declared counter must be counted by shipped code of the crate |
| `crash_point("...")` | declared by a `.crash_point("...")` in the same crate | a declared point must be placed in shipped code |

A name counts as declared only inside the `register` of an `impl Subsystem`. A
declaration in a helper, a unit test or another crate does not count. A counter or
crash point used only under `#[cfg(test)]` is not a use, because the shipped crate
never reaches it.

**How a name must be written:**

- An event and a crash point: a string literal.
- A counter: a string literal; a constant that its crate defines once as a literal;
  or a `format!` template, declared exactly as written.

The gate refuses any other expression, because it cannot match it to a declaration.

## Owed declarations

An event or counter that cannot be declared yet is listed in
`xtask/sometimes-owed.txt` or `xtask/counters-owed.txt`:

```text
"<name, exactly as fired>"  <id of the work item that owes it>: <why not now>
```

The id is `L-<n>` or `P-<name>`, as a word of its own. The gate fails on a line without
one or without a reason, and on a line whose name is declared now or is used nowhere. The
simulation's own test also pins the owed events by name, so a new event cannot be added to
that list: declare it.

## Every canary is executed

`Gate::new(name, canary)` is the only constructor, so a gate without a canary cannot
be written. A canary is the name of an entry in the
[canary registry](./gates-canaries.md). `d3` fails on:

- a `Canary::new` that names no entry, or is not a string literal;
- two that name the same entry;
- one that names an entry the registry refuses;
- an entry whose gate is `D3` that no `Canary::new` names.

## In the source

| What | Where |
|---|---|
| `gate_d3`, `scan_sometimes`, `scan_counters`, `scan_crash_points`, `scan_canary_names` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) |
| `Subsystem`, `Registration`, `Gate`, `Canary` | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs) |
| a small subsystem to copy, `KeyCodec` | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs) |
