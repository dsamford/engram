# Architecture decision records

An architecture decision record (ADR) states a decision that is expensive or
impossible to reverse, with its reasons and its costs. Read the records before
you change anything written to disk. Write one when you are about to make such a
decision.

| record | decision | status |
|---|---|---|
| [ADR-001](./adr-001-on-disk-formats.md) | the on-disk formats: key encoding, value tags and the commit log's hash rule | accepted, frozen |

## When to write one

Ask whether the decision can be undone, not how important it is. Write an ADR
when the decision:

- **cannot be undone once data exists**: a key layout, a value encoding, a hash
  rule;
- **cannot be added later**: a hash chain cannot attest to history written
  before it;
- **constrains everything built on it**, so that later choices inherit it.

A flag, a threshold or an operator needs none. A measurement can overturn those,
so their reasons belong with the code and the measurement.

Ask also what would become impossible if you decided nothing now. ADR-001
reserves blocks of numbers for spatial and vector types, and defines an escaping
rule for variable-length key parts, before either was needed. Each cost nothing
at the time and could not have been added once data existed.

## What one contains

1. **Status**: proposed, accepted, or accepted and frozen.
2. **Context**: what forces the decision, and the cost of getting it wrong.
3. **The decisions**, numbered, each with the alternative rejected and why.
4. **Consequences**, including the unwelcome ones.
5. **What enforces it**: a golden byte test, a sealed trait or a gate.

Name the file `adr-<number>-<topic>.md` and add it to the table above.

## Changing one

- **A frozen decision is not amended.** Data has been written under it. Changing
  it is a format migration, with an ADR of its own.
- **A decision no released format depends on** may be amended in place. State
  the reason and what the change costs, and change the test that pins it in the
  same change. For a hash rule, the cost is that logs written under the old rule
  do not verify under the new one.

## Next

- [ADR-001](./adr-001-on-disk-formats.md)
- [Key encoding and on-disk formats](../architecture/key-encoding.md): the
  formats explained.
