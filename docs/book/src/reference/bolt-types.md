# Values over Bolt

This page says how each Cypher value travels in PackStream, what a client may send, and the limits on size and
depth. Use it when you write a client or when a value arrives in a form you did not expect.

| you want to send | send |
|---|---|
| a number, string, boolean, null, list or map | the PackStream value |
| a date, time or duration | the Bolt structure your driver uses for it |
| a point | your driver's point value |
| a vector | a `Vector` on Bolt 6, or a list of numbers |
| a node or relationship | its `elementId`, and look it up |

## Every value

| Cypher value | from the server | from a client |
|---|---|---|
| null, boolean | marker `C0`, `C2`, `C3` | yes |
| integer | the smallest of 1, 2, 3, 5 or 9 bytes | yes |
| float | `C1` and a 64-bit IEEE 754 value | yes |
| string | UTF-8 with its length in bytes | yes |
| list, map | the count, then the items. Map keys are strings | yes |
| bytes | only inside a `Vector` | read as a list of integers |
| node | `Node`, `4E`: id, labels, properties, `element_id` | refused |
| relationship | `Relationship`, `52`: id, start id, end id, type, properties, and the element ids of itself, its start and its end | refused |
| path | a plain list of its nodes and relationships, alternating | refused |
| date | `Date`, `44` | yes |
| time with an offset | `Time`, `54` | yes |
| local time | `LocalTime`, `74` | yes |
| datetime with an offset | `DateTime`, `49` | yes |
| datetime with a zone id | `DateTimeZoneId`, `69`, without the offset | yes |
| local datetime | `LocalDateTime`, `64` | yes |
| duration | `Duration`, `45` | yes |
| point in a plane, in space | `Point2D`, `58`: srid, x, y. `Point3D`, `59`: srid, x, y, z | yes. A coordinate may be an integer |
| `VECTOR` | on Bolt 6, `Vector`, `56`. On Bolt 5, a list of numbers | yes, as `Vector` |
| `MATRIX` | a list of lists of floats | as a list |
| `SPARSE` | a map of term to weight | as a map |

### Element ids

| entity | `element_id` |
|---|---|
| a node, a relationship | `n:<id>`, `r:<id>` |
| one read from another namespace | `n:<namespace>:<id>`, `r:<namespace>:<id>` |
| a node with an [imported identity](../using/imported-identity.md) | that identity, on the node and at the ends of its relationships |

### What Bolt does not carry

- **A path is a list**, not a Bolt `Path`, so a driver does not build a path object from it.
- `UnboundRelationship` (`72`) is part of a Bolt `Path`. It is never sent, and refused from a client.
- `UnsupportedType` (`3F`, Bolt 6) is never sent.

## What a client may send

### Entities are refused

A node, relationship or path in the parameters or extras, at any depth, is refused with
`Neo.ClientError.Statement.TypeError`, as Neo4j does. So is a structure Engram has no value for.
Accepting an entity would let a client name an entity it may not see. Send its element id:

```cypher
MATCH (n) WHERE elementId(n) = $id RETURN n
```

The session goes on after a `RESET`. In a `HELLO` or `LOGON`, the refusal closes the connection.

### Dates and times have bounds

| value | bound |
|---|---|
| date | years -999999999 to 999999999 |
| time of day | below 24 hours |
| nanoseconds of a second | below 1,000,000,000. In a `Duration` any count is taken, and carried into its seconds |
| offset | within 18:00 of UTC |
| duration | its total fits 64 bits |
| zone id | known to the time zone table built into the server |

A value out of bounds is refused with `Neo.ClientError.Statement.ArgumentError`, naming the structure and the
field. A datetime with a zone id takes its offset from the server's table and keeps the table's spelling of the
id. A zone known only to a zone provider of an embedding program is refused here.

A structure with the wrong number of fields, or a field of the wrong type, is a
[wire refusal](./errors-process.md#wire-refusals), and the connection closes.

### Points

The `srid` is 4326 or 4979 (WGS-84, with longitude as x and latitude as y) or 7203 or 9157 (Cartesian). The second of
each pair has three coordinates. Another `srid`, or a coordinate that [`point()`](../using/cypher-support-types.md#points)
refuses, such as a latitude past 90, is refused with `Neo.ClientError.Statement.ArgumentError`.

### Vectors

A `Vector` names its coordinate type: 8, 16, 32 or 64-bit integers, or 32 or 64-bit floats. It is refused if it
is empty or holds a float that is not finite.

## Limits

| limit | value | what it bounds |
|---|---|---|
| `MAX_MESSAGE_BYTES` | 64 MiB | one message, or a run of chunks with no end. The default of `max_message_bytes`, which `--max-message-mb` sets |
| `PREAUTH_MAX_MESSAGE_BYTES` | 64 KiB | the same before `LOGON` succeeds and after `LOGOFF`, when authentication is on |
| `PREAUTH_MAX_VALUES` | 4,096 | the values in one message before `LOGON` succeeds. A one-byte value takes tens of bytes once decoded |
| `MAX_DEPTH` | 64 | nesting of lists, maps and structures |
| `MAX_EXPR_DEPTH` | 64 | nesting of Cypher expressions, and of `CALL { }`, `FOREACH` and subquery bodies |
| `MAX_STATEMENT_STACK_BYTES` | 3 MiB | the stack a statement is estimated to need. More is refused instead of overflowing |
| `MAX_VALUE_DEPTH` | 128 | nesting of a value built while a statement runs |
| `MIN_PARSER_STACK_BYTES` | 4 MiB | the least stack a thread that parses must have, for the depth limits to be reachable |
| `max_inflight_bytes` | 8 MiB | unprocessed bytes from one connection. Past it the server stops reading from that connection |

[Wire refusals](./errors-process.md#wire-refusals) says what a client sees at each. A driver's fetch size does
not bound the server's memory, because a result is complete before its first row is sent. See
[Result paging](../using/result-paging.md).

A statement that grows the process's memory by 32 MiB (`RSS_GROWTH_REPORT_BYTES`) or more names itself in the
server's log, by its shape and digest and never its literals. See [Observability](./observability.md).

## In the source

| What | Where |
|---|---|
| tags, encoding and decoding | [`crates/engram-bolt/src/packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs): `SIG_NODE`, `encode_value_for`, `Decoder`, `MAX_DEPTH` |
| message limits | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `MAX_MESSAGE_BYTES`, `PREAUTH_MAX_VALUES` |
| statement depth and stack | [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs), [`stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs) |
| tests | [`a_temporal_from_the_wire_is_held_to_its_bounds.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_temporal_from_the_wire_is_held_to_its_bounds.rs), [`a_parameters_type_is_the_same_on_both_sides_of_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_parameters_type_is_the_same_on_both_sides_of_the_wire.rs) |
