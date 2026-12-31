# Types and values

What values Cypher has here, what a property can hold, and how values compare and
sort. Read this when a comparison, an `ORDER BY` or a date does something you did
not expect.

## The types

| type | literal or constructor | can be a property |
|---|---|---|
| null | `null` | no. Setting null removes the property |
| `BOOLEAN` | `true` | yes |
| `INTEGER`, 64-bit signed | `42` | yes |
| `FLOAT`, 64-bit | `4.2`, `1e3` | yes |
| `STRING` | `'text'` | yes |
| `DATE`, `ZONED TIME`, `LOCAL TIME`, `ZONED DATETIME`, `LOCAL DATETIME`, `DURATION` | [functions](#temporal-values) | yes |
| `LIST` | `[1, 2]` | yes, with limits |
| `MAP` | `{a: 1}` | no |
| `NODE`, `RELATIONSHIP`, `PATH` | from a pattern | no |
| `VECTOR` | [`vector(…)`](#vectors) | yes |
| `MATRIX`, `SPARSE` | [Engram extensions](./cypher-support-search.md) | yes |
| `POINT` | [`point(…)`](#points) | yes |

## What a property can hold

A property holds a scalar, a temporal value, a point, a vector, a matrix, a sparse
vector, or a list of scalars, of temporal values or of points.

- Every element of a list must be of one type. A list that mixes integers and
  floats is stored as floats: `[1, 2.5]` becomes `[1.0, 2.5]`.
- A list may not hold null, another list, a map or a vector.
- A map is refused. Store its entries as properties, or store JSON text with
  `apoc.convert.toJson`.

A value that breaks these rules is refused with
`Neo.ClientError.Statement.ExecutionFailed` and a message that begins
`not a legal property value`.

## Null

Null means "unknown". Most operators and functions given null return null.

```cypher
RETURN null = 'x' AS eq, null IS NULL AS isn, coalesce(null, 'y') AS c
```

```text
eq      isn     c
null    true    y
```

- `null = null` is null, not true. Test with `IS NULL`.
- `WHERE` drops a row whose condition is null.
- `x IN [1, null]` is true if `x` is 1, and null otherwise.
- `IN` takes a value that is not a list as a list of that one value: `5 IN $x` is true
  when `$x` is 5. A string is one value, so `'x' IN $x` is false when `$x` is `'xyz'`.
  A literal, as in `1 IN true`, is refused before the statement runs.
- `NOT null` is null. `null OR true` is true. `null AND false` is false.

### A condition can guard its neighbour

One side can decide an `AND` or an `OR` on its own. Then an error in the other
side is ignored, whichever side it is on. So `false AND (1/0 > 0)` is false, and
you can write a guard next to what it guards:

```cypher
MATCH (g:Gauge)
WHERE g.span <> 0 AND g.reading / g.span > 0.9
RETURN g
```

The rules in full:

- A null decides nothing: `null AND (1/0 > 0)` raises the error. `XOR` always
  needs both sides.
- Only an error about a value is hidden: division by zero, overflow, a wrong type,
  an argument a function refuses. A missing parameter, an unknown function and a
  cancelled statement are never hidden.
- `any`, `all` and `none` stop at the element that decides them, in list order.
  `any(x IN [1, 0] WHERE 1/x > 0)` is true. Over `[0, 1]` it raises.
- `coalesce` stops at its first argument that is not null. In
  `coalesce(size(toStringOrNull(v)), size(v))` the second is evaluated only where
  `v` is null.
- `IN` looks at its list first. Against a null list it is null, and against an empty
  one false, and the left side is not evaluated: `size(v) IN []` is false whatever
  `v` holds.
- A constant that is not a boolean is refused wherever a boolean is needed.
- Where an operand contains a subquery, see
  [Known limits](../known-limits.md#cypher).

The plan can also decide whether an error appears. Suppose one condition is null
for a node. If that condition is used to find the nodes, through an index or a
label's columns, the node is skipped before the others are evaluated. If every
condition is judged together, the others are evaluated and may raise. This is so
in Neo4j too. For example, take `MATCH (j:Job) WHERE j.flag = 1 AND
any(n IN $needles WHERE 10 / j.d > size(n))` and a job with no `flag` and a `d` of
0. It answers by default, and raises the division with `--no-seed-filter-by-conjunct`.

A value that an index would look up is computed first and held to the same rule.
`MATCH (c:Company) WHERE c.legalName = 'none' AND c.sector = 10 / $zero` returns no
rows when no company has the name, and raises when one does.

## Numbers

An integer and a float are compared exactly:

| expression | result |
|---|---|
| `1 = 1.0` | true |
| `9007199254740992 = 9007199254740992.0` | true |
| `9007199254740993 = 9007199254740992.0` | false |
| `9223372036854775807 = 9223372036854775807.0` | true. A float of 2^63 is taken as the largest integer |
| `-0.0 = 0`, `-0.0 >= 0` | both true |

`<`, `<=`, `>`, `>=` and `IN` agree with `=`, and an index lookup gives the same
answer as a scan.

NaN is not equal to anything, itself included, and every `<`, `<=`, `>` and `>=`
between NaN and a number is false.

### Floats as text

`toString`, `toStringOrNull` and joining to a string all write a float the same
way:

```cypher
RETURN toString(3.0) AS a, toString(1e7) AS b, 'n=' + 0.0001 AS c, toString(1.0 / 0.0) AS d
```

```text
a       b        c           d
3.0     1.0E7    n=1.0E-4    Infinity
```

The digits are the shortest that read back as the same float. From 10^-3 up to
10^7 the form is plain decimal. Outside that range it has an exponent. `toFloat`
reads back whatever `toString` wrote. A Neo4j on a Java older than 19 writes more
digits for some values: `8.409999999999999E21` where this writes `8.41E21`.

## Temporal values

```cypher
RETURN date('2026-09-05') AS d,
       datetime('2026-06-01T12:00[Europe/Paris]') AS dt,
       duration({days: 3}) AS dur
```

### Making one

| argument | example |
|---|---|
| none: now, in UTC | `datetime()` |
| ISO 8601 text | `date('2026-09-05')`, `date('2026-W36-6')`, `date('2026-248')`, `time('10:30+01:00')`, `datetime('2026-09-05T10:30:00Z')`, `duration('P1Y2M3DT4H')` |
| a map of parts | `date({year: 2026, month: 9, day: 5})`, `datetime({year: 2026, timezone: 'Europe/Paris'})` |
| another temporal value | `date(datetime())` |
| a map with a base and changes | `datetime({date: d, time: t})`, `date({date: d, day: 1})` |
| an instant | `datetime({epochSeconds: 1767258000})`, `datetime({epochMillis: …})` |

Rules:

- **Parts you leave out come from 1970-01-01T00:00.** So `datetime({hour: 9})` is
  9 o'clock on 1 January 1970.
- **A map with a time zone and nothing else is now, in that zone:**
  `datetime({timezone: '+02:00'})`. The same holds for `date`, `time`, `localtime` and
  `localdatetime`.
- A datetime from text with only a date is midnight of that day.
- A map's date parts can be a year with month and day, with `quarter` and
  `dayOfQuarter`, with `week` and `dayOfWeek`, or with `ordinalDay`.
- With `epochSeconds` or `epochMillis` you may add only `timezone` and a fraction
  of a second (`millisecond`, `microsecond`, `nanosecond`). Both epochs together,
  or any other key, is refused. Only `datetime` takes an epoch.
- **A date or time that does not exist is refused**: `date('2026-02-30')`, month 13, minute 70, hour 24. To go past the
  end of a month or a year, add a duration: `d + duration('P1M')`.
- **A part taken from a base is shortened instead**: `date({date: date('2026-01-31'), month: 2})` is 28 February 2026.
- A fraction of a second you give replaces the base's whole fraction.
- Dates lie within the years -999999999 to 999999999. An instant outside them is
  refused.

### Time zones

- An offset lies between -18:00 and +18:00. It may carry seconds:
  `+01:00:30`.
- A zone's id is read without regard to case, and with a space for an
  underscore. The value keeps the table's spelling:
  `datetime('2026-01-01T10:00:00[europe/paris]')` is in `Europe/Paris`.
- An alias is an id of its own. `Asia/Calcutta` is not `Asia/Kolkata`.
- The table is the time-zone database built into the server, with 598 ids. An
  offset under a prefix, such as `UTC+01:00`, is not an id. Write `+01:00`.

### Reading the parts

| value | parts |
|---|---|
| anything with a date | `year`, `quarter`, `month`, `week`, `weekYear`, `day`, `ordinalDay`, `dayOfWeek` or `weekDay` (1 is Monday), `dayOfQuarter` |
| anything with a time | `hour`, `minute`, `second`, `millisecond`, `microsecond`, `nanosecond` |
| `ZONED TIME`, `ZONED DATETIME` | `timezone`, `offset`, `offsetMinutes`, `offsetSeconds` |
| `ZONED DATETIME`, `LOCAL DATETIME` | `epochSeconds`, `epochMillis` |
| `DURATION`, whole | `years`, `quarters`, `months`, `weeks`, `days`, `hours`, `minutes`, `seconds`, `milliseconds`, `microseconds`, `nanoseconds` |
| `DURATION`, remainder | `quartersOfYear`, `monthsOfYear`, `monthsOfQuarter`, `daysOfWeek`, `hoursOfDay`, `minutesOfHour`, `secondsOfMinute`, `millisecondsOfSecond`, `microsecondsOfSecond`, `nanosecondsOfSecond` |

### Arithmetic

Add or subtract a duration from any temporal value. Add, subtract, multiply or
divide durations. To get the difference between two dates, use
`duration.between`, because `date - date` is refused.

```cypher
RETURN toString(date('2026-01-31') + duration('P1M')) AS a,
       toString(duration.between(date('2026-01-01'), date('2026-03-15'))) AS b
```

```text
a             b
2026-02-28    P2M14D
```

A duration keeps months, days and seconds apart, because a month has no fixed
length. So `duration('P1D') = duration('PT24H')` is false, and `<` between two
durations is null.

### As text

`toString` writes a time with its seconds always, and a fraction without trailing
zeros:

```cypher
RETURN toString(datetime('2026-01-01T00:00Z')) AS a, toString(localtime('10:30:15.250')) AS b
```

```text
a                       b
2026-01-01T00:00:00Z    10:30:15.25
```

### Equality and order

Two datetimes are equal when their instant, their offset and their zone are all
equal. So one instant written with two offsets is two values:
`datetime('2026-01-01T00:00:00Z') = datetime('2026-01-01T01:00:00+01:00')` is
false. A uniqueness constraint holds them as two values as well.

They still have an order: by instant, then the smaller offset, then a plain offset
before a named zone, then the zone's name. Times are ordered by their UTC time and
then their offset. `IN`, `DISTINCT`, grouping, `ORDER BY`, `min`, `max` and range
indexes all follow this.

To compare instants alone, compare `a.epochMillis = b.epochMillis`.

## Vectors

`vector(value, dimension, coordinateType)` makes a `VECTOR`. The value may be a
list, its text form, or another vector. The dimension is from 1 to 4096 and must
match the value's length.

| coordinate type | other names | stored as |
|---|---|---|
| `INTEGER8` | `INT8` | one byte for each coordinate |
| `INTEGER16` | `INT16` | two |
| `INTEGER32` | `INT32` | four |
| `INTEGER` | `INT`, `INT64`, `INTEGER64` | eight |
| `FLOAT32` | | four, rounded to 32 bits |
| `FLOAT` | `FLOAT64` | eight |

```cypher
MATCH (d:Doc {id: $id}) SET d.embedding = vector($embedding, 1024, FLOAT32)
```

A `FLOAT32` vector takes half the bytes of the same list of numbers, and a vector
index reads either. `db.create.setNodeVectorProperty` writes one too. A float
given to an integer type loses its fraction. A coordinate out of range is refused.

**A vector is not a list.**

- It equals only a vector with the same type, dimension and coordinates.
  `vector([1, 2], 2, INT8) = [1, 2]` is false.
- `<` between two vectors is null.
- `size(v)`, `v[0]` and slices are refused. Use `vector_dimension_count(v)`,
  `toFloatList(v)` or `toIntegerList(v)`.
- `toString` gives `vector([1, 2, 3], 3, INTEGER NOT NULL)`.
- It cannot be an element of a list property.

On Bolt 6.0 a driver sends and receives vectors as vectors. On an older version it
receives a list of numbers.

## Points

```cypher
CREATE (:Shop {name: 'Harbour', at: point({longitude: 12.99, latitude: 55.61})}),
       (:Shop {name: 'Station', at: point({longitude: 13.00, latitude: 55.60})})
```

```cypher
MATCH (s:Shop)
RETURN s.name AS name, point.distance(s.at, point({longitude: 13.0, latitude: 55.6})) AS metres
ORDER BY metres
```

A point is in one of four coordinate systems. The keys you give choose it, or `crs` or
`srid` names it:

| keys | `crs` | `srid` |
|---|---|---|
| `x`, `y` | `cartesian` | 7203 |
| `x`, `y`, `z` | `cartesian-3d` | 9157 |
| `longitude`, `latitude` | `wgs-84` | 4326 |
| `longitude`, `latitude`, `height` or `z` | `wgs-84-3d` | 4979 |

- **Any null in the map makes the point null**, even under a key that has nothing to do
  with a point. So pick the keys, `point({longitude: row.lon, latitude: row.lat})`, and do
  not hand over a whole row.
- **`srid` is an integer.** JavaScript sends 7203 as a float, which is refused, as in
  Neo4j. Use `crs`, or the driver's integer type.
- A latitude past 90 is refused, and so is a coordinate that is not a finite number. A
  longitude past 180 goes on round the Earth: 190 is -170.
- Read the parts with `p.x`, `p.y`, `p.z`, `p.longitude`, `p.latitude`, `p.height`, `p.crs`
  and `p.srid`. A part the point does not have is null.

| function | answers |
|---|---|
| `point.distance(a, b)` | metres along the Earth for WGS-84, the straight distance for Cartesian. Null for two systems |
| `point.withinBBox(p, lowerLeft, upperRight)` | whether `p` is in the box, its borders included. On WGS-84, a box whose left longitude is greater than its right one crosses the 180th meridian |

Two points are equal when their system and all coordinates are. `<` between points is
null. A list in a property holds points of one system only. A uniqueness constraint works
on points.

To find nodes near a place without reading the whole label, declare a
[point index](./schema-indexes.md#point-indexes).

`apoc.convert.toJson` and the exports write a point as a map, with `"z": null` or
`"height": null` for one of two dimensions. To read it back, build the point from its
coordinates. `point()` of the whole map is null, because of the null in it.

## Order

`ORDER BY` puts mixed types in this order, ascending. `DESC` reverses all of it.

1. numbers, NaN last among them
2. strings, by code point
3. booleans, false first
4. dates, zoned times, local times, zoned datetimes, local datetimes, durations
5. points, by `srid`, then `x`, `y` and `z`
6. vectors, matrices, sparse vectors
7. lists and paths, element by element and then by length
8. maps
9. nodes, then relationships
10. **null, last**

This is not Neo4j's order of types. Two durations have no order between them, so rows that
differ only in a duration are ties.

Vectors order by coordinate type, then dimension, then coordinates. Rows with
equal keys have no promised order, so add a unique key when you page.

`min` and `max` use another order across types, the one openCypher sets: a number
is the greatest and a map the least. So `max` over `[1, 'a', [1, 2], 0.2]` is `1`,
and `min` is `[1, 2]`. Within one type the two orders agree.

`<` between values of different types is null, except between integers and floats.

## Type predicates

`x IS :: T`, `x IS NOT :: T` and the short form `x :: T` test a value's type.
`IS TYPED` is another way to write `IS ::`.

```cypher
RETURN 1 IS :: INTEGER AS a, [1, 'x'] IS :: LIST<INTEGER | STRING> AS b,
       null IS :: STRING NOT NULL AS c, 'x' IS NOT :: ANY<INTEGER | FLOAT> AS d
```

```text
a       b       c       d
true    true    false   true
```

| write | also written |
|---|---|
| `BOOLEAN` | `BOOL` |
| `STRING` | `VARCHAR` |
| `INTEGER` | `INT`, `SIGNED INTEGER`, `INT64`, `INTEGER64` |
| `FLOAT` | `FLOAT64` |
| `LOCAL TIME`, `ZONED TIME` | `TIME WITHOUT TIME ZONE`, `TIME WITH TIME ZONE` |
| `LOCAL DATETIME`, `ZONED DATETIME` | `TIMESTAMP WITHOUT TIME ZONE`, `TIMESTAMP WITH TIME ZONE` |
| `DATE`, `DURATION`, `POINT` | |
| `NODE`, `RELATIONSHIP` | `VERTEX`, `EDGE`, and either with `ANY` before it |
| `MAP`, `PATH` | `ANY MAP`, `ANY PATH` |
| `VECTOR`, `MATRIX`, `SPARSE VECTOR` | Engram's names |
| `LIST<T>` | `ARRAY<T>` |
| `PROPERTY VALUE` | `ANY PROPERTY VALUE` |
| `ANY`, `NOTHING`, `NULL` | `ANY VALUE` |

- Join types with `|`, or write `ANY<INTEGER | STRING>`.
- **Every type admits null** unless you add `NOT NULL`. `null IS :: INTEGER` is
  true. `NOTHING` admits no value at all, and `NULL` only null.
- `LIST<T>` admits a list whose every element is a `T`, the empty list included.
- `PROPERTY VALUE` does not admit a vector, although a property can hold one.

`valueType(x)` returns the name, such as `LIST<STRING NOT NULL | INTEGER NOT
NULL> NOT NULL`.

## In the source

| what | where |
|---|---|
| Values, equality, comparison | [`crates/engram-cypher/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/value.rs): `Value`, `eq3`, `lt3`, `VectorValue` |
| Temporal values | [`crates/engram-cypher/src/temporal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/temporal.rs), and `temporal_construct` in [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs) |
| Text forms | [`crates/engram-cypher/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/lib.rs): `float_text`, `temporal_text` |
| Type predicates | [`crates/engram-cypher/src/types.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/types.rs): `TypeSpec` |
| `ORDER BY`, `min`, `max` | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `order_cmp`, `minmax_cmp` |
| Tests | [`crates/engram-cypher/tests/temporal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/temporal.rs), [`crates/engram-cypher/tests/numbers_at_the_edge_of_a_double_compare_as_their_equality_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/numbers_at_the_edge_of_a_double_compare_as_their_equality_does.rs), [`crates/engram-cypher/tests/a_deciding_operand_hides_what_the_other_raises.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_deciding_operand_hides_what_the_other_raises.rs), [`crates/engram-graph/tests/zoned_datetimes_and_times_are_compared_by_every_field.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/zoned_datetimes_and_times_are_compared_by_every_field.rs) |
