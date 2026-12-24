# Operators and functions

Every operator and every function the evaluator has. A name that is not here is
refused with `unknown function`, `Neo.ClientError.Statement.SemanticError`.
Function names ignore case.

Unless a row says otherwise, **a function given null returns null**, and one
given a value of the wrong type is refused with
`Neo.ClientError.Statement.ArgumentError`.

## Operators

From loosest to tightest:

| operators | meaning |
|---|---|
| `OR` | |
| `XOR` | |
| `AND` | |
| `NOT` | |
| `=` `<>` `<` `<=` `>` `>=` | comparison. `a < b <= c` means `a < b AND b <= c` |
| `IN`, `STARTS WITH`, `ENDS WITH`, `CONTAINS`, `=~`, `IS NULL`, `IS NOT NULL`, `IS :: T`, `IS NOT :: T`, `:: T` | membership, text, null and type tests |
| `+` `-` | |
| `*` `/` `%` | |
| `^` | power. Always gives a Float. Groups from the left |
| unary `-` `+` | |
| `x.key`, `x[i]`, `x[a..b]`, `x:Label`, `x {…}` | access, label test, map projection |

Details that matter:

- `+` adds numbers, joins strings, and joins lists. A string and a number join as
  text. A list and a value append or prepend the value. A temporal value and a
  duration add.
- Dividing two integers gives an integer, cut toward zero: `7 / 2` is `3` and
  `-7 / 2` is `-3`. `7 / 2.0` is `3.5`.
- `1 / 0` is refused. `1.0 / 0` is `Infinity`.
- Integer overflow is refused. It never wraps.
- `STARTS WITH`, `ENDS WITH` and `CONTAINS` give null if either side is not a
  string. `=~` refuses such a value.
- `=~` matches the **whole** string: `'foo' =~ 'oo'` is false and
  `'foo' =~ '.*oo'` is true. Backreferences and lookaround are refused by name.
  See [Regular expressions](../reference/regex.md).
- `[1, 2, 3][-1]` counts from the end. An index past the end gives null.
- `!=` and `||` do not exist. Write `<>` and `+`.

## CASE

```cypher
MATCH (p:Person)
WITH p, CASE WHEN p.born < 1800 THEN 'earlier' ELSE 'later' END AS era
RETURN p.name AS name, era, CASE p.name WHEN 'Ada' THEN 1 ELSE 0 END AS isAda
ORDER BY name
```

`CASE x WHEN > 3` and other comparisons after `WHEN` are not supported. Use the
first form.

## Lists and predicates over lists

| form | gives |
|---|---|
| `[x IN list WHERE cond \| expr]` | a new list. `WHERE` and `\| expr` are optional |
| `all(x IN list WHERE cond)` | true if every element passes |
| `any(x IN list WHERE cond)` | true if one passes |
| `none(x IN list WHERE cond)` | true if no element passes |
| `single(x IN list WHERE cond)` | true if exactly one passes |
| `reduce(acc = start, x IN list \| expr)` | a value built up over the list |
| `head(list)`, `last(list)` | the first or last element. Null for an empty list |
| `tail(list)` | all but the first |
| `size(list)` | the number of elements |
| `reverse(list)` | the list backwards |
| `range(start, end[, step])` | integers from `start` to `end`, both included. A step of 0 is refused, and so is a null |
| `isEmpty(list)` | true if empty. Also takes a string or a map |
| `apoc.coll.toSet(list)` | duplicates removed, first ones kept in order |
| `apoc.coll.min(list)` | the least element, nulls skipped |

```cypher
RETURN [x IN range(1, 5) WHERE x % 2 = 0 | x * 10] AS lc,
       reduce(a = 0, x IN [1, 2, 3] | a + x) AS red
```

```text
lc          red
[20, 40]    6
```

`any`, `all` and `none` stop at the element that decides them.

## Aggregates

| function | over no rows | notes |
|---|---|---|
| `count(*)` | 0 | rows |
| `count(x)` | 0 | rows where `x` is not null |
| `sum(x)` | 0 | numbers. Integer overflow is refused |
| `avg(x)` | null | numbers. Gives a Float |
| `min(x)`, `max(x)` | null | any type. See [ordering](./cypher-support-types.md#order) |
| `collect(x)` | `[]` | a list, without nulls |
| `stDev(x)`, `stDevP(x)` | 0.0 | sample and population. 0.0 for fewer than two values |
| `percentileCont(x, p)` | null | interpolated. `p` is from 0 to 1 |
| `percentileDisc(x, p)` | null | a value from the data |

All skip nulls. All take `DISTINCT`: `count(DISTINCT p.city)`. `sum` and `avg`
refuse durations.

## Numbers

| function | gives |
|---|---|
| `abs(x)` | the magnitude, in the same type |
| `sign(x)` | -1, 0 or 1 |
| `ceil(x)`, `floor(x)`, `round(x)` | a Float. `round` takes one argument, and sends halves away from zero: `round(-1.5)` is `-2.0` |
| `sqrt(x)`, `exp(x)`, `log(x)`, `log10(x)` | a Float. `log` is the natural logarithm |
| `sin`, `cos`, `tan`, `cot`, `asin`, `acos`, `atan`, `atan2(y, x)` | a Float, in radians |
| `degrees(x)`, `radians(x)`, `haversin(x)` | a Float |
| `pi()`, `e()` | constants |
| `rand()` | a pseudo-random Float from 0 up to 1. Its sequence repeats after a restart, so never use it for secrets. In the `WHERE` after a `WITH` it can [give a wrong answer](../known-limits.md#sampling-with-rand) |

## Strings

Positions and lengths count characters, not bytes.

| function | gives |
|---|---|
| `toUpper(s)`, `toLower(s)` | changed case |
| `trim(s)`, `lTrim(s)`, `rTrim(s)` | without white space at both ends, the start, the end |
| `left(s, n)`, `right(s, n)` | the first or last `n` characters |
| `substring(s, start[, length])` | from `start`, counted from 0 |
| `replace(s, from, to)` | every occurrence replaced |
| `split(s, separator)` | a list. An empty separator splits every character and adds an empty string at each end |
| `reverse(s)`, `size(s)`, `isEmpty(s)` | backwards, the length, whether it is empty |

`size` takes a string or a list. It refuses a map.

## Conversion and type

| function | gives |
|---|---|
| `toInteger(x)` | from a number, string or boolean. A Float is cut toward zero. `'2.9'` gives `2`. Text that is no number gives null |
| `toFloat(x)` | from a number or a string. Text that is no number gives null |
| `toBoolean(x)` | from a boolean, or the text `true` or `false`. Other text gives null |
| `toString(x)` | from a scalar, a temporal value, a vector, a matrix or a sparse vector |
| `toIntegerOrNull(x)`, `toFloatOrNull(x)`, `toBooleanOrNull(x)`, `toStringOrNull(x)` | null for a value that cannot be converted. `toIntegerOrNull` is stricter than `toInteger`: it gives null for `'2.9'` and for a boolean |
| `toIntegerList(x)`, `toFloatList(x)` | from a list or a vector. An element that does not convert becomes null |
| `valueType(x)` | the type's name, such as `INTEGER NOT NULL` |
| `coalesce(a, b, …)` | the first that is not null |
| `nullIf(a, b)` | null if `a = b`, and `a` otherwise. `nullIf(1, 1.0)` is null |
| `apoc.convert.toJson(x)` | JSON text. Null becomes `null` |
| `apoc.convert.fromJsonMap(s)`, `apoc.convert.fromJsonList(s)` | a map or a list, from JSON text |

`x IS :: INTEGER` tests a type. See
[Type predicates](./cypher-support-types.md#type-predicates).

## Nodes, relationships and paths

| function | gives |
|---|---|
| `labels(n)` | a list of labels |
| `type(r)` | the relationship's type |
| `keys(x)` | the names of the properties, or of a map's entries |
| `properties(x)` | a map |
| `elementId(x)` | a string such as `n:12` or `r:7`, or the node's [imported identity](./imported-identity.md) |
| `id(x)` | the integer id. Unique only within one namespace |
| `startNode(r)`, `endNode(r)` | a node |
| `nodes(p)`, `relationships(p)` | the parts of a path, in order |
| `length(p)` | the number of relationships in a path |
| `exists(n.prop)` | true if the property is set. `IS NOT NULL` says the same |

## Temporal

[Temporal values](./cypher-support-types.md#temporal-values) explains the
arguments.

| function | gives |
|---|---|
| `date()`, `time()`, `localtime()`, `datetime()`, `localdatetime()` | now, in UTC. With an argument, a value from text, a map or another temporal value |
| the same with `.realtime`, `.statement` or `.transaction` | the same as the plain form. There is one clock |
| `datetime.fromEpoch(seconds, nanoseconds)`, `datetime.fromEpochMillis(ms)` | a datetime in UTC |
| `date.truncate(unit, x[, map])` and the same for `time`, `localtime`, `datetime`, `localdatetime` | the start of the unit. The map then sets components. `date.truncate` refuses units shorter than a day |
| `duration(x)` | from text such as `'P1DT2H'`, or a map |
| `duration.between(a, b)` | the difference in months, days and seconds |
| `duration.inMonths(a, b)`, `duration.inDays(a, b)`, `duration.inSeconds(a, b)` | the difference in one unit |
| `timestamp()` | now, in milliseconds since 1970 |

Units: `millennium`, `century`, `decade`, `year`, `weekYear`, `quarter`,
`month`, `week`, `day`, `hour`, `minute`, `second`, `millisecond`,
`microsecond`.

## Identifiers

| function | gives |
|---|---|
| `randomUUID()` | a new version 4 UUID, from the operating system's random source |

## Vectors and retrieval

[Search](./cypher-support-search.md#scoring-functions) explains these.

| function | gives |
|---|---|
| `vector(value, dimension, type)` | a `VECTOR` |
| `vector.similarity.cosine(a, b)`, `vector.similarity.euclidean(a, b)` | a score from 0 to 1 |
| `vector_distance(a, b, metric)` | a distance |
| `vector_norm(v, metric)` | the distance from the origin |
| `vector_dimension_count(v)` | the number of coordinates |
| `ai.text.embed(text, provider[, options])` | an embedding, from a configured provider |
| `engram.sparse(map)`, `engram.sparse(terms, weights)` | a `SPARSE` value |
| `engram.sparse.dot(a, b)`, `engram.sparse.toMap(s)` | the dot product, the `{term: weight}` map |
| `engram.matrix(rows, dimension, codes)` | a `MATRIX` |
| `engram.matrix.rows(m)`, `engram.matrix.dimension(m)`, `engram.matrix.toList(m)` | the shape, the rows as lists |
| `engram.maxsim(q, d)`, `engram.maxsim.normalized(q, d)` | a late-interaction score |

## Bits

An Engram extension for binary codes. An integer is one 64-bit word, and a list
of integers is a code of several words.

| function | gives |
|---|---|
| `engram.bits.and(a, b)`, `engram.bits.or(a, b)`, `engram.bits.xor(a, b)` | an integer from two integers, or a list from two lists of equal length |
| `engram.bits.popcount(x)` | the number of set bits, summed over a list. `-1` has 64 |

Lists of different lengths, an element that is not an integer (even `2.0`, or
null), or an integer paired with a list is refused.

The number of bits in which two codes differ:

```cypher
RETURN engram.bits.popcount(engram.bits.xor(12, 10)) AS hamming
```

```text
hamming
2
```

This is not `vector_distance(a, b, HAMMING)`, which counts the **elements** that
differ. The two agree only on codes with one bit in each element. Past 2^24,
`HAMMING` compares elements as 32-bit floats, so it cannot tell 16777217 from
16777216.

## Where a Float stands for an integer

A Float is accepted and cut toward zero in:

- the bounds of a slice, `list[a..b]`
- `substring`'s start and length, and `left`'s and `right`'s length
- `range`'s start, end and step

So `[1, 2, 3, 4][$x ..]` with `$x` = 1.7 gives `[2, 3, 4]`. `range(0, 3, 0.5)`
sent as parameters is refused, because the step becomes 0. NaN becomes 0, and a
value too large becomes the nearest 64-bit integer. Slice bounds and
`substring`'s arguments must also lie between -2147483648 and 2147483647.

A Float is refused as a list index, in `SKIP` and `LIMIT`, and as a component of a
temporal value. A Float **written in the statement** at any of these places, as
in `range(0, 1.5)`, is refused before anything is evaluated.

This matters for JavaScript, whose driver sends every plain number as a Float.

## How much one expression can build

One evaluation may build at most as many list values as the
[row budget](./result-paging-limits.md#the-row-budget), and never fewer than
1,000,000. Strings count one value for each 64 bytes. A function that would build
more is refused before it builds anything.

## In the source

| what | where |
|---|---|
| Every scalar function | [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs): `call_function_unheld`, `is_known_function` |
| Operators | the same file: `bin`, `comparison`, `temporal_bin` |
| Aggregates | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `fold_aggregate_values`, `percentile_value` |
| Precedence | [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs): `or_expr` to `postfix` |
| Tests | [`crates/engram-cypher/tests/expressions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/expressions.rs), [`crates/engram-cypher/tests/a_float_where_an_integer_is_wanted_is_taken_as_neo4j_takes_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_float_where_an_integer_is_wanted_is_taken_as_neo4j_takes_it.rs), [`crates/engram-cypher/tests/the_bits_functions_work_on_integer_words.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/the_bits_functions_work_on_integer_words.rs) |
